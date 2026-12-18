mod pacing;
mod sessions;
use crate::runtime_text::message;
use anyhow::{Result, ensure};
pub(crate) use pacing::ConnectionPacing;
pub(crate) use sessions::{Choice, PacingStats, SelectionError, Sessions};
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, SocketAddr, TcpListener},
    thread,
    time::Duration,
};
use tokio::{
    io::copy_bidirectional,
    net::TcpStream,
    runtime::Handle,
    sync::{oneshot, watch},
    task::JoinSet,
};

#[cfg(target_os = "linux")]
mod activation;

pub(crate) fn prepare_activation() -> Result<()> {
    #[cfg(target_os = "linux")]
    activation::prepare().map_err(|_| anyhow::anyhow!(message!(invalid_activation)))?;
    Ok(())
}

#[derive(Clone, Copy)]
pub struct Route {
    pub http: Option<SocketAddr>,
    pub socks: Option<SocketAddr>,
    pub mixed: Option<SocketAddr>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Http,
    Socks,
    Mixed,
    Service(u16),
}

struct Slot {
    name: String,
    pacing: Option<ConnectionPacing>,
    route: Route,
    service_ports: BTreeMap<u16, SocketAddr>,
    clients: watch::Sender<()>,
}

pub struct Retired {
    clients: watch::Sender<()>,
    runtime: Handle,
}

// Dropping this token forces a retired route to close before its deadline.
pub struct Drain(oneshot::Sender<()>);

impl Drain {
    pub fn finished(&self) -> bool {
        self.0.is_closed()
    }
}

impl Retired {
    // Direct streams do not own a node process or share its drain deadline.
    // Xray keeps their selected outbound until each stream closes.
    pub fn finish(self) {
        if !self.clients.is_closed() {
            self.runtime
                .spawn(async move { self.clients.closed().await });
        }
    }

    pub fn drain(self, engine: impl Send + 'static, timeout: Duration) -> Option<Drain> {
        if timeout.is_zero() || self.clients.is_closed() {
            return None;
        }
        let (cancel, cancelled) = oneshot::channel();
        // The monitor can be blocked probing a long list of reserves. Keep the deadline
        // on the relay runtime and reap the child off the socket I/O thread.
        self.runtime.spawn(async move {
            tokio::select! {
                _ = self.clients.closed() => {}
                _ = tokio::time::sleep(timeout) => {}
                _ = cancelled => {}
            }
            drop(self.clients);
            tokio::task::spawn_blocking(move || drop(engine));
        });
        Some(Drain(cancel))
    }
}

pub struct Relay {
    pub sessions: Sessions,
    route: watch::Sender<Option<Slot>>,
    runtime: Handle,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<io::Result<()>>>,
}

async fn serve(
    listener: TcpListener,
    protocol: Protocol,
    mut route: watch::Receiver<Option<Slot>>,
    sessions: Sessions,
    activated: bool,
    pacer: pacing::Pacer,
) -> io::Result<()> {
    // Keep the connection that triggered activation queued until the first
    // routing decision. During an outage accept and close clients as usual.
    if activated && route.changed().await.is_err() {
        return Ok(());
    }
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (mut client, _) = accepted?;
                let mut delayed = false;
                let selected = loop {
                    let pacing = route.borrow_and_update().as_ref()
                        .and_then(|slot| slot.pacing.map(|limit| (slot.name.clone(),limit)));
                    if let Some((name,limit)) = pacing {
                        tokio::select! {
                            biased;
                            changed = route.changed() => {
                                if changed.is_err() { return Ok(()); }
                                continue;
                            }
                            _ = pacer.wait(&name,limit,&mut delayed) => {}
                        }
                    }
                    // Subscribe under the route lock so a swap cannot miss this connection.
                    let current = route.borrow();
                    if current.has_changed() { continue; }
                    break current.as_ref().and_then(|slot| {
                        let endpoint = match protocol {
                            Protocol::Http => slot.route.http,
                            Protocol::Socks => slot.route.socks,
                            Protocol::Mixed => slot.route.mixed,
                            Protocol::Service(port) => slot.service_ports.get(&port).copied(),
                        }?;
                        if slot.pacing.is_some() {
                            sessions.record_pacing(delayed);
                        }
                        Some((endpoint, slot.clients.subscribe(),sessions.register(&slot.name)))
                    });
                };
                if let Some((endpoint, mut lease,(ticket, expiry))) = selected {
                    clients.spawn(async move {
                        tokio::select! {
                            biased;
                            _ = sessions::cancelled(expiry) => Ok(()),
                            _ = lease.changed() => Ok(()),
                            result = async {
                                let mut upstream = TcpStream::connect(endpoint).await?;
                                ticket.connect(protocol, upstream.local_addr()?.port());
                                copy_bidirectional(&mut client, &mut upstream).await?;
                                io::Result::Ok(())
                            } => result,
                        }
                    });
                }
            }
            Some(result) = clients.join_next(), if !clients.is_empty() => {
                match result {
                    Ok(Ok(()) | Err(_)) => continue,
                    Err(error) => return Err(io::Error::other(error)),
                }
            }
        }
    }
}

fn bind_error(address: IpAddr, port: u16, error: io::Error) -> anyhow::Error {
    let context = if error.kind() == io::ErrorKind::AddrNotAvailable
        || matches!(
            error.raw_os_error(),
            Some(nix::libc::EAFNOSUPPORT | nix::libc::EPROTONOSUPPORT)
        ) {
        let family = if address.is_ipv6() { 6 } else { 4 };
        message!(listen_address_unavailable, address, family)
    } else {
        message!(port_unavailable, port)
    };
    anyhow::Error::new(error).context(context)
}

impl Relay {
    pub fn open(settings: &crate::storage::Settings) -> Result<Self> {
        #[cfg(target_os = "linux")]
        let inherited = activation::take();
        #[cfg(not(target_os = "linux"))]
        let inherited = [None, None, None];
        Self::bind(
            settings.listen_address,
            settings.ports(),
            inherited,
            settings.service_listeners().map(|(_, port)| port),
        )
    }

    fn bind(
        address: IpAddr,
        ports: [Option<u16>; 3],
        inherited: [Option<TcpListener>; 3],
        service_ports: impl IntoIterator<Item = u16>,
    ) -> Result<Self> {
        let mut listeners = Vec::new();
        let protocols = [Protocol::Http, Protocol::Socks, Protocol::Mixed];
        for ((port, protocol), socket) in ports.into_iter().zip(protocols).zip(inherited) {
            let activated = socket.is_some();
            let listener = match (socket, port) {
                (Some(listener), Some(port)) => {
                    ensure!(
                        listener.local_addr().ok() == Some(SocketAddr::new(address, port)),
                        message!(invalid_activation)
                    );
                    listener
                }
                (Some(_), None) => anyhow::bail!(message!(invalid_activation)),
                (None, Some(port)) => TcpListener::bind((address, port))
                    .map_err(|error| bind_error(address, port, error))?,
                (None, None) => continue,
            };
            listener.set_nonblocking(true)?;
            listeners.push((listener, protocol, activated));
        }
        for port in service_ports {
            let listener = TcpListener::bind((address, port))
                .map_err(|error| bind_error(address, port, error))?;
            listener.set_nonblocking(true)?;
            listeners.push((listener, Protocol::Service(port), false));
        }
        Self::start(listeners)
    }

    #[cfg(test)]
    pub(crate) fn mixed_listener(listener: TcpListener) -> Result<Self> {
        listener.set_nonblocking(true)?;
        Self::start(vec![(listener, Protocol::Mixed, false)])
    }

    fn start(listeners: Vec<(TcpListener, Protocol, bool)>) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let handle = runtime.handle().clone();
        let (route, changes) = watch::channel(None);
        let (stop, stopped) = oneshot::channel();
        let sessions = Sessions::default();
        let registry = sessions.clone();
        let worker = thread::Builder::new().name("proxywatch-relay".into()).spawn(move || runtime.block_on(async move {
            let mut servers = JoinSet::new();
            let pacer = pacing::Pacer::default();
            for (listener, protocol, activated) in listeners {
                servers.spawn(serve(listener,protocol,changes.clone(),registry.clone(),activated,pacer.clone()));
            }
            tokio::select! {
                _ = stopped => Ok(()),
                ended = servers.join_next() => ended.ok_or_else(|| io::Error::other(message!(no_listeners)))?.map_err(io::Error::other)?,
            }
        }))?;
        Ok(Self {
            route,
            sessions,
            runtime: handle,
            stop: Some(stop),
            worker: Some(worker),
        })
    }

    pub fn set(&self, route: Option<Route>) -> Result<Option<Retired>> {
        self.set_named(route, "", None, BTreeMap::new())
    }

    pub fn attach_direct(
        &self,
        route: Route,
        service_ports: &BTreeMap<u16, SocketAddr>,
    ) -> Result<()> {
        // Keep existing leases on repeated checks. Service inbounds are
        // blocked by Xray until their own fallback probes succeed.
        if self.route.borrow().is_none() {
            self.set_named(Some(route), "", None, service_ports.clone())?;
        }
        Ok(())
    }

    pub fn update_pacing(&self, pacing: Option<ConnectionPacing>) {
        // Keep the existing client channel open when only admission changes.
        self.route.send_if_modified(|current| {
            let Some(slot) = current else { return false };
            if slot.pacing == pacing {
                return false;
            }
            slot.pacing = pacing;
            true
        });
    }

    pub fn set_named(
        &self,
        route: Option<Route>,
        name: &str,
        pacing: Option<ConnectionPacing>,
        service_ports: BTreeMap<u16, SocketAddr>,
    ) -> Result<Option<Retired>> {
        ensure!(
            !self.worker.as_ref().is_some_and(|w| w.is_finished()),
            message!(listeners_stopped)
        );
        let slot = route.map(|route| Slot {
            name: name.into(),
            pacing,
            service_ports,
            route,
            clients: watch::channel(()).0,
        });
        Ok(self.route.send_replace(slot).map(|slot| Retired {
            clients: slot.clients,
            runtime: self.runtime.clone(),
        }))
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.worker.take()
            && !matches!(worker.join(), Ok(Ok(())))
        {
            eprintln!("{}", message!(listeners_failed));
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/relay.rs"]
mod tests;
