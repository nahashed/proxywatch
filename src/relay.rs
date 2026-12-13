use crate::runtime_text::message;
use anyhow::{Context, Result, ensure};
use std::{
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

#[derive(Clone, Copy)]
pub struct Route {
    pub http: Option<SocketAddr>,
    pub socks: Option<SocketAddr>,
    pub mixed: Option<SocketAddr>,
}

#[derive(Clone, Copy)]
enum Protocol {
    Http,
    Socks,
    Mixed,
}

struct Slot {
    route: Route,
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
    route: watch::Sender<Option<Slot>>,
    runtime: Handle,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<io::Result<()>>>,
}

async fn serve(
    listener: TcpListener,
    protocol: Protocol,
    route: watch::Receiver<Option<Slot>>,
) -> io::Result<()> {
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (mut client, _) = accepted?;
                // Subscribe under the route lock so a swap cannot miss this connection.
                let selected = route.borrow().as_ref().and_then(|slot| {
                    let endpoint = match protocol {
                        Protocol::Http => slot.route.http,
                        Protocol::Socks => slot.route.socks,
                        Protocol::Mixed => slot.route.mixed,
                    }?;
                    Some((endpoint, slot.clients.subscribe()))
                });
                if let Some((endpoint, mut lease)) = selected {
                    clients.spawn(async move {
                        tokio::select! {
                            biased;
                            _ = lease.changed() => Ok(()),
                            result = async {
                                let mut upstream = TcpStream::connect(endpoint).await?;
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

impl Relay {
    pub fn open(
        address: IpAddr,
        http: Option<u16>,
        socks: Option<u16>,
        mixed: Option<u16>,
    ) -> Result<Self> {
        let mut listeners = Vec::new();
        for (port, protocol) in [
            (http, Protocol::Http),
            (socks, Protocol::Socks),
            (mixed, Protocol::Mixed),
        ] {
            if let Some(port) = port {
                let listener = TcpListener::bind((address, port))
                    .with_context(|| message!(port_unavailable, port))?;
                listener.set_nonblocking(true)?;
                listeners.push((listener, protocol));
            }
        }
        Self::start(listeners)
    }

    fn start(listeners: Vec<(TcpListener, Protocol)>) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let handle = runtime.handle().clone();
        let (route, changes) = watch::channel(None);
        let (stop, stopped) = oneshot::channel();
        let worker = thread::Builder::new().name("proxywatch-relay".into()).spawn(move || runtime.block_on(async move {
            let mut servers = JoinSet::new();
            for (listener, protocol) in listeners {
                servers.spawn(serve(listener,protocol,changes.clone()));
            }
            tokio::select! {
                _ = stopped => Ok(()),
                ended = servers.join_next() => ended.ok_or_else(|| io::Error::other(message!(no_listeners)))?.map_err(io::Error::other)?,
            }
        }))?;
        Ok(Self {
            route,
            runtime: handle,
            stop: Some(stop),
            worker: Some(worker),
        })
    }

    pub fn set(&self, route: Option<Route>) -> Result<Option<Retired>> {
        ensure!(
            !self.worker.as_ref().is_some_and(|w| w.is_finished()),
            message!(listeners_stopped)
        );
        let slot = route.map(|route| Slot {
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
