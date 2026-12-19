use crate::runtime_text::message;
use crate::{
    config::listener_config,
    relay::Route,
    storage::{ProxyAuth, Settings},
    subscription::Node,
};
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Proxy, Url, blocking::Client, redirect::Policy};
use std::{
    io::{Seek, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

// Only the handover wizard needs a temporary listener before it can free
// the existing ports. Runtime checks always use the shared Xray process.
pub(crate) struct HandoverProbe {
    child: Child,
    pub route: Route,
    client: Client,
}

pub(crate) fn authenticated_proxy(url: &str, auth: Option<&ProxyAuth>) -> Result<Proxy> {
    let proxy = Proxy::all(url)?;
    Ok(match auth {
        // reqwest stores both HTTP and SOCKS credentials in URL userinfo. A literal
        // percent must survive the proxy matcher's percent-decoding step.
        Some(auth) => proxy.basic_auth(
            &auth.username.replace('%', "%25"),
            &auth.password.replace('%', "%25"),
        ),
        None => proxy,
    })
}

// A listener inherited by a concurrent fork can survive until exec, even with
// CLOEXEC. Reserve the address without listening so readiness probes cannot
// connect to our own reservation before Xray has opened its inbound.
pub(crate) fn reserve_port() -> Result<(socket2::Socket, SocketAddr)> {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    let address = socket
        .local_addr()?
        .as_socket()
        .context(message!(prepare_xray))?;
    Ok((socket, address))
}

pub(crate) fn xray_command(binary: &str) -> Command {
    let mut command = Command::new(binary);
    if crate::ENTWARE {
        command.env("TMPDIR", crate::storage::temporary_directory());
        if std::env::var_os("GOMEMLIMIT").is_none() {
            command.env("GOMEMLIMIT", "48MiB");
        }
    }
    command
        .env_remove("XRAY_LOCATION_CONFDIR")
        .env_remove("xray.location.confdir");
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use nix::libc;
        use std::{io, os::unix::process::CommandExt};
        // Both the monitor and the handover wizard spawn from their long-lived
        // controlling thread. Linux ties this signal to the spawning thread.
        let parent = std::process::id();
        // SAFETY: only direct syscalls and allocation-free errors between fork and exec.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGKILL as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                // A parent that exited between fork and prctl sent no signal.
                if libc::getppid() as u32 != parent {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                // Transparent UDP and QUIC can hold many sockets. Use the
                // service's full allowance only in the child, before Go starts.
                let mut limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if limit.rlim_cur < limit.rlim_max {
                    limit.rlim_cur = limit.rlim_max;
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
    }
    command
}

impl HandoverProbe {
    pub fn start(settings: &Settings, node: &Node) -> Result<Self> {
        crate::subscription::device::authorize(settings, node)?;
        crate::subscription::device::require_core(settings, None)?;
        let timeout = Duration::from_secs(settings.timeout_seconds);
        let reserve = |_| reserve_port();
        let http_listener = settings
            .http_port
            .map(reserve)
            .transpose()
            .context(message!(reserve_http))?;
        let socks_listener = settings
            .socks_port
            .map(reserve)
            .transpose()
            .context(message!(reserve_socks))?;
        let mixed_listener = settings
            .mixed_port
            .map(reserve)
            .transpose()
            .context(message!(reserve_mixed))?;
        let http = http_listener.as_ref().map(|(_, address)| *address);
        let socks = socks_listener.as_ref().map(|(_, address)| *address);
        let mixed = mixed_listener.as_ref().map(|(_, address)| *address);
        let endpoints = [http, socks, mixed];
        let mut config = listener_config(
            node,
            endpoints.map(|endpoint| endpoint.map(|addr| addr.port())),
            settings.proxy_auth.as_ref(),
            settings.udp,
        )?;
        if settings.node_bypass.contains_key(&node.name) {
            let dialer = crate::single::fragment::dialer(node, "fragment")?;
            config["outbounds"][0]["streamSettings"]["sockopt"] =
                serde_json::json!({"dialerProxy":"fragment"});
            config["outbounds"].as_array_mut().unwrap().push(dialer);
        }
        crate::profile::adapt_udp_hop(&mut config, &settings.xray_binary);
        let proxy = match (http.or(mixed), socks) {
            (Some(addr), _) => format!("http://{addr}"),
            (None, Some(addr)) => format!("socks5h://{addr}"),
            (None, None) => bail!(message!(no_listeners)),
        };
        let mut input = tempfile::tempfile_in(crate::storage::temporary_directory())
            .context(message!(prepare_xray))?;
        serde_json::to_writer(&mut input, &config)?;
        input.flush()?;
        input.rewind()?;
        let client = Client::builder()
            .no_proxy()
            .proxy(authenticated_proxy(&proxy, settings.proxy_auth.as_ref())?)
            .redirect(Policy::none())
            .user_agent("Proxywatch/0.1")
            .build()
            .context(message!(create_probe))?;
        drop(http_listener);
        drop(socks_listener);
        drop(mixed_listener);
        let child = xray_command(&settings.xray_binary)
            .args(["run", "-format", "json", "-config", "stdin:"])
            .stdin(Stdio::from(input))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context(message!(start_xray))?;
        let mut engine = Self {
            child,
            route: Route { http, socks, mixed },
            client,
        };
        let start = Instant::now();
        loop {
            ensure!(engine.child.try_wait()?.is_none(), message!(xray_exited));
            if endpoints.iter().flatten().all(|address| {
                TcpStream::connect_timeout(address, Duration::from_millis(50)).is_ok()
            }) {
                return Ok(engine);
            }
            ensure!(start.elapsed() < timeout, message!(xray_timeout));
            thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn probe(&self, address: &str, timeout: Duration) -> Result<()> {
        probe(&self.client, address, timeout)
    }
}

pub fn probe(client: &Client, address: &str, timeout: Duration) -> Result<()> {
    let url = Url::parse(address).map_err(|_| anyhow::anyhow!(message!(invalid_probe_url)))?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none(),
        message!(probe_url_credentials)
    );
    let response = client.get(url).timeout(timeout).send().map_err(|error| {
        if error.is_timeout() {
            anyhow::anyhow!(message!(probe_timeout))
        } else {
            anyhow::anyhow!(message!(probe_failed))
        }
    })?;
    let status = response.status();
    if status.is_success() || status.is_redirection() {
        Ok(())
    } else {
        bail!(message!(probe_status, status.as_u16()))
    }
}

impl Drop for HandoverProbe {
    fn drop(&mut self) {
        if self.child.kill().is_err() && !matches!(self.child.try_wait(), Ok(Some(_))) {
            eprintln!("{}", message!(stop_xray));
        }
        if self.child.wait().is_err() {
            eprintln!("{}", message!(wait_xray));
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/unit/engine.rs"]
mod tests;
