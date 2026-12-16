use std::{
    env,
    os::unix::net::{SocketAddr, UnixDatagram},
    path::Path,
    time::{Duration, Instant},
};

fn address() -> Option<SocketAddr> {
    let value = env::var_os("NOTIFY_SOCKET")?;
    #[cfg(target_os = "linux")]
    {
        use std::os::{linux::net::SocketAddrExt, unix::ffi::OsStrExt};
        if let Some(name) = value.as_bytes().strip_prefix(b"@") {
            return SocketAddr::from_abstract_name(name).ok();
        }
    }
    let path = Path::new(&value);
    if !path.is_absolute() {
        return None;
    }
    SocketAddr::from_pathname(path).ok()
}

fn interval() -> Option<Duration> {
    if let Some(pid) = env::var_os("WATCHDOG_PID")
        && pid.to_str()?.parse::<u32>().ok()? != std::process::id()
    {
        return None;
    }
    let micros = env::var("WATCHDOG_USEC").ok()?.parse::<u64>().ok()?;
    // Leave room for a long synchronous probe after the most recent heartbeat.
    (micros > 0).then(|| (Duration::from_micros(micros) / 2).min(Duration::from_secs(30)))
}

pub(super) struct Notifier {
    endpoint: Option<(UnixDatagram, SocketAddr)>,
    watchdog: Option<(Instant, Duration)>,
}

impl Notifier {
    // Listeners and the initial snapshot are ready. Upstream availability is
    // reported by status --check and must never cause a service restart.
    pub fn ready() -> Self {
        let endpoint = address().and_then(|addr| {
            let socket = UnixDatagram::unbound().ok()?;
            socket.set_nonblocking(true).ok()?;
            Some((socket, addr))
        });
        let watchdog = endpoint
            .as_ref()
            .and_then(|_| interval())
            .map(|period| (Instant::now(), period));
        let notifier = Self { endpoint, watchdog };
        notifier.send(b"READY=1");
        notifier
    }

    fn send(&self, data: &[u8]) {
        if let Some((socket, addr)) = &self.endpoint {
            let _ = socket.send_to_addr(data, addr);
        }
    }

    // Only the monitor thread reaches these checkpoints. A blocked monitor
    // must miss its watchdog deadline even if worker threads are still alive.
    pub fn progress(&mut self) {
        if let Some((last, period)) = &mut self.watchdog
            && last.elapsed() >= *period
        {
            *last = Instant::now();
            self.send(b"WATCHDOG=1");
        }
    }

    pub fn max_sleep(&self) -> Duration {
        let limit = Duration::from_secs(1);
        self.watchdog.map_or(limit, |(last, period)| {
            limit.min(period.saturating_sub(last.elapsed()))
        })
    }

    pub fn stopping(&self) {
        self.send(b"STOPPING=1");
    }
}
