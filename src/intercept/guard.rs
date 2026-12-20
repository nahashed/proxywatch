use super::{
    Checks, FirewallIssue, Intercept, PORTS, Reason, Scope, Status, firewall, probe, xray,
};
use crate::{
    runtime_text::message,
    single::Single,
    storage::{Event, Paths, Settings, State},
};
use anyhow::{Context, Result};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    sync::{
        Arc,
        mpsc::{self, Receiver, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::{
    runtime::Builder,
    sync::{Notify, watch},
};

#[derive(Default, Clone)]
struct Target {
    pid: u32,
    proxy: Option<probe::Endpoint>,
}

pub struct Guard {
    target: watch::Sender<Target>,
    shutdown: Arc<Notify>,
    changes: Receiver<(Status, Option<Checks>, Option<FirewallIssue>)>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}

pub(crate) fn memory_ok(min_mib: Option<u64>, reserve_kib: u64) -> bool {
    fs::read_to_string("/proc/meminfo").is_ok_and(|info| has_headroom(&info, min_mib, reserve_kib))
}

fn has_headroom(info: &str, min_mib: Option<u64>, reserve_kib: u64) -> bool {
    let kib = |name: &str| {
        info.lines()
            .find_map(|line| line.strip_prefix(name))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    };
    let Some(available) = kib("MemAvailable:").and_then(|n| n.checked_sub(reserve_kib)) else {
        return false;
    };
    match min_mib {
        Some(min) => available / 1024 >= min,
        None => kib("MemTotal:")
            .is_some_and(|total| total > 0 && available >= total.saturating_mul(15).div_ceil(100)),
    }
}

fn alive(pid: u32) -> bool {
    pid != 0
        && fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
            s.rsplit_once(") ")
                .is_some_and(|(_, s)| !s.starts_with(['Z', 'X', 'T', 't']))
        })
}

// A live child can still lose a listener. Inspect kernel socket tables
// without opening a probe connection that would count as client traffic.
fn listeners(config: &Intercept) -> bool {
    let ipv6 = config.uses_ipv6();
    let dns6 = config.sources.is_empty() || config.sources.iter().any(|s| s.contains(':'));
    ["tcp", "tcp6", "udp", "udp6"].iter().all(|table| {
        if table.ends_with('6') && !ipv6 {
            return true;
        }
        let tcp = table.starts_with("tcp");
        let mut data = !tcp && !config.udp;
        let mut dns = config.scope != Scope::Selected || (table.ends_with('6') && !dns6);
        if data && dns {
            return true;
        }
        let Ok(file) = fs::File::open(format!("/proc/net/{table}")) else {
            return false;
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            let mut fields = line.split_ascii_whitespace();
            let Some((_, port)) = fields.nth(1).and_then(|s| s.split_once(':')) else {
                continue;
            };
            if fields.nth(1) != Some(if tcp { "0A" } else { "07" }) {
                continue;
            }
            let Ok(port) = u16::from_str_radix(port, 16) else {
                continue;
            };
            data |= port == PORTS[usize::from(!tcp)];
            dns |= port == PORTS[2];
            if data && dns {
                return true;
            }
        }
        false
    })
}

fn networks(settings: &Settings) -> Result<Vec<String>> {
    let mut entries = Vec::new();
    let mut geo = None;
    for rule in xray::rules(settings) {
        if crate::routing::valid_network(rule) {
            entries.push(rule.to_owned());
        } else if rule.starts_with("geoip:") {
            if geo.is_none() {
                let directory = settings
                    .geo_dir
                    .as_deref()
                    .context(message!(intercept_config))?;
                geo = Some(crate::geo::GeoFile::open(
                    &Path::new(directory).join("geoip.dat"),
                )?);
            }
            let file = geo.as_ref().context(message!(intercept_config))?;
            for item in file.members(rule)? {
                entries.push(item?);
            }
        }
    }
    entries.sort_unstable();
    entries.dedup();
    Ok(entries)
}

impl Guard {
    pub fn start(
        paths: &Paths,
        settings: &Settings,
        wake: SyncSender<()>,
        shutdown: Arc<Notify>,
        report: impl Fn(Status, Option<Checks>) + Send + 'static,
    ) -> Result<Option<Self>> {
        let dir = firewall::reset(paths.directory(), settings.intercept.is_some())
            .map_err(|_| anyhow::anyhow!(message!(intercept_cleanup)))?;
        let Some(config) = settings.intercept.clone() else {
            return Ok(None);
        };
        firewall::require_free(&config).map_err(|_| anyhow::anyhow!(message!(intercept_busy)))?;
        let nets = if config.scope == Scope::Selected {
            networks(settings)?
        } else {
            vec![]
        };
        let (target, mut current) = watch::channel(Target::default());
        let relay = super::dns_relay::Relay::start(&config)?;
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let (tx, changes) = mpsc::channel();
        let stop = Arc::clone(&shutdown);
        let worker = thread::Builder::new()
            .name("intercept".into())
            .spawn(move || runtime.block_on(async move {
                let mut status = Status::Disabled;
                let mut health = Health::default();
                let mut checks = None;
                let mut endpoint = current.borrow_and_update().clone();
                loop {
                    // Cancel an in-flight probe as well as the idle wait. The relay stays
                    // alive until cleanup has detached both DNS redirects.
                    let next = tokio::select! {
                        biased;
                        _ = stop.notified() => break,
                        next = health.check(&dir, &config, &nets, &endpoint, &current, status) => next,
                    };
                    // Sample counters with the probe. LAN traffic alone should not
                    // wake the monitor or cause more database writes.
                    if let Some(checks) = health.checks.as_mut()
                        && (checks.relay.is_none() || next != status)
                    {
                        checks.relay = relay.as_ref().map(|r| r.snapshot());
                    }
                    report(next, health.checks);
                    let mut notify = next != status || checks != health.checks;
                    if next == Status::Active {
                        for issue in health.repaired.drain(..) {
                            tx.send((next, health.checks, Some(issue))).ok();
                            notify = true;
                        }
                    } else {
                        health.repaired.clear();
                        health.installed = None;
                    }
                    if notify {
                        status = next;
                        checks = health.checks;
                        if tx.send((next, checks, health.failure.take())).is_err() {
                            break;
                        }
                        let _ = wake.try_send(());
                    }
                    tokio::select! {
                        biased;
                        _ = stop.notified() => break,
                        result = current.changed() => {
                            if result.is_err() {
                                break;
                            }
                            health = Health {
                                installed: health.installed.take(),
                                ..Health::default()
                            };
                            endpoint = current.borrow_and_update().clone();
                        }
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
                firewall::cleanup(&dir)?;
                report(Status::Disabled, None);
                Ok(())
            }))?;
        Ok(Some(Self {
            target,
            shutdown,
            changes,
            worker: Some(worker),
        }))
    }

    pub fn update(&self, single: Option<&Single>, state: &mut State, at: u64) -> bool {
        let pid = single.map_or(0, Single::pid);
        self.target.send_if_modified(|target| {
            if target.pid == pid {
                return false;
            }
            target.pid = pid;
            target.proxy = single.and_then(|s| s.gateway.clone());
            true
        });
        let mut changed = false;
        for (status, checks, firewall) in self.changes.try_iter() {
            // Refresh the in-memory API on every probe, checkpoint only on transitions.
            state.intercept_checks = checks;
            if status == state.intercept && firewall.is_none() {
                continue;
            }
            state.intercept = status;
            state.history.push(Event {
                intercept_checks: checks,
                firewall,
                at,
                started_at: state.started_at,
                kind: match status {
                    Status::Active if firewall.is_some() => "intercept.repaired",
                    Status::Active => "intercept.active",
                    Status::Suspended {
                        reason: Reason::Memory,
                    } => "intercept.memory",
                    Status::Suspended {
                        reason: Reason::Firewall,
                    } => "intercept.firewall",
                    Status::Suspended {
                        reason: Reason::TproxyUnavailable,
                    } => "intercept.tproxy_unavailable",
                    Status::Suspended {
                        reason: Reason::Dns,
                    } => "intercept.dns",
                    Status::Suspended {
                        reason: Reason::Request,
                    } => "intercept.request",
                    _ => "intercept.xray",
                }
                .to_owned(),
                ..Event::default()
            });
            changed = true;
        }
        changed
    }

    fn stop(&mut self) -> Result<()> {
        if let Some(worker) = self.worker.take() {
            self.shutdown.notify_one();
            worker
                .join()
                .ok()
                .and_then(Result::ok)
                .context(message!(intercept_cleanup))?;
        }
        Ok(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if self.stop().is_err() {
            eprintln!("{}", message!(intercept_cleanup));
        }
    }
}

#[derive(Default)]
struct Health {
    module: super::tproxy::Loader,
    firewall: Option<Instant>,
    installed: Option<firewall::Installed>,
    repaired: Vec<FirewallIssue>,
    failure: Option<FirewallIssue>,
    probe: Option<Instant>,
    recovering: bool,
    checks: Option<Checks>,
}

impl Health {
    fn reconcile(&mut self, dir: &Path, all: bool) -> Result<(), Status> {
        let Some(installed) = self.installed.as_ref() else {
            return Err(self.suspend(dir, Reason::Firewall));
        };
        match installed.reconcile(dir, all) {
            Ok(issues) => {
                self.repaired.extend(issues);
                Ok(())
            }
            Err(issue) => {
                self.failure = Some(issue);
                self.probe = None;
                Err(self.suspend(dir, Reason::Firewall))
            }
        }
    }

    async fn check(
        &mut self,
        dir: &Path,
        cfg: &Intercept,
        nets: &[String],
        target: &Target,
        current: &watch::Receiver<Target>,
        status: Status,
    ) -> Status {
        // PID and memory checks remain independent of Xray request latency.
        let verify = self
            .firewall
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(10));
        if !alive(target.pid) || (verify && !listeners(cfg)) {
            self.probe = None;
            return self.suspend(dir, Reason::Xray);
        }
        if !memory_ok(cfg.min_available_mib, 0) {
            self.probe = None;
            return self.suspend(dir, Reason::Memory);
        }
        let Some(proxy) = &target.proxy else {
            return self.suspend(dir, Reason::Xray);
        };
        if status == Status::Active {
            if let Err(suspended) = self.reconcile(dir, verify) {
                return suspended;
            }
            if verify {
                self.firewall = Some(Instant::now());
            }
        }
        if self
            .probe
            .is_none_or(|at| at.elapsed() >= Duration::from_millis(cfg.probe.interval_ms))
        {
            self.probe = Some(Instant::now());
            if status != Status::Active && !self.module.ready() {
                return self.suspend(dir, Reason::TproxyUnavailable);
            }
            let checks = probe::check(cfg, proxy, self.checks).await;
            self.checks = Some(checks);
            if let Some(reason) = checks.failure() {
                self.recovering = true;
                return self.suspend(dir, reason);
            }
            // Require a second clean round after any failed active probe.
            if std::mem::take(&mut self.recovering) {
                if firewall::cleanup(dir).is_err() {
                    return self.suspend(dir, Reason::Firewall);
                }
                return status;
            }
            if current.has_changed().unwrap_or(true) || !alive(target.pid) {
                return self.suspend(dir, Reason::Xray);
            }
        } else if status != Status::Active {
            return status;
        }
        if status == Status::Active {
            return status;
        }
        if let Ok(installed) = firewall::install(cfg, nets, PORTS, dir) {
            self.installed = Some(installed);
            self.firewall = Some(Instant::now());
            Status::Active
        } else {
            self.probe = None;
            self.suspend(dir, Reason::Firewall)
        }
    }

    fn suspend(&mut self, dir: &Path, reason: Reason) -> Status {
        if let Err(error) = firewall::cleanup(dir) {
            if let Some(issue) = firewall::cleanup_issue(&error, reason) {
                self.failure.get_or_insert(issue).cleanup_failure = issue.cleanup_failure;
            }
            return Status::Suspended {
                reason: Reason::Firewall,
            };
        }
        Status::Suspended { reason }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/intercept_guard.rs"]
mod tests;
