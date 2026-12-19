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
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
    time::{Duration, Instant},
};
use tokio::{runtime::Builder, sync::watch};

#[derive(Default, Clone)]
struct Target {
    pid: u32,
    proxy: Option<probe::Endpoint>,
}

pub struct Guard {
    target: watch::Sender<Target>,
    changes: Receiver<(Status, Option<Checks>, Option<FirewallIssue>)>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}

fn memory_ok(min: Option<u64>) -> bool {
    let Some(min) = min else { return true };
    fs::read_to_string("/proc/meminfo").is_ok_and(|s| {
        s.lines()
            .find_map(|line| {
                line.strip_prefix("MemAvailable:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
            .is_some_and(|kib| kib / 1024 >= min)
    })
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
    let ipv6 = super::ipv6();
    ["tcp", "tcp6", "udp", "udp6"].iter().all(|table| {
        if table.ends_with('6') && !ipv6 {
            return true;
        }
        let tcp = table.starts_with("tcp");
        let mut data = !tcp && !config.udp;
        let mut dns = config.scope != Scope::Selected;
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
    pub fn start(paths: &Paths, settings: &Settings, wake: SyncSender<()>) -> Result<Option<Self>> {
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
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let (tx, changes) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("intercept".into())
            .spawn(move || {
                let mut status = Status::Disabled;
                let mut health = Health::default();
                let mut checks = None;
                let mut endpoint = Target::default();
                loop {
                    if current.has_changed().unwrap_or(true) {
                        health = Health {
                            installed: health.installed.take(),
                            ..Health::default()
                        };
                        endpoint = current.borrow_and_update().clone();
                    }
                    if endpoint.pid == u32::MAX {
                        break;
                    }
                    let next = runtime
                        .block_on(health.check(&dir, &config, &nets, &endpoint, &current, status));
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
                    thread::park_timeout(Duration::from_secs(1));
                }
                firewall::cleanup(&dir)
            })?;
        Ok(Some(Self {
            target,
            changes,
            worker: Some(worker),
        }))
    }

    pub fn update(&self, single: Option<&Single>, state: &mut State, at: u64) -> bool {
        let pid = single.map_or(0, Single::pid);
        if self.target.send_if_modified(|target| {
            if target.pid == pid {
                return false;
            }
            target.pid = pid;
            target.proxy = single.and_then(|s| s.gateway.clone());
            true
        }) && let Some(worker) = &self.worker
        {
            worker.thread().unpark();
        }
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
            self.target.send_replace(Target {
                pid: u32::MAX,
                proxy: None,
            });
            worker.thread().unpark();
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
    fn reconcile(&mut self, dir: &Path, all: bool) -> Result<bool, Status> {
        let Some(installed) = self.installed.as_ref() else {
            return Err(suspend(dir, Reason::Firewall));
        };
        match installed.reconcile(dir, all) {
            Ok(issues) => {
                let changed = !issues.is_empty();
                self.repaired.extend(issues);
                Ok(changed)
            }
            Err(issue) => {
                self.failure = Some(issue);
                self.probe = None;
                Err(suspend(dir, Reason::Firewall))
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
            return suspend(dir, Reason::Xray);
        }
        if !memory_ok(cfg.min_available_mib) {
            self.probe = None;
            return suspend(dir, Reason::Memory);
        }
        let Some(proxy) = &target.proxy else {
            return suspend(dir, Reason::Xray);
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
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(3))
        {
            self.probe = Some(Instant::now());
            if status != Status::Active && !self.module.ready() {
                return suspend(dir, Reason::TproxyUnavailable);
            }
            if cfg.scope == Scope::Selected
                && status != Status::Active
                && firewall::prepare_probe(dir).is_err()
            {
                return suspend(dir, Reason::Firewall);
            }
            let mut checks = probe::check(cfg.scope, proxy, self.checks).await;
            // A table rewrite can remove the loopback probe between ticks.
            // Only retry when a missing firewall rule was actually restored.
            if status == Status::Active && checks.failure() == Some(Reason::Dns) {
                match self.reconcile(dir, true) {
                    Ok(true) => checks = probe::check(cfg.scope, proxy, self.checks).await,
                    Ok(false) => (),
                    Err(suspended) => {
                        self.checks = Some(checks);
                        return suspended;
                    }
                }
            }
            self.checks = Some(checks);
            if let Some(reason) = checks.failure() {
                self.recovering = true;
                return suspend(dir, reason);
            }
            // Require a second clean round after any failed active probe.
            if std::mem::take(&mut self.recovering) {
                if firewall::suspend(dir, true).is_err() {
                    return suspend(dir, Reason::Firewall);
                }
                return status;
            }
            if current.has_changed().unwrap_or(true) || !alive(target.pid) {
                return suspend(dir, Reason::Xray);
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
            suspend(dir, Reason::Firewall)
        }
    }
}

fn suspend(dir: &Path, reason: Reason) -> Status {
    // Keep the owner token across a failed probe to avoid rewriting flash.
    if firewall::suspend(dir, matches!(reason, Reason::Dns | Reason::Request)).is_err() {
        return Status::Suspended {
            reason: Reason::Firewall,
        };
    }
    Status::Suspended { reason }
}
