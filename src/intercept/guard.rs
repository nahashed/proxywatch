use super::{
    Checks, FirewallIssue, Intercept, PORTS, ProbeOptions, Reason, Resources, Scope, Status,
    firewall, probe, resources, tproxy, window, xray,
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
    path::{Path, PathBuf},
    sync::{
        Arc,
        mpsc::{self, Receiver, SyncSender},
    },
    thread,
    time::Duration,
};
use tokio::{
    runtime::Builder,
    sync::{Notify, watch},
    time::Instant,
};

// The longest rest between two reviews. A round in progress adds to it.
const TICK: Duration = Duration::from_secs(1);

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
            .spawn(move || {
                runtime.block_on(async move {
                    let mut status = Status::Disabled;
                    let mut health = Health::new(
                        System {
                            dir: dir.clone(),
                            nets,
                            module: tproxy::Loader::default(),
                            installed: None,
                            config: config.clone(),
                        },
                        config.probe,
                    );
                    let mut checks = None;
                    let mut endpoint = current.borrow_and_update().clone();
                    loop {
                        // Cancel an in-flight probe as well as the idle wait. The relay stays
                        // alive until cleanup has detached both DNS redirects.
                        let next = tokio::select! {
                            biased;
                            _ = stop.notified() => break,
                            next = health.check(&endpoint, &current, status) => next,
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
                            health.host.forget();
                        }
                        if notify {
                            status = next;
                            checks = health.checks;
                            if tx.send((next, checks, health.failure.take())).is_err() {
                                break;
                            }
                            let _ = wake.try_send(());
                        }
                        let rest = health.rest();
                        tokio::select! {
                            biased;
                            _ = stop.notified() => break,
                            result = current.changed() => {
                                if result.is_err() {
                                    break;
                                }
                                health.retarget();
                                endpoint = current.borrow_and_update().clone();
                            }
                            _ = tokio::time::sleep(rest) => {}
                        }
                    }
                    firewall::cleanup(&dir)?;
                    report(Status::Disabled, None);
                    Ok(())
                })
            })?;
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

// Everything the guard asks of the host. Tests replace it to drive the
// same decisions on a paused clock, without a firewall or a real Xray.
trait Host {
    fn alive(&self, pid: u32) -> bool;
    fn listening(&self) -> bool;
    fn memory_ok(&self) -> bool;
    fn tproxy_ready(&mut self) -> bool;
    fn install(&mut self) -> bool;
    /// `Err(None)` means there is no installation to compare against.
    fn reconcile(&mut self, all: bool) -> Result<Vec<FirewallIssue>, Option<FirewallIssue>>;
    fn detach(&mut self, trigger: Reason) -> Result<(), Option<FirewallIssue>>;
    fn forget(&mut self);
    fn retarget(&mut self);
    fn resources(&self, pid: u32) -> Resources;
    async fn probe(
        &mut self,
        proxy: &probe::Endpoint,
        previous: Option<Checks>,
        budget: Duration,
    ) -> Checks;
}

struct System {
    dir: PathBuf,
    config: Intercept,
    nets: Vec<String>,
    module: tproxy::Loader,
    installed: Option<firewall::Installed>,
}

impl Host for System {
    fn alive(&self, pid: u32) -> bool {
        alive(pid)
    }

    fn listening(&self) -> bool {
        listeners(&self.config)
    }

    fn memory_ok(&self) -> bool {
        memory_ok(self.config.min_available_mib, 0)
    }

    fn tproxy_ready(&mut self) -> bool {
        self.module.ready()
    }

    fn install(&mut self) -> bool {
        self.installed = firewall::install(&self.config, &self.nets, PORTS, &self.dir).ok();
        self.installed.is_some()
    }

    fn reconcile(&mut self, all: bool) -> Result<Vec<FirewallIssue>, Option<FirewallIssue>> {
        let installed = self.installed.as_ref().ok_or(None)?;
        installed.reconcile(&self.dir, all).map_err(Some)
    }

    fn detach(&mut self, trigger: Reason) -> Result<(), Option<FirewallIssue>> {
        firewall::cleanup(&self.dir).map_err(|error| firewall::cleanup_issue(&error, trigger))
    }

    fn forget(&mut self) {
        self.installed = None;
    }

    fn retarget(&mut self) {
        self.module = tproxy::Loader::default();
    }

    fn resources(&self, pid: u32) -> Resources {
        resources::sample(pid)
    }

    async fn probe(
        &mut self,
        proxy: &probe::Endpoint,
        previous: Option<Checks>,
        budget: Duration,
    ) -> Checks {
        probe::check(&self.config, proxy, previous, budget).await
    }
}

struct Health<H> {
    host: H,
    options: ProbeOptions,
    firewall: Option<Instant>,
    repaired: Vec<FirewallIssue>,
    failure: Option<FirewallIssue>,
    probe: Option<Instant>,
    recovering: bool,
    checks: Option<Checks>,
    recent: window::Recent,
    sampled: Option<(Instant, Resources)>,
}

impl<H: Host> Health<H> {
    fn new(host: H, options: ProbeOptions) -> Self {
        Self {
            host,
            options,
            firewall: None,
            repaired: Vec::new(),
            failure: None,
            probe: None,
            recovering: false,
            checks: None,
            recent: window::Recent::default(),
            sampled: None,
        }
    }

    // A new Xray process starts with clean timers and counters. The
    // installed rules stay as they are until the next round judges them.
    fn retarget(&mut self) {
        self.host.retarget();
        self.firewall = None;
        self.repaired.clear();
        self.failure = None;
        self.probe = None;
        self.recovering = false;
        self.checks = None;
        self.recent = window::Recent::default();
        self.sampled = None;
    }

    // The interval counts from the start of a round. Resting a whole tick
    // after every review would start the next round up to a tick late, so
    // wake when it is due. With no round to wait for, or one already overdue,
    // rest a full tick: a missed round is never made up by a burst.
    fn rest(&self) -> Duration {
        let interval = Duration::from_millis(self.options.interval_ms);
        match self.probe.map(|at| interval.saturating_sub(at.elapsed())) {
            Some(remaining) if !remaining.is_zero() => remaining.min(TICK),
            _ => TICK,
        }
    }

    fn reconcile(&mut self, all: bool) -> Result<(), Status> {
        match self.host.reconcile(all) {
            Ok(issues) => {
                self.repaired.extend(issues);
                Ok(())
            }
            Err(issue) => {
                if issue.is_some() {
                    self.failure = issue;
                    self.probe = None;
                }
                Err(self.suspend(Reason::Firewall))
            }
        }
    }

    async fn round(
        &mut self,
        proxy: &probe::Endpoint,
        pid: u32,
        previous: Option<Checks>,
        budget: Duration,
    ) -> Checks {
        let mut checks = self.host.probe(proxy, previous, budget).await;
        let now = Instant::now();
        let mut sample = self.host.resources(pid);
        if let Some((at, before)) = self.sampled {
            sample = sample.since(before, now.duration_since(at));
        }
        self.sampled = Some((now, sample));
        checks.resources = Some(sample);
        checks.window = Some(self.recent.record(&checks));
        checks
    }

    async fn check(
        &mut self,
        target: &Target,
        current: &watch::Receiver<Target>,
        status: Status,
    ) -> Status {
        // PID and memory come first, whatever a probe would say. They are
        // not rechecked while a round is in progress.
        let verify = self
            .firewall
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(10));
        if !self.host.alive(target.pid) || (verify && !self.host.listening()) {
            self.probe = None;
            return self.suspend(Reason::Xray);
        }
        if !self.host.memory_ok() {
            self.probe = None;
            return self.suspend(Reason::Memory);
        }
        let Some(proxy) = &target.proxy else {
            return self.suspend(Reason::Xray);
        };
        if status == Status::Active {
            if let Err(suspended) = self.reconcile(verify) {
                return suspended;
            }
            if verify {
                self.firewall = Some(Instant::now());
            }
        }
        if self
            .probe
            .is_none_or(|at| at.elapsed() >= Duration::from_millis(self.options.interval_ms))
        {
            self.probe = Some(Instant::now());
            if status != Status::Active && !self.host.tproxy_ready() {
                return self.suspend(Reason::TproxyUnavailable);
            }
            let budget = Duration::from_millis(self.options.budget_ms);
            let mut checks = self.round(proxy, target.pid, self.checks, budget).await;
            // One slow round on a loaded host is not an outage. Removing the
            // rules breaks every open connection to a selected destination, so
            // ask once more before doing it. A stopped or dead process needs no
            // second opinion.
            if status == Status::Active && checks.failure().is_some() && self.options.confirm_ms > 0
            {
                if !self.host.alive(target.pid) {
                    self.checks = Some(checks);
                    self.recovering = true;
                    return self.suspend(Reason::Xray);
                }
                let failed = checks;
                let confirm = Duration::from_millis(self.options.confirm_ms);
                checks = self
                    .round(proxy, target.pid, Some(failed), confirm)
                    .await
                    .overruling(failed);
            }
            self.checks = Some(checks);
            if let Some(reason) = checks.failure() {
                self.recovering = true;
                return self.suspend(reason);
            }
            // Require a second clean round after any confirmed failure.
            if std::mem::take(&mut self.recovering) {
                if self.host.detach(Reason::Firewall).is_err() {
                    return self.suspend(Reason::Firewall);
                }
                return status;
            }
            if current.has_changed().unwrap_or(true) || !self.host.alive(target.pid) {
                return self.suspend(Reason::Xray);
            }
        } else if status != Status::Active {
            return status;
        }
        if status == Status::Active {
            return status;
        }
        if self.host.install() {
            self.firewall = Some(Instant::now());
            Status::Active
        } else {
            self.probe = None;
            self.suspend(Reason::Firewall)
        }
    }

    fn suspend(&mut self, reason: Reason) -> Status {
        if let Err(issue) = self.host.detach(reason) {
            if let Some(issue) = issue {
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
