use super::{Event, Node, Session, Settings, State, now};
use crate::{
    engine,
    routing::Service,
    single::Single,
    storage::{ServiceReason, ServiceState},
};
use anyhow::Result;
use reqwest::{blocking::Client, redirect::Policy};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const PARALLELISM: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Node(usize),
    Direct,
    DirectBypass,
}

#[derive(Default)]
struct Scan {
    preferred: Option<usize>,
    candidates: VecDeque<usize>,
    reserves: VecDeque<usize>,
    fallbacks: VecDeque<Target>,
    pending: usize,
    best: Option<(Duration, usize)>,
    fallback: Option<Target>,
    retry_on_failure: bool,
    node_failed: bool,
    direct_failed: bool,
    bypass_failed: bool,
}

impl Scan {
    fn new(
        service: &Service,
        previous: Option<&ServiceState>,
        nodes: &[Node],
        settings: &Settings,
        active: Option<&Node>,
        shared: bool,
    ) -> Self {
        let mut scan = Self::default();
        let index = |name: &str| {
            nodes
                .iter()
                .position(|n| n.name == name && settings.allows_service_node(service, name))
        };
        if service.own_route {
            scan.preferred = previous
                .and_then(|s| s.preferred.as_deref())
                .and_then(index);
        }
        let Some(current) = active
            .filter(|n| settings.allows_node(&n.name))
            .and_then(|n| nodes.iter().position(|node| node == n))
        else {
            return scan;
        };
        if !service.own_route {
            scan.candidates.push_back(current);
            return scan;
        }
        if !shared {
            return scan;
        }
        // These permissions are independent. Probe each fallback only after the previous
        // candidate has failed, never in parallel with a tunnel or another fallback.
        if service.allow_direct {
            scan.fallbacks.push_back(Target::Direct);
        }
        if let Some(name) = &service.fixed_node {
            // A pin permits only its own node and an explicit plain direct fallback.
            scan.preferred = index(name);
            scan.candidates.extend(scan.preferred);
            return scan;
        }
        if service.allow_direct_bypass && settings.direct_bypass.is_some() {
            scan.fallbacks.push_back(Target::DirectBypass);
        }
        // Warm checks need only the preferred node and, during failover, the active reserve.
        // A cold scan measures the entire permitted inventory before fixing the priority.
        if let Some(preferred) = scan.preferred {
            scan.candidates.push_back(preferred);
            if let Some(current) = previous.and_then(|s| s.active.as_deref()).and_then(index)
                && current != preferred
            {
                scan.candidates.push_back(current);
            }
        }
        for (i, node) in nodes.iter().enumerate() {
            if settings.allows_service_node(service, &node.name) && !scan.candidates.contains(&i) {
                scan.reserves.push_back(i);
            }
        }

        if scan.reserves.is_empty() && scan.candidates.is_empty() {
            scan.fallbacks.clear();
        }
        scan.advance();
        scan
    }

    fn outage(
        service: &Service,
        previous: Option<&ServiceState>,
        nodes: &[Node],
        settings: &Settings,
    ) -> Self {
        let mut scan = Self::new(service, previous, nodes, settings, None, false);
        // The main route has already confirmed a working uplink and no usable nodes.
        // Preserve the preferred node for recovery, but never retry it via a stale session.
        if service.own_route
            && service.allow_direct
            && (service.fixed_node.is_some()
                || nodes
                    .iter()
                    .any(|node| settings.allows_service_node(service, &node.name)))
        {
            scan.fallbacks.push_back(Target::Direct);
        }
        scan
    }

    fn advance(&mut self) {
        if self.pending == 0 && self.candidates.is_empty() && self.best.is_none() {
            std::mem::swap(&mut self.candidates, &mut self.reserves);
        }
    }

    fn finished(&self) -> bool {
        self.pending == 0
            && self.candidates.is_empty()
            && (self.best.is_some()
                || self.fallback.is_some()
                || self.reserves.is_empty() && self.fallbacks.is_empty())
    }

    fn take(&mut self) -> Option<Target> {
        let target = if let Some(i) = self.candidates.pop_front() {
            Target::Node(i)
        } else if self.pending == 0
            && self.best.is_none()
            && self.reserves.is_empty()
            && self.fallback.is_none()
        {
            self.fallbacks.pop_front()?
        } else {
            return None;
        };
        self.pending += 1;
        Some(target)
    }

    fn complete(&mut self, target: Target, elapsed: Option<Duration>) {
        self.pending -= 1;
        if let Some(duration) = elapsed {
            match target {
                Target::Node(i) => {
                    let rank = |(latency, index)| (Some(index) != self.preferred, latency, index);
                    if self
                        .best
                        .is_none_or(|best| rank((duration, i)) < rank(best))
                    {
                        self.best = Some((duration, i));
                    }
                }
                Target::Direct | Target::DirectBypass => self.fallback = Some(target),
            }
        } else {
            match target {
                Target::Node(_) => self.node_failed = true,
                Target::Direct => self.direct_failed = true,
                Target::DirectBypass => self.bypass_failed = true,
            }
        }
        self.advance();
    }

    // Record the cause while the probe results are fresh. Delivery can happen
    // after a restart, when both the route and the language may have changed.
    fn reason(&self, status: &ServiceState, state: &State, had_node: bool) -> ServiceReason {
        if status.active.is_some()
            && (status.active == status.preferred || !had_node || !self.node_failed)
        {
            ServiceReason::NodeRecovered
        } else if (self.direct_failed || self.bypass_failed) && !status.available {
            ServiceReason::DirectCheckFailed
        } else if state.main_direct
            || (!state.nodes.is_empty()
                && state
                    .nodes
                    .values()
                    .all(|node| node.available == Some(false)))
        {
            ServiceReason::AllNodesDown
        } else if had_node && self.node_failed {
            ServiceReason::NodeCheckFailed
        } else if status.direct || status.direct_bypass {
            ServiceReason::DirectAvailable
        } else {
            ServiceReason::NoRoute
        }
    }

    fn result(&self, nodes: &[Node], own_route: bool, at: u64) -> ServiceState {
        let name = |i: usize| nodes[i].name.clone();
        let selected = self.best.map(|(_, i)| i);
        ServiceState {
            active: selected.map(name),
            // A failed plain probe still leaves an explicitly permitted route.
            // Bypass needs its own successful probe and never grants direct access.
            direct: self.fallback == Some(Target::Direct)
                || self.direct_failed && self.fallback.is_none(),
            direct_bypass: self.fallback == Some(Target::DirectBypass),
            available: selected.is_some() || self.fallback.is_some(),
            checked_at: at,
            preferred: if own_route {
                self.preferred.or(selected).map(name)
            } else {
                None
            },
        }
    }
}

fn change(service: &Service, old: Option<&ServiceState>, new: &ServiceState) -> Option<Event> {
    if !service.own_route {
        return None;
    }
    let old = old?;
    (old.active != new.active
        || old.direct != new.direct
        || old.direct_bypass != new.direct_bypass
        || old.available != new.available)
        .then(|| Event {
            at: new.checked_at,
            kind: "service_route".into(),
            service: Some(service.name.clone()),
            from: old.active.clone(),
            to: new.active.clone(),
            service_direct: new.direct,
            service_was_direct: old.direct,
            service_direct_bypass: new.direct_bypass,
            service_was_direct_bypass: old.direct_bypass,
            ..Event::default()
        })
}

struct Task {
    service: Option<usize>,
    target: Target,
    result: mpsc::Receiver<Option<Duration>>,
}

impl Task {
    fn spawn(
        index: usize,
        target: Target,
        client: Option<Client>,
        service: &Service,
        timeout: Duration,
        wake: Option<mpsc::SyncSender<()>>,
    ) -> Result<Self> {
        let url = service.check_url.clone();
        let volume = service.volume_check.clone();
        let (send, result) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("proxywatch-service".into())
            .spawn(move || {
                let latency = client.and_then(|client| {
                    let started = Instant::now();
                    engine::probe(&client, &url, timeout).ok()?;
                    let latency = started.elapsed();
                    if let Some(check) = volume {
                        super::sessions::verify_volume(
                            &client,
                            &check.url,
                            check.bytes,
                            check.min_kbps,
                            timeout,
                        )
                        .ok()?;
                    }
                    Some(latency)
                });
                let _ = send.send(latency);
                if let Some(wake) = wake {
                    let _ = wake.try_send(());
                }
            })?;
        Ok(Self {
            service: Some(index),
            target,
            result,
        })
    }
}

struct Schedule {
    at: Instant,
    scan: Option<Scan>,
    reapply: bool,
    failures: u32,
}

impl Schedule {
    fn new(at: Instant) -> Self {
        Self {
            at,
            scan: None,
            reapply: true,
            failures: 0,
        }
    }

    fn poll(
        &mut self,
        service: &Service,
        previous: Option<&ServiceState>,
        nodes: &[Node],
        settings: &Settings,
        begin: impl FnOnce() -> Scan,
    ) -> Option<Scan> {
        let scan = self.scan.get_or_insert_with(|| {
            let mut scan = begin();
            // Only a live, still permitted route can survive a missed check.
            // Keep probing the preferred node so recovery never waits for the threshold.
            if !self.reapply
                && service.own_route
                && self.failures + 1 < settings.failure_threshold
                && let Some(current) = previous.and_then(|s| s.active.as_deref())
                && scan.candidates.iter().any(|&i| nodes[i].name == current)
            {
                scan.retry_on_failure = true;
                scan.reserves.clear();
                scan.fallbacks.clear();
            }
            scan
        });
        if !scan.finished() {
            return None;
        }
        let scan = self.scan.take()?;
        if scan.retry_on_failure && scan.best.is_none() {
            self.failures += 1;
            self.at = Instant::now() + Duration::from_secs(settings.interval_seconds);
            return None;
        }
        self.failures = 0;
        self.at = Instant::now() + Duration::from_secs(service.interval_seconds);
        Some(scan)
    }
}

#[derive(Default)]
pub(super) struct Services {
    startup: BTreeMap<String, ServiceState>,
    schedules: Vec<Schedule>,
    tasks: Vec<Task>,
    cursor: usize,
    wake: Option<mpsc::SyncSender<()>>,
}

impl Services {
    // A manual route change must not reset other services' failure counters.
    pub(super) fn rescan(&mut self, index: usize) {
        if let Some(slot) = self.schedules.get_mut(index) {
            *slot = Schedule::new(Instant::now());
            for task in &mut self.tasks {
                if task.service == Some(index) {
                    task.service = None;
                }
            }
        }
    }

    // Keep the previous choice for priority and event comparison, but a new
    // engine blocks dedicated ports until its first service probe succeeds.
    pub(super) fn restore_ports(&mut self, settings: &Settings, state: &mut State) {
        for service in &settings.services {
            if service.listen.is_some()
                && let Some(previous) = state.services.remove(&service.name)
            {
                self.startup.insert(service.name.clone(), previous);
            }
        }
    }

    pub(super) fn with_wake(wake: mpsc::SyncSender<()>) -> Self {
        Self {
            wake: Some(wake),
            ..Self::default()
        }
    }

    pub(super) fn next(&self) -> Option<Instant> {
        let fallback = (self.wake.is_none() && !self.tasks.is_empty())
            .then(|| Instant::now() + Duration::from_millis(100));
        self.schedules
            .iter()
            .filter(|slot| slot.scan.is_none())
            .map(|slot| slot.at)
            .chain(fallback)
            .min()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check(
        &mut self,
        state: &mut State,
        settings: &Settings,
        single: Option<&Single>,
        nodes: &[Node],
        active: Option<&Session>,
        stop: &AtomicBool,
        reset: bool,
    ) -> Result<Vec<Event>> {
        let mut events = Vec::new();
        if stop.load(Ordering::Relaxed) {
            return Ok(events);
        }
        let tick = Instant::now();
        if reset || self.schedules.len() != settings.services.len() {
            // Ignore late replies from the old inventory but retain their concurrency slots.
            for task in &mut self.tasks {
                task.service = None;
            }
            self.schedules = settings
                .services
                .iter()
                .map(|_| Schedule::new(tick))
                .collect();
            state
                .services
                .retain(|name, _| settings.services.iter().any(|s| s.name == *name));
            self.cursor = 0;
        }
        self.tasks.retain(|task| {
            let result = match task.result.try_recv() {
                Ok(delay) => delay,
                Err(mpsc::TryRecvError::Empty) => return true,
                Err(mpsc::TryRecvError::Disconnected) => None,
            };
            if let Some(index) = task.service {
                self.schedules[index]
                    .scan
                    .as_mut()
                    .expect("pending service scan")
                    .complete(task.target, result);
            }
            false
        });

        for (index, slot) in self.schedules.iter_mut().enumerate() {
            if slot.at > tick {
                continue;
            }
            let service = &settings.services[index];
            let previous = state
                .services
                .get(&service.name)
                .or_else(|| self.startup.get(&service.name));
            let Some(scan) = slot.poll(service, previous, nodes, settings, || {
                if state.main_direct && single.is_some() {
                    Scan::outage(service, previous, nodes, settings)
                } else {
                    Scan::new(
                        service,
                        previous,
                        nodes,
                        settings,
                        active.map(|s| &s.node),
                        single.is_some(),
                    )
                }
            }) else {
                continue;
            };
            let status = scan.result(nodes, service.own_route, now()?);
            let mut event = change(service, previous, &status);
            if let Some(event) = &mut event {
                event.service_reason = Some(scan.reason(&status, state, event.from.is_some()));
            }
            if service.own_route
                && (slot.reapply || event.is_some() || previous.is_none())
                && let Some(single) = single
            {
                single.select_service(
                    index,
                    scan.best.map(|(_, i)| &nodes[i]),
                    status.direct,
                    status.direct_bypass,
                )?;
            }
            self.startup.remove(&service.name);
            events.extend(event);
            state.services.insert(service.name.clone(), status);
            slot.reapply = false;
        }

        // Rotate between services so a large inventory cannot starve short diagnostic checks.
        let count = self.schedules.len();
        let mut skipped = 0;
        while self.tasks.len() < PARALLELISM && skipped < count && !stop.load(Ordering::Relaxed) {
            let index = self.cursor;
            self.cursor = (self.cursor + 1) % count;
            let Some(target) = self.schedules[index].scan.as_mut().and_then(Scan::take) else {
                skipped += 1;
                continue;
            };
            skipped = 0;
            let client = match target {
                Target::Node(i)
                    if state
                        .nodes
                        .get(&nodes[i].name)
                        .is_some_and(|h| h.retry_at.is_some()) =>
                {
                    None
                }
                Target::Node(i) => match active {
                    Some(session) if session.node == nodes[i] => Some(session.client.clone()),
                    _ => single.and_then(|s| s.client(&nodes[i])),
                },
                Target::DirectBypass => single.and_then(Single::bypass_client),
                Target::Direct => Client::builder()
                    .no_proxy()
                    .redirect(Policy::none())
                    .build()
                    .ok(),
            };
            self.tasks.push(Task::spawn(
                index,
                target,
                client,
                &settings.services[index],
                Duration::from_secs(settings.timeout_seconds),
                self.wake.clone(),
            )?);
        }
        Ok(events)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/services.rs"]
mod tests;
