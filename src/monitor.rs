mod control;
mod direct;
mod internet;
mod paths;
use crate::webhooks;
use control::{Action, checkpoint, inventory};
use serde_json::json;
mod reload;
mod services;
mod sessions;
mod subscription_watch;
mod systemd;
pub(crate) mod telegram;
use crate::runtime_text::message;
use crate::{
    notifications,
    relay::{Drain, Relay},
    storage::{
        DiagnosticResource, Event, FailureStage, NodeHealth, NotificationMode, Paths, Settings,
        State,
    },
    subscription::{self, Node, Subscription},
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sessions::{Pool, Session};
use std::{
    collections::{BTreeMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub use subscription_watch::SubscriptionWatch;

#[derive(Serialize, Deserialize)]
struct Cache {
    source: String,
    #[serde(default)]
    subscription_hwid: crate::subscription_identity::HwidMode,
    #[serde(default)]
    options: String,
    data: Subscription,
}

// Bind the cache to the complete input without duplicating secrets in its metadata.
fn source_options(settings: &Settings) -> String {
    use ring::digest::{SHA256, digest};
    if settings.subscription_format == subscription::Format::Auto
        && settings.subscription_user_agent.is_none()
        && settings.fallback_subscription_urls.is_empty()
        && settings.manual_links.is_empty()
    {
        return String::new();
    }
    let options = serde_json::to_vec(&(
        settings.subscription_format,
        &settings.subscription_user_agent,
        &settings.fallback_subscription_urls,
        &settings.manual_links,
    ))
    .expect("string lists serialize to JSON");
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(digest(&SHA256, &options))
}

impl Cache {
    fn matches(&self, source: &str, hwid: &crate::subscription_identity::HwidMode) -> bool {
        self.source == source && &self.subscription_hwid == hwid
    }
}

pub fn cached_subscription(paths: &Paths, settings: &Settings) -> Result<Option<Subscription>> {
    Ok(paths
        .read::<Cache>("subscription.json")?
        .filter(|cache| {
            cache.matches(&settings.subscription_url, &settings.subscription_hwid)
                && cache.options == source_options(settings)
        })
        .and_then(|mut cache| {
            cache
                .data
                .nodes
                .retain(|node| !node.outbound.is_array() || node.validated_hops().is_ok());
            (!cache.data.nodes.is_empty()).then_some(cache.data)
        }))
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

type Probe<T> = Result<T, FailureStage>;

fn observe(health: &mut NodeHealth, result: Probe<u64>, threshold: u32, at: u64, backoff: &[u64]) {
    health.checked_at = at;
    health.failure_stage = result.err();
    let latency = result.ok();
    health.latency_ms = latency;
    let available = if latency.is_some() {
        health.failures = 0;
        true
    } else {
        health.failures = health.failures.saturating_add(1);
        if health.available == Some(true) && health.failures < threshold {
            return;
        }
        false
    };
    // Wait for the normal failure threshold before delaying recovery checks.
    if matches!(
        health.failure_stage,
        Some(FailureStage::Handshake | FailureStage::Volume)
    ) && !backoff.is_empty()
    {
        let delay = backoff[health.freezes.min(backoff.len() - 1)];
        health.retry_at = Some(at.saturating_add(delay));
        health.freezes = health.freezes.saturating_add(1);
    } else {
        health.retry_at = None;
        health.freezes = 0;
    }
    if health.available != Some(available) {
        health.available = Some(available);
        health.since = at;
    }
}

fn failure_stages(
    nodes: &BTreeMap<String, NodeHealth>,
    changes: &[(String, bool)],
) -> BTreeMap<String, FailureStage> {
    // History and delayed notifications must describe the original check.
    changes
        .iter()
        .filter_map(|(name, _)| Some((name.clone(), nodes.get(name)?.failure_stage?)))
        .collect()
}

fn record(
    state: &mut State,
    previous_health: &BTreeMap<String, Option<bool>>,
    selected: Option<&str>,
    previous_preference: Option<&str>,
    at: u64,
) {
    let previous = state.active.clone();
    let first_inventory = previous_health.is_empty();
    let route_event = match (state.outage, previous.as_deref(), selected) {
        (false, _, None) => Some("outage"),
        (true, _, Some(_)) => Some("recovery"),
        (_, Some(old), Some(new)) if old != new => {
            if previous_preference == Some(new) {
                Some("failback")
            } else {
                Some("switch")
            }
        }
        (false, _, Some(_)) if first_inventory => Some("snapshot"),
        _ => None,
    };
    state.outage = selected.is_none();
    state.active = selected.map(str::to_owned);
    let current = selected.and_then(|name| state.nodes.get(name));
    state.last_probe = Some(current.is_some_and(|health| health.latency_ms.is_some()));
    state.status = match (current, state.last_probe) {
        (None, _) => "outage",
        (_, Some(true)) => "healthy",
        _ => "degraded",
    }
    .into();
    let mut changes: Vec<_> = state
        .nodes
        .iter()
        .filter_map(|(name, health)| {
            let value = health.available?;
            (previous_health.get(name).copied().flatten() != Some(value))
                .then(|| (name.clone(), value))
        })
        .collect();
    let base = Event {
        at,
        from: previous.clone(),
        to: state.active.clone(),
        active: state.active.clone(),
        started_at: state.started_at,
        available: state
            .nodes
            .values()
            .filter(|health| health.available == Some(true))
            .count(),
        total: state.nodes.len(),
        ..Event::default()
    };
    if route_event.is_some() || !changes.is_empty() {
        let notice = if state.pending.is_empty() {
            Event {
                kind: route_event.unwrap_or("nodes").into(),
                failure_stages: failure_stages(&state.nodes, &changes),
                changes: changes.clone(),
                ..base.clone()
            }
        } else {
            // Changes from multiple rounds are represented by the latest inventory.
            node_summary(state, at)
        };
        state.pending.clear();
        state.pending.push(notice);
    }
    let mut push = |kind: &str, changes: Vec<(String, bool)>| {
        state.history.push(Event {
            kind: kind.into(),
            failure_stages: failure_stages(&state.nodes, &changes),
            changes,
            ..base.clone()
        });
    };
    if let Some(kind) = route_event {
        let (related, independent) = changes.into_iter().partition(|(name, _)| {
            first_inventory
                || matches!(kind, "snapshot" | "outage" | "recovery")
                || Some(name.as_str()) == previous.as_deref()
                || Some(name.as_str()) == selected
        });
        push(kind, related);
        changes = independent;
    }
    if !changes.is_empty() {
        push("nodes", changes);
    }
}

struct Measurement<E> {
    engine: E,
    latency: u64,
}

struct Current<E> {
    node: Node,
    engine: E,
}

fn can_drain(node: &Node, inventory: &[Node], settings: &Settings, state: &State) -> bool {
    !settings.excluded_nodes.contains(&node.name)
        && inventory.contains(node)
        // A previous pin may have removed this node from the health scan.
        // Only an observed failure revokes a drain for an unchanged profile.
        && state.nodes.get(&node.name).is_none_or(|health|health.available!=Some(false))
}

struct Round<'a> {
    nodes: &'a [Node],
    unresolved: &'a BTreeMap<String, FailureStage>,
    settings: &'a Settings,
    scan_reserves: bool,
    balanced: Vec<&'a str>,
    threshold: u32,
    stop: &'a AtomicBool,
}

impl Round<'_> {
    fn check<E>(
        &self,
        state: &mut State,
        active: &mut Option<Current<E>>,
        mut probe_active: impl FnMut(&E) -> Probe<u64>,
        mut probe_batch: impl FnMut(&[&Node]) -> Vec<Probe<Measurement<E>>>,
        mut set_route: impl FnMut(Option<&E>, Option<Current<E>>) -> Result<()>,
        clock: impl Fn() -> Result<u64>,
    ) -> Result<bool> {
        let before = state
            .nodes
            .iter()
            .map(|(name, health)| (name.clone(), health.available))
            .collect();
        let previous_preference = state.preferred.clone();
        let prior_health =
            (!self.settings.internet_check_urls.is_empty()).then(|| state.nodes.clone());
        let mut ordered: Vec<_> = self
            .nodes
            .iter()
            .filter(|node| self.settings.allows_node(&node.name))
            .collect();
        state.nodes.retain(|name, _| {
            ordered.iter().any(|node| node.name == *name)
                || self.unresolved.contains_key(name) && self.settings.allows_node(name)
        });
        for (name, &stage) in self
            .unresolved
            .iter()
            .filter(|(name, _)| self.settings.allows_node(name))
        {
            let health = state.nodes.entry(name.clone()).or_default();
            if health.available != Some(false) || health.failure_stage != Some(stage) {
                observe(health, Err(stage), 1, clock()?, &[]);
            }
        }
        for node in &ordered {
            state.nodes.entry(node.name.clone()).or_default();
        }
        if state
            .preferred
            .as_ref()
            .is_some_and(|name| !state.nodes.contains_key(name))
        {
            state.preferred = None;
        }
        let mut checked = None;
        if let Some(current) = active {
            let keep = if ordered.contains(&&current.node) {
                let health = state.nodes.entry(current.node.name.clone()).or_default();
                checked = Some(current.node.name.clone());
                observe(
                    health,
                    probe_active(&current.engine),
                    self.threshold,
                    clock()?,
                    &self.settings.freeze_backoff_seconds,
                );
                health.available == Some(true)
            } else {
                false
            };
            if !keep {
                // Failed or revoked routes must never enter the drain queue.
                set_route(None, None)?;
                active.take();
            }
        }
        let needs_route = active.is_none();
        let full = needs_route || self.scan_reserves || state.preferred.is_none();
        let mut best: Option<(Current<E>, u64)> = None;
        ordered.sort_by_key(|node| {
            (
                state.preferred.as_ref() != Some(&node.name),
                state
                    .nodes
                    .get(&node.name)
                    .and_then(|health| health.latency_ms)
                    .unwrap_or(u64::MAX),
            )
        });
        let at = clock()?;
        ordered.retain(|node| {
            let health = &state.nodes[&node.name];
            checked.as_ref() != Some(&node.name)
                && match health.retry_at {
                    Some(deadline) => at >= deadline,
                    None => {
                        full || self.balanced.contains(&node.name.as_str())
                            || health.available == Some(true) && health.failures > 0
                    }
                }
        });
        let mut remaining = ordered.as_slice();
        while !remaining.is_empty() {
            if self.stop.load(Ordering::Relaxed) {
                return Ok(false);
            }
            // Recover the first working reserve without waiting for slower probes.
            let count = if active.is_none() && state.preferred.is_some() {
                1
            } else {
                4
            };
            let (batch, rest) = remaining.split_at(count.min(remaining.len()));
            remaining = rest;
            for (&node, measurement) in batch.iter().zip(probe_batch(batch)) {
                if self.stop.load(Ordering::Relaxed) {
                    return Ok(false);
                }
                let health = state
                    .nodes
                    .get_mut(&node.name)
                    .expect("inventory initialized");
                // When there is no usable route a failed candidate cannot count as a working reserve.
                let threshold = if needs_route { 1 } else { self.threshold };
                observe(
                    health,
                    measurement.as_ref().map(|m| m.latency).map_err(|e| *e),
                    threshold,
                    clock()?,
                    &self.settings.freeze_backoff_seconds,
                );
                if let Ok(measured) = measurement {
                    if let Some(preferred) = &state.preferred {
                        // A known priority lets us restore traffic before the remaining probes finish.
                        if active.is_none() || preferred == &node.name {
                            set_route(Some(&measured.engine), active.take())?;
                            *active = Some(Current {
                                node: node.clone(),
                                engine: measured.engine,
                            });
                        }
                    } else if best
                        .as_ref()
                        .is_none_or(|(_, latency)| measured.latency < *latency)
                    {
                        best = Some((
                            Current {
                                node: node.clone(),
                                engine: measured.engine,
                            },
                            measured.latency,
                        ));
                    }
                }
            }
        }
        if self.stop.load(Ordering::Relaxed) {
            return Ok(false);
        }
        if state.preferred.is_none() {
            let existing = active.as_ref().and_then(|current| {
                Some((
                    &current.node.name,
                    state.nodes.get(&current.node.name)?.latency_ms?,
                ))
            });
            state.preferred = existing
                .into_iter()
                .chain(
                    best.as_ref()
                        .map(|(current, latency)| (&current.node.name, *latency)),
                )
                .min_by_key(|(_, latency)| *latency)
                .map(|(name, _)| name.clone());
        }
        if let Some((candidate, _)) = best
            && (active.is_none() || state.preferred.as_ref() == Some(&candidate.node.name))
        {
            set_route(Some(&candidate.engine), active.take())?;
            *active = Some(candidate);
        }
        if let Some(previous) = prior_health {
            if internet::check(self.settings, state, previous, active.is_some(), clock()?) {
                return Ok(full);
            }
        } else {
            state.internet = None;
        }
        record(
            state,
            &before,
            active.as_ref().map(|c| c.node.name.as_str()),
            previous_preference.as_deref(),
            clock()?,
        );
        Ok(full)
    }
}

struct DiagnosticCheck {
    url: String,
    interval: Duration,
    next: Instant,
}

impl DiagnosticCheck {
    fn complete(&mut self, state: &mut State, passed: bool, finished: Instant, timestamp: u64) {
        state.diagnostics.insert(self.url.to_owned(), passed);
        state
            .diagnostic_checked_at
            .insert(self.url.to_owned(), timestamp);
        self.next = finished + self.interval;
    }
}

struct Diagnostics {
    route: Option<Node>,
    checks: Vec<DiagnosticCheck>,
}

impl Diagnostics {
    fn restore(
        resources: &[DiagnosticResource],
        default_interval: u64,
        cached_route: Option<Node>,
        state: &mut State,
        monotonic: Instant,
        timestamp: u64,
    ) -> Self {
        let configured = |url: &str| {
            cached_route.is_some() && resources.iter().any(|resource| resource.url() == url)
        };
        state.diagnostics.retain(|url, _| configured(url));
        state
            .diagnostic_checked_at
            .retain(|url, _| state.diagnostics.contains_key(url));
        let mut seen = HashSet::new();
        let checks = resources
            .iter()
            .filter(|resource| seen.insert(resource.url()))
            .map(|resource| {
                let url = resource.url();
                let interval = resource.interval_seconds().unwrap_or(default_interval);
                // Wall time only reconstructs a deadline after restart. A future stamp is not evidence
                // of freshness once the wall clock has moved backwards.
                let remaining = state
                    .diagnostic_checked_at
                    .get(url)
                    .and_then(|previous| timestamp.checked_sub(*previous))
                    .map_or(0, |age| interval.saturating_sub(age));
                DiagnosticCheck {
                    url: url.to_owned(),
                    interval: Duration::from_secs(interval),
                    next: monotonic + Duration::from_secs(remaining),
                }
            })
            .collect();
        Self {
            route: cached_route,
            checks,
        }
    }

    fn select_route(&mut self, current: Option<&Node>, state: &mut State, at: Instant) {
        if self.route.as_ref() != current {
            self.route = current.cloned();
            state.diagnostics.clear();
            state.diagnostic_checked_at.clear();
            for check in &mut self.checks {
                check.next = at;
            }
        }
    }

    fn due(&mut self, at: Instant) -> Option<&mut DiagnosticCheck> {
        self.route.as_ref()?;
        self.checks
            .iter_mut()
            .min_by_key(|check| check.next)
            .filter(|check| check.next <= at)
    }

    fn next(&self) -> Option<Instant> {
        self.route.as_ref()?;
        self.checks.iter().map(|check| check.next).min()
    }
}

struct ProbeDeadlines {
    active: Instant,
    reserves: Instant,
}

impl ProbeDeadlines {
    fn next_round(&self) -> Instant {
        self.active.min(self.reserves)
    }
}

fn node_summary(state: &State, at: u64) -> Event {
    let mut changes: Vec<_> = state
        .nodes
        .iter()
        .filter_map(|(name, node)| node.available.map(|available| (name.clone(), available)))
        .collect();
    // Short messages list unavailable nodes first; nodes with the same status keep their name order.
    changes.sort_by_key(|(_, available)| *available);
    Event {
        kind: "snapshot".into(),
        main_direct: state.main_direct,
        at,
        active: state.active.clone(),
        active_probe: state.last_probe,
        started_at: state.started_at,
        total: state.nodes.len(),
        available: changes.iter().filter(|(_, available)| *available).count(),
        failure_stages: failure_stages(&state.nodes, &changes),
        changes,
        ..Event::default()
    }
}

struct NotificationSchedule {
    enabled: bool,
    mode: NotificationMode,
    interval: Duration,
    next: Instant,
    panel_next: Instant,
    service_next: Instant,
    update_next: Instant,
}

impl NotificationSchedule {
    fn restore(settings: &Settings, state: &mut State, tick: Instant, timestamp: u64) -> Self {
        let enabled = settings.telegram.is_some() || settings.smtp.is_some();
        let seconds = settings.notification_interval_seconds;
        state.update.reconcile(settings);
        state.pending_services.retain(|event| {
            settings
                .services
                .iter()
                .any(|service| service.own_route && Some(&service.name) == event.service.as_ref())
        });
        if !enabled {
            state.pending_services.clear();
            state.pending.clear();
        } else if state.pending.len() > 1 {
            // Older versions stored each undelivered transition separately.
            state.pending = vec![node_summary(state, timestamp)];
        }
        let delay = |attempt: Option<u64>| {
            attempt.map_or(0, |last| {
                seconds.saturating_sub(timestamp.saturating_sub(last))
            })
        };
        Self {
            enabled,
            mode: settings.notification_mode,
            interval: Duration::from_secs(seconds),
            next: tick + Duration::from_secs(delay(state.notification_attempted_at)),
            update_next: tick + Duration::from_secs(delay(state.update.attempted_at)),
            service_next: tick + Duration::from_secs(delay(state.service_attempted_at)),
            panel_next: tick + Duration::from_secs(delay(state.subscription_alerts.attempted_at)),
        }
    }

    fn deadline(&self, state: &State) -> Option<Instant> {
        if !self.enabled {
            return None;
        }
        let nodes = (self.mode == NotificationMode::Summary || !state.pending.is_empty())
            .then_some(self.next);
        let panel = (!state.subscription_alerts.pending.is_empty()).then_some(self.panel_next);
        let service = (!state.pending_services.is_empty()).then_some(self.service_next);
        let update = state.update.pending.as_ref().map(|_| self.update_next);
        nodes
            .into_iter()
            .chain(panel)
            .chain(service)
            .chain(update)
            .min()
    }

    fn deliver_due(
        &mut self,
        paths: &Paths,
        state: &mut State,
        tick: Instant,
        timestamp: u64,
        mut send: impl FnMut(&Event) -> Result<()>,
    ) -> Result<()> {
        if self.deadline(state).is_none_or(|deadline| tick < deadline) {
            return Ok(());
        }
        if tick >= self.update_next && state.update.pending.is_some() {
            state.update.attempted_at = Some(timestamp);
            self.update_next = tick + self.interval;
            paths.save_state(state)?;
            if let Some(event) = &state.update.pending {
                if send(event).is_ok() {
                    state.update.pending = None;
                    paths.save_state(state)?;
                } else {
                    eprintln!("{}", message!(delivery_retry));
                }
            }
        }
        // Subscription alerts must survive node summary coalescing and service restarts.
        if tick >= self.panel_next && !state.subscription_alerts.pending.is_empty() {
            state.subscription_alerts.attempted_at = Some(timestamp);
            self.panel_next = tick + self.interval;
            paths.save_state(state)?;
            while let Some(event) = state.subscription_alerts.pending.first() {
                if send(event).is_err() {
                    eprintln!("{}", message!(delivery_retry));
                    break;
                }
                state.subscription_alerts.pending.remove(0);
                paths.save_state(state)?;
            }
        }
        if tick >= self.service_next && !state.pending_services.is_empty() {
            state.service_attempted_at = Some(timestamp);
            self.service_next = tick + self.interval;
            paths.save_state(state)?;
            while let Some(event) = state.pending_services.first() {
                if send(event).is_err() {
                    eprintln!("{}", message!(delivery_retry));
                    break;
                }
                state.pending_services.remove(0);
                paths.save_state(state)?;
            }
        }
        if tick < self.next || (self.mode == NotificationMode::Changes && state.pending.is_empty())
        {
            return Ok(());
        }
        if self.mode == NotificationMode::Summary || state.pending[0].kind == "snapshot" {
            state.pending = vec![node_summary(state, timestamp)];
        }
        // Checkpoint the attempt *before* delivery. Restarting cannot immediately replay the queue.
        state.notification_attempted_at = Some(timestamp);
        paths.save_state(state)?;
        self.next = tick + self.interval;
        if send(&state.pending[0]).is_ok() {
            state.pending.clear();
            paths.save_state(state)?;
        } else {
            eprintln!("{}", message!(delivery_retry));
        }
        Ok(())
    }
}

fn reset_freezes(state: &mut State, previous: &[Node], nodes: &[Node]) {
    for node in nodes {
        if !previous.contains(node)
            && let Some(health) = state.nodes.get_mut(&node.name)
        {
            health.retry_at = None;
            health.freezes = 0;
        }
    }
}

pub fn run(paths: &Paths, settings_from: Option<&std::path::Path>) -> Result<()> {
    crate::relay::prepare_activation()?;
    let lock = paths.lock()?;
    // Drop the writer last, while still holding the daemon lock. Unlinking the
    // API socket or stop FIFO during a flash sync can block past FINAL_WAIT.
    let _state_writer;
    crate::single::recover(paths).context(message!(xray_control))?;
    lock.set_len(0)?;
    let mut settings = match settings_from {
        Some(source) => crate::automation::settings_from(paths, source)?,
        None => paths.load_settings()?,
    };
    crate::i18n::set_language(settings.language);
    crate::single::cleanup_legacy(paths, &lock);
    if let Some(tun) = &settings.tun {
        // Reject unsafe routes before fetching subscriptions or opening listeners.
        tun.inbound()?;
    }
    if matches!(
        settings.direct_bypass,
        Some(crate::routing::DirectBypass::Mark { .. })
    ) {
        anyhow::ensure!(
            crate::network::can_administer_network(),
            message!(mark_requires_linux)
        );
    }
    let configured_binary = settings.xray_binary.clone();
    crate::xray_binary::select_for_run(&mut settings.xray_binary);
    #[cfg(target_os = "linux")]
    let _ram_image = crate::entware_ram::prepare(paths, &mut settings);
    subscription::device::require_core(&settings, None)?;
    let stop = Arc::new(AtomicBool::new(false));
    let (wake, sleep) = mpsc::sync_channel(1);
    let mut services = services::Services::with_wake(wake.clone());
    let mut reset_services = true;
    #[cfg(target_os = "linux")]
    let stop_gateway = Arc::new(tokio::sync::Notify::new());
    let notifier = wake.clone();
    let request_stop = {
        let stop = Arc::clone(&stop);
        #[cfg(target_os = "linux")]
        let stop_gateway = Arc::clone(&stop_gateway);
        move || {
            stop.store(true, Ordering::Relaxed);
            // The monitor may be blocked on storage while the LAN still uses Xray.
            #[cfg(target_os = "linux")]
            stop_gateway.notify_one();
            let _ = wake.try_send(());
        }
    };
    let _stop_endpoint = crate::stop::Endpoint::listen(paths, request_stop.clone())?;
    let server = crate::api::Server::start(paths, &settings, notifier.clone())?;
    ctrlc::set_handler(request_stop).context(message!(install_signal_handler))?;
    crate::stop::install_reload_handler().context(message!(install_signal_handler))?;
    let relay = Relay::open(&settings)?;
    relay.sessions.notify(notifier.clone());
    let mut controls = control::Control::new(relay.sessions.clone());
    let mut bot = telegram::Bot::default();
    let service_ports: Vec<_> = settings.service_listeners().map(|(_, port)| port).collect();
    if service_ports.is_empty() {
        serde_json::to_writer(&lock, &(settings.listen_address, settings.ports()))?;
    } else {
        serde_json::to_writer(
            &lock,
            &(settings.listen_address, settings.ports(), service_ports),
        )?;
    }
    _state_writer = paths.start_state_writer()?;
    let mut state = paths.load_state()?;
    state.active_sessions.clear();
    state.internet = None;
    // The first refresh can take time. Do not advertise a previous route outside the new policy.
    state.nodes.retain(|name, _| settings.allows_node(name));
    state.preferred = state.preferred.filter(|name| settings.allows_node(name));
    if state
        .active
        .as_deref()
        .is_some_and(|name| !settings.allows_node(name))
    {
        state.active = None;
        state.last_probe = None;
    }
    state.services.retain(|name, status| {
        settings.services.iter().any(|service| {
            service.name == *name
                && (!status.direct || service.allow_direct)
                && (!status.direct_bypass
                    || service.allow_direct_bypass
                        && settings.direct_bypass.is_some()
                        && service.fixed_node.is_none())
                && status
                    .active
                    .as_deref()
                    .is_none_or(|node| settings.allows_service_node(service, node))
        })
    });
    state.intercept = crate::intercept::Status::Disabled;
    state.intercept_checks = None;
    #[cfg(target_os = "linux")]
    let gateway = crate::intercept::Guard::start(
        paths,
        &settings,
        notifier.clone(),
        stop_gateway,
        server.intercept_reporter(),
    )?;
    state.restore_watch(&settings);
    #[cfg(target_os = "linux")]
    let tun_guard = settings
        .tun
        .as_ref()
        .filter(|t| t.kill_switch)
        .map(|tun| crate::tun::guard::Guard::install(paths.directory(), tun))
        .transpose()?;
    let mut data = cached_subscription(paths, &settings)?;
    if data.is_none() {
        state.subscription_notices.clear();
        state.skipped.clear();
    }
    if data.is_none() && !settings.manual_links.is_empty() {
        data = Some(Subscription::from_manual(subscription::manual_nodes(
            &settings,
        )?));
    }
    let mut dns = subscription::doh::Resolver::new(&settings)?;
    if let Some(subscription) = &mut data {
        match settings.prepare_inventory(subscription) {
            Ok(()) => dns.replace(&mut subscription.nodes),
            Err(error) => {
                // A manual bootstrap or an old cache may not cover the new filters.
                // Wait for a matching refresh without exposing unfiltered nodes.
                eprintln!("{error}");
                data = None;
                state.active = None;
                state.preferred = None;
                state.services.clear();
                state.nodes.clear();
            }
        }
    }
    services.restore_ports(&settings, &mut state);
    let mut bootstrap = data.is_some()
        && !settings.subscription_url.is_empty()
        && settings.refresh_route != crate::storage::RefreshRoute::Direct;
    let cached_route = data
        .as_ref()
        .and_then(|subscription| {
            subscription
                .nodes
                .iter()
                .find(|node| state.active.as_deref() == Some(&node.name))
        })
        .cloned();
    let started = Instant::now();
    let timestamp = now()?;
    let mut diagnostics = Diagnostics::restore(
        &settings.diagnostic_urls,
        settings.interval_seconds,
        cached_route,
        &mut state,
        started,
        timestamp,
    );
    let mut updates = crate::update::Checker::default();
    let mut geo = crate::geo::Checker::new(paths, &settings, &mut state)?;
    let mut notifications =
        NotificationSchedule::restore(&settings, &mut state, started, timestamp);
    state.status = "starting".into();
    state.telegram_control = bot.status(&settings);
    state.main_direct = false;
    state.started_at = timestamp;
    state.updated_at = timestamp;
    state.paused = false;
    state.webhooks.reconcile(&settings, timestamp);
    let handover = crate::handover::take_handover(paths, &settings);
    let mut events = webhooks::endpoints(&settings, &mut state.endpoints, timestamp, handover);
    events.push(webhooks::event(
        &settings,
        "proxywatch.started",
        timestamp,
        json!({}),
    ));
    checkpoint(paths, &server, &settings, &mut state, &data, events)?;
    let mut systemd = systemd::Notifier::ready();
    let mut probes = ProbeDeadlines {
        active: started,
        reserves: started,
    };
    let mut refresh = Instant::now();
    let mut refreshed = None;
    let mut active: Option<Current<Session>> = None;
    let mut volumes = sessions::VolumeSchedule::default();
    let mut pool = Pool {
        sessions: relay.sessions.clone(),
        ..Default::default()
    };
    let mut inventory_changed = true;
    let mut draining: Vec<(Node, Drain)> = Vec::new();
    let mut previously_failed_refresh = false;
    let mut next_snapshot = Instant::now();
    let mut snapshot_pending = false;
    // Both a main and a service override failure invalidate the shared engine.
    macro_rules! restart {
        () => {{
            eprintln!("{}", message!(single_restart));
            relay.set(None)?;
            draining.clear();
            active = None;
            pool.single = None;
            reset_services = true;
            inventory_changed = true;
            probes.active = Instant::now() + Duration::from_secs(1);
            probes.reserves = probes.active;
            state.last_probe = Some(false);
            state.active = None;
            state.status = "degraded".into();
            state.main_direct = false;
            state.updated_at = now()?;
            checkpoint(paths, &server, &settings, &mut state, &data, vec![])?;
            continue;
        }};
    }
    while !stop.load(Ordering::Relaxed) {
        systemd.progress();
        #[cfg(target_os = "linux")]
        if let Some(guard) = &gateway {
            let ready = pool
                .single
                .as_ref()
                .filter(|_| !state.paused && (active.is_some() || state.main_direct));
            if guard.update(ready, &mut state, now()?) {
                checkpoint(paths, &server, &settings, &mut state, &data, vec![])?;
            }
        }
        let cursor = state.telegram_cursor.clone();
        for _ in 0..16 {
            let action = if crate::stop::take_reload() {
                Action::Reload(None)
            } else if let Some(command) = server.try_command() {
                controls.command(command, paths, &mut settings, &mut state, inventory(&data))
            } else if let Some(action) = bot.receive(
                &mut controls,
                paths,
                &mut settings,
                &mut state,
                inventory(&data),
            ) {
                action
            } else {
                break;
            };
            match action {
                Action::Reload(reload_request) => {
                    let tick = Instant::now();
                    let at = now()?;
                    let change = match reload::Change::apply(
                        paths,
                        &settings,
                        &configured_binary,
                        &data,
                        &mut pool,
                        active.as_ref().map(|a| &a.node),
                    ) {
                        Ok(change) => change,
                        Err(error) => {
                            if let Some(cmd) = reload_request {
                                let _ = cmd.reply.send(error.response());
                            } else {
                                error.report();
                            }
                            continue;
                        }
                    };
                    let old = std::mem::replace(&mut settings, change.settings);
                    reload::reconcile(&mut state, &old, &settings, at);
                    state.telegram_control = bot.reload(&settings);
                    let mut events = Vec::new();
                    if let Some(source) = change.replacement {
                        if source.cache.is_some() {
                            events = source.record(paths, &settings, &mut state, at);
                            previously_failed_refresh = false;
                            refreshed = Some(tick);
                        }
                        reset_freezes(&mut state, inventory(&data), &source.data.nodes);
                        state.skipped.clone_from(&source.data.skipped);
                        data = Some(source.data);
                        dns = source.dns;
                    }
                    if let Some(last) = refreshed.filter(|_| !previously_failed_refresh) {
                        let delay = state
                            .subscription
                            .as_ref()
                            .map_or(settings.refresh_seconds, |m| m.refresh_seconds(&settings));
                        refresh = last + Duration::from_secs(delay);
                    }
                    if !change.retain_active {
                        if active.take().is_some() {
                            relay.set(None)?;
                            state.status = "starting".into();
                        }
                        state.active = None;
                        state.last_probe = None;
                    }
                    if change.routed {
                        inventory_changed = false;
                        reset_services = true;
                        controls.reconcile(&mut state, &settings);
                        relay
                            .sessions
                            .remap_services(&old.services, &settings.services);
                        if settings.services.is_empty() {
                            services = services::Services::with_wake(notifier.clone());
                        }
                    }
                    if let Some(current) = &active {
                        relay.update_pacing(
                            settings
                                .connection_pacing
                                .filter(|p| p.applies_to(&current.node.outbound)),
                        );
                    }
                    if change.routed || settings.volume_check != old.volume_check {
                        volumes.reset();
                    }
                    notifications = NotificationSchedule::restore(&settings, &mut state, tick, at);
                    diagnostics = Diagnostics::restore(
                        &settings.diagnostic_urls,
                        settings.interval_seconds,
                        active.as_ref().map(|a| a.node.clone()),
                        &mut state,
                        tick,
                        at,
                    );
                    probes = ProbeDeadlines {
                        active: tick,
                        reserves: tick,
                    };
                    checkpoint(paths, &server, &settings, &mut state, &data, events)?;
                    if let Some(cmd) = reload_request {
                        let _ = cmd.reply.send((200, json!({"reloaded":true})));
                    }
                    break;
                }
                Action::Refresh => refresh = Instant::now(),
                Action::Rescan => {
                    if state.main_direct
                        && settings.fixed_node.is_some()
                        && let Some(process) = &pool.single
                    {
                        if process.select(None).is_err() {
                            restart!();
                        }
                        relay.set(None)?;
                    }
                    // Detach before the pin filters the previous node from the round.
                    // Each client already has the deadline chosen by the caller.
                    if let Some(pin) = settings.fixed_node.as_ref()
                        && active.as_ref().is_some_and(|a| a.node.name != *pin)
                        && let Some(current) = active.take()
                        && let Some(retired) = relay.set(None)?
                        && let Some(task) = retired
                            .drain(current.engine, Duration::from_secs(settings.drain_seconds))
                    {
                        draining.push((current.node, task));
                    }
                    probes.active = Instant::now();
                    probes.reserves = probes.active;
                    inventory_changed = true;
                }
                Action::Service(index) => services.rescan(index),
                Action::None => {}
            }
        }
        let control = bot.status(&settings);
        if control != state.telegram_control || state.telegram_cursor != cursor {
            state.telegram_control = control;
            checkpoint(paths, &server, &settings, &mut state, &data, vec![])?;
        }
        systemd.progress();
        if !bootstrap && Instant::now() >= refresh {
            let mut delay = settings.refresh_seconds;
            let fresh = reload::fetch(&settings, &pool, active.as_ref().map(|a| &a.node)).and_then(
                |mut fresh| {
                    if fresh.nodes.is_empty() {
                        if data.is_none() {
                            state.skipped = fresh.skipped;
                        }
                        anyhow::bail!(message!(no_usable_profiles));
                    }
                    let notices = fresh.take_notices();
                    // Keep the complete source for future offline filter changes.
                    // Reject an empty selection before overwriting the last good cache.
                    let filtered = if settings.filtered() {
                        let mut working = fresh.clone();
                        settings.prepare_inventory(&mut working)?;
                        Some(working)
                    } else {
                        None
                    };
                    Ok((fresh, filtered, notices))
                },
            );
            let notices = match fresh {
                Ok((fresh, filtered, notices)) => {
                    if let Some(meta) = &fresh.metadata {
                        delay = meta.refresh_seconds(&settings);
                    }
                    let notices = (notices, fresh.metadata.clone());
                    let cache = Cache {
                        source: settings.subscription_url.clone(),
                        options: source_options(&settings),
                        subscription_hwid: settings.subscription_hwid.clone(),
                        data: fresh,
                    };
                    paths.write("subscription.json", &cache)?;
                    let mut fresh = filtered.unwrap_or_else(|| {
                        let mut data = cache.data;
                        crate::single::fragment::filter(&settings, &mut data);
                        data
                    });
                    let failed = dns.failed.clone();
                    dns.replace(&mut fresh.nodes);
                    if data.as_ref().is_none_or(|old| old.nodes != fresh.nodes)
                        || failed != dns.failed
                    {
                        volumes.reset();
                        reset_freezes(&mut state, inventory(&data), &fresh.nodes);
                        inventory_changed = true;
                        probes.reserves = Instant::now();
                    }
                    data = Some(fresh);
                    refreshed = Some(Instant::now());
                    previously_failed_refresh = false;
                    Some(notices)
                }
                Err(error) => {
                    if !previously_failed_refresh || error.is::<crate::node_filter::EmptyFilter>() {
                        eprintln!("{} {error}", message!(subscription_retry));
                    }
                    previously_failed_refresh = true;
                    delay = delay.min(settings.interval_seconds.max(5));
                    error
                        .downcast::<subscription::PanelNotices>()
                        .ok()
                        .map(|panel| (panel.0, panel.1))
                }
            };
            if let Some((notices, metadata)) = notices {
                state.update_panel(&settings, metadata, notices, now()?);
                let mut events = Vec::new();
                if !previously_failed_refresh && !settings.subscription_url.is_empty() {
                    events.push(webhooks::event(
                        &settings,
                        "subscription.updated",
                        now()?,
                        json!({"nodes":inventory(&data).len()}),
                    ));
                }
                checkpoint(paths, &server, &settings, &mut state, &data, events)?;
            }
            refresh = Instant::now() + Duration::from_secs(delay);
        }
        systemd.progress();
        bootstrap = false;
        if let Some(subscription) = &mut data
            && let Some(previous) = dns.refresh(&mut subscription.nodes)
        {
            volumes.reset();
            reset_freezes(&mut state, &previous, &subscription.nodes);
            inventory_changed = true;
            probes.reserves = Instant::now();
        }
        let tick = Instant::now();
        if tick >= probes.next_round() {
            let nodes = inventory(&data);
            draining.retain(|(node, task)| {
                !task.finished() && can_drain(node, nodes, &settings, &state)
            });
            if let Some(current) = &data {
                state.skipped.clone_from(&current.skipped);
            }
            reset_services |= inventory_changed;
            let previous_node = active.as_ref().map(|current| current.node.clone());
            if pool.update(paths, &settings, nodes, inventory_changed) {
                reset_services = true;
                relay.set(None)?;
                draining.clear();
                active = None;
            }
            inventory_changed = false;
            let paused = controls.paused_settings(&settings);
            let effective = paused.as_ref().unwrap_or(&settings);
            if let Some(process) = pool.single.as_mut()
                && process
                    .suspend_balance(effective, nodes, active.as_ref().map(|a| &a.node))
                    .is_err()
            {
                restart!();
            }
            let single = pool.single.as_ref();
            if single.is_none() {
                // Keep the inventory and retry deadlines without reporting
                // stale successes or inventing per-node handshake failures.
                for health in state.nodes.values_mut() {
                    if health.available == Some(true) {
                        health.available = None;
                        health.latency_ms = None;
                    }
                }
            }
            systemd.progress();
            let mut from_direct = state.main_direct;
            let mut api_failure = false;
            let checked = Round {
                balanced: single.map(|p| p.balanced_nodes()).unwrap_or_default(),
                unresolved: &dns.failed,
                nodes,
                settings: effective,
                scan_reserves: tick >= probes.reserves,
                threshold: settings.failure_threshold,
                stop: &stop,
            }
            .check(
                &mut state,
                &mut active,
                |engine| engine.check(&settings, &volumes),
                |batch| {
                    systemd.progress();
                    single.map_or_else(Vec::new, |process| {
                        sessions::measure(batch, &settings, process, Some(&volumes))
                    })
                },
                |engine, previous| {
                    if let Some(process) = single
                        && let Err(error) = process.select(engine.map(|e| &e.node))
                    {
                        api_failure = true;
                        return Err(error);
                    }
                    let retired = relay.set_named(
                        engine.and(single).map(|process| process.route()),
                        engine.map_or("", |e| &e.node.name),
                        engine.and_then(|e| {
                            settings
                                .connection_pacing
                                .filter(|p| p.applies_to(&e.node.outbound))
                        }),
                        single
                            .map(|process| process.service_ports.clone())
                            .unwrap_or_default(),
                    )?;
                    if std::mem::take(&mut from_direct) {
                        if let Some(retired) = retired {
                            retired.finish();
                        }
                    } else if let (Some(current), Some(retired)) = (previous, retired)
                        && let Some(task) = retired
                            .drain(current.engine, Duration::from_secs(settings.drain_seconds))
                    {
                        draining.push((current.node, task));
                    }
                    Ok(())
                },
                now,
            );
            if api_failure {
                restart!();
            }
            let full = checked?;
            let was_direct = state.main_direct;
            state.main_direct = !stop.load(Ordering::Relaxed)
                && pool.single.is_some()
                && direct::allowed(effective, &state);
            if let Some(process) = pool.single.as_mut()
                && process.balance(effective, nodes, &state).is_err()
            {
                restart!();
            }
            let single = pool.single.as_ref();
            systemd.progress();
            if let Some(process) = single.filter(|_| state.main_direct) {
                relay.attach_direct(process.route(), &process.service_ports)?;
            } else if active.is_none() {
                relay.set(None)?;
            }
            direct::record_transition(&mut state, was_direct, now()?);
            reset_services |= was_direct != state.main_direct
                || previous_node.as_ref() != active.as_ref().map(|current| &current.node);
            let traffic = single.and_then(|p| p.stats().ok()).unwrap_or_default();
            for (name, health) in &mut state.nodes {
                (health.upload_bytes, health.download_bytes) = traffic.get(name).copied().unzip();
            }
            draining.retain(|(node, task)| {
                !task.finished() && can_drain(node, nodes, &settings, &state)
            });
            if stop.load(Ordering::Relaxed) {
                state = paths.load_state()?;
                break;
            }
            if full {
                probes.reserves =
                    Instant::now() + Duration::from_secs(settings.reserve_interval_seconds);
            }
            if !notifications.enabled {
                state.pending.clear();
            }
            state.updated_at = now()?;
            state.check_expiry(&settings, state.updated_at);
            diagnostics.select_route(
                active.as_ref().map(|current| &current.node),
                &mut state,
                Instant::now(),
            );
            #[cfg(target_os = "linux")]
            if let Some(guard) = &gateway {
                let ready =
                    single.filter(|_| !state.paused && (active.is_some() || state.main_direct));
                guard.update(ready, &mut state, now()?);
            }
            let next_retry = single
                .filter(|_| state.internet != Some(false))
                .and_then(|_| state.nodes.values().filter_map(|h| h.retry_at).min());
            let delay = next_retry.map_or(settings.interval_seconds, |t| {
                settings
                    .interval_seconds
                    .min(t.saturating_sub(state.updated_at))
            });
            probes.active = Instant::now() + Duration::from_secs(delay);
            checkpoint(paths, &server, &settings, &mut state, &data, vec![])?;
        }
        if !stop.load(Ordering::Relaxed) {
            if state.internet != Some(false) && !settings.services.is_empty() {
                let before = state.services.clone();
                let nodes = inventory(&data);
                let changes = services.check(
                    &mut state,
                    &settings,
                    pool.single.as_ref(),
                    nodes,
                    active.as_ref().map(|current| &current.engine),
                    &stop,
                    reset_services,
                );
                reset_services = false;
                match changes {
                    Ok(events) => {
                        let changed = !events.is_empty() || before != state.services;
                        for event in events {
                            if notifications.enabled {
                                state
                                    .pending_services
                                    .retain(|e| e.service != event.service);
                                state.pending_services.push(event.clone());
                            }
                            state.history.push(event);
                        }
                        if changed {
                            checkpoint(paths, &server, &settings, &mut state, &data, vec![])?;
                        }
                    }
                    Err(_) => restart!(),
                }
            }
            let proxy = active
                .as_ref()
                .filter(|_| state.last_probe == Some(true))
                .map(|current| &current.engine.client);
            let geo_changed = geo.poll(
                &settings,
                &mut state,
                now()?,
                pool.single.as_ref(),
                active.as_ref().map(|current| &current.node),
            );
            if updates.poll(&settings, &mut state, now()?) || geo_changed {
                checkpoint(paths, &server, &settings, &mut state, &data, vec![])?;
            }
            bot.drive(&settings, proxy, &notifier);
            let telegram_control = state.telegram_control;
            notifications.deliver_due(paths, &mut state, Instant::now(), now()?, |event| {
                systemd.progress();
                notifications::deliver(&settings, event, proxy, telegram_control)
            })?;
            let timestamp = now()?;
            if state.webhooks.deadline().is_some_and(|t| t <= timestamp) {
                state.webhooks.deliver_one(&settings, proxy, timestamp);
                paths.save_state(&mut state)?;
            }
            systemd.progress();
            controls.measure_paths(&settings, &pool, inventory(&data), &state, &notifier);
            controls.probe(&settings, &pool, inventory(&data), &state);
            // Coalesce client churn so a busy proxy cannot turn every accept into a SQLite write.
            if Instant::now() >= next_snapshot {
                let live = relay.sessions.counts();
                if live != state.active_sessions {
                    state.active_sessions = live;
                    paths.save_state(&mut state)?;
                }
                next_snapshot = Instant::now() + Duration::from_millis(200);
                snapshot_pending = false;
            } else {
                snapshot_pending = true;
            }
            state.pacing = relay.sessions.pacing_stats();
            server.update(&settings, &state, inventory(&data));
        }
        // Return to the primary deadlines between diagnostic requests, even if several are overdue.
        if !stop.load(Ordering::Relaxed)
            && let Some(current) = &active
            && let Some(check) = diagnostics.due(Instant::now())
        {
            let passed = current
                .engine
                .latency(&check.url, Duration::from_secs(settings.timeout_seconds))
                .is_some();
            check.complete(&mut state, passed, Instant::now(), now()?);
            paths.save_state(&mut state)?;
        }
        if !stop.load(Ordering::Relaxed) {
            let mut next = probes.next_round().min(refresh);
            if let Some(deadline) = dns.next() {
                next = next.min(deadline);
            }
            if snapshot_pending {
                next = next.min(next_snapshot);
            }
            if state.internet != Some(false)
                && let Some(service) = services.next()
            {
                next = next.min(service);
            }
            if let Some(diagnostic) = diagnostics.next() {
                next = next.min(diagnostic);
            }
            if let Some(deadline) = notifications.deadline(&state) {
                next = next.min(deadline);
            }
            if let Some(deadline) = bot.deadline() {
                next = next.min(deadline);
            }
            if controls.pending() {
                continue;
            }
            if let Some(deadline) = state.webhooks.deadline() {
                next =
                    next.min(Instant::now() + Duration::from_secs(deadline.saturating_sub(now()?)));
            }
            match sleep.recv_timeout(
                next.saturating_duration_since(Instant::now())
                    .min(systemd.max_sleep()),
            ) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    }
    systemd.stopping();
    #[cfg(target_os = "linux")]
    drop(gateway);
    state.intercept = crate::intercept::Status::Disabled;
    state.intercept_checks = None;
    relay.set(None)?;
    drop(draining);
    state.active_sessions.clear();
    state.status = "stopped".into();
    state.telegram_control = crate::storage::TelegramControl::Disabled;
    state.main_direct = false;
    state.paused = false;
    state.updated_at = now()?;
    let stopping = webhooks::event(
        &settings,
        "proxywatch.stopping",
        state.updated_at,
        json!({}),
    );
    checkpoint(paths, &server, &settings, &mut state, &data, vec![stopping])?;
    // Bound shutdown time even when a receiver is offline. Other deliveries survive restart.
    let until = Instant::now() + Duration::from_secs(3);
    settings.timeout_seconds = settings.timeout_seconds.min(1);
    while Instant::now() < until {
        let timestamp = now()?;
        if state.webhooks.deadline().is_none_or(|due| due > timestamp) {
            break;
        }
        state.webhooks.deliver_one(
            &settings,
            active.as_ref().map(|a| &a.engine.client),
            timestamp,
        );
        paths.save_state(&mut state)?;
    }
    #[cfg(target_os = "linux")]
    if let Some(guard) = tun_guard {
        // Keep the fallback in force until Xray has released the TUN device.
        drop(pool);
        guard.clear()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freeze_delays_recovery_only_after_a_confirmed_failure() {
        let mut health = NodeHealth::default();
        let mut probe = |result, t| {
            observe(&mut health, result, 2, t, &[120, 600]);
            (health.available, health.retry_at)
        };
        assert_eq!(probe(Ok(7), 1), (Some(true), None));
        assert_eq!(probe(Err(FailureStage::Handshake), 2), (Some(true), None));
        assert_eq!(
            probe(Err(FailureStage::Handshake), 3),
            (Some(false), Some(123))
        );
        assert_eq!(
            probe(Err(FailureStage::Volume), 123),
            (Some(false), Some(723))
        );
        assert_eq!(probe(Err(FailureStage::Target), 723), (Some(false), None));
        assert_eq!(
            probe(Err(FailureStage::Volume), 724),
            (Some(false), Some(844))
        );
        assert_eq!(probe(Ok(10), 844), (Some(true), None));
        assert_eq!(health.freezes, 0);
    }

    #[test]
    fn cached_subscription_requires_the_same_url_and_hwid_mode() -> Result<()> {
        let source = "https://example.invalid/sub";
        let mut cache: Cache = serde_json::from_value(serde_json::json!({
            "source": source, "data": {"nodes": [], "skipped": []}
        }))?;
        let disabled = crate::subscription_identity::HwidMode::Toggle(false);
        let automatic = crate::subscription_identity::HwidMode::Toggle(true);
        let custom = crate::subscription_identity::HwidMode::Custom("cluster-node".into());
        assert!(cache.matches(source, &disabled));
        assert!(!cache.matches(source, &automatic));
        cache.subscription_hwid = automatic.clone();
        assert!(cache.matches(source, &automatic));
        assert!(!cache.matches(source, &disabled));
        assert!(!cache.matches(source, &custom));
        assert!(!cache.matches("https://example.invalid/other", &automatic));
        Ok(())
    }

    #[test]
    fn old_cache_matches_only_default_source_options() {
        let mut settings = Settings::default();
        assert!(source_options(&settings).is_empty());
        settings.manual_links.push("private-canary".into());
        let initial = source_options(&settings);
        assert!(!initial.is_empty() && !initial.contains("private-canary"));
        settings.subscription_format = subscription::Format::Links;
        let second = source_options(&settings);
        assert_ne!(initial, second);
        settings.subscription_user_agent = Some("agent".into());
        let third = source_options(&settings);
        assert_ne!(second, third);
        settings
            .fallback_subscription_urls
            .push("https://example.invalid".into());
        assert_ne!(third, source_options(&settings));
    }

    #[test]
    fn unresolved_node_is_reported_once_and_stays_out_of_probes() -> Result<()> {
        let mut state = State::default();
        let mut active: Option<Current<()>> = None;
        for tick in 1..=2 {
            Round {
                balanced: vec![],
                nodes: &[],
                unresolved: &[("edge".to_owned(), FailureStage::Address)].into(),
                settings: &Settings::default(),
                scan_reserves: true,
                threshold: 3,
                stop: &AtomicBool::new(false),
            }
            .check(
                &mut state,
                &mut active,
                |_| unreachable!(),
                |_| unreachable!(),
                |_, _| unreachable!(),
                || Ok(tick),
            )?;
        }
        let health = &state.nodes["edge"];
        assert_eq!(health.available, Some(false));
        assert_eq!(
            health.failure_stage,
            Some(crate::storage::FailureStage::Address)
        );
        assert_eq!(state.history.len(), 1);
        Ok(())
    }

    #[test]
    fn internet_loss_does_not_penalize_nodes_and_recovers_without_a_reload() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for code in [503, 503, 204] {
                let (mut client, _) = listener.accept().unwrap();
                let mut buf = [0; 1024];
                assert!(client.read(&mut buf).unwrap() > 0);
                write!(
                    client,
                    "HTTP/1.1 {code} Test\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                )
                .unwrap();
            }
        });
        let mut s = Scenario::default();
        s.settings.routing.direct.push("127.0.0.1/32".into());
        s.settings.internet_check_urls = vec![format!("http://{addr}/")];
        s.settings.freeze_backoff_seconds = vec![60];
        for _ in 0..2 {
            s.check(&[("a", None), ("b", None)], true);
            assert_eq!(s.state.internet, Some(false));
            assert_eq!(s.state.history.len(), 1);
            assert_eq!(s.state.history[0].kind, "internet.down");
            assert!(s.state.pending.is_empty());
            for health in s.state.nodes.values() {
                assert_eq!(
                    (
                        health.failure_stage,
                        health.retry_at,
                        health.failures,
                        health.freezes
                    ),
                    (None, None, 0, 0)
                );
            }
        }
        s.check(&[("a", None), ("b", None)], true);
        server.join().unwrap();
        assert_eq!(s.state.internet, Some(true));
        assert_eq!(s.state.history[1].kind, "internet.up");
        assert_eq!(s.state.history[2].kind, "outage");
        s.check(&[("a", Some(15)), ("b", None)], true);
        assert_eq!(s.state.internet, None);
        assert_eq!(s.state.active.as_deref(), Some("a"));
        assert_eq!(s.state.history.last().unwrap().kind, "recovery");
    }

    #[derive(Default)]
    struct Scenario {
        settings: Settings,
        state: State,
        active: Option<Current<String>>,
        routes: Vec<Option<String>>,
        retired: Vec<String>,
        probes: Vec<String>,
        balanced: Vec<String>,
        batches: Vec<usize>,
        tick: u64,
    }

    impl Scenario {
        fn check(&mut self, nodes: &[(&str, Option<u64>)], full: bool) {
            self.tick += 1;
            let inventory: Vec<_> = nodes
                .iter()
                .map(|(name, _)| Node {
                    name: (*name).into(),
                    outbound: serde_json::Value::Null,
                })
                .collect();
            let measure = |name: &str| nodes.iter().find(|(n, _)| *n == name).unwrap().1;
            self.probes.clear();
            self.batches.clear();
            Round {
                balanced: self.balanced.iter().map(String::as_str).collect(),
                unresolved: &Default::default(),
                nodes: &inventory,
                settings: &self.settings,
                scan_reserves: full,
                threshold: 2,
                stop: &AtomicBool::new(false),
            }
            .check(
                &mut self.state,
                &mut self.active,
                |name| measure(name).ok_or(FailureStage::Target),
                |batch| {
                    self.batches.push(batch.len());
                    batch
                        .iter()
                        .map(|node| {
                            self.probes.push(node.name.clone());
                            measure(&node.name)
                                .ok_or(FailureStage::Target)
                                .map(|latency| Measurement {
                                    engine: node.name.clone(),
                                    latency,
                                })
                        })
                        .collect()
                },
                |route, previous| {
                    if let Some(current) = previous {
                        self.retired.push(current.engine);
                    }
                    self.routes.push(route.cloned());
                    Ok(())
                },
                || Ok(self.tick),
            )
            .unwrap();
        }
    }

    #[test]
    fn balance_members_are_checked_between_reserve_rounds() {
        let mut scenario = Scenario::default();
        let nodes = [("a", Some(3)), ("b", Some(5)), ("c", Some(9))];
        scenario.check(&nodes, true);
        scenario.balanced = vec!["a".into(), "b".into()];
        scenario.check(&nodes, false);
        assert_eq!(scenario.probes, ["b"]);
        assert_eq!(scenario.state.nodes["a"].checked_at, 2);
        assert_eq!(scenario.state.nodes["c"].checked_at, 1);
    }

    #[test]
    fn batches_are_bounded_and_first_recovery_does_not_wait_for_other_nodes() {
        let mut scenario = Scenario::default();
        let nodes = [
            ("a", Some(9)),
            ("b", Some(7)),
            ("c", Some(6)),
            ("d", Some(5)),
            ("e", Some(4)),
            ("f", Some(3)),
            ("g", Some(2)),
            ("h", Some(1)),
            ("i", Some(8)),
        ];
        scenario.check(&nodes, true);
        assert_eq!(scenario.batches, [4, 4, 1]);
        assert_eq!(scenario.state.active.as_deref(), Some("h"));
        let mut failed = nodes;
        failed[7].1 = None;
        scenario.check(&failed, false);
        scenario.check(&failed, false);
        assert_eq!(scenario.batches, [1, 4, 3]);
        assert_eq!(scenario.state.active.as_deref(), Some("g"));
    }

    #[test]
    fn fastest_is_sticky_and_failback_does_not_require_reserve_failure() {
        let mut scenario = Scenario::default();
        let healthy = [
            ("standby", Some(50)),
            ("primary", Some(12)),
            ("backup", Some(24)),
        ];
        scenario.check(&healthy, true);
        assert_eq!(scenario.state.preferred.as_deref(), Some("primary"));
        assert_eq!(scenario.state.history[0].kind, "snapshot");
        assert_eq!(scenario.state.history[0].changes.len(), 3);
        let changed_rtt = [
            ("standby", Some(14)),
            ("primary", Some(38)),
            ("backup", Some(12)),
        ];
        scenario.check(&changed_rtt, true);
        assert_eq!(scenario.state.active.as_deref(), Some("primary"));

        let failed = [
            ("standby", Some(20)),
            ("primary", None),
            ("backup", Some(12)),
        ];
        scenario.check(&failed, false);
        assert_eq!(scenario.state.active.as_deref(), Some("primary"));
        assert_eq!(scenario.state.last_probe, Some(false));
        assert!(scenario.probes.is_empty());
        scenario.check(&failed, false);
        assert_eq!(scenario.state.active.as_deref(), Some("backup"));
        assert!(scenario.retired.is_empty());
        assert_eq!(scenario.probes, ["backup", "standby"]);
        let event = scenario.state.history.last().unwrap();
        assert_eq!(event.kind, "switch");
        assert_eq!(event.changes, [("primary".into(), false)]);
        assert_eq!((event.available, event.total), (2, 3));
        scenario.check(&healthy, false);
        assert_eq!(scenario.state.active.as_deref(), Some("backup"));
        scenario.check(&healthy, true);
        assert_eq!(scenario.state.active.as_deref(), Some("primary"));
        let event = scenario.state.history.last().unwrap();
        assert_eq!(event.kind, "failback");
        assert_eq!(scenario.retired, ["backup"]);
        assert_eq!(event.changes, [("primary".into(), true)]);
        scenario.check(&healthy, true);
        assert_eq!(scenario.state.history.len(), 3);
    }

    #[test]
    fn retired_routes_require_an_unchanged_allowed_healthy_profile() {
        let mut scenario = Scenario::default();
        let both = [("A", Some(1)), ("B", Some(2))];
        scenario.check(&both, true);
        let first = scenario.active.as_ref().unwrap().node.clone();
        assert!(can_drain(
            &first,
            std::slice::from_ref(&first),
            &scenario.settings,
            &scenario.state
        ));
        assert!(!can_drain(&first, &[], &scenario.settings, &scenario.state));
        let changed = Node {
            name: first.name.clone(),
            outbound: serde_json::json!({}),
        };
        assert!(!can_drain(
            &first,
            &[changed],
            &scenario.settings,
            &scenario.state
        ));
        scenario.settings.excluded_nodes = vec![first.name.clone()];
        assert!(!can_drain(
            &first,
            std::slice::from_ref(&first),
            &scenario.settings,
            &scenario.state
        ));
        scenario.check(&both, true);
        assert!(scenario.retired.is_empty());
        scenario.settings.excluded_nodes.clear();
        scenario.check(&[("A", None), ("B", Some(2))], true);
        assert!(!can_drain(
            &first,
            std::slice::from_ref(&first),
            &scenario.settings,
            &scenario.state
        ));
    }

    #[test]
    fn standby_changes_and_total_outage_are_distinct_and_do_not_repeat_after_restart() {
        let mut scenario = Scenario::default();
        scenario.check(&[("A", Some(1)), ("B", Some(2))], true);
        let lost_b = [("A", Some(4)), ("B", None)];
        scenario.check(&lost_b, true);
        scenario.check(&lost_b, false);
        assert_eq!(
            scenario.state.history.last().unwrap().changes,
            [("B".into(), false)]
        );
        scenario.check(&lost_b, true);
        scenario.check(&[("A", Some(3)), ("B", Some(1))], true);
        assert_eq!(
            scenario.state.history.last().unwrap().changes,
            [("B".into(), true)]
        );
        assert_eq!(scenario.state.active.as_deref(), Some("A"));
        let offline = [("A", None), ("B", None)];
        scenario.check(&offline, false);
        scenario.check(&offline, false);
        assert_eq!(scenario.state.history.last().unwrap().available, 0);
        assert_eq!(scenario.state.history.last().unwrap().changes.len(), 2);
        scenario.check(&offline, true);
        scenario.check(&[("A", None), ("B", Some(2))], false);
        scenario.active = None;
        scenario.check(&[("A", None), ("B", Some(2))], true);
        assert_eq!(
            scenario
                .state
                .history
                .iter()
                .map(|event| event.kind.as_str())
                .collect::<Vec<_>>(),
            ["snapshot", "nodes", "nodes", "outage", "recovery"]
        );
        assert_eq!(scenario.state.pending.len(), 1);
        assert_eq!(scenario.state.pending[0].kind, "snapshot");
        assert_eq!(scenario.state.preferred.as_deref(), Some("A"));
    }

    #[test]
    fn migrating_an_active_installation_reports_the_first_inventory_once() {
        for (old, kind) in [("A", "snapshot"), ("B", "switch")] {
            let mut scenario = Scenario::default();
            scenario.state.active = Some(old.into());
            let nodes = [("A", Some(1)), ("B", Some(2)), ("C", None)];
            scenario.check(&nodes, true);
            scenario.check(&nodes, true);
            assert_eq!(scenario.state.pending.len(), 1);
            assert_eq!(scenario.state.pending[0].kind, kind);
            assert_eq!(scenario.state.pending[0].changes.len(), 3);
        }
    }

    #[test]
    fn exclusions_filter_probes_failover_and_refreshed_inventory() {
        let mut scenario = Scenario::default();
        let healthy = [
            ("excluded", Some(1)),
            ("allowed", Some(3)),
            ("backup", Some(4)),
        ];
        scenario.check(&healthy, true);
        scenario.settings.excluded_nodes = vec!["excluded".into()];
        scenario.check(&healthy, true);
        assert_eq!(scenario.state.active.as_deref(), Some("allowed"));
        assert!(!scenario.probes.iter().any(|name| name == "excluded"));
        assert!(!scenario.state.nodes.contains_key("excluded"));
        scenario.check(&[("excluded", Some(1)), ("backup", Some(4))], true);
        assert_eq!(scenario.state.active.as_deref(), Some("backup"));
        scenario.check(&[("excluded", Some(1))], true);
        assert!(scenario.state.outage && scenario.probes.is_empty());
        assert_eq!(scenario.routes.last(), Some(&None));
        scenario.check(&[("excluded", Some(1)), ("new", Some(5))], true);
        assert_eq!(scenario.state.active.as_deref(), Some("new"));
    }

    #[test]
    fn missing_or_failed_fixed_node_never_falls_back() {
        let mut scenario = Scenario::default();
        scenario.settings.fixed_node = Some("fixed".into());
        let healthy = [("other", Some(1)), ("fixed", Some(50))];
        scenario.check(&healthy, true);
        assert_eq!(scenario.probes, ["fixed"]);
        assert_eq!(scenario.state.active.as_deref(), Some("fixed"));
        let failed = [("other", Some(1)), ("fixed", None)];
        scenario.check(&failed, false);
        scenario.check(&failed, false);
        assert!(scenario.state.outage && scenario.state.active.is_none());
        scenario.check(&[("renamed", Some(1))], true);
        assert!(scenario.state.outage && scenario.probes.is_empty());
        scenario.check(&healthy, true);
        assert_eq!(scenario.probes, ["fixed"]);
        assert_eq!(scenario.state.active.as_deref(), Some("fixed"));
        assert!(
            scenario
                .routes
                .iter()
                .flatten()
                .all(|route| route == "fixed")
        );
    }

    #[test]
    fn removed_primary_is_replaced_by_fastest_remaining_not_a_failback() {
        let mut scenario = Scenario::default();
        scenario.check(&[("A", Some(1)), ("B", Some(10)), ("C", Some(5))], true);
        scenario.check(&[("B", Some(10)), ("C", Some(5))], true);
        assert_eq!(scenario.state.preferred.as_deref(), Some("C"));
        assert_eq!(scenario.state.history.last().unwrap().kind, "switch");
        assert!(!scenario.state.nodes.contains_key("A"));
        assert!(scenario.retired.is_empty());
    }
}

#[cfg(test)]
#[path = "../tests/unit/diagnostic_schedule.rs"]
mod diagnostic_schedule_tests;

#[cfg(test)]
#[path = "../tests/unit/notification_schedule.rs"]
mod notification_schedule_tests;

#[cfg(test)]
#[path = "../tests/unit/subscription_watch.rs"]
mod subscription_watch_tests;
