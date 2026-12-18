use super::{
    Cache, Node, Paths, Pool, Settings, State, Subscription, inventory, source_options,
    subscription,
};
use crate::{runtime_text::message, subscription::doh::Resolver};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

// Compare the configured binary, not the path selected at startup. In particular,
// do not run a newly supplied executable to decide whether it needs a restart.
fn restart_fields(old: &Settings, next: &Settings, binary: &str) -> Vec<&'static str> {
    let mut fields = Vec::new();
    macro_rules! compare {
        ($($field:ident),+) => {
            $(if old.$field != next.$field { fields.push(stringify!($field)); })+
        };
    }
    compare!(
        listen_address,
        http_port,
        socks_port,
        mixed_port,
        proxy_auth,
        udp,
        api,
        metrics_listen,
        clash_api,
        intercept,
        tun,
        geo_dir,
        geo_update,
        direct_bypass
    );
    if old.intercept == next.intercept
        && old
            .intercept
            .as_ref()
            .is_some_and(|i| i.scope == crate::intercept::Scope::Selected)
        && crate::intercept::xray::rules(old) != crate::intercept::xray::rules(next)
    {
        fields.push("intercept");
    }
    // Match by name so a reorder can replace routing without moving a socket.
    fn listeners(
        settings: &Settings,
    ) -> std::collections::BTreeMap<&str, crate::routing::ServiceListen> {
        settings
            .services
            .iter()
            .filter_map(|service| Some((service.name.as_str(), service.listen?)))
            .collect()
    }
    if listeners(old) != listeners(next) {
        fields.push("services");
    }
    if next.xray_binary != binary {
        fields.push("xray_binary");
    }
    fields
}

pub(super) enum Rejection {
    Invalid,
    EmptyFilter(crate::node_filter::EmptyFilter),
    Restart(Vec<&'static str>),
    XrayRoutes,
    Failed,
}

impl Rejection {
    fn classify(error: anyhow::Error, otherwise: Self) -> Self {
        match error.downcast::<crate::node_filter::EmptyFilter>() {
            Ok(filter) => Self::EmptyFilter(filter),
            Err(_) => otherwise,
        }
    }

    pub fn response(&self) -> (u16, Value) {
        match self {
            Self::EmptyFilter(error) => (
                400,
                json!({"error":"empty_node_filter","service_index":error.0}),
            ),
            Self::Invalid => (400, json!({"error":"invalid_settings"})),
            Self::Restart(fields) => (409, json!({"error":"restart_required","fields":fields})),
            Self::XrayRoutes => (409, json!({"error":"reload_failed","stage":"xray_routes"})),
            Self::Failed => (409, json!({"error":"reload_failed"})),
        }
    }

    pub fn report(&self) {
        match self {
            Self::EmptyFilter(error) => eprintln!("{error}"),
            Self::Invalid => eprintln!("{}", crate::cli_text::text().invalid_settings),
            Self::Restart(fields) => eprintln!("{}", message!(reload_restart, fields.join(", "))),
            Self::XrayRoutes => eprintln!("{}", crate::cli_text::text().reload_xray_routes),
            Self::Failed => eprintln!("{}", crate::cli_text::text().reload_failed),
        }
    }
}

pub(super) fn fetch(
    settings: &Settings,
    pool: &Pool,
    active: Option<&Node>,
) -> Result<Subscription> {
    // A strict proxy refresh must not inherit a direct or service rule.
    let endpoint = pool
        .single
        .as_ref()
        .zip(active)
        .and_then(|(process, node)| process.probe_endpoint(node));
    if let Some((address, credentials)) = endpoint {
        let mut request = settings.clone();
        request.proxy_auth = Some(credentials);
        subscription::load_via(
            &request,
            Some(crate::relay::Route {
                http: Some(address),
                socks: None,
                mixed: None,
            }),
        )
    } else {
        subscription::load_via(settings, None)
    }
}

pub(super) struct Replacement {
    pub data: Subscription,
    pub dns: Resolver,
    pub cache: Option<Cache>,
    pub notices: Vec<String>,
}

pub(super) struct Change {
    pub settings: Settings,
    pub replacement: Option<Replacement>,
    pub retain_active: bool,
    pub routed: bool,
}

impl Change {
    pub fn apply(
        paths: &Paths,
        old: &Settings,
        binary: &str,
        data: &Option<Subscription>,
        pool: &mut Pool,
        active: Option<&Node>,
    ) -> Result<Self, Rejection> {
        let mut settings: Settings = paths
            .read("settings.json")
            .ok()
            .flatten()
            .ok_or(Rejection::Invalid)?;
        let fields = restart_fields(old, &settings, binary);
        if !fields.is_empty() {
            return Err(Rejection::Restart(fields));
        }
        settings
            .validate_for_save()
            .map_err(|e| Rejection::classify(e, Rejection::Invalid))?;
        crate::geo::check_bootstrap(paths, &settings).map_err(|_| Rejection::Invalid)?;
        settings.xray_binary.clone_from(&old.xray_binary);
        let replacement = Self::prepare_source(paths, old, &settings, pool, active)
            .map_err(|e| Rejection::classify(e, Rejection::Failed))?;
        let nodes = replacement
            .as_ref()
            .map_or_else(|| inventory(data), |r| &r.data.nodes);
        let active = active.filter(|node| {
            settings.allows_node(&node.name)
                && nodes.contains(node)
                && old.node_bypass.get(&node.name) == settings.node_bypass.get(&node.name)
        });
        let routed = nodes != inventory(data)
            || old.balance != settings.balance
            || old.sniffing != settings.sniffing
            || old.allow_direct != settings.allow_direct
            || settings.allow_direct && old.internet_check_urls != settings.internet_check_urls
            || old.routing != settings.routing
            || old.services != settings.services
            || old.node_filter != settings.node_filter
            || old.excluded_nodes != settings.excluded_nodes
            || old.fixed_node != settings.fixed_node
            || old.node_bypass != settings.node_bypass;
        if routed {
            let allowed = pool.allowed(&settings, nodes);
            if let Some(engine) = &mut pool.single {
                engine
                    .reconfigure(&settings, &allowed, active)
                    .map_err(|_| Rejection::XrayRoutes)?;
            } else if !allowed.is_empty() {
                pool.single = Some(
                    crate::single::Single::tracked(
                        paths,
                        &settings,
                        &allowed,
                        pool.sessions.clone(),
                    )
                    .map_err(|_| Rejection::Failed)?,
                );
            }
        }
        Ok(Self {
            settings,
            replacement,
            retain_active: active.is_some(),
            routed,
        })
    }

    fn prepare_source(
        paths: &Paths,
        old: &Settings,
        next: &Settings,
        pool: &Pool,
        active: Option<&Node>,
    ) -> Result<Option<Replacement>> {
        let changed = old.subscription_url != next.subscription_url
            || old.subscription_hwid != next.subscription_hwid
            || old.device_model != next.device_model
            || source_options(old) != source_options(next);
        if !changed
            && !old.filters_changed(next)
            && old.resolve_doh == next.resolve_doh
            && old.node_bypass == next.node_bypass
            && (next.resolve_doh.is_none()
                || (old.excluded_nodes == next.excluded_nodes
                    && old.timeout_seconds == next.timeout_seconds))
        {
            return Ok(None);
        }
        let mut dns = Resolver::new(next)?;
        let cached = if changed {
            None
        } else {
            super::cached_subscription(paths, next)?
        };
        let mut data = match cached {
            Some(data) => data,
            None => fetch(next, pool, active)?,
        };
        let notices = data.take_notices();
        let cache = changed.then(|| Cache {
            source: next.subscription_url.clone(),
            options: source_options(next),
            subscription_hwid: next.subscription_hwid.clone(),
            data: data.clone(),
        });
        next.prepare_inventory(&mut data)?;
        ensure!(!data.nodes.is_empty(), message!(no_usable_profiles));
        dns.replace(&mut data.nodes);
        if !dns.failed.is_empty() {
            data.nodes.first().context(message!(no_usable_profiles))?;
        }
        Ok(Some(Replacement {
            data,
            dns,
            cache,
            notices,
        }))
    }
}

impl Replacement {
    pub fn record(
        &self,
        paths: &Paths,
        settings: &Settings,
        state: &mut State,
        at: u64,
    ) -> Vec<Value> {
        // Publish the cache only after the live transaction commits. A cache
        // for the previous source won't match if this optional write fails.
        if let Some(cache) = &self.cache
            && paths.write("subscription.json", cache).is_err()
        {
            eprintln!("{}", message!(reload_cache));
        }
        state.update_panel(
            settings,
            self.data.metadata.clone(),
            self.notices.clone(),
            at,
        );
        if settings.subscription_url.is_empty() {
            return Vec::new();
        }
        vec![crate::webhooks::event(
            settings,
            "subscription.updated",
            at,
            json!({"nodes":self.data.nodes.len()}),
        )]
    }
}

pub(super) fn reconcile(state: &mut State, old: &Settings, settings: &Settings, at: u64) {
    crate::i18n::set_language(settings.language);
    state.restore_watch(settings);
    state.webhooks.reconcile(settings, at);
    if old.filters_changed(settings) {
        state.nodes.retain(|name, _| settings.allows_node(name));
        state.preferred = state
            .preferred
            .take()
            .filter(|name| settings.allows_node(name));
        state.services.retain(|name, status| {
            settings.services.iter().any(|service| {
                service.name == *name
                    && status
                        .active
                        .as_deref()
                        .is_none_or(|n| settings.allows_service_node(service, n))
            })
        });
    }
    if old.fixed_node != settings.fixed_node {
        state.preferred = None;
    }
    state.services.retain(|name, _| {
        settings
            .services
            .iter()
            .any(|s| &s.name == name && old.services.contains(s))
    });
    if old.internet_check_urls != settings.internet_check_urls {
        state.internet = None;
    }
    if old.freeze_backoff_seconds != settings.freeze_backoff_seconds
        || old.check_url != settings.check_url
        || old.control_url != settings.control_url
        || old.volume_check != settings.volume_check
    {
        for health in state.nodes.values_mut() {
            health.retry_at = None;
            health.freezes = 0;
            health.failures = 0;
        }
    }
}
