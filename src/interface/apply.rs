use super::*;
use crate::{api::client, user_service::UserService};

impl Interface {
    pub(super) fn confirm_discard(
        &self,
        draft: &Settings,
        previous: Option<&Settings>,
    ) -> Result<bool> {
        if previous.is_some_and(|saved| saved != draft) {
            self.confirm(tui!(self.language, confirm_discard), false)
        } else {
            Ok(true)
        }
    }

    // Only an explicit confirmation for the same verified instance yields a PID.
    // A standalone 'run' can also belong to a container or another supervisor.
    pub(super) fn apply_saved(
        &self,
        paths: &Paths,
        settings: &Settings,
        service: Option<&UserService<'_>>,
    ) -> Result<Option<u32>> {
        let lang = self.language;
        self.line(tui!(lang, applying))?;
        match client::reload_saved(paths) {
            Ok(()) => self.line(tui!(lang, applied_saved))?,
            Err(error) => match error.downcast_ref::<client::RestartRequired>() {
                Some(required) => {
                    self.line(&tui!(lang, restart_fields, required.fields().join(", ")))?;
                    if let Some(service) = service.filter(|s| s.active())
                        && let Some(pid) = service.pid()
                        && crate::handover::lock_owner_pid(paths) == Some(pid)
                    {
                        if self.confirm_restart(paths, settings, service, pid)? {
                            return Ok(Some(pid));
                        }
                    } else {
                        self.line(tui!(lang, restart_manual))?;
                    }
                }
                None => {
                    // Only show the client's summary, never the response or cause chain.
                    self.line(&error.to_string())?;
                    self.line(tui!(lang, apply_unconfirmed))?;
                }
            },
        }
        self.pause()?;
        Ok(None)
    }

    fn confirm_restart(
        &self,
        paths: &Paths,
        settings: &Settings,
        service: &UserService<'_>,
        pid: u32,
    ) -> Result<bool> {
        let lang = self.language;
        let label = service_label(lang, service.scope());
        self.line(tui!(lang, restart_warning))?;
        if !self.confirm(&tui!(lang, restart_confirm, label), false)? {
            self.line(tui!(lang, restart_deferred))?;
            return Ok(false);
        }
        if paths.load_settings().is_ok_and(|saved| saved == *settings)
            && service.activation_matches(settings)
            && crate::handover::external_bind_issues(paths, settings, self.explicit_directory)
                .is_empty()
            && crate::handover::lock_owner_pid(paths) == Some(pid)
        {
            return Ok(true);
        }
        self.line(tui!(lang, restart_changed))?;
        Ok(false)
    }

    pub(super) fn json_options(&self, settings: &Settings) -> Result<()> {
        let lang = self.language;
        let rows = json_rows(lang, settings);
        let mut labels = vec![tui!(lang, back)];
        labels.extend(rows.iter().map(|(label, _)| label.as_str()));
        let mut selected = 0;
        loop {
            self.screen(tui!(lang, json_options))?;
            self.line(tui!(lang, json_help))?;
            match self.select(tui!(lang, json_details), &labels, selected)? {
                None | Some(0) => return Ok(()),
                Some(index) => {
                    selected = index;
                    let (summary, guide) = &rows[index - 1];
                    self.settings_guide(tui!(lang, json_options), summary, guide)?;
                }
            }
        }
    }
}

// Use only known labels, counts and numeric limits. Never format the settings
// object: URLs, filters, node names and paths may all contain private data.
pub(super) fn json_rows(lang: Language, settings: &Settings) -> Vec<(String, &'static str)> {
    use crate::{routing::DirectBypass, single::balance::Mode};

    let suffix = if lang == Language::Ru { ".ru" } else { "" };
    let mut rows = Vec::new();
    let mut add = |key: &str, value: &str, guide: &'static str| {
        rows.push((format!("{key} · {value} · docs/{guide}{suffix}.md"), guide));
    };
    let toggle = |value| enabled(lang, value);
    let off = toggle(false);
    let api = match settings.api.listen.as_deref() {
        None => off,
        Some("unix") => "Unix",
        Some(_) => "TCP",
    };
    add("api", api, "automation");
    add(
        "clash_api",
        toggle(settings.clash_api.is_some()),
        "automation",
    );
    add(
        "metrics_listen",
        toggle(settings.metrics_listen.is_some()),
        "alerts",
    );
    add("webhooks", &settings.webhooks.len().to_string(), "alerts");
    let hours = settings.update_check_hours.map(|h| h.to_string());
    add(
        "update_check_hours",
        hours.as_deref().unwrap_or(off),
        "install",
    );
    add(
        "resolve_doh",
        toggle(settings.resolve_doh.is_some()),
        "checks",
    );
    let wireguard = settings
        .manual_links
        .iter()
        .filter(|link| {
            link.split_once("://").is_some_and(|(scheme, _)| {
                scheme.eq_ignore_ascii_case("wireguard") || scheme.eq_ignore_ascii_case("wg")
            })
        })
        .count();
    if wireguard > 0 {
        add(
            "manual_links (WireGuard)",
            &wireguard.to_string(),
            "subscriptions",
        );
    }
    let control = if settings.control_url == Settings::default().control_url {
        tui!(lang, json_default)
    } else {
        tui!(lang, json_custom)
    };
    add("control_url", control, "checks");
    let delays = &settings.freeze_backoff_seconds;
    let backoff = if delays.is_empty() {
        off.to_owned()
    } else {
        threshold_list(delays)
    };
    add("freeze_backoff_seconds", &backoff, "reference");
    let volume = settings
        .volume_check
        .as_ref()
        .map(|check| tui!(lang, json_volume, check.bytes, check.interval_seconds));
    add("volume_check", volume.as_deref().unwrap_or(off), "checks");
    if let Some(min) = settings
        .volume_check
        .as_ref()
        .and_then(|check| check.min_kbps)
    {
        add("volume_check.min_kbps", &min.to_string(), "checks");
    }
    let pacing = settings
        .connection_pacing
        .as_ref()
        .map(|p| tui!(lang, json_pacing, p.max_new, p.window_ms));
    add(
        "connection_pacing",
        pacing.as_deref().unwrap_or(off),
        "ports",
    );
    let balance = match settings.balance.mode {
        Mode::Off => off.to_owned(),
        Mode::Random => format!("random ({})", settings.balance.max_nodes),
        Mode::RoundRobin => format!("round_robin ({})", settings.balance.max_nodes),
    };
    add("balance", &balance, "routing");
    let filter = &settings.node_filter;
    add(
        "node_filter",
        &format!(
            "include {}, exclude {}",
            filter.include.len(),
            filter.exclude.len()
        ),
        "routing",
    );
    let count = |predicate: fn(&crate::routing::Service) -> bool| {
        settings
            .services
            .iter()
            .filter(|s| predicate(s))
            .count()
            .to_string()
    };
    add(
        "services[].node_filter",
        &count(|s| !s.node_filter.empty()),
        "routing",
    );
    add(
        "services[].fixed_node",
        &count(|s| s.fixed_node.is_some()),
        "routing",
    );
    add(
        "services[].volume_check",
        &count(|s| s.volume_check.is_some()),
        "checks",
    );
    add(
        "geo_update",
        toggle(settings.geo_update.is_some()),
        "routing",
    );
    let bypass = match settings.direct_bypass {
        None => off,
        Some(DirectBypass::Mark { .. }) => "mark",
        Some(DirectBypass::Socks { .. }) => "socks",
        Some(DirectBypass::Fragment { .. }) => "fragment",
    };
    add("direct_bypass", bypass, "zapret");
    add(
        "node_bypass",
        &settings.node_bypass.len().to_string(),
        "zapret",
    );
    add("tun", toggle(settings.tun.is_some()), "tun");
    add(
        "tun.kill_switch",
        toggle(settings.tun.as_ref().is_some_and(|tun| tun.kill_switch)),
        "tun",
    );
    rows
}
