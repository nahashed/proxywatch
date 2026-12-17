use super::*;
use crate::storage::FailureStage;

fn headline(lang: Language, state: &State, running: bool) -> &'static str {
    if !running {
        return tui!(lang, stopped);
    }
    match state.status.as_str() {
        "healthy" if state.paused => tui!(lang, switching_paused),
        "healthy" => tui!(lang, healthy),
        "degraded" => tui!(lang, degraded),
        "outage" => tui!(lang, outage),
        "starting" | "stopped" | "" => tui!(lang, starting),
        _ => tui!(lang, unknown),
    }
}

pub(super) fn telegram_control(lang: Language, state: &State, running: bool) -> &'static str {
    use crate::storage::TelegramControl;
    match state.telegram_control {
        TelegramControl::Running if running => tui!(lang, control_running),
        TelegramControl::Conflict if running => tui!(lang, control_conflict),
        _ => tui!(lang, control_disabled),
    }
}

fn guidance(lang: Language, state: &State) -> &'static str {
    if state.internet == Some(false) {
        return crate::alert_text::alerts(lang).internet_down;
    }
    let stage = if let Some(active) = &state.active {
        state.nodes.get(active).and_then(|node| node.failure_stage)
    } else {
        // Don't claim that every node failed for the same reason unless we know it.
        let mut failures = state.nodes.values().map(|node| node.failure_stage);
        failures
            .next()
            .flatten()
            .filter(|first| failures.all(|stage| stage == Some(*first)))
    };
    match stage {
        Some(FailureStage::Address) => tui!(lang, address_help),
        Some(FailureStage::Handshake) => tui!(lang, handshake_help),
        Some(FailureStage::Target) => tui!(lang, target_help),
        Some(FailureStage::Volume) => tui!(lang, volume_help),
        None if state.nodes.is_empty() => tui!(lang, inventory_help),
        None => tui!(lang, nodes_help),
    }
}

fn rows(
    lang: Language,
    settings: &Settings,
    state: &State,
    running: bool,
    listeners: Option<(IpAddr, [Option<u16>; 3])>,
    width: u16,
) -> Vec<String> {
    let compact = |text: &str| {
        truncate_str(text, usize::from(width.saturating_sub(1)).max(1), "…").into_owned()
    };
    let mut heading = format!("Proxywatch · {}", headline(lang, state, running));
    if running
        && state.updated_at > 0
        && matches!(state.status.as_str(), "healthy" | "degraded" | "outage")
    {
        let age = elapsed_label(lang, now(), state.updated_at);
        if console::measure_text_width(&heading) + 3 + console::measure_text_width(&age)
            < usize::from(width)
        {
            heading.push_str(" · ");
            heading.push_str(&age);
        }
    }
    let live = running && matches!(state.status.as_str(), "healthy" | "degraded");
    let active = state
        .active
        .as_deref()
        .filter(|_| live)
        .map(display_text)
        .unwrap_or_else(|| tui!(lang, no_active).to_owned());
    let target = target_label(lang, &settings.check_url);
    let check = if live && let Some(passed) = state.last_probe {
        tui!(lang, check_result, probe_label(lang, passed), target)
    } else {
        tui!(lang, check_target, target)
    };
    let mut lines = vec![
        compact(&heading),
        if running && state.main_direct {
            compact(tui!(lang, main_direct_active))
        } else {
            compact(&tui!(lang, active_node, active))
        },
        compact(&check),
    ];
    let (address, ports) = listeners.unwrap_or((settings.listen_address, settings.ports()));
    lines.extend(ports_label(address, ports).lines().map(compact));
    if settings.telegram.is_some()
        || state.telegram_control != crate::storage::TelegramControl::Disabled
    {
        lines.push(compact(telegram_control(lang, state, running)));
    }
    lines
}

impl Interface {
    // Keep the recommended action visible when a narrow terminal wraps the reason.
    pub(super) fn hint(&self, text: &str) -> Result<()> {
        let width = usize::from(self.terminal.size().1.saturating_sub(1)).max(1);
        let mut line = String::new();
        for word in text.split_whitespace() {
            if !line.is_empty()
                && console::measure_text_width(&line) + 1 + console::measure_text_width(word)
                    > width
            {
                self.line(&line)?;
                line.clear();
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        self.line(&line)
    }

    pub(super) fn overview(
        &self,
        paths: &Paths,
        settings: &Settings,
        state: &State,
        running: bool,
        issues: &[crate::handover::BindIssue],
    ) -> Result<()> {
        self.terminal.clear_screen()?;
        let width = self.terminal.size().1;
        let endpoints = running.then(|| crate::stop::bound_ports(paths)).flatten();
        let summary = rows(self.language, settings, state, running, endpoints, width);
        let title = style(&summary[0]).for_stderr().bold();
        let title = match (running, state.status.as_str()) {
            (true, "healthy") if !state.paused => title.green(),
            (true, "outage") => title.red(),
            _ => title.yellow(),
        };
        self.line(&title.to_string())?;
        for row in &summary[1..] {
            self.line(row)?;
        }
        if !issues.is_empty() {
            self.hint(self.issue_title(issues))?;
            self.hint(tui!(self.language, ports_help))?;
        } else if running && matches!(state.status.as_str(), "degraded" | "outage") {
            self.hint(guidance(self.language, state))?;
        }
        self.line("")
    }
}

#[cfg(test)]
#[path = "../../tests/unit/overview.rs"]
mod tests;
