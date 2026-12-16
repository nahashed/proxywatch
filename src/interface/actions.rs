use super::*;
use crate::api::{
    client::monitor_request,
    paths::{Measurement, Outcome, Path, Report},
};
use serde_json::json;
use std::io::Read;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Status,
    Route,
    Refresh,
    Measure,
    Nodes,
    Services,
    History,
    Details,
    Configure,
    Conflict,
    StartService,
    StartTerminal,
    Stop,
    Update,
    Close,
}

pub(super) fn menu(
    settings: &Settings,
    monitor_running: bool,
    running: bool,
    installed: bool,
    conflict: bool,
) -> Vec<Action> {
    use Action::*;
    let mut entries = vec![Status];
    if monitor_running && settings.api.listen.is_some() {
        entries.push(Route);
        if !settings.subscription_url.is_empty() {
            entries.push(Refresh);
        }
        entries.push(Measure);
    }
    entries.extend([Nodes, Services, History, Details, Configure]);
    if conflict {
        entries.push(Conflict);
    }
    if running {
        entries.push(Stop);
    } else if !conflict {
        entries.push(if installed {
            StartService
        } else {
            StartTerminal
        });
    }
    entries.extend([Update, Close]);
    entries
}

impl Action {
    fn label(self, lang: Language) -> String {
        let now = tui!(lang, now_group);
        let view = tui!(lang, view_group);
        let settings = tui!(lang, settings);
        let service = tui!(lang, service_group);
        let (group, title) = match self {
            Self::Status => (now, tui!(lang, refresh)),
            Self::Route => (now, tui!(lang, select_route)),
            Self::Refresh => (now, tui!(lang, refresh_subscription)),
            Self::Measure => (now, tui!(lang, measure_paths)),
            Self::Nodes => (view, tui!(lang, nodes)),
            Self::Services => (view, tui!(lang, view_services)),
            Self::History => (view, tui!(lang, history)),
            Self::Details => (view, tui!(lang, details)),
            Self::Configure => (settings, tui!(lang, configure)),
            Self::Conflict => (settings, tui!(lang, resolve_ports)),
            Self::StartService => (service, tui!(lang, start_service)),
            Self::StartTerminal => (service, tui!(lang, start_terminal)),
            Self::Stop => (service, tui!(lang, stop_monitor)),
            Self::Update => (service, tui!(lang, update_version)),
            Self::Close => return tui!(lang, close).into(),
        };
        format!("{group} · {title}")
    }
}

impl Interface {
    pub(super) fn action(&self, actions: &[Action]) -> Result<Option<Action>> {
        let labels: Vec<_> = actions.iter().map(|a| a.label(self.language)).collect();
        Ok(self
            .select(tui!(self.language, action), &labels, 0)?
            .map(|index| actions[index]))
    }

    pub(super) fn services(&self, settings: &Settings, state: &State, running: bool) -> Result<()> {
        let lang = self.language;
        self.screen(tui!(lang, view_services))?;
        if state.services.is_empty() {
            self.hint(if settings.services.is_empty() {
                tui!(lang, no_services)
            } else {
                tui!(lang, pending)
            })?;
        } else if !running {
            self.hint(tui!(lang, last_snapshot))?;
        }
        // The JSON and metrics use the same one-based snapshot order.
        for (index, (name, state)) in state.services.iter().enumerate() {
            self.hint(&routing_menu::service_status(lang, index + 1, name, state))?;
            if let Some(service) = settings.services.iter().find(|s| &s.name == name) {
                for (_, port) in service.listeners() {
                    self.line(&configured_endpoint(settings, port))?;
                }
            }
        }
        self.pause()
    }

    pub(super) fn refresh_subscription(&self, paths: &Paths) -> Result<()> {
        let lang = self.language;
        self.screen(tui!(lang, refresh_subscription))?;
        if monitor_request(paths, "/v1/refresh", Some(json!({})))
            .is_ok_and(|r| r.status().is_success())
        {
            self.hint(tui!(lang, refresh_requested))?;
        } else {
            self.hint(tui!(lang, request_failed))?;
        }
        self.pause()
    }

    pub(super) fn measure_paths(&self, paths: &Paths) -> Result<()> {
        let lang = self.language;
        self.screen(tui!(lang, measure_paths))?;
        self.hint(tui!(lang, measure_help))?;
        let url = Password::with_theme(&self.theme)
            .with_prompt(tui!(lang, measure_url))
            .allow_empty_password(true)
            .interact_on(&self.terminal)?;
        if url.is_empty() {
            return Ok(());
        }
        if !valid_target(&url) {
            self.hint(tui!(lang, measure_invalid))?;
            return self.pause();
        }
        let direct = match self.select(
            tui!(lang, measure_routes),
            &[
                tui!(lang, nodes_only),
                tui!(lang, include_direct),
                tui!(lang, back),
            ],
            0,
        )? {
            Some(0) => false,
            Some(1) => {
                self.hint(tui!(lang, direct_warning))?;
                if !self.confirm(tui!(lang, confirm_direct), false)? {
                    return Ok(());
                }
                true
            }
            _ => return Ok(()),
        };
        self.hint(tui!(lang, measuring))?;
        let body = json!({"url": url, "direct": direct});
        let result = monitor_request(paths, "/v1/paths", Some(body));
        match result {
            Ok(response) if response.status() == reqwest::StatusCode::CONFLICT => {
                self.hint(tui!(lang, measure_busy))?
            }
            Ok(response) if response.status().is_success() => {
                let report = serde_json::from_reader::<_, Report>(response.take(16 * 1024 * 1024));
                if let Ok(report) = report
                    && report.schema_version == 1
                    && !report.results.is_empty()
                {
                    for row in &report.results {
                        self.hint(&measurement(row))?;
                    }
                } else {
                    self.hint(tui!(lang, request_failed))?;
                }
            }
            _ => self.hint(tui!(lang, request_failed))?,
        }
        self.pause()
    }

    pub(super) fn update_version(&self) -> Result<()> {
        let lang = self.language;
        self.screen(tui!(lang, update_version))?;
        self.hint(tui!(lang, update_warning))?;
        if self.confirm(tui!(lang, confirm_update), false)? {
            if let Err(error) = crate::update::run(false) {
                self.hint(&error.to_string())?;
            }
            self.pause()?;
        }
        Ok(())
    }
}

fn valid_target(raw: &str) -> bool {
    !raw.chars().any(char::is_control)
        && Url::parse(raw).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
        })
}

fn measurement(row: &Measurement) -> String {
    let t = crate::cli_text::text();
    let path = match row.path {
        Path::Node => format!("{} {}", t.path_node, row.index.unwrap_or_default()),
        Path::Direct => t.direct.into(),
        Path::Fragment => "fragment".into(),
        Path::Mark => "mark".into(),
        Path::Socks => "SOCKS".into(),
    };
    let outcome = match row.result {
        Outcome::Ok => t.success,
        Outcome::Failed => t.failed,
        Outcome::Timeout => t.timeout,
        Outcome::Backoff => t.backoff,
        Outcome::Unavailable => t.unavailable,
    };
    let mut line = format!("{path} · {outcome}");
    if let Some(ms) = row.ttfb_ms {
        line.push_str(&format!(" · {} {ms}", t.ttfb));
    }
    if let Some(speed) = row.kilobytes_per_second {
        line.push_str(&format!(" · {speed:.1} {}", t.speed));
    }
    line
}

#[cfg(test)]
#[path = "../../tests/unit/actions.rs"]
mod tests;
