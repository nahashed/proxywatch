use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, ensure};
use console::{Term, style, truncate_str};
use dialoguer::{Input, MultiSelect, Password, Select, theme::ColorfulTheme};
use reqwest::Url;

use crate::{
    i18n::Language,
    notifications::{Alert, event_label, timestamp, traffic_size},
    storage::{
        DiagnosticResource, MAX_DIAGNOSTIC_INTERVAL_SECONDS, MAX_DRAIN_SECONDS, PRESETS, Paths,
        ProxyAuth, RefreshRoute, Settings, Smtp, State, Telegram,
    },
    subscription::{Format, Metadata, SkippedNode},
    subscription_identity::HwidMode,
};

include!("../locales/en/tui.rs");
include!("../locales/ru/tui.rs");

macro_rules! tui {
    ($language:expr, $message:ident) => {
        match $language {
            Language::En => tui_en!($message),
            Language::Ru => tui_ru!($message),
        }
    };
    ($language:expr, $message:ident, $($args:expr),+ $(,)?) => {
        match $language {
            Language::En => format!(tui_en!($message), $($args),+),
            Language::Ru => format!(tui_ru!($message), $($args),+),
        }
    };
}

mod actions;
mod apply;
mod browser;
mod dpi;
mod overview;
mod routes;
mod routing_menu;
pub(crate) use routes::list_routes;

use actions::Action;
use browser::NodeBrowser;

pub fn choose_sessions(count: u64) -> Result<Option<crate::api::client::Sessions>> {
    use crate::api::client::Sessions;
    let language = crate::i18n::language();
    let choice = Select::with_theme(&ColorfulTheme::default())
        .with_prompt(tui!(language, sessions_question, count))
        .items([
            tui!(language, keep_sessions),
            tui!(language, close_sessions),
            tui!(language, cancel_route),
        ])
        .default(0)
        .interact_on_opt(&Term::stderr())?;
    Ok(match choice {
        Some(0) => Some(Sessions::Keep),
        Some(1) => Some(Sessions::Close),
        _ => None,
    })
}

pub fn run(paths: &Paths, explicit_directory: bool) -> Result<()> {
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        console::set_colors_enabled(false);
        console::set_colors_enabled_stderr(false);
    }
    let terminal = Term::stderr();
    let mut ui = Interface {
        installer_setup: !explicit_directory
            && std::env::var_os("PROXYWATCH_INSTALL_SETUP").is_some_and(|value| value == "1"),
        explicit_directory,
        language: if paths.has_settings() {
            paths.load_settings()?.language
        } else {
            Language::default()
        },
        terminal,
        theme: ColorfulTheme::default(),
    };
    ensure!(ui.terminal.is_term(), tui!(ui.language, terminal_required));
    if !paths.has_settings() {
        let Some(language) = ui.choose_language()? else {
            return Ok(());
        };
        ui.set_language(language);
        if !ui.setup(paths)? || ui.installer_setup {
            return Ok(());
        }
    }
    loop {
        let settings = paths.load_settings()?;
        ui.set_language(settings.language);
        let mut state = paths.load_state()?;
        let service =
            crate::user_service::UserService::installed(paths.directory(), explicit_directory);
        let monitor_running = crate::stop::running(paths)?;
        if monitor_running {
            crate::automation::refresh_checks(paths, &mut state);
        }
        let running = monitor_running
            || service
                .as_ref()
                .is_some_and(|s| !s.stopped() || s.waiting_for_activation());
        let issues = crate::handover::external_bind_issues(paths, &settings, explicit_directory);
        ui.overview(paths, &settings, &state, monitor_running, &issues)?;
        let actions = actions::menu(
            &settings,
            monitor_running,
            running,
            service.is_some(),
            !issues.is_empty(),
        );
        match ui.action(&actions)? {
            Some(Action::Status) => (),
            Some(Action::Route) => ui.select_route(paths, &settings, &state)?,
            Some(Action::Refresh) => ui.refresh_subscription(paths)?,
            Some(Action::Measure) => ui.measure_paths(paths)?,
            Some(Action::Nodes) => ui.nodes(&state)?,
            Some(Action::Services) => ui.services(&settings, &state, monitor_running)?,
            Some(Action::History) => ui.history(&settings, &state)?,
            Some(Action::Details) => ui.details(&settings, &state, monitor_running)?,
            Some(Action::Configure) => {
                ui.edit(paths, settings.clone(), Some(&settings))?;
            }
            Some(Action::Conflict) => {
                let mut draft = settings.clone();
                match ui.resolve_port_conflict(paths, &mut draft, Some(&settings), true)? {
                    PortAction::Edit => {
                        ui.edit(paths, draft, Some(&settings))?;
                    }
                    PortAction::Free => {
                        ui.line(tui!(ui.language, ports_free))?;
                        if ui.confirm(tui!(ui.language, apply_saved), false)? {
                            ui.save(paths, &mut draft, Some(&settings))?;
                        }
                    }
                    PortAction::Back | PortAction::Applied => (),
                }
            }
            Some(Action::Stop) => {
                if ui.confirm(tui!(ui.language, confirm_stop), false)? {
                    match crate::stop::request(paths, explicit_directory) {
                        Ok(message) => ui.line(message)?,
                        Err(error) => ui.line(&error.to_string())?,
                    }
                    ui.pause()?;
                }
            }
            Some(Action::StartService) => {
                if let Some(service) = service
                    && !service.start()
                {
                    ui.line(tui!(ui.language, start_failed))?;
                    ui.pause()?;
                }
            }
            Some(Action::StartTerminal) => {
                if ui.confirm(tui!(ui.language, run_in_terminal), true)? {
                    run_in_terminal(paths, explicit_directory)?;
                }
            }
            Some(Action::Update) => ui.update_version()?,
            Some(Action::Close) | None => return Ok(()),
        }
    }
}

fn run_in_terminal(paths: &Paths, explicit_directory: bool) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let mut command = std::process::Command::new(std::env::current_exe()?);
    if explicit_directory {
        command.arg("--directory").arg(paths.directory());
    }
    Err(command.arg("run").exec().into())
}

enum PortAction {
    Free,
    Back,
    Edit,
    Applied,
}

struct Interface {
    installer_setup: bool,
    explicit_directory: bool,
    language: Language,
    terminal: Term,
    theme: ColorfulTheme,
}

impl Interface {
    fn set_language(&mut self, language: Language) {
        self.language = language;
        crate::i18n::set_language(language);
    }

    fn choose_language(&self) -> Result<Option<Language>> {
        Ok(self
            .select(
                tui!(self.language, language_choice),
                &[tui!(self.language, english), tui!(self.language, russian)],
                usize::from(self.language == Language::Ru),
            )?
            .map(|index| {
                if index == 0 {
                    Language::En
                } else {
                    Language::Ru
                }
            }))
    }

    fn line(&self, text: &str) -> Result<()> {
        Ok(self.terminal.write_line(text)?)
    }

    fn screen(&self, title: &str) -> Result<()> {
        self.terminal.clear_screen()?;
        self.line(&format!("{}\n", style(title).bold()))
    }

    fn select<T: std::fmt::Display>(
        &self,
        title: &str,
        choices: &[T],
        default: usize,
    ) -> Result<Option<usize>> {
        let (height, width) = self.terminal.size();
        let rows: Vec<_> = choices
            .iter()
            .map(|item| menu_line(&item.to_string(), width))
            .collect();
        Ok(Select::with_theme(&self.theme)
            .with_prompt(title)
            .items(&rows)
            .max_length(usize::from(height.saturating_sub(5).clamp(1, 13)))
            .default(default)
            .interact_on_opt(&self.terminal)?)
    }

    fn confirm(&self, title: &str, default: bool) -> Result<bool> {
        Ok(self.select(
            title,
            &[tui!(self.language, yes), tui!(self.language, no)],
            usize::from(!default),
        )? == Some(0))
    }

    fn text(&self, title: &str, current: &str, optional: bool) -> Result<String> {
        let mut prompt = Input::<String>::with_theme(&self.theme)
            .with_prompt(title)
            .allow_empty(optional);
        if !current.is_empty() {
            prompt = prompt.with_initial_text(current);
        }
        Ok(prompt.interact_text_on(&self.terminal)?.trim().to_owned())
    }

    fn secret(&self, title: &str, current: &str) -> Result<String> {
        let prompt = if current.is_empty() {
            title.to_owned()
        } else {
            tui!(self.language, keep_secret, title)
        };
        let input = Password::with_theme(&self.theme)
            .with_prompt(prompt)
            .allow_empty_password(!current.is_empty())
            .interact_on(&self.terminal)?;
        if input.is_empty() {
            Ok(current.to_owned())
        } else {
            Ok(input)
        }
    }

    fn positive(&self, title: &str, current: u64, maximum: u64) -> Result<u64> {
        self.number(title, current, 1, maximum)
    }

    fn number(&self, title: &str, current: u64, minimum: u64, maximum: u64) -> Result<u64> {
        let error = || tui!(self.language, number_range, minimum, maximum);
        let input = Input::<String>::with_theme(&self.theme)
            .with_prompt(title)
            .default(current.to_string())
            .validate_with(|text: &String| {
                text.parse::<u64>()
                    .ok()
                    .filter(|value| (minimum..=maximum).contains(value))
                    .map(|_| ())
                    .ok_or_else(error)
            })
            .interact_text_on(&self.terminal)?;
        input.parse().map_err(|_| anyhow::anyhow!(error()))
    }

    fn pause(&self) -> Result<()> {
        self.line(tui!(self.language, pause))?;
        self.terminal.read_line()?;
        Ok(())
    }

    fn setup(&mut self, paths: &Paths) -> Result<bool> {
        self.screen(tui!(self.language, first_setup))?;
        let mut settings = Settings {
            language: self.language,
            xray_binary: crate::xray_binary::setup_binary(),
            ..Settings::default()
        };
        let source = self.secret(tui!(self.language, first_source), "")?;
        let source = source.trim();
        if source.split_once("://").is_some_and(|(scheme, _)| {
            !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http")
        }) {
            settings.manual_links.push(source.to_owned());
        } else {
            settings.subscription_url = source.to_owned();
            if !self.hwid(&mut settings)? {
                return Ok(false);
            }
        }
        self.identity(&mut settings)?;
        #[cfg(target_os = "android")]
        {
            let (http, socks) = available_ports()?;
            settings.http_port = Some(http);
            settings.socks_port = Some(socks);
        }
        if !self.ports(&mut settings, false)? {
            return Ok(false);
        }
        #[cfg(target_os = "android")]
        {
            self.line(tui!(self.language, android_access))?;
            let address = settings.listen_address;
            if !self.access(&mut settings, address, true)? {
                return Ok(false);
            }
        }
        if !self.checks(&mut settings)? {
            return Ok(false);
        }
        self.line(tui!(self.language, notification_intro))?;
        self.notifications(&mut settings)?;
        self.edit(paths, settings, None)
    }

    fn edit(
        &mut self,
        paths: &Paths,
        mut settings: Settings,
        previous: Option<&Settings>,
    ) -> Result<bool> {
        loop {
            self.screen(tui!(self.language, settings_title))?;
            self.line(&display_text(&settings.instance_name))?;
            self.show_listeners(&settings)?;
            self.show_node_selection(&settings)?;
            self.line(&tui!(
                self.language,
                check_summary,
                target_label(self.language, &settings.check_url),
                settings.interval_seconds,
                settings.failure_threshold
            ))?;
            self.line(&format!(
                "Telegram {} · SMTP {}\n",
                enabled(self.language, settings.telegram.is_some()),
                enabled(self.language, settings.smtp.is_some())
            ))?;
            match self.select(
                tui!(self.language, settings),
                &[
                    if previous.is_some() {
                        tui!(self.language, save_apply)
                    } else {
                        tui!(self.language, save)
                    },
                    tui!(self.language, sources),
                    tui!(self.language, inputs_group),
                    tui!(self.language, routing_menu),
                    tui!(self.language, checks),
                    tui!(self.language, dpi_group),
                    tui!(self.language, tunnels),
                    tui!(self.language, notifications),
                    tui!(self.language, agents_group),
                    tui!(self.language, instance_group),
                    tui!(self.language, json_options),
                    tui!(self.language, discard),
                ],
                0,
            )? {
                Some(0) => {
                    if self.save(paths, &mut settings, previous)? {
                        return Ok(true);
                    }
                }
                Some(1) => self.subscription(&mut settings)?,
                Some(2) => self.input_settings(&mut settings)?,
                Some(3) => match self.select(
                    tui!(self.language, routing_menu),
                    &[
                        tui!(self.language, node_selection),
                        tui!(self.language, service_rules),
                        tui!(self.language, back),
                    ],
                    0,
                )? {
                    Some(0) => self.node_selection(paths, &mut settings)?,
                    Some(1) => self.routing_menu(paths, &mut settings)?,
                    _ => {}
                },
                Some(4) => {
                    if self.checks(&mut settings)? {
                        self.internet_checks(&mut settings)?;
                        self.direct_fallback(&mut settings)?;
                    }
                }
                Some(5) => self.dpi_overview(paths, &settings)?,
                Some(6) => self.settings_guide(
                    tui!(self.language, tunnels),
                    &format!(
                        "TUN · {}\nKill switch · {}",
                        enabled(self.language, settings.tun.is_some()),
                        enabled(
                            self.language,
                            settings.tun.as_ref().is_some_and(|tun| tun.kill_switch)
                        )
                    ),
                    "tun",
                )?,
                Some(7) => self.notifications(&mut settings)?,
                Some(8) => self.settings_guide(
                    tui!(self.language, agents_group),
                    &format!(
                        "API · {}\nClash API · {}\nPrometheus · {}",
                        enabled(self.language, settings.api.listen.is_some()),
                        enabled(self.language, settings.clash_api.is_some()),
                        enabled(self.language, settings.metrics_listen.is_some())
                    ),
                    "automation",
                )?,
                Some(9) => self.instance_settings(&mut settings)?,
                Some(10) => self.json_options(&settings)?,
                _ if self.confirm_discard(&settings, previous)? => return Ok(false),
                _ => continue,
            }
        }
    }

    fn save(
        &self,
        paths: &Paths,
        settings: &mut Settings,
        previous: Option<&Settings>,
    ) -> Result<bool> {
        use crate::user_service::{Applied, Scope, UserService, foreground_command};

        if let Err(error) = paths.validate_settings(settings) {
            self.line(&tui!(self.language, invalid_settings, error))?;
            self.pause()?;
            return Ok(false);
        }
        if let Some(expected) = previous
            && settings.fixed_node != expected.fixed_node
            && crate::stop::running(paths)?
        {
            let mut route_only = expected.clone();
            route_only.fixed_node.clone_from(&settings.fixed_node);
            if route_only == *settings {
                return self.apply_route(
                    paths,
                    expected,
                    settings.fixed_node.as_deref().unwrap_or("auto"),
                );
            }
            if settings.fixed_node.is_some() {
                self.line(tui!(self.language, save_separately))?;
                self.pause()?;
                return Ok(false);
            }
        }
        let service = UserService::installed(paths.directory(), self.explicit_directory);
        if service
            .as_ref()
            .is_some_and(|s| !s.activation_matches(settings))
        {
            self.line(crate::runtime_text::message!(invalid_activation))?;
            self.pause()?;
            return Ok(false);
        }
        match self.resolve_port_conflict(paths, settings, previous, false)? {
            PortAction::Free => (),
            PortAction::Back | PortAction::Edit => return Ok(false),
            PortAction::Applied => return Ok(true),
        }
        let first_setup = previous.is_none();
        // Resolving an unchanged command against the TUI's PATH can turn
        // an otherwise reloadable edit into an xray_binary change.
        let xray_ready = (previous.is_some_and(|old| old.xray_binary == settings.xray_binary)
            && crate::stop::running(paths)?)
            || self.resolve_xray(settings)?;
        if !xray_ready && service.is_some() {
            self.pause()?;
            return Ok(false);
        }
        if !crate::handover::external_bind_issues(paths, settings, self.explicit_directory)
            .is_empty()
        {
            match self.resolve_port_conflict(paths, settings, previous, false)? {
                PortAction::Free => (),
                PortAction::Back | PortAction::Edit => return Ok(false),
                PortAction::Applied => return Ok(true),
            }
        }
        if let Some(expected) = previous {
            paths.update_settings(|| {
                ensure!(
                    paths.load_settings()? == *expected,
                    tui!(self.language, draft_changed)
                );
                Ok(settings.clone())
            })?;
        } else {
            paths.try_first_settings(settings, || Ok(()))?;
        }
        let restart = if !first_setup && crate::stop::running(paths)? {
            let Some(pid) = self.apply_saved(paths, settings, service.as_ref())? else {
                return Ok(true);
            };
            Some(pid)
        } else {
            None
        };
        let outcome = if let Some(service) = service {
            let scope = service.scope();
            let mut applied = match restart {
                Some(pid) => service.restart(pid),
                None => service.apply(first_setup),
            };
            let can_enable = || {
                service.inactive_disabled()
                    && paths.lock().is_ok()
                    && crate::handover::conflicts(settings).is_empty()
            };
            if matches!(applied, Applied::Inactive)
                && scope == Scope::System
                && can_enable()
                && self.confirm(tui!(self.language, enable_system_service), true)?
            {
                if !can_enable() {
                    self.line(tui!(self.language, system_start_changed))?;
                    self.pause()?;
                    return Ok(true);
                }
                applied = service.apply(true);
            }
            Some((scope, applied))
        } else {
            None
        };
        match outcome {
            Some((scope, Applied::Started)) => self.line(&tui!(
                self.language,
                service_started,
                service_label(self.language, scope)
            ))?,
            Some((scope, Applied::Restarted)) => self.line(&tui!(
                self.language,
                service_restarted,
                service_label(self.language, scope)
            ))?,
            Some((scope, Applied::Failed)) => self.line(&tui!(
                self.language,
                service_failed,
                service_label(self.language, scope),
                match scope {
                    #[cfg(not(all(
                        target_os = "linux",
                        target_arch = "mips",
                        target_endian = "little"
                    )))]
                    Scope::User => "systemctl --user status proxywatch.service",
                    Scope::System => crate::user_service::STATUS_COMMAND,
                }
            ))?,
            None if self.installer_setup && first_setup && xray_ready => {
                self.line(tui!(self.language, saved_without_service))?;
                if self.confirm(tui!(self.language, run_in_terminal), false)? {
                    run_in_terminal(paths, self.explicit_directory)?;
                }
                self.line(&tui!(self.language, run_later, foreground_command(None)))?;
            }
            Some((_, Applied::Inactive)) | None => {
                let command =
                    foreground_command(self.explicit_directory.then_some(paths.directory()));
                self.line(&tui!(self.language, saved_foreground, command))?;
            }
        }
        if !self.installer_setup || !first_setup {
            self.pause()?;
        }
        Ok(true)
    }

    fn resolve_xray(&self, settings: &mut Settings) -> Result<bool> {
        let Some((binary, [major, minor, patch])) =
            crate::xray_binary::inspect_binary(&settings.xray_binary)
        else {
            self.line(tui!(self.language, xray_unavailable))?;
            return Ok(false);
        };
        // The service manager can have a different PATH from the interactive shell.
        if let Some(binary) = binary.to_str() {
            settings.xray_binary = binary.to_owned();
        }
        self.line(&tui!(self.language, xray_detected, major, minor, patch))?;
        Ok(true)
    }

    fn issue_title(&self, issues: &[crate::handover::BindIssue]) -> &'static str {
        if issues
            .iter()
            .all(|issue| issue.kind == std::io::ErrorKind::AddrInUse)
        {
            tui!(self.language, ports_in_use)
        } else {
            tui!(self.language, ports_unavailable)
        }
    }

    fn resolve_port_conflict(
        &self,
        paths: &Paths,
        draft: &mut Settings,
        previous: Option<&Settings>,
        from_main: bool,
    ) -> Result<PortAction> {
        use std::io::ErrorKind;
        let mut probe_result: Option<String> = None;
        loop {
            let issues =
                crate::handover::external_bind_issues(paths, draft, self.explicit_directory);
            if issues.is_empty() {
                if let Some(result) = probe_result {
                    // A read-only test never falls through to Save if the conflict vanished meanwhile.
                    self.screen(tui!(self.language, ports_free))?;
                    self.line(&result)?;
                    self.pause()?;
                    return Ok(PortAction::Back);
                }
                return Ok(PortAction::Free);
            }
            self.screen(self.issue_title(&issues))?;
            if let Some(result) = probe_result.take() {
                self.line(&result)?;
            }
            if draft.mixed_port.is_some()
                && draft.listen_address == Ipv4Addr::LOCALHOST
                && cfg!(target_os = "linux")
                && issues.iter().any(|i| i.kind == ErrorKind::AddrInUse)
            {
                self.line(tui!(self.language, mixed_handover))?;
            }
            let inspection = (draft.mixed_port.is_none()
                && issues
                    .iter()
                    .all(|issue| draft.ports().contains(&Some(issue.port)))
                && draft.listen_address == Ipv4Addr::LOCALHOST
                && issues
                    .iter()
                    .any(|issue| issue.kind == ErrorKind::AddrInUse))
            .then(|| crate::xray_listeners::diagnose(draft.http_port, draft.socks_port));
            for issue in &issues {
                self.line(&configured_endpoint(draft, issue.port))?;
                if issue.kind == ErrorKind::AddrInUse {
                    let report = inspection.as_ref().and_then(|report| {
                        report.ports.iter().find(|entry| entry.port == issue.port)
                    });
                    self.port_owner(report)?;
                } else if issue.kind == ErrorKind::PermissionDenied {
                    self.line(tui!(self.language, bind_permission))?;
                } else {
                    self.line(tui!(self.language, bind_unavailable))?;
                }
            }
            let mut choices = vec![
                tui!(self.language, change_ports),
                tui!(self.language, retry_ports),
                if from_main {
                    tui!(self.language, back_to_main)
                } else {
                    tui!(self.language, return_to_settings)
                },
            ];
            let mut handover = None;
            if let Some(report) = &inspection {
                if let Some(count) = report.other_flows.filter(|&count| count != 0) {
                    self.line(&tui!(self.language, other_connections, count))?;
                }
                if let Some(listeners) = &report.listeners {
                    self.line(&tui!(self.language, detected_listeners, listeners.pid))?;
                    self.line(&ports_label(
                        draft.listen_address,
                        [listeners.http, listeners.socks, None],
                    ))?;
                }
                if let Some(blocker) = report.blocker {
                    self.line(blocker.message())?;
                } else if let Some(listeners) = report.listeners.filter(|listeners| !listeners.busy)
                    && issues
                        .iter()
                        .all(|issue| issue.kind == ErrorKind::AddrInUse)
                {
                    if crate::handover::available(paths, self.explicit_directory) {
                        handover = Some(listeners);
                        choices.push(tui!(self.language, test_handover));
                    } else {
                        self.line(tui!(self.language, handover_scope))?;
                    }
                }
            }
            let probe =
                if inspection.is_some() && cfg!(target_os = "linux") && draft.validate().is_ok() {
                    crate::xray_binary::inspect_binary(&draft.xray_binary)
                } else {
                    None
                };
            let probe_action = choices.len();
            if probe.is_some() {
                choices.push(tui!(self.language, test_separately));
            }
            match self.select(tui!(self.language, action), &choices, 0)? {
                Some(0) => {
                    if self.ports(draft, true)? {
                        return Ok(PortAction::Edit);
                    }
                }
                Some(1) => (),
                Some(action) if action == probe_action && probe.is_some() => {
                    let mut test = draft.clone();
                    if let Some(path) = probe.as_ref().and_then(|(path, _)| path.to_str()) {
                        test.xray_binary = path.to_owned();
                    }
                    self.line(tui!(self.language, temporary_probe))?;
                    probe_result = Some(match crate::handover::verify_route(&test) {
                        Ok(()) => tui!(self.language, temporary_passed).to_owned(),
                        Err(error) => error.to_string(),
                    });
                }
                Some(3) if handover.is_some() => {
                    if let Some(listeners) = handover {
                        return self.handover(paths, draft, &listeners, previous);
                    }
                }
                _ => return Ok(PortAction::Back),
            }
        }
    }

    fn port_owner(&self, report: Option<&crate::xray_listeners::PortReport>) -> Result<()> {
        if let Some(report) = report
            && !report.owners.is_empty()
        {
            for owner in &report.owners {
                if let Some(name) = &owner.name {
                    self.line(&tui!(
                        self.language,
                        port_owner,
                        display_text(name),
                        owner.pid
                    ))?;
                } else {
                    self.line(&tui!(self.language, owner_pid, owner.pid))?;
                }
            }
        } else if report.is_some_and(|entry| entry.listening == Some(false)) {
            self.line(tui!(self.language, no_listener))?;
        } else {
            self.line(tui!(self.language, owner_unknown))?;
        }
        if let Some(clients) = report.and_then(|entry| entry.clients) {
            self.line(&tui!(self.language, client_count, clients))?;
        } else {
            self.line(tui!(self.language, clients_unknown))?;
        }
        if let Some(closing) = report.and_then(|entry| entry.closing).filter(|&n| n != 0) {
            self.line(&tui!(self.language, closing_count, closing))?;
        }
        Ok(())
    }

    fn handover(
        &self,
        paths: &Paths,
        settings: &Settings,
        listeners: &crate::xray_listeners::XrayListeners,
        expected_settings: Option<&Settings>,
    ) -> Result<PortAction> {
        use crate::{
            handover::{BootPlan, StartMode, cutover, verify_route},
            user_service::Scope,
        };
        let mut candidate = settings.clone();
        candidate.http_port = listeners.http;
        candidate.socks_port = listeners.socks;
        if !self.resolve_xray(&mut candidate)? {
            self.pause()?;
            return Ok(PortAction::Back);
        }
        let mode = StartMode::detect(paths, self.explicit_directory);
        self.line(tui!(self.language, checking_handover))?;
        if let Err(error) = verify_route(&candidate) {
            self.line(&error.to_string())?;
            self.pause()?;
            return Ok(PortAction::Back);
        }
        self.line(tui!(self.language, route_verified))?;
        self.show_listeners(&candidate)?;
        if StartMode::detect(paths, self.explicit_directory) != mode {
            self.line(tui!(self.language, manager_changed))?;
            self.pause()?;
            return Ok(PortAction::Back);
        }
        let boot = if let Some(plan) = BootPlan::inspect(mode) {
            match self.select(
                tui!(self.language, handover_duration),
                &[
                    tui!(self.language, handover_temporary),
                    tui!(self.language, handover_permanent),
                ],
                0,
            )? {
                Some(0) => None,
                Some(1) => Some(plan),
                _ => return Ok(PortAction::Back),
            }
        } else {
            if BootPlan::xray_has_boot_dependencies() {
                self.line(tui!(self.language, handover_boot_dependencies))?;
            } else if mode == StartMode::Service(Scope::System) {
                self.line(tui!(self.language, handover_boot_unavailable))?;
            }
            None
        };
        match mode {
            StartMode::Service(_) if boot.is_some() => {
                self.line(tui!(self.language, handover_boot_notice))?
            }
            StartMode::Service(scope) => self.line(&tui!(
                self.language,
                handover_service,
                service_label(self.language, scope)
            ))?,
            StartMode::Foreground => self.line(tui!(self.language, handover_foreground))?,
        }
        self.line(tui!(self.language, rollback_notice))?;
        let consent = if boot.is_some() {
            tui!(self.language, confirm_permanent)
        } else {
            tui!(self.language, confirm_handover)
        };
        if !self.confirm(consent, false)? {
            return Ok(PortAction::Back);
        }
        if let Err(error) = cutover(
            paths,
            &candidate,
            listeners,
            mode,
            expected_settings,
            boot.as_ref(),
        ) {
            self.line(&error.to_string())?;
            self.pause()?;
            return Ok(PortAction::Back);
        }
        if let StartMode::Service(scope) = mode {
            self.line(&tui!(
                self.language,
                handover_started,
                service_label(self.language, scope)
            ))?;
        }
        if !self.installer_setup {
            self.pause()?;
        }
        Ok(PortAction::Applied)
    }

    fn subscription(&self, settings: &mut Settings) -> Result<()> {
        let language = self.language;
        let formats = [
            Format::Auto,
            Format::Mihomo,
            Format::XrayJson,
            Format::Links,
        ];
        let labels = [
            tui!(language, detect_format),
            "Mihomo YAML",
            "Xray JSON",
            tui!(language, link_format),
        ];
        loop {
            let selected = match settings.subscription_format {
                Format::Auto => 0,
                Format::Mihomo => 1,
                Format::XrayJson => 2,
                Format::Links => 3,
            };
            let url_label = if settings.subscription_url.is_empty() {
                tui!(language, add_subscription)
            } else {
                tui!(language, subscription_url)
            };
            let mut options = vec![
                tui!(language, links_count, settings.manual_links.len()),
                url_label.to_owned(),
            ];
            if !settings.subscription_url.is_empty() {
                let agent = if settings.subscription_user_agent.is_some() {
                    tui!(language, custom_agent)
                } else {
                    tui!(language, default_agent)
                };
                options.extend([
                    tui!(language, format_summary, labels[selected]),
                    tui!(
                        language,
                        fallback_count,
                        settings.fallback_subscription_urls.len()
                    ),
                    format!("User-Agent · {agent}"),
                    "HWID".to_owned(),
                    tui!(language, subscription_controls).to_owned(),
                    tui!(language, remove_subscription).to_owned(),
                ]);
            }
            options.push(tui!(language, return_to_settings).to_owned());
            self.screen(tui!(language, subscription))?;
            let Some(index) = self.select(tui!(language, action), &options, 0)? else {
                return Ok(());
            };
            if index == options.len() - 1 {
                return Ok(());
            }
            match index {
                0 => self.source_list(tui!(language, node_link), &mut settings.manual_links)?,
                1 => {
                    let url =
                        self.secret(tui!(language, subscription_url), &settings.subscription_url)?;
                    if url.trim() != settings.subscription_url && self.hwid(settings)? {
                        settings.subscription_url = url.trim().to_owned();
                    }
                }
                2 => {
                    if let Some(i) =
                        self.select(tui!(language, format_choice), &labels, selected)?
                    {
                        settings.subscription_format = formats[i];
                    }
                }
                3 => self.source_list(
                    tui!(language, fallback_url),
                    &mut settings.fallback_subscription_urls,
                )?,
                4 => {
                    let value = Password::with_theme(&self.theme)
                        .with_prompt(tui!(language, agent_prompt))
                        .allow_empty_password(true)
                        .interact_on(&self.terminal)?;
                    settings.subscription_user_agent =
                        (!value.trim().is_empty()).then(|| value.trim().to_owned());
                }
                5 => {
                    self.hwid(settings)?;
                }
                6 => self.subscription_controls(settings)?,
                7 => {
                    if self.confirm(tui!(language, confirm_remove_subscription), false)? {
                        settings.subscription_url.clear();
                        settings.fallback_subscription_urls.clear();
                        settings.subscription_user_agent = None;
                        settings.subscription_format = Format::Auto;
                        settings.subscription_hwid = HwidMode::default();
                        settings.device_model = None;
                    }
                }
                _ => unreachable!(),
            }
        }
    }

    fn subscription_controls(&self, settings: &mut Settings) -> Result<()> {
        let lang = self.language;
        let routes = [
            tui!(lang, refresh_auto),
            tui!(lang, refresh_direct),
            tui!(lang, refresh_proxy),
        ];
        let intervals = [tui!(lang, panel_interval), tui!(lang, local_interval)];
        loop {
            self.screen(tui!(lang, subscription_controls))?;
            let route = match settings.refresh_route {
                RefreshRoute::Auto => 0,
                RefreshRoute::Direct => 1,
                RefreshRoute::Proxy => 2,
            };
            let interval = usize::from(!settings.honor_profile_update_interval);
            let model = if settings.device_model.is_some() {
                tui!(lang, custom_model)
            } else {
                tui!(lang, instance_name)
            };
            let items = [
                tui!(lang, route_summary, routes[route]),
                tui!(lang, interval_summary, intervals[interval]),
                tui!(lang, model_summary, model),
                tui!(
                    lang,
                    days_summary,
                    threshold_label(lang, &settings.subscription_alerts.expire_days)
                ),
                tui!(
                    lang,
                    traffic_summary,
                    threshold_label(lang, &settings.subscription_alerts.traffic_percent)
                ),
                tui!(lang, back).to_owned(),
            ];
            match self.select(tui!(lang, action), &items, 0)? {
                Some(0) => {
                    if let Some(i) = self.select(tui!(lang, refresh_choice), &routes, route)? {
                        settings.refresh_route = match i {
                            0 => RefreshRoute::Auto,
                            1 => RefreshRoute::Direct,
                            _ => RefreshRoute::Proxy,
                        };
                    }
                }
                Some(1) => {
                    if let Some(i) =
                        self.select(tui!(lang, interval_choice), &intervals, interval)?
                    {
                        settings.honor_profile_update_interval = i == 0;
                    }
                }
                Some(2) => {
                    self.line(tui!(lang, model_hint))?;
                    let value = self.text(tui!(lang, model_prompt), "", true)?;
                    settings.device_model = (!value.is_empty()).then_some(value);
                }
                Some(3) => {
                    settings.subscription_alerts.expire_days = self.thresholds(
                        tui!(lang, days_prompt),
                        &settings.subscription_alerts.expire_days,
                    )?;
                }
                Some(4) => {
                    settings.subscription_alerts.traffic_percent = self.thresholds(
                        tui!(lang, traffic_prompt),
                        &settings.subscription_alerts.traffic_percent,
                    )?;
                }
                _ => return Ok(()),
            }
        }
    }

    fn thresholds(&self, title: &str, current: &[u64]) -> Result<Vec<u64>> {
        self.line(tui!(self.language, threshold_hint))?;
        let mut input = threshold_list(current);
        loop {
            input = self.text(title, &input, true)?;
            if input.is_empty() {
                return Ok(Vec::new());
            }
            if let Ok(values) = input
                .split(',')
                .map(|v| v.trim().parse::<u64>())
                .collect::<std::result::Result<Vec<_>, _>>()
            {
                return Ok(values);
            }
            self.line(tui!(self.language, threshold_error))?;
        }
    }

    fn source_list(&self, title: &str, values: &mut Vec<String>) -> Result<()> {
        let language = self.language;
        loop {
            let mut options = vec![tui!(language, add_source).to_owned()];
            for index in 1..=values.len() {
                options.push(format!("{title} {index}"));
            }
            options.push(tui!(language, back).to_owned());
            let Some(index) = self.select(title, &options, 0)? else {
                return Ok(());
            };
            if index == 0 {
                values.push(self.secret(title, "")?.trim().to_owned());
            } else if index > values.len() {
                return Ok(());
            } else {
                let actions = [
                    tui!(language, replace_source),
                    tui!(language, remove_source),
                    tui!(language, back),
                ];
                match self.select(&options[index], &actions, 0)? {
                    Some(0) => {
                        let item = &mut values[index - 1];
                        *item = self.secret(title, item)?.trim().to_owned();
                    }
                    Some(1) => {
                        values.remove(index - 1);
                    }
                    _ => (),
                }
            }
        }
    }

    fn hwid(&self, settings: &mut Settings) -> Result<bool> {
        let default = match settings.subscription_hwid {
            HwidMode::Toggle(false) => 0,
            HwidMode::Toggle(true) => 1,
            HwidMode::Custom(_) => 2,
        };
        let Some(choice) = self.select(
            tui!(self.language, subscription_hwid),
            &[
                tui!(self.language, hwid_off),
                tui!(self.language, hwid_automatic),
                tui!(self.language, hwid_custom),
            ],
            default,
        )?
        else {
            return Ok(false);
        };
        let subscription_hwid = match choice {
            0 => HwidMode::Toggle(false),
            1 => HwidMode::Toggle(true),
            2 => {
                self.line(tui!(self.language, hwid_custom_notice))?;
                let current = match &settings.subscription_hwid {
                    HwidMode::Custom(value) => value.as_str(),
                    HwidMode::Toggle(_) => "",
                };
                HwidMode::Custom(self.secret(tui!(self.language, hwid_custom_value), current)?)
            }
            _ => unreachable!(),
        };
        settings.subscription_hwid = subscription_hwid;
        Ok(true)
    }

    fn node_selection(&self, paths: &Paths, settings: &mut Settings) -> Result<()> {
        let language = self.language;
        let mode = if settings.fixed_node.is_some() {
            2
        } else {
            usize::from(!settings.excluded_nodes.is_empty())
        };
        let Some(choice) = self.select(
            tui!(language, node_selection),
            &[
                if settings.node_filter.empty() {
                    tui!(language, use_all_nodes)
                } else {
                    tui!(language, use_filtered_nodes)
                },
                tui!(language, exclude_nodes),
                tui!(language, fix_node),
            ],
            mode,
        )?
        else {
            return Ok(());
        };
        if choice == 0 {
            settings.fixed_node = None;
            settings.excluded_nodes.clear();
            return Ok(());
        }

        let inventory = match crate::monitor::cached_subscription(paths, settings)? {
            Some(data) => data,
            None => match crate::subscription::load_for_menu(paths, settings) {
                Ok(data) => data,
                Err(error) => {
                    self.line(&error.to_string())?;
                    return self.pause();
                }
            },
        };
        let mut names: Vec<_> = inventory.nodes.into_iter().map(|node| node.name).collect();
        // Keep saved selections editable when the provider temporarily removes a node.
        for saved in settings.fixed_node.iter().chain(&settings.excluded_nodes) {
            if !names.contains(saved) {
                names.push(saved.clone());
            }
        }
        if choice == 2 {
            names.retain(|name| settings.can_pin_main(name));
        }
        if names.is_empty() {
            self.line(tui!(language, no_subscription_nodes))?;
            return self.pause();
        }
        if choice == 2 {
            let default = names
                .iter()
                .position(|name| Some(name) == settings.fixed_node.as_ref())
                .unwrap_or(0);
            if let Some(i) =
                NodeBrowser::at(default).choose(self, tui!(language, fixed_prompt), &names)?
            {
                settings.excluded_nodes.retain(|name| name != &names[i]);
                settings.fixed_node = Some(names[i].clone());
            }
        } else {
            let (height, width) = self.terminal.size();
            let labels: Vec<_> = names.iter().map(|name| menu_line(name, width)).collect();
            let defaults: Vec<_> = names
                .iter()
                .map(|name| settings.excluded_nodes.contains(name))
                .collect();
            if let Some(indices) = MultiSelect::with_theme(&self.theme)
                .with_prompt(tui!(language, excluded_prompt))
                .items(&labels)
                .defaults(&defaults)
                .max_length(usize::from(height.saturating_sub(5).clamp(1, 12)))
                .interact_on_opt(&self.terminal)?
            {
                settings.fixed_node = None;
                settings.excluded_nodes = indices.into_iter().map(|i| names[i].clone()).collect();
            }
        }
        Ok(())
    }

    fn show_node_selection(&self, settings: &Settings) -> Result<()> {
        if let Some(name) = &settings.fixed_node {
            self.line(&tui!(self.language, fixed_summary, display_text(name)))?;
        } else if !settings.excluded_nodes.is_empty() {
            self.line(&tui!(
                self.language,
                excluded_summary,
                settings.excluded_nodes.len()
            ))?;
        }
        Ok(())
    }

    fn identity(&self, settings: &mut Settings) -> Result<()> {
        settings.instance_name = self.text(
            tui!(self.language, instance_name),
            &settings.instance_name,
            false,
        )?;
        settings.instance_description = self.text(
            tui!(self.language, instance_description),
            &settings.instance_description,
            true,
        )?;
        Ok(())
    }

    fn show_listeners(&self, settings: &Settings) -> Result<()> {
        self.line(&ports_label(settings.listen_address, settings.ports()))?;
        self.line(&tui!(
            self.language,
            access_summary,
            enabled(self.language, settings.proxy_auth.is_some()),
            settings.drain_seconds
        ))?;
        self.line(&tui!(
            self.language,
            engine_summary,
            enabled(self.language, settings.udp),
            enabled(self.language, settings.sniffing)
        ))
    }

    fn engine_options(&self, settings: &mut Settings) -> Result<()> {
        let lang = self.language;
        loop {
            self.screen(tui!(lang, engine_options))?;
            let choices = [
                tui!(lang, udp_choice, enabled(lang, settings.udp)),
                tui!(lang, drain).to_owned(),
                tui!(lang, sniffing_choice, enabled(lang, settings.sniffing)),
                tui!(lang, back).to_owned(),
            ];
            match self.select(tui!(lang, action), &choices, 0)? {
                Some(0) => {
                    if !udp_available(
                        settings.listen_address,
                        settings.socks_port,
                        settings.mixed_port,
                    ) {
                        self.line(tui!(lang, udp_unavailable))?;
                        self.pause()?;
                        continue;
                    }
                    self.line(tui!(lang, udp_warning))?;
                    if let Some(index) = self.select(
                        tui!(lang, udp_prompt),
                        &[tui!(lang, yes), tui!(lang, no)],
                        usize::from(!settings.udp),
                    )? {
                        settings.udp = index == 0;
                    }
                }
                Some(1) => {
                    self.line(tui!(lang, drain_help))?;
                    settings.drain_seconds = self.number(
                        tui!(lang, drain_limit),
                        settings.drain_seconds,
                        0,
                        MAX_DRAIN_SECONDS,
                    )?;
                }
                Some(2) => {
                    self.line(tui!(lang, sniffing_help))?;
                    if let Some(index) = self.select(
                        tui!(lang, sniffing_prompt),
                        &[tui!(lang, yes), tui!(lang, no)],
                        usize::from(!settings.sniffing),
                    )? {
                        settings.sniffing = index == 0;
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn access(&self, settings: &mut Settings, address: IpAddr, default_auth: bool) -> Result<bool> {
        let language = self.language;
        if !address.is_loopback() {
            if settings.udp && !self.confirm(tui!(language, disable_udp), false)? {
                return Ok(false);
            }
            self.line(tui!(language, network_access))?;
        }
        let options = [tui!(language, auth_required), tui!(language, auth_disabled)];
        let auth = if address.is_loopback() {
            match self.select(
                tui!(language, auth_choice),
                &options,
                usize::from(!default_auth),
            )? {
                Some(0) => true,
                Some(_) => false,
                None => return Ok(false),
            }
        } else {
            true
        };
        settings.proxy_auth = if auth {
            let previous = settings.proxy_auth.as_ref();
            let username = self.secret(
                tui!(language, proxy_username),
                previous.map_or("", |a| a.username.as_str()),
            )?;
            let password = self.secret(
                tui!(language, proxy_password),
                previous.map_or("", |a| a.password.as_str()),
            )?;
            Some(ProxyAuth { username, password })
        } else {
            None
        };
        settings.listen_address = address;
        settings.udp &= address.is_loopback();
        Ok(true)
    }

    fn ports(&self, settings: &mut Settings, allow_mixed: bool) -> Result<bool> {
        let lang = self.language;
        let modes = input_modes(lang);
        let default = modes
            .iter()
            .position(|(_, mask)| *mask == settings.ports().map(|p| p.is_some()))
            .unwrap_or(0);
        let labels = modes.map(|(label, _)| label);
        let Some(mode) = self.select(
            &tui!(lang, inputs, settings.listen_address),
            if allow_mixed { &labels } else { &labels[..3] },
            default,
        )?
        else {
            return Ok(false);
        };
        let [http, socks, mixed] = modes[mode].1;
        let mut ports = [None; 3];
        for (index, wanted, title, suggested) in [
            (1, socks, tui!(lang, socks_port), 10808),
            (0, http, tui!(lang, http_port), 10809),
            (2, mixed, tui!(lang, mixed_port), 10810),
        ] {
            if !wanted {
                continue;
            }
            let mut default = settings.ports()[index].unwrap_or(suggested);
            while ports.contains(&Some(default)) {
                default = default.checked_add(1).unwrap_or(1);
            }
            loop {
                let port = self.positive(title, default.into(), u16::MAX.into())? as u16;
                if !ports.contains(&Some(port)) {
                    ports[index] = Some(port);
                    break;
                }
                self.line(tui!(lang, port_conflict))?;
            }
        }
        let keep_udp = udp_available(settings.listen_address, ports[1], ports[2]);
        if settings.udp && !keep_udp && !self.confirm(tui!(lang, disable_udp), false)? {
            return Ok(false);
        }
        settings.udp &= keep_udp;
        [settings.http_port, settings.socks_port, settings.mixed_port] = ports;
        Ok(true)
    }

    fn direct_fallback(&self, settings: &mut Settings) -> Result<()> {
        if settings.internet_check_urls.is_empty() {
            settings.allow_direct = false;
        } else {
            self.line(tui!(self.language, main_direct_warning))?;
            settings.allow_direct = self.confirm(
                tui!(self.language, main_direct_question),
                settings.allow_direct,
            )?;
        }
        Ok(())
    }

    fn checks(&self, settings: &mut Settings) -> Result<bool> {
        let mut choices: Vec<_> = PRESETS.iter().map(|(label, _)| *label).collect();
        choices.push(tui!(self.language, custom_url));
        let default = PRESETS
            .iter()
            .position(|(_, url)| *url == settings.check_url)
            .unwrap_or(PRESETS.len());
        let Some(index) = self.select(tui!(self.language, choose_target), &choices, default)?
        else {
            return Ok(false);
        };
        let selected = if index < PRESETS.len() {
            PRESETS[index].1.to_owned()
        } else {
            self.secret(tui!(self.language, check_url), &settings.check_url)?
        };
        let period = self.positive(
            tui!(self.language, active_interval),
            settings.interval_seconds,
            86400,
        )?;
        let reserve_period = self.positive(
            tui!(self.language, reserve_interval),
            settings.reserve_interval_seconds,
            86400,
        )?;
        let threshold = self.positive(
            tui!(self.language, failure_threshold),
            settings.failure_threshold.into(),
            100,
        )? as u32;
        let timeout = self.positive(tui!(self.language, timeout), settings.timeout_seconds, 300)?;
        let refresh = self.positive(
            tui!(self.language, refresh_interval),
            settings.refresh_seconds,
            2_592_000,
        )?;
        let Some(diagnostics) =
            self.diagnostic_resources(&settings.diagnostic_urls, &selected, period)?
        else {
            return Ok(false);
        };
        settings.check_url = selected;
        settings.interval_seconds = period;
        settings.reserve_interval_seconds = reserve_period;
        settings.failure_threshold = threshold;
        settings.timeout_seconds = timeout;
        settings.refresh_seconds = refresh;
        settings.diagnostic_urls = diagnostics;
        Ok(true)
    }

    fn internet_checks(&self, settings: &mut Settings) -> Result<()> {
        let lang = self.language;
        let current = &settings.internet_check_urls;
        self.line(tui!(lang, internet_hint))?;
        let mut urls = Vec::new();
        if self.confirm(tui!(lang, internet_check), !current.is_empty())? {
            for index in 0..4 {
                let previous = current.get(index).map_or("", String::as_str);
                if index > 0 && !self.confirm(tui!(lang, internet_more), !previous.is_empty())? {
                    break;
                }
                urls.push(self.secret(tui!(lang, internet_url), previous)?);
            }
        }
        settings.internet_check_urls = urls;
        Ok(())
    }

    fn diagnostic_resources(
        &self,
        current: &[DiagnosticResource],
        primary: &str,
        main_interval: u64,
    ) -> Result<Option<Vec<DiagnosticResource>>> {
        let current: Vec<_> = current
            .iter()
            .filter(|item| item.url() != primary)
            .collect();
        if !self.confirm(tui!(self.language, choose_diagnostics), false)? {
            return Ok(Some(current.into_iter().cloned().collect()));
        }
        let mut options: Vec<_> = PRESETS
            .iter()
            .map(|(_, url)| *url)
            .filter(|url| *url != primary)
            .collect();
        let mut names: Vec<_> = options
            .iter()
            .map(|url| target_label(self.language, url))
            .collect();
        for (index, item) in current.iter().enumerate() {
            if !options.contains(&item.url()) {
                options.push(item.url());
                names.push(tui!(
                    self.language,
                    saved_resource,
                    index + 1,
                    target_label(self.language, item.url())
                ));
            }
        }
        let mut defaults: Vec<_> = options
            .iter()
            .map(|url| current.iter().any(|item| item.url() == *url))
            .collect();
        self.line(tui!(self.language, diagnostics_hint))?;
        let indices = loop {
            let Some(indices) = MultiSelect::with_theme(&self.theme)
                .with_prompt(tui!(self.language, diagnostics))
                .items(&names)
                .defaults(&defaults)
                .interact_on_opt(&self.terminal)?
            else {
                return Ok(None);
            };
            if indices.len() <= 16 {
                break indices;
            }
            defaults.fill(false);
            for index in indices {
                defaults[index] = true;
            }
            self.line(tui!(self.language, diagnostic_limit))?;
        };
        let mut urls: Vec<String> = indices
            .into_iter()
            .map(|index| options[index].to_owned())
            .collect();
        while urls.len() < 16 && self.confirm(tui!(self.language, add_diagnostic), false)? {
            let url = self.secret(tui!(self.language, diagnostic_url), "")?;
            if url == primary || urls.contains(&url) {
                self.line(tui!(self.language, diagnostic_duplicate))?;
            } else {
                urls.push(url);
            }
        }
        if !urls.is_empty() {
            self.line(&tui!(
                self.language,
                diagnostic_schedule_hint,
                main_interval
            ))?;
        }
        let mut resources = Vec::with_capacity(urls.len());
        for (index, url) in urls.into_iter().enumerate() {
            let interval = current
                .iter()
                .find(|item| item.url() == url)
                .and_then(|item| item.interval_seconds())
                .unwrap_or(0);
            let title = tui!(
                self.language,
                diagnostic_interval,
                index + 1,
                target_label(self.language, &url)
            );
            let period = self.number(&title, interval, 0, MAX_DIAGNOSTIC_INTERVAL_SECONDS)?;
            resources.push(match period {
                0 => DiagnosticResource::Url(url),
                interval_seconds => DiagnosticResource::Scheduled {
                    url,
                    interval_seconds,
                },
            });
        }
        Ok(Some(resources))
    }

    fn notifications(&self, settings: &mut Settings) -> Result<()> {
        let choices = [
            tui!(self.language, telegram_route),
            tui!(self.language, smtp_route),
        ];
        self.line(tui!(self.language, channel_hint))?;
        let Some(selected) = MultiSelect::with_theme(&self.theme)
            .with_prompt(tui!(self.language, channels))
            .items(choices)
            .defaults(&[settings.telegram.is_some(), settings.smtp.is_some()])
            .interact_on_opt(&self.terminal)?
        else {
            return Ok(());
        };
        let telegram = if selected.contains(&0) {
            let existing = settings.telegram.as_ref();
            let current = existing
                .map(|t| t.token.as_str())
                .filter(|token| Telegram::validate_token(token).is_ok())
                .unwrap_or("");
            let token = loop {
                let token = self.secret(tui!(self.language, telegram_token), current)?;
                match Telegram::validate_token(&token) {
                    Ok(()) => break token,
                    Err(error) => self.line(&error.to_string())?,
                }
            };
            let chat_id = self.text(
                tui!(self.language, telegram_chat_id),
                existing.map_or("", |t| t.chat_id.as_str()),
                false,
            )?;
            let control = self.confirm(
                tui!(self.language, telegram_control),
                existing.is_some_and(|t| t.control),
            )?;
            Some(Telegram {
                token,
                chat_id,
                control,
                shared: control
                    && self.confirm(
                        tui!(self.language, telegram_shared),
                        existing.is_some_and(|t| t.shared),
                    )?,
            })
        } else {
            None
        };
        let smtp = if selected.contains(&1) {
            let existing = settings.smtp.as_ref();
            let host = self.text(
                tui!(self.language, smtp_host),
                existing.map_or("", |s| s.host.as_str()),
                false,
            )?;
            let port = self.positive(
                tui!(self.language, smtp_port),
                existing.map_or(465, |s| u64::from(s.port)),
                u16::MAX.into(),
            )? as u16;
            let username = self.text(
                tui!(self.language, smtp_username),
                existing.map_or("", |s| s.username.as_str()),
                true,
            )?;
            let password = if username.is_empty() {
                String::new()
            } else {
                self.secret(
                    tui!(self.language, smtp_password),
                    existing.map_or("", |s| s.password.as_str()),
                )?
            };
            Some(Smtp {
                host,
                port,
                username,
                password,
                from: self.text(
                    tui!(self.language, sender),
                    existing.map_or("", |s| s.from.as_str()),
                    false,
                )?,
                to: self.text(
                    tui!(self.language, recipient),
                    existing.map_or("", |s| s.to.as_str()),
                    false,
                )?,
            })
        } else {
            None
        };
        if telegram.is_some() || smtp.is_some() {
            use crate::storage::{MAX_NOTIFICATION_INTERVAL_SECONDS, NotificationMode};
            let Some(mode) = self.select(
                tui!(self.language, notify_mode),
                &[
                    tui!(self.language, notify_summary),
                    tui!(self.language, notify_changes),
                ],
                usize::from(settings.notification_mode == NotificationMode::Changes),
            )?
            else {
                return Ok(());
            };
            let interval = self.positive(
                tui!(self.language, notify_interval),
                settings.notification_interval_seconds,
                MAX_NOTIFICATION_INTERVAL_SECONDS,
            )?;
            settings.notification_mode = if mode == 0 {
                NotificationMode::Summary
            } else {
                NotificationMode::Changes
            };
            settings.notification_interval_seconds = interval;
        }
        settings.telegram = telegram;
        settings.smtp = smtp;
        Ok(())
    }

    fn details(&self, settings: &Settings, state: &State, running: bool) -> Result<()> {
        self.screen(tui!(self.language, details))?;
        self.status(settings, state, running)?;
        self.pause()
    }

    fn status(&self, settings: &Settings, state: &State, running: bool) -> Result<()> {
        self.line(&display_text(&settings.instance_name))?;
        self.show_listeners(settings)?;
        self.show_node_selection(settings)?;
        if settings.update_check_hours.is_some()
            && let Some(tag) = state.update.available()
        {
            self.line(&tui!(self.language, update_available, tag))?;
        }
        if settings.geo_update.is_some()
            && let Some(geo) = &state.geo_update
        {
            if geo.success == Some(false) {
                self.line(tui!(self.language, geo_update_failed))?;
            }
            if geo.restart_required {
                self.line(tui!(self.language, geo_pending))?;
            }
        }
        self.line(overview::telegram_control(self.language, state, running))?;
        if settings.intercept.is_some() {
            let words = crate::alert_text::alerts(self.language);
            let label = state.intercept.snapshot(running).label(words);
            if running && let Some(checks) = state.intercept_checks {
                let age = elapsed_label(self.language, now(), checks.checked_at);
                self.line(&format!("{label} · {age}"))?;
                for line in checks.lines(words) {
                    self.line(&line)?;
                }
            } else {
                self.line(label)?;
            }
        }
        if state.updated_at == 0 {
            self.line(tui!(self.language, no_state))?;
            return Ok(());
        }
        let status = match crate::stop::snapshot_status(&state.status, running) {
            "stopped" if !running => tui!(self.language, stopped),
            "starting" => tui!(self.language, starting),
            "healthy" => tui!(self.language, healthy),
            "degraded" => tui!(self.language, degraded),
            "outage" => tui!(self.language, outage),
            "stopped" => tui!(self.language, starting),
            _ => tui!(self.language, unknown),
        };
        self.line(&tui!(
            self.language,
            service_status,
            status,
            elapsed_label(self.language, now(), state.updated_at)
        ))?;
        if running && state.internet == Some(false) {
            self.line(crate::alert_text::alerts(self.language).internet_down)?;
        }
        if !running {
            self.line(tui!(self.language, last_snapshot))?;
        }
        self.line(&tui!(
            self.language,
            node_count,
            state
                .nodes
                .values()
                .filter(|health| health.available == Some(true))
                .count(),
            state.nodes.len()
        ))?;
        if let Some(preferred) = state.preferred.as_deref() {
            self.line(&tui!(
                self.language,
                preferred_node,
                display_text(preferred)
            ))?;
        }
        if running && state.main_direct {
            self.line(tui!(self.language, main_direct_active))?;
        } else {
            self.line(&tui!(
                self.language,
                active_node,
                state
                    .active
                    .as_deref()
                    .map(display_text)
                    .unwrap_or_else(|| tui!(self.language, no_active).into())
            ))?;
        }
        self.line(&tui!(
            self.language,
            check_result,
            target_label(self.language, &settings.check_url),
            state
                .last_probe
                .map_or(tui!(self.language, pending), |passed| probe_label(
                    self.language,
                    passed
                ))
        ))?;
        for (target, passed) in &state.diagnostics {
            self.line(&tui!(
                self.language,
                diagnostic_result,
                target_label(self.language, target),
                probe_label(self.language, *passed)
            ))?;
        }
        if let Some(subscription) = &state.subscription {
            for line in subscription_lines(self.language, subscription) {
                self.line(&line)?;
            }
        }
        for notice in &state.subscription_notices {
            if let Some(text) = panel_text(notice) {
                self.line(&tui!(self.language, panel_notice, text))?;
            }
        }
        for reason in &state.skipped {
            let text = display_text(&reason.text(self.language));
            if matches!(reason, SkippedNode::Warning { .. }) {
                self.line(&tui!(self.language, warning_entry, text))?;
            } else {
                self.line(&tui!(self.language, skipped_entry, text))?;
            }
        }
        Ok(())
    }

    fn apply_route(&self, paths: &Paths, expected: &Settings, node: &str) -> Result<bool> {
        if paths.load_settings()? != *expected {
            self.line(tui!(self.language, draft_changed))?;
            self.pause()?;
            return Ok(false);
        }
        match crate::api::client::route(paths, node, true, None) {
            Ok(Some(_)) => {
                self.line(tui!(self.language, route_saved))?;
                self.pause()?;
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(error) => {
                self.line(&error.to_string())?;
                self.pause()?;
                Ok(false)
            }
        }
    }

    fn sessions_label(&self, state: &State, name: &str) -> String {
        let count = state.active_sessions.get(name).copied().unwrap_or_default();
        tui!(self.language, active_sessions, count)
    }

    fn select_route(&self, paths: &Paths, settings: &Settings, state: &State) -> Result<()> {
        // A pinned route may leave the other nodes out of the health snapshot.
        let mut names: Vec<String> = match crate::monitor::cached_subscription(paths, settings)? {
            Some(data) => data.nodes.into_iter().map(|node| node.name).collect(),
            None => state.nodes.keys().cloned().collect(),
        };
        names.retain(|name| {
            name != "auto" && settings.can_pin_main(name) && !settings.excluded_nodes.contains(name)
        });
        let mut choices = vec![tui!(self.language, auto_route).to_owned()];
        choices.extend(names.iter().map(|name| {
            format!(
                "{} · {}",
                display_text(name),
                self.sessions_label(state, name)
            )
        }));
        let default = names
            .iter()
            .position(|name| settings.fixed_node.as_ref() == Some(name))
            .map_or(0, |i| i + 1);
        let node = match NodeBrowser::at(default).choose(
            self,
            tui!(self.language, select_and_save),
            &choices,
        )? {
            Some(0) => "auto",
            Some(i) if i <= names.len() => &names[i - 1],
            _ => return Ok(()),
        };
        self.apply_route(paths, settings, node)?;
        Ok(())
    }

    fn nodes(&self, state: &State) -> Result<()> {
        let mut entries: Vec<_> = state.nodes.iter().collect();
        let unknown = crate::storage::NodeHealth::default();
        for (name, count) in &state.active_sessions {
            if *count > 0 && !state.nodes.contains_key(name) {
                entries.push((name, &unknown));
            }
        }
        if entries.is_empty() {
            self.screen(tui!(self.language, nodes))?;
            self.line(tui!(self.language, no_probes))?;
            return self.pause();
        }
        let choices: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(index, (name, health))| {
                let indicator = match health.available {
                    Some(true) => "+",
                    Some(false) => "−",
                    None => "?",
                };
                format!(
                    "{}  {indicator} {} · {}",
                    index + 1,
                    display_text(name),
                    self.sessions_label(state, name)
                )
            })
            .collect();
        let mut browser = NodeBrowser::default();
        loop {
            self.screen(tui!(self.language, nodes))?;
            self.line(tui!(self.language, node_legend))?;
            let Some(index) = browser.choose(self, tui!(self.language, choose_node), &choices)?
            else {
                return Ok(());
            };
            let (name, health) = entries[index];
            self.screen(&display_text(name))?;
            let status = match health.available {
                Some(true) => tui!(self.language, available),
                Some(false) => tui!(self.language, unavailable),
                None => tui!(self.language, unchecked),
            };
            self.line(&tui!(self.language, node_status, status))?;
            self.line(&self.sessions_label(state, name))?;
            if state.active.as_ref() == Some(name) {
                self.line(tui!(self.language, active_route))?;
            }
            if state.preferred.as_ref() == Some(name) {
                self.line(tui!(self.language, preferred_route))?;
            }
            if let Some(stage) = health.failure_stage {
                use crate::storage::FailureStage;
                self.line(match stage {
                    FailureStage::Address => tui!(self.language, stage_address),
                    FailureStage::Handshake => tui!(self.language, stage_handshake),
                    FailureStage::Volume => tui!(self.language, stage_volume),
                    FailureStage::Target => tui!(self.language, stage_target),
                })?;
            }
            if health.since != 0 {
                self.line(&tui!(
                    self.language,
                    state_since,
                    timestamp(self.language, health.since)
                ))?;
            }
            if health.checked_at != 0 {
                self.line(&tui!(
                    self.language,
                    last_checked,
                    timestamp(self.language, health.checked_at)
                ))?;
            }
            if let Some(latency) = health.latency_ms {
                self.line(&tui!(self.language, latency, latency))?;
            }
            if let Some(line) =
                node_traffic(self.language, health.upload_bytes, health.download_bytes)
            {
                self.line(&line)?;
                self.hint(tui!(self.language, traffic_note))?;
            }
            self.pause()?;
        }
    }

    fn history(&self, settings: &Settings, state: &State) -> Result<()> {
        self.screen(tui!(self.language, history))?;
        if state.history.is_empty() {
            self.line(tui!(self.language, no_events))?;
        } else {
            let events: Vec<_> = state.history.iter().rev().collect();
            let time = now();
            let mut labels: Vec<_> = events
                .iter()
                .map(|event| {
                    format!(
                        "{} · {}",
                        event_label(self.language, &event.kind)
                            .unwrap_or(tui!(self.language, event)),
                        elapsed_label(self.language, time, event.at)
                    )
                })
                .collect();
            labels.push(tui!(self.language, back).into());
            let mut selected = 0;
            loop {
                self.screen(tui!(self.language, history))?;
                let Some(index) =
                    self.select(tui!(self.language, choose_event), &labels, selected)?
                else {
                    return Ok(());
                };
                if index == events.len() {
                    return Ok(());
                }
                selected = index;
                let event = events[index];
                self.screen(tui!(self.language, event_details))?;
                let alert = Alert::from_event(settings, event, false)?;
                self.line(&alert.text())?;
                for (name, available) in event.changes.iter().skip(5) {
                    self.line(&crate::notifications::node_line(
                        crate::alert_text::alerts(self.language),
                        event,
                        name,
                        *available,
                    ))?;
                }
                self.pause()?;
            }
        }
        self.pause()
    }
}

fn service_label(language: Language, scope: crate::user_service::Scope) -> &'static str {
    match scope {
        #[cfg(not(all(target_os = "linux", target_arch = "mips", target_endian = "little")))]
        crate::user_service::Scope::User => tui!(language, user_scope),
        crate::user_service::Scope::System => tui!(language, system_scope),
    }
}

fn menu_line(text: &str, width: u16) -> String {
    truncate_str(text, usize::from(width.saturating_sub(4)).max(1), "…").into_owned()
}

fn threshold_list(values: &[u64]) -> String {
    values
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn threshold_label(language: Language, values: &[u64]) -> String {
    if values.is_empty() {
        tui!(language, thresholds_off).to_owned()
    } else {
        threshold_list(values)
    }
}

fn panel_text(raw: &str) -> Option<String> {
    let text = raw.trim();
    let lower = text.to_ascii_lowercase();
    if text.is_empty()
        || lower.contains("www.")
        || lower.contains("base64:")
        || lower.contains("//")
        || lower
            .split_whitespace()
            .any(|token| token.contains('.') && token.contains('/'))
        || text.chars().any(char::is_control)
    {
        return None;
    }
    Some(display_text(text))
}

fn subscription_lines(lang: Language, metadata: &Metadata) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(title) = metadata.title.as_deref().and_then(panel_text) {
        lines.push(tui!(lang, profile_title, title));
    }
    let used = metadata.used_bytes.map(|n| traffic_size(lang, n));
    let total = metadata
        .total_bytes
        .filter(|&n| n != 0)
        .map(|n| traffic_size(lang, n));
    match (used, total) {
        (Some(used), Some(total)) => lines.push(tui!(lang, traffic_usage, used, total)),
        (Some(used), None) => lines.push(tui!(lang, traffic_used, used)),
        (None, Some(total)) => lines.push(tui!(lang, traffic_limit, total)),
        _ => (),
    }
    if let Some(at) = metadata.expire_at.filter(|&at| at != 0) {
        lines.push(tui!(lang, expires_at, timestamp(lang, at)));
    }
    if let Some(at) = metadata.refill_at.filter(|&at| at != 0) {
        lines.push(tui!(lang, refills_at, timestamp(lang, at)));
    }
    if let Some(limit) = metadata.hwid_limit.filter(|&n| n != 0) {
        lines.push(tui!(lang, device_limit, limit));
    }
    if metadata.hwid_max_devices_reached {
        lines.push(tui!(lang, device_limit_reached).to_owned());
    }
    if metadata.hwid_not_supported {
        lines.push(tui!(lang, hwid_unsupported).to_owned());
    }
    if let Some(text) = metadata.announce.as_deref().and_then(panel_text) {
        lines.push(tui!(lang, panel_notice, text));
    }
    lines
}

#[cfg(any(target_os = "android", test))]
fn available_ports() -> std::io::Result<(u16, u16)> {
    use std::net::TcpListener;
    // Hold both sockets until the OS assigns distinct ephemeral ports.
    let http = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let socks = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok((http.local_addr()?.port(), socks.local_addr()?.port()))
}

fn node_traffic(lang: Language, upload: Option<u64>, download: Option<u64>) -> Option<String> {
    let mut lines = Vec::new();
    if let Some(bytes) = upload {
        lines.push(tui!(lang, node_upload, traffic_size(lang, bytes)));
    }
    if let Some(bytes) = download {
        lines.push(tui!(lang, node_download, traffic_size(lang, bytes)));
    }
    (!lines.is_empty()).then(|| lines.join("\n"))
}

fn udp_available(address: IpAddr, socks: Option<u16>, mixed: Option<u16>) -> bool {
    address.is_loopback() && (socks.is_some() || mixed.is_some())
}

// Masks use Settings::ports order (HTTP, SOCKS5, mixed). Keep the first-run choices first.
fn input_modes(lang: Language) -> [(&'static str, [bool; 3]); 7] {
    [
        (tui!(lang, both_inputs), [true, true, false]),
        (tui!(lang, socks_only), [false, true, false]),
        (tui!(lang, http_only), [true, false, false]),
        (tui!(lang, mixed_only), [false, false, true]),
        (tui!(lang, mixed_socks), [false, true, true]),
        (tui!(lang, mixed_http), [true, false, true]),
        (tui!(lang, mixed_all), [true, true, true]),
    ]
}

fn configured_endpoint(settings: &Settings, port: u16) -> String {
    let protocol = if settings.mixed_port == Some(port) {
        "HTTP/SOCKS5"
    } else if settings.http_port == Some(port)
        || settings
            .service_listeners()
            .any(|entry| entry == ("http", port))
    {
        "HTTP"
    } else {
        "SOCKS5"
    };
    format!(
        "{protocol} {}",
        SocketAddr::new(settings.listen_address, port)
    )
}

fn ports_label(address: IpAddr, [http, socks, mixed]: [Option<u16>; 3]) -> String {
    let mut endpoints = Vec::new();
    for (protocol, port) in [("SOCKS5", socks), ("HTTP", http), ("HTTP/SOCKS5", mixed)] {
        if let Some(port) = port {
            endpoints.push(format!("{protocol} {}", SocketAddr::new(address, port)));
        }
    }
    endpoints.join("\n")
}

fn display_text(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(100)
        .collect()
}

fn target_label(language: Language, url: &str) -> String {
    if let Some((name, _)) = PRESETS.iter().find(|(_, address)| *address == url) {
        return (*name).to_owned();
    }
    Url::parse(url)
        .ok()
        .and_then(|address| address.host_str().map(display_text))
        .unwrap_or_else(|| tui!(language, custom_url).to_owned())
}

fn enabled(language: Language, configured: bool) -> &'static str {
    if configured {
        tui!(language, enabled)
    } else {
        tui!(language, disabled)
    }
}

fn probe_label(language: Language, passed: bool) -> &'static str {
    if passed {
        tui!(language, available)
    } else {
        tui!(language, failed)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn elapsed_label(language: Language, now: u64, timestamp: u64) -> String {
    match now.saturating_sub(timestamp) {
        0..=4 => tui!(language, just_now).to_owned(),
        seconds @ 5..=59 => tui!(language, seconds_ago, seconds),
        seconds @ 60..=3599 => tui!(language, minutes_ago, seconds / 60),
        seconds @ 3600..=86399 => tui!(language, hours_ago, seconds / 3600),
        seconds => tui!(language, days_ago, seconds / 86400),
    }
}

#[cfg(test)]
#[path = "../tests/unit/interface.rs"]
mod tests;
