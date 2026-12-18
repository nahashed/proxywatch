use crate::alert_text::{AlertText, alerts};
use crate::i18n::Language;
use crate::i18n::language;
use crate::storage::{Event, ServiceReason, Settings, Smtp, Telegram, TelegramControl};
use anyhow::{Result, anyhow, ensure};
use lettre::{
    Message, SmtpTransport, Transport, message::header::ContentType,
    transport::smtp::authentication::Credentials,
};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::json;
use std::{io::Read, time::Duration};

pub(crate) struct Alert {
    language: Language,
    pub(crate) title: String,
    pub(crate) summary: &'static str,
    sections: Vec<Vec<Line>>,
}

enum Line {
    Heading(&'static str),
    Field(&'static str, String),
    Text(String),
}

impl Line {
    fn render(&self, html: bool) -> String {
        let escape = |text: &str| {
            if html {
                text.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            } else {
                text.to_owned()
            }
        };
        let bold = |text: &str| {
            if html {
                format!("<b>{}</b>", escape(text))
            } else {
                text.to_owned()
            }
        };
        match self {
            Self::Heading(label) => bold(label),
            Self::Field(label, value) => {
                format!("{} {}", bold(&format!("{label}:")), escape(value))
            }
            Self::Text(value) => escape(value),
        }
    }
}

impl Alert {
    pub(crate) fn from_event(
        settings: &Settings,
        event: &Event,
        delayed_outage: bool,
    ) -> Result<Self> {
        let lang = settings.language;
        let words = alerts(lang);
        let zone = crate::server_time::instance_zone(settings.time_zone.as_deref());
        let title = safe_label(&settings.instance_name, "Proxywatch");
        let summary = if delayed_outage && event.kind == "outage" {
            words.delayed
        } else {
            event_label(lang, &event.kind).ok_or_else(|| anyhow!(words.unknown_kind))?
        };
        let mut identity = vec![Line::Field(words.instance, title.clone())];
        if !settings.instance_description.trim().is_empty() {
            identity.push(Line::Field(
                words.purpose,
                safe_label(&settings.instance_description, words.unspecified),
            ));
        }
        let mut sections = vec![vec![Line::Heading(summary)], identity];
        let subscription_event = event.kind.starts_with("subscription_");
        if event.kind == "update_available" {
            if let Some(tag) = &event.release {
                sections.push(vec![Line::Text(safe_label(tag, words.unspecified))]);
            }
        } else if event.kind == "service_route" {
            let reason = match event.service_reason {
                Some(ServiceReason::NodeCheckFailed) => words.node_check_failed,
                Some(ServiceReason::AllNodesDown) => words.all_nodes_down,
                Some(ServiceReason::NodeRecovered) => words.node_recovered,
                Some(ServiceReason::DirectCheckFailed) => words.direct_check_failed,
                Some(ServiceReason::DirectAvailable) => words.direct_available,
                Some(ServiceReason::NoRoute) => words.no_route,
                None => words.reason_unknown,
            };
            let label = |node: Option<&str>, direct: bool, bypass: bool| {
                if bypass {
                    words.direct_bypass.to_owned()
                } else if direct {
                    words.direct.to_owned()
                } else {
                    node.map_or_else(
                        || words.service_blocked.into(),
                        |value| safe_label(value, words.unnamed),
                    )
                }
            };
            let previous = label(
                event.from.as_deref(),
                event.service_was_direct,
                event.service_was_direct_bypass,
            );
            let next = label(
                event.to.as_deref(),
                event.service_direct,
                event.service_direct_bypass,
            );
            sections.push(vec![
                Line::Field(
                    words.service,
                    safe_label(
                        event.service.as_deref().unwrap_or_default(),
                        words.unspecified,
                    ),
                ),
                Line::Field(words.route, format!("{previous} → {next}")),
                Line::Field(words.reason, reason.into()),
            ]);
        } else if event.kind.starts_with("intercept.") {
            if let Some(issue) = event.firewall {
                sections.push(vec![Line::Field(words.reason, issue.label(words))]);
            }
            if let Some(checks) = event.intercept_checks {
                sections.push(checks.lines(words).into_iter().map(Line::Text).collect());
            }
        } else if subscription_event {
            subscription_details(lang, zone.as_ref(), event, &mut sections);
        } else {
            node_details(words, event, &mut sections);
        }
        sections.push(time_block(lang, zone.as_ref(), words.event, event.at));
        if !subscription_event && event.started_at != 0 && event.started_at / 60 != event.at / 60 {
            sections.push(time_block(
                lang,
                zone.as_ref(),
                words.start,
                event.started_at,
            ));
        }
        Ok(Self {
            language: lang,
            title,
            summary,
            sections,
        })
    }

    fn render(&self, html: bool) -> String {
        self.sections
            .iter()
            .map(|section| {
                section
                    .iter()
                    .map(|line| line.render(html))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    pub(crate) fn text(&self) -> String {
        self.render(false)
    }

    fn html(&self) -> String {
        self.render(true)
    }
}

pub(crate) fn node_line(words: &AlertText, event: &Event, name: &str, available: bool) -> String {
    let label = safe_label(name, words.unnamed);
    if !available && let Some(stage) = event.failure_stages.get(name) {
        return format!("{label}: {} ({})", words.down, words.failure(*stage));
    }
    let status = if available { words.up } else { words.down };
    format!("{label}: {status}")
}

fn node_details(words: &AlertText, event: &Event, sections: &mut Vec<Vec<Line>>) {
    let route = if event.main_direct {
        words.direct.into()
    } else if event.kind == "outage" {
        words.stopped.into()
    } else {
        match (&event.from, &event.to) {
            (Some(previous), Some(next))
                if matches!(event.kind.as_str(), "switch" | "failback") && previous != next =>
            {
                format!(
                    "{} → {}",
                    safe_label(previous, words.unnamed),
                    safe_label(next, words.unnamed)
                )
            }
            _ => event.active.as_deref().or(event.to.as_deref()).map_or_else(
                || words.stopped.into(),
                |node| safe_label(node, words.unnamed),
            ),
        }
    };
    let mut nodes = Vec::new();
    if event.total != 0 || event.started_at != 0 {
        nodes.push(Line::Field(
            words.available,
            format!("{} {} {}", event.available, words.of, event.total),
        ));
    }
    nodes.push(Line::Field(words.route, route));
    if let Some(active) = &event.active
        && event.active_probe == Some(false)
    {
        let message = match event.failure_stages.get(active) {
            Some(stage) => format!(
                "{} ({}).",
                words.route_probe_failed.trim_end_matches('.'),
                words.failure(*stage)
            ),
            None => words.route_probe_failed.to_owned(),
        };
        nodes.push(Line::Text(message));
    }
    sections.push(nodes);

    let repeats_active = event.kind == "snapshot"
        && event.total == 1
        && event.available == 1
        && matches!(event.changes.as_slice(), [(name, true)] if Some(name) == event.active.as_ref().or(event.to.as_ref()));
    if !event.changes.is_empty() && !repeats_active {
        let heading = if event.kind == "snapshot" {
            words.node_states
        } else {
            words.changed_nodes
        };
        let mut details = vec![Line::Heading(heading)];
        for (name, available) in event.changes.iter().take(5) {
            details.push(Line::Text(node_line(words, event, name, *available)));
        }
        if event.changes.len() > 5 {
            details.push(Line::Field(
                words.more,
                (event.changes.len() - 5).to_string(),
            ));
        }
        sections.push(details);
    }
}

fn time_block(
    lang: Language,
    zone: Option<&tz::TimeZone>,
    label: &'static str,
    seconds: u64,
) -> Vec<Line> {
    let value = crate::server_time::event_time(lang, seconds, zone)
        .unwrap_or_else(|| alerts(lang).unknown_time.into());
    vec![Line::Field(label, value)]
}

pub(crate) fn event_label(lang: Language, kind: &str) -> Option<&'static str> {
    let words = alerts(lang);
    Some(match kind {
        "snapshot" => words.snapshot,
        "nodes" => words.nodes,
        "switch" => words.switch,
        "failback" => words.failback,
        "internet.down" => words.internet_down,
        "internet.up" => words.internet_up,
        "intercept.active" => words.intercept_active,
        "intercept.xray" => words.intercept_xray,
        "intercept.dns" => words.intercept_dns,
        "intercept.request" => words.intercept_request,
        "intercept.tproxy_unavailable" => words.intercept_tproxy_unavailable,
        "intercept.firewall" => words.intercept_firewall,
        "intercept.repaired" => words.intercept_repaired,
        "intercept.memory" => words.intercept_memory,
        "outage" => words.outage,
        "recovery" => words.recovery,
        "route.direct" => words.main_direct,
        "route.proxy" => words.main_proxy,
        "route.blocked" => words.main_blocked,
        "update_available" => words.update_available,
        "service_route" => words.service_route,
        "subscription_expiring" => words.subscription_expiring,
        "subscription_quota" => words.subscription_quota,
        "subscription_rejected" => words.subscription_rejected,
        "subscription_notice" => words.subscription_notice,
        _ => return None,
    })
}

pub(crate) fn traffic_size(lang: Language, bytes: u64) -> String {
    let units = alerts(lang).volume_units;
    let mut amount = bytes as f64;
    let mut unit = 0;
    while amount >= 1024.0 && unit + 1 < units.len() {
        amount /= 1024.0;
        unit += 1;
    }
    let value = if unit == 0 {
        bytes.to_string()
    } else {
        let value = format!("{amount:.1}");
        match lang {
            Language::En => value,
            Language::Ru => value.replace('.', ","),
        }
    };
    format!("{value} {}", units[unit])
}

fn subscription_details(
    lang: Language,
    zone: Option<&tz::TimeZone>,
    event: &Event,
    sections: &mut Vec<Vec<Line>>,
) {
    let words = alerts(lang);
    let Some(profile) = &event.subscription else {
        return;
    };
    let mut details = Vec::new();
    if let Some(title) = &profile.title {
        details.push(Line::Field(
            words.profile_title,
            panel_label(title, words.unspecified, 100),
        ));
    }
    let mut date = None;
    match event.kind.as_str() {
        "subscription_expiring" => {
            if let Some(days) = profile
                .expire_at
                .filter(|&at| at != 0)
                .map(|at| at.saturating_sub(event.at).div_ceil(86_400))
                .or(event.threshold)
            {
                details.push(Line::Field(words.expiry_days, days.to_string()));
            }
            date = profile.expire_at.map(|at| (words.expiry, at));
        }
        "subscription_quota" => {
            let mut threshold = event.threshold;
            if let Some(used) = profile.used_bytes {
                let mut usage = traffic_size(lang, used);
                if let Some(total) = profile.total_bytes.filter(|&n| n != 0) {
                    let percent = u128::from(used) * 100 / u128::from(total);
                    threshold = threshold.filter(|&n| u128::from(n) != percent);
                    usage = format!(
                        "{usage} {} {} ({percent}%)",
                        words.of,
                        traffic_size(lang, total)
                    );
                }
                details.push(Line::Field(words.quota, usage));
            }
            if let Some(threshold) = threshold {
                details.push(Line::Field(words.quota_threshold, format!("{threshold}%")));
            }
            date = profile.refill_at.map(|at| (words.refill, at));
        }
        "subscription_rejected" => {
            if profile.hwid_not_supported {
                details.push(Line::Text(words.hwid_unsupported.into()));
            }
            if profile.hwid_max_devices_reached {
                details.push(Line::Text(words.hwid_reached.into()));
            }
            if let Some(limit) = profile.hwid_limit.filter(|&n| n != 0) {
                details.push(Line::Field(words.device_limit, limit.to_string()));
            }
        }
        "subscription_notice" => {
            details.push(Line::Text(panel_label(
                profile.announce.as_deref().unwrap_or_default(),
                words.notice_hidden,
                512,
            )));
        }
        _ => (),
    }
    if !details.is_empty() {
        sections.push(details);
    }
    if let Some((label, at)) = date.filter(|&(_, at)| at != 0) {
        sections.push(time_block(lang, zone, label, at));
    }
}

fn panel_label(value: &str, fallback: &str, limit: usize) -> String {
    let lower = value.to_ascii_lowercase();
    if lower.contains("www.")
        || lower.contains("base64:")
        || lower.contains("//")
        || lower
            .split_whitespace()
            .any(|token| token.contains('.') && token.contains('/'))
    {
        return fallback.to_owned();
    }
    safe_text(value, fallback, limit)
}

pub(crate) fn safe_label(value: &str, fallback: &str) -> String {
    safe_text(value, fallback, 100)
}

fn safe_text(value: &str, fallback: &str, limit: usize) -> String {
    let value = value.trim();
    if value.is_empty()
        || value.contains("://")
        || value.chars().any(|character| {
            character.is_control()
                || matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return fallback.into();
    }
    value.chars().take(limit).collect()
}

pub(crate) fn timestamp(lang: Language, seconds: u64) -> String {
    let Some(date) = i64::try_from(seconds)
        .ok()
        .and_then(|value| time::OffsetDateTime::from_unix_timestamp(value).ok())
    else {
        return alerts(lang).unknown_time.into();
    };
    format!(
        "{:02}.{:02}.{:04} {:02}:{:02}:{:02} UTC",
        date.day(),
        date.month() as u8,
        date.year(),
        date.hour(),
        date.minute(),
        date.second()
    )
}

pub fn deliver(
    settings: &Settings,
    event: &Event,
    proxy_client: Option<&Client>,
    control: TelegramControl,
) -> Result<()> {
    deliver_with(
        settings,
        event,
        proxy_client,
        |config, client, alert, timeout| {
            send_telegram(
                config,
                client,
                alert,
                timeout,
                control,
                &settings.instance_name,
            )
        },
        send_email,
    )
}

fn deliver_with(
    settings: &Settings,
    event: &Event,
    proxy_client: Option<&Client>,
    send_telegram: impl FnOnce(&Telegram, &Client, &Alert, Duration) -> Result<()>,
    send_email: impl FnOnce(&Smtp, &Alert, Duration) -> Result<()>,
) -> Result<()> {
    if settings.telegram.is_none() && settings.smtp.is_none() {
        return Ok(());
    }
    let alert = Alert::from_event(settings, event, proxy_client.is_some())?;
    let alert = &alert;
    let timeout = Duration::from_secs(settings.timeout_seconds);
    let telegram = settings
        .telegram
        .as_ref()
        .zip(proxy_client)
        .filter(|_| event.kind != "outage" || settings.smtp.is_none());
    route(
        telegram.map(|(config, address)| move || send_telegram(config, address, alert, timeout)),
        settings
            .smtp
            .as_ref()
            .map(|config| move || send_email(config, alert, timeout)),
    )
}

fn route(
    telegram: Option<impl FnOnce() -> Result<()>>,
    smtp: Option<impl FnOnce() -> Result<()>>,
) -> Result<()> {
    let telegram_result = telegram.map(|send| send());
    if matches!(telegram_result, Some(Ok(()))) {
        return Ok(());
    }
    if let Some(send) = smtp {
        return send();
    }
    telegram_result.unwrap_or_else(|| Err(anyhow!(alerts(language()).no_delivery)))
}

fn send_telegram(
    config: &Telegram,
    client: &Client,
    alert: &Alert,
    timeout: Duration,
    control: TelegramControl,
    instance: &str,
) -> Result<()> {
    Telegram::validate_token(&config.token)?;
    let mut body = json!({
        "chat_id": config.chat_id,
        "parse_mode": "HTML",
        "text": alert.html(),
        "link_preview_options": {"is_disabled": true}
    });
    if config.control && control == TelegramControl::Running {
        body["reply_markup"] = crate::monitor::telegram::keyboard(
            crate::monitor::telegram::navigation(alerts(alert.language)),
            config.shared,
            instance,
        );
    }
    let response = crate::monitor::telegram::request(client, config, "sendMessage")
        .timeout(timeout)
        .json(&body)
        .send()
        .map_err(|_| anyhow!(alerts(language()).unreachable))?;
    ensure!(response.status().is_success(), alerts(language()).rejected);
    #[derive(Deserialize)]
    struct Receipt {
        ok: bool,
    }
    let receipt: Receipt = serde_json::from_reader(response.take(65536))
        .map_err(|_| anyhow!(alerts(language()).receipt))?;
    ensure!(receipt.ok, alerts(language()).unconfirmed);
    Ok(())
}

fn send_email(config: &Smtp, alert: &Alert, timeout: Duration) -> Result<()> {
    let email = Message::builder()
        .from(
            config
                .from
                .parse()
                .map_err(|_| anyhow!(alerts(language()).sender))?,
        )
        .to(config
            .to
            .parse()
            .map_err(|_| anyhow!(alerts(language()).recipient))?)
        .subject(format!("{}: {}", alert.title, alert.summary))
        .header(ContentType::TEXT_PLAIN)
        .body(alert.text())
        .map_err(|_| anyhow!(alerts(language()).compose))?;
    let builder = if config.port == 465 {
        SmtpTransport::relay(&config.host)
    } else {
        SmtpTransport::starttls_relay(&config.host)
    }
    .map_err(|_| anyhow!(alerts(language()).tls))?;
    let builder = if config.username.is_empty() && config.password.is_empty() {
        builder
    } else {
        builder.credentials(Credentials::new(
            config.username.clone(),
            config.password.clone(),
        ))
    };
    let transport = builder.port(config.port).timeout(Some(timeout)).build();
    transport
        .send(&email)
        .map_err(|_| anyhow!(alerts(language()).delivery))?;
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/notifications.rs"]
mod tests;
