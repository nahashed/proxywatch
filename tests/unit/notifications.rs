use super::*;
use crate::test_fixtures;
use std::cell::RefCell;

#[test]
fn telegram_success_stops_and_failure_or_absent_route_uses_email() {
    for (enable_telegram, success, expected) in [
        (true, true, vec!["telegram"]),
        (true, false, vec!["telegram", "smtp"]),
        (false, false, vec!["smtp"]),
    ] {
        let calls = RefCell::new(Vec::new());
        route(
            enable_telegram.then_some(|| {
                calls.borrow_mut().push("telegram");
                ensure!(success, "test");
                Ok(())
            }),
            Some(|| {
                calls.borrow_mut().push("smtp");
                Ok(())
            }),
        )
        .unwrap();
        assert_eq!(*calls.borrow(), expected);
    }
}

fn visible_html(html: &str) -> String {
    html.replace("<b>", "")
        .replace("</b>", "")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[test]
fn both_channels_distinguish_node_changes_from_the_active_route() {
    let event = Event {
        at: 180,
        kind: "nodes".into(),
        active: Some("Primary".into()),
        available: 1,
        total: 2,
        started_at: 60,
        changes: vec![("Backup".into(), true)],
        ..Event::default()
    };
    for language in [Language::En, Language::Ru] {
        let expected = test_fixtures::messages(language);
        let settings = Settings {
            language,
            instance_name: "Test instance".into(),
            instance_description: "Monitoring".into(),
            time_zone: Some("UTC0".into()),
            ..Settings::default()
        };
        let alert = Alert::from_event(&settings, &event, false).unwrap();
        let plain = alert.text();
        let html = alert.html();
        assert_eq!(visible_html(&html), plain);
        for (message, prefix, bold) in [
            (plain.as_str(), "node_alert_plain", false),
            (html.as_str(), "node_alert_html", true),
        ] {
            let tail = message.strip_prefix(&expected[prefix]).unwrap();
            let blocks: Vec<_> = tail.strip_prefix("\n\n").unwrap().split("\n\n").collect();
            assert_eq!(blocks.len(), 2);
            for (block, key, utc_key) in [
                (blocks[0], "event_heading", "utc_event"),
                (blocks[1], "start_heading", "utc_start"),
            ] {
                let label = &expected[key];
                let date = &expected[utc_key];
                let line = if bold {
                    format!("<b>{label}:</b> {date}")
                } else {
                    format!("{label}: {date}")
                };
                assert_eq!(block, line);
            }
        }
    }
}

#[test]
fn both_channels_use_the_instance_zone_for_every_time() {
    let settings = Settings {
        time_zone: Some("MSK-3".into()),
        ..Settings::default()
    };
    let event = Event {
        at: 180,
        started_at: 60,
        kind: "nodes".into(),
        ..Event::default()
    };
    for (event, expected) in [
        (event, "03:01 MSK (UTC+03:00)"),
        (
            subscription_event("subscription_expiring"),
            "03:00 MSK (UTC+03:00)",
        ),
        (
            subscription_event("subscription_quota"),
            "03:00 MSK (UTC+03:00)",
        ),
    ] {
        let alert = Alert::from_event(&settings, &event, false).unwrap();
        for text in [alert.text(), alert.html()] {
            assert_eq!(text.matches("UTC").count(), 2);
            assert_eq!(text.matches(" MSK (UTC+03:00)").count(), 2);
            assert!(text.contains(expected));
        }
    }
}

#[test]
fn omits_empty_purpose_and_redundant_or_unknown_start_time() {
    for language in [Language::En, Language::Ru] {
        let expected = test_fixtures::messages(language);
        for started_at in [0, 177, 179] {
            let event = Event {
                at: 179,
                started_at,
                kind: "snapshot".into(),
                ..Event::default()
            };
            let alert = Alert::from_event(
                &Settings {
                    language,
                    ..Settings::default()
                },
                &event,
                false,
            )
            .unwrap();
            let plain = alert.text();
            assert_eq!(visible_html(&alert.html()), plain);
            assert!(!plain.contains(&expected["purpose_label"]));
            assert!(!plain.contains(&expected["start_heading"]));
            assert_eq!(plain.matches(&expected["event_heading"]).count(), 1);
        }
    }
}

#[test]
fn escapes_user_data_only_in_html_and_redacts_urls_in_both_channels() {
    let settings = Settings {
        instance_name: "Test <b> & team".into(),
        instance_description: "Monitoring A & B".into(),
        ..Settings::default()
    };
    let event = Event {
        kind: "switch".into(),
        from: Some("https://example.invalid/private".into()),
        to: Some("Primary > A".into()),
        active: Some("Primary > A".into()),
        changes: vec![
            ("<i>Backup & reserve</i>".into(), true),
            ("https://example.invalid/private".into(), false),
        ],
        ..Event::default()
    };
    let alert = Alert::from_event(&settings, &event, false).unwrap();
    let plain = alert.text();
    let html = alert.html();
    assert_eq!(visible_html(&html), plain);
    for (raw, escaped) in [
        ("Test <b> & team", "Test &lt;b&gt; &amp; team"),
        ("Monitoring A & B", "Monitoring A &amp; B"),
        ("Primary > A", "Primary &gt; A"),
        (
            "<i>Backup & reserve</i>",
            "&lt;i&gt;Backup &amp; reserve&lt;/i&gt;",
        ),
    ] {
        assert!(plain.contains(raw));
        assert!(html.contains(escaped));
        assert!(!html.contains(raw));
    }
    for message in [plain, html] {
        assert!(!message.contains("example.invalid"));
        assert!(!message.contains("private"));
    }
}

#[test]
fn formats_each_event_in_both_languages_for_both_channels() {
    for language in [Language::En, Language::Ru] {
        let expected = test_fixtures::messages(language);
        let settings = Settings {
            language,
            ..Settings::default()
        };
        for kind in [
            "snapshot", "nodes", "switch", "failback", "outage", "recovery",
        ] {
            let event = Event {
                kind: kind.into(),
                active: Some("Primary".into()),
                available: 1,
                total: 2,
                ..Event::default()
            };
            let alert = Alert::from_event(&settings, &event, false).unwrap();
            let plain = alert.text();
            let html = alert.html();
            assert_eq!(alert.summary, expected[kind]);
            assert_eq!(plain.lines().next(), Some(expected[kind].as_str()));
            assert!(html.starts_with(&format!("<b>{}</b>\n\n", expected[kind])));
            assert_eq!(visible_html(&html), plain);
            let route = if kind == "outage" {
                "outage_route"
            } else {
                "normal_route"
            };
            assert!(plain.contains(&expected[route]));
        }
    }
}

#[test]
fn a_single_healthy_node_is_named_once_in_the_snapshot() {
    let mut event = Event {
        kind: "snapshot".into(),
        total: 1,
        available: 1,
        active: Some("Primary".into()),
        changes: vec![("Primary".into(), true)],
        ..Event::default()
    };
    let settings = Settings::default();
    let one = Alert::from_event(&settings, &event, false).unwrap().html();
    assert_eq!(one.matches("Primary").count(), 1);
    event.total = 2;
    event.changes.push(("Reserve".into(), false));
    let two = Alert::from_event(&settings, &event, false).unwrap().html();
    let expected = test_fixtures::messages(settings.language);
    assert!(two.contains(&format!("\n\n<b>{}</b>\nPrimary:", expected["node_states"])));
    assert!(two.contains("\nReserve:"));
    assert!(!two.contains('•'));
}

#[test]
fn keeps_large_snapshots_within_telegrams_limit_after_html_parsing() {
    let event = Event {
        kind: "snapshot".into(),
        total: 500,
        available: 500,
        changes: (0..500).map(|_| ("<&𝄞>".repeat(25), true)).collect(),
        ..Event::default()
    };
    for language in [Language::En, Language::Ru] {
        let settings = Settings {
            language,
            ..Settings::default()
        };
        let alert = Alert::from_event(&settings, &event, false).unwrap();
        let visible = visible_html(&alert.html());
        assert_eq!(visible, alert.text());
        assert!(visible.encode_utf16().count() <= 4096);
        assert_eq!(
            visible
                .lines()
                .filter(|line| line.starts_with("<&𝄞>"))
                .count(),
            5
        );
        assert!(visible.contains(&test_fixtures::messages(language)["truncated"]));
    }
}

#[test]
fn delayed_outage_and_recovery_both_reach_telegram_when_the_proxy_returns() {
    let settings = Settings {
        telegram: Some(Telegram {
            control: false,
            shared: false,
            token: "synthetic".into(),
            chat_id: "test".into(),
        }),
        ..Settings::default()
    };
    let mut event = Event {
        at: 1,
        kind: "outage".into(),
        from: Some("Primary".into()),
        to: None,
        ..Event::default()
    };
    let client = Client::builder().no_proxy().build().unwrap();
    let sent = RefCell::new(Vec::new());
    let send = |_: &Telegram, actual: &Client, alert: &Alert, _: Duration| {
        assert!(std::ptr::eq(actual, &client));
        sent.borrow_mut().push(alert.summary);
        Ok(())
    };
    let no_email = |_: &Smtp, _: &Alert, _: Duration| -> Result<()> { panic!("SMTP is disabled") };
    assert!(deliver_with(&settings, &event, None, send, no_email).is_err());
    assert!(sent.borrow().is_empty());
    deliver_with(&settings, &event, Some(&client), send, no_email).unwrap();
    event.kind = "recovery".into();
    event.to = Some("Reserve".into());
    deliver_with(&settings, &event, Some(&client), send, no_email).unwrap();
    let expected = test_fixtures::messages(settings.language);
    assert_eq!(
        *sent.borrow(),
        [expected["delayed"].as_str(), expected["recovery"].as_str()]
    );
}

#[test]
fn periodic_summary_uses_telegram_through_a_live_route_and_direct_smtp_during_outage() -> Result<()>
{
    let settings = Settings {
        telegram: Some(Telegram {
            control: false,
            shared: false,
            token: "fixture".into(),
            chat_id: "room".into(),
        }),
        smtp: Some(Smtp {
            host: "example.invalid".into(),
            port: 465,
            username: String::new(),
            password: String::new(),
            from: "from@example.invalid".into(),
            to: "to@example.invalid".into(),
        }),
        ..Default::default()
    };
    let event = Event {
        kind: "snapshot".into(),
        total: 4,
        ..Default::default()
    };
    let send_mail = |_: &Smtp, alert: &Alert, _: Duration| {
        assert_eq!(alert.summary, alerts(settings.language).snapshot);
        assert!(alert.text().contains(alerts(settings.language).stopped));
        Ok(())
    };
    deliver_with(
        &settings,
        &event,
        None,
        |_, _, _, _| panic!("direct Telegram"),
        send_mail,
    )?;
    let client = Client::builder().no_proxy().build()?;
    let healthy = Event {
        active: Some("Node".into()),
        available: 1,
        ..event
    };
    deliver_with(
        &settings,
        &healthy,
        Some(&client),
        |_, actual, _, _| {
            assert!(std::ptr::eq(actual, &client));
            Ok(())
        },
        |_, _, _| panic!("duplicate email"),
    )?;
    for language in [Language::En, Language::Ru] {
        let settings = Settings {
            language,
            ..settings.clone()
        };
        let degraded = Event {
            active_probe: Some(false),
            ..healthy.clone()
        };
        let text = Alert::from_event(&settings, &degraded, false)?.text();
        assert!(text.contains(alerts(language).route_probe_failed));
        assert!(
            !Alert::from_event(&settings, &healthy, false)?
                .text()
                .contains(alerts(language).route_probe_failed)
        );
    }
    Ok(())
}

#[test]
fn token_syntax_accepts_ascii_bot_ids_and_url_safe_secrets() {
    assert!(Telegram::validate_token("123456:AbC_x-Y0123").is_ok());
    for malformed in [
        "",
        "fixture",
        ":secret",
        "123:",
        "id:secret",
        "123:a:b",
        "４:x",
        "123:токен",
        "123:a b",
        "123:a/b",
        "123:a?b",
        "123:a#b",
        "123:a\n",
    ] {
        assert!(Telegram::validate_token(malformed).is_err());
    }
}

#[test]
fn legacy_malformed_token_falls_back_to_smtp_before_a_telegram_request() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = crate::storage::Paths::resolve(Some(temp.path().to_owned()))?;
    let legacy = json!({"subscription_url":"https://example.invalid/sub","timeout_seconds":1,
        "telegram":{"token":"private-canary/?","chat_id":"room"},
        "smtp":{"host":"example.invalid","port":465,"username":"","password":"",
                "from":"from@example.invalid","to":"to@example.invalid"}});
    std::fs::write(
        temp.path().join("settings.json"),
        serde_json::to_vec(&legacy)?,
    )?;
    let settings = paths.load_settings()?;
    assert!(settings.validate_for_save().is_err());
    let file = temp.path().join("settings.json");
    let metadata = std::fs::metadata(&file)?;
    assert!(
        paths
            .with_handover_settings(Some(&settings), &settings, || panic!(
                "invalid configuration started"
            ))
            .is_err()
    );
    use std::os::unix::fs::MetadataExt;
    assert_eq!(std::fs::metadata(file)?.ino(), metadata.ino());
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let client = Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!(
            "http://{}",
            listener.local_addr()?
        ))?)
        .build()?;
    let event = Event {
        kind: "snapshot".into(),
        ..Default::default()
    };
    let mut sent_by_mail = false;
    deliver_with(
        &settings,
        &event,
        Some(&client),
        |config, client, alert, timeout| {
            send_telegram(
                config,
                client,
                alert,
                timeout,
                TelegramControl::Disabled,
                "test",
            )
        },
        |_, _, _| {
            sent_by_mail = true;
            Ok(())
        },
    )?;
    assert!(sent_by_mail);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    Ok(())
}

fn subscription_event(kind: &str) -> Event {
    Event {
        at: 1,
        kind: kind.to_owned(),
        started_at: 120,
        active: Some("Primary".into()),
        threshold: match kind {
            "subscription_quota" => Some(80),
            "subscription_expiring" => Some(7),
            _ => None,
        },
        subscription: Some(crate::subscription::Metadata {
            title: Some("Test <b> & team".into()),
            announce: Some("Heads <up> & team".into()),
            used_bytes: Some(17 << 29),
            total_bytes: Some(10 << 30),
            expire_at: Some(3 * 86_400),
            refill_at: Some(86_400),
            hwid_limit: Some(4),
            hwid_max_devices_reached: true,
            support_url: Some("https://example.invalid/private-canary".into()),
            profile_web_page_url: Some("https://example.invalid/private-canary".into()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn renders_only_relevant_subscription_details_in_both_languages_and_channels() -> Result<()> {
    for language in [Language::En, Language::Ru] {
        let expected = test_fixtures::messages(language);
        let settings = Settings {
            language,
            time_zone: Some("UTC0".into()),
            ..Settings::default()
        };
        for (kind, fields) in [
            (
                "subscription_expiring",
                &["expiry_date", "expiry_threshold"][..],
            ),
            (
                "subscription_quota",
                &["traffic_usage", "quota_threshold", "refill_date"],
            ),
            ("subscription_rejected", &["device_limit", "hwid_reached"]),
            ("subscription_notice", &[]),
        ] {
            let event = subscription_event(kind);
            let alert = Alert::from_event(&settings, &event, false)?;
            let html = alert.html();
            let plain = alert.text();
            assert_eq!(visible_html(&html), plain);
            assert_eq!(alert.summary, expected[kind]);
            assert!(html.contains("Test &lt;b&gt; &amp; team"));
            assert!(plain.contains(&expected["event_heading"]));
            assert!(!plain.contains(&expected["start_heading"]));
            assert!(!plain.contains(&expected["normal_route"]));
            assert!(!plain.contains("private-canary"));
            assert_eq!(
                html.contains("Heads &lt;up&gt; &amp; team"),
                kind == "subscription_notice"
            );
            for field in fields {
                assert!(plain.contains(&expected[*field]), "{plain}");
            }
        }
        let mut event = subscription_event("subscription_rejected");
        let profile = event.subscription.as_mut().unwrap();
        profile.hwid_max_devices_reached = false;
        profile.hwid_not_supported = true;
        let text = Alert::from_event(&settings, &event, false)?.text();
        assert!(text.contains(&expected["hwid_unsupported"]));
        assert!(!text.contains(&expected["hwid_reached"]));
    }
    Ok(())
}

#[test]
fn hides_sensitive_panel_text_in_both_channels() -> Result<()> {
    let settings = Settings::default();
    for raw in [
        "https://example.invalid/private-canary",
        "example.invalid/private-canary",
        "base64:private-canary",
        "hidden\u{202e}private-canary",
        "hidden\nprivate-canary",
    ] {
        let mut event = subscription_event("subscription_notice");
        let profile = event.subscription.as_mut().unwrap();
        profile.announce = Some(raw.into());
        profile.title = Some(raw.into());
        let alert = Alert::from_event(&settings, &event, false)?;
        assert!(
            alert
                .text()
                .contains(&test_fixtures::messages(settings.language)["notice_hidden"])
        );
        assert!(!alert.text().contains("private-canary"));
        assert!(!alert.html().contains("private-canary"));
    }
    Ok(())
}

#[test]
fn routes_subscription_events_in_summary_and_changes_modes() -> Result<()> {
    use crate::storage::NotificationMode;
    let client = Client::builder().no_proxy().build()?;
    for notification_mode in [NotificationMode::Summary, NotificationMode::Changes] {
        let settings = Settings {
            notification_mode,
            telegram: Some(Telegram {
                control: false,
                shared: false,
                token: "fixture".into(),
                chat_id: "room".into(),
            }),
            smtp: Some(Smtp {
                host: "example.invalid".into(),
                port: 465,
                username: String::new(),
                password: String::new(),
                from: "from@example.invalid".into(),
                to: "to@example.invalid".into(),
            }),
            ..Settings::default()
        };
        for kind in [
            "subscription_expiring",
            "subscription_quota",
            "subscription_rejected",
            "subscription_notice",
        ] {
            let event = subscription_event(kind);
            let expected = event_label(settings.language, kind).unwrap();
            let mut telegram_sent = false;
            let mut mail_sent = false;
            deliver_with(
                &settings,
                &event,
                Some(&client),
                |_, actual, alert, _| {
                    assert!(std::ptr::eq(actual, &client));
                    assert_eq!(alert.summary, expected);
                    telegram_sent = true;
                    Ok(())
                },
                |_, _, _| panic!("duplicate email"),
            )?;
            deliver_with(
                &settings,
                &event,
                None,
                |_, _, _, _| panic!("direct Telegram"),
                |_, alert, _| {
                    assert_eq!(alert.summary, expected);
                    mail_sent = true;
                    Ok(())
                },
            )?;
            assert!(telegram_sent && mail_sent);
        }
    }
    Ok(())
}

#[test]
fn saved_service_reasons_render_in_both_channels_and_languages() -> Result<()> {
    use ServiceReason::*;
    let legacy: Event = serde_json::from_str(r#"{"kind":"service_route","from":"A"}"#)?;
    assert!(legacy.service_reason.is_none());
    for language in [Language::En, Language::Ru] {
        let settings = Settings {
            language,
            ..Default::default()
        };
        let words = alerts(language);
        for (reason, label) in [
            (Some(NodeCheckFailed), words.node_check_failed),
            (Some(AllNodesDown), words.all_nodes_down),
            (Some(NodeRecovered), words.node_recovered),
            (Some(DirectCheckFailed), words.direct_check_failed),
            (Some(DirectAvailable), words.direct_available),
            (Some(NoRoute), words.no_route),
            (None, words.reason_unknown),
        ] {
            let event = Event {
                service_reason: reason,
                ..legacy.clone()
            };
            let saved = serde_json::from_str(&serde_json::to_string(&event)?)?;
            let alert = Alert::from_event(&settings, &saved, false)?;
            assert!(alert.text().contains(&format!("{}: {label}", words.reason)));
            assert!(
                alert
                    .html()
                    .contains(&format!("<b>{}:</b> {label}", words.reason))
            );
            assert!(!alert.text().contains(words.stopped));
        }
    }
    Ok(())
}

#[test]
fn service_changes_render_the_route_and_escape_untrusted_labels() -> Result<()> {
    for language in [Language::En, Language::Ru] {
        let settings = Settings {
            language,
            ..Default::default()
        };
        let event = Event {
            kind: "service_route".into(),
            service: Some("A&B".into()),
            from: Some("<node>".into()),
            service_direct: true,
            ..Default::default()
        };
        let alert = Alert::from_event(&settings, &event, false)?;
        let words = alerts(language);
        assert_eq!(alert.summary, words.service_route);
        assert!(alert.text().contains(&format!("<node> → {}", words.direct)));
        assert!(alert.html().contains("A&amp;B"));
        assert!(alert.html().contains("&lt;node&gt;"));
        let blocked = Event {
            from: None,
            service_was_direct: true,
            service_direct: false,
            ..event
        };
        let alert = Alert::from_event(&settings, &blocked, false)?;
        assert!(
            alert
                .text()
                .contains(&format!("{} → {}", words.direct, words.service_blocked))
        );
        let bypass = Event {
            service_direct_bypass: true,
            ..blocked
        };
        let alert = Alert::from_event(&settings, &bypass, false)?;
        assert!(
            alert
                .html()
                .contains(&format!("{} → {}", words.direct, words.direct_bypass))
        );
        let restored = Event {
            service_direct_bypass: false,
            service_was_direct_bypass: true,
            service_was_direct: false,
            to: Some("B".into()),
            ..bypass
        };
        let alert = Alert::from_event(&settings, &restored, false)?;
        assert!(
            alert
                .text()
                .contains(&format!("{} → B", words.direct_bypass))
        );
    }
    Ok(())
}

#[test]
fn saved_failures_render_in_both_channels_and_languages() -> Result<()> {
    use crate::storage::FailureStage::{Address, Handshake, Target, Volume};
    let old: Event = serde_json::from_str(r#"{"kind":"nodes","changes":[["A",false]]}"#)?;
    assert!(old.failure_stages.is_empty());
    let event = Event {
        kind: "nodes".into(),
        total: 4,
        changes: ["A", "B", "C", "D"].map(|name| (name.into(), false)).into(),
        failure_stages: [
            ("A".into(), Address),
            ("B".into(), Handshake),
            ("C".into(), Volume),
            ("D".into(), Target),
        ]
        .into(),
        ..Event::default()
    };
    let restored: Event = serde_json::from_slice(&serde_json::to_vec(&event)?)?;
    let client = Client::builder().no_proxy().build()?;
    for language in [Language::En, Language::Ru] {
        let settings = Settings {
            language,
            telegram: Some(Telegram {
                control: false,
                shared: false,
                token: "fixture".into(),
                chat_id: "room".into(),
            }),
            smtp: Some(Smtp {
                host: "example.invalid".into(),
                port: 465,
                username: String::new(),
                password: String::new(),
                from: "from@example.invalid".into(),
                to: "to@example.invalid".into(),
            }),
            ..Default::default()
        };
        let html = RefCell::new(String::new());
        let plain = RefCell::new(String::new());
        deliver_with(
            &settings,
            &restored,
            Some(&client),
            |_, _, alert, _| {
                html.replace(alert.html());
                anyhow::bail!("simulate Telegram failure")
            },
            |_, alert, _| {
                plain.replace(alert.text());
                Ok(())
            },
        )?;
        let text = plain.into_inner();
        assert_eq!(visible_html(&html.into_inner()), text);
        assert_eq!(Alert::from_event(&settings, &restored, false)?.text(), text);
        let words = alerts(language);
        for (name, reason) in [
            ("A", words.stage_address),
            ("B", words.stage_handshake),
            ("C", words.stage_volume),
            ("D", words.stage_target),
        ] {
            assert!(text.contains(&format!("{name}: {} ({reason})", words.down)));
        }
        assert!(
            !Alert::from_event(&settings, &old, false)?
                .text()
                .contains(words.stage_address)
        );
    }
    Ok(())
}

#[test]
fn firewall_events_explain_repairs_without_localizing_machine_data() -> Result<()> {
    let settings = Settings::default();
    let legacy: Event = serde_json::from_value(json!({"kind": "intercept.firewall"}))?;
    assert!(serde_json::to_value(&legacy)?.get("firewall").is_none());
    let legacy_events = crate::webhooks::from_history(&settings, &legacy);
    assert!(legacy_events[0]["data"].get("firewall").is_none());

    let checks = json!({
        "checked_at": 100, "budget_ms": 1500, "consecutive_failures": 0,
        "dns": {"result":"ok", "elapsed_ms":17},
        "http": {"result":"ok", "elapsed_ms":48}
    });
    for (kind, issue, english, russian) in [
        (
            "intercept.repaired",
            json!({"family":"ipv6", "rule":"lan_jump"}),
            "IPv6 · LAN jump",
            "IPv6 · нет перехода",
        ),
        (
            "intercept.firewall",
            json!({"family":"unknown", "rule":"inspection"}),
            "could not inspect",
            "не удалось проверить",
        ),
    ] {
        let event: Event = serde_json::from_value(json!({
            "kind":kind, "firewall":issue, "intercept_checks":checks,
            "active":"private-canary"
        }))?;
        for (language, reason) in [(Language::En, english), (Language::Ru, russian)] {
            let settings = Settings {
                language,
                ..Settings::default()
            };
            let alert = Alert::from_event(&settings, &event, false)?;
            let text = alert.text();
            assert_eq!(visible_html(&alert.html()), text);
            assert!(text.contains(reason) && text.contains("17") && text.contains("48"));
            assert!(!text.contains("private-canary"));
            let events = crate::webhooks::from_history(&settings, &event);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["type"], kind);
            assert_eq!(
                events[0]["data"],
                json!({"checks":checks, "firewall":issue})
            );
        }
    }
    Ok(())
}
