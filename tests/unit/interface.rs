use super::*;
use crate::test_fixtures;

#[test]
fn target_label_redacts_url_credentials_path_and_query() {
    for language in [Language::En, Language::Ru] {
        assert_eq!(
            target_label(
                language,
                "https://user:password@example.org/private/token?key=secret"
            ),
            "example.org"
        );
        assert_eq!(
            target_label(language, "private-token"),
            test_fixtures::messages(language)["invalid_target"]
        );
    }
}

#[test]
fn untrusted_names_cannot_control_the_terminal() {
    assert_eq!(display_text("A\r\n\u{1b}\u{202e}B"), "AB");
}

#[test]
fn phone_menu_rows_fit_without_losing_full_detail_text() {
    let label = "🟢 Test node with a long name for a narrow screen";
    let compact = menu_line(label, 28);
    assert!(console::measure_text_width(&compact) <= 24);
    assert!(compact.ends_with('…'));
    assert_eq!(menu_line(label, 100), label);
}

#[test]
fn handover_displays_each_listener_with_its_assigned_protocol() {
    let address = Ipv4Addr::LOCALHOST.into();
    assert_eq!(
        ports_label(address, [Some(10808), None, None]),
        "HTTP 127.0.0.1:10808"
    );
    assert_eq!(
        ports_label(address, [None, Some(10809), None]),
        "SOCKS5 127.0.0.1:10809"
    );
    assert_eq!(
        ports_label(address, [Some(10808), Some(10809), None])
            .lines()
            .collect::<Vec<_>>(),
        ["SOCKS5 127.0.0.1:10809", "HTTP 127.0.0.1:10808"]
    );
}

#[test]
fn listeners_display_ipv6_without_disclosing_credentials() {
    let settings = Settings {
        listen_address: std::net::Ipv6Addr::LOCALHOST.into(),
        proxy_auth: Some(ProxyAuth {
            username: "fixture".into(),
            password: "private-canary".into(),
        }),
        ..Settings::default()
    };
    assert_eq!(configured_endpoint(&settings, 10809), "HTTP [::1]:10809");
    assert_eq!(configured_endpoint(&settings, 10808), "SOCKS5 [::1]:10808");
    assert_eq!(
        ports_label(settings.listen_address, settings.ports()),
        "SOCKS5 [::1]:10808\nHTTP [::1]:10809"
    );
}

#[test]
fn android_setup_suggests_distinct_ephemeral_ports() -> Result<()> {
    let (http, socks) = available_ports()?;
    assert_ne!(http, socks);
    assert_ne!(http, 0);
    assert_ne!(socks, 0);
    Ok(())
}

#[test]
fn subscription_status_formats_traffic_and_dates_in_both_languages() {
    let data = Metadata {
        title: Some("Test account".into()),
        used_bytes: Some(1536),
        total_bytes: Some(2 * 1024 * 1024),
        expire_at: Some(1_735_689_600),
        refill_at: Some(1_735_603_200),
        announce: Some("Renew soon".into()),
        hwid_max_devices_reached: true,
        hwid_limit: Some(3),
        ..Metadata::default()
    };
    for (language, usage) in [
        (Language::En, "1.5 KiB of 2.0 MiB"),
        (Language::Ru, "1,5 КиБ из 2,0 МиБ"),
    ] {
        let output = subscription_lines(language, &data).join("\n");
        assert!(output.contains(usage));
        assert!(output.contains("01.01.2025"));
        assert!(output.contains("31.12.2024"));
        assert!(output.contains("Renew soon"));
        assert!(output.contains(tui!(language, device_limit_reached)));
    }
}

#[test]
fn subscription_status_suppresses_private_links_and_empty_dates() {
    let data = Metadata {
        title: Some("https://example.invalid/private-canary".into()),
        announce: Some("base64:???".into()),
        support_url: Some("https://example.invalid/help".into()),
        profile_web_page_url: Some("https://example.invalid/private".into()),
        expire_at: Some(0),
        total_bytes: Some(0),
        ..Metadata::default()
    };
    for language in [Language::En, Language::Ru] {
        assert!(subscription_lines(language, &data).is_empty());
        assert_eq!(threshold_label(language, &[7, 3, 1]), "7, 3, 1");
        assert_eq!(
            threshold_label(language, &[]),
            tui!(language, thresholds_off)
        );
    }
    assert!(panel_text("Visit example.invalid/private-canary").is_none());
    assert!(panel_text("Test\u{1b}[0m").is_none());
}

#[test]
fn listener_menu_includes_all_combinations_and_keeps_setup_order() {
    for lang in [Language::Ru, Language::En] {
        let modes = input_modes(lang);
        let masks = modes.map(|(_, mask)| mask);
        assert_eq!(
            masks[..3],
            [
                [true, true, false],
                [false, true, false],
                [true, false, false]
            ]
        );
        for (index, mask) in masks.iter().enumerate() {
            assert!(mask.contains(&true));
            assert!(!masks[..index].contains(mask));
        }
        assert_eq!(masks.len(), 7);
    }
}

#[test]
fn mixed_port_is_recognizable_on_its_own_and_with_other_listeners() {
    let mut settings = Settings {
        mixed_port: Some(9090),
        ..Default::default()
    };
    let label = configured_endpoint(&settings, 9090);
    assert_eq!(label, "HTTP/SOCKS5 127.0.0.1:9090");
    assert_eq!(
        ports_label(settings.listen_address, settings.ports())
            .lines()
            .last(),
        Some(label.as_str())
    );
    settings.http_port = None;
    settings.socks_port = None;
    assert_eq!(
        ports_label(settings.listen_address, settings.ports()),
        label
    );
}

#[test]
fn udp_menu_requires_a_loopback_socks_or_shared_listener() {
    for addr in [
        Ipv4Addr::LOCALHOST.into(),
        std::net::Ipv6Addr::LOCALHOST.into(),
    ] {
        assert!(udp_available(addr, Some(1234), None));
        assert!(udp_available(addr, None, Some(3456)));
        assert!(!udp_available(addr, None, None));
    }
    assert!(!udp_available(
        Ipv4Addr::UNSPECIFIED.into(),
        Some(1234),
        Some(3456)
    ));
}

#[test]
fn node_counters_display_zero_and_hide_missing_directions() {
    for (lang, up, down) in [
        (Language::En, "0 B", "1.5 KiB"),
        (Language::Ru, "0 Б", "1,5 КиБ"),
    ] {
        assert!(node_traffic(lang, None, None).is_none());
        assert_eq!(
            node_traffic(lang, Some(0), None).unwrap(),
            tui!(lang, node_upload, up)
        );
        let both = node_traffic(lang, Some(0), Some(1536)).unwrap();
        assert_eq!(
            both.lines().collect::<Vec<_>>(),
            [tui!(lang, node_upload, up), tui!(lang, node_download, down)]
        );
    }
}

#[test]
fn json_settings_show_safe_values_and_localized_guides() -> Result<()> {
    let settings: Settings = serde_json::from_value(serde_json::json!({
        "api": {"listen":"canary","token_file":"canary"},
        "clash_api":{"listen":"canary","secret_file":"canary"},
        "metrics_listen":"canary","resolve_doh":"canary","control_url":"canary",
        "webhooks":[{"url":"canary","secret":"canary"}],
        "manual_links":["wg://canary","wireguard://canary"],"node_bypass":{"canary":"fragment"},
        "balance":{"mode":"round_robin","max_nodes":4},
        "node_filter":{"include":["canary"],"exclude":["canary"]},
        "services":[{"name":"canary","check_url":"canary","interval_seconds":30,
                     "fixed_node":"canary","volume_check":{"url":"canary"}}],
        "volume_check":{"url":"canary","bytes":4096,"interval_seconds":60,"min_kbps":8192},
        "connection_pacing":{"max_new":5,"window_ms":500},
        "tun":{"kill_switch":true,"name":"canary","gateway":["canary"],"routes":["canary"]}
    }))?;
    for lang in [Language::En, Language::Ru] {
        let rows = apply::json_rows(lang, &settings);
        let summary = rows
            .iter()
            .map(|(label, _)| label.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for key in ["clash_api", "tun.kill_switch"] {
            assert!(summary.contains(&format!("{key} · {}", enabled(lang, true))));
        }
        assert!(!summary.contains("canary"));
        for value in [
            "api · TCP",
            "balance · round_robin (4)",
            "node_filter · include 1, exclude 1",
            "services[].fixed_node · 1",
            "services[].volume_check · 1",
            "webhooks · 1",
            "volume_check · 4096",
            "volume_check.min_kbps · 8192",
            "manual_links (WireGuard) · 2",
            "connection_pacing · 5",
        ] {
            assert!(summary.contains(value), "{value}");
        }
        for (row, page) in rows {
            assert_eq!(menu_line(&row, 80), row);
            assert!(row.contains(&format!("docs/{page}.")));
            let guide = row.rsplit_once(" · ").unwrap().1;
            assert_eq!(guide.ends_with(".ru.md"), lang == Language::Ru);
            assert!(std::path::Path::new(guide).is_file(), "{guide}");
        }
    }
    Ok(())
}
