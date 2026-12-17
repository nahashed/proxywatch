use super::*;
use crate::storage::NodeHealth;

#[test]
fn first_screen_keeps_status_node_check_and_live_endpoints_in_order() {
    for lang in [Language::En, Language::Ru] {
        let settings = Settings {
            check_url: "https://check.invalid/private?key=canary".into(),
            ..Default::default()
        };
        let state = State {
            status: "healthy".into(),
            active: Some("sample".repeat(22)),
            updated_at: now(),
            last_probe: Some(true),
            subscription_notices: vec!["canary".into()],
            diagnostics: [("canary".into(), false)].into(),
            ..Default::default()
        };
        let live = Some((
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            [Some(13080), Some(13081), None],
        ));
        for width in [36, 80] {
            let lines = rows(lang, &settings, &state, true, live, width);
            assert_eq!(lines.len(), 5);
            assert!(
                lines
                    .iter()
                    .all(|line| console::measure_text_width(line) < usize::from(width))
            );
            assert!(lines[0].contains(tui!(lang, healthy)));
            assert!(lines[1].contains("sample"));
            assert!(lines[2].contains("check.invalid"));
            assert!(lines[3].contains("SOCKS5 127.0.0.1:13081"));
            assert!(lines[4].contains("HTTP 127.0.0.1:13080"));
            assert!(!lines.join("").contains("canary"));
        }
        let stopped = rows(lang, &settings, &state, false, None, 80);
        assert!(stopped[0].contains(tui!(lang, stopped)));
        assert!(stopped[1].contains(tui!(lang, no_active)));
        assert!(!stopped.join("").contains("sample"));
        assert!(!stopped[2].contains(tui!(lang, available)));
    }
}

#[test]
fn failure_help_uses_the_active_probe_or_a_shared_failure_stage() {
    for lang in [Language::En, Language::Ru] {
        let mut state = State {
            status: "outage".into(),
            ..Default::default()
        };
        assert_eq!(guidance(lang, &state), tui!(lang, inventory_help));
        for (stage, hint) in [
            (FailureStage::Address, tui!(lang, address_help)),
            (FailureStage::Handshake, tui!(lang, handshake_help)),
            (FailureStage::Target, tui!(lang, target_help)),
            (FailureStage::Volume, tui!(lang, volume_help)),
        ] {
            state.nodes.insert(
                "one".into(),
                NodeHealth {
                    failure_stage: Some(stage),
                    ..Default::default()
                },
            );
            assert_eq!(guidance(lang, &state), hint);
            assert!(console::measure_text_width(hint) < 80);
        }
        state.nodes.insert(
            "two".into(),
            NodeHealth {
                failure_stage: Some(FailureStage::Address),
                ..Default::default()
            },
        );
        assert_eq!(guidance(lang, &state), tui!(lang, nodes_help));
        state.active = Some("two".into());
        assert_eq!(guidance(lang, &state), tui!(lang, address_help));
        state.paused = true;
        state.status = "healthy".into();
        assert_eq!(headline(lang, &state, true), tui!(lang, switching_paused));
    }
}

#[test]
fn telegram_control_is_localized_and_does_not_outlive_the_process() {
    use crate::storage::TelegramControl;
    for lang in [Language::En, Language::Ru] {
        let mut state = State::default();
        assert_eq!(
            telegram_control(lang, &state, true),
            tui!(lang, control_disabled)
        );
        state.telegram_control = TelegramControl::Running;
        assert_eq!(
            telegram_control(lang, &state, true),
            tui!(lang, control_running)
        );
        state.telegram_control = TelegramControl::Conflict;
        let rows = rows(lang, &Settings::default(), &state, true, None, 36);
        assert_eq!(rows.last().unwrap(), tui!(lang, control_conflict));
        assert_eq!(
            telegram_control(lang, &state, false),
            tui!(lang, control_disabled)
        );
    }
}
