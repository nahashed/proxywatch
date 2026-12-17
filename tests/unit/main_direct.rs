use super::*;
use crate::{
    automation, i18n::Language, notifications::Alert, routing, storage::NodeHealth, webhooks,
};

#[test]
fn fallback_requires_confirmed_outage_uplink_and_unpinned_route() {
    let mut settings = Settings::default();
    let mut state = State {
        internet: Some(true),
        ..Default::default()
    };
    state.nodes.insert(
        "A".into(),
        NodeHealth {
            available: Some(false),
            ..Default::default()
        },
    );
    assert!(!allowed(&settings, &state));
    settings.allow_direct = true;
    assert!(routing::validate(&settings).is_err());
    assert!(!allowed(&settings, &state));
    settings
        .internet_check_urls
        .push("https://example.invalid/".into());
    routing::validate(&settings).unwrap();
    assert!(allowed(&settings, &state));
    settings.fixed_node = Some("A".into());
    assert!(!allowed(&settings, &state));
    settings.fixed_node = None;
    state.paused = true;
    assert!(!allowed(&settings, &state));
    state.paused = false;
    for internet in [Some(false), None] {
        state.internet = internet;
        assert!(!allowed(&settings, &state));
    }
    state.internet = Some(true);
    state.active = Some("A".into());
    assert!(!allowed(&settings, &state));
    state.active = None;
    for available in [None, Some(true)] {
        state.nodes.get_mut("A").unwrap().available = available;
        assert!(!allowed(&settings, &state));
    }
    state.nodes.clear();
    assert!(!allowed(&settings, &state));
}

#[test]
fn transitions_report_the_current_route_once_in_both_languages() {
    for language in [Language::En, Language::Ru] {
        let settings = Settings {
            language,
            ..Default::default()
        };
        let mut state = State {
            status: "outage".into(),
            ..Default::default()
        };
        state.nodes.insert(
            "A".into(),
            NodeHealth {
                available: Some(false),
                ..Default::default()
            },
        );
        for (now, active, kind) in [
            (true, None, "route.direct"),
            (false, None, "route.blocked"),
            (true, None, "route.direct"),
            (false, Some("A"), "route.proxy"),
        ] {
            let previous = state.main_direct;
            state.main_direct = now;
            state.active = active.map(str::to_owned);
            let count = state.history.len();
            record_transition(&mut state, previous, 10);
            record_transition(&mut state, now, 11);
            assert_eq!(state.history.len(), count + 1);
            let event = state.history.last().unwrap();
            assert_eq!(event.kind, kind);
            assert_eq!(state.pending.len(), 1);
            assert_eq!(state.pending[0].kind, kind);
            let hooks = webhooks::from_history(&settings, event);
            assert_eq!(hooks.len(), 1);
            assert_eq!(hooks[0]["type"], kind);
            assert_eq!(automation::summary(&state, true, true)["main_direct"], now);
            assert_eq!(
                automation::summary(&state, true, false)["main_direct"],
                false
            );
            let text = Alert::from_event(&settings, event, false).unwrap().text();
            if now {
                assert!(text.contains(crate::alert_text::alerts(language).direct));
            }
        }
    }
}
