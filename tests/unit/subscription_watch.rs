use super::*;
use crate::storage::Telegram;
use crate::subscription::Metadata;
use crate::subscription_identity::HwidMode;

const DAY: u64 = 86_400;

fn config() -> Settings {
    Settings {
        subscription_url: "https://example.invalid/private-canary".into(),
        telegram: Some(Telegram {
            control: false,
            shared: false,
            token: "123:fixture".into(),
            chat_id: "fixture".into(),
        }),
        ..Default::default()
    }
}

fn thresholds(events: &[Event]) -> Vec<Option<u64>> {
    events.iter().map(|e| e.threshold).collect()
}

#[test]
fn expiry_advances_without_refresh_and_renewal_cancels_pending_reminders() {
    let mut settings = config();
    settings.subscription_alerts.expire_days = vec![3, 1, 7];
    let mut state = State::default();
    let mut profile = Metadata {
        expire_at: Some(8 * DAY),
        ..Default::default()
    };
    state.update_panel(&settings, Some(profile.clone()), vec![], DAY - 1);
    assert!(state.history.is_empty());
    for at in [DAY, DAY + 1, 5 * DAY, 7 * DAY, 8 * DAY] {
        state.check_expiry(&settings, at);
    }
    assert_eq!(thresholds(&state.history), [Some(7), Some(3), Some(1)]);
    assert_eq!(thresholds(&state.subscription_alerts.pending), [Some(1)]);
    assert_eq!(
        state.subscription_alerts.pending[0].kind,
        "subscription_expiring"
    );
    profile.expire_at = Some(30 * DAY);
    state.update_panel(&settings, Some(profile), vec![], 9 * DAY);
    assert!(state.subscription_alerts.pending.is_empty());
    // Crossing multiple thresholds between checks only generates the most urgent one.
    state.check_expiry(&settings, 28 * DAY);
    assert_eq!(thresholds(&state.subscription_alerts.pending), [Some(3)]);
    assert_eq!(state.history.len(), 4);
}

#[test]
fn quota_is_exact_at_large_values_and_rearms_after_refill_or_plan_change() {
    let mut settings = config();
    settings.subscription_alerts.traffic_percent = vec![95, 80];
    let mut state = State::default();
    let boundary = (u64::MAX / 5) * 4;
    let mut profile = Metadata {
        total_bytes: Some(u64::MAX),
        ..Default::default()
    };
    for (i, used) in [boundary - 1, boundary, boundary + 1, u64::MAX, boundary]
        .into_iter()
        .enumerate()
    {
        profile.used_bytes = Some(used);
        state.update_panel(&settings, Some(profile.clone()), vec![], i as u64);
    }
    assert_eq!(thresholds(&state.history), [Some(80), Some(95), Some(80)]);
    assert_eq!(state.history[0].at, 1);
    assert_eq!(thresholds(&state.subscription_alerts.pending), [Some(80)]);
    profile.refill_at = Some(DAY);
    state.update_panel(&settings, Some(profile.clone()), vec![], 5);
    assert_eq!(state.history.len(), 4);
    profile.total_bytes = Some(boundary);
    state.update_panel(&settings, Some(profile.clone()), vec![], 6);
    assert_eq!(thresholds(&state.subscription_alerts.pending), [Some(95)]);
    assert_eq!(state.history.len(), 5);
    profile.total_bytes = Some(0);
    state.update_panel(&settings, Some(profile), vec![], 7);
    assert!(state.subscription_alerts.pending.is_empty());
    assert_eq!(state.history.len(), 5);
}

#[test]
fn sqlite_keeps_unsent_alerts_without_replaying_sent_ones_or_copying_urls() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().to_owned()))?;
    let settings = config();
    let mut state = paths.load_state()?;
    state.restore_watch(&settings);
    let profile = Metadata {
        title: Some("Example".into()),
        expire_at: Some(3 * DAY),
        used_bytes: Some(97),
        total_bytes: Some(100),
        announce: Some("New plan".into()),
        support_url: Some("https://help.invalid/private-canary".into()),
        profile_web_page_url: Some("https://panel.invalid/private-canary".into()),
        ..Default::default()
    };
    state.update_panel(&settings, Some(profile.clone()), vec![], 1);
    assert_eq!(state.subscription_alerts.pending.len(), 3);
    state
        .subscription_alerts
        .pending
        .retain(|e| e.kind == "subscription_quota");
    state.subscription_alerts.attempted_at = Some(2);
    paths.save_state(&mut state)?;
    let mut restored = paths.load_state()?;
    restored.restore_watch(&settings);
    restored.update_panel(&settings, Some(profile), vec![], 3);
    assert_eq!(restored.history.len(), 3);
    assert_eq!(
        thresholds(&restored.subscription_alerts.pending),
        [Some(95)]
    );
    assert_eq!(restored.subscription_alerts.attempted_at, Some(2));
    assert!(restored.history.iter().all(|e| e.at == 1));
    let log = serde_json::to_string(&(&restored.history, &restored.subscription_alerts))?;
    assert!(!log.contains("private-canary"));
    Ok(())
}

#[test]
fn source_changes_reset_only_the_subscription_watch() {
    let original = config();
    for changed in [
        Settings {
            subscription_url: "https://other.invalid/sub".into(),
            ..original.clone()
        },
        Settings {
            subscription_hwid: HwidMode::Toggle(true),
            ..original.clone()
        },
        Settings {
            fallback_subscription_urls: vec!["https://fallback.invalid/sub".into()],
            ..original.clone()
        },
    ] {
        let mut state = State::default();
        state.restore_watch(&original);
        let profile = Metadata {
            expire_at: Some(DAY),
            ..Default::default()
        };
        state.update_panel(&original, Some(profile.clone()), vec!["Notice".into()], 1);
        state.subscription_alerts.attempted_at = Some(1);
        state.restore_watch(&changed);
        assert!(state.subscription.is_none());
        assert!(state.subscription_notices.is_empty());
        assert!(state.subscription_alerts.pending.is_empty());
        assert!(state.subscription_alerts.attempted_at.is_none());
        assert_eq!(state.history.len(), 2);
        state.update_panel(&changed, Some(profile), vec!["Notice".into()], 2);
        assert_eq!(state.history.len(), 4);
    }
}

#[test]
fn panel_message_without_metadata_is_retained_and_superseded_by_the_latest_notice() {
    let mut state = State::default();
    let settings = config();
    for (at, text) in [(1, "First"), (2, "First"), (3, "Updated")] {
        state.update_panel(&settings, None, vec![text.into()], at);
    }
    assert_eq!(state.history.len(), 2);
    assert_eq!(state.subscription_alerts.pending.len(), 1);
    let event = &state.subscription_alerts.pending[0];
    assert_eq!(event.kind, "subscription_notice");
    assert_eq!(
        event
            .subscription
            .as_ref()
            .and_then(|m| m.announce.as_deref()),
        Some("Updated")
    );
    assert_eq!(state.subscription_notices, ["Updated"]);
    state.update_panel(&settings, None, vec![], 4);
    assert!(state.subscription_alerts.pending.is_empty());
}

#[test]
fn device_rejection_keeps_status_notices_without_duplicate_alerts() {
    let mut state = State::default();
    let settings = config();
    for at in [1, 2] {
        let profile = Metadata {
            hwid_max_devices_reached: true,
            hwid_limit: Some(4),
            announce: Some("Limit reached".into()),
            ..Default::default()
        };
        state.update_panel(&settings, Some(profile), vec!["Plan expired".into()], at);
    }
    assert_eq!(
        crate::automation::summary(&state, true, true)["subscription_notices"],
        serde_json::json!(["Plan expired"])
    );
    assert_eq!(state.history.len(), 1);
    assert_eq!(state.history[0].kind, "subscription_rejected");
    assert_eq!(
        state.history[0].subscription.as_ref().unwrap().hwid_limit,
        Some(4)
    );
    state.update_panel(&settings, Some(Metadata::default()), vec![], 3);
    assert!(state.subscription_notices.is_empty());
    assert!(state.subscription_alerts.pending.is_empty());
    let unsupported = Metadata {
        hwid_not_supported: true,
        ..Default::default()
    };
    state.update_panel(&settings, Some(unsupported), vec![], 4);
    assert_eq!(state.history.len(), 2);
    assert_eq!(state.subscription_alerts.pending[0].at, 4);
}

#[test]
fn disabling_channels_drops_pending_alerts_but_keeps_history() {
    let mut state = State::default();
    let mut settings = config();
    state.restore_watch(&settings);
    state.update_panel(&settings, None, vec!["First".into()], 1);
    assert_eq!(state.subscription_alerts.pending.len(), 1);
    settings.telegram = None;
    state.restore_watch(&settings);
    assert!(state.subscription_alerts.pending.is_empty());
    state.update_panel(&settings, None, vec!["Second".into()], 2);
    assert_eq!(state.history.len(), 2);
    assert!(state.subscription_alerts.pending.is_empty());
}

#[test]
fn validates_alert_ranges_duplicates_and_opt_out_in_settings() -> Result<()> {
    let mut settings: Settings =
        serde_json::from_str(r#"{"subscription_url":"https://example.invalid/sub"}"#)?;
    assert_eq!(settings.subscription_alerts.expire_days, [7, 3, 1]);
    assert_eq!(settings.subscription_alerts.traffic_percent, [80, 95]);
    settings.validate_for_save()?;
    for expiry in [false, true] {
        let max = if expiry { 3650 } else { 100 };
        for (values, valid) in [
            (vec![1, max], true),
            ((1..=32).collect(), true),
            ((1..=33).collect(), false),
            (vec![0], false),
            (vec![max + 1], false),
            (vec![1, 2, 1], false),
            (vec![], true),
        ] {
            if expiry {
                settings.subscription_alerts.expire_days = values;
            } else {
                settings.subscription_alerts.traffic_percent = values;
            }
            assert_eq!(settings.validate_for_save().is_ok(), valid);
        }
    }
    let mut state = State::default();
    let profile = Metadata {
        expire_at: Some(DAY),
        used_bytes: Some(100),
        total_bytes: Some(100),
        ..Default::default()
    };
    state.update_panel(&settings, Some(profile), vec![], 1);
    assert!(state.history.is_empty());
    Ok(())
}

#[test]
fn expiry_drift_updates_pending_dates_without_replaying_the_threshold() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().to_owned()))?;
    let settings = config();
    let mut state = paths.load_state()?;
    state.restore_watch(&settings);
    let refresh = |state: &mut State, expiry, at| {
        let profile = Metadata {
            expire_at: Some(expiry),
            ..Default::default()
        };
        state.update_panel(&settings, Some(profile), vec![], at);
    };
    refresh(&mut state, 3 * DAY, 1);
    refresh(&mut state, 3 * DAY + 3, 4);
    assert_eq!(thresholds(&state.history), [Some(3)]);
    assert_eq!(thresholds(&state.subscription_alerts.pending), [Some(3)]);
    assert_eq!(
        state.subscription_alerts.pending[0]
            .subscription
            .as_ref()
            .unwrap()
            .expire_at,
        Some(3 * DAY + 3)
    );
    state.subscription_alerts.pending.clear();
    paths.save_state(&mut state)?;
    let mut restored = paths.load_state()?;
    restored.restore_watch(&settings);
    refresh(&mut restored, 3 * DAY - 3, 7);
    assert!(restored.subscription_alerts.pending.is_empty());
    refresh(&mut restored, 3 * DAY, 2 * DAY);
    assert_eq!(thresholds(&restored.history), [Some(3), Some(1)]);
    refresh(&mut restored, 12 * DAY, 2 * DAY);
    assert!(restored.subscription_alerts.pending.is_empty());
    restored.check_expiry(&settings, 11 * DAY);
    assert_eq!(thresholds(&restored.history), [Some(3), Some(1), Some(1)]);
    Ok(())
}
