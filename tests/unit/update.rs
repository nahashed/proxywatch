use super::*;
use crate::{i18n::Language, notifications::Alert, storage::Paths, webhooks};
use serde_json::json;
use std::num::NonZeroU32;

const TAG: &str = "v99.10.0";
const SCRIPT: &[u8] = b"[[ $# = 2 && $1 = --version && $2 = v99.10.0 ]]";
const DIGEST: &str = "sha256:6e84b116441cf3e4e89550d11c231492c8e02fafe85ee8e0ec0289bec6656f41";

fn metadata() -> serde_json::Value {
    json!({"tag_name": TAG, "draft":false, "prerelease":false,
           "assets":[{"name":"install.sh", "digest": DIGEST}]})
}

#[test]
fn only_strictly_newer_stable_versions_are_eligible() -> Result<()> {
    assert!(newer(TAG));
    assert!(!newer(CURRENT));
    assert!(!newer("v0.0.1"));
    assert!(version("v1.10.0") > version("v1.9.99"));
    for invalid in [
        "99.10.0",
        "v99.10.0+foo",
        "v99.10.0-rc1",
        "v99.10.0;true",
        "v99.10.00",
        "v99.1",
        "v99.1.1.1",
        "v99.+1.0",
        "v18446744073709551616.0.0",
    ] {
        let mut data = metadata();
        data["tag_name"] = json!(invalid);
        assert!(parse_release(&serde_json::to_vec(&data)?).is_err());
    }
    for key in ["draft", "prerelease"] {
        let mut data = metadata();
        data[key] = json!(true);
        assert!(parse_release(&serde_json::to_vec(&data)?).is_err());
    }
    Ok(())
}

#[test]
fn runs_only_the_verified_script_with_the_exact_release_tag() -> Result<()> {
    let bash = bash()?;
    let mut release = parse_release(&serde_json::to_vec(&metadata())?)?;
    install(&release, SCRIPT, &bash)?;
    assert!(install(&release, b"exit 0", &bash).is_err());
    release.tag_name = "v99.10.1".into();
    assert!(install(&release, SCRIPT, &bash).is_err());
    release.tag_name = TAG.into();
    release.assets.push(Asset {
        name: "install.sh".into(),
        digest: Some(DIGEST.into()),
    });
    assert!(install(&release, SCRIPT, &bash).is_err());
    release.assets.pop();
    for value in [None, Some("sha256:00"), Some("md5:00")] {
        release.assets[0].digest = value.map(str::to_owned);
        assert!(install(&release, SCRIPT, &bash).is_err());
    }
    release.assets.clear();
    assert!(install(&release, SCRIPT, &bash).is_err());
    Ok(())
}

#[test]
fn monitor_is_opt_in_and_persists_a_single_notification_per_release() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(directory.path().to_owned()))?;
    let mut settings = Settings::default();
    let mut checker = Checker::default();
    let mut state = State::default();
    assert!(!checker.poll(&settings, &mut state, 100));
    assert!(checker.0.is_none() && state.update.checked_at.is_none());
    assert!(serde_json::from_value::<Settings>(json!({"update_check_hours":0})).is_err());
    settings.update_check_hours = NonZeroU32::new(1);
    settings.telegram = Some(crate::storage::Telegram {
        control: false,
        shared: false,
        token: "fixture".into(),
        chat_id: "fixture".into(),
    });
    settings.webhooks.push(webhooks::Webhook {
        url: "https://example.invalid/hook".into(),
        secret: "fixture".into(),
        events: vec!["update.available".into()],
        route: webhooks::Route::Direct,
    });
    webhooks::validate(&settings)?;
    state.update.checked_at = Some(100);
    assert!(record(&settings, &mut state, 101, TAG.into()));
    assert_eq!(state.update.available(), Some(TAG));
    let events = webhooks::from_history(&settings, &state.history[0]);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["type"], "update.available");
    assert_eq!(events[0]["data"], json!({"version": TAG}));
    state.webhooks.enqueue(&settings, &events[0]);
    paths.save_state(&mut state)?;
    let mut state = paths.load_state()?;
    assert!(!checker.poll(&settings, &mut state, 3699));
    assert!(checker.0.is_none());
    assert!(!record(&settings, &mut state, 3700, TAG.into()));
    assert_eq!(state.history.len(), 1);
    assert_eq!(state.webhooks.len(), 1);
    for (language, label) in [
        (Language::En, "update available"),
        (Language::Ru, "Доступно обновление"),
    ] {
        settings.language = language;
        let alert = Alert::from_event(&settings, state.update.pending.as_ref().unwrap(), false)?;
        assert!(alert.text().contains(TAG) && alert.text().contains(label));
    }
    settings.update_check_hours = None;
    state.update.reconcile(&settings);
    state.webhooks.reconcile(&settings, 3701);
    assert!(state.update.available().is_none() && state.update.pending.is_none());
    assert_eq!(state.webhooks.len(), 0);
    Ok(())
}
