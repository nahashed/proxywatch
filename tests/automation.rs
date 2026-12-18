use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn cli(directory: &Path, args: &[&str], input: &[u8]) -> Result<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxywatch"))
        .arg("--directory")
        .arg(directory)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("missing stdin")?
        .write_all(input)?;
    Ok(child.wait_with_output()?)
}

#[test]
fn configure_is_atomic_and_errors_do_not_echo_input() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let args = ["configure", "--stdin"];
    let settings_path = directory.path().join("settings.json");
    let input = json!({"subscription_url": "https://example.invalid/private-canary"});
    let success = cli(directory.path(), &args, &serde_json::to_vec(&input)?)?;
    assert!(success.status.success());
    assert!(success.stdout.is_empty() && success.stderr.is_empty());
    let saved = fs::read(&settings_path)?;
    assert_eq!(serde_json::from_slice::<Value>(&saved)?["language"], "en");
    for invalid in [
        r#"{"http_port":"private-canary"}"#,
        r#"{"subscription_url":"private-canary"}"#,
        r#"{"subscription_url":"https://example.invalid","http_por":"private-canary"}"#,
        r#"{"subscription_url":"https://example.invalid","telegram":{"token":"private-canary","chat_id":""}}"#,
        r#"{"incomplete":"private-canary""#,
        "[]",
    ] {
        let failure = cli(directory.path(), &args, invalid.as_bytes())?;
        assert_eq!(failure.status.code(), Some(1));
        assert!(failure.stdout.is_empty());
        assert!(!String::from_utf8(failure.stderr)?.contains("private-canary"));
        assert_eq!(fs::read(&settings_path)?, saved);
    }
    for args in [
        &["configure"][..],
        &["status"],
        &["configure", "--stdin", "private-canary"],
    ] {
        let failure = cli(directory.path(), args, &[])?;
        assert_eq!(failure.status.code(), Some(2));
        assert!(!String::from_utf8(failure.stderr)?.contains("private-canary"));
    }
    Ok(())
}

#[test]
fn route_selection_merges_atomically_with_legacy_settings() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let file = path.join("settings.json");
    fs::write(
        &file,
        br#"{"subscription_url":"https://example.invalid/sub","socks_port":17808}"#,
    )?;
    let merge = ["configure", "--stdin", "--merge"];
    for patch in [
        json!({"excluded_nodes":["blocked"]}),
        json!({"fixed_node":"pinned"}),
        json!({"fixed_node":null}),
    ] {
        assert!(
            cli(path, &merge, &serde_json::to_vec(&patch)?)?
                .status
                .success()
        );
        let saved: Value = serde_json::from_slice(&fs::read(&file)?)?;
        assert_eq!(saved["excluded_nodes"], json!(["blocked"]));
        assert_eq!(saved["fixed_node"], patch["fixed_node"]);
        assert_eq!(saved["socks_port"], 17808);
    }
    let before = fs::read(&file)?;
    for invalid in [
        json!({"fixed_node":"blocked"}),
        json!({"fixed_node":" "}),
        json!({"excluded_nodes":["secret-canary","secret-canary"]}),
        json!({"excluded_nodes":["secret-canary\n"]}),
    ] {
        let output = cli(path, &merge, &serde_json::to_vec(&invalid)?)?;
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("secret-canary"));
        assert_eq!(fs::read(&file)?, before);
    }
    Ok(())
}

#[test]
fn diagnostic_intervals_accept_legacy_urls_and_validate_edits() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path();
    let legacy = "https://example.invalid/private-canary";
    let daily = json!({"url":"https://gemini.google.com/","interval_seconds":86400});
    let settings = json!({"subscription_url":legacy, "diagnostic_urls":[legacy, daily]});
    let result = cli(
        path,
        &["configure", "--stdin"],
        &serde_json::to_vec(&settings)?,
    )?;
    assert!(result.status.success());
    let file = path.join("settings.json");
    let saved = fs::read(&file)?;
    let stored: Value = serde_json::from_slice(&saved)?;
    assert_eq!(stored["diagnostic_urls"], settings["diagnostic_urls"]);
    for resources in [
        json!([{"url":legacy,"interval_seconds":0}]),
        json!([{"url":legacy,"interval_seconds":2_592_001}]),
        json!([{"url":legacy,"interval_second":30}]),
        json!([legacy,{"url":legacy,"interval_seconds":86400}]),
    ] {
        let patch = serde_json::to_vec(&json!({"diagnostic_urls":resources}))?;
        let result = cli(path, &["configure", "--stdin", "--merge"], &patch)?;
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8(result.stderr)?.contains("private-canary"));
        assert_eq!(fs::read(&file)?, saved);
    }
    Ok(())
}

#[test]
fn status_reads_only_a_public_summary_without_initializing_storage() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("instance");
    let args = ["status", "--json"];
    let output = cli(&path, &args, &[])?;
    assert!(output.status.success() && output.stderr.is_empty());
    let empty: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(empty["status"], "unknown");
    assert_eq!(empty["configured"], false);
    assert!(!path.exists());
    fs::create_dir(&path)?;
    let snapshot = json!({
        "active":"private-canary","preferred":"private-canary","updated_at":15,
        "services":{"private-canary":{"active":"private-canary","available":true,"checked_at":12}},
        "status":"healthy","nodes":{"private-canary":{"available":true,"upload_bytes":11,"download_bytes":44}},
        "diagnostics":{"https://example.invalid/private-canary":true},
        "subscription":{"title":"Basic","total_bytes":300,"used_bytes":99,
            "support_url":"https://example.org/private-canary","profile_web_page_url":"private-canary","announce":"private-canary"},
        "pending":[{"kind":"private-canary"}]
    });
    fs::write(path.join("state.json"), serde_json::to_vec(&snapshot)?)?;
    let output = cli(&path, &args, &[])?;
    assert!(output.status.success() && output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        report,
        json!({"schema_version":1,"configured":false,"paused":false,"telegram_control":"disabled","intercept":{"state":"disabled"},"main_direct":false,"internet":null,"status":"stopped","updated_at":15,"active_is_preferred":true,"services":[{"index":1,"available":true,"direct":false,"direct_bypass":false,"checked_at":12}],"active_sessions":[{"index":1,"count":0}],"failure_stage":[{"index":1,"stage":null}],"node_traffic":[{"index":1,"upload_bytes":11,"download_bytes":44}],"nodes_total":1,"nodes_available":1,"pending_notifications":1,"subscription_notices":[],
        "subscription":{"title":"Basic","total_bytes":300,"used_bytes":99,"expire_at":null,"refill_at":null}})
    );
    let database = path.join("state.sqlite3");
    assert!(!database.exists());
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch(
        "CREATE TABLE snapshot(id INTEGER PRIMARY KEY, data TEXT NOT NULL); PRAGMA user_version=1;",
    )?;
    connection.execute(
        "INSERT INTO snapshot VALUES (1, ?1)",
        [r#"{"status":"private-canary","updated_at":27}"#],
    )?;
    drop(connection);
    let output = cli(&path, &args, &[])?;
    assert!(output.status.success() && output.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private-canary"));
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["status"], "unknown");
    assert_eq!(report["updated_at"], 27);
    Ok(())
}

#[test]
fn status_reads_committed_wal_while_the_writer_remains_open() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path();
    let writer = rusqlite::Connection::open(path.join("state.sqlite3"))?;
    writer.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         CREATE TABLE snapshot(id INTEGER PRIMARY KEY, data TEXT NOT NULL);
         PRAGMA user_version=1;
         INSERT INTO snapshot VALUES (1, '{\"updated_at\":31}');
         BEGIN IMMEDIATE;
         UPDATE snapshot SET data = '{\"updated_at\":32}';",
    )?;
    for expected in [31, 32] {
        let output = cli(path, &["status", "--json"], &[])?;
        assert!(output.status.success() && output.stderr.is_empty());
        let report: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(report["updated_at"], expected);
        if expected == 31 {
            writer.execute_batch("COMMIT;")?;
        }
    }
    Ok(())
}

#[test]
fn status_requires_a_live_monitor_lock_to_report_activity() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path();
    let snapshot = path.join("state.json");
    let lock = fs::File::create(path.join("daemon.lock"))?;
    let report = || -> Result<Value> {
        let output = cli(path, &["status", "--json"], &[])?;
        assert!(output.status.success() && output.stderr.is_empty());
        let value: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(value["schema_version"], 1);
        let expected = if matches!(value["status"].as_str(), Some("healthy" | "degraded")) {
            0
        } else {
            1
        };
        let check = cli(path, &["status", "--check"], &[])?;
        assert_eq!(check.status.code(), Some(expected));
        assert!(check.stdout.is_empty() && check.stderr.is_empty());
        let both = cli(path, &["status", "--json", "--check"], &[])?;
        assert_eq!(both.status.code(), Some(expected));
        assert_eq!(both.stdout, output.stdout);
        Ok(value["status"].clone())
    };
    for status in [
        "starting", "healthy", "degraded", "outage", "stopped", "unknown",
    ] {
        let data = serde_json::to_vec(&json!({"status": status, "updated_at": 31}))?;
        fs::write(&snapshot, &data)?;
        fs2::FileExt::lock_exclusive(&lock)?;
        assert_eq!(report()?, status);
        fs2::FileExt::unlock(&lock)?;
        assert_eq!(
            report()?,
            if status == "unknown" {
                "unknown"
            } else {
                "stopped"
            }
        );
        assert_eq!(fs::read(&snapshot)?, data);
    }
    Ok(())
}

#[test]
fn language_changes_help_and_errors_but_not_status_json_or_exit_codes() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path();
    let settings = path.join("settings.json");
    let initial_help = cli(path, &["--help"], &[])?;
    assert!(initial_help.status.success());
    assert!(String::from_utf8(initial_help.stdout)?.contains("Usage"));
    assert!(!settings.exists());
    fs::write(
        &settings,
        br#"{"subscription_url":"https://example.invalid/sub"}"#,
    )?;
    let mut reports = Vec::new();
    for (language, heading, error_label) in
        [("en", "Usage", "Error"), ("ru", "Использование", "Ошибка")]
    {
        if language == "ru" {
            let payload =
                json!({"language": language, "subscription_url": "https://example.invalid/sub"});
            assert!(
                cli(
                    path,
                    &["configure", "--stdin"],
                    &serde_json::to_vec(&payload)?
                )?
                .status
                .success()
            );
        }
        for args in [
            &["--help"][..],
            &["configure", "--help"],
            &["help", "status"],
        ] {
            let help = cli(path, args, &[])?;
            assert!(help.status.success() && help.stderr.is_empty());
            assert!(String::from_utf8(help.stdout)?.contains(heading));
        }
        let report = cli(path, &["status", "--json"], &[])?;
        assert!(report.status.success() && report.stderr.is_empty());
        reports.push(report.stdout);
        let error = cli(path, &["configure", "--stdin"], b"private-canary")?;
        assert_eq!(error.status.code(), Some(1));
        let message = String::from_utf8(error.stderr)?;
        assert!(message.starts_with(error_label) && !message.contains("private-canary"));
        assert_eq!(cli(path, &["status"], &[])?.status.code(), Some(2));
    }
    assert_eq!(reports[0], reports[1]);
    fs::write(&settings, b"{broken-private-canary")?;
    let fixed = cli(
        path,
        &["configure", "--stdin"],
        br#"{"language":"en","subscription_url":"https://example.invalid"}"#,
    )?;
    assert!(fixed.status.success() && fixed.stdout.is_empty() && fixed.stderr.is_empty());
    Ok(())
}

#[test]
fn merge_preserves_unmentioned_settings_and_replaces_arrays_and_nullable_values() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path();
    let settings = path.join("settings.json");
    let merge = ["configure", "--stdin", "--merge"];
    let error = cli(path, &merge, b"{}")?;
    assert_eq!(error.status.code(), Some(1));
    assert!(!settings.exists());
    let original = json!({
        "subscription_url":"https://example.invalid/sub",
        "http_port":12345,
        "diagnostic_urls":["https://example.invalid/first","https://example.invalid/second"],
        "telegram":{"token":"123:private-canary","chat_id":"room"},
        "smtp":{"host":"mail.example.invalid","port":465,"username":"account","password":"private-canary","from":"a@example.invalid","to":"b@example.invalid"}
    });
    assert!(
        cli(
            path,
            &["configure", "--stdin"],
            &serde_json::to_vec(&original)?
        )?
        .status
        .success()
    );
    let patch = json!({"telegram":{"chat_id":"new-room"},"smtp":{"port":587},"diagnostic_urls":["https://example.invalid/new"],"socks_port":null});
    let result = cli(path, &merge, &serde_json::to_vec(&patch)?)?;
    assert!(result.status.success() && result.stdout.is_empty() && result.stderr.is_empty());
    let saved = fs::read(&settings)?;
    let current: Value = serde_json::from_slice(&saved)?;
    assert_eq!(
        current["telegram"],
        json!({"token":"123:private-canary","chat_id":"new-room"})
    );
    let mut expected_mail = original["smtp"].clone();
    expected_mail["port"] = json!(587);
    assert_eq!(current["smtp"], expected_mail);
    assert_eq!(current["diagnostic_urls"], patch["diagnostic_urls"]);
    assert!(current["socks_port"].is_null());
    assert_eq!(current["http_port"], 12345);
    for invalid in [
        r#"{"http_port":null}"#,
        r#"{"subscription_url":null}"#,
        r#"{"smtp":{"private-canary":null}}"#,
        r#"{"http_port":123,"http_port":432}"#,
        r#"{"telegram":{"chat_id":"private-canary","chat_id":"second"}}"#,
        r#"{"interval_seconds":"private-canary"}"#,
    ] {
        let failure = cli(path, &merge, invalid.as_bytes())?;
        assert_eq!(failure.status.code(), Some(1));
        assert!(
            failure.stdout.is_empty()
                && !String::from_utf8(failure.stderr)?.contains("private-canary")
        );
        assert_eq!(fs::read(&settings)?, saved);
    }
    assert!(
        cli(path, &merge, br#"{"telegram":null,"smtp":null}"#)?
            .status
            .success()
    );
    let cleared: Value = serde_json::from_slice(&fs::read(&settings)?)?;
    assert!(cleared["telegram"].is_null() && cleared["smtp"].is_null());
    let damaged = b"{private-canary";
    fs::write(&settings, damaged)?;
    let failure = cli(path, &merge, b"{}")?;
    assert_eq!(failure.status.code(), Some(1));
    assert!(
        failure.stdout.is_empty() && !String::from_utf8(failure.stderr)?.contains("private-canary")
    );
    assert_eq!(fs::read(&settings)?, damaged);
    Ok(())
}

#[test]
fn parallel_merges_retain_each_other_changes() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path();
    assert!(
        cli(
            path,
            &["configure", "--stdin"],
            br#"{"subscription_url":"https://example.invalid/sub"}"#
        )?
        .status
        .success()
    );
    let updates = [
        json!({"instance_name":"server-a"}),
        json!({"instance_description":"monitor"}),
        json!({"interval_seconds":11}),
        json!({"reserve_interval_seconds":22}),
        json!({"timeout_seconds":9}),
        json!({"refresh_seconds":77}),
        json!({"failure_threshold":7}),
        json!({"language":"en"}),
    ];
    std::thread::scope(|scope| {
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(updates.len()));
        for update in &updates {
            let barrier = barrier.clone();
            scope.spawn(move || {
                barrier.wait();
                let result = cli(
                    path,
                    &["configure", "--stdin", "--merge"],
                    &serde_json::to_vec(update).unwrap(),
                )
                .unwrap();
                assert!(
                    result.status.success() && result.stdout.is_empty() && result.stderr.is_empty()
                );
            });
        }
    });
    let saved: Value = serde_json::from_slice(&fs::read(path.join("settings.json"))?)?;
    for update in updates {
        for (key, value) in update.as_object().unwrap() {
            assert_eq!(&saved[key], value);
        }
    }
    Ok(())
}

#[test]
fn alert_time_zone_preserves_valid_settings_on_bad_input() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("settings.json");
    fs::write(
        &file,
        br#"{"subscription_url":"https://example.invalid/sub"}"#,
    )?;
    let args = ["configure", "--stdin", "--merge"];
    for value in [json!("MSK-3"), json!("Europe/Moscow"), Value::Null] {
        let patch = serde_json::to_vec(&json!({"time_zone":value}))?;
        assert!(cli(dir.path(), &args, &patch)?.status.success());
        let saved = fs::read(&file)?;
        let settings: Value = serde_json::from_slice(&saved)?;
        assert_eq!(settings["time_zone"], value);
        let result = cli(
            dir.path(),
            &args,
            br#"{"time_zone":"Missing/private-canary"}"#,
        )?;
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8(result.stderr)?.contains("private-canary"));
        assert_eq!(saved, fs::read(&file)?);
    }
    Ok(())
}

#[test]
fn notification_preferences_default_and_merge_without_touching_credentials() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path();
    let file = path.join("settings.json");
    let old = br#"{"subscription_url":"https://example.invalid/sub","telegram":{"token":"123:private-canary","chat_id":"room"}}"#;
    fs::write(&file, old)?;
    let args = ["configure", "--stdin", "--merge"];
    let apply = |value: &[u8]| cli(path, &args, value);
    assert!(apply(b"{}")?.status.success());
    let defaults: Value = serde_json::from_slice(&fs::read(&file)?)?;
    assert_eq!(defaults["notification_mode"], "summary");
    assert_eq!(defaults["notification_interval_seconds"], 1800);
    let result =
        apply(br#"{"notification_mode":"changes","notification_interval_seconds":2592000}"#)?;
    assert!(result.status.success() && result.stdout.is_empty() && result.stderr.is_empty());
    let saved = fs::read(&file)?;
    let updated: Value = serde_json::from_slice(&saved)?;
    assert_eq!(updated["notification_mode"], "changes");
    assert_eq!(updated["notification_interval_seconds"], 2_592_000);
    assert_eq!(updated["telegram"], defaults["telegram"]);
    for invalid in [
        br#"{"notification_mode":"private-canary"}"#.as_slice(),
        br#"{"notification_interval_seconds":0}"#,
        br#"{"notification_interval_seconds":2592001}"#,
    ] {
        let error = apply(invalid)?;
        assert!(!error.status.success() && error.stdout.is_empty());
        assert!(!String::from_utf8(error.stderr)?.contains("private-canary"));
        assert_eq!(fs::read(&file)?, saved);
    }
    Ok(())
}

#[test]
fn sharing_a_bot_requires_control_and_preserves_legacy_settings() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path();
    let file = path.join("settings.json");
    let merge = |patch: &[u8]| cli(path, &["configure", "--stdin", "--merge"], patch);
    let old = br#"{"subscription_url":"https://example.invalid/sub","telegram":{"token":"123:private-canary","chat_id":"-42"}}"#;
    fs::write(&file, old)?;
    let error = merge(br#"{"telegram":{"shared":true}}"#)?;
    assert!(!error.status.success() && error.stdout.is_empty());
    assert!(!String::from_utf8(error.stderr)?.contains("private-canary"));
    assert_eq!(fs::read(&file)?, old);

    assert!(merge(br#"{"telegram":{"control":true}}"#)?.status.success());
    let single: Value = serde_json::from_slice(&fs::read(&file)?)?;
    assert!(single["telegram"].get("shared").is_none());
    assert!(merge(br#"{"telegram":{"shared":true}}"#)?.status.success());
    let saved = fs::read(&file)?;
    let current: Value = serde_json::from_slice(&saved)?;
    assert_eq!(current["telegram"]["shared"], true);
    assert_eq!(current["telegram"]["control"], true);
    assert_eq!(current["telegram"]["token"], "123:private-canary");
    assert!(
        !merge(br#"{"telegram":{"control":false}}"#)?
            .status
            .success()
    );
    assert_eq!(fs::read(&file)?, saved);
    assert!(
        merge(br#"{"telegram":{"control":false,"shared":false}}"#)?
            .status
            .success()
    );
    let disabled: Value = serde_json::from_slice(&fs::read(&file)?)?;
    assert_eq!(
        disabled["telegram"],
        serde_json::from_slice::<Value>(old)?["telegram"]
    );
    Ok(())
}

#[test]
fn malformed_telegram_tokens_cannot_replace_or_merge_into_saved_settings() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path();
    let file = path.join("settings.json");
    let invalid = "private-canary:bot/token";
    let valid = "123:Fixture_token-2026";
    for (language, error) in [
        ("en", "Invalid Telegram token format"),
        ("ru", "Неверный формат токена Telegram"),
    ] {
        let mut settings = json!({"language":language,"subscription_url":"https://example.invalid/sub",
            "telegram":{"chat_id":"room","token":valid}});
        assert!(
            cli(
                path,
                &["configure", "--stdin"],
                &serde_json::to_vec(&settings)?
            )?
            .status
            .success()
        );
        let before = fs::read(&file)?;
        settings["telegram"]["token"] = json!(invalid);
        for (args, input) in [
            (&["configure", "--stdin"][..], settings.clone()),
            (
                &["configure", "--stdin", "--merge"][..],
                json!({"telegram":{"token":invalid}}),
            ),
        ] {
            let output = cli(path, args, &serde_json::to_vec(&input)?)?;
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            let message = String::from_utf8(output.stderr)?;
            assert!(message.contains(error));
            assert!(!message.contains("private-canary") && !message.contains(valid));
            assert_eq!(fs::read(&file)?, before);
        }
        // A legacy configuration is readable by --merge and can be repaired in place.
        fs::write(&file, serde_json::to_vec(&settings)?)?;
        let corrected = cli(
            path,
            &["configure", "--stdin", "--merge"],
            &serde_json::to_vec(&json!({"telegram":{"token":valid}}))?,
        )?;
        assert!(
            corrected.status.success()
                && corrected.stdout.is_empty()
                && corrected.stderr.is_empty()
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&file)?)?["telegram"]["token"],
            valid
        );
    }
    Ok(())
}

#[test]
fn source_settings_merge_and_reject_secrets_atomically() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path();
    let file = path.join("settings.json");
    let apply = |input: Value| {
        cli(
            path,
            &["configure", "--stdin", "--merge"],
            &serde_json::to_vec(&input)?,
        )
    };
    let link = "hy2://private-canary@host.test:443#Offline";
    for language in ["en", "ru"] {
        let result = cli(
            path,
            &["configure", "--stdin"],
            &serde_json::to_vec(&json!({"manual_links":[link],"language":language}))?,
        )?;
        assert!(result.status.success() && result.stdout.is_empty() && result.stderr.is_empty());
        let success = apply(
            json!({"subscription_url":"https://example.invalid/main","subscription_format":"xray-json","subscription_user_agent":"private-canary","fallback_subscription_urls":["https://other.invalid/secret"]}),
        )?;
        assert!(success.status.success() && success.stdout.is_empty() && success.stderr.is_empty());
        let saved = fs::read(&file)?;
        let config: Value = serde_json::from_slice(&saved)?;
        assert_eq!(config["manual_links"], json!([link]));
        for patch in [
            json!({"manual_links":[link,link]}),
            json!({"manual_links":["vless://private-canary"]}),
            json!({"subscription_user_agent":"x\r\nprivate-canary"}),
            json!({"fallback_subscription_urls":["private-canary"]}),
            json!({"subscription_format":"private-canary"}),
        ] {
            let error = apply(patch)?;
            assert_eq!(error.status.code(), Some(1));
            assert!(
                error.stdout.is_empty()
                    && !String::from_utf8(error.stderr)?.contains("private-canary")
            );
            assert_eq!(saved, fs::read(&file)?);
        }
    }
    Ok(())
}

#[test]
fn listener_settings_require_auth_outside_loopback_and_merge_atomically() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("settings.json");
    let patch = |input: Value| {
        cli(
            dir.path(),
            &["configure", "--stdin", "--merge"],
            &serde_json::to_vec(&input)?,
        )
    };
    let secret = "private-canary";
    let original = json!({"subscription_url":"https://example.invalid/sub","socks_port":17808});
    fs::write(&file, serde_json::to_vec(&original)?)?;
    assert!(patch(json!({}))?.status.success());
    let default: Value = serde_json::from_slice(&fs::read(&file)?)?;
    assert_eq!(default["listen_address"], "127.0.0.1");
    assert_eq!(default["drain_seconds"], 600);
    assert!(default["proxy_auth"].is_null());
    for address in ["::1", "127.0.0.2"] {
        assert!(
            patch(json!({"listen_address":address,"drain_seconds":0}))?
                .status
                .success()
        );
    }
    for address in [
        "0.0.0.0",
        "::",
        "192.0.2.123",
        "2001:db8::1",
        "::ffff:192.0.2.1",
    ] {
        assert!(
            !patch(json!({"listen_address":address,"proxy_auth":null}))?
                .status
                .success()
        );
        let output = patch(
            json!({"listen_address":address,"proxy_auth":{"username":"nahashed","password":secret},"drain_seconds":86400}),
        )?;
        assert!(output.status.success() && output.stdout.is_empty() && output.stderr.is_empty());
    }
    let saved = fs::read(&file)?;
    for invalid in [
        json!({"proxy_auth":null}),
        json!({"proxy_auth":{"username":"user:name"}}),
        json!({"proxy_auth":{"username":" "}}),
        json!({"proxy_auth":{"password":""}}),
        json!({"proxy_auth":{"password":"private-canary\n"}}),
        json!({"proxy_auth":{"password":"я".repeat(128)}}),
        json!({"proxy_auth":{"username":"x".repeat(256)}}),
        json!({"listen_address":"private-canary"}),
        json!({"drain_seconds":86401}),
    ] {
        let error = patch(invalid)?;
        assert_eq!(error.status.code(), Some(1));
        assert!(error.stdout.is_empty() && !String::from_utf8(error.stderr)?.contains(secret));
        assert_eq!(fs::read(&file)?, saved);
    }
    let status = cli(dir.path(), &["status", "--json"], b"")?;
    assert!(!String::from_utf8(status.stdout)?.contains(secret));
    assert_eq!(
        serde_json::from_slice::<Value>(&saved)?["socks_port"],
        17808
    );
    Ok(())
}

#[test]
fn control_url_defaults_and_rejects_private_credentials() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let config = br#"{"subscription_url":"https://example.org/test"}"#;
    assert!(
        cli(path, &["configure", "--stdin"], config)?
            .status
            .success()
    );
    let saved = fs::read(path.join("settings.json"))?;
    assert_eq!(
        serde_json::from_slice::<Value>(&saved)?["control_url"],
        "https://www.gstatic.com/generate_204"
    );
    let bad = br#"{"control_url":"https://secret-canary@example.org"}"#;
    let out = cli(path, &["configure", "--stdin", "--merge"], bad)?;
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("secret-canary"));
    assert_eq!(saved, fs::read(path.join("settings.json"))?);
    Ok(())
}

#[test]
fn volume_check_is_optional_and_rejects_invalid_limits() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let config = json!({"subscription_url":"https://example.org/list","volume_check":{"url":"https://example.org/body"}});
    assert!(
        cli(
            path,
            &["configure", "--stdin"],
            &serde_json::to_vec(&config)?
        )?
        .status
        .success()
    );
    let saved = fs::read(path.join("settings.json"))?;
    let data: Value = serde_json::from_slice(&saved)?;
    assert_eq!(data["volume_check"]["bytes"], 262144);
    assert_eq!(data["volume_check"]["interval_seconds"], 900);
    for bad in [
        json!({"bytes":0}),
        json!({"min_kbps":0}),
        json!({"interval_seconds":0}),
        json!({"url":"file:///example"}),
    ] {
        let out = cli(
            path,
            &["configure", "--stdin", "--merge"],
            &serde_json::to_vec(&json!({"volume_check":bad}))?,
        )?;
        assert!(!out.status.success());
        assert_eq!(saved, fs::read(path.join("settings.json"))?);
    }
    Ok(())
}

#[test]
fn v1_reference_examples_match_default_settings_and_initial_status() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let status = cli(dir.path(), &["status", "--json"], &[])?;
    assert!(status.status.success());
    let status: Value = serde_json::from_slice(&status.stdout)?;
    // Fix the machine-dependent defaults and provide a source without fetching it.
    let input = br#"{"instance_name":"Example","xray_binary":"xray","subscription_url":"https://example.invalid/sub"}"#;
    let result = cli(dir.path(), &["configure", "--stdin"], input)?;
    assert!(result.status.success());
    let settings: Value = serde_json::from_slice(&fs::read(dir.path().join("settings.json"))?)?;
    for reference in [
        include_str!("../docs/reference.md"),
        include_str!("../docs/reference.ru.md"),
    ] {
        let mut examples = reference.split("```json\n").skip(1);
        for expected in [&settings, &status] {
            let (body, _) = examples
                .next()
                .and_then(|s| s.split_once("\n```"))
                .ok_or("missing example")?;
            assert_eq!(&serde_json::from_str::<Value>(body)?, expected);
        }
    }
    Ok(())
}

#[test]
fn node_filter_rejects_empty_manual_selection_without_overwriting_settings() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path();
    let file = path.join("settings.json");
    for language in ["en", "ru"] {
        let initial = json!({
            "language": language,
            "manual_links":["hy2://fixture@host.test:443#Local"],
            "node_filter":{"include":["l*c*l"]}
        });
        let result = cli(
            path,
            &["configure", "--stdin"],
            &serde_json::to_vec(&initial)?,
        )?;
        assert!(result.status.success());
        let saved = fs::read(&file)?;
        let patch = json!({"node_filter":{"exclude":["LOCAL","private-canary"]}});
        let result = cli(
            path,
            &["configure", "--stdin", "--merge"],
            &serde_json::to_vec(&patch)?,
        )?;
        assert!(!result.status.success());
        let message = String::from_utf8(result.stderr)?;
        assert!(message.contains("node_filter") && !message.contains("private-canary"));
        assert_eq!(fs::read(&file)?, saved);
        let patch = json!({"node_filter":{"exclude":["other"]}});
        let result = cli(
            path,
            &["configure", "--stdin", "--merge"],
            &serde_json::to_vec(&patch)?,
        )?;
        assert!(result.status.success());
        let saved: Value = serde_json::from_slice(&fs::read(&file)?)?;
        assert_eq!(
            saved["node_filter"],
            json!({"include":["l*c*l"],"exclude":["other"]})
        );
    }
    Ok(())
}

#[test]
fn wireguard_import_is_exclusive_and_preserves_existing_settings() -> Result<()> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("office.conf");
    let name = file.to_str().unwrap();
    let state = dir.path().join("settings.json");
    let original = json!({"subscription_url":"https://example.invalid/demo","timeout_seconds":7});
    fs::write(&state, serde_json::to_vec(&original)?)?;
    let private = STANDARD.encode([88; 32]);
    fs::write(
        &file,
        format!(
            "[Interface]\nAddress=10.0.0.2\nPrivateKey={private}\n[Peer]\nPublicKey={}\nEndpoint=127.0.0.1:55555\nAllowedIPs=0.0.0.0/0\n",
            STANDARD.encode([99; 32])
        ),
    )?;
    let args = ["configure", "--wireguard", name];
    for flag in ["--merge", "--stdin"] {
        let failure = cli(dir.path(), &["configure", "--wireguard", name, flag], &[])?;
        assert_eq!(failure.status.code(), Some(2));
        assert!(serde_json::from_slice::<Value>(&fs::read(&state)?)? == original);
    }
    let ok = cli(dir.path(), &args, &[])?;
    assert!(ok.status.success() && ok.stdout.is_empty() && ok.stderr.is_empty());
    let bytes = fs::read(&state)?;
    let saved = serde_json::from_slice::<Value>(&bytes)?;
    assert!(saved["subscription_url"] == original["subscription_url"]);
    assert_eq!(saved["timeout_seconds"], 7);
    assert_eq!(saved["manual_links"].as_array().unwrap().len(), 1);
    for invalid in [format!("PrivateKey={private}"), "x".repeat(256 * 1024 + 1)] {
        fs::write(&file, invalid)?;
        let out = cli(dir.path(), &args, &[])?;
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty() && !String::from_utf8(out.stderr)?.contains(&private));
        assert!(fs::read(&state)? == bytes);
    }
    Ok(())
}

#[test]
fn routes_expand_filtered_domains_and_subnets_without_exposing_check_urls() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("geosite.dat"),b"\x0a\x1c\x0a\x02ZZ\x12\x0d\x08\x02\x12\x03abc\x1a\x04\x0a\x02CN\x12\x07\x08\x03\x12\x03xyz")?;
    fs::write(
        dir.path().join("geoip.dat"),
        b"\x0a\x0e\x0a\x02ZZ\x12\x08\x0a\x04\xc0\x00\x02\x00\x10\x18",
    )?;
    let mut settings = json!({
        "subscription_url":"https://example.invalid/private-canary",
        "geo_dir":dir.path(),
        "routing":{"block":["geoip:zz"],"proxy":["geosite:zz@cn","geosite:missing"]},
        "services":[{"name":"Test","check_url":"https://example.org/private-canary","interval_seconds":60,
            "own_route":true,"domains":["geosite:zz"]}]
    });
    let mut results = Vec::new();
    for language in ["en", "ru"] {
        settings["language"] = language.into();
        assert!(
            cli(
                dir.path(),
                &["configure", "--stdin"],
                &serde_json::to_vec(&settings)?
            )?
            .status
            .success()
        );
        let summary = cli(dir.path(), &["routes", "--json"], &[])?;
        assert!(summary.status.success());
        let compact: Value = serde_json::from_slice(&summary.stdout)?;
        assert_eq!(compact[1]["entries"][0]["count"], 2);
        assert!(compact[1]["entries"][0].get("members").is_none());
        let full = cli(dir.path(), &["routes", "--expand", "--json"], &[])?;
        assert!(full.status.success());
        assert!(!String::from_utf8_lossy(&full.stdout).contains("private-canary"));
        assert!(full.stderr.is_empty());
        let list: Value = serde_json::from_slice(&full.stdout)?;
        assert_eq!(list[0]["entries"][0]["members"], json!(["192.0.2.0/24"]));
        assert_eq!(
            list[1]["entries"][0]["members"],
            json!(["domain:abc", "full:xyz"])
        );
        assert_eq!(list[2]["entries"][0]["members"], json!(["domain:abc"]));
        assert_eq!(list[2]["entries"][0]["count"], 1);
        assert!(list[2]["entries"][1]["count"].is_null());
        results.push(full.stdout);
    }
    assert_eq!(results[0], results[1]);
    let text = cli(dir.path(), &["routes", "--expand"], &[])?;
    assert!(text.status.success());
    assert!(String::from_utf8(text.stdout)?.contains("geosite:zz@cn · 1\n    domain:abc"));
    Ok(())
}
