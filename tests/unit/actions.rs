use super::*;

#[test]
fn actions_follow_live_capabilities_and_keep_controls_separate() {
    use Action::*;
    let mut settings = Settings::default();
    assert_eq!(
        menu(&settings, false, false, false, false),
        [
            Status,
            Nodes,
            Services,
            History,
            Details,
            Configure,
            StartTerminal,
            Update,
            Close
        ]
    );
    assert!(menu(&settings, false, false, true, false).contains(&StartService));
    let blocked = menu(&settings, false, false, true, true);
    assert!(blocked.contains(&Conflict));
    assert!(!blocked.contains(&StartService));
    assert!(!menu(&settings, false, true, true, false).contains(&Measure));
    assert!(!menu(&settings, true, true, true, false).contains(&Refresh));
    settings.subscription_url = "https://example.invalid/canary".into();
    assert_eq!(
        menu(&settings, true, true, false, false),
        [
            Status, Route, Refresh, Measure, Nodes, Services, History, Details, Configure, Stop,
            Update, Close
        ]
    );
    settings.api.listen = None;
    assert_eq!(
        menu(&settings, true, true, true, false),
        [
            Status, Nodes, Services, History, Details, Configure, Stop, Update, Close
        ]
    );
}

#[test]
fn actions_fit_narrow_terminals_with_distinct_grouped_labels() {
    let settings = Settings {
        subscription_url: "https://example.invalid/private".into(),
        ..Default::default()
    };
    for lang in [Language::En, Language::Ru] {
        for (running, installed, conflict) in [
            (true, false, true),
            (false, true, false),
            (false, false, false),
        ] {
            let entries = menu(&settings, running, running, installed, conflict);
            assert!(entries.len() <= 13);
            let mut seen = std::collections::BTreeSet::new();
            for action in entries {
                let label = action.label(lang);
                assert_eq!(label, menu_line(&label, 40));
                assert_eq!(label, menu_line(&label, 80));
                assert_eq!(action != Action::Close, label.contains(" · "));
                assert!(!label.contains("private"));
                assert!(seen.insert(label));
            }
        }
    }
}

#[test]
fn measurement_targets_exclude_credentials_and_control_characters() {
    assert!(valid_target("https://example.invalid/file?limit=256"));
    for raw in [
        "",
        "file:///private",
        "https://user:canary@example.invalid",
        "https://example.invalid/\n",
    ] {
        assert!(!valid_target(raw));
    }
}
