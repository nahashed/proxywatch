use super::*;
use serde_json::json;

fn settings() -> Result<Settings> {
    Ok(serde_json::from_value(json!({
        "subscription_url":"https://example.invalid/sub",
        "node_filter":{"include":["EU-*"],"exclude":["*test*"]},
        "services":[{"name":"Media","own_route":true,"interval_seconds":60,
            "domains":["domain:example.org"],"check_url":"https://example.org",
            "node_filter":{"include":["Asia-*"]}}]
    }))?)
}

#[test]
fn wildcard_is_anchored_case_insensitive_and_treats_other_symbols_literally() -> Result<()> {
    let filter: NodeFilter = serde_json::from_value(json!({
        "include":["ЕвРоПа *1**[?]*a", "US.*", "a*b", "DE"], "exclude":["*beta*"]
    }))?;
    for name in [
        "Европа 11[?]A",
        "ЕВРОПА 1[?]a",
        "us.",
        "US.East",
        "AB",
        "a-Й-b",
        "de",
    ] {
        assert!(filter.allows(name));
    }
    for name in [
        "US-East",
        "US.BETA",
        "XDE",
        "DE-1",
        "Европа 1?A",
        "a",
        "aab-",
    ] {
        assert!(!filter.allows(name));
    }
    assert!(!matches("aba", "ab*ba"));
    assert!(matches("a", "***a***"));
    assert!(matches("abc", "*"));
    assert!(matches("abc", "a*c"));
    assert!(!matches("abc", "a*b*b*c"));
    Ok(())
}

#[test]
fn filters_large_source_before_dns_and_keeps_service_nodes_out_of_the_main_route() -> Result<()> {
    let raw = Subscription::from_manual(
        (0..500)
            .map(|i| Node {
                name: match i {
                    0 => "eu-001".into(),
                    1 => "EU-Test-1".into(),
                    2 => "Asia-001".into(),
                    3 => "Asia-002".into(),
                    4 => "EU-002".into(),
                    _ => format!("Other-{i}"),
                },
                outbound: serde_json::Value::Null,
            })
            .collect(),
    );
    let mut config = settings()?;
    config.excluded_nodes.push("EU-002".into());
    let mut working = raw.clone();
    config.prepare_inventory(&mut working)?;
    let names: Vec<_> = working.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["eu-001", "Asia-001", "Asia-002"]);
    assert!(config.allows_node("eu-001") && !config.allows_node("Asia-001"));
    assert!(config.allows_service_node(&config.services[0], "Asia-001"));
    assert!(!config.allows_service_node(&config.services[0], "eu-001"));

    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().to_owned()))?;
    paths.save_settings(&config)?;
    paths.write(
        "subscription.json",
        &json!({"source":config.subscription_url,"data":raw}),
    )?;
    let saved = std::fs::read(temp.path().join("settings.json"))?;
    config.services[0].node_filter.exclude = vec!["*".into()];
    let error = paths.save_settings(&config).unwrap_err();
    assert_eq!(error.downcast_ref::<EmptyFilter>().unwrap().0, Some(1));
    config.services[0].node_filter = NodeFilter::default();
    config.node_filter.include = vec!["Missing".into()];
    let error = paths.save_settings(&config).unwrap_err();
    assert_eq!(error.downcast_ref::<EmptyFilter>().unwrap().0, None);
    assert_eq!(saved, std::fs::read(temp.path().join("settings.json"))?);
    assert_eq!(
        crate::monitor::cached_subscription(&paths, &config)?
            .unwrap()
            .nodes
            .len(),
        500
    );
    config.node_filter = NodeFilter::default();
    paths.save_settings(&config)?;
    Ok(())
}

#[test]
fn rejects_diagnostic_filters_invalid_patterns_and_conflicting_pins() -> Result<()> {
    let mut config = settings()?;
    config.validate_for_save()?;
    config.services[0].own_route = false;
    assert!(config.validate_for_save().is_err());
    config.services[0].own_route = true;
    config.fixed_node = Some("EU-1".into());
    assert!(config.validate_for_save().is_err());
    config.fixed_node = None;
    config.services[0].fixed_node = Some("Asia-1".into());
    config.validate_for_save()?;
    config.services[0].node_filter = Default::default();
    assert!(config.validate_for_save().is_err());
    config.services.clear();
    for bad in ["", "a\n", "https://example.invalid", &"a".repeat(151)] {
        config.node_filter.exclude = vec![bad.to_owned()];
        assert!(config.validate_for_save().is_err());
    }
    config.node_filter.exclude = vec!["*".into(); 513];
    assert!(config.validate_for_save().is_err());
    assert!(serde_json::from_value::<NodeFilter>(json!({"includes":["*"]})).is_err());
    Ok(())
}
