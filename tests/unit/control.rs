use super::*;

fn inventory_nodes() -> Vec<Node> {
    ["A", "B", "Excluded"]
        .map(|name| Node {
            name: name.to_owned(),
            outbound: Value::Null,
        })
        .to_vec()
}

#[test]
fn pinning_is_scoped_and_respects_exclusions_and_concurrent_settings() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(dir.path().into()))?;
    let nodes = inventory_nodes();
    let mut settings = Settings {
        subscription_url: "https://example.org/list".into(),
        excluded_nodes: vec!["Excluded".into()],
        services: vec![crate::routing::Service {
            name: "Example".into(),
            check_url: "https://example.org/".into(),
            domains: vec!["domain:example.org".into()],
            interval_seconds: 30,
            own_route: true,
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut on_disk = settings.clone();
    on_disk.instance_name = "Someone changed this".into();
    paths.save_settings(&on_disk)?;
    let mut state = State::default();
    let mut controls = Control::default();
    let mut select = |path: &str, name: &str, persist: bool| {
        controls.change(
            path,
            json!({"node":name,"persist":persist}),
            &paths,
            &mut settings,
            &mut state,
            &nodes,
        )
    };
    assert!(select("/v1/route", "Excluded", true).is_err());
    assert!(select("/v1/route", "unknown", true).is_err());
    assert!(select("/v1/services/Example/route", "Excluded", true).is_err());
    assert!(select("/v1/services/Example/route", "B", true).is_ok());
    for persist in [false, true] {
        assert!(matches!(
            select("/v1/route", "A", persist),
            Err((409, body)) if body["error"] == "conflicting_pins"
        ));
    }
    assert!(select("/v1/route", "B", false).is_ok());
    assert!(matches!(
        select("/v1/services/Example/route", "A", false),
        Err((409, body)) if body["error"] == "conflicting_pins"
    ));
    assert!(select("/v1/route", "auto", false).is_ok());
    assert!(settings.fixed_node.is_none());
    on_disk.services[0].fixed_node = Some("B".into());
    assert!(paths.load_settings()? == on_disk);
    Ok(())
}

#[test]
fn pause_preserves_priority_and_check_rejects_urls_with_credentials() -> Result<()> {
    let nodes = inventory_nodes();
    let mut settings = Settings::default();
    let mut state = State {
        active: Some("B".into()),
        preferred: Some("A".into()),
        status: "healthy".into(),
        ..Default::default()
    };
    let mut controls = Control::default();
    let dir = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(dir.path().into()))?;
    assert!(
        controls
            .change(
                "/v1/pause",
                json!({}),
                &paths,
                &mut settings,
                &mut state,
                &nodes
            )
            .is_ok()
    );
    assert_eq!(
        controls.paused_settings(&settings).unwrap().fixed_node,
        state.active
    );
    state.preferred = None;
    assert!(
        controls
            .change(
                "/v1/resume",
                json!({}),
                &paths,
                &mut settings,
                &mut state,
                &nodes
            )
            .is_ok()
    );
    assert!(!state.paused);
    assert_eq!(state.preferred.as_deref(), Some("A"));
    for url in [
        "file:///etc/hosts",
        "https://user:private@example.org",
        "https://example.org/\n",
    ] {
        assert!(
            controls
                .prepare_check(&settings, &state, &nodes, &json!({"url":url,"node":"all"}))
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn manual_checks_fail_closed_without_a_shared_engine() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().to_owned()))?;
    let nodes = inventory_nodes();
    let mut settings = Settings::default();
    let mut state = State::default();
    let mut control = Control::default();
    let (reply, mut response) = tokio::sync::oneshot::channel();
    control.command(
        Command {
            path: "/v1/check".into(),
            body: json!({"node":"A","url":"http://127.0.0.1:1"}),
            reply,
        },
        &paths,
        &mut settings,
        &mut state,
        &nodes,
    );
    control.probe(&settings, &Pool::default(), &nodes, &state);
    assert_eq!(
        response.try_recv()?,
        (409, json!({"error":"route_unavailable"}))
    );
    Ok(())
}

#[test]
fn node_filter_applies_to_temporary_and_saved_pins_and_manual_checks() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().into()))?;
    let mut settings: Settings = serde_json::from_value(json!({
        "subscription_url":"https://example.invalid/list",
        "node_filter":{"include":["a"]},
        "services":[{"name":"Example", "own_route":true, "check_url":"https://example.invalid",
            "domains":["domain:example.invalid"], "interval_seconds":30,
            "node_filter":{"include":["b"]}}]
    }))?;
    paths.save_settings(&settings)?;
    let nodes = inventory_nodes();
    let mut control = Control::default();
    let mut state = State::default();
    for (path, name) in [
        ("/v1/route", "B"),
        ("/v1/route", "A"),
        ("/v1/services/Example/route", "A"),
    ] {
        for persist in [true, false] {
            assert!(
                matches!(control.change(path, json!({"node":name,"persist":persist}),
                &paths, &mut settings, &mut state, &nodes),
                Err((409, error)) if error["error"] == "filtered_pin")
            );
        }
    }
    assert!(paths.load_settings()? == settings);
    assert!(
        control
            .change(
                "/v1/services/Example/route",
                json!({"node":"B","persist":true}),
                &paths,
                &mut settings,
                &mut state,
                &nodes
            )
            .is_ok()
    );
    assert_eq!(
        paths.load_settings()?.services[0].fixed_node.as_deref(),
        Some("B")
    );
    let (_, selected) = control
        .prepare_check(
            &settings,
            &state,
            &nodes,
            &json!({"node":"all","url":"https://example.invalid"}),
        )
        .unwrap();
    assert_eq!(selected, ["A"]);
    let pool = Pool::default();
    let allowed = pool.allowed(&settings, &nodes);
    assert_eq!(
        allowed.iter().map(|n| &n.name).collect::<Vec<_>>(),
        ["A", "B"]
    );
    Ok(())
}
