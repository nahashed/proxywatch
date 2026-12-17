use super::*;
use crate::storage::{Event, Settings, State};
use std::fs;

fn server(paths: Paths, access: Access) -> Server {
    Server {
        #[cfg(feature = "codemode")]
        code_only: false,
        paths: Arc::new(paths),
        access,
        legacy: false,
        pending: Default::default(),
    }
}

fn modern(method: &str) -> Value {
    json!({"jsonrpc":"2.0","method":method,"id":0,
        "params":{"_meta":{(VERSION):MODERN,(CAPABILITIES):{}}}})
}

#[test]
fn stateless_requests_validate_versions_and_metadata_independently() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut server = server(Paths::resolve(Some(dir.path().to_owned()))?, Access::Read);
    let listed = server.dispatch(modern("tools/list")).unwrap();
    assert_eq!(listed["result"]["resultType"], "complete");
    assert!(
        listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "history")
    );
    let discovery = server.dispatch(modern("server/discover")).unwrap();
    let result = &discovery["result"];
    assert_eq!(result["supportedVersions"][0], MODERN);
    assert_eq!(
        result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "proxywatch"
    );
    assert!(result["capabilities"]["tools"].is_object());
    let mut bad = modern("tools/call");
    bad["params"]["_meta"][VERSION] = json!("2099-01-01");
    let response = server.dispatch(bad).unwrap();
    assert_eq!(response["error"]["code"], -32022);
    assert_eq!(response["error"]["data"]["supported"][0], MODERN);
    let mut bad = modern("tools/list");
    bad["params"]["_meta"][CAPABILITIES] = Value::Null;
    assert_eq!(server.dispatch(bad).unwrap()["error"]["code"], -32602);
    assert_eq!(
        server.dispatch(modern("unknown")).unwrap()["error"]["code"],
        -32601
    );
    assert!(
        server
            .dispatch(json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"reload"}}))
            .is_none()
    );
    Ok(())
}

#[test]
fn listing_and_dispatch_enforce_the_same_permissions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(dir.path().to_owned()))?;
    for (role, count) in [
        (Access::Read, 5),
        (Access::Control, 12),
        (Access::Admin, 13),
    ] {
        let listed = tools::list(role);
        assert_eq!(listed.len(), count);
        for tool in tools::list(Access::Admin) {
            let name = tool["name"].as_str().unwrap();
            assert!(tool["description"].is_string());
            assert_eq!(tool["inputSchema"]["type"], "object");
            let allowed = listed.iter().any(|t| t["name"] == name);
            assert_eq!(tools::allowed(role, name), allowed);
            if !allowed {
                assert_eq!(
                    tools::call(&paths, role, name, json!({})).unwrap_err()["error"],
                    "unknown_tool"
                );
            }
        }
    }
    for (name, args) in [
        (
            "check",
            json!({"node":"all","url":"file:///private-canary"}),
        ),
        ("select_node", json!({"node":"A","sessions":"drop"})),
        ("refresh", json!({"force":true})),
        ("history", json!({"limit":501})),
        (
            "paths",
            json!({"url":"https://example.invalid","direct":"true"}),
        ),
        ("paths", json!({"url":"https://example.invalid","bytes":0})),
    ] {
        assert_eq!(
            tools::call(&paths, Access::Admin, name, args).unwrap_err(),
            json!({"error":"invalid_arguments"})
        );
    }
    assert_eq!(fs::read_dir(dir.path())?.count(), 0);
    Ok(())
}

#[test]
fn settings_are_redacted_and_merge_rejects_credentials_without_modifying_the_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(dir.path().to_owned()))?;
    let settings: Settings = serde_json::from_value(json!({
        "subscription_url":"https://example.invalid/private-canary",
        "subscription_user_agent":"private-canary",
        "fixed_node":"private-canary",
        "node_filter":{"include":["private-canary"]},
        "manual_links":["socks5://fixture:private-canary@127.0.0.1:50001#private-canary"],
        "proxy_auth":{"username":"fixture","password":"private-canary"},
        "webhooks":[{"url":"https://example.invalid/private-canary","secret":"private-canary"}],
        "instance_description":"private-canary"
    }))?;
    paths.save_settings(&settings)?;
    let file = dir.path().join("settings.json");
    let saved = fs::read(&file)?;
    let result = tools::call(&paths, Access::Read, "settings_get", json!({})).unwrap();
    assert!(!result.to_string().contains("private-canary"));
    assert_eq!(result["fixed_node"], views::alias("private-canary"));
    for patch in [
        json!({"subscription_url":"private-canary"}),
        json!({"proxy_auth":{"password":"private-canary"}}),
        json!({"webhooks":[],"timeout_seconds":5}),
        json!({"xray_binary":"private-canary"}),
        json!({"api":{"token_file":"private-canary"}}),
        json!({"manual_links":[]}),
        json!({"node_filter":{"include":["*"]}}),
        json!({"clash_api":null}),
        json!({"tun":{"kill_switch":false}}),
        json!({"connection_pacing":{"secret":"private-canary"}}),
        json!({"timeout_seconds":"private-canary"}),
    ] {
        let error = tools::call(
            &paths,
            Access::Admin,
            "settings_merge",
            json!({"patch":patch}),
        )
        .unwrap_err();
        assert!(!error.to_string().contains("private-canary"));
        assert_eq!(fs::read(&file)?, saved);
    }
    let reply = tools::call(
        &paths,
        Access::Admin,
        "settings_merge",
        json!({"patch":{"timeout_seconds":5}}),
    )
    .unwrap();
    assert_eq!(reply, json!({"saved":true,"reloaded":false}));
    let current = paths.load_settings()?;
    assert_eq!(current.timeout_seconds, 5);
    assert!(
        current.manual_links == settings.manual_links
            && current.node_filter == settings.node_filter
    );
    assert!(current.proxy_auth == settings.proxy_auth && current.webhooks == settings.webhooks);
    Ok(())
}

#[test]
fn arbitrary_provider_text_and_history_do_not_reach_the_agent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(dir.path().to_owned()))?;
    let secret = "private-canary";
    let source = json!({
        "status":"healthy", "active":secret, "subscription":{"title":secret},
        "subscription_notices":[secret], "token":secret, "skipped":[{"reason":secret}],
        "nodes":[{"name":secret,"tag":secret,"failure_stage":secret}],
        "results":[{"node":secret,"url":secret,"latency_ms":3,"available":true}]
    });
    for name in ["status", "nodes", "check"] {
        let reply = views::response(name, source.clone()).unwrap().to_string();
        assert!(!reply.contains(secret));
        assert!(reply.contains(&views::alias(secret)));
    }
    let mut state = State {
        history: vec![
            Event {
                kind: "switch".into(),
                to: Some(secret.into()),
                ..Default::default()
            },
            Event {
                kind: secret.into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    paths.save_state(&mut state)?;
    let history = views::history(&paths, 20)?;
    assert_eq!(history["events"].as_array().unwrap().len(), 1);
    assert!(!history.to_string().contains(secret));
    Ok(())
}

#[test]
fn cancellation_suppresses_the_reply_without_freeing_the_running_slot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut server = server(
        Paths::resolve(Some(dir.path().to_owned()))?,
        Access::Control,
    );
    assert!(server.pending.lock().unwrap().reserve("123".into()));
    let notification =
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":123}});
    assert!(server.dispatch(notification).is_none());
    let mut state = server.pending.lock().unwrap();
    assert!(!state.calls["123"]);
    assert!(!state.reserve("123".into()));
    for id in ["2", "3", "4"] {
        assert!(state.reserve(id.into()));
    }
    assert!(!state.reserve("5".into()));
    state.calls.clear();
    state.count = 120;
    assert!(!state.reserve("6".into()));
    Ok(())
}

#[cfg(not(feature = "codemode"))]
#[test]
fn lite_rejects_code_tools_even_for_admin() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut server = server(Paths::resolve(Some(dir.path().to_owned()))?, Access::Admin);
    for name in ["search", "execute"] {
        let mut request = modern("tools/call");
        request["params"]["name"] = json!(name);
        let reply = server.dispatch(request).unwrap();
        assert_eq!(reply["error"]["code"], -32602);
        assert_eq!(
            reply["error"]["message"],
            message!(mcp_codemode_unavailable)
        );
    }
    Ok(())
}
