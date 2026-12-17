use super::*;
use crate::storage::Settings;
use std::fs;

fn path(dir: &tempfile::TempDir) -> Arc<Paths> {
    Arc::new(Paths::resolve(Some(dir.path().to_owned())).unwrap())
}

fn run(paths: &Arc<Paths>, access: Access, source: &str) -> Result<Value, Value> {
    call(paths.clone(), access, "execute", json!({"code":source}))
}

#[test]
fn interrupted() {
    let dir = tempfile::tempdir().unwrap();
    let before = Instant::now();
    let r = execute(
        path(&dir),
        Access::Read,
        "async()=>{while(true){}}",
        Duration::from_millis(100),
    )
    .unwrap_err();
    assert_eq!(r["error"], "timeout");
    assert!(before.elapsed() < Duration::from_secs(3));
}

#[test]
fn discovery_search_and_direct_access_obey_roles() {
    let dir = tempfile::tempdir().unwrap();
    for (access, count) in [
        (Access::Read, 5),
        (Access::Control, 12),
        (Access::Admin, 13),
    ] {
        assert_eq!(list(access, false).len(), count + 2);
        let only = list(access, true);
        assert_eq!(only.len(), 2);
        for (entry, (name, key)) in only.iter().zip([("search", "query"), ("execute", "code")]) {
            assert_eq!(entry["name"], name);
            assert_eq!(entry["inputSchema"]["required"], json!([key]));
            assert!(allowed(access, true, name));
        }
        let search =
            |query: &str| call(path(&dir), access, "search", json!({"query":query})).unwrap();
        assert_eq!(search(" ")["tools"], Value::Array(tools::list(access)));
        for item in tools::list(Access::Admin) {
            let name = item["name"].as_str().unwrap();
            assert!(!allowed(access, true, name));
            assert_eq!(allowed(access, false, name), tools::allowed(access, name));
            let found = search(&name.to_uppercase());
            let matches = found["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == &item);
            assert_eq!(matches, tools::allowed(access, name));
        }
        assert_eq!(
            search("  SELECT_node  ")["tools"][0]["name"] == "select_node",
            access >= Access::Control
        );
        assert_eq!(search("unknown_xyz")["tools"], json!([]));
        assert_eq!(search("history unknown_xyz")["tools"], json!([]));
    }
}

#[test]
fn sandbox_is_fresh_has_only_authorized_tools_and_no_host_apis() {
    let dir = tempfile::tempdir().unwrap();
    let paths = path(&dir);
    let first = run(
        &paths,
        Access::Read,
        r#"async () => {
        globalThis.previous = 42;
        console.log("events", (await codemode.history({limit:1})).events.length);
        console.info({label:"ok"});
        return [typeof process, typeof require, typeof fetch, typeof WebSocket,
                typeof std, typeof os, typeof Deno, typeof Bun, typeof readFile,
                typeof codemode.reload, typeof codemode.settings_merge,
                typeof codemode.execute, typeof codemode.search];
    };"#,
    )
    .unwrap();
    assert_eq!(first["logs"], json!(["events 0", "{\"label\":\"ok\"}"]));
    assert_eq!(first["result"], json!(vec!["undefined"; 13]));
    let second = run(
        &paths,
        Access::Control,
        "async()=>[typeof previous,typeof codemode.select_node,typeof codemode.settings_merge]",
    )
    .unwrap();
    assert_eq!(
        second,
        json!({"result":["undefined","function","undefined"],"logs":[]})
    );
    assert!(run(&paths, Access::Read, "async()=>import('os')").is_err());
    assert_eq!(
        invoke(
            paths,
            Access::Read,
            "reload",
            "{}".into(),
            Instant::now() + TIMEOUT
        )
        .unwrap_err(),
        "invalid_call"
    );
    assert!(dir.path().read_dir().unwrap().next().is_none());
}

#[test]
fn only_valid_arrows_can_modify_settings_and_errors_do_not_leak_inputs() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = path(&dir);
    let settings: Settings = serde_json::from_value(
        json!({"subscription_url":"https://example.invalid/hidden-canary"}),
    )?;
    paths.save_settings(&settings)?;
    let saved = dir.path().join("settings.json");
    let initial = fs::read(&saved)?;
    let update = "codemode.settings_merge({patch:{timeout_seconds:5}})";
    let code = format!("async()=>await {update}");
    for access in [Access::Read, Access::Control] {
        assert!(run(&paths, access, &code).is_err());
    }
    for bad in [
        format!("async function(){{return {update}}}"),
        format!("async()=>42, {update}, async()=>1"),
        format!("({update}, async()=>1)"),
        "()=>42".to_string(),
        "async()=>".to_string(),
    ] {
        assert!(run(&paths, Access::Admin, &bad).is_err());
    }
    let failed = run(
        &paths,
        Access::Admin,
        r#"async()=>{
        console.warn("attempt");
        try {await codemode.settings_merge({patch:{subscription_url:"private-canary"}})}
        catch(e){return e.details;}
    }"#,
    )
    .unwrap();
    assert_eq!(
        failed,
        json!({"result":{"error":"invalid_arguments"},"logs":["attempt"]})
    );
    assert!(initial == fs::read(&saved)?);
    let allowed = run(&paths, Access::Admin, &code).unwrap();
    assert_eq!(allowed["result"], json!({"saved":true,"reloaded":false}));
    assert_eq!(paths.load_settings()?.timeout_seconds, 5);
    let view = run(
        &paths,
        Access::Read,
        "async()=>await codemode.settings_get()",
    )
    .unwrap();
    assert!(!view.to_string().contains("hidden-canary"));
    let thrown = run(
        &paths,
        Access::Read,
        "async()=>{console.error('before');throw new Error('hidden-canary')}",
    )
    .unwrap_err();
    assert_eq!(
        thrown,
        json!({"error":"execution_failed","code":"javascript_exception","logs":["before"]})
    );
    Ok(())
}

#[test]
fn uncaught_errors_report_only_the_final_failure_and_keep_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let paths = path(&dir);
    let fail = |body: &str| {
        let source = format!("async()=>{{console.log('before');{body}}}");
        let err = run(&paths, Access::Read, &source).unwrap_err();
        assert_eq!(err["error"], "execution_failed");
        assert_eq!(err["logs"], json!(["before"]));
        err
    };
    let js = fail("throw new Error('No nodes available')");
    assert_eq!(js["code"], "javascript_exception");
    assert_eq!(js["message"], "No nodes available");
    assert_eq!(fail("throw 'Oops'")["message"], "Oops");
    let tool = fail("await codemode.history({limit:0})");
    assert_eq!(tool["tool"], "history");
    assert_eq!(tool["code"], "invalid_arguments");
    for name in ["nonexistent", "settings_merge"] {
        let missing = fail(&format!("await codemode.{name}()"));
        assert_eq!(missing["tool"], name);
        assert_eq!(missing["code"], "unknown_tool");
    }
    let rethrown = fail(
        "try { await codemode.history({limit:-1}) } catch(e) { e.details.error='canary'; e.message='canary'; throw e }",
    );
    assert_eq!(rethrown, tool);
    let replaced = fail(
        "try { await codemode.history({limit:-1}) } catch(e) { throw new Error('No nodes available') }",
    );
    assert_eq!(replaced, js);
    for script in [
        "throw new Error('https://example.invalid/canary')",
        "throw new Error('password canary')",
        "throw new Error('token=canary')",
        "throw { get message() { console.log('canary') }, stack:'canary' }",
        "throw {details:{error:'canary'},stack:'canary'}",
        "await codemode['https://example.invalid/canary']()",
        "Object.prototype.error='canary'; throw new Error('Bearer canary')",
    ] {
        let err = fail(script);
        assert!(!err.to_string().contains("canary"));
        assert!(err.get("message").is_none());
    }
}

#[test]
fn bounded_calls_heap_code_and_encoded_logs() {
    let dir = tempfile::tempdir().unwrap();
    let paths = path(&dir);
    let exec = |source: &str| run(&paths, Access::Read, source);
    for calls in [50, 51] {
        let result = exec(&format!(
            "async()=>{{for(let i=0;i<{calls};i++) await codemode.history();}}"
        ));
        if calls == MAX_CALLS {
            assert_eq!(result.unwrap(), json!({"result":null,"logs":[]}));
        } else {
            assert_eq!(result.unwrap_err()["error"], "call_limit");
        }
    }
    for source in [
        "async()=> 'x'.repeat(65536)",
        "async()=>{console.warn('x'.repeat(65536));}",
        r#"async()=>{console.warn("\n".repeat(33000));}"#,
        "async()=>{console.info('x'.repeat(32768));return 'y'.repeat(32768)}",
    ] {
        let err = exec(source).unwrap_err();
        assert_eq!(err["error"], "output_limit");
        assert!(err.to_string().len() <= MAX_BYTES);
    }
    assert!(exec("async()=>new ArrayBuffer(32*1024*1024)").is_err());
    assert_eq!(exec("async()=>42").unwrap()["result"], 42);
    assert_eq!(
        exec(&"x".repeat(MAX_BYTES + 1)).unwrap_err()["error"],
        "invalid_request"
    );
    for args in [
        json!({}),
        json!({"code":5}),
        json!({"code":"async()=>1","extra":true}),
    ] {
        assert_eq!(
            call(paths.clone(), Access::Read, "execute", args).unwrap_err()["error"],
            "invalid_request"
        );
    }
}

#[test]
fn documented_selection_skips_failed_or_unmeasured_nodes_and_preserves_sessions()
-> anyhow::Result<()> {
    let example = |doc: &'static str| {
        doc.split_once("```js\n")
            .unwrap()
            .1
            .split_once("\n```")
            .unwrap()
            .0
    };
    let code = example(include_str!("../../docs/automation.md"));
    assert_eq!(code, example(include_str!("../../docs/automation.ru.md")));
    let unavailable = json!([
        {"node":"failed","available":false,"latency_ms":1},
        {"node":"unknown","available":true,"latency_ms":null},
        {"node":null,"available":true,"latency_ms":2}
    ]);
    for healthy in [false, true] {
        let mut rows = unavailable.clone();
        if healthy {
            rows.as_array_mut().unwrap().extend([
                json!({"node":"slower","available":true,"latency_ms":47}),
                json!({"node":"fastest","available":true,"latency_ms":12}),
            ]);
        }
        let calls = Rc::new(RefCell::new(Vec::new()));
        let actual = calls.clone();
        let rt = Runtime::new()?;
        let ctx = Context::full(&rt)?;
        let reply = ctx.with(|ctx| -> rquickjs::Result<String> {
            let invoke = Function::new(ctx.clone(), move |name: String, input: String| {
                actual
                    .borrow_mut()
                    .push((name.clone(), serde_json::from_str::<Value>(&input).unwrap()));
                if name == "nodes" {
                    let mut nodes: Vec<_> = rows
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| json!({"name":r["node"],"available":true}))
                        .collect();
                    nodes.push(json!({"name":"pending","available":true,"retry_at":123}));
                    nodes.push(json!({"name":"offline","available":false}));
                    json!({"result":{"nodes":nodes}}).to_string()
                } else if name == "check" {
                    let args = serde_json::from_str::<Value>(&input).unwrap();
                    let probed: Vec<_> = rows
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter(|r| r["node"] == args["node"])
                        .collect();
                    json!({"result":{"results":probed}}).to_string()
                } else {
                    json!({"result":{"accepted":true}}).to_string()
                }
            })?;
            let log = Function::new(ctx.clone(), |_: String| {})?;
            let bootstrap: Function =
                ctx.eval(include_str!("../../src/mcp/codemode/sandbox.js"))?;
            let promise: Promise =
                bootstrap.call((r#"["nodes","check","select_node"]"#, invoke, log, code))?;
            promise.finish::<String>()
        })?;
        let result = serde_json::from_str::<Value>(&reply)?;
        let calls = calls.borrow();
        assert_eq!(calls[0].0, "nodes");
        assert!(
            calls[1..]
                .iter()
                .all(|(_, args)| args["node"] != "pending" && args["node"] != "offline")
        );
        assert_eq!(calls[1].0, "check");
        assert_eq!(calls[1].1["node"], "failed");
        if healthy {
            assert_eq!(calls.len(), 7);
            assert_eq!(
                calls[6],
                (
                    "select_node".into(),
                    json!({"node":"fastest","sessions":"keep"})
                )
            );
            assert_eq!(result, json!({"accepted":true,"latency_ms":12}));
        } else {
            assert_eq!(calls.len(), 4);
            assert_eq!(result, json!({"accepted":false}));
        }
    }
    Ok(())
}
