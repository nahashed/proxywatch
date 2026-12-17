use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn mcp_stdio_supports_legacy_clients_and_outputs_json_only() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxywatch"))
        .arg("--directory")
        .arg(dir.path())
        .args(["mcp", "--access", "read"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "not-json")?;
    input.write_all(&vec![b'x'; 1024 * 1024 + 1])?;
    writeln!(input)?;
    for message in [
        json!({"id":"init","method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}}),
        json!({"method":"notifications/initialized"}),
        json!({"id":2,"method":"tools/list"}),
        json!({"id":3,"method":"tools/call","params":{"name":"reload"}}),
        json!({"id":4,"method":"tools/call","params":{"name":"history"}}),
    ] {
        let mut request = message;
        request["jsonrpc"] = json!("2.0");
        writeln!(input, "{request}")?;
    }
    drop(input);
    let output = child.wait_with_output()?;
    assert!(output.status.success() && output.stderr.is_empty());
    let lines = String::from_utf8(output.stdout)?;
    let rows: Vec<Value> = lines
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(rows.len(), 6);
    assert_eq!(rows[0]["error"]["code"], -32700);
    assert_eq!(rows[1]["error"]["code"], -32600);
    assert_eq!(rows[2]["result"]["protocolVersion"], "2025-11-25");
    let tools = rows[3]["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "history"));
    assert!(tools.iter().all(|t| t["name"] != "reload"));
    for name in ["search", "execute"] {
        assert_eq!(
            tools.iter().any(|t| t["name"] == name),
            cfg!(feature = "codemode")
        );
    }
    assert_eq!(rows[4]["error"]["code"], -32602);
    let reply = &rows[5]["result"];
    assert_eq!(reply["isError"], false);
    assert_eq!(reply["structuredContent"], json!({"events":[]}));
    assert_eq!(
        serde_json::from_str::<Value>(reply["content"][0]["text"].as_str().unwrap())?,
        reply["structuredContent"]
    );
    assert!(dir.path().read_dir()?.next().is_none());
    Ok(())
}

#[test]
fn mcp_rejects_duplicate_keys_in_nested_arguments() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxywatch"))
        .arg("--directory")
        .arg(dir.path())
        .args(["mcp", "--access", "admin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"settings_merge","arguments":{"patch":{"timeout_seconds":5,"timeout_seconds":1}}}}
"#)?;
    let output = child.wait_with_output()?;
    assert!(output.status.success() && output.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout)?["error"]["code"],
        -32600
    );
    assert!(dir.path().read_dir()?.next().is_none());
    Ok(())
}

#[cfg(feature = "codemode")]
#[test]
fn mcp_codemode_exposes_two_tools_and_uses_read_permissions() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxywatch"))
        .arg("--directory")
        .arg(dir.path())
        .args(["mcp", "--access", "read", "--codemode"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    for (id, params) in [
        (1, json!({})),
        (2, json!({"name":"history"})),
        (3, json!({"name":"search","arguments":{"query":"history"}})),
        (
            4,
            json!({"name":"execute","arguments":{"code":"async()=>{const {events}=await codemode.history();console.log('events',events.length);return events;}"}}),
        ),
        (
            5,
            json!({"name":"execute","arguments":{"code":"async()=>await codemode.reload()"}}),
        ),
    ] {
        let method = if id == 1 { "tools/list" } else { "tools/call" };
        let mut request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        request["params"]["_meta"] = json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}});
        writeln!(input, "{request}")?;
    }
    drop(input);
    let output = child.wait_with_output()?;
    assert!(output.status.success() && output.stderr.is_empty());
    let mut replies: Vec<Value> = String::from_utf8(output.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    replies.sort_by_key(|r| r["id"].as_u64());
    assert_eq!(replies.len(), 5);
    let tools = replies[0]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0]["name"], "search");
    assert_eq!(tools[1]["name"], "execute");
    assert_eq!(replies[1]["error"]["code"], -32602);
    let found = &replies[2]["result"]["structuredContent"]["tools"][0];
    assert_eq!(found["name"], "history");
    assert_eq!(
        found["inputSchema"]["properties"]["limit"]["type"],
        "integer"
    );
    assert_eq!(
        replies[3]["result"]["structuredContent"],
        json!({"result":[],"logs":["events 0"]})
    );
    assert_eq!(replies[4]["result"]["isError"], true);
    assert_eq!(
        replies[4]["result"]["structuredContent"],
        json!({"error":"execution_failed","code":"unknown_tool","tool":"reload","logs":[]})
    );
    assert!(dir.path().read_dir()?.next().is_none());
    Ok(())
}

#[test]
fn version_and_mcp_help_match_the_build() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_proxywatch"))
            .arg("--directory")
            .arg(dir.path())
            .args(args)
            .output()
    };
    let suffix = if cfg!(feature = "codemode") {
        ""
    } else {
        " (lite)"
    };
    for flag in ["--version", "-V"] {
        let version = run(&[flag])?;
        assert!(version.status.success() && version.stderr.is_empty());
        assert_eq!(
            String::from_utf8(version.stdout)?,
            format!("proxywatch {}{suffix}\n", env!("CARGO_PKG_VERSION"))
        );
    }
    let help = run(&["mcp", "--help"])?;
    assert!(help.status.success() && help.stderr.is_empty());
    assert_eq!(
        String::from_utf8(help.stdout)?.contains("--codemode"),
        cfg!(feature = "codemode")
    );
    Ok(())
}

#[cfg(not(feature = "codemode"))]
#[test]
fn lite_rejects_codemode_in_the_saved_language_before_starting_stdio() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    for (language, message) in [
        ("en", "Code Mode requires the full build"),
        ("ru", "Для Code Mode нужна полная сборка"),
    ] {
        std::fs::write(
            dir.path().join("settings.json"),
            json!({"language":language}).to_string(),
        )?;
        let output = Command::new(env!("CARGO_BIN_EXE_proxywatch"))
            .arg("--directory")
            .arg(dir.path())
            .args(["mcp", "--codemode"])
            .output()?;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr)?.contains(message));
    }
    Ok(())
}
