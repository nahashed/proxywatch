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
    assert!(
        rows[3]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["name"] != "reload")
    );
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
