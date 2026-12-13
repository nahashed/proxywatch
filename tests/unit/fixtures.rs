use crate::i18n::Language;
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

pub fn xray_accepts(config: &serde_json::Value) -> anyhow::Result<()> {
    let Some(binary) = std::env::var_os("PROXYWATCH_TEST_XRAY") else {
        eprintln!("Skipping Xray config check. Set PROXYWATCH_TEST_XRAY to the Xray executable.");
        return Ok(());
    };
    let mut child = Command::new(binary)
        .args(["run", "-test", "-c", "stdin:"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let input = child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(config)?);
    let output = child.wait_with_output()?;
    anyhow::ensure!(
        output.status.success(),
        "Xray rejected the test configuration ({}): {}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    input?;
    Ok(())
}

pub fn messages(language: Language) -> BTreeMap<String, String> {
    let fixture = match language {
        Language::En => include_str!("../fixtures/en/messages.json"),
        Language::Ru => include_str!("../fixtures/ru/messages.json"),
    };
    serde_json::from_str(fixture).expect("invalid message fixture")
}
