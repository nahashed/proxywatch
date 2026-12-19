use super::*;

#[test]
fn xray_uses_the_hard_file_limit_without_changing_the_parent() -> Result<()> {
    // Isolate the reduced limits from the test harness and its other threads.
    const CHILD: &str = "PROXYWATCH_TEST_LIMITS";
    if std::env::var_os(CHILD).is_none() {
        let status = Command::new("sh")
            .args(["-ec", r#"ulimit -Sn 64; ulimit -Hn 128; exec "$@""#, "sh"])
            .arg(std::env::current_exe()?)
            .arg("--exact")
            .arg("engine::tests::xray_uses_the_hard_file_limit_without_changing_the_parent")
            .env(CHILD, "1")
            .status()?;
        assert!(status.success());
        return Ok(());
    }

    let limits = |mut cmd: Command| -> Result<Vec<u8>> {
        let output = cmd.args(["-ec", "ulimit -Sn; ulimit -Hn"]).output()?;
        assert!(output.status.success());
        Ok(output.stdout)
    };
    assert_eq!(limits(Command::new("sh"))?, b"64\n128\n");
    assert_eq!(limits(xray_command("sh"))?, b"128\n128\n");
    assert_eq!(limits(Command::new("sh"))?, b"64\n128\n");
    Ok(())
}
