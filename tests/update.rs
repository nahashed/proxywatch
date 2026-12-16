use std::{fs, process::Command};

#[test]
fn update_in_the_image_prints_host_instructions_in_the_saved_language() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_proxywatch"))
            .env("PROXYWATCH_CONTAINER", "1")
            .arg("--directory")
            .arg(directory.path())
            .args(args)
            .output()
    };
    for (lang, label) in [("en", "Update the image"), ("ru", "Обновите образ")] {
        fs::write(
            directory.path().join("settings.json"),
            format!(r#"{{"language":"{lang}"}}"#),
        )?;
        let output = run(&["update"])?;
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success() && output.stderr.is_empty());
        assert!(text.contains(label));
        assert!(text.contains("docker compose pull proxywatch && docker compose up -d proxywatch"));
    }
    let help = run(&["help", "update"])?;
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--check"));
    Ok(())
}
