use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

const MINIMUM_VERSION: [u32; 3] = [26, 7, 28];

#[cfg(target_os = "android")]
fn standard_binaries() -> Vec<String> {
    let prefix = env::var_os("PREFIX").map(PathBuf::from);
    let home = env::var_os("HOME").map(PathBuf::from);
    [
        prefix.as_ref().map(|p| p.join("lib/proxywatch/xray")),
        home.map(|p| p.join(".local/lib/proxywatch/xray")),
        prefix.map(|p| p.join("bin/xray")),
    ]
    .into_iter()
    .flatten()
    .filter(|path| path.is_absolute())
    .filter_map(|path| path.into_os_string().into_string().ok())
    .collect()
}

#[cfg(target_os = "macos")]
fn standard_binaries() -> Vec<String> {
    let private = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .and_then(|home| {
            home.join(".local/lib/proxywatch/xray")
                .into_os_string()
                .into_string()
                .ok()
        });
    private
        .into_iter()
        .chain(
            [
                "/opt/homebrew/bin/xray",
                "/usr/local/bin/xray",
                "/usr/local/lib/proxywatch/xray",
            ]
            .map(String::from),
        )
        .collect()
}

#[cfg(not(any(target_os = "macos", target_os = "android")))]
fn standard_binaries() -> Vec<String> {
    if crate::ENTWARE {
        return ["/opt/sbin/xray", "/opt/lib/proxywatch/xray"]
            .map(String::from)
            .into();
    }
    [
        "/usr/local/lib/proxywatch/xray",
        "/usr/local/bin/xray",
        "/usr/bin/xray",
    ]
    .map(String::from)
    .into()
}

fn executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|info| info.is_file() && info.permissions().mode() & 0o111 != 0)
}

pub fn default_binary() -> String {
    standard_binaries()
        .into_iter()
        .find(|path| executable(Path::new(path)))
        .unwrap_or_else(|| "xray".into())
}

pub fn setup_binary() -> String {
    env::var("PROXYWATCH_SETUP_XRAY")
        .ok()
        .filter(|value| Path::new(value).is_absolute() && executable(Path::new(value)))
        .unwrap_or_else(default_binary)
}

pub(crate) fn version_number(output: &[u8]) -> Option<[u32; 3]> {
    let mut fields = std::str::from_utf8(output)
        .ok()?
        .lines()
        .next()?
        .split_ascii_whitespace();
    if fields.next()? != "Xray" {
        return None;
    }
    let mut numbers = fields.next()?.split('.');
    let version = [
        numbers.next()?.parse().ok()?,
        numbers.next()?.parse().ok()?,
        numbers.next()?.parse().ok()?,
    ];
    numbers.next().is_none().then_some(version)
}

pub fn inspect_binary(configured: &str) -> Option<(PathBuf, [u32; 3])> {
    let paths = standard_binaries();
    let candidates: Vec<_> = paths.iter().map(String::as_str).collect();
    select_binary(configured, &candidates, probe_binary)
}

// Old settings can name the system Xray even after the installer added a newer private copy.
fn select_binary<T>(
    configured: &str,
    standard: &[&str],
    mut probe: impl FnMut(&str) -> Option<T>,
) -> Option<T> {
    if configured == "xray" {
        return standard
            .iter()
            .find_map(|path| probe(path))
            .or_else(|| probe(configured));
    }
    probe(configured).or_else(|| {
        if standard.contains(&configured) {
            standard
                .iter()
                .filter(|&&path| path != configured)
                .find_map(|path| probe(path))
        } else {
            None
        }
    })
}

pub fn select_for_run(configured: &mut String) {
    if let Some((path, _)) = inspect_binary(configured)
        && let Some(path) = path.to_str()
    {
        *configured = path.to_owned();
    }
}

pub(crate) fn probe_binary(configured: &str) -> Option<(PathBuf, [u32; 3])> {
    let path = if configured.contains('/') {
        std::path::absolute(configured).ok()?
    } else {
        let search = env::var_os("PATH")?;
        let candidate = env::split_paths(&search)
            .map(|path| path.join(configured))
            .find(|path| executable(path))?;
        std::path::absolute(candidate).ok()?
    };
    // A user-supplied executable might not implement the version command.
    #[cfg(all(target_os = "linux", target_arch = "mips", target_endian = "little"))]
    let (success, stdout) = {
        let mut command = Command::new(&path);
        command
            .arg("version")
            .env("TMPDIR", crate::storage::temporary_directory());
        let (status, bytes) = crate::user_service::bounded_output(command, 4)?;
        (status.success(), bytes)
    };
    #[cfg(not(all(target_os = "linux", target_arch = "mips", target_endian = "little")))]
    let (success, stdout) = {
        use std::process::Stdio;
        let mut command = if cfg!(target_os = "linux") {
            let mut command = Command::new("/usr/bin/timeout");
            command.args(["-k", "1", "4"]).arg(&path);
            command
        } else {
            Command::new(&path)
        };
        let output = command
            .arg("version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        (output.status.success(), output.stdout)
    };
    let version = version_number(&stdout)?;
    (success && version >= MINIMUM_VERSION).then_some((path, version))
}

#[cfg(test)]
#[path = "../tests/unit/xray_binary.rs"]
mod tests;
