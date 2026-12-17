use crate::{
    runtime_text::message,
    storage::{Event, Settings, State},
};
use anyhow::{Context, Result, ensure};
use reqwest::{blocking::Client, redirect::Policy};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    thread::{self, JoinHandle},
    time::Duration,
};

const CURRENT: &str = concat!("v", env!("CARGO_PKG_VERSION"));
const LATEST: &str = "https://api.github.com/repos/nahashed/proxywatch/releases/latest";
const DOWNLOAD: &str = "https://github.com/nahashed/proxywatch/releases/download";

fn version(tag: &str) -> Option<[u64; 3]> {
    let mut parts = tag.strip_prefix('v')?.split('.');
    let mut numbers = [0; 3];
    for number in &mut numbers {
        let part = parts.next()?;
        if !part.bytes().all(|c| c.is_ascii_digit()) || part.len() > 1 && part.starts_with('0') {
            return None;
        }
        *number = part.parse().ok()?;
    }
    parts.next().is_none().then_some(numbers)
}

pub fn newer(tag: &str) -> bool {
    version(tag)
        .zip(version(CURRENT))
        .is_some_and(|(tag, current)| tag > current)
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    digest: Option<String>,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

fn download(url: &str, limit: u64, redirects: Policy) -> Result<Vec<u8>> {
    let response = Client::builder()
        .https_only(true)
        .no_proxy()
        .referer(false)
        .connect_timeout(Duration::from_secs(8))
        .redirect(redirects)
        .user_agent(concat!("proxywatch/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(20))
        .build()?
        .get(url)
        .send()?;
    ensure!(response.status().is_success(), message!(update_failed));
    let mut bytes = Vec::new();
    response.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, message!(update_failed));
    Ok(bytes)
}

fn latest() -> Result<Release> {
    parse_release(&download(LATEST, 1024 * 1024, Policy::none())?)
}

fn parse_release(bytes: &[u8]) -> Result<Release> {
    let release: Release = serde_json::from_slice(bytes)?;
    ensure!(
        !release.draft && !release.prerelease && version(&release.tag_name).is_some(),
        message!(update_failed)
    );
    Ok(release)
}

fn installer_digest(release: &Release) -> Result<&str> {
    let mut assets = release
        .assets
        .iter()
        .filter(|asset| asset.name == "install.sh");
    let sha256 = assets
        .next()
        .and_then(|asset| asset.digest.as_deref())
        .and_then(|value| value.strip_prefix("sha256:"))
        .filter(|value| value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit()))
        .context(message!(update_digest))?;
    ensure!(assets.next().is_none(), message!(update_digest));
    Ok(sha256)
}

fn install(release: &Release, script: &[u8], bash: &Path) -> Result<()> {
    let expected = installer_digest(release)?;
    let mut actual = String::new();
    for byte in digest(&SHA256, script).as_ref() {
        use std::fmt::Write;
        write!(actual, "{byte:02x}")?;
    }
    ensure!(
        newer(&release.tag_name) && expected.eq_ignore_ascii_case(&actual),
        message!(update_digest)
    );
    // The Linux installer reopens its script via sudo. Keep the verified file
    // private and alive until the installer exits, and pass the tag as one argv.
    let mut file = if crate::ENTWARE {
        tempfile::NamedTempFile::new_in(crate::storage::temporary_directory())
    } else {
        tempfile::NamedTempFile::new()
    }
    .context(message!(update_install))?;
    file.write_all(script).context(message!(update_install))?;
    let mut command = Command::new(bash);
    if crate::ENTWARE {
        command.env("TMPDIR", crate::storage::temporary_directory());
    }
    let status = command
        .env_remove("BASH_ENV")
        .env_remove("ENV")
        .arg("--")
        .arg(file.path())
        .arg("--version")
        .arg(&release.tag_name)
        .status()
        .context(message!(update_install))?;
    ensure!(status.success(), message!(update_install));
    Ok(())
}

fn bash() -> Result<PathBuf> {
    #[cfg(target_os = "android")]
    {
        let prefix = std::env::var_os("PREFIX")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .context(message!(update_install))?;
        Ok(prefix.join("bin/bash"))
    }
    #[cfg(not(target_os = "android"))]
    Ok(PathBuf::from(if crate::ENTWARE {
        "/opt/bin/bash"
    } else {
        "/bin/bash"
    }))
}

pub fn run(check: bool) -> Result<()> {
    let container = std::env::var_os("PROXYWATCH_CONTAINER").is_some()
        || Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists();
    if container {
        println!("{}", message!(update_container));
        if !check {
            return Ok(());
        }
    }
    let release = latest().context(message!(update_failed))?;
    let tag = &release.tag_name;
    if !newer(tag) {
        println!("{}", message!(update_current, CURRENT));
        return Ok(());
    }
    println!("{}", message!(update_available, CURRENT, tag));
    if check {
        return Ok(());
    }
    let url = format!("{DOWNLOAD}/{tag}/install.sh");
    let bytes = download(&url, 512 * 1024, Policy::limited(4)).context(message!(update_failed))?;
    install(&release, &bytes, &bash()?)
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Watch {
    checked_at: Option<u64>,
    available: Option<String>,
    pub pending: Option<Event>,
    pub attempted_at: Option<u64>,
}

impl Watch {
    pub fn available(&self) -> Option<&str> {
        self.available.as_deref().filter(|tag| newer(tag))
    }

    pub fn reconcile(&mut self, settings: &Settings) {
        if settings.update_check_hours.is_none() {
            *self = Self::default();
        }
        if self.available().is_none() || (settings.telegram.is_none() && settings.smtp.is_none()) {
            self.pending = None;
        }
    }
}

#[derive(Default)]
pub struct Checker(Option<JoinHandle<Result<String>>>);

impl Checker {
    // The monitor polls at least once per second while idle. A slow GitHub
    // response must never delay failover or hold up shutdown.
    pub fn poll(&mut self, settings: &Settings, state: &mut State, at: u64) -> bool {
        let Some(hours) = settings.update_check_hours else {
            self.0 = None;
            return false;
        };
        if let Some(task) = &self.0 {
            if !task.is_finished() {
                return false;
            }
            let task = self.0.take().expect("finished check");
            match task.join() {
                Ok(Ok(tag)) => return record(settings, state, at, tag),
                _ => eprintln!("{}", message!(update_failed)),
            }
            return false;
        }
        if state
            .update
            .checked_at
            .is_some_and(|last| last <= at && at - last < u64::from(hours.get()) * 3600)
        {
            return false;
        }
        state.update.checked_at = Some(at);
        match thread::Builder::new().spawn(|| latest().map(|release| release.tag_name)) {
            Ok(task) => self.0 = Some(task),
            Err(_) => eprintln!("{}", message!(update_failed)),
        }
        true
    }
}

fn record(settings: &Settings, state: &mut State, at: u64, tag: String) -> bool {
    let watch = &mut state.update;
    if !newer(&tag) {
        watch.pending = None;
        return watch.available.take().is_some();
    }
    if watch.available.as_ref() == Some(&tag) {
        return false;
    }
    watch.available = Some(tag.clone());
    let event = Event {
        at,
        kind: "update_available".into(),
        release: Some(tag),
        ..Event::default()
    };
    if settings.telegram.is_some() || settings.smtp.is_some() {
        watch.pending = Some(event.clone());
    }
    state.history.push(event);
    true
}

#[cfg(test)]
#[path = "../tests/unit/update.rs"]
mod tests;
