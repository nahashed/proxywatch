//! Optional geo data updates. The worker handles network and bulk disk I/O.
//! Only the monitor thread can publish files, between Xray lifecycle changes.
use crate::{
    engine::authenticated_proxy,
    runtime_text::message,
    single::Single,
    storage::{Paths, ProxyAuth, RefreshRoute, Settings, State},
    subscription::Node,
};
use anyhow::{Context, Result, ensure};
use nix::{
    fcntl::{AtFlags, OFlag, openat, renameat},
    libc,
    sys::stat::{Mode, fstatat},
};
use reqwest::{Url, blocking::Client, redirect::Policy};
use ring::digest::{self, SHA256};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Seek, Write},
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::Duration,
};
use tempfile::NamedTempFile;

mod categories;
pub(crate) use categories::{Categories, GeoFile, categories};

const MAX_FILE: u64 = 256 * 1024 * 1024;
const MAX_SUM: u64 = 64 * 1024;
type Endpoint = (SocketAddr, ProxyAuth);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    sources: Vec<Source>,
    interval_hours: NonZeroU32,
    #[serde(default = "proxy")]
    route: RefreshRoute,
}

fn proxy() -> RefreshRoute {
    RefreshRoute::Proxy
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    file: String,
    url: String,
    sha256_url: String,
}

fn safe_url(url: &Url) -> bool {
    let local = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    url.has_host()
        && url.port() != Some(0)
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https" || url.scheme() == "http" && local)
}

impl Config {
    pub fn supplies(&self, name: &str) -> bool {
        self.sources.iter().any(|source| source.file == name)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=2).contains(&self.sources.len()),
            message!(invalid_geo_update)
        );
        for (i, source) in self.sources.iter().enumerate() {
            ensure!(
                matches!(source.file.as_str(), "geoip.dat" | "geosite.dat")
                    && !self.sources[..i].iter().any(|s| s.file == source.file)
                    && [&source.url, &source.sha256_url].iter().all(|raw| {
                        raw.len() <= 4096
                            && !raw.chars().any(|c| c.is_control() || c.is_whitespace())
                            && Url::parse(raw).is_ok_and(|url| safe_url(&url))
                    }),
                message!(invalid_geo_update)
            );
        }
        Ok(())
    }
}

pub fn directory(paths: &Paths, settings: &Settings) -> Result<Option<String>> {
    if settings.geo_update.is_none() || settings.geo_dir.is_some() {
        return Ok(settings.geo_dir.clone());
    }
    let path = paths.directory().canonicalize()?.join("geo");
    Ok(Some(
        path.to_str().context(message!(invalid_geo_dir))?.to_owned(),
    ))
}

// A proxy-only download needs a working Xray first. Do not let a new
// geo rule prevent the process required to fetch its data from starting.
pub fn check_bootstrap(paths: &Paths, settings: &Settings) -> Result<()> {
    let Some(config) = &settings.geo_update else {
        return Ok(());
    };
    let path = PathBuf::from(directory(paths, settings)?.context(message!(invalid_geo_dir))?);
    let dir = match fs::symlink_metadata(&path) {
        Ok(_) => Some(open_directory(&path).context(message!(geo_directory))?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => anyhow::bail!(message!(geo_directory)),
    };
    let routing = &settings.routing;
    let rules = routing
        .block
        .iter()
        .chain(&routing.proxy)
        .chain(&routing.direct)
        .chain(
            settings
                .services
                .iter()
                .flat_map(|service| &service.domains),
        );
    for source in &config.sources {
        let present = match &dir {
            Some(dir) => current(dir, &source.file)
                .context(message!(geo_directory))?
                .is_some(),
            None => false,
        };
        if !present && config.route == RefreshRoute::Proxy {
            let prefix = if source.file == "geoip.dat" {
                "geoip:"
            } else {
                "geosite:"
            };
            ensure!(
                !rules.clone().any(|rule| rule.starts_with(prefix)),
                message!(geo_bootstrap)
            );
        }
    }
    Ok(())
}

fn client(endpoint: Option<&Endpoint>) -> Result<Client> {
    let mut builder = Client::builder()
        .no_proxy()
        .referer(false)
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(300))
        .user_agent(concat!("Proxywatch/", env!("CARGO_PKG_VERSION")))
        .redirect(Policy::custom(|attempt| {
            let url = attempt.url();
            if attempt.previous().len() <= 5
                && safe_url(url)
                && (url.scheme() == "https"
                    || attempt
                        .previous()
                        .iter()
                        .all(|prior| prior.scheme() == "http"))
            {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }));
    if let Some((address, auth)) = endpoint {
        builder = builder.proxy(authenticated_proxy(
            &format!("http://{address}"),
            Some(auth),
        )?);
    }
    Ok(builder.build()?)
}

fn checksum(text: &str, name: &str) -> Result<String> {
    // Accept a bare digest or a sha256sum manifest. A manifest name never
    // becomes a filesystem path. Multiple matches are ambiguous.
    let text = text.trim();
    let mut found = None;
    for line in text.lines() {
        let mut words = line.split_ascii_whitespace();
        let Some(hash) = words.next() else { continue };
        if let Some(file) = words.next() {
            let file = file.strip_prefix('*').unwrap_or(file);
            if file.strip_prefix("./").unwrap_or(file) != name || words.next().is_some() {
                continue;
            }
        } else if line != text {
            continue;
        }
        ensure!(found.is_none() && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
        found = Some(hash.to_ascii_lowercase());
    }
    found.context(message!(geo_update_failed))
}

fn hash(mut reader: impl Read, mut writer: impl Write) -> Result<String> {
    let mut ctx = digest::Context::new(&SHA256);
    let mut buf = [0; 32 * 1024];
    let mut size = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        ensure!(size <= MAX_FILE);
        writer.write_all(&buf[..n])?;
        ctx.update(&buf[..n]);
    }
    ensure!(size > 0);
    Ok(ctx
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

struct Download {
    source: Source,
    output: File,
    previous: Option<File>,
}

impl Download {
    fn fetch(&mut self, client: &Client) -> Result<bool> {
        let response = client
            .get(&self.source.sha256_url)
            .timeout(Duration::from_secs(30))
            .send()?;
        ensure!(response.status() == 200);
        let mut text = String::new();
        response.take(MAX_SUM + 1).read_to_string(&mut text)?;
        ensure!(text.len() <= MAX_SUM as usize);
        let expected = checksum(&text, &self.source.file)?;
        if let Some(file) = &mut self.previous {
            file.rewind()?;
            if hash(file, std::io::sink()).is_ok_and(|actual| actual == expected) {
                return Ok(false);
            }
        }
        let response = client.get(&self.source.url).send()?;
        ensure!(
            response.status() == 200
                && response
                    .content_length()
                    .is_none_or(|size| size <= MAX_FILE)
        );
        self.output.set_len(0)?;
        self.output.rewind()?;
        ensure!(hash(response, &mut self.output)? == expected);
        self.output.sync_all()?;
        Ok(true)
    }
}

fn download(
    mut files: Vec<Download>,
    route: RefreshRoute,
    endpoint: Option<Endpoint>,
) -> Result<Vec<bool>> {
    ensure!(route != RefreshRoute::Proxy || endpoint.is_some());
    let endpoint = endpoint.filter(|_| route != RefreshRoute::Direct);
    let first = client(endpoint.as_ref())?;
    let fallback = route == RefreshRoute::Auto && endpoint.is_some();
    files
        .iter_mut()
        .map(|file| match file.fetch(&first) {
            Err(_) if fallback => file.fetch(&client(None)?),
            result => result,
        })
        .collect()
}

fn open_directory(path: &Path) -> Result<File> {
    // A trailing slash or "/." would make O_NOFOLLOW follow a final symlink.
    let path: PathBuf = path.components().collect();
    ensure!(
        path.file_name().is_some()
            && !path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
    );
    let dir = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let meta = dir.metadata()?;
    // SAFETY: geteuid has no preconditions.
    ensure!(meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0);
    Ok(dir)
}

fn current(dir: &File, name: &str) -> Result<Option<File>> {
    ensure!(matches!(name, "geoip.dat" | "geosite.dat"));
    let flags = OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let file = match openat(dir, name, flags, Mode::empty()) {
        Err(nix::errno::Errno::ENOENT) => return Ok(None),
        result => File::from(result?),
    };
    let meta = file.metadata()?;
    ensure!(meta.is_file() && meta.nlink() == 1 && meta.uid() == dir.metadata()?.uid());
    Ok(Some(file))
}

fn identity(file: &File) -> std::io::Result<(u64, u64)> {
    let m = file.metadata()?;
    Ok((m.dev(), m.ino()))
}

struct Pending {
    name: String,
    temp: NamedTempFile,
    previous: Option<(u64, u64)>,
}

struct Job {
    directory: File,
    files: Vec<Pending>,
    worker: JoinHandle<Result<Vec<bool>>>,
}

impl Job {
    fn start(path: &Path, config: &Config, endpoint: Option<Endpoint>) -> Result<Self> {
        config.validate()?;
        if !path.try_exists()? {
            fs::DirBuilder::new().mode(0o700).create(path)?;
        }
        let directory = open_directory(path)?;
        let mut files = Vec::new();
        let mut downloads = Vec::new();
        for source in &config.sources {
            let previous = current(&directory, &source.file)?;
            let temp = NamedTempFile::new_in(path)?;
            let output = temp.as_file().try_clone()?;
            files.push(Pending {
                previous: previous.as_ref().map(identity).transpose()?,
                name: source.file.clone(),
                temp,
            });
            downloads.push(Download {
                source: source.clone(),
                output,
                previous,
            });
        }
        let route = config.route;
        let worker = thread::Builder::new()
            .name("proxywatch-geo".into())
            .spawn(move || download(downloads, route, endpoint))?;
        Ok(Self {
            directory,
            files,
            worker,
        })
    }

    fn finish(self, path: &Path, restart: &mut bool) -> Result<()> {
        let changed = self
            .worker
            .join()
            .map_err(|_| anyhow::anyhow!(message!(geo_update_failed)))??;
        // Validate every source before publishing any of them. Anchor both
        // names to the directory opened before the download, even across renames.
        let dir = &self.directory;
        ensure!(identity(dir)? == identity(&open_directory(path)?)?);
        for file in &self.files {
            ensure!(
                current(dir, &file.name)?
                    .as_ref()
                    .map(identity)
                    .transpose()?
                    == file.previous
            );
            let temp = file.temp.path().file_name().unwrap();
            let meta = fstatat(dir, temp, AtFlags::AT_SYMLINK_NOFOLLOW)?;
            ensure!(
                meta.st_nlink == 1
                    && meta.st_mode & libc::S_IFMT == libc::S_IFREG
                    && meta.st_ino == file.temp.as_file().metadata()?.ino()
            );
        }
        for (file, changed) in self.files.iter().zip(changed) {
            if changed {
                renameat(
                    dir,
                    file.temp.path().file_name().unwrap(),
                    dir,
                    file.name.as_str(),
                )?;
                *restart = true;
            }
        }
        dir.sync_all()?;
        Ok(())
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Watch {
    source_key: Vec<u8>,
    pub checked_at: Option<u64>,
    pub success: Option<bool>,
    pub restart_required: bool,
}

#[derive(Default)]
pub struct Checker {
    path: PathBuf,
    job: Option<Job>,
    running: Option<u32>,
}

impl Checker {
    pub fn new(paths: &Paths, settings: &Settings, state: &mut State) -> Result<Self> {
        let Some(config) = &settings.geo_update else {
            state.geo_update = None;
            return Ok(Self::default());
        };
        check_bootstrap(paths, settings)?;
        let path = PathBuf::from(directory(paths, settings)?.context(message!(invalid_geo_dir))?);
        let key = digest::digest(&SHA256, &serde_json::to_vec(&(config, &path))?)
            .as_ref()
            .to_vec();
        let watch = state.geo_update.get_or_insert_with(Watch::default);
        if watch.source_key != key {
            *watch = Watch {
                source_key: key,
                ..Default::default()
            };
        }
        Ok(Self {
            path,
            ..Default::default()
        })
    }

    pub fn poll(
        &mut self,
        settings: &Settings,
        state: &mut State,
        at: u64,
        process: Option<&Single>,
        node: Option<&Node>,
    ) -> bool {
        let (Some(config), Some(watch)) = (&settings.geo_update, &mut state.geo_update) else {
            return false;
        };
        let pid = process.map(Single::pid);
        let applied = watch.restart_required && pid.is_some() && pid != self.running;
        self.running = pid;
        if applied {
            watch.restart_required = false;
        }
        if let Some(job) = &self.job {
            if !job.worker.is_finished() {
                return applied;
            }
            let job = self.job.take().unwrap();
            let success = job.finish(&self.path, &mut watch.restart_required).is_ok();
            watch.checked_at = Some(at);
            watch.success = Some(success);
            if !success {
                eprintln!("{}", message!(geo_update_failed));
            }
            return true;
        }
        if watch.checked_at.is_some_and(|last| {
            last <= at && at - last < u64::from(config.interval_hours.get()) * 3600
        }) {
            return applied;
        }
        let endpoint = process.zip(node).and_then(|(p, n)| p.probe_endpoint(n));
        if config.route == RefreshRoute::Proxy && endpoint.is_none() {
            return applied;
        }
        match Job::start(&self.path, config, endpoint) {
            Ok(job) => {
                self.job = Some(job);
                applied
            }
            Err(_) => {
                watch.checked_at = Some(at);
                watch.success = Some(false);
                eprintln!("{}", message!(geo_update_failed));
                true
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/geo.rs"]
mod tests;
