use super::*;
use serde_json::json;
use std::{
    io::{BufRead, BufReader},
    net::TcpListener,
    os::unix::fs::{PermissionsExt, symlink},
    time::Instant,
};

const GEO: &str = "geoip.dat";
const SITE: &str = "geosite.dat";

fn settings(base: &str) -> Result<Settings> {
    Ok(serde_json::from_value(json!({
        "subscription_url":"https://example.invalid/sub",
        "geo_update":{"sources":[{"file":GEO, "url":format!("{base}/{GEO}"),"sha256_url":format!("{base}/{GEO}.sha256sum")}],"interval_hours":2}
    }))?)
}

#[test]
fn configuration_allows_only_the_two_geo_assets_and_safe_sources() -> Result<()> {
    let settings = settings("https://example.invalid")?;
    settings.validate()?;
    let mut config = settings.geo_update.unwrap();
    assert!(config.route == RefreshRoute::Proxy);
    for bad in [
        "",
        "settings.json",
        "/geoip.dat",
        "geoIP.dat",
        "../geoip.dat",
        "../settings.json",
        "geoip.dat\0",
    ] {
        config.sources[0].file = bad.into();
        assert!(config.validate().is_err());
    }
    config.sources[0].file = GEO.into();
    let good = config.sources[0].clone();
    for bad in [
        "file:///etc/passwd",
        "https://user:pass@example.invalid",
        "http://example.invalid",
        "https://example.invalid/#secret",
    ] {
        config.sources[0].url = bad.into();
        assert!(config.validate().is_err());
        config.sources[0] = good.clone();
        config.sources[0].sha256_url = bad.into();
        assert!(config.validate().is_err());
        config.sources[0] = good.clone();
    }
    config.sources.push(good);
    assert!(config.validate().is_err());
    config.sources[1].file = SITE.into();
    config.validate()?;
    config.sources.clear();
    assert!(config.validate().is_err());
    Ok(())
}

#[test]
fn checksum_is_unambiguous_and_bound_to_the_asset() -> Result<()> {
    let sum = hash(&b"abc"[..], std::io::sink())?;
    assert_eq!(
        sum,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    for suffix in ["", "  geoip.dat", " *geoip.dat", "  ./geoip.dat\n"] {
        assert_eq!(
            checksum(&format!("{}{suffix}", sum.to_uppercase()), GEO)?,
            sum
        );
    }
    let manifest = format!("{sum}  {GEO}\n{}  {SITE}", "1".repeat(64));
    assert_eq!(checksum(&manifest, GEO)?, sum);
    for bad in [
        "".into(),
        "0".repeat(63),
        "g".repeat(64),
        format!("{sum}  ../{GEO}"),
        format!("{sum}  {SITE}"),
        format!("{manifest}\n{manifest}"),
    ] {
        assert!(checksum(&bad, GEO).is_err());
    }
    Ok(())
}

// A small HTTP server doubles as an authenticated HTTP proxy in the strict route test.
fn serve(bodies: Vec<Vec<u8>>, proxy: bool) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
    let server = TcpListener::bind("127.0.0.1:0")?;
    let address = server.local_addr()?;
    server.set_nonblocking(true)?;
    Ok((
        address,
        thread::spawn(move || {
            for body in bodies {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut stream = loop {
                    match server.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(error) => return Err(error.into()),
                    }
                };
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                reader.read_line(&mut line)?;
                assert_eq!(line.starts_with("GET http://"), proxy);
                let mut auth = false;
                for line in reader.lines() {
                    let line = line?;
                    if line.is_empty() {
                        break;
                    }
                    auth |= line
                        .to_ascii_lowercase()
                        .starts_with("proxy-authorization: basic ");
                }
                assert_eq!(auth, proxy);
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )?;
                stream.write_all(&body)?;
            }
            Ok(())
        }),
    ))
}

fn endpoint(addr: SocketAddr) -> Endpoint {
    (
        addr,
        ProxyAuth {
            username: "fixture".into(),
            password: "private-canary".into(),
        },
    )
}

fn sum(data: &[u8], name: &str) -> Result<Vec<u8>> {
    Ok(format!("{}  {name}\n", hash(data, std::io::sink())?).into_bytes())
}

#[test]
fn proxy_never_falls_back_and_auto_may_retry_directly() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let data = b"geo data".to_vec();
    let (origin, direct) = serve(vec![sum(&data, GEO)?, data.clone()], false)?;
    let mut config = settings(&format!("http://{origin}"))?.geo_update.unwrap();
    let (address, proxy) = serve(vec![sum(&data, GEO)?, data.clone()], true)?;
    let mut pending = false;
    Job::start(dir.path(), &config, Some(endpoint(address)))?.finish(dir.path(), &mut pending)?;
    proxy.join().unwrap()?;
    assert!(pending);
    assert_eq!(fs::read(dir.path().join(GEO))?, data);
    fs::remove_file(dir.path().join(GEO))?;
    pending = false;
    assert!(
        Job::start(dir.path(), &config, Some(endpoint(address)))?
            .finish(dir.path(), &mut pending)
            .is_err()
    );
    assert!(!pending && !dir.path().join(GEO).exists());
    config.route = RefreshRoute::Auto;
    Job::start(dir.path(), &config, Some(endpoint(address)))?.finish(dir.path(), &mut pending)?;
    direct.join().unwrap()?;
    assert!(pending);
    Ok(())
}

#[test]
fn failure_of_second_checksum_keeps_both_previous_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for file in [GEO, SITE] {
        fs::write(dir.path().join(file), b"old")?;
    }
    let (addr, worker) = serve(
        vec![
            sum(b"new", GEO)?,
            b"new".to_vec(),
            sum(b"new", SITE)?,
            b"bad".to_vec(),
        ],
        false,
    )?;
    let mut config = settings(&format!("http://{addr}"))?.geo_update.unwrap();
    config.route = RefreshRoute::Direct;
    config.sources.push(Source {
        file: SITE.into(),
        url: format!("http://{addr}/{SITE}"),
        sha256_url: format!("http://{addr}/sum"),
    });
    let mut pending = false;
    assert!(
        Job::start(dir.path(), &config, None)?
            .finish(dir.path(), &mut pending)
            .is_err()
    );
    worker.join().unwrap()?;
    assert!(!pending);
    for file in [GEO, SITE] {
        assert_eq!(fs::read(dir.path().join(file))?, b"old");
    }
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    Ok(())
}

#[test]
fn publication_rechecks_links_and_directory_identity() -> Result<()> {
    let base = tempfile::tempdir()?;
    let dir = base.path().join("assets");
    fs::create_dir(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let other = base.path().join("settings.json");
    fs::write(&other, b"keep")?;
    let (addr, worker) = serve(vec![sum(b"new", GEO)?, b"new".to_vec()], false)?;
    let mut config = settings(&format!("http://{addr}"))?.geo_update.unwrap();
    config.route = RefreshRoute::Direct;
    symlink(&dir, base.path().join("link"))?;
    for name in ["link", "link/", "link/.", "link/../assets"] {
        assert!(Job::start(&base.path().join(name), &config, None).is_err());
    }
    let path = dir.join(GEO);
    symlink(&other, &path)?;
    assert!(Job::start(&dir, &config, None).is_err());
    fs::remove_file(&path)?;
    fs::hard_link(&other, &path)?;
    assert!(Job::start(&dir, &config, None).is_err());
    fs::remove_file(&path)?;
    let job = Job::start(&dir, &config, None)?;
    worker.join().unwrap()?;
    fs::rename(&dir, base.path().join("moved"))?;
    fs::create_dir(&dir)?;
    symlink(&other, &path)?;
    let mut pending = false;
    assert!(job.finish(&dir, &mut pending).is_err());
    assert!(path.is_symlink() && !pending);
    assert_eq!(fs::read(&other)?, b"keep");
    Ok(())
}

#[test]
fn checks_are_opt_in_and_unchanged_files_keep_their_inode_and_interval() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(dir.path().to_owned()))?;
    let mut state = State::default();
    let mut checker = Checker::new(&paths, &Settings::default(), &mut state)?;
    assert!(!checker.poll(&Settings::default(), &mut state, 1, None, None));
    assert!(state.geo_update.is_none() && !dir.path().join("geo").exists());
    let (addr, worker) = serve(vec![sum(b"old", GEO)?], false)?;
    let mut settings = settings(&format!("http://{addr}"))?;
    settings.routing.block.push("geoip:zz".into());
    assert!(check_bootstrap(&paths, &settings).is_err());
    settings.routing.block.clear();
    let mut checker = Checker::new(&paths, &settings, &mut state)?;
    assert!(!checker.poll(&settings, &mut state, 1, None, None));
    assert!(!dir.path().join("geo").exists());
    let assets = dir.path().join("geo");
    fs::create_dir(&assets)?;
    fs::set_permissions(&assets, fs::Permissions::from_mode(0o700))?;
    let file = assets.join(GEO);
    fs::write(&file, b"old")?;
    let inode = fs::metadata(&file)?.ino();
    settings.geo_update.as_mut().unwrap().route = RefreshRoute::Direct;
    let mut checker = Checker::new(&paths, &settings, &mut state)?;
    assert!(!checker.poll(&settings, &mut state, 100, None, None));
    worker.join().unwrap()?;
    let end = Instant::now() + Duration::from_secs(5);
    while !checker.poll(&settings, &mut state, 101, None, None) {
        ensure!(Instant::now() < end);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fs::metadata(&file)?.ino(), inode);
    let watch = state.geo_update.as_ref().unwrap();
    assert_eq!(watch.success, Some(true));
    assert!(!watch.restart_required);
    let mut checker = Checker::new(&paths, &settings, &mut state)?;
    assert!(!checker.poll(&settings, &mut state, 7300, None, None));
    assert!(checker.job.is_none());
    Ok(())
}

#[test]
fn category_index_accepts_both_assets_and_skips_payloads() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().to_str();
    assert!(categories(root).is_empty());
    let mut list = b"\x0a\x84\x01\x0a\x02ZZ\x12\x7e".to_vec();
    list.extend([0u8; 126]);
    // The second entry has a field before its code. The third is a duplicate.
    list.extend(b"\x0a\x08\x12\x00\x0a\x04A!CN\x0a\x04\x0a\x02zz");
    fs::write(dir.path().join(SITE), list)?;
    fs::write(dir.path().join(GEO), b"\x0a\x04\x0a\x02DE")?;
    assert_eq!(
        categories(root),
        Categories::from([
            "geosite:zz".into(),
            "geosite:a!cn".into(),
            "geoip:de".into()
        ])
    );
    Ok(())
}

#[test]
fn broken_categories_do_not_leak_into_the_menu_or_hide_the_other_asset() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join(GEO), b"\x0a\x04\x0a\x02DE")?;
    for bad in [
        b"\x0a\x04\x0a\x02A\x1b".as_slice(),
        b"\x0a\x04\x0a\x02!A",
        b"\x0a\x04\x0a\x02ZZ\x0a\xff\xff\xff\xff\xff",
        b"\x0a\x04\x0a\x02ZZ\x0a\x02\x0a\x06",
        b"\x0a\x7f\x0a\x02ZZ",
    ] {
        fs::write(dir.path().join(SITE), bad)?;
        assert_eq!(
            categories(dir.path().to_str()),
            Categories::from(["geoip:de".into()])
        );
    }
    Ok(())
}
