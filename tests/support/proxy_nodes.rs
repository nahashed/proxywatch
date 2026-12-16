use super::*;

// The upstream redirects to a unique loopback origin, so direct fallback cannot pass.
fn upstream(binary: &str, protocol: &str, url: &str) -> Result<(Process, String)> {
    let addr = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let target = reqwest::Url::parse(url)?.port().unwrap();
    let mut auth = json!({"accounts":[{"user":"fixture-canary","pass":"secret-canary@a:b+c"}]});
    if protocol == "socks" {
        auth["auth"] = json!("password");
    }
    let config = json!({
        "log":{"loglevel":"none"},
        "inbounds":[{"protocol":protocol,"listen":"127.0.0.1","port":addr.port(),"settings":auth}],
        "outbounds":[{"protocol":"freedom","settings":{
            "redirect":format!("127.0.0.1:{target}"),
            "finalRules":[{"action":"allow","ip":["127.0.0.1/32"]},{"action":"block","ip":["0.0.0.0/0","::/0"]}]
        }}]
    });
    let mut child = Process(
        Command::new(binary)
            .args(["run", "-format", "json", "-config", "stdin:"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    serde_json::to_writer(child.0.stdin.take().unwrap(), &config)?;
    wait(|| TcpStream::connect(addr).is_ok())?;
    let scheme = if protocol == "socks" {
        "socks5"
    } else {
        "http"
    };
    Ok((
        child,
        format!("{scheme}://fixture-canary:secret-canary%40a%3Ab+c@{addr}#{protocol}"),
    ))
}

fn subscribe(listener: TcpListener, body: &str) -> Result<()> {
    listener.set_nonblocking(true)?;
    let mut connection = None;
    wait(|| {
        connection = listener.accept().ok();
        connection.is_some()
    })?;
    let mut stream = connection.unwrap().0;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(WAIT))?;
    for line in BufReader::new(&stream).lines() {
        if line?.is_empty() {
            break;
        }
    }
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    Ok(())
}

#[test]
fn authenticated_proxies_are_probed_fail_over_and_keep_credentials_private() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let root = tempfile::tempdir()?;
    let path = root.path();
    let guard = LAUNCH.lock().unwrap();
    let (origin_url, _origin) = marked_origin("direct")?;
    let (first, _a) = marked_origin("socks")?;
    let (second, _b) = marked_origin("http")?;
    let (mut socks, socks_link) = upstream(&binary, "socks", &first)?;
    let (mut http, http_link) = upstream(&binary, "http", &second)?;
    let wrong = |link: &str| format!("{}-wrong", link.replace("secret-canary", "bad-canary"));
    let source = TcpListener::bind("127.0.0.1:0")?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let config = json!({
        "subscription_url":format!("http://{}/private-canary",source.local_addr()?),
        "manual_links":[socks_link,wrong(&http_link)],
        "xray_binary":binary,"http_port":port,"socks_port":null,
        "interval_seconds":1,"reserve_interval_seconds":1,"failure_threshold":1,
        "check_url":origin_url,"control_url":origin_url,"timeout_seconds":2
    });
    fs::write(path.join("settings.json"), config.to_string())?;
    let log = path.join("monitor.log");
    let file = fs::File::create(&log)?;
    let mut monitor = Process(
        cli(path, "run")
            .stdout(file.try_clone()?)
            .stderr(file)
            .spawn()?,
    );
    subscribe(source, &format!("{http_link}\n{}", wrong(&socks_link)))?;
    let api = Client::builder()
        .no_proxy()
        .unix_socket(path.join("api.sock"))
        .timeout(WAIT)
        .build()?;
    let get = |endpoint: &str| -> Option<Value> {
        let body = api
            .get(format!("http://localhost/v1/{endpoint}"))
            .send()
            .ok()?
            .text()
            .ok()?;
        assert!(!body.contains("canary") && !body.contains("127.0.0.1:"));
        serde_json::from_str(&body).ok()
    };
    wait(|| {
        get("nodes").is_some_and(|data| {
            data["nodes"].as_array().is_some_and(|nodes| {
                nodes.len() == 4
                    && nodes.iter().all(|n| {
                        let wrong = n["name"].as_str().unwrap().ends_with("-wrong");
                        n["available"] == !wrong
                    })
            })
        })
    })?;
    drop(guard);
    let through = Client::builder()
        .no_proxy()
        .proxy(Proxy::all(format!("http://127.0.0.1:{port}"))?)
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(3))
        .build()?;
    let marker = || -> Option<String> {
        let reply = through.get(&origin_url).send().ok()?;
        Some(reply.headers().get("x-edge")?.to_str().ok()?.to_owned())
    };
    let active = get("status").unwrap()["active"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(matches!(active.as_str(), "socks" | "http"));
    wait(|| marker().as_deref() == Some(&active))?;
    let (old, reserve, new) = if active == "socks" {
        (&mut socks, &mut http, "http")
    } else {
        (&mut http, &mut socks, "socks")
    };
    old.0.kill()?;
    old.0.wait()?;
    wait(|| get("status").is_some_and(|s| s["active"] == new) && marker().as_deref() == Some(new))?;
    reserve.0.kill()?;
    reserve.0.wait()?;
    wait(|| get("status").is_some_and(|s| s["active"].is_null() && s["status"] == "outage"))?;
    assert!(marker().is_none());
    assert!(cli(path, "stop").output()?.status.success());
    wait(|| monitor.0.try_wait().is_ok_and(|exit| exit.is_some()))?;
    let output = fs::read_to_string(log)?;
    assert!(!output.contains("canary") && !output.contains("socks5://"));
    for link in [&socks_link, &http_link] {
        let address = link.split_once('@').unwrap().1.split_once('#').unwrap().0;
        assert!(!output.contains(address));
    }
    Ok(())
}
