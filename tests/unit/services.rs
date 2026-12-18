use super::*;

fn service() -> Service {
    Service {
        name: "Example".into(),
        check_url: "https://example.invalid/private-canary".into(),
        domains: vec!["domain:example.invalid".into()],
        interval_seconds: 42,
        own_route: true,
        fixed_node: None,
        node_filter: Default::default(),
        allow_direct: false,
        allow_direct_bypass: false,
        volume_check: None,
        listen: None,
    }
}

fn inventory() -> Vec<Node> {
    ["A", "B", "C"]
        .map(|name| Node {
            name: name.into(),
            outbound: serde_json::Value::Null,
        })
        .to_vec()
}

fn finish(mut scan: Scan, nodes: &[Node], latency: [Option<u64>; 3]) -> ServiceState {
    while let Some(target) = scan.take() {
        let Target::Node(i) = target else {
            panic!("unexpected direct probe")
        };
        scan.complete(target, latency[i].map(Duration::from_millis));
    }
    assert!(scan.finished());
    scan.result(nodes, true, 100)
}

#[test]
fn only_consecutive_failures_trigger_reserve_and_direct_checks() {
    let settings = Settings {
        interval_seconds: 2,
        failure_threshold: 3,
        ..Default::default()
    };
    let nodes = inventory();
    let service = Service {
        allow_direct: true,
        ..service()
    };
    let previous = ServiceState {
        preferred: Some("A".into()),
        active: Some("A".into()),
        available: true,
        ..Default::default()
    };
    let poll = |slot: &mut Schedule| {
        slot.poll(&service, Some(&previous), &nodes, &settings, || {
            Scan::new(
                &service,
                Some(&previous),
                &nodes,
                &settings,
                Some(&nodes[0]),
                true,
            )
        })
    };
    let mut slot = Schedule::new(Instant::now());
    slot.reapply = false;
    for (result, streak) in [(None, 1), (Some(Duration::ZERO), 0), (None, 1), (None, 2)] {
        assert!(poll(&mut slot).is_none());
        let scan = slot.scan.as_mut().unwrap();
        assert_eq!(scan.take(), Some(Target::Node(0)));
        scan.complete(Target::Node(0), result);
        assert!(scan.take().is_none());
        let before = Instant::now();
        let completed = poll(&mut slot);
        let delay = if let Some(scan) = completed {
            assert_eq!(streak, 0);
            let status = scan.result(&nodes, true, 100);
            assert!(change(&service, Some(&previous), &status).is_none());
            service.interval_seconds
        } else {
            assert_ne!(streak, 0);
            settings.interval_seconds
        };
        assert_eq!(slot.failures, streak);
        assert!(slot.scan.is_none());
        let due = slot.at - Duration::from_secs(delay);
        assert!((before..=Instant::now()).contains(&due));
    }
    assert!(poll(&mut slot).is_none());
    let scan = slot.scan.as_mut().unwrap();
    for i in 0..3 {
        assert_eq!(scan.take(), Some(Target::Node(i)));
        scan.complete(Target::Node(i), None);
    }
    assert_eq!(scan.take(), Some(Target::Direct));
    scan.complete(Target::Direct, Some(Duration::ZERO));
    let direct = poll(&mut slot).unwrap().result(&nodes, true, 101);
    assert!(
        change(&service, Some(&previous), &direct)
            .unwrap()
            .service_direct
    );
    assert_eq!(slot.failures, 0);
}

#[test]
fn recovering_preferred_node_or_losing_the_engine_skips_the_retry_delay() {
    let settings = Settings::default();
    let nodes = inventory();
    let service = service();
    let previous = ServiceState {
        preferred: Some("A".into()),
        active: Some("B".into()),
        available: true,
        ..Default::default()
    };
    let poll = |slot: &mut Schedule, shared| {
        slot.poll(&service, Some(&previous), &nodes, &settings, || {
            Scan::new(
                &service,
                Some(&previous),
                &nodes,
                &settings,
                Some(&nodes[0]),
                shared,
            )
        })
    };
    let mut slot = Schedule::new(Instant::now());
    slot.reapply = false;
    assert!(poll(&mut slot, true).is_none());
    let scan = slot.scan.as_mut().unwrap();
    assert_eq!(scan.take(), Some(Target::Node(0)));
    assert_eq!(scan.take(), Some(Target::Node(1)));
    scan.complete(Target::Node(1), None);
    scan.complete(Target::Node(0), Some(Duration::ZERO));
    let recovered = poll(&mut slot, true).unwrap().result(&nodes, true, 100);
    assert_eq!(recovered.active, previous.preferred);
    assert_eq!(slot.failures, 0);
    assert!(
        !poll(&mut slot, false)
            .unwrap()
            .result(&nodes, true, 101)
            .available
    );
}

#[test]
fn service_priority_is_independent_of_main_and_returns_after_failover() {
    let settings = Settings::default();
    let nodes = inventory();
    let service = service();
    let start = |previous, main: usize| {
        Scan::new(
            &service,
            previous,
            &nodes,
            &settings,
            Some(&nodes[main]),
            true,
        )
    };
    let first = finish(start(None, 0), &nodes, [Some(40), Some(5), Some(5)]);
    assert_eq!(first.active.as_deref(), Some("B"));
    assert_eq!(first.preferred, first.active);
    assert!(change(&service, None, &first).is_none());
    let next = finish(start(Some(&first), 2), &nodes, [Some(12), None, Some(25)]);
    assert_eq!(next.active.as_deref(), Some("A"));
    assert_eq!(next.preferred, first.preferred);
    let event = change(&service, Some(&first), &next).unwrap();
    assert_eq!(event.kind, "service_route");
    assert_eq!(event.service.as_deref(), Some("Example"));
    assert_eq!(event.from, first.active);
    assert_eq!(event.to, next.active);
    assert!(
        !serde_json::to_string(&event)
            .unwrap()
            .contains("private-canary")
    );
    let mut restored = start(Some(&next), 0);
    let preferred = restored.take().unwrap();
    let reserve = restored.take().unwrap();
    assert_eq!(preferred, Target::Node(1));
    assert_eq!(reserve, Target::Node(0));
    restored.complete(reserve, Some(Duration::from_millis(2)));
    assert!(!restored.finished());
    restored.complete(preferred, Some(Duration::from_millis(80)));
    assert!(restored.finished());
    assert_eq!(restored.result(&nodes, true, 120).active, first.active);
}

#[test]
fn direct_requires_explicit_permission_and_failure_of_every_allowed_node() {
    let settings = Settings {
        excluded_nodes: vec!["B".into()],
        ..Default::default()
    };
    let mut service = service();
    let nodes = inventory();
    let start =
        |service: &Service| Scan::new(service, None, &nodes, &settings, Some(&nodes[0]), true);
    let failed = finish(start(&service), &nodes, [None, Some(2), None]);
    assert!(!failed.available && !failed.direct);
    service.allow_direct = true;
    let proxy = finish(start(&service), &nodes, [Some(1), None, None]);
    assert!(!proxy.direct && proxy.available);
    let mut scan = start(&service);
    let first = scan.take().unwrap();
    let second = scan.take().unwrap();
    assert_eq!((first, second), (Target::Node(0), Target::Node(2)));
    scan.complete(first, None);
    assert!(scan.take().is_none());
    scan.complete(second, None);
    assert_eq!(scan.take(), Some(Target::Direct));
    scan.complete(Target::Direct, Some(Duration::from_millis(1)));
    assert!(scan.finished());
    let direct = scan.result(&nodes, true, 101);
    assert!(direct.direct && direct.available && direct.active.is_none());
    let switched = change(&service, Some(&proxy), &direct).unwrap();
    assert!(switched.service_direct && !switched.service_was_direct);
    let outage = change(&service, Some(&direct), &failed).unwrap();
    assert!(outage.service_was_direct && !outage.service_direct);
    assert!(change(&service, Some(&failed), &failed).is_none());
    assert!(change(&service, Some(&failed), &proxy).is_some());
}

#[test]
fn outage_checks_only_explicitly_allowed_services() {
    let nodes = inventory();
    let settings = Settings::default();
    let old = ServiceState {
        preferred: Some("A".into()),
        ..Default::default()
    };
    let mut svc = service();
    let begin = |s: &Service| Scan::outage(s, Some(&old), &nodes, &settings);
    assert!(begin(&svc).finished());
    svc.allow_direct = true;
    let mut scan = begin(&svc);
    assert_eq!(scan.take(), Some(Target::Direct));
    scan.complete(Target::Direct, None);
    let failed = scan.result(&nodes, true, 1);
    assert!(failed.direct && !failed.available);
    assert_eq!(failed.preferred, old.preferred);
    let state = State {
        main_direct: true,
        ..Default::default()
    };
    assert_eq!(
        scan.reason(&failed, &state, false),
        ServiceReason::DirectCheckFailed
    );
    svc.fixed_node = Some("A".into());
    assert_eq!(begin(&svc).take(), Some(Target::Direct));
    svc.fixed_node = None;
    svc.node_filter.include = vec!["missing".into()];
    assert!(begin(&svc).finished());
}

#[test]
fn route_loss_missing_engine_and_revoked_nodes_fail_closed() {
    let nodes = inventory();
    let settings = Settings {
        fixed_node: Some("C".into()),
        ..bypass_settings()
    };
    let mut service = service();
    service.allow_direct_bypass = true;
    service.allow_direct = true;
    let old = ServiceState {
        preferred: Some("B".into()),
        active: Some("B".into()),
        available: true,
        ..Default::default()
    };
    for (main, shared) in [
        (None, true),
        (Some(&nodes[2]), false),
        (Some(&nodes[1]), true),
    ] {
        let mut scan = Scan::new(&service, Some(&old), &nodes, &settings, main, shared);
        assert!(scan.take().is_none() && scan.finished());
        let state = scan.result(&nodes, true, 1);
        assert!(!state.direct && !state.available);
        assert!(state.active.is_none() && state.preferred.is_none());
    }
    let scan = Scan::new(
        &service,
        Some(&old),
        &nodes,
        &settings,
        Some(&nodes[2]),
        true,
    );
    let fixed = finish(scan, &nodes, [Some(1), Some(2), Some(3)]);
    assert_eq!(fixed.active.as_deref(), Some("C"));
    assert_eq!(fixed.preferred, fixed.active);
}

#[test]
fn diagnostics_only_use_the_active_session_without_service_override() {
    let mut service = service();
    service.allow_direct_bypass = true;
    service.own_route = false;
    let nodes = inventory();
    let mut scan = Scan::new(
        &service,
        None,
        &nodes,
        &bypass_settings(),
        Some(&nodes[1]),
        false,
    );
    assert_eq!(scan.take(), Some(Target::Node(1)));
    scan.complete(Target::Node(1), None);
    assert!(scan.finished());
    assert!(scan.take().is_none());
    assert!(!scan.result(&nodes, false, 10).available);
}

#[test]
fn resets_recheck_now_discard_late_completions_and_keep_configured_service_priority() -> Result<()>
{
    let stop = AtomicBool::new(false);
    let mut settings = Settings {
        services: vec![service()],
        ..Default::default()
    };
    let mut state = State::default();
    let nodes = inventory();
    let mut watch = Services::default();
    state.services.insert(
        "Example".into(),
        ServiceState {
            preferred: Some("B".into()),
            active: Some("A".into()),
            available: true,
            ..Default::default()
        },
    );
    let before = Instant::now();
    let events = watch.check(&mut state, &settings, None, &nodes, None, &stop, true)?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].from.as_deref(), Some("A"));
    assert!(events[0].to.is_none());
    assert_eq!(state.services["Example"].preferred.as_deref(), Some("B"));
    let next = watch.next().unwrap();
    assert!(next >= before + Duration::from_secs(42));
    assert!(
        watch
            .check(&mut state, &settings, None, &nodes, None, &stop, false)?
            .is_empty()
    );
    assert_eq!(watch.next(), Some(next));
    let (send, result) = mpsc::sync_channel(1);
    send.send(Some(Duration::ZERO))?;
    watch.tasks.push(Task {
        service: Some(0),
        target: Target::Node(0),
        result,
    });
    settings.services.clear();
    watch.check(&mut state, &settings, None, &[], None, &stop, true)?;
    assert!(watch.tasks.is_empty() && state.services.is_empty() && watch.next().is_none());
    Ok(())
}

#[test]
fn completed_background_request_wakes_monitor_without_polling() -> Result<()> {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let origin = TcpListener::bind(("127.0.0.1", 0))?;
    let url = format!("http://{}/check", origin.local_addr()?);
    let (wake, sleep) = mpsc::sync_channel(1);
    let mut watch = Services::with_wake(wake.clone());
    let timeout = Duration::from_secs(3);
    let client = Client::builder().no_proxy().build()?;
    watch.tasks.push(Task::spawn(
        0,
        Target::Direct,
        Some(client),
        &Service {
            check_url: url,
            ..service()
        },
        timeout,
        Some(wake),
    )?);
    assert!(watch.next().is_none());
    let (mut connection, _) = origin.accept()?;
    connection.set_read_timeout(Some(timeout))?;
    let mut request = [0; 1024];
    assert!(connection.read(&mut request)? > 0);
    connection.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")?;
    sleep.recv_timeout(timeout)?;
    assert!(watch.tasks[0].result.try_recv()?.is_some());
    Ok(())
}

#[test]
fn pinned_service_only_uses_its_pin_or_an_explicit_direct_fallback() {
    let settings = bypass_settings();
    let nodes = inventory();
    let mut pinned = service();
    pinned.allow_direct_bypass = true;
    pinned.fixed_node = Some("B".into());
    let scan = || Scan::new(&pinned, None, &nodes, &settings, Some(&nodes[0]), true);
    let healthy = finish(scan(), &nodes, [Some(1), Some(80), Some(5)]);
    assert_eq!(healthy.active.as_deref(), Some("B"));
    let offline = finish(scan(), &nodes, [Some(1), None, Some(5)]);
    assert!(!offline.available && !offline.direct);
    pinned.allow_direct = true;
    let mut scan = Scan::new(&pinned, None, &nodes, &settings, Some(&nodes[0]), true);
    assert_eq!(scan.take(), Some(Target::Node(1)));
    scan.complete(Target::Node(1), None);
    assert_eq!(scan.take(), Some(Target::Direct));
    scan.complete(Target::Direct, Some(Duration::from_millis(1)));
    let result = scan.result(&nodes, true, 100);
    assert!(result.direct && result.available && result.active.is_none());
    assert_eq!(result.preferred.as_deref(), Some("B"));
    pinned.fixed_node = Some("missing".into());
    let mut missing = Scan::new(&pinned, None, &nodes, &settings, Some(&nodes[0]), true);
    assert_eq!(missing.take(), Some(Target::Direct));
    missing.complete(Target::Direct, None);
    assert!(missing.finished() && missing.best.is_none());
}

fn bypass_settings() -> Settings {
    serde_json::from_value(serde_json::json!({
        "direct_bypass": {"mode":"socks","socks":"127.0.0.1:988"}
    }))
    .unwrap()
}

#[test]
fn direct_bypass_is_last_and_never_runs_alongside_a_pending_probe() -> Result<()> {
    let settings = bypass_settings();
    let mut service = service();
    service.allow_direct = true;
    service.allow_direct_bypass = true;
    let nodes = inventory();
    let start = |old| Scan::new(&service, old, &nodes, &settings, Some(&nodes[0]), true);
    let tunnel = finish(start(None), &nodes, [None, Some(50), None]);
    assert_eq!(tunnel.active.as_deref(), Some("B"));
    assert!(!tunnel.direct && !tunnel.direct_bypass);

    let failed_tunnels = || {
        let mut scan = start(Some(&tunnel));
        for i in [1, 0, 2] {
            assert_eq!(scan.take(), Some(Target::Node(i)));
            scan.complete(Target::Node(i), None);
        }
        assert_eq!(scan.take(), Some(Target::Direct));
        assert!(scan.take().is_none() && !scan.finished());
        scan
    };
    let mut scan = failed_tunnels();
    scan.complete(Target::Direct, None);
    assert_eq!(scan.take(), Some(Target::DirectBypass));
    scan.complete(Target::DirectBypass, None);
    let degraded = scan.result(&nodes, true, 100);
    assert!(degraded.direct && !degraded.direct_bypass && !degraded.available);
    let mut scan = failed_tunnels();
    scan.complete(Target::Direct, Some(Duration::ZERO));
    assert!(scan.finished() && scan.take().is_none());
    let direct = scan.result(&nodes, true, 101);
    assert!(direct.available && direct.direct && !direct.direct_bypass);

    let mut scan = failed_tunnels();
    scan.complete(Target::Direct, None);
    assert!(!scan.finished());
    assert_eq!(scan.take(), Some(Target::DirectBypass));
    assert!(scan.take().is_none() && !scan.finished());
    scan.complete(Target::DirectBypass, Some(Duration::ZERO));
    assert!(scan.finished() && scan.take().is_none());
    let bypass = scan.result(&nodes, true, 102);
    assert!(bypass.available && bypass.direct_bypass && !bypass.direct);
    assert!(bypass.active.is_none());
    assert_eq!(bypass.preferred, tunnel.active);
    let switched = change(&service, Some(&direct), &bypass).unwrap();
    let dir = tempfile::tempdir()?;
    let paths = crate::storage::Paths::resolve(Some(dir.path().to_owned()))?;
    let mut state = State::default();
    state.services.insert(service.name.clone(), bypass.clone());
    state.history.push(switched);
    paths.save_state(&mut state)?;
    let state = paths.load_state()?;
    assert!(state.services[&service.name].direct_bypass);
    let restored = &state.history[0];
    assert!(restored.service_was_direct && restored.service_direct_bypass);
    assert!(!restored.service_direct && !restored.service_was_direct_bypass);
    assert!(change(&service, Some(&bypass), &bypass).is_none());
    let recovered = finish(start(Some(&bypass)), &nodes, [None, Some(10), None]);
    let event = change(&service, Some(&bypass), &recovered).unwrap();
    assert!(event.service_was_direct_bypass && !event.service_direct_bypass);
    assert_eq!(event.to, tunnel.active);
    Ok(())
}

#[test]
fn bypass_requires_service_permission_and_configuration_and_cannot_enable_plain_direct() {
    let nodes = inventory();
    let start = |s: &Service, settings: &Settings| {
        Scan::new(s, None, &nodes[..1], settings, Some(&nodes[0]), true)
    };
    let mut service = service();
    let settings = bypass_settings();
    let denied = finish(start(&service, &settings), &nodes, [None; 3]);
    assert!(!denied.available);
    service.allow_direct_bypass = true;
    let missing = finish(start(&service, &Settings::default()), &nodes, [None; 3]);
    assert!(!missing.available);
    let mut scan = start(&service, &settings);
    assert_eq!(scan.take(), Some(Target::Node(0)));
    scan.complete(Target::Node(0), None);
    assert_eq!(scan.take(), Some(Target::DirectBypass));
    scan.complete(Target::DirectBypass, None);
    assert!(scan.finished() && scan.take().is_none());
    let failed = scan.result(&nodes, true, 103);
    assert!(!failed.available && !failed.direct_bypass && !failed.direct);
}

#[test]
fn slow_body_disqualifies_only_the_measured_service_path() -> Result<()> {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let url = format!("http://{}/", listener.local_addr()?);
    let timeout = Duration::from_secs(3);
    let client = Client::builder().no_proxy().build()?;
    let mut svc = Service {
        check_url: url.clone(),
        volume_check: Some(crate::storage::ServiceVolume {
            url,
            bytes: 1024,
            min_kbps: Some(64),
        }),
        ..service()
    };
    let nodes = &inventory()[..2];
    let mut scan = Scan::new(
        &svc,
        None,
        nodes,
        &Settings::default(),
        Some(&nodes[0]),
        true,
    );
    for i in 0..3 {
        let target = if i == 2 {
            Target::Node(0)
        } else {
            scan.take().unwrap()
        };
        if i == 2 {
            svc.volume_check.as_mut().unwrap().min_kbps = None;
        }
        let task = Task::spawn(0, target, Some(client.clone()), &svc, timeout, None)?;
        for body in [false, true] {
            let (mut conn, _) = listener.accept()?;
            conn.set_read_timeout(Some(timeout))?;
            assert!(conn.read(&mut [0; 1024])? > 0);
            if body {
                conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n",
                )?;
                if i != 1 {
                    thread::sleep(Duration::from_millis(220));
                }
                conn.write_all(&[0; 1024])?;
            } else {
                conn.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")?;
            }
        }
        let result = task.result.recv_timeout(timeout)?;
        assert_eq!(result.is_some(), i != 0);
        // The third request checks backwards compatibility outside this scan.
        if i < 2 {
            scan.complete(target, result);
        }
    }
    assert_eq!(scan.result(nodes, true, 1).active.as_deref(), Some("B"));
    Ok(())
}

#[test]
fn service_filter_permits_disjoint_nodes_and_never_bypasses_an_empty_selection() {
    let nodes = inventory();
    let mut svc = service();
    svc.node_filter.include = vec!["B".into(), "C".into()];
    svc.allow_direct = true;
    let mut settings = Settings::default();
    settings.node_filter.include = vec!["A".into()];
    let main = &nodes[0];
    let previous = ServiceState {
        preferred: Some("A".into()),
        ..Default::default()
    };
    let scan = |svc: &Service| Scan::new(svc, Some(&previous), &nodes, &settings, Some(main), true);
    let result = finish(scan(&svc), &nodes, [Some(1), Some(20), Some(2)]);
    assert_eq!(result.active.as_deref(), Some("C"));
    svc.fixed_node = Some("B".into());
    let result = finish(scan(&svc), &nodes, [Some(1), Some(20), Some(2)]);
    assert_eq!(result.active.as_deref(), Some("B"));
    svc.fixed_node = None;
    svc.node_filter.exclude = vec!["*".into()];
    let mut empty = scan(&svc);
    assert!(empty.finished() && empty.take().is_none());
    assert!(!empty.result(&nodes, true, 10).available);
}

#[test]
fn dedicated_ports_wait_for_fresh_checks_without_losing_priority() {
    let mut service = service();
    service.listen = Some(crate::routing::ServiceListen {
        http_port: Some(23456),
        socks_port: None,
    });
    let mut settings = Settings::default();
    settings.services.push(service.clone());
    let mut state = State::default();
    let saved = ServiceState {
        preferred: Some("C".into()),
        active: Some("C".into()),
        available: true,
        ..Default::default()
    };
    state.services.insert(service.name.clone(), saved);
    let mut services = Services::default();
    services.restore_ports(&settings, &mut state);
    assert!(state.services.is_empty());
    let previous = services.startup.get(&service.name);
    let nodes = inventory();
    let scan = Scan::new(&service, previous, &nodes, &settings, Some(&nodes[0]), true);
    let next = finish(scan, &nodes, [Some(1), Some(2), Some(10)]);
    assert_eq!(next.active.as_deref(), Some("C"));
    assert!(change(&service, previous, &next).is_none());
}

#[test]
fn changing_one_service_preserves_other_schedules_and_pending_probes() {
    let future = Instant::now() + Duration::from_secs(600);
    let mut monitor = Services::default();
    for index in 0..2 {
        let mut slot = Schedule::new(future);
        slot.failures = 2;
        monitor.schedules.push(slot);
        monitor.tasks.push(Task {
            service: Some(index),
            target: Target::Node(0),
            result: mpsc::channel().1,
        });
    }
    monitor.rescan(1);
    assert_eq!(monitor.schedules[0].at, future);
    assert_eq!(monitor.schedules[0].failures, 2);
    assert_eq!(monitor.tasks[0].service, Some(0));
    assert!(monitor.schedules[1].at <= Instant::now());
    assert_eq!(monitor.schedules[1].failures, 0);
    assert_eq!(monitor.tasks[1].service, None);
}
