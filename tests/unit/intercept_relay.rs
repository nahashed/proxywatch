use super::*;

#[test]
fn compatibility_and_tuning_limits() {
    let mut cfg: Intercept = serde_json::from_str(r#"{"interface":"lan0"}"#).unwrap();
    assert_eq!(cfg.relay, RelayOptions::default());
    assert!(cfg.valid_limits());
    cfg.relay.concurrency = 0;
    assert!(!cfg.valid_limits());
    cfg.relay.concurrency = 256;
    cfg.relay.queue = 0;
    assert!(cfg.valid_limits());
    cfg.relay.queue = 1025;
    assert!(!cfg.valid_limits());
    cfg.relay.queue = 1024;
    cfg.probe.budget_ms = 99;
    assert!(!cfg.valid_limits());
    cfg.probe.budget_ms = 5000;
    cfg.probe.interval_ms = 10001;
    assert!(!cfg.valid_limits());
    cfg.probe.interval_ms = 10000;
    cfg.relay.timeout_ms = 5001;
    assert!(!cfg.valid_limits());
    cfg.relay.timeout_ms = 5000;
    assert_eq!(cfg.probe.confirm_ms, 1000);
    for (confirm_ms, valid) in [
        (0, true),
        (99, false),
        (100, true),
        (5000, true),
        (5001, false),
    ] {
        cfg.probe.confirm_ms = confirm_ms;
        assert_eq!(cfg.valid_limits(), valid);
    }
    assert!(
        serde_json::from_str::<Intercept>(r#"{"interface":"lan0","relay":{"typo":1}}"#).is_err()
    );
}

#[test]
fn servfail_keeps_question_and_id_only() {
    let mut request = wire::question("example.org", wire::A).unwrap();
    request[..2].copy_from_slice(&[4, 2]);
    let original = request.clone();
    request[11] = 1;
    request.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 0]);
    let reply = servfail(&mut request).unwrap();
    assert_eq!(&reply[..4], &[4, 2, 0x81, 0x82]);
    assert_eq!(&reply[4..], &original[4..]);
    assert!(servfail(&mut request).is_none());
    for i in 0..original.len() {
        assert!(servfail(&mut original[..i].to_vec()).is_none());
    }
    let mut malformed = original;
    malformed[12] = 192;
    assert!(servfail(&mut malformed).is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn saturation_reserves_only_the_exact_local_probe_and_expires_queued_work() {
    let pool = Pool::new(RelayOptions {
        concurrency: 1,
        queue: 1,
        timeout_ms: 100,
    });
    let lan = "192.0.2.1:53000".parse().unwrap();
    let local = "127.0.0.1:53000".parse().unwrap();
    let mut question = pool.question.clone();
    question[0] = 42;
    let udp = Lane::datagram(lan, &question);
    let active = pool.admit(lan, &question, udp).unwrap();
    let queued = pool.admit(lan, &question, udp).unwrap();
    assert!(pool.admit(lan, &question, udp).is_none());
    assert!(pool.admit(local, &question[..20], udp).is_none());
    let control = pool.admit(local, &question, udp).unwrap();
    assert!(pool.admit(local, &question, udp).is_none());
    let end = Instant::now() + pool.deadline;
    assert!(pool.run(control, end, async { Ok(()) }).await);
    let control = pool.admit(local, &question, udp).unwrap();
    assert!(
        !pool
            .run(control, end, async {
                Err(io::ErrorKind::InvalidData.into())
            })
            .await
    );
    let control = pool.admit(local, &question, udp).unwrap();
    assert!(
        !pool
            .run(control, Instant::now(), std::future::pending())
            .await
    );
    assert!(
        !pool
            .run(queued, Instant::now(), async { panic!("expired work ran") })
            .await
    );
    let waiting = pool.admit(lan, &question, udp).unwrap();
    assert!(pool.run(active, end, async { Ok(()) }).await);
    assert!(
        !pool
            .run(waiting, end, async {
                Err(io::ErrorKind::InvalidData.into())
            })
            .await
    );
    let session = Lane {
        transport: Transport::Tcp6,
        question: None,
    };
    let next = pool
        .admit("[2001:db8::1]:53000".parse().unwrap(), &[], session)
        .unwrap();
    assert!(!pool.run(next, Instant::now(), std::future::pending()).await);
    assert_eq!(
        *pool.stats.lock().unwrap(),
        RelayStats {
            peak_active: 1,
            peak_queued: 1,
            completed: 1,
            overflows: 2,
            errors: 1,
            timeouts: 2,
            control: super::super::ControlStats {
                received: 4,
                completed: 1,
                errors: 1,
                timeouts: 1,
                overflows: 1,
            },
            // The aggregate counters above cannot tell these cases apart.
            traffic: RelayTraffic {
                udp4: TransportStats {
                    received: 5,
                    completed: 1,
                    overflows: 2,
                    queue_timeouts: 1,
                    timeouts: 0,
                    errors: 1,
                },
                tcp6: TransportStats {
                    received: 1,
                    timeouts: 1,
                    ..Default::default()
                },
                a: QueryStats {
                    received: 5,
                    completed: 1,
                },
                ..Default::default()
            },
            ..Default::default()
        }
    );
}

#[test]
fn question_type_is_read_without_the_name_and_only_from_one_standard_question() {
    let lan: SocketAddr = "192.0.2.1:53000".parse().unwrap();
    let kind = |packet: &[u8]| {
        let mut traffic = RelayTraffic::default();
        Lane::datagram(lan, packet)
            .question(&mut traffic)
            .unwrap()
            .received = 1;
        [traffic.a, traffic.aaaa, traffic.https, traffic.other].map(|q| q.received)
    };
    let a = wire::question("example.org", wire::A).unwrap();
    let aaaa = wire::question("example.org", wire::AAAA).unwrap();
    let mut https = a.clone();
    let last = https.len() - 3;
    https[last] = HTTPS as u8;
    assert_eq!(kind(&a), [1, 0, 0, 0]);
    assert_eq!(kind(&aaaa), [0, 1, 0, 0]);
    assert_eq!(kind(&https), [0, 0, 1, 0]);
    let mut two = a.clone();
    two[5] = 2;
    let mut compressed = a.clone();
    compressed[12] = 192;
    for packet in [&two[..], &compressed[..], &a[..a.len() - 3], &a[..12], &[]] {
        assert_eq!(kind(packet), [0, 0, 0, 1]);
    }
    let v6: SocketAddr = "[2001:db8::1]:53000".parse().unwrap();
    assert!(matches!(Lane::datagram(v6, &a).transport, Transport::Udp6));
    assert!(matches!(Lane::datagram(lan, &a).transport, Transport::Udp4));
}
