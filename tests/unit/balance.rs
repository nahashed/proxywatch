use super::*;
use crate::storage::{FailureStage, NodeHealth, State};

#[test]
fn balance_is_opt_in_and_rejects_invalid_settings() -> Result<()> {
    let defaults: Settings = serde_json::from_value(json!({}))?;
    assert_eq!(
        serde_json::to_value(defaults.balance)?,
        json!({"mode":"off","max_nodes":2})
    );
    for invalid in [
        json!({"mode":"roundrobin"}),
        json!({"mode":"random","max_nodes":0}),
        json!({"mode":"random","max_nodes":-1}),
        json!({"max_node":4}),
    ] {
        assert!(serde_json::from_value::<Settings>(json!({"balance":invalid})).is_err());
    }
    Ok(())
}

#[test]
fn balance_ranks_only_eligible_distinct_exits() -> Result<()> {
    let mut settings = Settings::default();
    settings.balance.mode = balance::Mode::Random;
    let nodes = [
        node("slow", 6),
        node("excluded", 1),
        node("frozen", 2),
        node("fast", 3),
        node("alias", 3),
        node("next", 5),
    ];
    let plan = Plan::prepare(&settings, &nodes, &Registry::new())?;
    settings.excluded_nodes.push("excluded".into());
    let mut state = State::default();
    for (node, ms) in nodes.iter().zip([6, 1, 2, 3, 4, 5]) {
        state.nodes.insert(
            node.name.clone(),
            NodeHealth {
                available: Some(true),
                latency_ms: Some(ms),
                ..Default::default()
            },
        );
    }
    state.nodes.get_mut("frozen").unwrap().retry_at = Some(100);
    let choose = |state: &State| balance::choose(&settings, &nodes, state, &plan.registry);
    assert!(choose(&state)?.is_empty());
    state.active = Some("slow".into());
    let chosen = choose(&state)?;
    assert_eq!(chosen.len(), 2);
    assert_eq!(chosen[&tag(&nodes[3]).unwrap()], "fast");
    assert_eq!(chosen[&tag(&nodes[5]).unwrap()], "next");
    Ok(())
}

fn pick(front: SocketAddr, listeners: &[TcpListener]) -> Result<(usize, TcpStream, TcpStream)> {
    let mut client = request(front, "127.0.0.1:1")?;
    let start = Instant::now();
    loop {
        for (i, listener) in listeners.iter().enumerate() {
            match listener.accept() {
                Ok((mut peer, _)) => {
                    peer.set_nonblocking(false)?;
                    peer.set_read_timeout(Some(TIMEOUT))?;
                    assert_eq!(read::<1>(&mut peer)?, *b"x");
                    peer.write_all(b"y")?;
                    assert_eq!(read::<1>(&mut client)?, *b"y");
                    return Ok((i, client, peer));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => (),
                Err(e) => return Err(e.into()),
            }
        }
        ensure!(start.elapsed() < TIMEOUT, "no node received the connection");
        thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn check_balance(
    paths: &Paths,
    settings: &Settings,
    nodes: &[Node],
    listeners: &[TcpListener],
    relay: &Relay,
    front: SocketAddr,
) -> Result<()> {
    let mut settings = settings.clone();
    settings.balance = serde_json::from_value(json!({"mode":"round_robin"}))?;
    settings.services = serde_json::from_value(json!([{"name":"Example","own_route":true,
        "domains":["domain:service.invalid"],"interval_seconds":60,"check_url":"https://service.invalid/"}]))?;
    let mut state = State {
        active: Some("a".into()),
        ..Default::default()
    };
    for (i, node) in nodes.iter().enumerate() {
        state.nodes.insert(
            node.name.clone(),
            NodeHealth {
                available: Some(true),
                latency_ms: Some(5 + i as u64),
                ..Default::default()
            },
        );
        listeners[i].set_nonblocking(true)?;
    }
    let mut engine = Single::tracked(paths, &settings, nodes, relay.sessions.clone())?;
    let pid = engine.child.id();
    engine.select(Some(&nodes[0]))?;
    engine.select_service(0, Some(&nodes[3]), false, false)?;
    relay.set(Some(engine.route()))?;
    let (mut client, mut remote) = tunnel(front, &listeners[0])?;
    let before = engine.stats()?;
    let mut picks = Vec::new();
    let mut open = Vec::new();
    for _ in 0..6 {
        engine.balance(&settings, nodes, &state)?;
        let (i, client, peer) = pick(front, listeners)?;
        assert!(i < 2);
        picks.push(i);
        open.push((client, peer));
    }
    assert!(picks.windows(2).all(|p| p[0] != p[1]));
    let start = Instant::now();
    loop {
        let counts = relay.sessions.counts();
        if counts.get("a") == Some(&4) && counts.get("b") == Some(&3) {
            break;
        }
        ensure!(
            start.elapsed() < TIMEOUT,
            "unexpected session counts {counts:?}"
        );
        thread::sleep(Duration::from_millis(10));
    }
    // Send payload after the handshake so Xray counts uplink bytes too.
    for (client, peer) in &mut open {
        client.write_all(&[42; 8192])?;
        assert_eq!(read::<8192>(peer)?, [42; 8192]);
    }
    let after = engine.stats()?;
    for name in ["a", "b"] {
        let initial = before.get(name).copied().unwrap_or_default();
        assert!(after[name].0 > initial.0 && after[name].1 > initial.1);
    }
    tunnel_to(front, "service.invalid:1", &listeners[3])?;
    engine.select(Some(&nodes[0]))?;
    engine.balance(&settings, nodes, &state)?;
    assert_ne!(pick(front, listeners)?.0, pick(front, listeners)?.0);

    // The first failure removes a member even before its availability flips.
    settings.balance.mode = balance::Mode::Random;
    state.nodes.get_mut("b").unwrap().failure_stage = Some(FailureStage::Target);
    engine.balance(&settings, nodes, &state)?;
    let mut seen = [false; 4];
    for _ in 0..40 {
        seen[pick(front, listeners)?.0] = true;
    }
    assert_eq!(seen, [true, false, true, false]);
    tunnel_to(front, "service.invalid:1", &listeners[3])?;
    settings.fixed_node = Some("c".into());
    state.active = Some("c".into());
    engine.suspend_balance(&settings, nodes, Some(&nodes[2]))?;
    engine.balance(&settings, nodes, &state)?;
    for _ in 0..3 {
        tunnel(front, &listeners[2])?;
    }
    settings.fixed_node = None;
    engine.balance(&settings, nodes, &state)?;
    let direct = TcpListener::bind((LOCAL, 0))?;
    direct.set_nonblocking(true)?;
    let blocked = || -> Result<()> {
        let _client = request(front, &direct.local_addr()?.to_string())?;
        thread::sleep(Duration::from_millis(100));
        for listener in listeners.iter().chain([&direct]) {
            assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        }
        Ok(())
    };
    engine.sync(&settings, &nodes[1..])?;
    blocked()?;
    for health in state.nodes.values_mut() {
        health.available = Some(false);
    }
    engine.balance(&settings, &nodes[1..], &state)?;
    blocked()?;
    tunnel_to(front, "service.invalid:1", &listeners[3])?;
    state.nodes.get_mut("c").unwrap().available = Some(true);
    engine.balance(&settings, &nodes[1..], &state)?;
    tunnel(front, &listeners[2])?;
    settings.balance.mode = balance::Mode::Off;
    engine.reconfigure(&settings, &nodes[1..], Some(&nodes[2]))?;
    tunnel(front, &listeners[2])?;
    client.write_all(b"z")?;
    assert_eq!(read::<1>(&mut remote)?, *b"z");
    for (mut client, mut remote) in open {
        client.write_all(b"z")?;
        assert_eq!(read::<1>(&mut remote)?, *b"z");
    }
    assert_eq!(pid, engine.child.id());
    assert!(engine.alive());
    relay.set(None)?;
    Ok(())
}
