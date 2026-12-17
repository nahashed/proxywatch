use super::*;

fn reachable(settings: &Settings) -> bool {
    let timeout = Duration::from_secs(settings.timeout_seconds);
    // Share a single timeout window across the small user-selected list.
    std::thread::scope(|scope| {
        let checks = settings
            .internet_check_urls
            .iter()
            .map(|url| {
                scope.spawn(|| {
                    paths::direct_client(settings, url)
                        .is_some_and(|client| crate::engine::probe(&client, url, timeout).is_ok())
                })
            })
            .collect::<Vec<_>>();
        checks.into_iter().any(|task| task.join().unwrap_or(false))
    })
}

// A round can change health before the last candidate fails. Roll back those
// observations without resurrecting a revoked node or a detached Xray route.
pub(super) fn check(
    settings: &Settings,
    state: &mut State,
    mut previous: BTreeMap<String, NodeHealth>,
    routed: bool,
    at: u64,
) -> bool {
    let was_down = state.internet == Some(false);
    state.internet = (!routed).then(|| reachable(settings));
    let down = state.internet == Some(false);
    if down {
        for (name, health) in &mut state.nodes {
            *health = previous.remove(name).unwrap_or_default();
            if health.available == Some(true) {
                // Earlier failures below the switching threshold are inconclusive too.
                health.failures = 0;
                health.failure_stage = None;
            }
        }
        state.active = None;
        state.last_probe = None;
        state.status = "outage".into();
    }
    if was_down != down {
        state.history.push(Event {
            kind: if down { "internet.down" } else { "internet.up" }.into(),
            at,
            started_at: state.started_at,
            ..Event::default()
        });
    }
    down
}
