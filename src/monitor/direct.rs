use super::{Settings, State};

pub(super) fn allowed(settings: &Settings, state: &State) -> bool {
    settings.allow_direct
        && !settings.internet_check_urls.is_empty()
        && state.internet == Some(true)
        && state.active.is_none()
        && !state.paused
        && settings.fixed_node.is_none()
        && !state.nodes.is_empty()
        && state
            .nodes
            .values()
            .all(|node| node.available == Some(false))
}

pub(super) fn record_transition(state: &mut State, previous: bool, at: u64) {
    if previous == state.main_direct {
        if let Some(event) = state.pending.first_mut() {
            event.main_direct = state.main_direct;
        }
        return;
    }
    let kind = if state.main_direct {
        "route.direct"
    } else if state.active.is_some() {
        "route.proxy"
    } else {
        "route.blocked"
    };
    let mut event = super::node_summary(state, at);
    event.kind = kind.into();
    // Node changes already produced their own events during the health round.
    event.changes.clear();
    event.failure_stages.clear();
    event.to.clone_from(&state.active);
    state.history.push(event.clone());
    state.pending.clear();
    state.pending.push(event);
}

#[cfg(test)]
#[path = "../../tests/unit/main_direct.rs"]
mod tests;
