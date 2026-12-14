use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::Mutex, time::Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionPacing {
    pub max_new: u32,
    pub window_ms: u32,
}

impl ConnectionPacing {
    pub fn applies_to(&self, outbound: &Value) -> bool {
        let first = outbound
            .as_array()
            .and_then(|hops| hops.last())
            .unwrap_or(outbound);
        let network = first["streamSettings"]["network"].as_str().unwrap_or("raw");
        matches!(network, "raw" | "tcp") && first["mux"]["enabled"] != true
    }
}

// All listeners use the same FIFO lock. Only one accepted socket per listener
// can wait here; other clients stay in the OS backlog. Never hold a route lock
// while sleeping. A route change cancels the waiter before re-evaluating it.
#[derive(Default, Clone)]
pub(super) struct Pacer(Arc<Mutex<HashMap<String, VecDeque<Instant>>>>);

impl Pacer {
    pub(super) async fn wait(&self, name: &str, config: ConnectionPacing, delayed: &mut bool) {
        let mut windows = match self.0.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                *delayed = true;
                self.0.lock().await
            }
        };
        let period = Duration::from_millis(u64::from(config.window_ms));
        let now = Instant::now();
        if !windows.contains_key(name) {
            windows.retain(|_, times| times.back().is_some_and(|t| *t + period > now));
        }
        let times = windows.entry(name.to_owned()).or_default();
        loop {
            let now = Instant::now();
            while times.front().is_some_and(|t| *t + period <= now) {
                times.pop_front();
            }
            if times.len() < config.max_new as usize {
                times.push_back(now);
                return;
            }
            *delayed = true;
            tokio::time::sleep_until(times[0] + period).await;
        }
    }
}
