//! Host counters that help explain a slow round. Every value is numeric
//! and system-wide or per-process. Nothing identifies a client or a name.
use super::{ResourceChange, Resources};
use std::{fs, time::Duration};

fn available_kib(meminfo: &str) -> Option<u64> {
    meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

// User plus system time of every thread, in clock ticks. The command name
// may contain spaces and parentheses, so count fields after the last one.
fn cpu_ticks(stat: &str) -> Option<u64> {
    let (_, fields) = stat.rsplit_once(") ")?;
    let mut fields = fields.split_ascii_whitespace().skip(11);
    let user: u64 = fields.next()?.parse().ok()?;
    let system: u64 = fields.next()?.parse().ok()?;
    user.checked_add(system)
}

// One hexadecimal row per CPU under a header that differs between kernels.
fn conntrack(stat: &str, column: &str) -> Option<u64> {
    let mut lines = stat.lines();
    let index = lines
        .next()?
        .split_ascii_whitespace()
        .position(|name| name == column)?;
    lines.try_fold(0u64, |total, line| {
        let value = line.split_ascii_whitespace().nth(index)?;
        total.checked_add(u64::from_str_radix(value, 16).ok()?)
    })
}

pub(super) fn sample(pid: u32) -> Resources {
    let conntrack_stat = fs::read_to_string("/proc/net/stat/nf_conntrack").ok();
    let counter = |column| {
        conntrack_stat
            .as_deref()
            .and_then(|stat| conntrack(stat, column))
    };
    Resources {
        available_kib: fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|info| available_kib(&info)),
        xray_cpu_ticks: fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| cpu_ticks(&stat)),
        conntrack_insert_failed: counter("insert_failed"),
        conntrack_drop: counter("drop"),
        change: None,
    }
}

impl Resources {
    // A restarted process or a reloaded module resets its counter. Report
    // zero for that interval instead of a wrapped difference.
    pub(super) fn since(mut self, previous: Resources, elapsed: Duration) -> Self {
        let grown = |now: Option<u64>, before: Option<u64>| {
            now.zip(before)
                .map_or(0, |(now, before)| now.saturating_sub(before))
        };
        self.change = Some(ResourceChange {
            elapsed_ms: elapsed.as_millis() as u64,
            xray_cpu_ticks: grown(self.xray_cpu_ticks, previous.xray_cpu_ticks),
            conntrack_insert_failed: grown(
                self.conntrack_insert_failed,
                previous.conntrack_insert_failed,
            ),
            conntrack_drop: grown(self.conntrack_drop, previous.conntrack_drop),
        });
        self
    }
}

#[cfg(test)]
#[path = "../../tests/unit/intercept_resources.rs"]
mod tests;
