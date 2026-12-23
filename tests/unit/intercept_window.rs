use super::*;
use crate::intercept::{Outcome, UdpDiagnostics};
use std::time::Duration;

fn round(dns_ms: u64, http_ms: Option<u64>, result: Outcome) -> Checks {
    let stage = |elapsed_ms| Measurement { result, elapsed_ms };
    Checks::assemble(
        Duration::from_millis(1500),
        Some((stage(dns_ms), UdpDiagnostics::default())),
        None,
        http_ms.map(stage),
        None,
    )
}

#[test]
fn percentiles_are_measured_values_at_the_nearest_rank() {
    assert_eq!(spread(std::iter::empty()), None);
    let one = spread(std::iter::once(6)).unwrap();
    assert_eq!((one.p50, one.p95, one.max), (6, 6, 6));
    let twenty = spread((1..=20).rev()).unwrap();
    assert_eq!((twenty.p50, twenty.p95, twenty.max), (10, 19, 20));
    let hundred = spread(1..=100).unwrap();
    assert_eq!((hundred.p50, hundred.p95, hundred.max), (50, 95, 100));
}

#[test]
fn window_keeps_the_latest_rounds_and_counts_failed_ones() {
    let mut recent = Recent::default();
    let first = recent.record(&round(1025, Some(40), Outcome::Timeout));
    assert_eq!((first.rounds, first.failed), (1, 1));
    assert_eq!(first.dns.unwrap().max, 1025);
    assert!(first.dns_tcp.is_none());
    let mut window = first;
    for _ in 0..ROUNDS - 1 {
        window = recent.record(&round(6, Some(11), Outcome::Ok));
    }
    assert_eq!((window.rounds, window.failed), (ROUNDS as u32, 1));
    let dns = window.dns.unwrap();
    assert_eq!((dns.p50, dns.p95, dns.max), (6, 6, 1025));
    // One more round pushes the slow one out of the window.
    let window = recent.record(&round(6, Some(11), Outcome::Ok));
    assert_eq!((window.rounds, window.failed), (ROUNDS as u32, 0));
    assert_eq!(window.dns.unwrap().max, 6);
    assert_eq!(window.http.unwrap().max, 11);
}
