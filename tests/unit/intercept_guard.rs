use super::has_headroom;

#[test]
fn default_reserves_fifteen_percent_after_staging() {
    let info = "MemTotal: 254640 kB\nMemFree: 78 kB\nMemAvailable: 39196 kB\n";
    assert!(has_headroom(info, None, 1000));
    assert!(!has_headroom(info, None, 1001));
    assert!(!has_headroom(info, None, u64::MAX));
    assert!(!has_headroom("MemAvailable: 1234 kB", None, 0));
    assert!(!has_headroom("MemTotal: 1234 kB", None, 0));
    assert!(!has_headroom(
        "MemTotal: 101 kB\nMemAvailable: 15 kB",
        None,
        0
    ));
}

#[test]
fn explicit_mib_threshold_overrides_fraction() {
    let info = "MemTotal: 1048576 kB\nMemAvailable: 32768 kB";
    assert!(has_headroom(info, Some(32), 0));
    assert!(!has_headroom(info, Some(32), 1));
    assert!(!has_headroom(info, Some(u64::MAX), 0));
}

mod decisions {
    use super::super::*;
    use crate::{
        intercept::{Measurement, Outcome, UdpDiagnostics},
        storage::ProxyAuth,
    };
    use std::collections::VecDeque;
    use tokio::time::sleep;

    const HEALTHY: Duration = Duration::from_millis(10);
    const STEP: Duration = Duration::from_millis(10);

    #[derive(Clone, Copy, PartialEq)]
    enum Round {
        Healthy,
        Slow,
        // The process is stopped while the round is still waiting for it.
        SlowThenStopped,
    }

    // An engine that answers on a paused clock. A scripted round takes
    // precedence. After `hang_at` every round runs into its deadline.
    struct Lab {
        healthy: Duration,
        script: VecDeque<Round>,
        hang_at: Option<Instant>,
        stopped: bool,
        rules: bool,
        installs: u32,
        budgets: Vec<Duration>,
        detached: Vec<(Instant, Reason)>,
    }

    impl Lab {
        fn answering_within(healthy: Duration) -> Self {
            Self {
                healthy,
                script: VecDeque::new(),
                hang_at: None,
                stopped: false,
                rules: false,
                installs: 0,
                budgets: Vec::new(),
                detached: Vec::new(),
            }
        }
    }

    impl Host for Lab {
        fn alive(&self, _: u32) -> bool {
            !self.stopped
        }

        fn listening(&self) -> bool {
            true
        }

        fn memory_ok(&self) -> bool {
            true
        }

        fn tproxy_ready(&mut self) -> bool {
            true
        }

        fn install(&mut self) -> bool {
            self.rules = true;
            self.installs += 1;
            true
        }

        fn reconcile(&mut self, _: bool) -> Result<Vec<FirewallIssue>, Option<FirewallIssue>> {
            if self.rules { Ok(vec![]) } else { Err(None) }
        }

        fn detach(&mut self, trigger: Reason) -> Result<(), Option<FirewallIssue>> {
            if std::mem::take(&mut self.rules) {
                self.detached.push((Instant::now(), trigger));
            }
            Ok(())
        }

        fn forget(&mut self) {}

        fn retarget(&mut self) {}

        fn resources(&self, _: u32) -> Resources {
            Resources::default()
        }

        async fn probe(
            &mut self,
            _: &probe::Endpoint,
            previous: Option<Checks>,
            budget: Duration,
        ) -> Checks {
            self.budgets.push(budget);
            let hung = self.hang_at.is_some_and(|at| Instant::now() >= at);
            let round = match self.script.pop_front() {
                Some(round) => round,
                None if hung => Round::Slow,
                None => Round::Healthy,
            };
            let (result, elapsed) = match round {
                Round::Healthy => (Outcome::Ok, self.healthy),
                Round::Slow | Round::SlowThenStopped => (Outcome::Timeout, budget),
            };
            sleep(elapsed).await;
            self.stopped |= round == Round::SlowThenStopped;
            let stage = Measurement {
                result,
                elapsed_ms: elapsed.as_millis() as u64,
            };
            Checks::assemble(
                budget,
                Some((stage, UdpDiagnostics::default())),
                Some(stage),
                Some(stage),
                previous,
            )
        }
    }

    struct Gateway {
        health: Health<Lab>,
        status: Status,
        target: Target,
        current: watch::Receiver<Target>,
        _sender: watch::Sender<Target>,
    }

    impl Gateway {
        // Follows the worker loop: one review, then one tick of rest.
        async fn tick(&mut self) -> Status {
            self.status = self
                .health
                .check(&self.target, &self.current, self.status)
                .await;
            if self.status != Status::Active {
                self.health.host.forget();
            }
            sleep(TICK).await;
            self.status
        }

        async fn active(options: ProbeOptions) -> Self {
            Self::answering_within(HEALTHY, options).await
        }

        async fn answering_within(healthy: Duration, options: ProbeOptions) -> Self {
            let target = Target {
                pid: 1,
                proxy: Some((
                    "127.0.0.1:1".parse().unwrap(),
                    ProxyAuth {
                        username: "probe".into(),
                        password: "temporary".into(),
                    },
                )),
            };
            let (sender, current) = watch::channel(target.clone());
            let mut gateway = Self {
                health: Health::new(Lab::answering_within(healthy), options),
                status: Status::Disabled,
                target,
                current,
                _sender: sender,
            };
            assert_eq!(gateway.tick().await, Status::Active);
            gateway
        }

        async fn until_suspended(&mut self) -> Reason {
            for _ in 0..20 {
                if let Status::Suspended { reason } = self.tick().await {
                    return reason;
                }
            }
            panic!("the guard never removed the rules");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_slow_round_keeps_interception_and_leaves_a_record() {
        let mut gateway = Gateway::active(ProbeOptions::default()).await;
        gateway
            .health
            .host
            .script
            .extend([Round::Healthy, Round::Slow]);
        for _ in 0..12 {
            assert_eq!(gateway.tick().await, Status::Active);
        }
        let lab = &gateway.health.host;
        assert!(lab.detached.is_empty());
        assert_eq!(lab.installs, 1);
        let millis: Vec<_> = lab.budgets.iter().map(Duration::as_millis).collect();
        assert_eq!(millis[..4], [1500, 1500, 1500, 1000]);
        assert!(millis[4..].iter().all(|&budget| budget == 1500));
        let checks = gateway.health.checks.unwrap();
        assert_eq!(checks.consecutive_failures, 0);
        let record = checks.unconfirmed.unwrap();
        assert_eq!((record.count, record.reason), (1, Reason::Dns));
        assert_eq!(record.http.unwrap().elapsed_ms, 1500);
        let window = checks.window.unwrap();
        assert_eq!(window.failed, 1);
        assert_eq!(window.http.unwrap().max, 1500);
        assert!(checks.resources.unwrap().change.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn two_failed_rounds_remove_the_rules_and_two_clean_rounds_restore_them() {
        let mut gateway = Gateway::active(ProbeOptions::default()).await;
        gateway
            .health
            .host
            .script
            .extend([Round::Slow, Round::Slow]);
        let started = Instant::now();
        assert_eq!(gateway.until_suspended().await, Reason::Dns);
        let (removed_at, trigger) = gateway.health.host.detached[0];
        assert_eq!(trigger, Reason::Dns);
        // The first round started two ticks after the opening one.
        assert_eq!(
            removed_at.duration_since(started),
            2 * TICK + Duration::from_millis(1500 + 1000)
        );
        let checks = gateway.health.checks.unwrap();
        assert_eq!(checks.consecutive_failures, 2);
        assert_eq!(checks.budget_ms, 1000);
        assert!(checks.unconfirmed.is_none());

        let mut clean = 0;
        while gateway.tick().await != Status::Active {
            clean += 1;
            assert!(clean < 20);
        }
        let lab = &gateway.health.host;
        assert_eq!(lab.installs, 2);
        // Opening round, two failed ones, then two clean ones before the rules return.
        assert_eq!(lab.budgets.len(), 5);
        assert_eq!(gateway.health.checks.unwrap().consecutive_failures, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stopped_process_is_detached_without_a_second_round() {
        // Stopped between rounds: the next review sees it, no probe is needed.
        let mut gateway = Gateway::active(ProbeOptions::default()).await;
        gateway.health.host.stopped = true;
        let stopped_at = Instant::now();
        assert_eq!(gateway.until_suspended().await, Reason::Xray);
        let lab = &gateway.health.host;
        assert_eq!(lab.detached[0], (stopped_at, Reason::Xray));
        assert_eq!(lab.budgets.len(), 1);

        // Stopped during a round: the timeout is not confirmed first.
        let mut gateway = Gateway::active(ProbeOptions::default()).await;
        gateway.health.host.script.push_back(Round::SlowThenStopped);
        assert_eq!(gateway.until_suspended().await, Reason::Xray);
        let lab = &gateway.health.host;
        let millis: Vec<_> = lab.budgets.iter().map(Duration::as_millis).collect();
        assert_eq!(millis, [1500, 1500]);
        assert_eq!(lab.detached[0].1, Reason::Xray);
        assert_eq!(gateway.health.checks.unwrap().consecutive_failures, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn zero_confirmation_removes_the_rules_on_the_first_failure() {
        let options = ProbeOptions {
            confirm_ms: 0,
            ..Default::default()
        };
        let mut gateway = Gateway::active(options).await;
        gateway.health.host.script.push_back(Round::Slow);
        assert_eq!(gateway.until_suspended().await, Reason::Dns);
        let lab = &gateway.health.host;
        assert_eq!(lab.budgets.len(), 2);
        assert_eq!(gateway.health.checks.unwrap().consecutive_failures, 1);
    }

    // How long a hung but running engine keeps the rules, for every moment
    // of the cycle at which it can hang. A hang counts from the start of a
    // round, so a round already in flight is the unfavourable case.
    async fn removal_delays(healthy: Duration, options: ProbeOptions) -> (Duration, Duration) {
        let mut shortest = Duration::MAX;
        let mut longest = Duration::ZERO;
        for step in 0..=400 {
            let mut gateway = Gateway::answering_within(healthy, options).await;
            let hang_at = Instant::now() + step * STEP;
            gateway.health.host.hang_at = Some(hang_at);
            gateway.until_suspended().await;
            let delay = gateway.health.host.detached[0].0.duration_since(hang_at);
            shortest = shortest.min(delay);
            longest = longest.max(delay);
        }
        (shortest, longest)
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_engine_is_detached_within_a_bounded_time() {
        let confirmed = ProbeOptions::default();
        let unconfirmed = ProbeOptions {
            confirm_ms: 0,
            ..confirmed
        };
        let interval = Duration::from_millis(confirmed.interval_ms);
        let round = Duration::from_millis(confirmed.budget_ms);
        let confirm = Duration::from_millis(confirmed.confirm_ms);
        // The interval counts from the start of a round, while the rest of
        // one tick begins when the round ends. A healthy round that takes
        // most of a second therefore stretches the cycle by most of a tick.
        for (healthy, period) in [
            (10, 3010),
            (500, 3500),
            (900, 3900),
            (990, 3990),
            (1010, 3010),
            (1490, 3490),
        ] {
            let healthy = Duration::from_millis(healthy);
            let period = Duration::from_millis(period);
            assert!(period >= interval && period < interval + TICK);

            // Worst when the engine hangs just after a round has started.
            let (shortest, longest) = removal_delays(healthy, confirmed).await;
            println!("healthy {healthy:?}, confirmed removal: {shortest:?} to {longest:?}");
            assert_eq!(shortest, round + confirm);
            assert_eq!(longest, period + round + confirm - STEP);
            assert!(longest < interval + TICK + round + confirm);

            let (shortest, longest) = removal_delays(healthy, unconfirmed).await;
            println!("healthy {healthy:?}, unconfirmed removal: {shortest:?} to {longest:?}");
            assert_eq!(shortest, round);
            assert_eq!(longest, period + round - STEP);
            assert!(longest < interval + TICK + round);
        }
    }
}
