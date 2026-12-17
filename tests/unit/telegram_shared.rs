//! One token, one server-side queue and a virtual clock in milliseconds.
//! Keep the server independent of the client cursor, routing and scheduling.
use super::*;
use std::collections::{HashSet, VecDeque};

const COLLISION: &str = "Conflict: terminated by other getUpdates request; make sure that only one bot instance is running";
const WEBHOOK: &str = "Conflict: can't use getUpdates method while webhook is active";
type ResponseBody = Result<Vec<Value>, &'static str>;
type Delivery = (usize, ResponseBody);

#[derive(Default)]
struct Server {
    pending: VecDeque<(u64, Value)>,
    previous: Option<(u64, i64)>,
    waiting: Option<(usize, u64)>,
    webhook: bool,
    compressed: usize,
}

impl Server {
    fn push(&mut self, now: u64, update: Value) -> Option<Delivery> {
        self.pending.push_back((now, update.clone()));
        self.waiting
            .take()
            .map(|(peer, _)| (peer, Ok(vec![update])))
    }

    fn expire(&mut self, now: u64) -> Option<Delivery> {
        let (peer, end) = self.waiting?;
        if now < end {
            return None;
        }
        self.waiting = None;
        Some((peer, Ok(vec![])))
    }

    fn get(
        &mut self,
        now: u64,
        peer: usize,
        offset: Option<i64>,
        timeout: u64,
        limit: usize,
    ) -> Option<Delivery> {
        if self.webhook {
            return Some((peer, Err(WEBHOOK)));
        }
        let offset = offset.unwrap_or_default();
        let gap = self
            .previous
            .replace((now, offset))
            .filter(|&(_, old)| old == offset)
            .map_or(u64::MAX, |(last, _)| now - last);
        self.pending.retain(|(t, item)| {
            now - t < 86_400_000 && item["update_id"].as_i64().unwrap() >= offset
        });
        if offset < 0 {
            self.pending.drain(
                ..self
                    .pending
                    .len()
                    .saturating_sub(offset.unsigned_abs() as usize),
            );
        }
        let limit = if gap < 500 { 1 } else { limit.min(100) };
        let timeout = if gap < 3000 {
            timeout.max(3000)
        } else {
            timeout
        };
        if self.pending.is_empty() && timeout > 0 {
            // Only a new waiter can terminate the previous waiter.
            return self
                .waiting
                .replace((peer, now + timeout))
                .map(|(old, _)| (old, Err(COLLISION)));
        }
        if limit == 1 && self.pending.len() > 1 {
            self.compressed += 1;
        }
        Some((
            peer,
            Ok(self
                .pending
                .iter()
                .take(limit)
                .map(|(_, item)| item.clone())
                .collect()),
        ))
    }
}

#[test]
fn bot_api_shortens_pages_globally_and_keeps_unconfirmed_updates() {
    let mut server = Server::default();
    for id in 1..=110 {
        assert!(server.push(0, json!({"update_id": id})).is_none());
    }
    let mut page = |ms, peer, offset| server.get(ms, peer, offset, 0, 100).unwrap().1.unwrap();
    assert_eq!(page(0, 0, None).len(), 100);
    assert_eq!(page(499, 1, Some(0)), [json!({"update_id":1})]);
    assert_eq!(page(999, 0, None).len(), 100);
    assert_eq!(page(1000, 1, Some(101)).len(), 10);
    assert_eq!(page(2000, 0, None)[0]["update_id"], 101);
    assert_eq!(page(2100, 0, Some(-1)), [json!({"update_id":110})]);
    assert!(page(86_400_000, 0, None).is_empty());
}

#[test]
fn only_competing_waiters_can_be_ignored_in_shared_mode() {
    let mut server = Server::default();
    assert!(server.get(0, 0, None, 20_000, 1).is_none());
    // An immediate response does not evict the ordinary long poll.
    assert_eq!(server.get(100, 1, Some(1), 0, 100), Some((1, Ok(vec![]))));
    assert_eq!(
        server.get(700, 2, Some(1), 0, 100),
        Some((0, Err(COLLISION)))
    );
    assert_eq!(
        server.get(1500, 1, Some(1), 0, 100),
        Some((2, Err(COLLISION)))
    );
    assert!(shared::collision(COLLISION));
    assert!(server.expire(4499).is_none());
    assert_eq!(server.expire(4500), Some((1, Ok(vec![]))));
    // The long poll is gone. Both short pollers can still read the same command.
    let page = Ok(vec![json!({"update_id":42})]);
    assert_eq!(server.get(4501, 1, Some(1), 0, 100), Some((1, Ok(vec![]))));
    assert!(server.get(4502, 2, Some(1), 0, 100).is_none());
    assert_eq!(
        server.push(4600, json!({"update_id":42})),
        Some((2, page.clone()))
    );
    assert_eq!(server.get(5200, 1, Some(1), 0, 100), Some((1, page)));
    server.webhook = true;
    assert_eq!(server.get(5300, 1, None, 0, 100), Some((1, Err(WEBHOOK))));
    assert!(!shared::collision(WEBHOOK));
}

#[test]
fn a_compressed_first_page_after_restart_does_not_replay_old_actions() {
    let mut server = Server::default();
    let mut cursor = shared::Queue::default();
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    cursor.page(start, vec![]);
    for id in 1..=100 {
        server.push(1, json!({"update_id":id}));
    }
    let page = server.get(10, 0, None, 0, 100).unwrap().1.unwrap();
    assert_eq!(cursor.page(at(10), page).len(), 100);
    let saved = cursor.latest().unwrap();
    assert_eq!(saved, 100);

    let mut restored = shared::Queue::default();
    restored.restore(saved);
    assert_eq!(restored.offset(at(100)), None);
    let compressed = server.get(100, 0, None, 0, 100).unwrap().1.unwrap();
    assert_eq!(compressed.len(), 1);
    assert!(restored.page(at(100), compressed).is_empty());
    assert_eq!(restored.latest(), Some(100));
    assert_eq!(restored.delay(at(100), 1, 0), Duration::from_millis(700));
    let full = server.get(800, 0, None, 0, 100).unwrap().1.unwrap();
    assert_eq!(full.len(), 100);
    assert!(restored.page(at(800), full).is_empty());

    // There is still no space for new updates on the first page.
    for id in 101..=110 {
        server.push(1000, json!({"update_id":id}));
    }
    assert_eq!(restored.offset(at(30_099)), None);
    let offset = restored.offset(at(30_800));
    assert_eq!(offset, Some(101));
    let page = server.get(30_800, 0, offset, 0, 100).unwrap().1.unwrap();
    assert_eq!(restored.page(at(30_800), page.clone()).len(), 10);
    assert!(restored.page(at(31_500), page).is_empty());
    assert_eq!(restored.offset(at(60_799)), Some(101));
    assert_eq!(restored.offset(at(60_800)), Some(111));
}

#[test]
fn retry_once_then_resume_the_targeted_or_idle_schedule() {
    let mut cursor = shared::Queue::default();
    let at = Instant::now();
    assert_eq!(cursor.delay(at, 0, 0), Duration::from_secs(4));
    assert_eq!(cursor.delay(at, 0, 2000), Duration::from_secs(6));
    cursor.accelerate(at);
    assert_eq!(cursor.delay(at, 1, 0), Duration::from_millis(700));
    assert_eq!(
        cursor.delay(at + Duration::from_millis(700), 1, 0),
        Duration::from_secs(2)
    );
    assert_eq!(
        cursor.delay(at + Duration::from_secs(60), 0, 1000),
        Duration::from_secs(5)
    );
}

struct Peer {
    name: String,
    cursor: shared::Queue,
    bot: Bot,
    next: u64,
    reply: Option<ResponseBody>,
    expected: usize,
    seen: HashSet<usize>,
    latency: Vec<u64>,
}

impl Peer {
    fn new(index: usize) -> Self {
        Self {
            name: format!("server-{index}"),
            cursor: shared::Queue::default(),
            bot: Bot::default(),
            next: index as u64 * 193,
            reply: None,
            expected: 0,
            seen: HashSet::new(),
            latency: vec![],
        }
    }
}

fn deliver(peers: &mut [Peer], delivery: Option<Delivery>, at: u64) {
    if let Some((to, response)) = delivery {
        let peer = &mut peers[to];
        assert!(peer.reply.replace(response).is_none());
        assert_eq!(peer.next, u64::MAX);
        peer.next = at;
    }
}

struct Input {
    sent: u64,
    target: Option<usize>,
    mutation: bool,
}

fn input(peers: &mut [Peer], id: usize, sent: u64) -> (Input, Value) {
    // Rotate the starting peer so every peer receives every kind of input.
    let to = (id + id / 10) % peers.len();
    let sender = json!({"id":45, "is_bot":false});
    let mut event = Input {
        sent,
        target: Some(to),
        mutation: false,
    };
    let update = if id.is_multiple_of(3) {
        let key = if id.is_multiple_of(9) {
            event.mutation = true;
            let mut menu = Menu {
                owner: 45,
                created: Instant::now(),
                actions: vec![],
            };
            let key = menu.add("Pause", Command::Pause);
            peers[to].bot.menu = Some(menu);
            key
        } else {
            button("Nodes", "pw:nodes")
        };
        let panel = keyboard(vec![json!([key])], true, &peers[to].name);
        let data = panel["inline_keyboard"][0][0]["callback_data"]
            .as_str()
            .unwrap();
        assert!(data.len() <= 64);
        json!({"update_id":id,"callback_query":{
            "id":id.to_string(),"data":data, "from":sender,
            "message":{"from":{"id":123,"is_bot":true},"chat":{"id":-42}}}})
    } else {
        let text = if id % 10 == 1 {
            event.target = None;
            "/status".to_owned()
        } else {
            format!("/nodes@WatcherBot {}", peers[to].name.to_uppercase())
        };
        json!({"update_id":id,"message":{"chat":{"id":-42},"from":sender,"text":text}})
    };
    for (i, peer) in peers.iter_mut().enumerate() {
        if event.target.is_none_or(|target| target == i) {
            peer.expected += 1;
        }
    }
    (event, update)
}

// Each getUpdates response crosses the simulated proxy *after* the server
// snapshots its page. The next request starts only after delivery and backoff.
fn exercise(count: usize, lag: u64) {
    let config = Telegram {
        token: "123:synthetic".into(),
        chat_id: "-42".into(),
        control: true,
        shared: true,
    };
    let mut peers: Vec<_> = (0..count).map(Peer::new).collect();
    let mut events = vec![];
    let mut server = Server::default();
    // A harmless pending update gives every client a successful baseline before the workload.
    assert!(server.push(0, json!({"update_id":0})).is_none());
    let start = Instant::now();
    let mut sent = 20_000;
    let mut collisions = 0;
    let mut actions = HashSet::new();
    let mut seed = 42u64;
    let mut jitter = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        ((seed >> 32) % 2001) as u16
    };
    for ms in (0..750_000).step_by(10) {
        let now = start + Duration::from_millis(ms);
        deliver(&mut peers, server.expire(ms), ms + lag);
        if ms == sent && events.len() < 200 {
            let (event, update) = input(&mut peers, events.len() + 1, ms);
            events.push(event);
            deliver(&mut peers, server.push(ms, update), ms + lag);
            sent += if events.len() == 100 { 35_000 } else { 3000 };
        }
        if ms == 20_000 + 99 * 3000 + 15_000 {
            // Discard an in-flight reply and all process memory. The server
            // still has unconfirmed updates this process handled before exit.
            assert!(!server.pending.is_empty());
            if server.waiting.is_some_and(|(peer, _)| peer == 0) {
                server.waiting = None;
            }
            let peer = &mut peers[0];
            let saved = peer.cursor.latest().unwrap();
            peer.cursor = shared::Queue::default();
            peer.cursor.restore(saved);
            peer.bot = Bot::default();
            peer.reply = None;
            peer.next = ms;
        }
        for i in 0..count {
            let peer = &mut peers[i];
            if peer.next > ms {
                continue;
            }
            let Some(response) = peer.reply.take() else {
                let offset = peer.cursor.offset(now);
                assert!(offset.is_none_or(|n| n > 0));
                peer.next = u64::MAX;
                let response = server.get(ms, i, offset, 0, 100);
                deliver(&mut peers, response, ms + lag);
                continue;
            };
            let (length, updates) = match response {
                Ok(page) => (page.len(), peer.cursor.page(now, page)),
                Err(error) => {
                    assert!(shared::collision(error));
                    collisions += 1;
                    (0, vec![])
                }
            };
            for update in updates {
                let Some(address) = shared::address(&config, &update, "WatcherBot", &peer.name)
                else {
                    continue;
                };
                let id = update["update_id"].as_u64().unwrap() as usize;
                let expected = &events[id - 1];
                assert!(
                    expected.target.is_none_or(|to| to == i),
                    "wrong recipient of {id}"
                );
                assert!(
                    peer.seen.insert(id),
                    "duplicate {id} for {i}, peers={count}, lag={lag}"
                );
                assert!(!address.expired);
                assert_eq!(address.targeted, expected.target.is_some());
                if expected.mutation {
                    assert!(actions.insert(id));
                    assert!(matches!(
                        peer.bot.take_action(address.owner, &address.data),
                        Some(Command::Pause)
                    ));
                } else {
                    assert_eq!(
                        address.data,
                        if expected.target.is_some() {
                            "pw:nodes"
                        } else {
                            "pw:status"
                        }
                    );
                }
                let stagger = if address.targeted {
                    peer.cursor.accelerate(now);
                    0
                } else {
                    u64::from(jitter())
                };
                peer.latency.push(ms - expected.sent + stagger);
            }
            let pause = peer.cursor.delay(now, length, jitter());
            peer.next = ms + pause.as_millis() as u64;
        }
    }
    assert_eq!(events.len(), 200);
    assert!(server.pending.is_empty());
    println!("collisions={collisions} compressed={}", server.compressed);
    for peer in &mut peers {
        for (n, event) in events.iter().enumerate() {
            if event.target.is_none() {
                assert!(
                    peer.seen.contains(&(n + 1)),
                    "broadcast {} missed by {}",
                    n + 1,
                    peer.name
                );
            }
        }
        let n = peer.seen.len();
        peer.latency.sort_unstable();
        println!(
            "peers={count} lag={lag}ms {} delivered={n}/{} dispatch_p50={}ms dispatch_p95={}ms max={}ms",
            peer.name,
            peer.expected,
            peer.latency[n / 2],
            peer.latency[n * 95 / 100],
            peer.latency[n - 1]
        );
        assert!(n * 100 >= 99 * peer.expected);
    }
    assert_eq!(actions.len(), events.iter().filter(|e| e.mutation).count());
}

#[test]
fn shared_delivery_under_contention_and_proxy_delay() {
    for peers in [2, 3, 6] {
        for lag in [0, 3500] {
            exercise(peers, lag);
        }
    }
}
