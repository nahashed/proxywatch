//! Optional control on the monitor's existing command path. All Bot API calls
//! borrow the same proxied client as notifications, including long polls.
use super::{Action, Node, Paths, Settings, State, control::Control};
use crate::{
    alert_text::{AlertText, alerts},
    notifications::safe_label,
    storage::{Telegram, TelegramControl},
};
use reqwest::blocking::{Client, RequestBuilder};
use serde_json::{Value, json};
use std::{
    io::{BufReader, Read},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

const POLL: u64 = 20;
const PAGE: usize = 6;
const RETRY: Duration = Duration::from_secs(10);

pub(crate) fn request(client: &Client, config: &Telegram, method: &str) -> RequestBuilder {
    #[cfg(not(test))]
    const API: &str = "https://api.telegram.org";
    #[cfg(test)]
    const API: &str = "http://api.telegram.invalid";
    #[cfg(test)]
    assert!(matches!(config.token.as_str(), "123:synthetic"));
    client.post(format!("{API}/bot{}/{method}", config.token))
}

fn button(text: &str, data: &str) -> Value {
    json!({"text": text, "callback_data": data})
}

pub(crate) fn navigation(w: &AlertText) -> Vec<Value> {
    vec![json!([
        button(w.bot_status, "pw:status"),
        button(w.bot_nodes, "pw:nodes")
    ])]
}

enum Command {
    Status,
    Nodes(usize),
    Select(Node, Option<crate::relay::Choice>),
    Auto,
    Refresh,
    Pause,
    Resume,
}

// Only navigation is public. Mutating buttons are opaque, bound to one
// sender, short lived, and consumed before dispatch (including on failure).
struct Menu {
    owner: u64,
    created: Instant,
    actions: Vec<(String, Command)>,
}

impl Menu {
    fn add(&mut self, label: &str, action: Command) -> Value {
        let Ok(random) = ring::rand::generate::<[u8; 16]>(&ring::rand::SystemRandom::new()) else {
            return button(label, "pw:expired");
        };
        let id = uuid::Uuid::from_bytes(random.expose()).simple().to_string();
        self.actions.push((id.clone(), action));
        button(label, &id)
    }
}

enum Poll {
    Identity(String),
    Baseline { offset: i64, ready: bool },
    Update(Value),
    Retry(Duration),
    Conflict,
}

#[derive(serde::Deserialize)]
struct Response<T> {
    ok: bool,
    result: Option<T>,
    error_code: Option<u16>,
    parameters: Option<Value>,
}

fn fetch<T: serde::de::DeserializeOwned>(request: RequestBuilder, limit: u64) -> Result<T, Poll> {
    let response = request.send().map_err(|_| Poll::Retry(RETRY))?;
    let status = response.status();
    if status.as_u16() == 409 {
        return Err(Poll::Conflict);
    }
    let body: Response<T> = serde_json::from_reader(BufReader::new(response.take(limit)))
        .map_err(|_| Poll::Retry(RETRY))?;
    if body.error_code == Some(409) {
        return Err(Poll::Conflict);
    }
    if status.is_success() && body.ok {
        return body.result.ok_or(Poll::Retry(RETRY));
    }
    let delay = body
        .parameters
        .and_then(|p| p["retry_after"].as_u64())
        .unwrap_or(10)
        .clamp(10, 86400);
    Err(Poll::Retry(Duration::from_secs(delay)))
}

fn identify(client: &Client, config: &Telegram) -> Poll {
    #[derive(serde::Deserialize)]
    struct User {
        username: String,
    }
    let req = request(client, config, "getMe")
        .timeout(RETRY)
        .json(&json!({}));
    match fetch::<User>(req, 64 * 1024) {
        Ok(user) if !user.username.is_empty() => Poll::Identity(user.username),
        Ok(_) => Poll::Retry(RETRY),
        Err(result) => result,
    }
}

fn poll(client: &Client, config: &Telegram, offset: i64, startup: bool) -> Poll {
    const PAGE_SIZE: usize = 100;
    let (timeout, limit) = if startup { (0, PAGE_SIZE) } else { (POLL, 1) };
    let req = request(client, config, "getUpdates")
        .timeout(Duration::from_secs(timeout + 10))
        .json(&json!({"timeout":timeout, "limit":limit, "offset":offset,
            "allowed_updates":["message","callback_query"]}));

    if startup {
        // Stream only IDs while discarding the backlog. A repeated offset can
        // shrink a page to one update, even when more are waiting.
        #[derive(serde::Deserialize)]
        struct Queued {
            update_id: i64,
        }
        let page = match fetch::<Vec<Queued>>(req, 8 * 1024 * 1024) {
            Ok(page) => page,
            Err(result) => return result,
        };
        let next = match page.last() {
            Some(last) if (offset..i64::MAX).contains(&last.update_id) => last.update_id + 1,
            Some(_) => return Poll::Retry(RETRY),
            None => offset,
        };
        return Poll::Baseline {
            offset: next,
            ready: page.len() != 1 && page.len() < PAGE_SIZE,
        };
    }
    match fetch::<Vec<Value>>(req, 256 * 1024) {
        Ok(updates) => updates
            .into_iter()
            .next()
            .map(Poll::Update)
            .unwrap_or(Poll::Retry(Duration::from_secs(1))),
        Err(result) => result,
    }
}

struct Deferred {
    at: Instant,
    method: &'static str,
    body: Value,
}

// Polls must not wait behind a rate-limited reply. Schedule the single
// retry on the monitor clock and use the proxy that is active at that time.
#[derive(Clone, Default)]
struct Replies(Arc<Mutex<Outbox>>);

#[derive(Default)]
struct Outbox {
    pending: Vec<Deferred>,
    sending: bool,
}

impl Replies {
    fn post(
        &self,
        client: &Client,
        config: &Telegram,
        method: &'static str,
        body: Value,
        wake: &mpsc::SyncSender<()>,
    ) {
        // Never log a request error: its URL contains the bot token.
        let Ok(response) = request(client, config, method)
            .timeout(RETRY)
            .json(&body)
            .send()
        else {
            return;
        };
        let status = response.status();
        let result: Value = serde_json::from_reader(response.take(65536)).unwrap_or_default();
        if status.as_u16() != 429 && result["error_code"] != 429 {
            return;
        }
        let delay = result["parameters"]["retry_after"]
            .as_u64()
            .unwrap_or(RETRY.as_secs())
            .min(86400);
        let mut queue = self.0.lock().unwrap();
        if queue.pending.len() < 16 {
            queue.pending.push(Deferred {
                at: Instant::now() + Duration::from_secs(delay),
                method,
                body,
            });
            let _ = wake.try_send(());
        }
    }

    fn drive(
        &self,
        client: &Client,
        config: &Telegram,
        wake: &mpsc::SyncSender<()>,
    ) -> Option<Instant> {
        let mut queue = self.0.lock().unwrap();
        if queue.sending {
            return None;
        }
        let (index, next) = queue
            .pending
            .iter()
            .enumerate()
            .min_by_key(|(_, reply)| reply.at)?;
        if next.at > Instant::now() {
            return Some(next.at);
        }
        let reply = queue.pending.remove(index);
        let client = client.clone();
        let config = config.clone();
        let pending = self.0.clone();
        let wake = wake.clone();
        queue.sending = std::thread::Builder::new()
            .name("telegram-retry".into())
            .spawn(move || {
                let _ = request(&client, &config, reply.method)
                    .timeout(RETRY)
                    .json(&reply.body)
                    .send();
                pending.lock().unwrap().sending = false;
                let _ = wake.try_send(());
            })
            .is_ok();
        if queue.sending {
            None
        } else {
            Some(Instant::now() + RETRY)
        }
    }
}

#[derive(Default)]
pub(super) struct Bot {
    config: Option<Telegram>,
    worker: Option<mpsc::Receiver<Poll>>,
    retry: Option<Instant>,
    replies: Replies,
    next_reply: Option<Instant>,
    blocked: bool,
    initialized: bool,
    username: Option<String>,
    offset: i64,
    reply: Option<Value>,
    menu: Option<Menu>,
}

impl Bot {
    pub(super) fn status(&self, settings: &Settings) -> TelegramControl {
        if !settings.telegram.as_ref().is_some_and(|t| t.control) {
            TelegramControl::Disabled
        } else if self.blocked {
            TelegramControl::Conflict
        } else {
            TelegramControl::Running
        }
    }

    pub(super) fn reload(&mut self, settings: &Settings) -> TelegramControl {
        // A successful reload explicitly retries a stopped channel, even
        // if the new settings are identical. Leave a healthy poll alone.
        if self.blocked {
            *self = Self::default();
        }
        self.status(settings)
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.retry.into_iter().chain(self.next_reply).min()
    }

    pub(super) fn drive(
        &mut self,
        settings: &Settings,
        client: Option<&Client>,
        wake: &mpsc::SyncSender<()>,
    ) {
        let config = settings.telegram.as_ref().filter(|t| t.control);
        if self.config.as_ref() != config {
            // Finish any old request before starting another poll on the same token.
            if self.worker.is_some() {
                return;
            }
            *self = Self {
                config: config.cloned(),
                ..Self::default()
            };
        }
        let Some(config) = config else { return };
        self.next_reply = client.and_then(|c| self.replies.drive(c, config, wake));
        if self.blocked || self.worker.is_some() || self.retry.is_some_and(|t| t > Instant::now()) {
            return;
        }
        self.retry = None;
        let Some(client) = client.cloned() else {
            return;
        };
        let wake = wake.clone();
        let config = config.clone();
        let reply = self.reply.take();
        let replies = self.replies.clone();
        let offset = self.offset;
        let startup = !self.initialized;
        let username = self.username.clone();
        let w = alerts(settings.language);
        let (tx, rx) = mpsc::channel();
        if std::thread::Builder::new()
            .name("telegram".into())
            .spawn(move || {
                if let Some(body) = reply {
                    replies.post(&client, &config, "sendMessage", body, &wake);
                }
                let result = if username.is_some() {
                    poll(&client, &config, offset, startup)
                } else {
                    identify(&client, &config)
                };
                match &result {
                    Poll::Conflict => {
                        replies.0.lock().unwrap().pending.clear();
                        let _ = tx.send(Poll::Conflict);
                        let _ = wake.try_send(());
                        replies.post(
                            &client,
                            &config,
                            "sendMessage",
                            json!({"chat_id":config.chat_id,"text":w.bot_conflict}),
                            &wake,
                        );
                        return;
                    }
                    Poll::Update(update)
                        if authorized(&config, update, username.as_deref()).is_some() =>
                    {
                        if let Some(id) = update["callback_query"]["id"].as_str() {
                            replies.post(
                                &client,
                                &config,
                                "answerCallbackQuery",
                                json!({"callback_query_id":id}),
                                &wake,
                            );
                        }
                    }
                    _ => {}
                }
                let _ = tx.send(result);
                let _ = wake.try_send(());
            })
            .is_ok()
        {
            self.worker = Some(rx);
        } else {
            self.retry = Some(Instant::now() + RETRY);
        }
    }

    pub(super) fn receive(
        &mut self,
        control: &mut Control,
        paths: &Paths,
        settings: &mut Settings,
        state: &mut State,
        nodes: &[Node],
    ) -> Option<Action> {
        let result = match self.worker.as_ref()?.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => Poll::Retry(RETRY),
        };
        self.worker = None;
        let config = settings.telegram.as_ref().filter(|t| t.control)?;
        if self.config.as_ref() != Some(config) {
            return None;
        }
        let w = alerts(settings.language);
        let update = match result {
            Poll::Identity(username) => {
                self.username = Some(username);
                return None;
            }
            Poll::Baseline { offset, ready } => {
                self.offset = offset;
                self.initialized = ready;
                return None;
            }
            Poll::Update(value) => value,
            Poll::Retry(delay) => {
                self.retry = Some(Instant::now() + delay);
                return None;
            }
            Poll::Conflict => {
                self.blocked = true;
                eprintln!("{}", w.bot_conflict);
                return None;
            }
        };
        let id = update["update_id"].as_i64()?;
        if id < self.offset {
            return None;
        }
        self.offset = id.checked_add(1)?;
        let (owner, data) = authorized(config, &update, self.username.as_deref())?;
        let chat = config.chat_id.clone();
        let command = match data {
            "pw:status" => Some(Command::Status),
            "pw:nodes" => Some(Command::Nodes(0)),
            _ => self.take_action(owner, data),
        };
        let mut menu = Menu {
            owner,
            created: Instant::now(),
            actions: vec![],
        };
        let mut keys = navigation(w);
        let mut action = Action::None;
        let text = match command {
            Some(Command::Status) => status_panel(&mut menu, &mut keys, settings, state),
            Some(Command::Nodes(start)) => {
                node_page(&mut menu, &mut keys, settings, state, nodes, start)
            }
            Some(Command::Select(ref n, _)) if !nodes.contains(n) => w.bot_expired.to_owned(),
            Some(command) => {
                let (path, body, selected) = match command {
                    Command::Auto => ("/v1/route", json!({"node":"auto"}), None),
                    Command::Refresh => ("/v1/refresh", json!({}), None),
                    Command::Pause => ("/v1/pause", json!({}), None),
                    Command::Resume => ("/v1/resume", json!({}), None),
                    Command::Select(n, choice) => (
                        "/v1/route",
                        json!({"node":n.name,"sessions":choice}),
                        Some(n),
                    ),
                    Command::Status | Command::Nodes(_) => unreachable!(),
                };
                match control.change(path, body, paths, settings, state, nodes) {
                    Ok(next) => {
                        action = next;
                        w.bot_accepted.to_owned()
                    }
                    Err((_, error))
                        if error["error"] == "sessions_choice_required" && selected.is_some() =>
                    {
                        let n = selected.unwrap();
                        let name = safe_label(&n.name, w.unnamed);
                        keys.insert(
                            0,
                            json!([
                                menu.add(
                                    w.bot_keep,
                                    Command::Select(n.clone(), Some(crate::relay::Choice::Keep))
                                ),
                                menu.add(
                                    w.bot_close,
                                    Command::Select(n, Some(crate::relay::Choice::Close))
                                )
                            ]),
                        );
                        format!("{name}\n{}: {}", w.bot_sessions, error["active_sessions"])
                    }
                    Err(_) => w.bot_failed.to_owned(),
                }
            }
            None => w.bot_expired.to_owned(),
        };
        if !menu.actions.is_empty() {
            self.menu = Some(menu);
        }
        self.reply = Some(json!({
            "chat_id": chat,
            "text": text,
            "reply_markup": {"inline_keyboard": keys},
            "link_preview_options": {"is_disabled": true}
        }));
        Some(action)
    }

    fn take_action(&mut self, owner: u64, data: &str) -> Option<Command> {
        let panel = self.menu.as_ref()?;
        if panel.owner != owner || panel.created.elapsed() > Duration::from_secs(300) {
            return None;
        }
        let index = panel.actions.iter().position(|(id, _)| id == data)?;
        Some(self.menu.take()?.actions.swap_remove(index).1)
    }
}

fn authorized<'a>(
    config: &Telegram,
    update: &'a Value,
    username: Option<&str>,
) -> Option<(u64, &'a str)> {
    let cb = &update["callback_query"];
    let (message, sender, data) = if cb.is_object() {
        let msg = &cb["message"];
        let bot_id = config.token.split_once(':')?.0.parse::<u64>().ok()?;
        if msg["from"]["id"].as_u64()? != bot_id || cb["id"].as_str()?.is_empty() {
            return None;
        }
        (msg, &cb["from"], cb["data"].as_str()?)
    } else {
        let msg = &update["message"];
        let text = msg["text"].as_str()?;
        let command = match text.split_once('@') {
            Some((cmd, to)) if to.eq_ignore_ascii_case(username?) => cmd,
            Some(_) => return None,
            None => text,
        };
        let data = match command {
            "/start" | "/help" | "/status" => "pw:status",
            "/nodes" => "pw:nodes",
            _ => return None,
        };
        (msg, &msg["from"], data)
    };
    let owner = sender["id"].as_u64()?;
    (config.control
        && owner != 0
        && sender["is_bot"] == false
        && message["chat"]["id"].as_i64()?.to_string() == config.chat_id)
        .then_some((owner, data))
}

fn status_panel(
    menu: &mut Menu,
    keys: &mut Vec<Value>,
    settings: &Settings,
    state: &State,
) -> String {
    let w = alerts(settings.language);
    keys.push(json!([
        menu.add(w.bot_auto, Command::Auto),
        menu.add(w.bot_refresh, Command::Refresh)
    ]));
    keys.push(json!([if state.paused {
        menu.add(w.bot_resume, Command::Resume)
    } else {
        menu.add(w.bot_pause, Command::Pause)
    }]));
    let active = state
        .active
        .as_deref()
        .map(|n| safe_label(n, w.unnamed))
        .unwrap_or_else(|| {
            if state.main_direct {
                w.direct.into()
            } else {
                w.stopped.into()
            }
        });
    let up = state
        .nodes
        .values()
        .filter(|n| n.available == Some(true))
        .count();
    let mut text = format!(
        "{}\n{}: {active}\n{}: {up} {} {}",
        safe_label(&settings.instance_name, "Proxywatch"),
        w.route,
        w.available,
        w.of,
        state.nodes.len()
    );
    if state.internet == Some(false) {
        text.push_str(&format!("\n{}", w.internet_down));
    }
    if state.paused {
        text.push_str(&format!("\n{}", w.bot_paused));
    }
    if state.last_probe == Some(false) {
        text.push_str(&format!("\n{}", w.route_probe_failed));
    }
    text
}

fn node_page(
    menu: &mut Menu,
    keys: &mut Vec<Value>,
    settings: &Settings,
    state: &State,
    nodes: &[Node],
    start: usize,
) -> String {
    let w = alerts(settings.language);
    let mut text = w.node_states.to_owned();
    for (i, node) in nodes.iter().enumerate().skip(start).take(PAGE) {
        let name = safe_label(&node.name, w.unnamed);
        let health = state.nodes.get(&node.name);
        let status = match health.and_then(|h| h.available) {
            Some(true) => w.up,
            Some(false) => health
                .and_then(|h| h.failure_stage)
                .map_or(w.down, |stage| w.failure(stage)),
            None => w.bot_waiting,
        };
        let label = format!("{}. {name}", i + 1);
        text.push_str(&format!("\n{label}: {status}"));
        if node.name != "auto"
            && settings.can_pin_main(&node.name)
            && !settings.excluded_nodes.contains(&node.name)
        {
            keys.push(json!([
                menu.add(&label, Command::Select(node.clone(), None))
            ]));
        }
    }
    let mut pages = vec![];
    if start > 0 {
        pages.push(menu.add(w.bot_previous, Command::Nodes(start.saturating_sub(PAGE))));
    }
    if start + PAGE < nodes.len() {
        pages.push(menu.add(w.bot_next, Command::Nodes(start + PAGE)));
    }
    if !pages.is_empty() {
        keys.push(Value::Array(pages));
    }
    text
}

#[cfg(test)]
#[path = "../../tests/unit/telegram.rs"]
mod tests;
