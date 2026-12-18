//! Optional control on the monitor's existing command path. All Bot API calls
//! borrow the same proxied client as notifications, including long polls.
mod services;
mod shared;

use super::{Action, Node, Paths, Settings, State, control::Control};
use crate::{
    alert_text::{AlertText, alerts},
    notifications::safe_label,
    relay::Choice,
    storage::{Telegram, TelegramControl},
};
use reqwest::blocking::{Client, RequestBuilder};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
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

pub(crate) fn keyboard(keys: Vec<Value>, shared: bool, name: &str) -> Value {
    let tag = shared.then(|| shared::tag(name));
    let mut rows = Vec::with_capacity(keys.len());
    for mut row in keys {
        let buttons = row.as_array_mut().expect("inline keyboard row");
        if let Some(tag) = &tag {
            for key in buttons.iter_mut() {
                if let Some(data) = key["callback_data"].as_str() {
                    key["callback_data"] = shared::encode(tag, data).into();
                }
            }
        }
        // Preserve the panel's grouping, including one row per node.
        if buttons.len() > 2
            || (buttons.len() == 2
                && buttons.iter().any(|key| {
                    key["text"]
                        .as_str()
                        .is_none_or(|label| label.chars().count() > 12)
                }))
        {
            rows.extend(buttons.drain(..).map(|key| Value::Array(vec![key])));
        } else {
            rows.push(row);
        }
    }
    json!({"inline_keyboard":rows})
}

enum Command {
    Status,
    Nodes(usize),
    Services(usize),
    ServiceNodes(String, usize),
    Select(Route, Option<Choice>),
    Refresh,
    Pause,
    Resume,
}

#[derive(Clone)]
struct Route {
    service: Option<String>,
    node: Option<Node>,
}

impl Route {
    fn select(service: Option<&str>, node: Option<&Node>) -> Command {
        Command::Select(
            Self {
                service: service.map(str::to_owned),
                node: node.cloned(),
            },
            None,
        )
    }

    fn path(&self) -> String {
        self.service.as_ref().map_or_else(
            || "/v1/route".to_owned(),
            |name| format!("/v1/services/{name}/route"),
        )
    }

    fn target(&self) -> &str {
        self.node.as_ref().map_or("auto", |n| &n.name)
    }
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
    Batch(Vec<Value>),
    Empty,
    Retry(Duration),
    Conflict,
}

#[derive(serde::Deserialize)]
struct Response<T> {
    ok: bool,
    result: Option<T>,
    error_code: Option<u16>,
    description: Option<String>,
    parameters: Option<Value>,
}

fn fetch<T: serde::de::DeserializeOwned>(
    request: RequestBuilder,
    limit: u64,
    shared: bool,
) -> Result<T, Poll> {
    let transient = || {
        if shared {
            Poll::Empty
        } else {
            Poll::Retry(RETRY)
        }
    };
    let response = request.send().map_err(|_| transient())?;
    let status = response.status();
    let body: Response<T> =
        serde_json::from_reader(BufReader::new(response.take(limit))).map_err(|_| {
            if status.as_u16() == 409 {
                Poll::Conflict
            } else {
                transient()
            }
        })?;
    if status.as_u16() == 409 || body.error_code == Some(409) {
        return Err(
            if shared && body.description.as_deref().is_some_and(shared::collision) {
                Poll::Empty
            } else {
                Poll::Conflict
            },
        );
    }
    if status.is_success() && body.ok {
        return body.result.ok_or_else(transient);
    }
    if shared && status.as_u16() != 429 && body.error_code != Some(429) {
        return Err(Poll::Empty);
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
    match fetch::<User>(req, 64 * 1024, false) {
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
        let page = match fetch::<Vec<Queued>>(req, 8 * 1024 * 1024, false) {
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
    match fetch::<Vec<Value>>(req, 256 * 1024, false) {
        Ok(updates) => updates
            .into_iter()
            .next()
            .map(Poll::Update)
            .unwrap_or(Poll::Retry(Duration::from_secs(1))),
        Err(result) => result,
    }
}

fn shared_poll(client: &Client, config: &Telegram, offset: Option<i64>) -> Poll {
    let mut query =
        json!({"timeout":0, "limit":100, "allowed_updates":["message","callback_query"]});
    if let Some(id) = offset {
        query["offset"] = id.into();
    }
    let req = request(client, config, "getUpdates")
        .timeout(RETRY)
        .json(&query);
    match fetch(req, 8 * 1024 * 1024, true) {
        Ok(page) => Poll::Batch(page),
        Err(result) => result,
    }
}

struct Deferred {
    retry: bool,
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
    fn schedule(&self, method: &'static str, body: Value, delay: Duration) {
        let mut queue = self.0.lock().unwrap();
        if queue.pending.len() < 256 {
            queue.pending.push(Deferred {
                at: Instant::now() + delay,
                method,
                body,
                retry: false,
            });
        }
    }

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
        if queue.pending.len() < 256 {
            queue.pending.push(Deferred {
                retry: true,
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
        let pending = self.clone();
        let wake = wake.clone();
        queue.sending = std::thread::Builder::new()
            .name("telegram-retry".into())
            .spawn(move || {
                if reply.retry {
                    let _ = request(&client, &config, reply.method)
                        .timeout(RETRY)
                        .json(&reply.body)
                        .send();
                } else {
                    pending.post(&client, &config, reply.method, reply.body, &wake);
                }
                pending.0.lock().unwrap().sending = false;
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
    queue: shared::Queue,
    inbox: VecDeque<shared::Address>,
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
        if !self.inbox.is_empty() {
            return Some(Instant::now());
        }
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
        let confirmed = self.queue.offset(Instant::now());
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
                let result = if username.is_none() {
                    identify(&client, &config)
                } else if config.shared {
                    shared_poll(&client, &config, confirmed)
                } else {
                    poll(&client, &config, offset, startup)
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
        let config = settings.telegram.as_ref().filter(|t| t.control);
        if self.config.as_ref() != config {
            self.inbox.clear();
            if let Some(worker) = &self.worker
                && !matches!(worker.try_recv(), Err(mpsc::TryRecvError::Empty))
            {
                self.worker = None;
            }
            return None;
        }
        let config = config?;
        let w = alerts(settings.language);
        let address = match self.inbox.pop_front() {
            Some(address) => address,
            None => self.receive_update(settings, config, w, state)?,
        };
        let owner = address.owner;
        let data = address.data.as_str();
        let chat = config.chat_id.clone();
        let shared = config.shared;
        let command = match data {
            "pw:status" => Some(Command::Status),
            "pw:nodes" => Some(Command::Nodes(0)),
            "pw:services" => Some(Command::Services(0)),
            _ => self.take_action(owner, data),
        };
        let mut menu = Menu {
            owner,
            created: Instant::now(),
            actions: vec![],
        };
        let mut keys = navigation(w);
        if !settings.services.is_empty() && !matches!(command, Some(Command::Services(_))) {
            keys.push(json!([button(w.bot_services, "pw:services")]));
        }
        let mut action = Action::None;
        let text = match command {
            Some(Command::Status) => status_panel(&mut menu, &mut keys, settings, state),
            Some(Command::Nodes(start)) => {
                node_page(&mut menu, &mut keys, settings, state, nodes, start)
            }
            Some(Command::Services(start)) => {
                services::list(&mut menu, &mut keys, settings, state, start)
            }
            Some(Command::ServiceNodes(name, start)) => {
                services::nodes(&mut menu, &mut keys, settings, nodes, &name, start)
            }
            Some(Command::Select(ref route, _))
                if route.node.as_ref().is_some_and(|n| !nodes.contains(n)) =>
            {
                w.bot_unknown_node.to_owned()
            }
            Some(command) => {
                let (path, body, selected) = match command {
                    Command::Refresh => ("/v1/refresh".into(), json!({}), None),
                    Command::Pause => ("/v1/pause".into(), json!({}), None),
                    Command::Resume => ("/v1/resume".into(), json!({}), None),
                    Command::Select(route, choice) => (
                        route.path(),
                        json!({"node":route.target(),"sessions":choice}),
                        Some(route),
                    ),
                    _ => unreachable!(),
                };
                match control.change(&path, body, paths, settings, state, nodes) {
                    Ok(next) => {
                        action = next;
                        if let Some(service) = selected.and_then(|r| r.service) {
                            format!(
                                "{}\n{}",
                                safe_label(&service, w.service),
                                w.bot_service_accepted
                            )
                        } else {
                            w.bot_accepted.to_owned()
                        }
                    }
                    Err((_, error)) => match (error["error"].as_str(), selected) {
                        (Some("sessions_choice_required"), Some(route)) => {
                            let mut name = safe_label(route.target(), w.unnamed);
                            if let Some(service) = &route.service {
                                name = format!("{} → {name}", safe_label(service, w.service));
                            }
                            keys.insert(
                                0,
                                json!([
                                    menu.add(
                                        w.bot_keep,
                                        Command::Select(route.clone(), Some(Choice::Keep))
                                    ),
                                    menu.add(
                                        w.bot_close,
                                        Command::Select(route, Some(Choice::Close))
                                    )
                                ]),
                            );
                            format!("{name}\n{}: {}", w.bot_sessions, error["active_sessions"])
                        }
                        (Some("unknown_service"), _) => w.bot_unknown_service.to_owned(),
                        (Some("unknown_node"), _) => w.bot_unknown_node.to_owned(),
                        (Some("filtered_pin"), _) => w.bot_filtered.to_owned(),
                        (Some("conflicting_pins"), _) => w.bot_pins_conflict.to_owned(),
                        _ => w.bot_failed.to_owned(),
                    },
                }
            }
            None => w.bot_expired.to_owned(),
        };
        if !menu.actions.is_empty() {
            self.menu = Some(menu);
        }
        let body = json!({
            "chat_id": chat,
            "text": text,
            "reply_markup": keyboard(keys,shared,&settings.instance_name),
            "link_preview_options": {"is_disabled": true}
        });
        if shared {
            let delay = if address.targeted {
                Duration::ZERO
            } else {
                Duration::from_millis(u64::from(shared::jitter()))
            };
            self.replies.schedule("sendMessage", body, delay);
        } else {
            self.reply = Some(body);
        }
        Some(action)
    }

    fn receive_update(
        &mut self,
        settings: &Settings,
        config: &Telegram,
        w: &AlertText,
        state: &mut State,
    ) -> Option<shared::Address> {
        let result = match self.worker.as_ref()?.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => Poll::Retry(RETRY),
        };
        self.worker = None;
        let now = Instant::now();
        match result {
            Poll::Identity(username) => self.username = Some(username),
            Poll::Baseline { offset, ready } => {
                self.offset = offset;
                self.initialized = ready;
            }
            Poll::Update(update) => {
                let id = update["update_id"].as_i64()?;
                if id < self.offset {
                    return None;
                }
                self.offset = id.checked_add(1)?;
                let (owner, data) = authorized(config, &update, self.username.as_deref())?;
                return Some(shared::Address {
                    owner,
                    data: data.to_owned(),
                    targeted: true,
                    expired: false,
                });
            }
            Poll::Batch(page) => {
                let count = page.len();
                let username = self.username.as_deref()?;
                let bot = shared::tag(config.token.split_once(':')?.0);
                let at = super::now().ok()?;
                if self.queue.latest().is_none()
                    && let Some((saved, id, when)) = &state.telegram_cursor
                    && saved == &bot
                    && at.abs_diff(*when) < 86400
                {
                    self.queue.restore(*id);
                }
                let previous = self.queue.latest();
                let updates = self.queue.page(now, page);
                if self.queue.latest() != previous {
                    state.telegram_cursor = Some((bot, self.queue.latest()?, at));
                }
                for update in updates {
                    let Some(address) =
                        shared::address(config, &update, username, &settings.instance_name)
                    else {
                        continue;
                    };
                    if address.targeted {
                        self.queue.accelerate(now);
                    }
                    if let Some(id) = update["callback_query"]["id"].as_str() {
                        let mut answer = json!({"callback_query_id":id});
                        if address.expired {
                            answer["text"] = w.bot_expired.into();
                        }
                        self.replies
                            .schedule("answerCallbackQuery", answer, Duration::ZERO);
                    }
                    if !address.expired {
                        self.inbox.push_back(address);
                    }
                }
                self.retry = Some(now + self.queue.delay(now, count, shared::jitter()));
                return self.inbox.pop_front();
            }
            Poll::Empty => self.retry = Some(now + self.queue.delay(now, 0, shared::jitter())),
            Poll::Retry(delay) => self.retry = Some(now + delay),
            Poll::Conflict => {
                self.blocked = true;
                eprintln!("{}", w.bot_conflict);
            }
        }
        None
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
        let text = if config.shared {
            text.split_whitespace().next()?
        } else {
            text
        };
        let command = match text.split_once('@') {
            Some((cmd, to)) if to.eq_ignore_ascii_case(username?) => cmd,
            Some(_) => return None,
            None => text,
        };
        let data = match command {
            "/start" | "/help" | "/status" => "pw:status",
            "/nodes" => "pw:nodes",
            "/services" => "pw:services",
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

fn main_route(state: &State, w: &AlertText) -> String {
    state
        .active
        .as_deref()
        .map(|n| safe_label(n, w.unnamed))
        .unwrap_or_else(|| {
            if state.main_direct {
                w.direct.into()
            } else {
                w.stopped.into()
            }
        })
}

fn status_panel(
    menu: &mut Menu,
    keys: &mut Vec<Value>,
    settings: &Settings,
    state: &State,
) -> String {
    let w = alerts(settings.language);
    keys.push(json!([
        menu.add(w.bot_auto, Route::select(None, None)),
        menu.add(w.bot_refresh, Command::Refresh)
    ]));
    keys.push(json!([if state.paused {
        menu.add(w.bot_resume, Command::Resume)
    } else {
        menu.add(w.bot_pause, Command::Pause)
    }]));
    let active = main_route(state, w);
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
    if settings.intercept.is_some() {
        text.push_str(&format!("\n{}", state.intercept.label(w)));
        if let Some(checks) = state.intercept_checks {
            for line in checks.lines(w) {
                text.push('\n');
                text.push_str(&line);
            }
        }
    }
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
    let mut text = if settings.telegram.as_ref().is_some_and(|t| t.shared) {
        format!(
            "{}\n{}",
            safe_label(&settings.instance_name, "Proxywatch"),
            w.node_states
        )
    } else {
        w.node_states.to_owned()
    };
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
            keys.push(json!([menu.add(&label, Route::select(None, Some(node)))]));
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

#[cfg(test)]
#[path = "../../tests/unit/telegram_shared.rs"]
mod shared_tests;
