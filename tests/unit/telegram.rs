use super::*;
use crate::{
    monitor::{Current, Measurement, Round},
    relay::Sessions,
    storage::FailureStage,
};
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::atomic::AtomicBool,
};

fn settings() -> Settings {
    Settings {
        language: crate::i18n::Language::En,
        subscription_url: "https://example.invalid/list".into(),
        instance_name: "test".into(),
        telegram: Some(Telegram {
            token: "123:synthetic".into(),
            chat_id: "-42".into(),
            control: true,
            shared: false,
        }),
        ..Default::default()
    }
}

#[test]
fn mobile_keyboard_keeps_short_pairs_and_splits_long_labels() {
    for (left, right, expected) in [
        ("абвгдежзийкл", "Refresh", 1),
        ("абвгдежзийклм", "Refresh", 2),
        ("Auto", "Refresh subscriptions", 2),
    ] {
        let pair = json!([button(left, "a"), button(right, "b")]);
        let panel = keyboard(vec![pair], false, "");
        let rows = panel["inline_keyboard"].as_array().unwrap();
        assert_eq!(rows.len(), expected);
        let buttons: Vec<_> = rows
            .iter()
            .flat_map(|row| row.as_array().unwrap())
            .collect();
        assert_eq!(buttons, [&button(left, "a"), &button(right, "b")]);
    }
}

#[test]
fn phone_panels_fit_in_both_languages() {
    use crate::i18n::Language;
    for language in [Language::En, Language::Ru] {
        let settings = Settings {
            language,
            ..settings()
        };
        let w = alerts(language);
        let mut menu = Menu {
            owner: 1,
            created: Instant::now(),
            actions: vec![],
        };
        for paused in [false, true] {
            let mut keys = navigation(w);
            let state = State {
                paused,
                ..State::default()
            };
            status_panel(&mut menu, &mut keys, &settings, &state);
            let panel = keyboard(keys, true, "test");
            let rows = &panel["inline_keyboard"];
            assert_eq!(rows[0][0]["text"], w.bot_status);
            assert_eq!(rows[0][1]["text"], w.bot_nodes);
            assert_eq!(rows[1][0]["text"], w.bot_auto);
            assert_eq!(rows[1][1]["text"], w.bot_refresh);
            assert_eq!(
                rows[2][0]["text"],
                if paused { w.bot_resume } else { w.bot_pause }
            );
            for row in rows.as_array().unwrap() {
                for key in row.as_array().unwrap() {
                    assert!(key["text"].as_str().unwrap().chars().count() <= 12);
                }
            }
        }
        let nodes = ["A", "B"].map(|name| Node {
            name: name.into(),
            outbound: Value::Null,
        });
        let mut keys = vec![];
        node_page(
            &mut menu,
            &mut keys,
            &settings,
            &State::default(),
            &nodes,
            0,
        );
        let panel = keyboard(keys, false, "");
        let rows = panel["inline_keyboard"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.as_array().unwrap().len() == 1));
    }
}

fn click(id: i64, data: &str) -> Value {
    json!({"update_id": id, "callback_query":{"id":"callback","data":data,
        "message":{"chat":{"id":-42},"from":{"id":123,"is_bot":true}},
        "from":{"id":45,"is_bot":false}}})
}

// The unit-test Bot API hostname is reserved. Only this loopback HTTP proxy
// can answer requests. No DNS, tokens, listening service or real chat needed.
fn accept(listener: &TcpListener, method: &str) -> (TcpStream, Value) {
    let (socket, peer) = listener.accept().unwrap();
    assert!(peer.ip().is_loopback());
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(&socket);
    let mut request = String::new();
    reader.read_line(&mut request).unwrap();
    assert!(request.starts_with(&format!(
        "POST http://api.telegram.invalid/bot123:synthetic/{method} "
    )));
    let mut size = 0;
    loop {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        if let Some(len) = line.to_lowercase().strip_prefix("content-length: ") {
            size = len.trim().parse::<u64>().unwrap();
        }
    }
    let body: Value = serde_json::from_reader(reader.take(size)).unwrap();
    (socket, body)
}

fn respond(mut socket: TcpStream, code: u16, response: Value) {
    let reply = response.to_string();
    write!(socket,"HTTP/1.1 {code} Test\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}",reply.len()).unwrap();
}

fn message(id: i64, text: &str) -> Value {
    json!({"update_id":id, "message":{"chat":{"id":-42},"from":{"id":45,"is_bot":false},"text":text}})
}

fn startup(listener: &TcpListener) {
    let (socket, _) = accept(listener, "getMe");
    respond(
        socket,
        200,
        json!({"ok":true,"result":{"username":"WatcherBot"}}),
    );
    let (socket, body) = accept(listener, "getUpdates");
    assert_eq!(body["offset"], 0);
    assert_eq!(body["timeout"], 0);
    assert_eq!(body["limit"], 100);
    let queued: Vec<_> = (3..8).map(|id| message(id, "/status")).collect();
    respond(socket, 200, json!({"ok":true,"result":queued}));

    // Stale commands and commands for another bot both stay silent.
    let (socket, body) = accept(listener, "getUpdates");
    assert_eq!(body["offset"], 8);
    respond(
        socket,
        200,
        json!({"ok":true,"result":[message(8, "/status@OtherBot")]}),
    );

    let (socket, body) = accept(listener, "getUpdates");
    assert_eq!(body["offset"], 9);
    assert_eq!(body["timeout"], POLL);
    respond(
        socket,
        200,
        json!({"ok":true,"result":[message(9, "/status@watcherbot")]}),
    );
    let (socket, body) = accept(listener, "sendMessage");
    assert!(body["text"].as_str().unwrap().contains("Current"));
    respond(socket, 200, json!({"ok":true,"result":true}));
}

fn bot_api(listener: TcpListener) {
    let mut button = String::new();
    let mut index = 0;
    let w = alerts(crate::i18n::Language::En);
    for method in [
        "sendMessage",
        "getUpdates",
        "answerCallbackQuery",
        "sendMessage",
        "getUpdates",
        "answerCallbackQuery",
        "sendMessage",
        "getUpdates",
        "answerCallbackQuery",
        "sendMessage",
        "getUpdates",
        "sendMessage",
    ] {
        let (socket, body) = accept(&listener, method);
        let mut code = 200;
        let mut response = json!({"ok":true,"result":true});
        match method {
            "sendMessage" => {
                assert_eq!(body["chat_id"], "-42");
                assert!(!body.to_string().contains("hidden-credential"));
                let text = body["text"].as_str().unwrap();
                let keys = &body["reply_markup"]["inline_keyboard"];
                match index {
                    0 => {
                        assert!(text.contains("Failed"));
                        assert_eq!(keys[0][1]["text"], w.bot_nodes);
                        button = keys[0][1]["callback_data"].as_str().unwrap().into();
                    }
                    1 => {
                        assert!(text.contains(w.stage_handshake));
                        assert!(keys[3][0]["text"].as_str().unwrap().contains("Target"));
                        button = keys[3][0]["callback_data"].as_str().unwrap().into();
                    }
                    2 => {
                        assert!(text.contains("1"));
                        assert_eq!(keys[0][0]["text"], w.bot_keep);
                        assert_eq!(keys[0][1]["text"], w.bot_close);
                        button = keys[0][0]["callback_data"].as_str().unwrap().into();
                    }
                    3 => assert_eq!(text, w.bot_accepted),
                    4 => assert_eq!(text, w.bot_conflict),
                    _ => unreachable!(),
                }
                assert!(button.len() <= 64);
            }
            "getUpdates" => {
                assert_eq!(body["timeout"], POLL);
                assert_eq!(body["offset"], 10 + index);
                assert_eq!(
                    body["allowed_updates"],
                    json!(["message", "callback_query"])
                );
                index += 1;
                if index == 4 {
                    code = 409;
                    response = json!({"ok":false,"error_code":409});
                } else {
                    response["result"] = json!([click(index + 9, &button)]);
                }
            }
            _ => assert_eq!(body["callback_query_id"], "callback"),
        }
        respond(socket, code, response);
        if method == "sendMessage" && index == 0 {
            startup(&listener);
        }
    }
}

fn loopback() -> anyhow::Result<(TcpListener, Client)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let client = Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!(
            "http://{}",
            listener.local_addr()?
        ))?)
        .build()?;
    Ok((listener, client))
}

#[test]
fn startup_survives_retry_compressed_and_full_pages() -> anyhow::Result<()> {
    let (listener, client) = loopback()?;
    let api = std::thread::spawn(move || {
        let (socket, _) = accept(&listener, "getUpdates");
        respond(
            socket,
            429,
            json!({"ok":false,"parameters":{"retry_after":17}}),
        );
        for (offset, ids) in [(0, 1..2), (2, 2..102), (102, 102..102)] {
            let (socket, body) = accept(&listener, "getUpdates");
            assert_eq!(body["timeout"], 0);
            assert_eq!(body["offset"], offset);
            let queued: Vec<_> = ids.map(|i| click(i, "pw:status")).collect();
            respond(socket, 200, json!({"ok":true,"result":queued}));
        }
    });
    let config = settings().telegram.unwrap();
    assert!(matches!(poll(&client, &config, 0, true), Poll::Retry(d) if d.as_secs() == 17));
    for (start, end, done) in [(0, 2, false), (2, 102, false), (102, 102, true)] {
        assert!(matches!(poll(&client, &config, start, true),
            Poll::Baseline {offset, ready} if offset == end && ready == done));
    }
    api.join().unwrap();
    Ok(())
}

fn rescan(
    settings: &Settings,
    nodes: &[Node],
    state: &mut State,
    current: &mut Option<Current<String>>,
    failed: bool,
) {
    Round {
        balanced: vec![],
        unresolved: &Default::default(),
        nodes,
        settings,
        scan_reserves: true,
        threshold: 1,
        stop: &AtomicBool::new(false),
    }
    .check(
        state,
        current,
        |_| Ok(1),
        |batch| {
            batch
                .iter()
                .map(|n| {
                    if failed && n.name == "Failed" {
                        Err(FailureStage::Handshake)
                    } else {
                        Ok(Measurement {
                            engine: n.name.clone(),
                            latency: if n.name == "Current" { 1 } else { 10 },
                        })
                    }
                })
                .collect()
        },
        |_, _| Ok(()),
        || Ok(1000),
    )
    .unwrap();
}

#[test]
fn telegram_control_smoke() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(dir.path().into()))?;
    let mut settings = settings();
    paths.save_settings(&settings)?;
    let nodes = ["Current", "Failed", "Target"].map(|name| Node {
        name: name.into(),
        outbound: json!({"password":"hidden-credential"}),
    });
    let mut state = State::default();
    let mut current = None;
    rescan(&settings, &nodes, &mut state, &mut current, false);
    state.pending.clear();
    let sessions = Sessions::default();
    let (_lease, deadline) = sessions.test_session("Current");
    let mut control = Control::new(sessions.clone());
    rescan(&settings, &nodes, &mut state, &mut current, true);
    assert_eq!(state.active.as_deref(), Some("Current"));
    assert_eq!(state.nodes["Failed"].available, Some(false));
    let (listener, client) = loopback()?;
    let api = std::thread::spawn(move || bot_api(listener));
    crate::notifications::deliver(
        &settings,
        state.pending.last().unwrap(),
        Some(&client),
        TelegramControl::Running,
    )?;
    let mut bot = Bot::default();
    let (wake, rx) = mpsc::sync_channel(1);
    bot.drive(&settings, None, &wake);
    assert!(bot.worker.is_none());
    for step in -4..4 {
        bot.drive(&settings, Some(&client), &wake);
        rx.recv_timeout(Duration::from_secs(8))?;
        let action = bot.receive(&mut control, &paths, &mut settings, &mut state, &nodes);
        match step {
            -4 => {
                assert!(action.is_none() && !bot.initialized);
                assert_eq!(bot.username.as_deref(), Some("WatcherBot"));
            }
            -3 | -2 => {
                assert!(action.is_none() && bot.reply.is_none());
                assert!(bot.initialized);
            }
            -1..=1 => {
                assert!(matches!(action, Some(Action::None)));
                assert!(settings.fixed_node.is_none());
                assert!(deadline.borrow().is_none());
            }
            2 => {
                assert!(matches!(action, Some(Action::Rescan)));
                rescan(&settings, &nodes, &mut state, &mut current, true);
                assert_eq!(state.active.as_deref(), Some("Target"));
                assert_eq!(current.as_ref().unwrap().engine, "Target");
                assert_eq!(sessions.counts()["Current"], 1);
                assert!(
                    deadline
                        .borrow()
                        .is_some_and(|at| at > tokio::time::Instant::now())
                );
                assert!(paths.load_settings()?.fixed_node.is_none());
            }
            _ => assert!(action.is_none() && bot.blocked),
        }
    }
    api.join().unwrap();
    bot.drive(&settings, Some(&client), &wake);
    assert!(bot.worker.is_none() && bot.deadline().is_none());

    // Reproduce the CLI reading a live snapshot after a conflict.
    let _lock = paths.lock()?;
    state.telegram_control = bot.status(&settings);
    paths.save_state(&mut state)?;
    let mut output = vec![];
    crate::automation::status(&paths, Some(&mut output))?;
    let report: Value = serde_json::from_slice(&output)?;
    assert_eq!(report["telegram_control"], "conflict");
    let (listener, client) = loopback()?;
    let api = std::thread::spawn(move || {
        let (socket, body) = accept(&listener, "sendMessage");
        assert!(body.get("reply_markup").is_none());
        respond(socket, 200, json!({"ok":true,"result":true}));
        let (socket, _) = accept(&listener, "getMe");
        respond(
            socket,
            200,
            json!({"ok":true,"result":{"username":"WatcherBot"}}),
        );
        let (socket, _) = accept(&listener, "getUpdates");
        respond(socket, 200, json!({"ok":true,"result":[]}));
        let (socket, _) = accept(&listener, "getUpdates");
        respond(
            socket,
            200,
            json!({"ok":true,"result":[message(20,"/status")]}),
        );
        let (socket, body) = accept(&listener, "sendMessage");
        assert!(body["text"].as_str().unwrap().contains("Target"));
        assert!(body["reply_markup"]["inline_keyboard"].is_array());
        respond(socket, 200, json!({"ok":true,"result":true}));
        let (socket, _) = accept(&listener, "getUpdates");
        respond(socket, 200, json!({"ok":true,"result":[]}));
    });
    crate::notifications::deliver(
        &settings,
        state.pending.last().unwrap(),
        Some(&client),
        state.telegram_control,
    )?;
    state.telegram_control = bot.reload(&settings);
    assert!(state.telegram_control == TelegramControl::Running);
    for _ in 0..4 {
        bot.drive(&settings, Some(&client), &wake);
        rx.recv_timeout(Duration::from_secs(8))?;
        bot.receive(&mut control, &paths, &mut settings, &mut state, &nodes);
    }
    api.join().unwrap();
    Ok(())
}

#[test]
fn legacy_config_never_polls_and_control_requires_an_exact_numeric_chat() {
    let mut cfg = settings();
    cfg.telegram = Some(
        serde_json::from_value(json!({"chat_id":"@channel","token":"123:synthetic"})).unwrap(),
    );
    assert!(cfg.validate_for_save().is_ok());
    let mut bot = Bot::default();
    let (wake, _) = mpsc::sync_channel(1);
    bot.drive(&cfg, Some(&Client::new()), &wake);
    assert!(bot.config.is_none() && bot.worker.is_none());
    assert!(
        serde_json::to_value(&cfg).unwrap()["telegram"]
            .get("control")
            .is_none()
    );
    cfg.telegram.as_mut().unwrap().control = true;
    for id in ["@channel", "0", "0123", " 123", "-1.0"] {
        cfg.telegram.as_mut().unwrap().chat_id = id.into();
        assert!(cfg.validate().is_err());
    }
    let cfg = settings().telegram.unwrap();
    let good = click(1, "pw:nodes");
    assert_eq!(authorized(&cfg, &good, None), Some((45, "pw:nodes")));
    for (field, value) in [
        ("/callback_query/message/chat/id", json!(42)),
        ("/callback_query/message/from/id", json!(999)),
        ("/callback_query/from/is_bot", json!(true)),
        ("/callback_query/from/id", Value::Null),
    ] {
        let mut bad = good.clone();
        *bad.pointer_mut(field).unwrap() = value;
        assert!(authorized(&cfg, &bad, None).is_none());
    }
    for (chat, command) in [
        (42, "/nodes"),
        (-42, "/reload"),
        (-42, "/pause"),
        (-42, "/v1/route"),
        (-42, "/status@"),
        (-42, "/status@WatcherBot@other"),
        (42, "/status@WatcherBot"),
    ] {
        let mut update = message(1, command);
        update["message"]["chat"]["id"] = json!(chat);
        assert!(authorized(&cfg, &update, Some("WatcherBot")).is_none());
    }
    for cmd in ["/nodes", "/nodes@WatcherBot"] {
        assert_eq!(
            authorized(&cfg, &message(1, cmd), Some("WatcherBot")),
            Some((45, "pw:nodes"))
        );
    }
}

#[test]
fn menu_binds_the_sender_and_rejects_reuse_expiry_and_stale_profiles() -> anyhow::Result<()> {
    let mut settings = settings();
    let mut state = State {
        status: "healthy".into(),
        active: Some("A".into()),
        ..Default::default()
    };
    let dir = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(dir.path().into()))?;
    let mut bot = Bot {
        config: settings.telegram.clone(),
        ..Bot::default()
    };
    let mut control = Control::default();
    let mut nodes = vec![Node {
        name: "B".into(),
        outbound: Value::Null,
    }];
    let mut serial = 0;
    let mut feed = |bot: &mut Bot, settings: &mut Settings, nodes: &[Node], data: &str| {
        serial += 1;
        let (tx, rx) = mpsc::channel();
        tx.send(Poll::Update(click(serial, data))).ok().unwrap();
        bot.worker = Some(rx);
        bot.receive(&mut control, &paths, settings, &mut state, nodes)
    };
    let get = |bot: &Bot, r: usize, i: usize| {
        bot.reply.as_ref().unwrap()["reply_markup"]["inline_keyboard"][r][i]["callback_data"]
            .as_str()
            .unwrap()
            .to_string()
    };
    feed(&mut bot, &mut settings, &nodes, "pw:nodes");
    let id = get(&bot, 1, 0);
    assert!(bot.take_action(77, &id).is_none());
    nodes[0].outbound = json!({"name":"changed"});
    assert!(matches!(
        feed(&mut bot, &mut settings, &nodes, &id),
        Some(Action::None)
    ));
    assert!(settings.fixed_node.is_none());
    assert!(bot.take_action(45, &id).is_none());
    feed(&mut bot, &mut settings, &nodes, "pw:status");
    let id = get(&bot, 1, 1);
    bot.menu.as_mut().unwrap().created -= Duration::from_secs(301);
    assert!(matches!(
        feed(&mut bot, &mut settings, &nodes, &id),
        Some(Action::None)
    ));
    settings.language = crate::i18n::Language::Ru;
    settings.fixed_node = Some("B".into());
    for (row, column, refresh) in [(1, 0, false), (2, 0, false), (2, 0, false), (1, 1, true)] {
        feed(&mut bot, &mut settings, &nodes, "pw:status");
        let id = get(&bot, row, column);
        let result = feed(&mut bot, &mut settings, &nodes, &id);
        assert!(if refresh {
            matches!(result, Some(Action::Refresh))
        } else {
            matches!(result, Some(Action::Rescan))
        });
        assert_eq!(
            bot.reply.as_ref().unwrap()["text"],
            alerts(settings.language).bot_accepted
        );
        assert!(matches!(
            feed(&mut bot, &mut settings, &nodes, &id),
            Some(Action::None)
        ));
    }
    assert!(settings.fixed_node.is_none());
    assert!(!state.paused);
    Ok(())
}

#[test]
fn rate_limited_reply_is_retried_once_through_the_current_proxy() -> anyhow::Result<()> {
    let (listener, client) = loopback()?;
    let (later, next_client) = loopback()?;
    let api = std::thread::spawn(move || {
        let error = json!({"ok":false, "error_code":429,"parameters":{"retry_after":17}});
        let (socket, body) = accept(&listener, "sendMessage");
        respond(socket, 429, error.clone());
        let (socket, second) = accept(&later, "sendMessage");
        assert_eq!(second, body);
        respond(socket, 429, error);
    });
    let replies = Replies::default();
    let config = settings().telegram.unwrap();
    let (wake, rx) = mpsc::sync_channel(1);
    let started = Instant::now();
    replies.post(
        &client,
        &config,
        "sendMessage",
        json!({"text":"test"}),
        &wake,
    );
    rx.recv_timeout(Duration::from_secs(5))?;
    let at = replies.drive(&client, &config, &wake).unwrap();
    assert!(at >= started + Duration::from_secs(17));
    assert!(at <= Instant::now() + Duration::from_secs(17));
    replies.0.lock().unwrap().pending[0].at = Instant::now();
    assert!(replies.drive(&next_client, &config, &wake).is_none());
    rx.recv_timeout(Duration::from_secs(5))?;
    api.join().unwrap();
    assert!(replies.0.lock().unwrap().pending.is_empty());
    Ok(())
}

#[test]
fn shared_http_distinguishes_competing_poll_from_webhook() -> anyhow::Result<()> {
    let (listener, client) = loopback()?;
    let mut cfg = settings().telegram.unwrap();
    cfg.shared = true;
    let server = std::thread::spawn(move || {
        for (index, description) in [
            "Conflict: terminated by other getUpdates request",
            "Conflict: can't use getUpdates method while webhook is active",
            "Conflict: terminated by other getUpdates request",
        ]
        .into_iter()
        .enumerate()
        {
            let (socket, body) = accept(&listener, "getUpdates");
            if index == 0 {
                assert!(body.get("offset").is_none());
            } else {
                assert_eq!(body["offset"], 91);
            }
            if index < 2 {
                assert_eq!(body["timeout"], 0);
                assert_eq!(body["limit"], 100);
            } else {
                assert_eq!(body["timeout"], POLL);
            }
            respond(
                socket,
                409,
                json!({"ok":false,"error_code":409,"description":description}),
            );
        }
    });
    assert!(matches!(shared_poll(&client, &cfg, None), Poll::Empty));
    assert!(matches!(
        shared_poll(&client, &cfg, Some(91)),
        Poll::Conflict
    ));
    cfg.shared = false;
    assert!(matches!(poll(&client, &cfg, 91, false), Poll::Conflict));
    server.join().unwrap();
    Ok(())
}

#[test]
fn shared_panels_route_clicks_and_filter_commands_before_dispatch() -> anyhow::Result<()> {
    let mut cfg = settings();
    cfg.instance_name = "Сервер CT707".into();
    cfg.telegram.as_mut().unwrap().shared = true;
    let mut bot = Bot {
        config: cfg.telegram.clone(),
        username: Some("WatcherBot".into()),
        ..Default::default()
    };
    let w = alerts(cfg.language);
    let nav = keyboard(
        navigation(w),
        cfg.telegram.as_ref().unwrap().shared,
        &cfg.instance_name,
    );
    let nodes = nav["inline_keyboard"][0][1]["callback_data"]
        .as_str()
        .unwrap();
    let other = shared::encode(&shared::tag("CT717"), "pw:status");
    let dir = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(dir.path().into()))?;
    let mut state = State::default();
    let mut control = Control::default();
    let mut feed = |bot: &mut Bot, page| {
        let (tx, rx) = mpsc::channel();
        tx.send(Poll::Batch(page)).ok().unwrap();
        bot.worker = Some(rx);
        bot.receive(&mut control, &paths, &mut cfg, &mut state, &[])
    };
    assert!(feed(&mut bot, vec![message(1, "/status")]).is_none());
    assert!(
        feed(
            &mut bot,
            vec![
                click(2, &other),
                message(3, "/status@OtherBot CT7"),
                message(4, "/status CT717"),
                click(5, "legacy-action"),
            ]
        )
        .is_none()
    );
    let requests = |bot: &Bot| {
        bot.replies
            .0
            .lock()
            .unwrap()
            .pending
            .iter()
            .map(|q| (q.method, q.body.clone()))
            .collect::<Vec<_>>()
    };
    let recorded = requests(&bot);
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, "answerCallbackQuery");
    assert_eq!(recorded[0].1["text"], w.bot_expired);
    assert!(matches!(
        feed(&mut bot, vec![click(6, nodes)]),
        Some(Action::None)
    ));
    assert!(feed(&mut bot, vec![click(6, nodes)]).is_none());
    let recorded = requests(&bot);
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[1].0, "answerCallbackQuery");
    assert_eq!(recorded[2].0, "sendMessage");
    assert!(
        recorded[2].1["text"]
            .as_str()
            .unwrap()
            .starts_with("Сервер CT707")
    );
    assert!(matches!(
        feed(&mut bot, vec![message(7, "/status@WatcherBot сЕРВер cT7")]),
        Some(Action::None)
    ));
    let panel = &requests(&bot)[3].1["reply_markup"]["inline_keyboard"];
    let prefix = format!("pw1:{}:", shared::tag("Сервер CT707"));
    for row in panel.as_array().unwrap() {
        for button in row.as_array().unwrap() {
            let data = button["callback_data"].as_str().unwrap();
            assert!(data.starts_with(&prefix) && data.len() <= 64);
        }
    }
    assert!(matches!(
        feed(&mut bot, vec![click(8, "pw:status")]),
        Some(Action::None)
    ));
    Ok(())
}

#[test]
fn service_menu_changes_only_the_requested_route_and_connections() -> anyhow::Result<()> {
    use crate::{routing::Service, storage::ServiceState};
    let mut cfg = settings();
    cfg.excluded_nodes.push("B-Excluded".into());
    for name in ["Music", "Video", "Monitor"] {
        cfg.services.push(Service {
            name: name.to_owned(),
            own_route: name != "Monitor",
            check_url: format!("https://{name}.invalid/private-canary"),
            interval_seconds: 60,
            domains: vec![format!("domain:{}.invalid", name.to_lowercase())],
            ..Service::default()
        });
    }
    cfg.services[0].fixed_node = Some("A".into());
    cfg.services[1].allow_direct = true;
    cfg.services[1].node_filter.include.push("B*".into());
    let saved = cfg.clone();
    let dir = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(dir.path().into()))?;
    paths.save_settings(&cfg)?;
    let mut state = State {
        active: Some("A".into()),
        ..Default::default()
    };
    state.services.insert(
        "Video".into(),
        ServiceState {
            direct: true,
            available: false,
            checked_at: 42,
            ..Default::default()
        },
    );
    let nodes = ["A", "B1", "B2", "B-Excluded", "auto"].map(|name| Node {
        name: name.into(),
        outbound: json!({"secret":"private-canary"}),
    });
    let sessions = Sessions::default();
    let (_main, main) = sessions.test_session("A");
    let (_music, music) = sessions.test_service_session("A", 0);
    let (_video, video) = sessions.test_service_session("B1", 1);
    let mut bot = Bot {
        config: cfg.telegram.clone(),
        ..Bot::default()
    };
    let mut control = Control::new(sessions.clone());
    let w = alerts(cfg.language);
    let mut serial = 0;
    let mut feed = |bot: &mut Bot, cfg: &mut Settings, data: &str| {
        serial += 1;
        let update = if data.starts_with('/') {
            message(serial, data)
        } else {
            click(serial, data)
        };
        let (tx, rx) = mpsc::channel();
        tx.send(Poll::Update(update)).ok().unwrap();
        bot.worker = Some(rx);
        let action = bot.receive(&mut control, &paths, cfg, &mut state, &nodes);
        assert!(
            !bot.reply
                .as_ref()
                .unwrap()
                .to_string()
                .contains("private-canary")
        );
        action
    };
    let button = |bot: &Bot, label: &str| {
        bot.reply.as_ref().unwrap()["reply_markup"]["inline_keyboard"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|r| r.as_array().unwrap())
            .find(|key| key["text"] == label)
            .unwrap()["callback_data"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    feed(&mut bot, &mut cfg, "/status");
    let section = button(&bot, w.bot_services);
    feed(&mut bot, &mut cfg, &section);
    let text = bot.reply.as_ref().unwrap()["text"].as_str().unwrap();
    assert!(text.contains(w.direct) && text.contains(w.down) && text.contains(w.bot_main_route));
    let open = button(&bot, "2. Video");
    feed(&mut bot, &mut cfg, &open);
    let rows = bot.reply.as_ref().unwrap()["reply_markup"]["inline_keyboard"]
        .as_array()
        .unwrap();
    assert_eq!(rows.len(), 3);
    assert!(
        rows[..2]
            .iter()
            .all(|row| row.as_array().unwrap().len() == 1)
    );
    let pin = button(&bot, "2. B2");
    assert!(bot.take_action(70, &pin).is_none());
    assert!(matches!(feed(&mut bot, &mut cfg, &pin), Some(Action::None)));
    assert!(cfg == saved && video.borrow().is_none());
    assert!(
        bot.reply.as_ref().unwrap()["text"]
            .as_str()
            .unwrap()
            .contains("Open connections: 1")
    );
    let confirm = button(&bot, w.bot_close);
    assert!(matches!(
        feed(&mut bot, &mut cfg, &confirm),
        Some(Action::Service(1))
    ));
    assert!(
        video
            .borrow()
            .is_some_and(|d| d <= tokio::time::Instant::now())
    );
    assert!(main.borrow().is_none() && music.borrow().is_none());
    assert_eq!(cfg.services[1].fixed_node.as_deref(), Some("B2"));
    assert!(paths.load_settings()? == saved);
    assert!(matches!(
        feed(&mut bot, &mut cfg, &confirm),
        Some(Action::None)
    ));
    feed(&mut bot, &mut cfg, "/services");
    let open = button(&bot, "2. Video");
    feed(&mut bot, &mut cfg, &open);
    let auto = button(&bot, w.bot_auto);
    assert!(matches!(
        feed(&mut bot, &mut cfg, &auto),
        Some(Action::Service(1))
    ));
    assert!(cfg == saved);

    // Filters can change between opening the menu and choosing a node.
    feed(&mut bot, &mut cfg, "/services");
    let open = button(&bot, "2. Video");
    feed(&mut bot, &mut cfg, &open);
    let back = button(&bot, w.bot_previous);
    feed(&mut bot, &mut cfg, &back);
    let open = button(&bot, "2. Video");
    feed(&mut bot, &mut cfg, &open);
    let pin = button(&bot, "1. B1");
    cfg.services[1].node_filter.exclude.push("B1".into());
    assert!(matches!(feed(&mut bot, &mut cfg, &pin), Some(Action::None)));
    assert_eq!(bot.reply.as_ref().unwrap()["text"], w.bot_filtered);
    assert!(cfg.services[1].fixed_node.is_none());
    assert!(paths.load_settings()? == saved);
    assert_eq!(state.active.as_deref(), Some("A"));
    Ok(())
}
