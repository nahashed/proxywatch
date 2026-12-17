use super::{Access, tools};
use crate::{runtime_text::message, storage::Paths};
use rquickjs::{Context, Function, Promise, Runtime, function::MutFn};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const MAX_BYTES: usize = 64 * 1024;
const MAX_CALLS: usize = 50;
const TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn allowed(access: Access, only: bool, name: &str) -> bool {
    matches!(name, "execute" | "search") || (!only && tools::allowed(access, name))
}

pub(super) fn list(access: Access, only: bool) -> Vec<Value> {
    let mut entries = if only {
        Vec::new()
    } else {
        tools::list(access)
    };
    for (name, key, description) in [
        ("search", "query", message!(mcp_search)),
        ("execute", "code", message!(mcp_execute)),
    ] {
        entries.push(json!({"name":name,"description":description,"annotations":{"readOnlyHint":name=="search"},"inputSchema":{
            "type":"object","required":[key],"properties":{(key):{"type":"string","maxLength":MAX_BYTES}},
            "additionalProperties":false
        }}));
    }
    entries
}

pub(super) fn call(
    paths: Arc<Paths>,
    access: Access,
    name: &str,
    args: Value,
) -> Result<Value, Value> {
    let get = |key: &str| {
        args[key]
            .as_str()
            .filter(|v| v.len() <= MAX_BYTES && args.as_object().is_some_and(|o| o.len() == 1))
            .ok_or_else(|| json!({"error":"invalid_request","logs":[]}))
    };
    match name {
        "search" => {
            let query = get("query")?.trim().to_lowercase();
            let mut matches: Vec<_> = tools::list(access)
                .into_iter()
                .filter(|entry| {
                    let text = format!(
                        "{} {}",
                        entry["name"].as_str().unwrap_or_default(),
                        entry["description"].as_str().unwrap_or_default()
                    )
                    .to_lowercase();
                    query.split_whitespace().all(|word| text.contains(word))
                })
                .collect();
            matches.sort_by_key(|t| t["name"] != query);
            Ok(json!({"tools":matches}))
        }
        "execute" => execute(paths, access, get("code")?, TIMEOUT),
        _ => tools::call(&paths, access, name, args),
    }
}

#[derive(Default)]
struct Budget {
    calls: usize,
    size: usize,
    logs: Vec<String>,
    error: Option<&'static str>,
    failure: Option<Value>,
}

// The script controls thrown values, including property names. Only echo short
// plain-text diagnostics, never a stack, arbitrary object, URL or credential.
fn diagnostic(tool: &str, code: &str, message: &str) -> Value {
    let mut fields = json!({"code":code});
    if code == "javascript_exception" {
        if !message.trim().is_empty()
            && message.len() <= 256
            && message
                .chars()
                .all(|c| c.is_alphabetic() || " ,!?.".contains(c))
            && message
                .split_whitespace()
                .all(|word| word.chars().count() <= 24)
            && !sensitive(message)
        {
            fields["message"] = json!(message);
        }
    } else if !tool.is_empty()
        && tool.len() <= 40
        && tool.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && !sensitive(tool)
    {
        fields["tool"] = json!(tool);
    }
    fields
}

fn sensitive(text: &str) -> bool {
    let lower = text.to_lowercase();
    [
        "secret",
        "token",
        "password",
        "passwd",
        "credential",
        "bearer",
        "authorization",
        "cookie",
        "private",
        "парол",
        "секрет",
        "токен",
    ]
    .iter()
    .any(|key| lower.contains(key))
}

// Keep timed-out API requests bounded even if the monitor is unresponsive.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

fn invoke(
    paths: Arc<Paths>,
    access: Access,
    name: &str,
    input: String,
    deadline: Instant,
) -> Result<String, &'static str> {
    if input.len() > MAX_BYTES || !tools::allowed(access, name) {
        return Err("invalid_call");
    }
    let value: Value = serde_json::from_str(&input).map_err(|_| "invalid_arguments")?;
    if !value.is_object() {
        return Err("invalid_arguments");
    }
    let name = name.to_owned();
    let (send, recv) = mpsc::sync_channel(1);
    ACTIVE
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n < 8).then_some(n + 1)
        })
        .map_err(|_| "busy")?;
    let slot = Slot;
    thread::Builder::new()
        .spawn(move || {
            let _guard = slot;
            if Instant::now() >= deadline {
                return;
            }
            let reply = match tools::call(&paths, access, &name, value) {
                Ok(v) => json!({"result":v}),
                // Tool errors have already been projected onto safe fields.
                // Keep the session conflict count and choices visible to JS.
                Err(details) => details,
            };
            let _ = send.send(reply.to_string());
        })
        .map_err(|_| "busy")?;
    let reply = recv
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| "timeout")?;
    if reply.len() > 1024 * 1024 {
        return Err("tool_result_too_large");
    }
    Ok(reply)
}

fn execute(
    paths: Arc<Paths>,
    access: Access,
    source: &str,
    limit: Duration,
) -> Result<Value, Value> {
    let deadline = Instant::now() + limit;
    let state = Rc::new(RefCell::new(Budget::default()));
    let run = || -> rquickjs::Result<String> {
        // Fresh runtime per request. No module loader, filesystem, network or host environment.
        let rt = Runtime::new()?;
        rt.set_memory_limit(16 * 1024 * 1024);
        rt.set_max_stack_size(384 * 1024);
        rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));
        let context = Context::full(&rt)?;
        context.with(|ctx| {
            let budget = state.clone();
            let log = Function::new(
                ctx.clone(),
                MutFn::new(move |text: String| {
                    let mut b = budget.borrow_mut();
                    b.size += text.len() + 3;
                    if b.size > MAX_BYTES {
                        b.error = Some("output_limit");
                    } else {
                        b.logs.push(text);
                    }
                }),
            )?;
            let budget = state.clone();
            let bridge = Function::new(
                ctx.clone(),
                MutFn::new(move |name: String, input: String| {
                    let mut b = budget.borrow_mut();
                    b.calls += 1;
                    if b.calls > MAX_CALLS {
                        b.error = Some("call_limit");
                    }
                    if Instant::now() >= deadline {
                        b.error = Some("timeout");
                    }
                    if b.error.is_none() {
                        match invoke(paths.clone(), access, &name, input, deadline) {
                            Ok(v) => return v,
                            Err(e) => {
                                b.error = Some(e);
                                b.failure = Some(diagnostic(&name, e, ""));
                            }
                        }
                    }
                    String::from(r#"{"error":"limit"}"#)
                }),
            )?;
            let names: Vec<_> = tools::list(access)
                .into_iter()
                .map(|v| v["name"].clone())
                .collect();
            let budget = state.clone();
            let fail = Function::new(
                ctx.clone(),
                MutFn::new(move |name: String, code: String, message: String| {
                    let mut b = budget.borrow_mut();
                    if b.error.is_none() {
                        b.failure = Some(diagnostic(&name, &code, &message));
                    }
                }),
            )?;
            let bootstrap: Function = ctx.eval(include_str!("codemode/sandbox.js"))?;
            let promise: Promise =
                bootstrap.call((Value::Array(names).to_string(), bridge, log, source, fail))?;
            promise.finish::<String>()
        })
    };
    let reply = run().ok();
    let oversized = reply.as_ref().is_some_and(|s| s.len() > MAX_BYTES);
    let value = reply
        .filter(|s| s.len() <= MAX_BYTES)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let mut b = state.borrow_mut();
    let outcome = if Instant::now() >= deadline {
        Err("timeout")
    } else if oversized {
        Err("output_limit")
    } else if let Some(e) = b.error {
        Err(e)
    } else {
        value.ok_or("execution_failed")
    };
    let result = match &outcome {
        Ok(result) => json!({"result":result,"logs":b.logs}),
        Err(error) => {
            let mut fields = b
                .failure
                .take()
                .filter(|v| *error == "execution_failed" || v["code"] == *error)
                .unwrap_or_default();
            if *error == "execution_failed" && fields.is_null() {
                fields = json!({"code":"javascript_exception"});
            }
            fields["error"] = json!(error);
            fields["logs"] = json!(b.logs);
            fields
        }
    };
    if result.to_string().len() > MAX_BYTES {
        return Err(json!({"error":"output_limit","logs":[]}));
    }
    if outcome.is_ok() {
        Ok(result)
    } else {
        Err(result)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/codemode.rs"]
mod sandbox_tests;
