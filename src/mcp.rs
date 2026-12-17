// MCP 2026-07-28 over stdio, with the 2025-11-25 handshake for older clients.
#[cfg(feature = "codemode")]
mod codemode;
mod tools;
mod views;

use crate::{runtime_text::message, storage::Paths};
use anyhow::Result;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io::{self, BufRead, Read, Write},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const MODERN: &str = "2026-07-28";
const LEGACY: &str = "2025-11-25";
const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const LIMIT: u64 = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub enum Access {
    Read,
    Control,
    Admin,
}

fn info() -> Value {
    json!({"name":"proxywatch","version":env!("CARGO_PKG_VERSION")})
}

fn response(id: &Value, mut result: Value, modern: bool) -> Value {
    if modern {
        result["resultType"] = json!("complete");
        result["_meta"] = json!({"io.modelcontextprotocol/serverInfo":info()});
    }
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn result(outcome: Result<Value, Value>) -> Value {
    let failed = outcome.is_err();
    let data = outcome.unwrap_or_else(|e| e);
    json!({"isError":failed,"structuredContent":data,"content":[{"type":"text","text":data.to_string()}]})
}

fn write(value: &Value) -> io::Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, value)?;
    output.write_all(b"\n")?;
    output.flush()
}

#[derive(Default)]
struct Pending {
    // A cancelled call keeps its slot until its local HTTP request finishes.
    calls: HashMap<String, bool>,
    window: Option<Instant>,
    count: usize,
}

impl Pending {
    fn reserve(&mut self, key: String) -> bool {
        if self
            .window
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
        {
            self.window = Some(Instant::now());
            self.count = 0;
        }
        if self.calls.len() >= 4 || self.calls.contains_key(&key) || self.count >= 120 {
            return false;
        }
        self.count += 1;
        self.calls.insert(key, true);
        true
    }
}

struct Server {
    #[cfg(feature = "codemode")]
    code_only: bool,
    paths: Arc<Paths>,
    access: Access,
    legacy: bool,
    pending: Arc<Mutex<Pending>>,
}

impl Server {
    fn dispatch(&mut self, request: Value) -> Option<Value> {
        let id = &request["id"];
        let Some(method) = request["method"]
            .as_str()
            .filter(|_| request["jsonrpc"] == "2.0")
        else {
            return Some(error(&Value::Null, -32600, message!(mcp_request)));
        };
        let params = &request["params"];
        if request.get("id").is_none() {
            if method == "notifications/cancelled"
                && let Some(send) = self
                    .pending
                    .lock()
                    .unwrap()
                    .calls
                    .get_mut(&params["requestId"].to_string())
            {
                *send = false;
            }
            return None;
        }
        if !(id.is_string() || id.is_i64() || id.is_u64()) {
            return Some(error(&Value::Null, -32600, message!(mcp_request)));
        }
        let invalid = || Some(error(id, -32602, message!(mcp_params)));
        if request.get("params").is_some_and(|p| !p.is_object()) {
            return invalid();
        }
        let meta = &params["_meta"];
        if method == "initialize" && meta.get(VERSION).is_none() {
            if !params["protocolVersion"].is_string()
                || !params["capabilities"].is_object()
                || !params["clientInfo"].is_object()
            {
                return invalid();
            }
            self.legacy = true;
            return Some(response(
                id,
                json!({"protocolVersion":LEGACY,"serverInfo":info(),"capabilities":{"tools":{}}}),
                false,
            ));
        }
        let modern = !self.legacy || method == "server/discover" || meta.get(VERSION).is_some();
        if modern {
            let Some(version) = meta[VERSION].as_str() else {
                return invalid();
            };
            if version != MODERN {
                if version.len() != 10
                    || !version.bytes().enumerate().all(|(i, c)| {
                        if i == 4 || i == 7 {
                            c == b'-'
                        } else {
                            c.is_ascii_digit()
                        }
                    })
                {
                    return invalid();
                }
                let mut value = error(id, -32022, message!(mcp_version));
                value["error"]["data"] = json!({"supported":[MODERN,LEGACY],"requested":version});
                return Some(value);
            }
            if !meta[CAPABILITIES].is_object() {
                return invalid();
            }
        }
        let value = match method {
            "server/discover" => {
                json!({"supportedVersions":[MODERN,LEGACY],"capabilities":{"tools":{}}})
            }
            "ping" => json!({}),
            "tools/list" => {
                if params.get("cursor").is_some() {
                    return invalid();
                }
                #[cfg(feature = "codemode")]
                let entries = codemode::list(self.access, self.code_only);
                #[cfg(not(feature = "codemode"))]
                let entries = tools::list(self.access);
                json!({"tools":entries})
            }
            "tools/call" => {
                let Some(name) = params["name"].as_str() else {
                    return invalid();
                };
                #[cfg(feature = "codemode")]
                let allowed = codemode::allowed(self.access, self.code_only, name);
                #[cfg(not(feature = "codemode"))]
                let allowed = match name {
                    "search" | "execute" => {
                        return Some(error(id, -32602, message!(mcp_codemode_unavailable)));
                    }
                    _ => tools::allowed(self.access, name),
                };
                if !allowed {
                    return invalid();
                }
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if !arguments.is_object() {
                    return invalid();
                }
                return self.start(id.clone(), modern, name.to_owned(), arguments);
            }
            _ => return Some(error(id, -32601, message!(mcp_method))),
        };
        Some(response(id, value, modern))
    }

    fn start(&self, id: Value, modern: bool, name: String, args: Value) -> Option<Value> {
        let pending = self.pending.clone();
        let paths = self.paths.clone();
        let access = self.access;
        let key = id.to_string();
        let busy = || response(&id, result(Err(json!({"error":"busy"}))), modern);
        if !pending.lock().unwrap().reserve(key.clone()) {
            return Some(busy());
        }
        let task_id = id.clone();
        if thread::Builder::new()
            .spawn(move || {
                #[cfg(feature = "codemode")]
                let value = result(codemode::call(paths, access, &name, args));
                #[cfg(not(feature = "codemode"))]
                let value = result(tools::call(&paths, access, &name, args));
                let mut pending = pending.lock().unwrap();
                if pending.calls.remove(&key) == Some(true) {
                    let _ = write(&response(&task_id, value, modern));
                }
            })
            .is_err()
        {
            self.pending.lock().unwrap().calls.remove(&id.to_string());
            return Some(busy());
        }
        None
    }
}

pub fn run(paths: Paths, access: Access, code_only: bool) -> Result<()> {
    anyhow::ensure!(
        !code_only || cfg!(feature = "codemode"),
        message!(mcp_codemode_unavailable)
    );
    let mut server = Server {
        #[cfg(feature = "codemode")]
        code_only,
        paths: Arc::new(paths),
        access,
        legacy: false,
        pending: Default::default(),
    };
    let mut input = io::stdin().lock();
    let mut line = zeroize::Zeroizing::new(Vec::new());
    loop {
        line.clear();
        if input
            .by_ref()
            .take(LIMIT + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            break;
        }
        if line.len() as u64 > LIMIT {
            if !line.ends_with(b"\n") {
                input.skip_until(b'\n')?;
            }
            write(&error(&Value::Null, -32600, message!(mcp_request)))?;
            continue;
        }
        // As in configure --merge, reject duplicate keys before creating a
        // JSON object. Otherwise a later field could replace the one reviewed.
        let value = match serde_json::from_slice::<serde_yaml_ng::Value>(&line)
            .and_then(serde_json::to_value)
        {
            Ok(value) => server.dispatch(value),
            Err(e) if e.is_data() => Some(error(&Value::Null, -32600, message!(mcp_request))),
            Err(_) => Some(error(&Value::Null, -32700, message!(mcp_parse))),
        };
        if let Some(value) = value {
            write(&value)?;
        }
    }
    // Let short piped requests finish, but never hold a disconnected client
    // open for an entire 15-minute path measurement.
    let until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < until && !server.pending.lock().unwrap().calls.is_empty() {
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/mcp.rs"]
mod tests;
