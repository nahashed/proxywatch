use super::{Reply, Shared, error, http, json};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    Request,
    body::{Frame, Incoming},
    header::{self, HeaderValue},
    upgrade::Upgraded,
};
use hyper_util::rt::TokioIo;
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use serde_json::Value;
use std::{
    convert::Infallible,
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{interval, timeout},
};

#[cfg(target_os = "macos")]
fn memory() -> u64 {
    use nix::libc;
    let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
    let len = size_of::<libc::proc_taskinfo>() as i32;
    // SAFETY: the buffer is writable for exactly len bytes. Only inspect a full task record.
    unsafe {
        if libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast(),
            len,
        ) == len
        {
            return info.assume_init().pti_resident_size;
        }
    }
    0
}

#[cfg(not(target_os = "macos"))]
fn memory() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        })
        .unwrap_or(0)
        .saturating_mul(1024)
}

#[derive(Clone, Copy)]
pub(super) enum Feed {
    Traffic,
    Connections,
    Logs,
    Memory,
}

impl Feed {
    pub fn parse(path: &str) -> Option<Self> {
        Some(match path {
            "/traffic" => Self::Traffic,
            "/connections" => Self::Connections,
            "/memory" => Self::Memory,
            "/logs" => Self::Logs,
            _ => return None,
        })
    }
}

#[derive(Default)]
struct Cursor {
    previous: Option<(Instant, [u64; 2])>,
    status: Option<&'static str>,
}

impl Cursor {
    fn sample(&mut self, feed: Feed, shared: &Shared) -> Option<Value> {
        let (totals, status) = {
            let view = shared.dashboard.as_ref()?.view.read().unwrap();
            (view.totals, view.status)
        };
        let [up, down] = totals;
        Some(match feed {
            Feed::Connections => {
                json!({"uploadTotal":up,"downloadTotal":down,"memory":memory(),"connections":[]})
            }
            Feed::Memory => json!({"inuse":memory(),"oslimit":0}),
            Feed::Logs => {
                if self.status.replace(status) == Some(status) {
                    return None;
                }
                json!({"type":"info","payload":format!("Proxywatch {status}")})
            }
            Feed::Traffic => {
                let now = Instant::now();
                let previous = self.previous.replace((now, totals));
                let rate = |i: usize| {
                    previous.map_or(0, |(time, last)| {
                        (totals[i].saturating_sub(last[i]) as f64
                            / now.duration_since(time).as_secs_f64()) as u64
                    })
                };
                json!({"up":rate(0),"down":rate(1),"upTotal":up,"downTotal":down})
            }
        })
    }
}

pub(super) fn serve(feed: Feed, mut request: Request<Incoming>, shared: Arc<Shared>) -> Reply {
    let headers = request.headers();
    let mut cursor = Cursor::default();
    if !headers.contains_key(header::UPGRADE) {
        if matches!(feed, Feed::Connections) {
            return json(&cursor.sample(feed, &shared).unwrap());
        }
        let stream = futures_util::stream::unfold(
            (shared, cursor, interval(Duration::from_secs(1))),
            move |(shared, mut cursor, mut ticks)| async move {
                loop {
                    ticks.tick().await;
                    if let Some(sample) = cursor.sample(feed, &shared) {
                        return Some((
                            Ok::<_, Infallible>(Frame::data(Bytes::from(format!("{sample}\n")))),
                            (shared, cursor, ticks),
                        ));
                    }
                }
            },
        );
        return http::response(
            200,
            "application/json",
            StreamBody::new(stream).boxed_unsync(),
        );
    }
    let value = |name| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    };
    let key = value(header::SEC_WEBSOCKET_KEY);
    if !value(header::UPGRADE).eq_ignore_ascii_case("websocket")
        || !value(header::CONNECTION)
            .split(',')
            .any(|s| s.trim().eq_ignore_ascii_case("upgrade"))
        || value(header::SEC_WEBSOCKET_VERSION) != "13"
        || !STANDARD.decode(key).is_ok_and(|bytes| bytes.len() == 16)
    {
        return error(400, "invalid_upgrade");
    }
    let Ok(permit) = shared
        .dashboard
        .as_ref()
        .unwrap()
        .sockets
        .clone()
        .try_acquire_owned()
    else {
        return error(503, "busy");
    };
    let input = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = STANDARD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes()));
    let mut response = http::json_bytes(101, Bytes::new());
    let headers = response.headers_mut();
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(
        header::SEC_WEBSOCKET_ACCEPT,
        HeaderValue::from_str(&accept).unwrap(),
    );
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let _permit = permit;
        if let Ok(stream) = upgrade.await {
            let _ = websocket(TokioIo::new(stream), feed, &shared).await;
        }
    });
    response
}

type Socket = TokioIo<Upgraded>;
const LIMIT: Duration = Duration::from_secs(5);

// Server-only JSON feed. Accept masked control frames only, never client data.
async fn control(socket: &mut Socket, opcode: u8) -> io::Result<bool> {
    let len = socket.read_u8().await?;
    if !(0x88..=0x8a).contains(&opcode) || !(128..=253).contains(&len) {
        return Ok(false);
    }
    let mask = socket.read_u32().await?.to_be_bytes();
    let mut data = [0u8; 125];
    let payload = &mut data[..(len - 128) as usize];
    socket.read_exact(payload).await?;
    if opcode == 0x88 {
        socket.write_all(&[0x88, 0]).await?;
        return Ok(false);
    }
    if opcode == 0x89 {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
        socket.write_all(&[0x8a, len - 128]).await?;
        socket.write_all(payload).await?;
    }
    Ok(true)
}

async fn websocket(mut socket: Socket, feed: Feed, shared: &Shared) -> io::Result<()> {
    let mut cursor = Cursor::default();
    let mut ticks = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            opcode = socket.read_u8() => {
                if !timeout(LIMIT,control(&mut socket,opcode?)).await?? {return Ok(())}
            }
            _ = ticks.tick() => {
                if let Some(sample) = cursor.sample(feed,shared) {
                    let data = sample.to_string();
                    let mut frame = vec![0x81];
                    if data.len()<=125 {
                        frame.push(data.len() as u8);
                    } else {
                        frame.push(126);
                        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    }
                    frame.extend_from_slice(data.as_bytes());
                    timeout(LIMIT,socket.write_all(&frame)).await??;
                }
            }
        }
    }
}
