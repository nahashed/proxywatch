use super::{Command, Shared};
use crate::runtime_text::message;
use anyhow::Result;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Frame, Incoming},
    header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderValue, WWW_AUTHENTICATE},
};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use std::{convert::Infallible, sync::Arc, time::Duration};
use tokio::{sync::oneshot, time::timeout};
use zeroize::Zeroizing;

pub(super) struct Bearer {
    key: hmac::Key,
    tag: hmac::Tag,
}

impl Bearer {
    pub fn new(token: &str) -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(seed.as_mut())
            .map_err(|_| anyhow::anyhow!(message!(api_token)))?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, seed.as_ref());
        let tag = hmac::sign(&key, token.as_bytes());
        Ok(Self { key, tag })
    }
    pub(super) fn accepts(&self, request: &Request<Incoming>) -> bool {
        let mut values = request.headers().get_all(AUTHORIZATION).iter();
        let Some((scheme, value)) = values
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split_once(' '))
        else {
            return false;
        };
        values.next().is_none() && scheme.eq_ignore_ascii_case("Bearer") && self.matches(value)
    }

    pub(super) fn matches(&self, value: &str) -> bool {
        hmac::verify(&self.key, value.as_bytes(), self.tag.as_ref()).is_ok()
    }
}

pub(super) type Body = UnsyncBoxBody<Bytes, Infallible>;
pub(super) type Reply = Response<Body>;

pub(super) fn response(code: u16, mime: &'static str, body: Body) -> Reply {
    let mut response = Response::new(body);
    *response.status_mut() =
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(super) fn json_bytes(code: u16, value: Bytes) -> Reply {
    response(code, "application/json", Full::new(value).boxed_unsync())
}

fn error(code: u16, reason: &str) -> Reply {
    json_bytes(
        code,
        Bytes::from(json!({"schema_version":1,"error":reason}).to_string()),
    )
}

fn events(shared: &Shared) -> Reply {
    if shared.events.receiver_count() >= 12 {
        return error(503, "busy");
    }
    let stream = futures_util::stream::unfold(
        (shared.events.subscribe(), true),
        |(mut events, start)| async move {
            let data = if start {
                Bytes::from_static(b": connected\n\n")
            } else {
                match timeout(Duration::from_secs(15), events.recv()).await {
                    Ok(Ok(data)) => data,
                    Ok(Err(_)) => return None,
                    Err(_) => Bytes::from_static(b": keep-alive\n\n"),
                }
            };
            Some((Ok::<_, Infallible>(Frame::data(data)), (events, false)))
        },
    );
    response(
        200,
        "text/event-stream",
        StreamBody::new(stream).boxed_unsync(),
    )
}

fn command_path(raw: &str) -> Option<String> {
    match raw {
        "/v1/route" | "/v1/refresh" | "/v1/reload" | "/v1/check" | "/v1/paths" | "/v1/pause"
        | "/v1/resume" => Some(raw.into()),
        _ => {
            let name = raw.strip_prefix("/v1/services/")?.strip_suffix("/route")?;
            if name.contains('/')
                || name.match_indices('%').any(|(i, _)| {
                    !name
                        .as_bytes()
                        .get(i + 1..i + 3)
                        .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
                })
            {
                return None;
            }
            let decoded = percent_encoding::percent_decode_str(name)
                .decode_utf8()
                .ok()?;
            if !crate::subscription::valid_node_name(&decoded) || decoded.contains("://") {
                return None;
            }
            Some(format!("/v1/services/{decoded}/route"))
        }
    }
}

async fn command(request: Request<Incoming>, shared: &Shared) -> Reply {
    let Some(path) = command_path(request.uri().path()) else {
        return error(404, "not_found");
    };
    let body = match timeout(
        Duration::from_secs(5),
        Limited::new(request.into_body(), 16 * 1024).collect(),
    )
    .await
    {
        Ok(Ok(data)) => data.to_bytes(),
        Ok(Err(_)) => return error(413, "body_too_large"),
        Err(_) => return error(408, "request_timeout"),
    };
    let body = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(value @ Value::Object(_)) => value,
            _ => return error(400, "invalid_json"),
        }
    };
    if path == "/v1/reload" && body != json!({}) {
        return error(400, "invalid_request");
    }
    let seconds = if path == "/v1/paths" {
        super::paths::TIMEOUT_SECONDS
    } else {
        60
    };
    match dispatch(shared, path, body, Duration::from_secs(seconds)).await {
        Ok((code, mut body)) => {
            if let Some(object) = body.as_object_mut() {
                object.insert("schema_version".into(), json!(1));
            } else {
                body = json!({"schema_version":1,"result":body});
            }
            json_bytes(code, Bytes::from(body.to_string()))
        }
        Err((code, reason)) => error(code, reason),
    }
}

pub(super) async fn dispatch(
    shared: &Shared,
    path: String,
    body: Value,
    limit: Duration,
) -> Result<(u16, Value), (u16, &'static str)> {
    let (reply, receiver) = oneshot::channel();
    if shared
        .commands
        .try_send(Command { path, body, reply })
        .is_err()
    {
        return Err((503, "busy"));
    }
    let _ = shared.wake.try_send(());
    timeout(limit, receiver)
        .await
        .map_err(|_| (504, "command_timeout"))?
        .map_err(|_| (503, "unavailable"))
}

pub(super) async fn respond(
    request: Request<Incoming>,
    shared: Arc<Shared>,
    metrics: bool,
) -> Result<Reply, Infallible> {
    let path = request.uri().path();
    if metrics {
        return Ok(if request.method() == Method::GET && path == "/metrics" {
            let text = shared.snapshot.read().unwrap().metrics.clone();
            response(
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                Full::new(text).boxed_unsync(),
            )
        } else {
            error(404, "not_found")
        });
    }
    if shared
        .auth
        .as_ref()
        .is_some_and(|auth| !auth.accepts(&request))
    {
        let mut denied = error(401, "unauthorized");
        denied
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return Ok(denied);
    }
    if request.uri().query().is_some() {
        return Ok(error(400, "unexpected_query"));
    }
    Ok(match *request.method() {
        Method::GET => match path {
            "/v1/status" => json_bytes(200, shared.snapshot.read().unwrap().status.clone()),
            "/v1/nodes" => json_bytes(200, shared.snapshot.read().unwrap().nodes.clone()),
            "/v1/endpoints" => json_bytes(
                200,
                shared
                    .snapshot
                    .read()
                    .unwrap()
                    .endpoints
                    .clone()
                    .unwrap_or_else(|| shared.endpoints.clone()),
            ),
            "/v1/events" => events(&shared),
            _ => error(404, "not_found"),
        },
        Method::POST => command(request, &shared).await,
        _ => error(405, "method_not_allowed"),
    })
}
