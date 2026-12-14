use crate::{cli_text::text, storage::Paths};
use anyhow::{Context, Result, bail, ensure};
use reqwest::{
    StatusCode,
    blocking::{Client, Response},
    redirect::Policy,
};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, BufReader, IsTerminal, Read, Write},
    time::Duration,
};

pub(crate) use crate::relay::Choice as Sessions;

#[derive(Debug)]
pub struct SessionConflict(u64);

impl std::fmt::Display for SessionConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        json!({
            "error": "sessions_choice_required",
            "active_sessions": self.0,
            "choices": ["keep", "close"]
        })
        .fmt(f)
    }
}

fn request(paths: &Paths, path: &str, body: Option<Value>) -> Result<Response> {
    let settings = paths.load_settings()?;
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(body.as_ref().map(|_| Duration::from_secs(65)));
    let (origin, token) = match settings.api.listen.as_deref() {
        None => bail!(text().api_disabled),
        Some("unix") => {
            builder = builder.unix_socket(paths.directory().join("api.sock"));
            ("http://localhost".to_owned(), None)
        }
        Some(address) => (
            format!("http://{}", super::loopback(address)?),
            Some(super::read_token(&settings)?),
        ),
    };
    let client = builder.build().context(text().api_connect)?;
    let url = format!("{origin}{path}");
    let mut request = match body {
        Some(payload) => client.post(url).json(&payload),
        None => client.get(url),
    };
    if let Some(token) = token {
        request = request.bearer_auth(token.as_str());
    }
    let response = request.send().context(text().api_connect)?;
    ensure!(
        response.status() != StatusCode::UNAUTHORIZED,
        text().api_auth
    );
    if response.status() == StatusCode::CONFLICT && path == "/v1/route" {
        let value: Value =
            serde_json::from_reader(response.take(65537)).context(text().api_response)?;
        if value["error"] == "conflicting_pins" {
            bail!(crate::runtime_text::message!(conflicting_pins));
        }
        ensure!(
            value["error"] == "sessions_choice_required",
            text().api_rejected
        );
        let count = value["active_sessions"]
            .as_u64()
            .filter(|n| *n > 0)
            .context(text().api_response)?;
        bail!(SessionConflict(count));
    }
    ensure!(response.status().is_success(), text().api_rejected);
    Ok(response)
}

fn write_json(output: &mut impl Write, value: &Value) -> Result<()> {
    serde_json::to_writer(&mut *output, value).context(text().write_status)?;
    writeln!(output).context(text().write_status)?;
    output.flush().context(text().write_status)
}

fn post(paths: &Paths, path: &str, body: Value) -> Result<Value> {
    let response = request(paths, path, Some(body))?;
    let value: Value =
        serde_json::from_reader(response.take(65537)).context(text().api_response)?;
    ensure!(value["schema_version"] == 1, text().api_response);
    Ok(value)
}

pub fn route(
    paths: &Paths,
    node: &str,
    persist: bool,
    sessions: Option<Sessions>,
) -> Result<Option<Value>> {
    ensure!(
        crate::subscription::valid_node_name(node) && !node.contains("://"),
        text().arguments
    );
    let submit = |sessions: Option<Sessions>| {
        let mut body = json!({"node":node,"persist":persist});
        if let Some(choice) = sessions {
            body["sessions"] = json!(choice);
        }
        post(paths, "/v1/route", body)
    };
    match submit(sessions) {
        Ok(value) => Ok(Some(value)),
        Err(error) => {
            let Some(conflict) = error.downcast_ref::<SessionConflict>() else {
                return Err(error);
            };
            if sessions.is_some()
                || node == "auto"
                || !io::stdin().is_terminal()
                || !io::stderr().is_terminal()
            {
                return Err(error);
            }
            crate::interface::choose_sessions(conflict.0)?
                .map(|choice| submit(Some(choice)))
                .transpose()
        }
    }
}

pub fn select(paths: &Paths, node: &str, persist: bool, sessions: Option<Sessions>) -> Result<()> {
    let value = route(paths, node, persist, sessions)?.context(text().selection_cancelled)?;
    write_json(&mut io::stdout().lock(), &value)
}

pub fn refresh(paths: &Paths) -> Result<()> {
    let value = post(paths, "/v1/refresh", json!({}))?;
    write_json(&mut io::stdout().lock(), &value)
}

pub fn events(paths: &Paths) -> Result<()> {
    let response = request(paths, "/v1/events", None)?;
    read_events(response, io::stdout().lock())
}

fn read_events(input: impl Read, mut output: impl Write) -> Result<()> {
    let mut reader = BufReader::new(input);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take(65537)
            .read_line(&mut line)
            .context(text().api_connect)?;
        if n == 0 {
            return Ok(());
        }
        ensure!(n <= 65536 && line.ends_with('\n'), text().api_response);
        // The local API emits each event as one complete JSON data line.
        if let Some(data) = line.strip_prefix("data:") {
            let event: Value = serde_json::from_str(data).context(text().api_response)?;
            ensure!(event.is_object(), text().api_response);
            write_json(&mut output, &event)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn events_write_json_lines_and_skip_heartbeats() -> Result<()> {
        let input=b": connected\n\ndata: {\"type\": \"node.down\"}\n\n: keep-alive\n\ndata: {\"type\":\"node.up\"}\n\n";
        let mut output = Vec::new();
        read_events(&input[..], &mut output)?;
        assert_eq!(
            output,
            b"{\"type\":\"node.down\"}\n{\"type\":\"node.up\"}\n"
        );
        assert!(read_events(&b"data: invalid\n"[..], io::sink()).is_err());
        Ok(())
    }
}
