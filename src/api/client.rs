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
    let api = if path == "/v1/reload" {
        super::Config::running(paths).context(text().api_connect)?
    } else {
        paths.load_settings()?.api
    };
    let response = send(paths, &api, path, body)?;
    check_response(path, response)
}

// Use the endpoint pinned by the running monitor even if saved settings
// are awaiting reload. No CLI prompting or output on the stdio transport.
pub(crate) fn monitor_request(paths: &Paths, path: &str, body: Option<Value>) -> Result<Response> {
    send(paths, &super::Config::running(paths)?, path, body)
}

fn send(paths: &Paths, api: &super::Config, path: &str, body: Option<Value>) -> Result<Response> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout((path != "/v1/events").then(|| {
            Duration::from_secs(match path {
                "/v1/paths" => super::paths::TIMEOUT_SECONDS + 5,
                "/v1/status" => 1,
                _ => 65,
            })
        }));
    let (origin, token) = match api.listen.as_deref() {
        None => bail!(text().api_disabled),
        Some("unix") => {
            builder = builder.unix_socket(paths.runtime_directory(false)?.join("api.sock"));
            ("http://localhost".to_owned(), None)
        }
        Some(address) => (
            format!("http://{}", super::loopback(address)?),
            Some(super::read_token(api)?),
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
    request.send().context(text().api_connect)
}

fn check_response(path: &str, response: Response) -> Result<Response> {
    ensure!(
        response.status() != StatusCode::UNAUTHORIZED,
        text().api_auth
    );
    if response.status() == StatusCode::CONFLICT && path == "/v1/route" {
        let value: Value =
            serde_json::from_reader(response.take(65537)).context(text().api_response)?;
        if value["error"] == "filtered_pin" {
            bail!(crate::runtime_text::message!(filtered_pin));
        }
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
    if path == "/v1/reload" && !response.status().is_success() {
        let status = response.status();
        let value: Value =
            serde_json::from_reader(response.take(65537)).context(text().api_response)?;
        return Err(reload_error(status, &value));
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

pub fn measure_paths(paths: &Paths, options: super::paths::Request, json: bool) -> Result<()> {
    ensure!(options.valid_limits(), text().arguments);
    let response = request(paths, "/v1/paths", Some(json!(options)))?;
    let report: super::paths::Report =
        serde_json::from_reader(response.take(16 * 1024 * 1024)).context(text().api_response)?;
    ensure!(
        report.schema_version == 1 && !report.results.is_empty(),
        text().api_response
    );
    let mut output = io::stdout().lock();
    if json {
        write_json(&mut output, &json!(report))
    } else {
        report.table(&mut output).context(text().write_paths)
    }
}

pub fn refresh(paths: &Paths) -> Result<()> {
    let value = post(paths, "/v1/refresh", json!({}))?;
    write_json(&mut io::stdout().lock(), &value)
}

#[derive(Debug)]
pub struct RestartRequired(Vec<String>);

impl RestartRequired {
    pub(crate) fn fields(&self) -> &[String] {
        &self.0
    }
}

impl std::fmt::Display for RestartRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        json!({"error":"restart_required","fields":self.0}).fmt(f)
    }
}

fn reload_error(status: StatusCode, value: &Value) -> anyhow::Error {
    let labels = text();
    match (status, value["error"].as_str()) {
        (StatusCode::BAD_REQUEST, Some("empty_node_filter")) => {
            let service = value["service_index"]
                .as_u64()
                .filter(|index| (1..=16).contains(index));
            anyhow::Error::new(crate::node_filter::EmptyFilter(
                service.map(|index| index as usize),
            ))
        }
        (StatusCode::BAD_REQUEST, Some("invalid_settings")) => {
            anyhow::anyhow!(labels.invalid_settings)
        }
        (StatusCode::CONFLICT, Some("reload_failed")) if value["stage"] == "xray_routes" => {
            anyhow::anyhow!(labels.reload_xray_routes)
        }
        (StatusCode::CONFLICT, Some("reload_failed")) => anyhow::anyhow!(labels.reload_failed),
        (StatusCode::CONFLICT, Some("restart_required")) => {
            // Only print field names from the settings schema, never values
            // or arbitrary text returned by the API.
            let schema = json!(crate::storage::Settings::default());
            let fields: Option<Vec<_>> = value["fields"].as_array().and_then(|items| {
                items
                    .iter()
                    .map(|v| {
                        let field = v.as_str()?;
                        schema.get(field).map(|_| field.to_owned())
                    })
                    .collect()
            });
            match fields {
                Some(fields) if !fields.is_empty() => anyhow::anyhow!(RestartRequired(fields)),
                _ => anyhow::anyhow!(labels.api_response),
            }
        }
        _ => anyhow::anyhow!(labels.api_rejected),
    }
}

pub(crate) fn reload_saved(paths: &Paths) -> Result<()> {
    let value = post(paths, "/v1/reload", json!({}))?;
    ensure!(value["reloaded"] == true, text().api_response);
    Ok(())
}

pub fn reload(paths: &Paths) -> Result<()> {
    reload_saved(paths)?;
    write_json(
        &mut io::stdout().lock(),
        &json!({"schema_version":1,"reloaded":true}),
    )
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
    fn reload_reports_only_recognized_stages() {
        let reject = |stage: &str| {
            reload_error(
                StatusCode::CONFLICT,
                &json!({"error":"reload_failed","stage":stage,"message":"private-canary"}),
            )
            .to_string()
        };
        assert_eq!(reject("xray_routes"), text().reload_xray_routes);
        assert_eq!(reject("private-canary"), text().reload_failed);
    }

    #[test]
    fn restart_fields_are_schema_names_only() {
        let reject = |fields: Value| {
            reload_error(
                StatusCode::CONFLICT,
                &json!({"error":"restart_required", "fields":fields}),
            )
        };
        let valid = reject(json!(["api", "http_port"]));
        assert_eq!(
            valid.downcast_ref::<RestartRequired>().unwrap().fields(),
            ["api", "http_port"]
        );
        for fields in [json!([]), json!(["http_port", "canary"]), json!([null])] {
            let error = reject(fields);
            assert!(!error.is::<RestartRequired>());
            assert!(!error.to_string().contains("canary"));
        }
    }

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
