use super::*;
use crate::{
    cli_text::text,
    routing::list::{Files, Route, routes},
};
use anyhow::Context;
use std::io::{self, Write};

fn heading(lang: Language, route: &Route<'_>) -> String {
    let label = match route.kind {
        "block" => tui!(lang, rule_block).to_owned(),
        "service" => tui!(
            lang,
            routes_service,
            display_text(route.service.unwrap_or_default())
        ),
        "proxy" => tui!(lang, route_proxy).to_owned(),
        "direct" => tui!(lang, rule_direct).to_owned(),
        _ => tui!(
            lang,
            routes_default,
            if route.policy == "direct" {
                tui!(lang, route_direct)
            } else {
                tui!(lang, route_proxy)
            }
        ),
    };
    let destination = match route.destination {
        "block" => tui!(lang, routes_blocked),
        "direct" => tui!(lang, route_direct),
        "direct_bypass" => tui!(lang, route_direct_bypass),
        "balanced" => tui!(lang, routes_balanced),
        "stopped" => tui!(lang, stopped),
        "node" => &display_text(route.node.unwrap_or_default()),
        _ => tui!(lang, unavailable),
    };
    format!("{label} → {destination}")
}

// The UI stops after one page. Text output uses the same order without a page limit.
fn lines(
    lang: Language,
    routes: &[Route<'_>],
    expand: bool,
    query: &str,
    mut emit: impl FnMut(&str) -> io::Result<bool>,
) -> io::Result<()> {
    let query = query.trim().to_ascii_lowercase();
    let searching = !query.is_empty();
    for route in routes {
        let header = heading(lang, route);
        if !searching && !emit(&header)? {
            return Ok(());
        }
        if let Some(ports) = route.listen {
            for (kind, port) in [("HTTP", ports.http_port), ("SOCKS5", ports.socks_port)] {
                if let Some(port) = port
                    && !searching
                    && !emit(&format!("  {kind} {port}"))?
                {
                    return Ok(());
                }
            }
        }
        for item in &route.entries {
            let rule = item.rule;
            if !searching || rule.to_ascii_lowercase().contains(&query) {
                let label = match item.count {
                    Some(n) => format!("{rule} · {n}"),
                    None if rule.starts_with("geosite:") || rule.starts_with("geoip:") => {
                        format!("{rule} · {}", tui!(lang, routes_missing))
                    }
                    None => rule.to_owned(),
                };
                let row = if searching {
                    format!("{header} · {label}")
                } else {
                    format!("  {label}")
                };
                if !emit(&row)? {
                    return Ok(());
                }
            }
            if (expand || searching)
                && let Some(members) = &item.members
            {
                for member in members.iter()? {
                    let member = member?;
                    let row = if !searching {
                        format!("    {member}")
                    } else if member.to_ascii_lowercase().contains(&query) {
                        format!("{header} · {rule} · {member}")
                    } else {
                        continue;
                    };
                    if !emit(&row)? {
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}

fn snapshot(paths: &Paths, settings: &Settings) -> Result<(State, bool, Files)> {
    let state = paths.read_snapshot().context(text().read_state)?;
    let running = crate::stop::running(paths).context(text().read_state)?;
    let directory = crate::geo::directory(paths, settings)?;
    Ok((state, running, Files::open(directory.as_deref(), settings)))
}

pub(crate) fn list_routes(paths: &Paths, expand: bool, json: bool) -> Result<()> {
    let settings = paths.load_settings()?;
    let (state, running, files) = snapshot(paths, &settings)?;
    let list = routes(&settings, &state, running, &files, expand);
    let mut out = io::BufWriter::new(io::stdout().lock());
    let error = text().write_routes;
    if json {
        serde_json::to_writer(&mut out, &list).context(error)?;
        writeln!(out).context(error)?;
    } else {
        lines(settings.language, &list, expand, "", |line| {
            writeln!(out, "{line}")?;
            Ok(true)
        })
        .context(error)?;
    }
    out.flush().context(error)
}

impl Interface {
    pub(super) fn route_list(&self, paths: &Paths, settings: &Settings) -> Result<()> {
        let lang = self.language;
        let (state, running, files) = snapshot(paths, settings)?;
        let list = routes(settings, &state, running, &files, true);
        let mut query = String::new();
        let mut expand = false;
        let mut page = 0usize;
        loop {
            self.screen(tui!(lang, routes_title))?;
            let (height, width) = self.terminal.size();
            let limit = usize::from(height.saturating_sub(11).max(1));
            let mut skip = limit * page;
            let mut rows = Vec::new();
            lines(lang, &list, expand, &query, |line| {
                if skip > 0 {
                    skip -= 1;
                } else {
                    rows.push(menu_line(line, width));
                }
                Ok(rows.len() <= limit)
            })
            .context(text().write_routes)?;
            if rows.is_empty() {
                self.line(tui!(lang, routes_empty))?;
            }
            for row in rows.iter().take(limit) {
                self.line(row)?;
            }
            let mut choices = vec![tui!(lang, routes_search)];
            choices.push(if !query.is_empty() {
                tui!(lang, reset_search)
            } else if expand {
                tui!(lang, routes_collapse)
            } else {
                tui!(lang, routes_expand)
            });
            let more = rows.len() > limit;
            if more {
                choices.push(tui!(lang, page_next));
            }
            if page > 0 {
                choices.push(tui!(lang, page_back));
            }
            choices.push(tui!(lang, back));
            match self.select(tui!(lang, action), &choices, 0)? {
                Some(0) => {
                    query = self.text(tui!(lang, query_nodes), &query, true)?;
                    page = 0;
                }
                Some(1) => {
                    if query.is_empty() {
                        expand = !expand;
                    } else {
                        query.clear();
                    }
                    page = 0;
                }
                Some(2) if more => page += 1,
                Some(i) if page > 0 && i == 2 + usize::from(more) => page -= 1,
                _ => return Ok(()),
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/routes.rs"]
mod tests;
