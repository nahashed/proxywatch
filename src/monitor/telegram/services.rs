use super::{AlertText, Command, Menu, Node, PAGE, Route, Settings, State, alerts, safe_label};
use serde_json::{Value, json};

fn pages(
    menu: &mut Menu,
    keys: &mut Vec<Value>,
    words: &AlertText,
    start: usize,
    total: usize,
    page: impl Fn(usize) -> Command,
) {
    let mut buttons = vec![];
    if start > 0 {
        buttons.push(menu.add(words.bot_previous_page, page(start.saturating_sub(PAGE))));
    }
    if start + PAGE < total {
        buttons.push(menu.add(words.bot_next, page(start + PAGE)));
    }
    if !buttons.is_empty() {
        keys.push(Value::Array(buttons));
    }
}

pub(super) fn list(
    menu: &mut Menu,
    keys: &mut Vec<Value>,
    settings: &Settings,
    state: &State,
    start: usize,
) -> String {
    let w = alerts(settings.language);
    let instance = safe_label(&settings.instance_name, "Proxywatch");
    if settings.services.is_empty() {
        return format!("{instance}\n{}", w.bot_no_services);
    }
    let mut text = format!("{instance}\n{}", w.bot_services);
    for (index, service) in settings.services.iter().enumerate().skip(start).take(PAGE) {
        let label = format!("{}. {}", index + 1, safe_label(&service.name, w.service));
        let status = state.services.get(&service.name);
        let result = match status.filter(|s| s.checked_at > 0) {
            Some(s) if s.available => w.up,
            Some(_) => w.down,
            None => w.bot_waiting,
        };
        let route = if service.own_route {
            keys.push(json!([
                menu.add(&label, Command::ServiceNodes(service.name.clone(), 0))
            ]));
            match status {
                Some(s) if s.direct => w.direct.to_owned(),
                Some(s) if s.direct_bypass => w.direct_bypass.to_owned(),
                Some(s) => s.active.as_deref().map_or_else(
                    || w.service_blocked.to_owned(),
                    |n| safe_label(n, w.unnamed),
                ),
                None => w.unspecified.to_owned(),
            }
        } else {
            let active = super::main_route(state, w);
            format!("{} ({active})", w.bot_main_route)
        };
        text.push_str(&format!(
            "\n\n{label}\n{}: {route}\n{}: {result}",
            w.route, w.bot_check
        ));
    }
    pages(
        menu,
        keys,
        w,
        start,
        settings.services.len(),
        Command::Services,
    );
    text
}

pub(super) fn nodes(
    menu: &mut Menu,
    keys: &mut Vec<Value>,
    settings: &Settings,
    nodes: &[Node],
    name: &str,
    start: usize,
) -> String {
    let w = alerts(settings.language);
    let Some((index, service)) = settings
        .services
        .iter()
        .enumerate()
        .find(|(_, s)| s.own_route && s.name == name)
    else {
        return w.bot_unknown_service.to_owned();
    };
    keys.clear();
    let mut text = format!(
        "{}\n{}: {}",
        safe_label(&settings.instance_name, "Proxywatch"),
        w.service,
        safe_label(name, w.service)
    );
    let mut count = 0;
    for node in nodes
        .iter()
        .filter(|n| n.name != "auto" && settings.allows_service_node(service, &n.name))
    {
        if (start..start + PAGE).contains(&count) {
            let label = format!("{}. {}", count + 1, safe_label(&node.name, w.unnamed));
            keys.push(json!([
                menu.add(&label, Route::select(Some(name), Some(node)))
            ]));
        }
        count += 1;
    }
    if count == 0 {
        text.push_str(&format!("\n{}", w.bot_no_nodes));
    }
    pages(menu, keys, w, start, count, |page| {
        Command::ServiceNodes(name.to_owned(), page)
    });
    keys.push(json!([
        menu.add(w.bot_auto, Route::select(Some(name), None)),
        menu.add(w.bot_previous, Command::Services(index / PAGE * PAGE))
    ]));
    text
}
