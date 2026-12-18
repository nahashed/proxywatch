use super::*;
use crate::geo::{self, Categories};
use crate::routing::{DefaultRoute, Service, ServiceListen};
use crate::storage::ServiceState;

const TELEGRAM_NETWORKS: &[&str] = &include!("../../data/telegram-networks.ron");
const SERVICES: &[(&str, &str, &[&str])] = &include!("../../data/services.ron");

fn new_service(index: usize, interval_seconds: u64, categories: &Categories) -> Service {
    let (name, category, fallback) = SERVICES.get(index).copied().unwrap_or(("", "", &[]));
    let mut domains = if categories.contains(category) {
        vec![category.to_owned()]
    } else {
        fallback.iter().map(|s| (*s).to_owned()).collect()
    };
    if name == "Telegram" {
        domains.extend(TELEGRAM_NETWORKS.iter().map(|s| (*s).to_owned()));
    }
    let check_url = PRESETS
        .iter()
        .find_map(|&(label, url)| (label == name).then_some(url))
        .unwrap_or_default();
    Service {
        name: name.to_owned(),
        check_url: check_url.to_owned(),
        own_route: !domains.is_empty(),
        domains,
        interval_seconds,
        fixed_node: None,
        node_filter: Default::default(),
        allow_direct: false,
        allow_direct_bypass: false,
        volume_check: None,
        listen: None,
    }
}

pub(super) fn service_status(
    lang: Language,
    index: usize,
    name: &str,
    state: &ServiceState,
) -> String {
    let status = if state.checked_at == 0 {
        tui!(lang, pending).to_owned()
    } else if !state.available {
        tui!(lang, unavailable).to_owned()
    } else {
        let route = if state.direct_bypass {
            tui!(lang, route_direct_bypass).to_owned()
        } else if state.direct {
            tui!(lang, route_direct).to_owned()
        } else {
            state
                .active
                .as_deref()
                .map(display_text)
                .unwrap_or_else(|| tui!(lang, route_proxy).to_owned())
        };
        tui!(lang, service_available, tui!(lang, available), route)
    };
    tui!(lang, service_row, index, display_text(name), status)
}

fn search_categories<'a>(categories: &'a Categories, query: &str) -> Vec<&'a str> {
    let query = query.trim().to_ascii_lowercase();
    categories
        .iter()
        .filter(|rule| rule.contains(&query))
        .map(String::as_str)
        .collect()
}

impl Interface {
    pub(super) fn routing_menu(&self, paths: &Paths, settings: &mut Settings) -> Result<()> {
        let lang = self.language;
        loop {
            self.screen(tui!(lang, routing_menu))?;
            self.line(tui!(lang, route_order))?;
            self.line(tui!(lang, direct_warning))?;
            let defaults = [tui!(lang, route_proxy), tui!(lang, route_direct)];
            let dir = geo::directory(paths, settings)?;
            let categories = || geo::categories(dir.as_deref());
            let rules = &mut settings.routing;
            let default = usize::from(matches!(rules.default, DefaultRoute::Direct));
            let choices = [
                tui!(lang, services_count, settings.services.len()),
                tui!(lang, rule_count, tui!(lang, rule_block), rules.block.len()),
                tui!(lang, rule_count, tui!(lang, rule_proxy), rules.proxy.len()),
                tui!(
                    lang,
                    rule_count,
                    tui!(lang, rule_direct),
                    rules.direct.len()
                ),
                tui!(lang, rule_default, defaults[default]),
                tui!(lang, geo_dir).to_owned(),
                tui!(lang, blocked_only).to_owned(),
                tui!(lang, routes_title).to_owned(),
                tui!(lang, back).to_owned(),
            ];
            match self.select(tui!(lang, action), &choices, 0)? {
                Some(0) => self.services_menu(settings, &categories())?,
                Some(1) => self.rule_list(
                    tui!(lang, rule_block),
                    &mut rules.block,
                    false,
                    &categories(),
                )?,
                Some(2) => self.rule_list(
                    tui!(lang, rule_proxy),
                    &mut rules.proxy,
                    false,
                    &categories(),
                )?,
                Some(3) => self.rule_list(
                    tui!(lang, rule_direct),
                    &mut rules.direct,
                    false,
                    &categories(),
                )?,
                Some(4) => {
                    if let Some(choice) =
                        self.select(tui!(lang, default_choice), &defaults, default)?
                    {
                        rules.default = if choice == 0 {
                            DefaultRoute::Proxy
                        } else {
                            DefaultRoute::Direct
                        };
                    }
                }
                Some(5) => {
                    let path = self.text(
                        tui!(lang, geo_path),
                        settings.geo_dir.as_deref().unwrap_or_default(),
                        true,
                    )?;
                    settings.geo_dir = (!path.is_empty()).then_some(path);
                }
                Some(6) => match crate::routing::blocked_only(settings) {
                    Ok(preset) => {
                        self.line(tui!(lang, blocked_details))?;
                        self.line(tui!(lang, direct_warning))?;
                        if self.confirm(tui!(lang, blocked_consent), false)? {
                            settings.routing = preset;
                        }
                    }
                    Err(_) => {
                        self.line(tui!(lang, blocked_files))?;
                        self.pause()?;
                    }
                },
                Some(7) => self.route_list(paths, settings)?,
                _ => return Ok(()),
            }
        }
    }

    fn choose_category(&self, categories: &Categories) -> Result<Option<String>> {
        let lang = self.language;
        if categories.is_empty() {
            self.line(tui!(lang, geo_empty))?;
            self.pause()?;
            return Ok(None);
        }
        let query = self.text(tui!(lang, geo_search), "", true)?;
        let mut choices = search_categories(categories, &query);
        if choices.is_empty() {
            self.line(tui!(lang, geo_no_match))?;
            self.pause()?;
            return Ok(None);
        }
        choices.push(tui!(lang, back));
        Ok(self
            .select(tui!(lang, geo_choose), &choices, 0)?
            .filter(|&i| i < choices.len() - 1)
            .map(|i| choices[i].to_owned()))
    }

    fn rule_list(
        &self,
        title: &str,
        rules: &mut Vec<String>,
        service: bool,
        categories: &Categories,
    ) -> Result<()> {
        let lang = self.language;
        loop {
            self.screen(title)?;
            self.line(tui!(lang, domain_syntax))?;
            if service {
                self.line(tui!(lang, service_address_syntax))?;
            } else {
                self.line(tui!(lang, address_syntax))?;
            }
            let mut choices = vec![tui!(lang, add_rule).to_owned()];
            choices.push(tui!(lang, geo_choose).to_owned());
            choices.extend(rules.iter().map(|s| display_text(s)));
            choices.push(tui!(lang, back).to_owned());
            let Some(index) = self.select(tui!(lang, action), &choices, 0)? else {
                return Ok(());
            };
            if index == 0 {
                rules.push(self.text(tui!(lang, enter_rule), "", false)?);
            } else if index == 1 {
                if let Some(rule) = self.choose_category(categories)?
                    && !rules.contains(&rule)
                {
                    rules.push(rule);
                }
            } else if index - 2 < rules.len() {
                let actions = [
                    tui!(lang, replace_source),
                    tui!(lang, remove_source),
                    tui!(lang, back),
                ];
                match self.select(&choices[index], &actions, 0)? {
                    Some(0) => {
                        rules[index - 2] =
                            self.text(tui!(lang, enter_rule), &rules[index - 2], false)?
                    }
                    Some(1) => {
                        rules.remove(index - 2);
                    }
                    _ => (),
                }
            } else {
                return Ok(());
            }
        }
    }

    fn services_menu(&self, settings: &mut Settings, categories: &Categories) -> Result<()> {
        let lang = self.language;
        loop {
            self.screen(tui!(lang, routing_menu))?;
            let bypass = settings.direct_bypass.is_some();
            let mut choices = vec![tui!(lang, add_service).to_owned()];
            choices.extend(settings.services.iter().map(|s| display_text(&s.name)));
            choices.push(tui!(lang, back).to_owned());
            match self.select(tui!(lang, action), &choices, 0)? {
                Some(0) => {
                    if settings.services.len() >= 16 {
                        self.line(tui!(lang, service_limit))?;
                        self.pause()?;
                        continue;
                    }
                    let mut list = SERVICES
                        .iter()
                        .map(|&(label, _, _)| label)
                        .collect::<Vec<_>>();
                    list.push(tui!(lang, custom_service));
                    let Some(index) = self.select(tui!(lang, add_service), &list, 0)? else {
                        continue;
                    };
                    let mut draft = new_service(index, settings.interval_seconds, categories);
                    if draft.name.is_empty() {
                        draft.name = self.text(tui!(lang, service_name), "", false)?;
                        draft.check_url = self.secret(tui!(lang, check_url), "")?;
                    }
                    if let ServiceEdit::Save =
                        self.edit_service(&mut draft, false, bypass, categories)?
                    {
                        settings.services.push(draft);
                    }
                }
                Some(index) if index <= settings.services.len() => {
                    let mut draft = settings.services[index - 1].clone();
                    match self.edit_service(&mut draft, true, bypass, categories)? {
                        ServiceEdit::Save => settings.services[index - 1] = draft,
                        ServiceEdit::Remove => {
                            settings.services.remove(index - 1);
                        }
                        ServiceEdit::Cancel => (),
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn edit_service(
        &self,
        service: &mut Service,
        existing: bool,
        bypass: bool,
        categories: &Categories,
    ) -> Result<ServiceEdit> {
        let lang = self.language;
        let mut mode = vec![
            tui!(lang, diagnose_only),
            tui!(lang, own_proxy),
            tui!(lang, own_direct),
        ];
        if bypass {
            mode.extend([tui!(lang, own_bypass), tui!(lang, own_direct_and_bypass)]);
        }
        loop {
            self.screen(&display_text(&service.name))?;
            let selected = match (
                service.own_route,
                service.allow_direct,
                bypass && service.allow_direct_bypass,
            ) {
                (false, _, _) => 0,
                (true, false, false) => 1,
                (true, true, false) => 2,
                (true, false, true) => 3,
                (true, true, true) => 4,
            };
            let ports = service.listen.unwrap_or_default();
            let port = |n: Option<u16>| n.map_or_else(|| "-".into(), |n| n.to_string());
            let mut choices = vec![
                tui!(lang, save).to_owned(),
                tui!(lang, service_name).to_owned(),
                tui!(lang, service_target, target_label(lang, &service.check_url)),
                tui!(lang, service_interval, service.interval_seconds),
                mode[selected].to_owned(),
                tui!(
                    lang,
                    rule_count,
                    tui!(lang, service_domains),
                    service.domains.len()
                ),
                tui!(
                    lang,
                    service_ports,
                    port(ports.http_port),
                    port(ports.socks_port)
                ),
                tui!(lang, discard).to_owned(),
            ];
            if existing {
                choices.push(tui!(lang, remove_service).to_owned());
            }
            match self.select(tui!(lang, action), &choices, 0)? {
                Some(0) => {
                    if service.own_route && service.domains.is_empty() && service.listen.is_none() {
                        self.line(tui!(lang, service_needs_domain))?;
                        self.pause()?;
                        continue;
                    }
                    return Ok(ServiceEdit::Save);
                }
                Some(1) => {
                    service.name = self.text(tui!(lang, service_name), &service.name, false)?
                }
                Some(2) => {
                    service.check_url = self.secret(tui!(lang, check_url), &service.check_url)?
                }
                Some(3) => {
                    service.interval_seconds = self.positive(
                        tui!(lang, service_seconds),
                        service.interval_seconds,
                        MAX_DIAGNOSTIC_INTERVAL_SECONDS,
                    )?
                }
                Some(4) => {
                    self.line(tui!(lang, direct_warning))?;
                    if let Some(index) = self.select(tui!(lang, service_route), &mode, selected)? {
                        service.own_route = index != 0;
                        if !service.own_route {
                            service.fixed_node = None;
                            service.node_filter = Default::default();
                            service.listen = None;
                        }
                        service.allow_direct = matches!(index, 2 | 4);
                        service.allow_direct_bypass = matches!(index, 3 | 4);
                    }
                }
                Some(5) => self.rule_list(
                    tui!(lang, service_domains),
                    &mut service.domains,
                    true,
                    categories,
                )?,
                Some(6) => {
                    if !service.own_route {
                        self.line(tui!(lang, service_ports_route))?;
                        self.pause()?;
                        continue;
                    }
                    self.line(tui!(lang, service_ports_help))?;
                    let input = |label, current: Option<u16>| -> Result<Option<u16>> {
                        let value = self.number(
                            label,
                            current.unwrap_or_default().into(),
                            0,
                            u16::MAX.into(),
                        )? as u16;
                        Ok((value != 0).then_some(value))
                    };
                    let http_port = input(tui!(lang, http_port), ports.http_port)?;
                    let socks_port = input(tui!(lang, socks_port), ports.socks_port)?;
                    if http_port.is_some() && http_port == socks_port {
                        self.line(tui!(lang, port_conflict))?;
                        self.pause()?;
                        continue;
                    }
                    service.listen =
                        (http_port.is_some() || socks_port.is_some()).then_some(ServiceListen {
                            http_port,
                            socks_port,
                        });
                }
                Some(8) if existing && self.confirm(tui!(lang, remove_confirm), false)? => {
                    return Ok(ServiceEdit::Remove);
                }
                Some(8) => (),
                _ => return Ok(ServiceEdit::Cancel),
            }
        }
    }
}

enum ServiceEdit {
    Save,
    Remove,
    Cancel,
}

#[cfg(test)]
#[path = "../../tests/unit/routing_menu.rs"]
mod tests;
