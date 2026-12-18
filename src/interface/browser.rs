use super::*;

#[derive(Default)]
pub(super) struct NodeBrowser {
    query: String,
    selected: usize,
}

fn matching(rows: &[String], query: &str) -> Vec<usize> {
    let query = query.trim().to_lowercase();
    rows.iter()
        .enumerate()
        .filter_map(|(index, row)| {
            (query.is_empty() || row.to_lowercase().contains(&query)).then_some(index)
        })
        .collect()
}

impl NodeBrowser {
    pub(super) fn at(selected: usize) -> Self {
        Self {
            selected,
            ..Self::default()
        }
    }

    pub(super) fn choose(
        &mut self,
        ui: &Interface,
        title: &str,
        rows: &[String],
    ) -> Result<Option<usize>> {
        let lang = ui.language;
        let size = usize::from(ui.terminal.size().0.saturating_sub(10).clamp(2, 8));
        loop {
            let hits = matching(rows, &self.query);
            let cursor = hits.iter().position(|i| *i == self.selected).unwrap_or(0);
            let start = cursor / size * size;
            let end = (start + size).min(hits.len());
            let mut labels = hits[start..end]
                .iter()
                .map(|&i| rows[i].clone())
                .collect::<Vec<_>>();
            let count = labels.len();
            let search = labels.len();
            labels.push(tui!(lang, find_node).to_owned());
            let reset = labels.len();
            if !self.query.is_empty() {
                labels.push(tui!(lang, reset_search).to_owned());
            }
            let next = labels.len();
            if end < hits.len() {
                labels.push(tui!(lang, page_next).to_owned());
            }
            let previous = labels.len();
            if start > 0 {
                labels.push(tui!(lang, page_back).to_owned());
            }
            labels.push(tui!(lang, back).to_owned());
            let prompt = if hits.is_empty() {
                tui!(lang, search_empty).to_owned()
            } else {
                tui!(lang, node_page, title, start + 1, end, hits.len())
            };
            match ui.select(&prompt, &labels, cursor - start)? {
                Some(i) if i < count => {
                    self.selected = hits[start + i];
                    return Ok(Some(self.selected));
                }
                Some(i) if i == search => {
                    self.query = ui.text(tui!(lang, query_nodes), "", true)?;
                    self.selected = 0;
                }
                Some(i) if i == reset && !self.query.is_empty() => {
                    self.query.clear();
                    self.selected = 0;
                }
                Some(i) if i == next && end < hits.len() => self.selected = hits[end],
                Some(i) if i == previous && start > 0 => self.selected = hits[start - size],
                _ => return Ok(None),
            }
        }
    }
}

impl Interface {
    pub(super) fn input_settings(&self, settings: &mut Settings) -> Result<()> {
        let lang = self.language;
        match self.select(
            tui!(lang, inputs_group),
            &[
                tui!(lang, local_ports),
                tui!(lang, proxy_access),
                tui!(lang, engine_options),
                tui!(lang, back),
            ],
            0,
        )? {
            Some(0) => {
                self.ports(settings, true)?;
            }
            Some(1) => {
                let address = Input::<String>::with_theme(&self.theme)
                    .with_prompt(tui!(lang, listen_address))
                    .default(settings.listen_address.to_string())
                    .validate_with(|s: &String| {
                        s.trim()
                            .parse::<IpAddr>()
                            .map(|_| ())
                            .map_err(|_| tui!(lang, invalid_address))
                    })
                    .interact_text_on(&self.terminal)?;
                self.access(
                    settings,
                    address.trim().parse()?,
                    settings.proxy_auth.is_some(),
                )?;
            }
            Some(2) => self.engine_options(settings)?,
            _ => {}
        }
        Ok(())
    }

    pub(super) fn instance_settings(&mut self, settings: &mut Settings) -> Result<()> {
        let lang = self.language;
        match self.select(
            tui!(lang, instance_group),
            &[
                tui!(lang, identity),
                tui!(lang, language_choice),
                tui!(lang, xray_path),
                tui!(lang, time_zone),
                tui!(lang, back),
            ],
            0,
        )? {
            Some(0) => self.identity(settings)?,
            Some(1) => {
                if let Some(language) = self.choose_language()? {
                    self.set_language(language);
                    settings.language = language;
                }
            }
            Some(2) => {
                settings.xray_binary =
                    self.text(tui!(lang, xray_binary), &settings.xray_binary, false)?
            }
            Some(3) => {
                let value = self.text(
                    tui!(lang, time_zone_prompt),
                    settings.time_zone.as_deref().unwrap_or_default(),
                    true,
                )?;
                settings.time_zone = (!value.is_empty()).then_some(value);
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn settings_guide(&self, title: &str, summary: &str, page: &str) -> Result<()> {
        self.screen(title)?;
        self.line(summary)?;
        let prefix = match self.language {
            Language::En => "",
            Language::Ru => "ru/",
        };
        self.line(&format!(
            "https://nahashed.github.io/proxywatch/{prefix}guide/{page}.html"
        ))?;
        self.pause()
    }
}
#[cfg(test)]
mod tests {
    use super::matching;
    #[test]
    fn filtering_keeps_original_indices_across_pages() {
        let mut rows: Vec<_> = (0..500).map(|i| format!("Node {i}")).collect();
        rows[483] = "Узел 23".into();
        assert_eq!(matching(&rows, " уЗеЛ "), vec![483]);
        assert_eq!(
            matching(&rows, "NODE 49"),
            [49, 490, 491, 492, 493, 494, 495, 496, 497, 498, 499]
        );
        assert_eq!(matching(&rows, "").len(), 500);
        assert!(matching(&rows, "unknown").is_empty());
    }
}
