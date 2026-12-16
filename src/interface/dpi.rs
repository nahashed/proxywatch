use super::*;
use crate::routing::DirectBypass;

impl Interface {
    pub(super) fn dpi_overview(&self, paths: &Paths, settings: &Settings) -> Result<()> {
        let lang = self.language;
        let mode = match settings.direct_bypass.as_ref() {
            None => tui!(lang, dpi_off),
            Some(DirectBypass::Fragment { .. }) => "fragment",
            Some(DirectBypass::Socks { .. }) => "socks",
            Some(DirectBypass::Mark { .. }) => "mark",
        };
        loop {
            self.screen(tui!(lang, dpi_group))?;
            self.line(&tui!(lang, dpi_setting, mode))?;
            self.line("")?;
            for hint in [
                tui!(lang, dpi_fragment),
                tui!(lang, dpi_socks),
                tui!(lang, dpi_mark),
            ] {
                self.line(hint)?;
            }
            let prefix = match lang {
                Language::En => "",
                Language::Ru => "ru/",
            };
            self.line(&format!(
                "https://nahashed.github.io/proxywatch/{prefix}guide/zapret.html"
            ))?;
            self.line("")?;
            self.line(tui!(lang, dpi_notice))?;
            if self.select(
                tui!(lang, action),
                &[tui!(lang, dpi_test), tui!(lang, back)],
                1,
            )? != Some(0)
            {
                return Ok(());
            }
            self.measure_paths(paths)?;
        }
    }
}
