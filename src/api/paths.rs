use crate::cli_text::text;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};

pub const TIMEOUT_SECONDS: u64 = 900;

fn default_bytes() -> u64 {
    262144
}

fn default_repeat() -> u8 {
    1
}

#[derive(clap::Args, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[arg(value_name = "URL", help = text().paths_url)]
    pub url: String,
    #[arg(long, value_name = "N", help = text().paths_bytes, default_value_t = default_bytes(), hide_default_value = true)]
    #[serde(default = "default_bytes")]
    pub bytes: u64,
    #[arg(long, value_name = "N", help = text().paths_repeat, default_value_t = default_repeat(), hide_default_value = true)]
    #[serde(default = "default_repeat")]
    pub repeat: u8,
    #[arg(long, help = text().paths_direct)]
    #[serde(default)]
    pub direct: bool,
}

impl Request {
    pub fn valid_limits(&self) -> bool {
        (1..=67108864).contains(&self.bytes) && (1..=10).contains(&self.repeat)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Path {
    Node,
    Direct,
    Fragment,
    Mark,
    Socks,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Ok,
    Failed,
    Timeout,
    Backoff,
    Unavailable,
}

#[derive(Deserialize, Serialize)]
pub struct Measurement {
    pub path: Path,
    pub index: Option<usize>,
    pub attempt: u8,
    pub ttfb_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub bytes: u64,
    pub kilobytes_per_second: Option<f64>,
    pub result: Outcome,
}

#[derive(Deserialize, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub results: Vec<Measurement>,
}

impl Report {
    pub fn table(&self, output: &mut impl Write) -> io::Result<()> {
        let t = text();
        let mut line = |path: &str,
                        attempt: &str,
                        first: &str,
                        total: &str,
                        bytes: &str,
                        speed: &str,
                        result: &str| {
            writeln!(
                output,
                "{path:<15} {attempt:>3} {first:>12} {total:>12} {bytes:>10} {speed:>12}  {result}"
            )
        };
        line(t.path, "#", t.ttfb, t.total, t.bytes, t.speed, t.result)?;
        let ms = |value: Option<u64>| value.map_or_else(|| "-".into(), |v| v.to_string());
        for row in &self.results {
            let path = match row.path {
                Path::Node => format!("{} {}", t.path_node, row.index.unwrap_or_default()),
                Path::Direct => t.direct.into(),
                Path::Fragment => "fragment".into(),
                Path::Mark => "mark".into(),
                Path::Socks => "socks".into(),
            };
            let result = match row.result {
                Outcome::Ok => t.success,
                Outcome::Failed => t.failed,
                Outcome::Timeout => t.timeout,
                Outcome::Backoff => t.backoff,
                Outcome::Unavailable => t.unavailable,
            };
            let speed = row
                .kilobytes_per_second
                .map_or_else(|| "-".into(), |v| format!("{v:.2}"));
            line(
                &path,
                &row.attempt.to_string(),
                &ms(row.ttfb_ms),
                &ms(row.total_ms),
                &row.bytes.to_string(),
                &speed,
                result,
            )?;
        }
        Ok(())
    }
}
