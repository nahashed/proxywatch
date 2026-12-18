use crate::i18n::Language;
use std::{env, ffi::OsStr};
use time::{OffsetDateTime, UtcOffset};
use tz::TimeZone;

pub(crate) fn configured_zone(value: &str) -> Option<TimeZone> {
    // tz-rs can open arbitrary absolute paths, including after a leading colon.
    // Only allow names relative to system zoneinfo directories and POSIX rules.
    let name = value.strip_prefix(':').unwrap_or(value);
    if name.is_empty()
        || name.len() > 255
        || !name.bytes().all(|c| c.is_ascii_graphic())
        || name.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return None;
    }
    if value == "UTC" {
        return Some(TimeZone::utc());
    }
    TimeZone::from_posix_tz(value).ok()
}

pub(crate) fn instance_zone(configured: Option<&str>) -> Option<TimeZone> {
    match configured {
        Some(value) => configured_zone(value),
        None => server_zone(env::var_os("TZ").as_deref()),
    }
}

pub(crate) fn event_time(lang: Language, seconds: u64, zone: Option<&TimeZone>) -> Option<String> {
    let instant = OffsetDateTime::from_unix_timestamp(seconds.try_into().ok()?).ok()?;
    let local = zone.and_then(|zone| {
        let kind = zone.find_local_time_type(instant.unix_timestamp()).ok()?;
        let offset = UtcOffset::from_whole_seconds(kind.ut_offset()).ok()?;
        let name = kind.time_zone_designation();
        if offset.is_utc() && (name.is_empty() || name == "UTC") {
            return None;
        }
        let date = calendar(lang, instant.checked_to_offset(offset)?);
        let offset = offset_label(offset);
        Some(if name.is_empty() {
            format!("{date} {offset}")
        } else {
            format!("{date} {name} ({offset})")
        })
    });
    Some(local.unwrap_or_else(|| format!("{} UTC", calendar(lang, instant))))
}

fn server_zone(zone: Option<&OsStr>) -> Option<TimeZone> {
    match zone {
        None => TimeZone::local().ok(),
        Some(zone) if zone.is_empty() => Some(TimeZone::utc()),
        Some(zone) => TimeZone::from_posix_tz(zone.to_str()?).ok(),
    }
}

fn calendar(lang: Language, date: OffsetDateTime) -> String {
    let (year, month, day) = date.to_calendar_date();
    let month = u8::from(month);
    let day = match lang {
        Language::En => format!("{year:04}-{month:02}-{day:02}"),
        Language::Ru => format!("{day:02}.{month:02}.{year:04}"),
    };
    format!("{day} {:02}:{:02}", date.hour(), date.minute())
}

fn offset_label(offset: UtcOffset) -> String {
    let (hours, minutes, seconds) = offset.as_hms();
    let sign = if offset.is_negative() { '-' } else { '+' };
    let label = format!("UTC{sign}{:02}:{:02}", hours.abs(), minutes.abs());
    if seconds == 0 {
        label
    } else {
        format!("{label}:{:02}", seconds.abs())
    }
}

#[cfg(test)]
#[path = "../tests/unit/server_time.rs"]
mod tests;
