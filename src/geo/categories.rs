//! Xray's GeoSiteList and GeoIPList share a protobuf layout. Only read
//! category codes so opening the menu doesn't load every domain and subnet.
use super::MAX_FILE;
use crate::routing::valid_geo;
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, BufReader, Read, Take},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

pub(crate) type Categories = BTreeSet<String>;

pub(crate) fn categories(directory: Option<&str>) -> Categories {
    let mut result = Categories::new();
    if let Some(dir) = directory.map(Path::new).filter(|dir| dir.is_absolute()) {
        for kind in ["geosite", "geoip"] {
            if let Ok(entries) = read_categories(&dir.join(format!("{kind}.dat")), kind) {
                result.extend(entries);
            }
        }
    }
    result
}

fn read_categories(path: &Path, kind: &str) -> io::Result<Categories> {
    let file = File::options()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut list = BufReader::new(file).take(meta.len());
    let mut categories = Categories::new();
    let mut count = 0;
    while list.limit() > 0 {
        count += 1;
        if count > 16_384 || varint(&mut list)? != 10 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let length = varint(&mut list)?;
        if length > list.limit() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut entry = list.by_ref().take(length);
        if let Some(code) = category_code(&mut entry)? {
            categories.insert(format!("{kind}:{}", code.to_ascii_lowercase()));
        }
        let remaining = entry.limit();
        list.get_mut().seek_relative(remaining as i64)?;
        list.set_limit(list.limit() - remaining);
    }
    Ok(categories)
}

fn category_code(entry: &mut Take<impl Read>) -> io::Result<Option<String>> {
    while entry.limit() > 0 {
        let tag = varint(entry)?;
        if tag == 10 {
            let size = varint(entry)?;
            if size > 128 {
                return Ok(None);
            }
            let mut code = [0; 128];
            let bytes = &mut code[..size as usize];
            entry.read_exact(bytes)?;
            return Ok(std::str::from_utf8(bytes)
                .ok()
                .filter(|value| valid_geo(value))
                .map(str::to_owned));
        }
        // Fields may be reordered. Skip unknown scalar and embedded fields.
        let skip = match tag & 7 {
            0 => {
                varint(entry)?;
                continue;
            }
            1 => 8,
            2 => varint(entry)?,
            5 => 4,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        if skip > entry.limit()
            || io::copy(&mut entry.by_ref().take(skip), &mut io::sink())? != skip
        {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(None)
}

fn varint(reader: &mut impl Read) -> io::Result<u64> {
    let mut value = 0;
    for shift in (0..35).step_by(7) {
        let mut byte = [0];
        reader.read_exact(&mut byte)?;
        value |= u64::from(byte[0] & 127) << shift;
        if byte[0] < 128 {
            return Ok(value);
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}
