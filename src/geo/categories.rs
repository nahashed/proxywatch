//! Xray's GeoSiteList and GeoIPList share a protobuf layout. Index
//! category offsets without loading the domain or subnet lists.
use super::MAX_FILE;
use crate::routing::valid_geo;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, BufReader, Read, Take},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::Path,
};

pub(crate) type Categories = BTreeSet<String>;

pub(crate) fn categories(directory: Option<&str>) -> Categories {
    let mut result = Categories::new();
    if let Some(dir) = directory.map(Path::new).filter(|dir| dir.is_absolute()) {
        for kind in ["geosite", "geoip"] {
            if let Ok(entries) = GeoFile::open(&dir.join(format!("{kind}.dat"))) {
                result.extend(
                    entries
                        .offsets
                        .into_keys()
                        .map(|name| format!("{kind}:{name}")),
                );
            }
        }
    }
    result
}

pub(crate) struct GeoFile {
    file: File,
    offsets: BTreeMap<String, (u64, u64)>,
}

impl GeoFile {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let file = File::options()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > MAX_FILE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut list = BufReader::new(file).take(meta.len());
        let mut offsets = BTreeMap::new();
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
            let start = meta.len() - list.limit();
            let mut entry = list.by_ref().take(length);
            if let Some(code) = category_code(&mut entry)? {
                offsets
                    .entry(code.to_ascii_lowercase())
                    .or_insert((start, length));
            }
            let remaining = entry.limit();
            list.get_mut().seek_relative(remaining as i64)?;
            list.set_limit(list.limit() - remaining);
        }
        Ok(Self {
            file: list.into_inner().into_inner(),
            offsets,
        })
    }

    pub(crate) fn members<'a>(&'a self, rule: &'a str) -> io::Result<Members<'a>> {
        let (kind, filter) = rule.split_once(':').ok_or(io::ErrorKind::InvalidData)?;
        let mut parts = filter.split('@');
        let code = parts.next().unwrap_or_default().to_ascii_lowercase();
        let &(start, length) = self.offsets.get(&code).ok_or(io::ErrorKind::NotFound)?;
        let reader = BufReader::new(Region {
            file: &self.file,
            offset: start,
        });
        Ok(Members {
            reader: reader.take(length),
            network: kind == "geoip",
            attributes: parts.collect(),
            buffer: Vec::new(),
        })
    }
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
        skip_field(entry, tag)?;
    }
    Ok(None)
}

fn skip_field(entry: &mut Take<impl Read>, tag: u64) -> io::Result<()> {
    let skip = match tag & 7 {
        0 => {
            varint(entry)?;
            return Ok(());
        }
        1 => 8,
        2 => varint(entry)?,
        5 => 4,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    if skip > entry.limit() || io::copy(&mut entry.by_ref().take(skip), &mut io::sink())? != skip {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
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

struct Region<'a> {
    file: &'a File,
    offset: u64,
}

impl Read for Region<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let size = self.file.read_at(bytes, self.offset)?;
        self.offset += size as u64;
        Ok(size)
    }
}

// Keep one bounded protobuf record in memory, even for large categories.
pub(crate) struct Members<'a> {
    reader: Take<BufReader<Region<'a>>>,
    network: bool,
    attributes: Vec<&'a str>,
    buffer: Vec<u8>,
}

impl Members<'_> {
    fn read_member(&mut self) -> io::Result<Option<String>> {
        while self.reader.limit() > 0 {
            let tag = varint(&mut self.reader)?;
            if tag != 18 {
                skip_field(&mut self.reader, tag)?;
                continue;
            }
            let length = varint(&mut self.reader)?;
            if length > self.reader.limit() || length > 64 * 1024 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.buffer.resize(length as usize, 0);
            self.reader.read_exact(&mut self.buffer)?;
            if let Some(value) = decode(&self.buffer, self.network, &self.attributes)? {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }
}

impl Iterator for Members<'_> {
    type Item = io::Result<String>;
    fn next(&mut self) -> Option<Self::Item> {
        let next = self.read_member();
        if next.is_err() {
            self.reader.set_limit(0);
        }
        next.transpose()
    }
}

fn field<'a>(input: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let size = usize::try_from(varint(input)?).map_err(|_| io::ErrorKind::InvalidData)?;
    input
        .split_off(..size)
        .ok_or(io::ErrorKind::UnexpectedEof.into())
}

fn decode(mut input: &[u8], network: bool, filters: &[&str]) -> io::Result<Option<String>> {
    let mut number = 0;
    let mut bytes = &[][..];
    let mut attributes = Vec::new();
    while !input.is_empty() {
        match (network, varint(&mut input)?) {
            (true, 10) | (false, 18) => bytes = field(&mut input)?,
            (true, 16) | (false, 8) => number = varint(&mut input)?,
            (false, 26) => {
                let mut attribute = field(&mut input)?;
                if !filters.is_empty() && varint(&mut attribute)? == 10 {
                    attributes.push(field(&mut attribute)?);
                }
            }
            (_, tag) => {
                let length = input.len() as u64;
                skip_field(&mut input.by_ref().take(length), tag)?;
            }
        }
    }
    if network {
        let address = match bytes.len() {
            4 if number <= 32 => std::net::IpAddr::from(<[u8; 4]>::try_from(bytes).unwrap()),
            16 if number <= 128 => std::net::IpAddr::from(<[u8; 16]>::try_from(bytes).unwrap()),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        return Ok(Some(format!("{address}/{number}")));
    }
    if !filters.iter().all(|key| {
        attributes
            .iter()
            .any(|a| a.eq_ignore_ascii_case(key.as_bytes()))
    }) {
        return Ok(None);
    }
    let kind = ["keyword", "regexp", "domain", "full"]
        .get(usize::try_from(number).map_err(|_| io::ErrorKind::InvalidData)?)
        .ok_or(io::ErrorKind::InvalidData)?;
    let value = std::str::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(format!("{kind}:{value}")))
}
