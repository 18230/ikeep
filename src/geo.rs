//! Native zero-dependency V2Ray/Xray geoip.dat and geosite.dat protobuf reader.
use crate::config::{normalized, Action, FastRuleSet, Rule};
use ipnet::IpNet;
use std::{
    collections::HashSet,
    fs::File,
    io::{self, BufReader, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

const MAX_GEO_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_GEO_ENTRY_BYTES: usize = 16 * 1024 * 1024;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn read_varint_from<R: Read>(r: &mut R) -> io::Result<Option<u64>> {
    let mut out = 0u64;
    let mut first = [0u8; 1];
    match r.read(&mut first)? {
        0 => return Ok(None),
        1 => {
            out |= u64::from(first[0] & 0x7f);
            if (first[0] & 0x80) == 0 {
                return Ok(Some(out));
            }
        }
        _ => return Err(bad("unexpected read length")),
    }
    for shift in (7..64).step_by(7) {
        let mut b = [0u8; 1];
        if r.read(&mut b)? == 0 {
            return Err(bad("truncated protobuf varint"));
        }
        out |= u64::from(b[0] & 0x7f) << shift;
        if (b[0] & 0x80) == 0 {
            return Ok(Some(out));
        }
    }
    Err(bad("protobuf varint overflow"))
}

fn skip_exact<R: Read>(r: &mut R, len: u64) -> io::Result<()> {
    let copied = io::copy(&mut r.take(len), &mut io::sink())?;
    if copied != len {
        return Err(bad("truncated protobuf stream"));
    }
    Ok(())
}

fn skip_reader_field<R: Read>(r: &mut R, wire: u8) -> io::Result<()> {
    match wire {
        0 => {
            read_varint_from(r)?.ok_or_else(|| bad("truncated protobuf varint"))?;
        }
        1 => skip_exact(r, 8)?,
        2 => {
            let len = read_varint_from(r)?.ok_or_else(|| bad("truncated protobuf length"))?;
            if len > MAX_GEO_ENTRY_BYTES as u64 {
                return Err(bad("protobuf field exceeds max entry size"));
            }
            skip_exact(r, len)?;
        }
        5 => skip_exact(r, 4)?,
        _ => return Err(bad("unsupported protobuf wire type")),
    }
    Ok(())
}

fn read_varint(cur: &mut &[u8]) -> io::Result<u64> {
    let mut out = 0u64;
    for shift in (0..64).step_by(7) {
        let Some((&b, rest)) = cur.split_first() else {
            return Err(bad("truncated protobuf varint"));
        };
        *cur = rest;
        out |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(out);
        }
    }
    Err(bad("protobuf varint overflow"))
}

fn read_bytes<'a>(cur: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let len = usize::try_from(read_varint(cur)?).map_err(|_| bad("protobuf len overflow"))?;
    if cur.len() < len {
        return Err(bad("truncated protobuf bytes"));
    }
    let (head, tail) = cur.split_at(len);
    *cur = tail;
    Ok(head)
}

fn skip_field(cur: &mut &[u8], wire: u8) -> io::Result<()> {
    match wire {
        0 => {
            read_varint(cur)?;
        }
        1 => {
            if cur.len() < 8 {
                return Err(bad("truncated fixed64"));
            }
            *cur = &cur[8..];
        }
        2 => {
            read_bytes(cur)?;
        }
        5 => {
            if cur.len() < 4 {
                return Err(bad("truncated fixed32"));
            }
            *cur = &cur[4..];
        }
        _ => return Err(bad("unsupported protobuf wire type")),
    }
    Ok(())
}

fn decode_cidr(mut raw: &[u8]) -> io::Result<IpNet> {
    let mut ip_bytes: &[u8] = &[];
    let mut prefix: u32 = 0;
    while !raw.is_empty() {
        let tag = read_varint(&mut raw)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 7) as u8;
        match (field, wire) {
            (1, 2) => ip_bytes = read_bytes(&mut raw)?,
            (2, 0) => prefix = u32::try_from(read_varint(&mut raw)?).unwrap_or(255),
            _ => skip_field(&mut raw, wire)?,
        }
    }
    let pfx = u8::try_from(prefix).map_err(|_| bad("invalid CIDR prefix overflow"))?;
    let addr = match ip_bytes {
        [a, b, c, d] => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
        oct if oct.len() == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(oct);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return Err(bad("invalid CIDR IP byte length in geoip.dat")),
    };
    IpNet::new(addr, pfx).map_err(|_| bad("invalid CIDR prefix in geoip.dat"))
}

pub(crate) fn decode_geoip_reader<R: Read>(
    reader: &mut R,
    want: &str,
    action: Action,
) -> io::Result<FastRuleSet> {
    let want = want.trim().to_ascii_uppercase();
    let mut entry_buf = Vec::new();
    let mut cidrs = Vec::new();
    while let Some(tag) = read_varint_from(reader)? {
        let field = (tag >> 3) as u32;
        let wire = (tag & 7) as u8;
        if field == 1 && wire == 2 {
            let len = usize::try_from(
                read_varint_from(reader)?.ok_or_else(|| bad("truncated geoip entry length"))?,
            )
            .map_err(|_| bad("geoip entry len overflow"))?;
            if len > MAX_GEO_ENTRY_BYTES {
                return Err(bad("geoip entry exceeds 16 MiB limit"));
            }
            entry_buf.resize(len, 0);
            reader
                .read_exact(&mut entry_buf)
                .map_err(|_| bad("truncated geoip entry"))?;
            let mut entry = &entry_buf[..];
            let mut country = "";
            let mut raw_cidrs = Vec::new();
            while !entry.is_empty() {
                let etag = read_varint(&mut entry)?;
                match ((etag >> 3) as u32, (etag & 7) as u8) {
                    (1, 2) => {
                        country = std::str::from_utf8(read_bytes(&mut entry)?)
                            .map_err(|_| bad("bad geoip country UTF-8"))?;
                    }
                    (2, 2) => raw_cidrs.push(read_bytes(&mut entry)?),
                    (_, w) => skip_field(&mut entry, w)?,
                }
            }
            if country.eq_ignore_ascii_case(&want) {
                for raw_cidr in raw_cidrs {
                    cidrs.push(decode_cidr(raw_cidr)?);
                }
            }
            if entry_buf.capacity() > 64 * 1024 {
                entry_buf = Vec::new();
            }
        } else {
            skip_reader_field(reader, wire)?;
        }
    }
    let count = cidrs.len();
    let mut set = FastRuleSet {
        domains: HashSet::new(),
        suffixes: HashSet::new(),
        cidrs,
        ip_set: crate::config::IpSet::default(),
        action,
        count,
    };
    set.finalize();
    Ok(set)
}

pub fn load_geoip_tag(path: &Path, code: &str, action: Action) -> io::Result<FastRuleSet> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_GEO_FILE_BYTES {
        return Err(bad("geoip.dat exceeds size limit"));
    }
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let set = decode_geoip_reader(&mut reader, code, action)?;
    if !set.has_cidrs() {
        return Err(bad(format!(
            "geoip tag '{}' not found or empty in {}",
            code.trim().to_ascii_uppercase(),
            path.display()
        )));
    }
    Ok(set)
}

pub(crate) fn decode_geosite_reader<R: Read>(
    reader: &mut R,
    want: &str,
    action: Action,
) -> io::Result<(FastRuleSet, Vec<Rule>, bool)> {
    let want = want.trim().to_ascii_uppercase();
    let mut entry_buf = Vec::new();
    let mut set = FastRuleSet::empty(action.clone());
    let mut extra = Vec::new();
    let mut matched_country = false;
    while let Some(tag) = read_varint_from(reader)? {
        let field = (tag >> 3) as u32;
        let wire = (tag & 7) as u8;
        if field == 1 && wire == 2 {
            let len = usize::try_from(
                read_varint_from(reader)?.ok_or_else(|| bad("truncated geosite entry length"))?,
            )
            .map_err(|_| bad("geosite entry len overflow"))?;
            if len > MAX_GEO_ENTRY_BYTES {
                return Err(bad("geosite entry exceeds 16 MiB limit"));
            }
            entry_buf.resize(len, 0);
            reader
                .read_exact(&mut entry_buf)
                .map_err(|_| bad("truncated geosite entry"))?;
            let mut entry = &entry_buf[..];
            let mut country = "";
            while !entry.is_empty() {
                let etag = read_varint(&mut entry)?;
                match ((etag >> 3) as u32, (etag & 7) as u8) {
                    (1, 2) => {
                        country = std::str::from_utf8(read_bytes(&mut entry)?)
                            .map_err(|_| bad("bad geosite country UTF-8"))?;
                    }
                    (2, 2) => {
                        let mut dom = read_bytes(&mut entry)?;
                        if !country.eq_ignore_ascii_case(&want) {
                            continue;
                        }
                        matched_country = true;
                        let mut dtype: u64 = 0;
                        let mut val = "";
                        while !dom.is_empty() {
                            let dtag = read_varint(&mut dom)?;
                            match ((dtag >> 3) as u32, (dtag & 7) as u8) {
                                (1, 0) => dtype = read_varint(&mut dom)?,
                                (2, 2) => {
                                    val = std::str::from_utf8(read_bytes(&mut dom)?)
                                        .map_err(|_| bad("bad geosite domain UTF-8"))?;
                                }
                                (_, dw) => skip_field(&mut dom, dw)?,
                            }
                        }
                        if val.is_empty() {
                            continue;
                        }
                        match dtype {
                            0 => extra.push(Rule::Keyword(normalized(val), action.clone())),
                            1 => {
                                if let Ok(re) = crate::regex::Regex::parse(val) {
                                    extra.push(Rule::DomainRegex(re, action.clone()));
                                }
                            }
                            2 => {
                                set.suffixes.insert(normalized(val));
                                set.count += 1;
                            }
                            3 => {
                                set.domains.insert(normalized(val));
                                set.count += 1;
                            }
                            _ => {}
                        }
                    }
                    (_, w) => skip_field(&mut entry, w)?,
                }
            }
            if entry_buf.capacity() > 64 * 1024 {
                entry_buf = Vec::new();
            }
        } else {
            skip_reader_field(reader, wire)?;
        }
    }
    set.finalize();
    extra.shrink_to_fit();
    Ok((set, extra, matched_country))
}

pub fn load_geosite_tag(
    path: &Path,
    code: &str,
    action: Action,
) -> io::Result<(FastRuleSet, Vec<Rule>)> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_GEO_FILE_BYTES {
        return Err(bad("geosite.dat exceeds size limit"));
    }
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let (set, extra, matched_country) = decode_geosite_reader(&mut reader, code, action)?;
    if !matched_country && set.count == 0 && extra.is_empty() {
        return Err(bad(format!(
            "geosite tag '{}' not found in {}",
            code.trim().to_ascii_uppercase(),
            path.display()
        )));
    }
    Ok((set, extra))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pb_bytes(field: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![((field << 3) | 2) as u8];
        let mut len = payload.len();
        loop {
            let mut b = (len & 0x7f) as u8;
            len >>= 7;
            if len > 0 {
                b |= 0x80;
            }
            out.push(b);
            if len == 0 {
                break;
            }
        }
        out.extend_from_slice(payload);
        out
    }

    fn pb_varint(field: u32, v: u64) -> Vec<u8> {
        vec![(field << 3) as u8, v as u8]
    }

    #[test]
    fn decodes_geoip_and_geosite_protobuf_entries() {
        let path_ip = std::env::temp_dir().join(format!("ikeep-geoip-{}.dat", std::process::id()));
        let mut cidr = pb_bytes(1, &[1, 1, 1, 0]);
        cidr.extend(pb_varint(2, 24));
        let mut geoip = pb_bytes(1, b"TESTCC");
        geoip.extend(pb_bytes(2, &cidr));
        std::fs::write(&path_ip, pb_bytes(1, &geoip)).unwrap();
        let loaded_ip = load_geoip_tag(&path_ip, "testcc", Action::Direct).unwrap();
        assert!(loaded_ip.contains_ip("1.1.1.42".parse().unwrap()));
        assert!(!loaded_ip.contains_ip("1.1.2.1".parse().unwrap()));
        let _ = std::fs::remove_file(&path_ip);

        let path_site =
            std::env::temp_dir().join(format!("ikeep-geosite-{}.dat", std::process::id()));
        let mut dom1 = pb_varint(1, 2); // RootDomain (suffix)
        dom1.extend(pb_bytes(2, b"example.cn"));
        let mut dom2 = pb_varint(1, 3); // Full
        dom2.extend(pb_bytes(2, b"exact.cn"));
        let mut geosite = pb_bytes(1, b"CN");
        geosite.extend(pb_bytes(2, &dom1));
        geosite.extend(pb_bytes(2, &dom2));
        std::fs::write(&path_site, pb_bytes(1, &geosite)).unwrap();
        let (set, extra) = load_geosite_tag(&path_site, "cn", Action::Direct).unwrap();
        assert!(extra.is_empty());
        assert!(set.suffixes.contains("example.cn"));
        assert!(set.domains.contains("exact.cn"));
        let _ = std::fs::remove_file(&path_site);
    }

    #[test]
    fn geo_protobuf_decoder_fuzz_resistance() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next_u8 = || -> u8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        };
        for iter in 0..1500usize {
            let len = (iter * 13) % 256;
            let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
            let _ = decode_cidr(&buf);
            let mut s = buf.as_slice();
            while !s.is_empty() {
                let Ok(tag) = read_varint(&mut s) else {
                    break;
                };
                if skip_field(&mut s, (tag & 7) as u8).is_err() {
                    break;
                }
            }
        }
    }
}
