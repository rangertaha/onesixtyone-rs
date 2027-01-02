//! Target parsing: a single IPv4 address or a CIDR block (`192.0.2.0/24`), on
//! the command line or one per line in a file. onesixtyone takes "an IPv4
//! address or an IPv4 address and a netmask"; the CIDR form covers both.

use std::fs;
use std::io::{self, BufRead};
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{Context, Result, bail};

/// onesixtyone's ceiling on the number of hosts.
pub const MAX_HOSTS: usize = 65536;

/// Expand one target token into addresses. A plain address yields one; a CIDR
/// block yields every address in the block, network and broadcast included,
/// like onesixtyone.
pub fn parse_token(token: &str) -> Result<Vec<Ipv4Addr>> {
    let token = token.trim();
    if token.is_empty() {
        return Ok(Vec::new());
    }
    match token.split_once('/') {
        None => {
            let addr: Ipv4Addr = token
                .parse()
                .with_context(|| format!("not an IPv4 address: {token}"))?;
            Ok(vec![addr])
        }
        Some((addr, bits)) => {
            let base: Ipv4Addr = addr
                .parse()
                .with_context(|| format!("not an IPv4 address: {addr}"))?;
            let prefix: u32 = bits
                .parse()
                .with_context(|| format!("not a prefix length: /{bits}"))?;
            if prefix > 32 {
                bail!("prefix /{prefix} is out of range (0-32)");
            }
            let host_bits = 32 - prefix;
            let count: u64 = 1u64 << host_bits;
            if count as usize > MAX_HOSTS {
                bail!("/{prefix} is {count} hosts, more than the limit of {MAX_HOSTS}");
            }
            let base_u32 = u32::from(base);
            // Mask down to the network address so 192.0.2.5/24 means the whole
            // 192.0.2.0/24 block, as onesixtyone treats it.
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << host_bits
            };
            let network = base_u32 & mask;
            let mut out = Vec::with_capacity(count as usize);
            for i in 0..count as u32 {
                out.push(Ipv4Addr::from(network + i));
            }
            Ok(out)
        }
    }
}

/// Read targets from a file (or stdin when the path is `-`), one token per
/// line. Blank lines and lines starting with `#` are skipped.
pub fn from_file(path: &str) -> Result<Vec<Ipv4Addr>> {
    let reader: Box<dyn BufRead> = if path == "-" {
        Box::new(io::BufReader::new(io::stdin()))
    } else {
        let file = fs::File::open(Path::new(path))
            .with_context(|| format!("can't open host file {path}"))?;
        Box::new(io::BufReader::new(file))
    };
    let mut out = Vec::new();
    for line in reader.lines() {
        let line = line.context("can't read host file")?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.extend(parse_token(line)?);
        if out.len() > MAX_HOSTS {
            bail!("more than {MAX_HOSTS} hosts");
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_address() {
        assert_eq!(
            parse_token("192.0.2.1").unwrap(),
            [Ipv4Addr::new(192, 0, 2, 1)]
        );
    }

    #[test]
    fn cidr_24_has_256_addresses() {
        let hosts = parse_token("192.0.2.0/24").unwrap();
        assert_eq!(hosts.len(), 256);
        assert_eq!(hosts[0], Ipv4Addr::new(192, 0, 2, 0));
        assert_eq!(hosts[255], Ipv4Addr::new(192, 0, 2, 255));
    }

    #[test]
    fn cidr_masks_to_network() {
        // A host address with a prefix still expands the whole block.
        let hosts = parse_token("192.0.2.130/24").unwrap();
        assert_eq!(hosts[0], Ipv4Addr::new(192, 0, 2, 0));
        assert_eq!(hosts.len(), 256);
    }

    #[test]
    fn cidr_30() {
        let hosts = parse_token("192.0.2.4/30").unwrap();
        assert_eq!(
            hosts,
            [
                Ipv4Addr::new(192, 0, 2, 4),
                Ipv4Addr::new(192, 0, 2, 5),
                Ipv4Addr::new(192, 0, 2, 6),
                Ipv4Addr::new(192, 0, 2, 7),
            ]
        );
    }

    #[test]
    fn cidr_32_is_one_host() {
        assert_eq!(parse_token("192.0.2.1/32").unwrap().len(), 1);
    }

    #[test]
    fn bad_address() {
        assert!(parse_token("999.0.0.1").is_err());
        assert!(parse_token("not-an-ip").is_err());
    }

    #[test]
    fn bad_prefix() {
        assert!(parse_token("192.0.2.0/33").is_err());
        assert!(parse_token("192.0.2.0/x").is_err());
    }

    #[test]
    fn too_many_hosts() {
        // /15 is 131072 hosts, over the limit.
        assert!(parse_token("10.0.0.0/15").is_err());
    }

    #[test]
    fn empty_token() {
        assert!(parse_token("   ").unwrap().is_empty());
    }
}
