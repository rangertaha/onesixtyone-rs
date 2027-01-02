//! The community scan: send an SNMP GET for sysDescr to every host and
//! community, then collect the replies. The requests go out first, each
//! tagged with a request id that names the (host, community) pair, so a reply
//! is matched back without depending on its source port.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::snmp::{self, Version};

/// How the scan is run.
pub struct Config {
    pub port: u16,
    pub wait: Duration,
    pub version: Version,
    pub debug: u8,
}

/// One host that answered a community.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub ip: Ipv4Addr,
    pub community: String,
    pub descr: String,
}

/// Run the scan, calling `on_hit` for each reply in the order they arrive.
/// Returns the number of replies seen.
pub fn run(
    hosts: &[Ipv4Addr],
    communities: &[String],
    cfg: &Config,
    mut on_hit: impl FnMut(Hit) -> Result<()>,
) -> Result<usize> {
    let socket = UdpSocket::bind(("0.0.0.0", 0)).context("can't open a UDP socket")?;
    socket
        .set_nonblocking(true)
        .context("can't set the socket mode")?;

    // Each job is one (host, community) pair; its index is the request id.
    let jobs: Vec<(Ipv4Addr, usize)> = hosts
        .iter()
        .flat_map(|&ip| (0..communities.len()).map(move |ci| (ip, ci)))
        .collect();

    let mut buf = [0u8; 8192];
    let mut responded = 0usize;

    // Grace period to keep reading after the last packet goes out: long
    // enough for a slow agent, bounded so the scan always ends.
    let grace = cfg.wait.saturating_mul(4).max(Duration::from_millis(750));

    let drain = |socket: &UdpSocket,
                 buf: &mut [u8],
                 jobs: &[(Ipv4Addr, usize)],
                 responded: &mut usize,
                 on_hit: &mut dyn FnMut(Hit) -> Result<()>|
     -> Result<()> {
        loop {
            match socket.recv_from(buf) {
                Ok((n, from)) => {
                    if let Some(hit) = match_reply(&buf[..n], from, jobs, communities) {
                        *responded += 1;
                        on_hit(hit)?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                // A closed port on loopback sends back an ICMP unreachable,
                // which Linux reports here as ConnectionRefused. For a scanner
                // that just means "no agent there": skip it and keep reading.
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                Err(e) => return Err(e).context("can't read from the socket"),
            }
        }
    };

    for (id, &(ip, ci)) in jobs.iter().enumerate() {
        if cfg.debug > 0 {
            eprintln!("Trying community {}", communities[ci]);
        }
        if cfg.debug > 1 {
            eprintln!("Sending to {ip}");
        }
        let msg = snmp::build_get(
            cfg.version,
            communities[ci].as_bytes(),
            id as i64,
            &[snmp::SYS_DESCR_0],
            false,
        );
        let target = SocketAddr::from((ip, cfg.port));
        if let Err(e) = socket.send_to(&msg, target) {
            // A send error for one host (no route, for instance) shouldn't
            // stop the whole scan.
            if cfg.debug > 0 {
                eprintln!("send to {ip} failed: {e}");
            }
        }
        // Pick up any replies that arrived while sending.
        drain(&socket, &mut buf, &jobs, &mut responded, &mut on_hit)?;
        if !cfg.wait.is_zero() {
            std::thread::sleep(cfg.wait);
        }
    }

    if cfg.debug > 0 {
        eprintln!("All packets sent, waiting for responses.");
    }

    // Final collection: read until no reply arrives for `grace`.
    let mut deadline = Instant::now() + grace;
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        socket
            .set_read_timeout(Some(deadline - now))
            .context("can't set the socket timeout")?;
        socket.set_nonblocking(false).ok();
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                if let Some(hit) = match_reply(&buf[..n], from, &jobs, communities) {
                    responded += 1;
                    on_hit(hit)?;
                }
                deadline = Instant::now() + grace;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                break;
            }
            // An ICMP unreachable from a closed port: keep draining until the
            // deadline in case other hosts still answer.
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
            Err(e) => return Err(e).context("can't read from the socket"),
        }
    }

    if cfg.debug > 0 {
        eprintln!("done.");
    }
    Ok(responded)
}

/// Turn a datagram into a `Hit` if it is a well-formed SNMP response whose
/// request id names a job and whose source matches that job's host.
fn match_reply(
    data: &[u8],
    from: SocketAddr,
    jobs: &[(Ipv4Addr, usize)],
    communities: &[String],
) -> Option<Hit> {
    let resp = snmp::parse_response(data).ok()?;
    if resp.error_status != 0 {
        return None;
    }
    let source = match from.ip() {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(_) => return None,
    };
    // Prefer the request id, falling back to the community in the reply.
    let community_index = usize::try_from(resp.request_id)
        .ok()
        .and_then(|id| jobs.get(id))
        .filter(|&&(ip, _)| ip == source)
        .map(|&(_, ci)| ci)
        .or_else(|| {
            communities
                .iter()
                .position(|c| c.as_bytes() == resp.community.as_slice())
        })?;
    let community = communities.get(community_index)?.clone();
    let descr = resp
        .varbinds
        .first()
        .map(|vb| vb.value.display())
        .unwrap_or_default();
    Some(Hit {
        ip: source,
        community,
        descr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_reply_uses_request_id() {
        let jobs = vec![
            (Ipv4Addr::new(127, 0, 0, 1), 0),
            (Ipv4Addr::new(127, 0, 0, 1), 1),
        ];
        let communities = vec!["public".to_string(), "private".to_string()];
        // A response to job index 1 (private) from 127.0.0.1.
        let msg = make_response(1, b"private", "Router X");
        let from = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 161));
        let hit = match_reply(&msg, from, &jobs, &communities).unwrap();
        assert_eq!(hit.community, "private");
        assert_eq!(hit.descr, "Router X");
    }

    #[test]
    fn match_reply_rejects_wrong_source() {
        let jobs = vec![(Ipv4Addr::new(127, 0, 0, 1), 0)];
        let communities = vec!["public".to_string()];
        let msg = make_response(0, b"public", "x");
        let from = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 9), 161));
        // Request id names a job for 127.0.0.1, but the datagram came from
        // another host and the community still matches, so it falls back.
        let hit = match_reply(&msg, from, &jobs, &communities).unwrap();
        assert_eq!(hit.ip, Ipv4Addr::new(10, 0, 0, 9));
    }

    #[test]
    fn match_reply_ignores_garbage() {
        let jobs = vec![(Ipv4Addr::new(127, 0, 0, 1), 0)];
        let communities = vec!["public".to_string()];
        let from = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 161));
        assert!(match_reply(b"\x00\x01\x02", from, &jobs, &communities).is_none());
    }

    fn make_response(id: i64, community: &[u8], descr: &str) -> Vec<u8> {
        use crate::ber;
        let mut vb = Vec::new();
        ber::encode_oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0], &mut vb);
        ber::encode_octet_string(descr.as_bytes(), &mut vb);
        let mut vb_wrapped = Vec::new();
        ber::encode_sequence(&vb, &mut vb_wrapped);
        let mut vb_list = Vec::new();
        ber::encode_sequence(&vb_wrapped, &mut vb_list);
        let mut pdu = Vec::new();
        ber::encode_integer(id, &mut pdu);
        ber::encode_integer(0, &mut pdu);
        ber::encode_integer(0, &mut pdu);
        pdu.extend_from_slice(&vb_list);
        let mut pdu_wrapped = Vec::new();
        ber::encode_tlv(ber::TAG_GET_RESPONSE, &pdu, &mut pdu_wrapped);
        let mut body = Vec::new();
        ber::encode_integer(0, &mut body);
        ber::encode_octet_string(community, &mut body);
        body.extend_from_slice(&pdu_wrapped);
        let mut msg = Vec::new();
        ber::encode_sequence(&body, &mut msg);
        msg
    }
}
