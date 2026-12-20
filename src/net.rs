//! UDP transport for SNMP: a socket that sends a request and reads the reply,
//! used by the info mode's synchronous queries. The scanner in `scan` drives
//! its own socket so it can fire many requests before collecting replies.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use anyhow::{Context, Result};

use crate::snmp::{self, Response, Version};

/// A synchronous SNMP session to one host and port.
pub struct Session {
    socket: UdpSocket,
    target: SocketAddr,
    version: Version,
    next_id: i64,
}

impl Session {
    /// Open a session, binding a local UDP socket.
    pub fn open(host: Ipv4Addr, port: u16, version: Version, timeout: Duration) -> Result<Session> {
        let socket = UdpSocket::bind(("0.0.0.0", 0)).context("can't open a UDP socket")?;
        socket
            .set_read_timeout(Some(timeout))
            .context("can't set the socket timeout")?;
        Ok(Session {
            socket,
            target: SocketAddr::from((host, port)),
            version,
            next_id: 1,
        })
    }

    fn request_id(&mut self) -> i64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    /// Send one request (GET or GETNEXT) for a single OID and read the reply.
    /// Retries twice on a timeout, then returns `None` if nothing answered.
    fn query(&mut self, community: &[u8], oid: &[u64], next: bool) -> Result<Option<Response>> {
        let id = self.request_id();
        let msg = snmp::build_get(self.version, community, id, &[oid], next);
        for _ in 0..3 {
            self.socket
                .send_to(&msg, self.target)
                .context("can't send the SNMP request")?;
            let mut buf = [0u8; 8192];
            match self.socket.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if from.ip() != self.target.ip() {
                        continue;
                    }
                    match snmp::parse_response(&buf[..n]) {
                        Ok(resp) if resp.request_id == id => return Ok(Some(resp)),
                        // A stray or unparsable datagram: keep waiting within
                        // the retry budget.
                        _ => continue,
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        // A closed port on loopback reports back as refused.
                        || e.kind() == io::ErrorKind::ConnectionRefused =>
                {
                    continue;
                }
                Err(e) => return Err(e).context("can't read the SNMP reply"),
            }
        }
        Ok(None)
    }

    /// GET a single OID, returning its value if the agent answered without an
    /// error and the variable exists.
    pub fn get(&mut self, community: &[u8], oid: &[u64]) -> Result<Option<snmp::VarBind>> {
        match self.query(community, oid, false)? {
            Some(resp) if resp.error_status == 0 => Ok(resp.varbinds.into_iter().next()),
            _ => Ok(None),
        }
    }

    /// Walk a subtree with GETNEXT, returning every variable whose OID starts
    /// with `base`. Stops at the end of the subtree, an exception value, or a
    /// missing reply.
    pub fn walk(&mut self, community: &[u8], base: &[u64]) -> Result<Vec<snmp::VarBind>> {
        let mut out = Vec::new();
        let mut current = base.to_vec();
        // A generous bound so a looping agent can't hang the walk.
        for _ in 0..10_000 {
            let resp = match self.query(community, &current, true)? {
                Some(r) if r.error_status == 0 => r,
                _ => break,
            };
            let Some(vb) = resp.varbinds.into_iter().next() else {
                break;
            };
            if vb.value.is_end() || !vb.oid.starts_with(base) {
                break;
            }
            // Guard against an agent that doesn't advance.
            if vb.oid <= current {
                break;
            }
            current = vb.oid.clone();
            out.push(vb);
        }
        Ok(out)
    }
}

/// Fail early with a clear message if a host name was given instead of an IPv4
/// address.
pub fn parse_host(host: &str) -> Result<Ipv4Addr> {
    host.split('/')
        .next()
        .unwrap_or(host)
        .parse()
        .with_context(|| format!("not an IPv4 address: {host}"))
}
