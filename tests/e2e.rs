//! End to end tests: a fake SNMP agent on 127.0.0.1, inside the test, that the
//! built binary talks to. No packet leaves the machine and no agent is needed
//! on the system. The agent here encodes and decodes SNMP on its own, so it is
//! an independent check of the binary's wire format.

use std::net::UdpSocket;
use std::process::{Command, Output};
use std::thread;

const BIN: &str = env!("CARGO_BIN_EXE_onesixtyone-rs");

// ---------------------------------------------------------------------------
// A minimal SNMP agent. It answers GET and GETNEXT for a small MIB, but only
// to the community it was started with, so a scan of the wrong community gets
// no reply.
// ---------------------------------------------------------------------------

enum Val {
    Int(i64),
    Str(&'static str),
    Bytes(Vec<u8>),
    Oid(Vec<u64>),
    TimeTicks(u32),
}

fn mib() -> Vec<(Vec<u64>, Val)> {
    let mut m: Vec<(Vec<u64>, Val)> = vec![
        (
            vec![1, 3, 6, 1, 2, 1, 1, 1, 0],
            Val::Str("Test Device onesixtyone-rs e2e"),
        ),
        (
            vec![1, 3, 6, 1, 2, 1, 1, 2, 0],
            Val::Oid(vec![1, 3, 6, 1, 4, 1, 8072, 3, 2, 10]),
        ),
        (vec![1, 3, 6, 1, 2, 1, 1, 3, 0], Val::TimeTicks(4_294_967)),
        (vec![1, 3, 6, 1, 2, 1, 1, 4, 0], Val::Str("ops@example.net")),
        (vec![1, 3, 6, 1, 2, 1, 1, 5, 0], Val::Str("fakebox")),
        (vec![1, 3, 6, 1, 2, 1, 1, 6, 0], Val::Str("Test Lab")),
        (vec![1, 3, 6, 1, 2, 1, 1, 7, 0], Val::Int(72)),
        (vec![1, 3, 6, 1, 2, 1, 2, 1, 0], Val::Int(2)),
        // ifTable columns, indexed by ifIndex.
        (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1], Val::Str("lo")),
        (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2], Val::Str("eth0")),
        (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 6, 1], Val::Bytes(vec![])),
        (
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 6, 2],
            Val::Bytes(vec![0x52, 0x54, 0x00, 0x12, 0x34, 0x56]),
        ),
        (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 1], Val::Int(1)),
        (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 2], Val::Int(1)),
        (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 1], Val::Int(1)),
        (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 2], Val::Int(2)),
    ];
    m.sort_by(|a, b| a.0.cmp(&b.0));
    m
}

/// Start the agent on an ephemeral port and return that port.
fn spawn_agent(community: &'static str) -> u16 {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    thread::spawn(move || {
        let mib = mib();
        let mut buf = [0u8; 8192];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf) else {
                continue;
            };
            if let Some(reply) = handle(&buf[..n], community, &mib) {
                let _ = socket.send_to(&reply, from);
            }
        }
    });
    port
}

/// Build a reply to one request, or None to stay silent.
fn handle(req: &[u8], community: &str, mib: &[(Vec<u64>, Val)]) -> Option<Vec<u8>> {
    let msg = read_tlv(req)?; // outer SEQUENCE
    if msg.tag != 0x30 {
        return None;
    }
    let version = read_tlv(msg.content)?;
    let comm = read_tlv(version.rest)?;
    if comm.content != community.as_bytes() {
        return None; // wrong community: no reply
    }
    let pdu = read_tlv(comm.rest)?;
    let get_next = match pdu.tag {
        0xA0 => false,
        0xA1 => true,
        _ => return None,
    };
    let rid = read_tlv(pdu.content)?; // request-id INTEGER
    let err = read_tlv(rid.rest)?;
    let idx = read_tlv(err.rest)?;
    let vb_list = read_tlv(idx.rest)?; // varbind list SEQUENCE
    let vb = read_tlv(vb_list.content)?; // first varbind SEQUENCE
    let oid_tlv = read_tlv(vb.content)?;
    let want = decode_oid(oid_tlv.content)?;

    // Resolve the variable.
    let (oid, value_bytes) = if get_next {
        match mib.iter().find(|(o, _)| *o > want) {
            Some((o, v)) => (o.clone(), encode_value(v)),
            None => (want.clone(), vec![0x82, 0x00]), // endOfMibView
        }
    } else {
        match mib.iter().find(|(o, _)| *o == want) {
            Some((o, v)) => (o.clone(), encode_value(v)),
            None => (want.clone(), vec![0x80, 0x00]), // noSuchObject
        }
    };

    // varbind = SEQUENCE { OID, value }
    let mut vb_body = Vec::new();
    encode_oid(&oid, &mut vb_body);
    vb_body.extend_from_slice(&value_bytes);
    let vb_wrapped = tlv(0x30, &vb_body);
    let vbl = tlv(0x30, &vb_wrapped);

    // PDU = GetResponse { request-id, 0, 0, varbindlist }
    let mut pdu_body = Vec::new();
    pdu_body.extend_from_slice(&tlv(0x02, rid.content));
    pdu_body.extend_from_slice(&encode_int(0));
    pdu_body.extend_from_slice(&encode_int(0));
    pdu_body.extend_from_slice(&vbl);
    let pdu_wrapped = tlv(0xA2, &pdu_body);

    let mut body = Vec::new();
    body.extend_from_slice(&tlv(0x02, version.content));
    body.extend_from_slice(&tlv(0x04, community.as_bytes()));
    body.extend_from_slice(&pdu_wrapped);
    Some(tlv(0x30, &body))
}

// --- tiny BER, independent of the crate under test ---

struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    rest: &'a [u8],
}

fn read_tlv(input: &[u8]) -> Option<Tlv<'_>> {
    let tag = *input.first()?;
    let first = *input.get(1)?;
    let (len, used) = if first < 0x80 {
        (first as usize, 1)
    } else {
        let count = (first & 0x7f) as usize;
        let bytes = input.get(2..2 + count)?;
        let mut len = 0usize;
        for &b in bytes {
            len = (len << 8) | b as usize;
        }
        (len, 1 + count)
    };
    let start = 1 + used;
    let end = start.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some(Tlv {
        tag,
        content: &input[start..end],
        rest: &input[end..],
    })
}

fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap();
        out.push(0x80 | (bytes.len() - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    encode_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn encode_int(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < bytes.len() - 1
        && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0))
    {
        start += 1;
    }
    tlv(0x02, &bytes[start..])
}

fn encode_uint(tag: u8, v: u32) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(3);
    let mut content = bytes[first..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0); // keep it unsigned
    }
    tlv(tag, &content)
}

fn encode_value(v: &Val) -> Vec<u8> {
    match v {
        Val::Int(n) => encode_int(*n),
        Val::Str(s) => tlv(0x04, s.as_bytes()),
        Val::Bytes(b) => tlv(0x04, b),
        Val::Oid(arcs) => {
            let mut out = Vec::new();
            encode_oid(arcs, &mut out);
            out
        }
        Val::TimeTicks(t) => encode_uint(0x43, *t),
    }
}

fn encode_base128(mut v: u64, out: &mut Vec<u8>) {
    let mut stack = Vec::new();
    stack.push((v & 0x7f) as u8);
    v >>= 7;
    while v > 0 {
        stack.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    stack.reverse();
    out.extend_from_slice(&stack);
}

fn encode_oid(arcs: &[u64], out: &mut Vec<u8>) {
    let mut content = Vec::new();
    encode_base128(40 * arcs[0] + arcs[1], &mut content);
    for &a in &arcs[2..] {
        encode_base128(a, &mut content);
    }
    out.extend_from_slice(&tlv(0x06, &content));
}

fn decode_oid(content: &[u8]) -> Option<Vec<u64>> {
    let first = *content.first()?;
    let mut arcs = vec![(first / 40) as u64, (first % 40) as u64];
    let mut v = 0u64;
    for &b in &content[1..] {
        v = (v << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            arcs.push(v);
            v = 0;
        }
    }
    Some(arcs)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn scan_finds_the_right_community() {
    let port = spawn_agent("public");
    let p = port.to_string();
    let o = run(&["-p", &p, "-w", "0", "127.0.0.1", "public"]);
    assert_eq!(o.status.code(), Some(0));
    let s = stdout(&o);
    assert!(s.contains("Scanning 1 hosts, 1 communities"), "{s}");
    assert!(
        s.contains("127.0.0.1 [public] Test Device onesixtyone-rs e2e"),
        "{s}"
    );
}

#[test]
fn scan_wrong_community_no_hit() {
    let port = spawn_agent("public");
    let p = port.to_string();
    let o = run(&["-p", &p, "-w", "0", "127.0.0.1", "private"]);
    assert_eq!(o.status.code(), Some(0));
    let s = stdout(&o);
    assert!(s.contains("Scanning 1 hosts, 1 communities"), "{s}");
    assert!(!s.contains("[private]"), "should be no hit: {s}");
}

#[test]
fn scan_default_communities_finds_only_public() {
    let port = spawn_agent("public");
    let p = port.to_string();
    let o = run(&["-p", &p, "-w", "0", "127.0.0.1"]);
    let s = stdout(&o);
    assert!(s.contains("Scanning 1 hosts, 2 communities"), "{s}");
    assert!(s.contains("[public]"), "{s}");
    assert!(!s.contains("[private]"), "{s}");
}

#[test]
fn scan_short_mode() {
    let port = spawn_agent("public");
    let p = port.to_string();
    let o = run(&["-p", &p, "-w", "0", "-s", "127.0.0.1", "public"]);
    let s = stdout(&o);
    assert!(s.lines().any(|l| l == "127.0.0.1"), "{s}");
    assert!(!s.contains("[public]"), "{s}");
}

#[test]
fn scan_json_output() {
    let port = spawn_agent("public");
    let p = port.to_string();
    let o = run(&["-p", &p, "-w", "0", "--json", "127.0.0.1", "public"]);
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(doc["found"].as_array().unwrap().len(), 1);
    assert_eq!(doc["found"][0]["ip"], "127.0.0.1");
    assert_eq!(doc["found"][0]["community"], "public");
    assert_eq!(
        doc["found"][0]["sysdescr"],
        "Test Device onesixtyone-rs e2e"
    );
}

#[test]
fn scan_writes_log_file() {
    let port = spawn_agent("public");
    let p = port.to_string();
    let mut log = std::env::temp_dir();
    log.push(format!("onesixtyone-rs-e2e-{}-{p}.log", std::process::id()));
    let log_s = log.to_string_lossy().into_owned();
    let _ = std::fs::remove_file(&log);
    let o = run(&["-p", &p, "-w", "0", "-o", &log_s, "127.0.0.1", "public"]);
    assert_eq!(o.status.code(), Some(0));
    let contents = std::fs::read_to_string(&log).unwrap();
    assert!(contents.contains("127.0.0.1 [public]"), "{contents}");
    let _ = std::fs::remove_file(&log);
}

#[test]
fn info_reads_system_and_interfaces() {
    let port = spawn_agent("public");
    let p = port.to_string();
    let o = run(&["info", "-p", &p, "-w", "300", "127.0.0.1", "public"]);
    assert_eq!(o.status.code(), Some(0));
    let s = stdout(&o);
    assert!(
        s.contains("System description: Test Device onesixtyone-rs e2e"),
        "{s}"
    );
    assert!(s.contains("System name: fakebox"), "{s}");
    assert!(s.contains("ops@example.net"), "{s}");
    assert!(s.contains("Interfaces: 2"), "{s}");
    assert!(s.contains("lo"), "{s}");
    assert!(s.contains("eth0"), "{s}");
    // ifOperStatus.2 is down.
    assert!(s.contains("oper status: down"), "{s}");
}

#[test]
fn info_json() {
    let port = spawn_agent("public");
    let p = port.to_string();
    let o = run(&[
        "info",
        "-p",
        &p,
        "-w",
        "300",
        "--json",
        "127.0.0.1",
        "public",
    ]);
    assert_eq!(o.status.code(), Some(0));
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(doc["reachable"], true);
    assert_eq!(doc["system"]["System name"], "fakebox");
    assert_eq!(doc["if_number"], 2);
    let ifs = doc["interfaces"].as_array().unwrap();
    assert_eq!(ifs.len(), 2);
    assert_eq!(ifs[1]["oper_status"], "down");
}

#[test]
fn info_wrong_community_reports_nothing() {
    let port = spawn_agent("public");
    let p = port.to_string();
    let o = run(&["info", "-p", &p, "-w", "200", "127.0.0.1", "wrong"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stdout(&o).contains("No response"), "{}", stdout(&o));
}
