//! SNMPv1 and v2c messages, built on the BER functions in `ber`. Builds
//! GetRequest and GetNextRequest PDUs and parses the GetResponse, all over
//! byte slices and without panicking on bad input.

use std::fmt;

use crate::ber::{self, Error, Result};

/// SNMP protocol version, as it appears in the version field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// SNMPv1 (version field 0).
    V1,
    /// SNMPv2c (version field 1).
    V2c,
}

impl Version {
    pub fn code(self) -> i64 {
        match self {
            Version::V1 => 0,
            Version::V2c => 1,
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Version::V1 => write!(f, "v1"),
            Version::V2c => write!(f, "v2c"),
        }
    }
}

/// sysDescr.0, the scalar instance the scan asks every host for.
pub const SYS_DESCR_0: &[u64] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];

// System group scalars (RFC 1213), without the trailing .0 instance.
pub const SYS_DESCR: &[u64] = &[1, 3, 6, 1, 2, 1, 1, 1];
pub const SYS_OBJECT_ID: &[u64] = &[1, 3, 6, 1, 2, 1, 1, 2];
pub const SYS_UPTIME: &[u64] = &[1, 3, 6, 1, 2, 1, 1, 3];
pub const SYS_CONTACT: &[u64] = &[1, 3, 6, 1, 2, 1, 1, 4];
pub const SYS_NAME: &[u64] = &[1, 3, 6, 1, 2, 1, 1, 5];
pub const SYS_LOCATION: &[u64] = &[1, 3, 6, 1, 2, 1, 1, 6];
pub const SYS_SERVICES: &[u64] = &[1, 3, 6, 1, 2, 1, 1, 7];

// Interfaces group (RFC 1213): ifNumber and the ifTable columns used below.
pub const IF_NUMBER: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 1];
pub const IF_DESCR: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2];
pub const IF_PHYS_ADDRESS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 6];
pub const IF_ADMIN_STATUS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7];
pub const IF_OPER_STATUS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8];

/// A decoded variable value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Integer(i64),
    OctetString(Vec<u8>),
    Oid(Vec<u64>),
    Null,
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Opaque(Vec<u8>),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

impl Value {
    /// Decode a value from a TLV's tag and content.
    fn decode(tag: u8, content: &[u8]) -> Result<Value> {
        Ok(match tag {
            ber::TAG_INTEGER => Value::Integer(ber::decode_integer(content)?),
            ber::TAG_OCTET_STRING => Value::OctetString(content.to_vec()),
            ber::TAG_OID => Value::Oid(ber::decode_oid(content)?),
            ber::TAG_NULL => Value::Null,
            ber::TAG_IP_ADDRESS => {
                if content.len() != 4 {
                    return Err(Error::BadLength);
                }
                Value::IpAddress([content[0], content[1], content[2], content[3]])
            }
            ber::TAG_COUNTER32 => Value::Counter32(ber::decode_unsigned(content)? as u32),
            ber::TAG_GAUGE32 => Value::Gauge32(ber::decode_unsigned(content)? as u32),
            ber::TAG_TIMETICKS => Value::TimeTicks(ber::decode_unsigned(content)? as u32),
            ber::TAG_OPAQUE => Value::Opaque(content.to_vec()),
            ber::TAG_COUNTER64 => Value::Counter64(ber::decode_unsigned(content)?),
            ber::TAG_NO_SUCH_OBJECT => Value::NoSuchObject,
            ber::TAG_NO_SUCH_INSTANCE => Value::NoSuchInstance,
            ber::TAG_END_OF_MIB_VIEW => Value::EndOfMibView,
            // Unknown tag: keep the raw bytes so we never fail a whole response
            // over one odd variable.
            _ => Value::OctetString(content.to_vec()),
        })
    }

    /// True for the three v2c exceptions and for the NULL that ends a walk.
    pub fn is_end(&self) -> bool {
        matches!(
            self,
            Value::EndOfMibView | Value::NoSuchObject | Value::NoSuchInstance
        )
    }

    /// A human-readable rendering, as snmpcheck-style output shows it.
    pub fn display(&self) -> String {
        match self {
            Value::Integer(n) => n.to_string(),
            Value::OctetString(b) => render_octets(b),
            Value::Oid(arcs) => ber::oid_to_string(arcs),
            Value::Null => "(null)".to_string(),
            Value::IpAddress(a) => format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
            Value::Counter32(n) => n.to_string(),
            Value::Gauge32(n) => n.to_string(),
            Value::TimeTicks(t) => render_timeticks(*t),
            Value::Opaque(b) => render_octets(b),
            Value::Counter64(n) => n.to_string(),
            Value::NoSuchObject => "(no such object)".to_string(),
            Value::NoSuchInstance => "(no such instance)".to_string(),
            Value::EndOfMibView => "(end of MIB view)".to_string(),
        }
    }
}

/// Render an OCTET STRING: text if it is printable, else a hex string. SNMP
/// uses octet strings for both human text (sysDescr) and binary data (MAC
/// addresses), so pick by content.
fn render_octets(bytes: &[u8]) -> String {
    let printable = !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| b == b'\t' || b == b'\n' || b == b'\r' || (0x20..=0x7E).contains(&b));
    if printable {
        // Fold any embedded newlines so one value stays on one line.
        String::from_utf8_lossy(bytes)
            .replace(['\r', '\n'], " ")
            .trim()
            .to_string()
    } else {
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    }
}

fn render_timeticks(ticks: u32) -> String {
    // TimeTicks are hundredths of a second.
    let total = ticks as u64;
    let cs = total % 100;
    let secs = total / 100;
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{days}d {hours:02}:{mins:02}:{s:02}.{cs:02}")
}

/// A variable binding: an OID and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarBind {
    pub oid: Vec<u64>,
    pub value: Value,
}

/// A parsed SNMP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub version: i64,
    pub community: Vec<u8>,
    pub request_id: i64,
    pub error_status: i64,
    pub error_index: i64,
    pub varbinds: Vec<VarBind>,
}

/// Build a GetRequest (or GetNextRequest when `next` is set) for one or more
/// OIDs, with the given version, community and request id.
pub fn build_get(
    version: Version,
    community: &[u8],
    request_id: i64,
    oids: &[&[u64]],
    next: bool,
) -> Vec<u8> {
    // Variable binding list: each binding is OID + NULL.
    let mut varbinds = Vec::new();
    for oid in oids {
        let mut vb = Vec::new();
        ber::encode_oid(oid, &mut vb);
        ber::encode_null(&mut vb);
        let mut wrapped = Vec::new();
        ber::encode_sequence(&vb, &mut wrapped);
        varbinds.extend_from_slice(&wrapped);
    }
    let mut varbind_list = Vec::new();
    ber::encode_sequence(&varbinds, &mut varbind_list);

    // PDU body.
    let mut pdu = Vec::new();
    ber::encode_integer(request_id, &mut pdu);
    ber::encode_integer(0, &mut pdu); // error-status
    ber::encode_integer(0, &mut pdu); // error-index
    pdu.extend_from_slice(&varbind_list);
    let pdu_tag = if next {
        ber::TAG_GET_NEXT_REQUEST
    } else {
        ber::TAG_GET_REQUEST
    };
    let mut pdu_wrapped = Vec::new();
    ber::encode_tlv(pdu_tag, &pdu, &mut pdu_wrapped);

    // Message.
    let mut body = Vec::new();
    ber::encode_integer(version.code(), &mut body);
    ber::encode_octet_string(community, &mut body);
    body.extend_from_slice(&pdu_wrapped);
    let mut msg = Vec::new();
    ber::encode_sequence(&body, &mut msg);
    msg
}

/// Parse an SNMP response message. Accepts any PDU tag in the response position
/// so that a GetResponse to a GetRequest or GetNextRequest both decode.
pub fn parse_response(input: &[u8]) -> Result<Response> {
    let msg = ber::expect(input, ber::TAG_SEQUENCE)?;
    let body = msg.content;

    let version_tlv = ber::expect(body, ber::TAG_INTEGER)?;
    let version = ber::decode_integer(version_tlv.content)?;

    let community_tlv = ber::expect(version_tlv.rest, ber::TAG_OCTET_STRING)?;
    let community = community_tlv.content.to_vec();

    // The PDU. Require the GetResponse tag; a request tag here is malformed.
    let pdu = ber::expect(community_tlv.rest, ber::TAG_GET_RESPONSE)?;
    let pdu_body = pdu.content;

    let rid_tlv = ber::expect(pdu_body, ber::TAG_INTEGER)?;
    let request_id = ber::decode_integer(rid_tlv.content)?;
    let err_tlv = ber::expect(rid_tlv.rest, ber::TAG_INTEGER)?;
    let error_status = ber::decode_integer(err_tlv.content)?;
    let idx_tlv = ber::expect(err_tlv.rest, ber::TAG_INTEGER)?;
    let error_index = ber::decode_integer(idx_tlv.content)?;

    let vb_list = ber::expect(idx_tlv.rest, ber::TAG_SEQUENCE)?;
    let mut rest = vb_list.content;
    let mut varbinds = Vec::new();
    while !rest.is_empty() {
        let vb = ber::expect(rest, ber::TAG_SEQUENCE)?;
        rest = vb.rest;
        let oid_tlv = ber::expect(vb.content, ber::TAG_OID)?;
        let oid = ber::decode_oid(oid_tlv.content)?;
        let value_tlv = ber::read_tlv(oid_tlv.rest)?;
        let value = Value::decode(value_tlv.tag, value_tlv.content)?;
        varbinds.push(VarBind { oid, value });
    }

    Ok(Response {
        version,
        community,
        request_id,
        error_status,
        error_index,
        varbinds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_request_round_trips_through_parser_shape() {
        let msg = build_get(Version::V1, b"public", 0x1234, &[SYS_DESCR], false);
        // Outer SEQUENCE.
        let seq = ber::expect(&msg, ber::TAG_SEQUENCE).unwrap();
        let v = ber::expect(seq.content, ber::TAG_INTEGER).unwrap();
        assert_eq!(ber::decode_integer(v.content).unwrap(), 0);
        let c = ber::expect(v.rest, ber::TAG_OCTET_STRING).unwrap();
        assert_eq!(c.content, b"public");
        let pdu = ber::expect(c.rest, ber::TAG_GET_REQUEST).unwrap();
        let rid = ber::expect(pdu.content, ber::TAG_INTEGER).unwrap();
        assert_eq!(ber::decode_integer(rid.content).unwrap(), 0x1234);
    }

    #[test]
    fn get_next_uses_its_tag() {
        let msg = build_get(Version::V2c, b"c", 1, &[SYS_DESCR], true);
        let seq = ber::expect(&msg, ber::TAG_SEQUENCE).unwrap();
        let v = ber::expect(seq.content, ber::TAG_INTEGER).unwrap();
        assert_eq!(ber::decode_integer(v.content).unwrap(), 1); // v2c
        let c = ber::expect(v.rest, ber::TAG_OCTET_STRING).unwrap();
        let pdu = ber::read_tlv(c.rest).unwrap();
        assert_eq!(pdu.tag, ber::TAG_GET_NEXT_REQUEST);
    }

    // A GetResponse for sysDescr.0 = "Test Router", captured shape.
    fn sample_response() -> Vec<u8> {
        let mut varbind = Vec::new();
        ber::encode_oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0], &mut varbind);
        ber::encode_octet_string(b"Test Router", &mut varbind);
        let mut vb_wrapped = Vec::new();
        ber::encode_sequence(&varbind, &mut vb_wrapped);
        let mut vb_list = Vec::new();
        ber::encode_sequence(&vb_wrapped, &mut vb_list);

        let mut pdu = Vec::new();
        ber::encode_integer(42, &mut pdu);
        ber::encode_integer(0, &mut pdu);
        ber::encode_integer(0, &mut pdu);
        pdu.extend_from_slice(&vb_list);
        let mut pdu_wrapped = Vec::new();
        ber::encode_tlv(ber::TAG_GET_RESPONSE, &pdu, &mut pdu_wrapped);

        let mut body = Vec::new();
        ber::encode_integer(0, &mut body);
        ber::encode_octet_string(b"public", &mut body);
        body.extend_from_slice(&pdu_wrapped);
        let mut msg = Vec::new();
        ber::encode_sequence(&body, &mut msg);
        msg
    }

    #[test]
    fn parse_response_reads_varbind() {
        let msg = sample_response();
        let resp = parse_response(&msg).unwrap();
        assert_eq!(resp.version, 0);
        assert_eq!(resp.community, b"public");
        assert_eq!(resp.request_id, 42);
        assert_eq!(resp.error_status, 0);
        assert_eq!(resp.varbinds.len(), 1);
        assert_eq!(resp.varbinds[0].oid, [1, 3, 6, 1, 2, 1, 1, 1, 0]);
        assert_eq!(
            resp.varbinds[0].value,
            Value::OctetString(b"Test Router".to_vec())
        );
    }

    #[test]
    fn parse_response_truncated_never_panics() {
        let full = sample_response();
        for n in 0..full.len() {
            // Every prefix must return a Result, not panic.
            let _ = parse_response(&full[..n]);
        }
    }

    #[test]
    fn parse_response_rejects_request_pdu() {
        let req = build_get(Version::V1, b"public", 1, &[SYS_DESCR], false);
        assert!(matches!(
            parse_response(&req),
            Err(Error::UnexpectedTag { .. })
        ));
    }

    #[test]
    fn value_display_variants() {
        assert_eq!(Value::Integer(-5).display(), "-5");
        assert_eq!(Value::OctetString(b"hello".to_vec()).display(), "hello");
        assert_eq!(
            Value::OctetString(vec![0x00, 0xab, 0xcd]).display(),
            "00:ab:cd"
        );
        assert_eq!(Value::IpAddress([10, 0, 0, 1]).display(), "10.0.0.1");
        assert_eq!(Value::TimeTicks(0).display(), "0d 00:00:00.00");
        assert_eq!(Value::TimeTicks(8640100).display(), "1d 00:00:01.00");
        assert_eq!(Value::Counter64(1234).display(), "1234");
    }

    #[test]
    fn octets_fold_newlines() {
        assert_eq!(
            Value::OctetString(b"line1\nline2".to_vec()).display(),
            "line1 line2"
        );
    }
}
