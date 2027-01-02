//! Hand-written BER (ASN.1 Basic Encoding Rules) used by SNMP, as pure
//! functions over byte slices. Only the subset SNMPv1 and v2c need: definite
//! short and long form lengths, INTEGER, OCTET STRING, NULL, OBJECT IDENTIFIER,
//! SEQUENCE, and the SNMP application tags (Counter32, Gauge32, TimeTicks,
//! IpAddress, Counter64). Nothing here panics on malformed input: every length
//! and index is checked and bad bytes return an `Err`.

use std::fmt;

/// A parse error. Decoding never panics; it returns one of these instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The input ended before a full value was read.
    Truncated,
    /// A length used the reserved indefinite or 0xFF form, or named more than
    /// `usize` bytes.
    BadLength,
    /// A tag was not the one expected.
    UnexpectedTag { expected: u8, found: u8 },
    /// An INTEGER was longer than the target type holds.
    IntegerOverflow,
    /// An OBJECT IDENTIFIER was empty or malformed.
    BadOid,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => write!(f, "truncated BER input"),
            Error::BadLength => write!(f, "bad BER length"),
            Error::UnexpectedTag { expected, found } => {
                write!(f, "expected BER tag 0x{expected:02x}, found 0x{found:02x}")
            }
            Error::IntegerOverflow => write!(f, "BER integer out of range"),
            Error::BadOid => write!(f, "malformed object identifier"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

// Universal tags.
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_SEQUENCE: u8 = 0x30;

// SNMP application tags (context/application class).
pub const TAG_IP_ADDRESS: u8 = 0x40;
pub const TAG_COUNTER32: u8 = 0x41;
pub const TAG_GAUGE32: u8 = 0x42;
pub const TAG_TIMETICKS: u8 = 0x43;
pub const TAG_OPAQUE: u8 = 0x44;
pub const TAG_COUNTER64: u8 = 0x46;

// Exception values that stand in for a missing variable in a response.
pub const TAG_NO_SUCH_OBJECT: u8 = 0x80;
pub const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
pub const TAG_END_OF_MIB_VIEW: u8 = 0x82;

// PDU tags.
pub const TAG_GET_REQUEST: u8 = 0xA0;
pub const TAG_GET_NEXT_REQUEST: u8 = 0xA1;
pub const TAG_GET_RESPONSE: u8 = 0xA2;

// -------------------------------------------------------------------------
// Encoding. Each function appends to `out`, so values can be nested cheaply.
// -------------------------------------------------------------------------

/// Append a definite length in the shortest form BER allows.
pub fn encode_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let significant = &bytes[first..];
    out.push(0x80 | significant.len() as u8);
    out.extend_from_slice(significant);
}

/// Append a tag, the length of `content` and then `content`.
pub fn encode_tlv(tag: u8, content: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    encode_length(content.len(), out);
    out.extend_from_slice(content);
}

/// Encode a signed INTEGER in two's complement, minimal length.
pub fn encode_integer(value: i64, out: &mut Vec<u8>) {
    let bytes = value.to_be_bytes();
    // Drop leading bytes that are only sign extension.
    let mut start = 0;
    while start < bytes.len() - 1 {
        let b = bytes[start];
        let next = bytes[start + 1];
        let redundant = (b == 0x00 && next & 0x80 == 0) || (b == 0xFF && next & 0x80 != 0);
        if redundant {
            start += 1;
        } else {
            break;
        }
    }
    encode_tlv(TAG_INTEGER, &bytes[start..], out);
}

/// Encode an OCTET STRING.
pub fn encode_octet_string(bytes: &[u8], out: &mut Vec<u8>) {
    encode_tlv(TAG_OCTET_STRING, bytes, out);
}

/// Encode a NULL.
pub fn encode_null(out: &mut Vec<u8>) {
    out.push(TAG_NULL);
    out.push(0);
}

/// Encode an OBJECT IDENTIFIER from its arcs. The first two arcs are packed
/// into one byte as `40 * first + second`, as BER requires.
pub fn encode_oid(arcs: &[u64], out: &mut Vec<u8>) {
    let mut content = Vec::new();
    if arcs.len() >= 2 {
        encode_base128(40 * arcs[0] + arcs[1], &mut content);
        for &arc in &arcs[2..] {
            encode_base128(arc, &mut content);
        }
    } else if arcs.len() == 1 {
        encode_base128(40 * arcs[0], &mut content);
    }
    encode_tlv(TAG_OID, &content, out);
}

/// Wrap already-encoded members in a SEQUENCE.
pub fn encode_sequence(members: &[u8], out: &mut Vec<u8>) {
    encode_tlv(TAG_SEQUENCE, members, out);
}

fn encode_base128(mut value: u64, out: &mut Vec<u8>) {
    let mut stack = [0u8; 10];
    let mut n = 0;
    stack[n] = (value & 0x7F) as u8;
    n += 1;
    value >>= 7;
    while value > 0 {
        stack[n] = (value & 0x7F) as u8 | 0x80;
        n += 1;
        value >>= 7;
    }
    for i in (0..n).rev() {
        out.push(stack[i]);
    }
}

// -------------------------------------------------------------------------
// Decoding. `read_tlv` splits off one value; the typed readers check the tag.
// -------------------------------------------------------------------------

/// One decoded tag-length-value: its tag, its content, and the bytes that
/// follow it in the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub rest: &'a [u8],
}

/// Decode a definite length. Returns the length and how many bytes it took.
/// Rejects the indefinite form (0x80) and the reserved 0xFF, and any length
/// that would not fit in `usize`.
pub fn decode_length(input: &[u8]) -> Result<(usize, usize)> {
    let &first = input.first().ok_or(Error::Truncated)?;
    if first < 0x80 {
        return Ok((first as usize, 1));
    }
    if first == 0x80 || first == 0xFF {
        return Err(Error::BadLength);
    }
    let count = (first & 0x7F) as usize;
    if count > std::mem::size_of::<usize>() {
        return Err(Error::BadLength);
    }
    let bytes = input.get(1..1 + count).ok_or(Error::Truncated)?;
    let mut len: usize = 0;
    for &b in bytes {
        len = (len << 8) | b as usize;
    }
    Ok((len, 1 + count))
}

/// Split one TLV off the front of `input`. The content slice is exactly the
/// number of bytes the length names; a length that runs past the end is
/// `Truncated`.
pub fn read_tlv(input: &[u8]) -> Result<Tlv<'_>> {
    let &tag = input.first().ok_or(Error::Truncated)?;
    let (len, used) = decode_length(&input[1..])?;
    let start = 1 + used;
    let end = start.checked_add(len).ok_or(Error::BadLength)?;
    if end > input.len() {
        return Err(Error::Truncated);
    }
    Ok(Tlv {
        tag,
        content: &input[start..end],
        rest: &input[end..],
    })
}

/// Read a TLV and require a particular tag.
pub fn expect(input: &[u8], tag: u8) -> Result<Tlv<'_>> {
    let tlv = read_tlv(input)?;
    if tlv.tag != tag {
        return Err(Error::UnexpectedTag {
            expected: tag,
            found: tlv.tag,
        });
    }
    Ok(tlv)
}

/// Decode a signed integer from INTEGER content. Rejects content that does not
/// fit in `i64` or is empty.
pub fn decode_integer(content: &[u8]) -> Result<i64> {
    if content.is_empty() || content.len() > 8 {
        return Err(if content.is_empty() {
            Error::Truncated
        } else {
            Error::IntegerOverflow
        });
    }
    let negative = content[0] & 0x80 != 0;
    let mut value: i64 = if negative { -1 } else { 0 };
    for &b in content {
        value = (value << 8) | b as i64;
    }
    Ok(value)
}

/// Decode an unsigned integer (Counter32/Gauge32/TimeTicks/Counter64) from its
/// content. SNMP unsigned values may carry a leading zero byte to keep the
/// high bit clear, so up to 9 bytes are allowed.
pub fn decode_unsigned(content: &[u8]) -> Result<u64> {
    if content.is_empty() || content.len() > 9 {
        return Err(if content.is_empty() {
            Error::Truncated
        } else {
            Error::IntegerOverflow
        });
    }
    let mut value: u64 = 0;
    for &b in content {
        value = value
            .checked_shl(8)
            .ok_or(Error::IntegerOverflow)?
            .checked_add(b as u64)
            .ok_or(Error::IntegerOverflow)?;
    }
    Ok(value)
}

/// Decode an OBJECT IDENTIFIER into its arcs.
pub fn decode_oid(content: &[u8]) -> Result<Vec<u64>> {
    let &first = content.first().ok_or(Error::BadOid)?;
    let mut arcs = Vec::new();
    // The first byte packs the first two arcs.
    let first_arc = (first / 40) as u64;
    // Standard OIDs keep arc0 <= 2; when arc0 is 2, arc1 can exceed 39.
    if first_arc >= 2 {
        arcs.push(2);
        // Need to re-read the whole first sub-identifier as base-128. When the
        // first arc is 2, the packed value is 80 + arc1, so anything below 80
        // is malformed.
        let (sub, consumed) = decode_base128(content)?;
        arcs.push(sub.checked_sub(80).ok_or(Error::BadOid)?);
        decode_oid_tail(&content[consumed..], &mut arcs)?;
    } else {
        arcs.push(first_arc);
        arcs.push((first % 40) as u64);
        decode_oid_tail(&content[1..], &mut arcs)?;
    }
    Ok(arcs)
}

fn decode_oid_tail(mut input: &[u8], arcs: &mut Vec<u64>) -> Result<()> {
    while !input.is_empty() {
        let (arc, consumed) = decode_base128(input)?;
        arcs.push(arc);
        input = &input[consumed..];
    }
    Ok(())
}

fn decode_base128(input: &[u8]) -> Result<(u64, usize)> {
    let mut value: u64 = 0;
    for (i, &b) in input.iter().enumerate() {
        value = value
            .checked_shl(7)
            .ok_or(Error::BadOid)?
            .checked_add((b & 0x7F) as u64)
            .ok_or(Error::BadOid)?;
        if b & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(Error::BadOid)
}

/// Format arcs as a dotted OID string.
pub fn oid_to_string(arcs: &[u64]) -> String {
    arcs.iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_oid(arcs: &[u64]) -> Vec<u64> {
        let mut buf = Vec::new();
        encode_oid(arcs, &mut buf);
        let tlv = expect(&buf, TAG_OID).unwrap();
        assert!(tlv.rest.is_empty());
        decode_oid(tlv.content).unwrap()
    }

    #[test]
    fn length_short_form() {
        let mut out = Vec::new();
        encode_length(0, &mut out);
        assert_eq!(out, [0]);
        out.clear();
        encode_length(127, &mut out);
        assert_eq!(out, [127]);
        assert_eq!(decode_length(&[0]).unwrap(), (0, 1));
        assert_eq!(decode_length(&[127]).unwrap(), (127, 1));
    }

    #[test]
    fn length_long_form() {
        let mut out = Vec::new();
        encode_length(128, &mut out);
        assert_eq!(out, [0x81, 128]);
        out.clear();
        encode_length(300, &mut out);
        assert_eq!(out, [0x82, 0x01, 0x2C]);
        assert_eq!(decode_length(&[0x81, 128]).unwrap(), (128, 2));
        assert_eq!(decode_length(&[0x82, 0x01, 0x2C]).unwrap(), (300, 3));
    }

    #[test]
    fn length_round_trip_many() {
        for len in [0usize, 1, 127, 128, 255, 256, 65535, 65536, 1 << 20] {
            let mut out = Vec::new();
            encode_length(len, &mut out);
            let (got, used) = decode_length(&out).unwrap();
            assert_eq!(got, len);
            assert_eq!(used, out.len());
        }
    }

    #[test]
    fn length_rejects_indefinite_and_reserved() {
        assert_eq!(decode_length(&[0x80]), Err(Error::BadLength));
        assert_eq!(decode_length(&[0xFF]), Err(Error::BadLength));
    }

    #[test]
    fn length_rejects_oversized_count() {
        // 0x80 | 9 claims nine length bytes, more than usize holds on 64-bit.
        assert_eq!(
            decode_length(&[0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
            Err(Error::BadLength)
        );
    }

    #[test]
    fn length_truncated_long_form() {
        // Claims four length bytes but only two follow.
        assert_eq!(decode_length(&[0x84, 0x00, 0x01]), Err(Error::Truncated));
        assert_eq!(decode_length(&[]), Err(Error::Truncated));
    }

    #[test]
    fn integer_round_trip() {
        for v in [
            0i64,
            1,
            -1,
            127,
            128,
            -128,
            255,
            256,
            -256,
            32767,
            -32768,
            i32::MAX as i64,
            i32::MIN as i64,
            0xFFFF_FFFF,
            i64::MAX,
            i64::MIN,
        ] {
            let mut out = Vec::new();
            encode_integer(v, &mut out);
            let tlv = expect(&out, TAG_INTEGER).unwrap();
            assert_eq!(decode_integer(tlv.content).unwrap(), v, "value {v}");
        }
    }

    #[test]
    fn integer_minimal_encoding() {
        let mut out = Vec::new();
        encode_integer(0, &mut out);
        assert_eq!(out, [0x02, 0x01, 0x00]);
        out.clear();
        encode_integer(127, &mut out);
        assert_eq!(out, [0x02, 0x01, 0x7F]);
        out.clear();
        encode_integer(128, &mut out);
        assert_eq!(out, [0x02, 0x02, 0x00, 0x80]);
        out.clear();
        encode_integer(-1, &mut out);
        assert_eq!(out, [0x02, 0x01, 0xFF]);
    }

    #[test]
    fn integer_rejects_empty_and_oversized() {
        assert_eq!(decode_integer(&[]), Err(Error::Truncated));
        assert_eq!(decode_integer(&[0; 9]), Err(Error::IntegerOverflow));
    }

    #[test]
    fn unsigned_decodes_with_leading_zero() {
        // 0xFFFFFFFF as an unsigned needs a leading zero to clear the sign bit.
        assert_eq!(
            decode_unsigned(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF]).unwrap(),
            0xFFFF_FFFF
        );
        assert_eq!(decode_unsigned(&[0x7F]).unwrap(), 0x7F);
        assert_eq!(decode_unsigned(&[]), Err(Error::Truncated));
    }

    #[test]
    fn null_encoding() {
        let mut out = Vec::new();
        encode_null(&mut out);
        assert_eq!(out, [0x05, 0x00]);
        let tlv = expect(&out, TAG_NULL).unwrap();
        assert!(tlv.content.is_empty());
    }

    #[test]
    fn oid_round_trip() {
        // sysDescr.0
        assert_eq!(
            round_oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
            [1, 3, 6, 1, 2, 1, 1, 1, 0]
        );
        // first two arcs pack into 0x2B == 43
        let mut out = Vec::new();
        encode_oid(&[1, 3, 6], &mut out);
        assert_eq!(out, [0x06, 0x02, 0x2B, 0x06]);
    }

    #[test]
    fn oid_large_arc() {
        // An arc above 127 needs multiple base-128 bytes.
        assert_eq!(
            round_oid(&[1, 3, 6, 1, 4, 1, 8072]),
            [1, 3, 6, 1, 4, 1, 8072]
        );
        assert_eq!(
            round_oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1000000]),
            [1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1000000]
        );
    }

    #[test]
    fn oid_rejects_empty() {
        assert_eq!(decode_oid(&[]), Err(Error::BadOid));
        // A sub-identifier whose continuation bit never clears is malformed.
        assert_eq!(decode_oid(&[0x2B, 0x80]), Err(Error::BadOid));
    }

    #[test]
    fn read_tlv_splits_rest() {
        let bytes = [0x02, 0x01, 0x05, 0x04, 0x02, 0x41, 0x42];
        let tlv = read_tlv(&bytes).unwrap();
        assert_eq!(tlv.tag, TAG_INTEGER);
        assert_eq!(tlv.content, [0x05]);
        let next = read_tlv(tlv.rest).unwrap();
        assert_eq!(next.tag, TAG_OCTET_STRING);
        assert_eq!(next.content, b"AB");
        assert!(next.rest.is_empty());
    }

    #[test]
    fn read_tlv_truncated_content() {
        // Length says three bytes but only one is present.
        assert_eq!(read_tlv(&[0x04, 0x03, 0x41]), Err(Error::Truncated));
        // Empty input.
        assert_eq!(read_tlv(&[]), Err(Error::Truncated));
        // Tag with no length byte.
        assert_eq!(read_tlv(&[0x04]), Err(Error::Truncated));
    }

    #[test]
    fn read_tlv_oversized_length_does_not_panic() {
        // Length claims a huge content that cannot be present.
        let bytes = [0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
        assert_eq!(read_tlv(&bytes), Err(Error::Truncated));
    }

    #[test]
    fn expect_wrong_tag() {
        let bytes = [0x02, 0x01, 0x05];
        assert_eq!(
            expect(&bytes, TAG_OCTET_STRING),
            Err(Error::UnexpectedTag {
                expected: TAG_OCTET_STRING,
                found: TAG_INTEGER
            })
        );
    }

    #[test]
    fn sequence_nesting() {
        let mut inner = Vec::new();
        encode_integer(1, &mut inner);
        encode_octet_string(b"hi", &mut inner);
        let mut outer = Vec::new();
        encode_sequence(&inner, &mut outer);
        let seq = expect(&outer, TAG_SEQUENCE).unwrap();
        let a = read_tlv(seq.content).unwrap();
        assert_eq!(decode_integer(a.content).unwrap(), 1);
        let b = read_tlv(a.rest).unwrap();
        assert_eq!(b.content, b"hi");
    }

    #[test]
    fn fuzz_garbage_never_panics() {
        // Feed a range of short byte patterns; decoding must return Ok or Err,
        // never panic.
        for a in 0u16..=255 {
            for b in 0u16..=255 {
                let bytes = [a as u8, b as u8];
                let _ = read_tlv(&bytes);
                let _ = decode_length(&bytes);
                let _ = decode_integer(&bytes);
                let _ = decode_oid(&bytes);
                let _ = decode_unsigned(&bytes);
            }
        }
    }
}
