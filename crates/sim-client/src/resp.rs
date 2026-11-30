// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Lossless RESP2/RESP3 wire encoder and streaming incremental decoder covering
//! all 14 [`dst_schema::RespValue`] variants.

use dst_schema::{ByteStr, RespValue};
use std::fmt;
use std::io::Write;

/// Maximum nested container depth accepted by the RESP decoder.
pub const MAX_RESP_DEPTH: usize = 64;
/// Maximum single bulk/blob/verbatim payload length (64 MiB).
pub const MAX_BULK_LEN: usize = 64 * 1024 * 1024;
/// Maximum number of elements or map/attr pairs in a single RESP collection.
pub const MAX_COLLECTION_LEN: usize = 1_048_576;
/// Maximum simple line length before `\r\n` (1 MiB).
pub const MAX_SIMPLE_LINE_LEN: usize = 1024 * 1024;

type RespPairs = Vec<[RespValue; 2]>;

/// Result of attempting to decode one complete RESP frame from a byte buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeStatus {
    Complete(RespValue, usize),
    Incomplete,
}

/// Wire framing error returned when decoding malformed RESP2/RESP3 input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespDecodeError {
    UnknownPrefix(u8),
    InvalidInteger(String),
    InvalidLength(i64),
    InvalidNull,
    InvalidBool(Vec<u8>),
    InvalidVerbatim,
    InvalidBignum(String),
    InvalidDouble,
    InvalidUtf8(&'static str),
    MissingCrlf,
    DepthLimitExceeded,
    LengthLimitExceeded(usize),
}

impl fmt::Display for RespDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPrefix(b) => write!(f, "unknown RESP prefix byte 0x{b:02x}"),
            Self::InvalidInteger(s) => write!(f, "invalid RESP integer {s:?}"),
            Self::InvalidLength(n) => write!(f, "invalid RESP length {n}"),
            Self::InvalidNull => f.write_str("invalid RESP3 null frame (expected _\\r\\n)"),
            Self::InvalidBool(b) => write!(f, "invalid RESP3 boolean payload {b:?}"),
            Self::InvalidVerbatim => f.write_str("invalid RESP3 verbatim string"),
            Self::InvalidBignum(s) => write!(f, "invalid RESP3 bignum {s:?}"),
            Self::InvalidDouble => f.write_str("empty RESP3 double"),
            Self::InvalidUtf8(ctx) => write!(f, "invalid UTF-8 in RESP {ctx}"),
            Self::MissingCrlf => f.write_str("missing CRLF terminator after RESP bulk payload"),
            Self::DepthLimitExceeded => write!(f, "RESP depth exceeded limit ({MAX_RESP_DEPTH})"),
            Self::LengthLimitExceeded(n) => write!(f, "RESP length {n} exceeds decoder bound"),
        }
    }
}

impl std::error::Error for RespDecodeError {}

/// Stateless streaming RESP2/RESP3 decoder helper.
pub struct RespDecoder;

impl RespDecoder {
    /// Decodes one complete RESP2/RESP3 frame from `buf`, returning `Ok(None)` if incomplete.
    pub fn try_decode(buf: &[u8]) -> Result<Option<(RespValue, usize)>, RespDecodeError> {
        match decode_resp(buf)? {
            DecodeStatus::Complete(val, n) => Ok(Some((val, n))),
            DecodeStatus::Incomplete => Ok(None),
        }
    }
}

/// Attempts to decode one complete RESP2/RESP3 value from `buf`.
pub fn decode_resp(buf: &[u8]) -> Result<DecodeStatus, RespDecodeError> {
    match decode_at(buf, 0, 0)? {
        Some((val, next)) => Ok(DecodeStatus::Complete(val, next)),
        None => Ok(DecodeStatus::Incomplete),
    }
}

/// Extracts the first ASCII whitespace-delimited error prefix token (e.g. `"ERR"`, `"MOVED"`).
pub fn extract_error_code(val: &[u8]) -> String {
    let end = val
        .iter()
        .position(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c))
        .unwrap_or(val.len());
    String::from_utf8_lossy(&val[..end]).into_owned()
}

fn encode_bulk(prefix: u8, bytes: &[u8], out: &mut Vec<u8>) {
    out.push(prefix);
    let _ = write!(out, "{}\r\n", bytes.len());
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
}

/// Encodes a RESP multibulk command (`*<argc>\r\n$<len>\r\n<arg>\r\n...`) into `out`.
pub fn encode_command(argv: &[&[u8]], out: &mut Vec<u8>) {
    let _ = write!(out, "*{}\r\n", argv.len());
    for arg in argv {
        encode_bulk(b'$', arg, out);
    }
}

/// Encodes a RESP multibulk command from [`ByteStr`] slices into `out`.
pub fn encode_command_bytes(argv: &[ByteStr], out: &mut Vec<u8>) {
    let _ = write!(out, "*{}\r\n", argv.len());
    for arg in argv {
        encode_bulk(b'$', arg.as_bytes(), out);
    }
}

/// Maximum total byte length emitted for a single inline protocol line (comfortably below
/// Valkey's 64 KiB `PROTO_INLINE_MAX_SIZE`).
const MAX_INLINE_CMD_BYTES: usize = 4096;

/// Returns `true` if `argv` can be encoded losslessly using Valkey's inline text protocol
/// (`CMD arg1 arg2\r\n`): non-empty tokens, safe printable ASCII with no whitespace/quotes/
/// backslashes, command name does not start with `'*'`, and bounded line length.
pub fn can_encode_inline(argv: &[ByteStr]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    if first.as_bytes().first().copied() == Some(b'*') {
        return false;
    }
    let mut total = 2usize; // trailing \r\n
    for (idx, arg) in argv.iter().enumerate() {
        let bytes = arg.as_bytes();
        if bytes.is_empty() {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| (b'!'..=b'~').contains(&b) && !matches!(b, b'"' | b'\'' | b'\\'))
        {
            return false;
        }
        if idx > 0 {
            total += 1; // space separator
        }
        total += bytes.len();
        if total > MAX_INLINE_CMD_BYTES {
            return false;
        }
    }
    true
}

/// Encodes `argv` in Valkey inline text protocol (`CMD arg1 arg2\r\n`) into `out` when
/// [`can_encode_inline`] holds, returning `true`; otherwise leaves `out` untouched and
/// returns `false`.
pub fn encode_inline_command_bytes(argv: &[ByteStr], out: &mut Vec<u8>) -> bool {
    if !can_encode_inline(argv) {
        return false;
    }
    for (idx, arg) in argv.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(arg.as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    true
}

/// Encodes any of the 14 [`RespValue`] variants to wire RESP2/RESP3 into `out`.
pub fn encode_resp_value(val: &RespValue, out: &mut Vec<u8>) {
    match val {
        RespValue::Nil => out.extend_from_slice(b"_\r\n"),
        RespValue::Status { val } => encode_simple(b'+', val.as_bytes(), out),
        RespValue::Error { val, .. } => {
            let bytes = val.as_bytes();
            if bytes.iter().any(|&b| b == b'\r' || b == b'\n') {
                encode_bulk(b'!', bytes, out);
            } else {
                encode_simple(b'-', bytes, out);
            }
        }
        RespValue::Int { val } => {
            let _ = write!(out, ":{val}\r\n");
        }
        RespValue::Bulk { val } => encode_bulk(b'$', val.as_bytes(), out),
        RespValue::Verb { format, val } => {
            let total = format.len() + 1 + val.len();
            let _ = write!(out, "={total}\r\n");
            out.extend_from_slice(format.as_bytes());
            out.push(b':');
            out.extend_from_slice(val.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        RespValue::Double { raw } => encode_simple(b',', raw.as_bytes(), out),
        RespValue::Bool { val } => out.extend_from_slice(if *val { b"#t\r\n" } else { b"#f\r\n" }),
        RespValue::Bignum { raw } => encode_simple(b'(', raw.as_bytes(), out),
        RespValue::Array { elements } => encode_seq(b'*', elements, out),
        RespValue::Set { elements } => encode_seq(b'~', elements, out),
        RespValue::Push { elements } => encode_seq(b'>', elements, out),
        RespValue::Map { entries } => encode_pairs(b'%', entries, out),
        RespValue::Attr { entries } => encode_pairs(b'|', entries, out),
    }
}

fn encode_simple(prefix: u8, bytes: &[u8], out: &mut Vec<u8>) {
    out.push(prefix);
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
}

fn encode_seq(prefix: u8, elements: &[RespValue], out: &mut Vec<u8>) {
    out.push(prefix);
    let _ = write!(out, "{}\r\n", elements.len());
    for elem in elements {
        encode_resp_value(elem, out);
    }
}

fn encode_pairs(prefix: u8, entries: &[[RespValue; 2]], out: &mut Vec<u8>) {
    out.push(prefix);
    let _ = write!(out, "{}\r\n", entries.len());
    for [k, v] in entries {
        encode_resp_value(k, out);
        encode_resp_value(v, out);
    }
}

fn read_line(buf: &[u8], start: usize) -> Result<Option<(&[u8], usize)>, RespDecodeError> {
    let limit = buf.len().min(start.saturating_add(MAX_SIMPLE_LINE_LEN + 2));
    for i in start..limit.saturating_sub(1) {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' {
            return Ok(Some((&buf[start..i], i + 2)));
        }
    }
    if buf.len().saturating_sub(start) > MAX_SIMPLE_LINE_LEN + 1 {
        return Err(RespDecodeError::LengthLimitExceeded(
            buf.len().saturating_sub(start),
        ));
    }
    Ok(None)
}

fn parse_i64(line: &[u8]) -> Result<i64, RespDecodeError> {
    let s = std::str::from_utf8(line)
        .map_err(|_| RespDecodeError::InvalidInteger(String::from_utf8_lossy(line).into_owned()))?;
    s.parse::<i64>()
        .map_err(|_| RespDecodeError::InvalidInteger(s.to_owned()))
}

fn parse_nullable_len(line: &[u8]) -> Result<Option<usize>, RespDecodeError> {
    match parse_i64(line)? {
        -1 => Ok(None),
        n if n < -1 => Err(RespDecodeError::InvalidLength(n)),
        n => Ok(Some(n as usize)),
    }
}

fn read_bulk_payload(
    buf: &[u8],
    after_line: usize,
    len: usize,
) -> Result<Option<(&[u8], usize)>, RespDecodeError> {
    if len > MAX_BULK_LEN {
        return Err(RespDecodeError::LengthLimitExceeded(len));
    }
    let end = after_line
        .checked_add(len)
        .ok_or(RespDecodeError::LengthLimitExceeded(len))?;
    let next = end
        .checked_add(2)
        .ok_or(RespDecodeError::LengthLimitExceeded(len))?;
    if buf.len() < next {
        return Ok(None);
    }
    if &buf[end..next] != b"\r\n" {
        return Err(RespDecodeError::MissingCrlf);
    }
    Ok(Some((&buf[after_line..end], next)))
}

fn decode_seq(
    buf: &[u8],
    mut pos: usize,
    len: usize,
    depth: usize,
) -> Result<Option<(Vec<RespValue>, usize)>, RespDecodeError> {
    if len > MAX_COLLECTION_LEN {
        return Err(RespDecodeError::LengthLimitExceeded(len));
    }
    let mut elements = Vec::with_capacity(len.min(1024));
    for _ in 0..len {
        let Some((elem, next)) = decode_at(buf, pos, depth + 1)? else {
            return Ok(None);
        };
        elements.push(elem);
        pos = next;
    }
    Ok(Some((elements, pos)))
}

fn decode_pairs(
    buf: &[u8],
    mut pos: usize,
    len: usize,
    depth: usize,
) -> Result<Option<(RespPairs, usize)>, RespDecodeError> {
    if len > MAX_COLLECTION_LEN {
        return Err(RespDecodeError::LengthLimitExceeded(len));
    }
    let mut entries = Vec::with_capacity(len.min(512));
    for _ in 0..len {
        let Some((k, next_k)) = decode_at(buf, pos, depth + 1)? else {
            return Ok(None);
        };
        let Some((v, next_v)) = decode_at(buf, next_k, depth + 1)? else {
            return Ok(None);
        };
        entries.push([k, v]);
        pos = next_v;
    }
    Ok(Some((entries, pos)))
}

fn decode_at(
    buf: &[u8],
    pos: usize,
    depth: usize,
) -> Result<Option<(RespValue, usize)>, RespDecodeError> {
    if depth > MAX_RESP_DEPTH {
        return Err(RespDecodeError::DepthLimitExceeded);
    }
    if pos >= buf.len() {
        return Ok(None);
    }
    let prefix = buf[pos];
    let Some((line, after_line)) = read_line(buf, pos + 1)? else {
        return Ok(None);
    };
    match prefix {
        b'+' => Ok(Some((
            RespValue::Status {
                val: ByteStr::from(line),
            },
            after_line,
        ))),
        b'-' => Ok(Some((
            RespValue::Error {
                code: extract_error_code(line),
                val: ByteStr::from(line),
            },
            after_line,
        ))),
        b':' => Ok(Some((
            RespValue::Int {
                val: parse_i64(line)?,
            },
            after_line,
        ))),
        b'$' => match parse_nullable_len(line)? {
            None => Ok(Some((RespValue::Nil, after_line))),
            Some(len) => Ok(read_bulk_payload(buf, after_line, len)?.map(|(p, next)| {
                (
                    RespValue::Bulk {
                        val: ByteStr::from(p),
                    },
                    next,
                )
            })),
        },
        b'!' => {
            let n = parse_i64(line)?;
            if n < 0 {
                return Err(RespDecodeError::InvalidLength(n));
            }
            Ok(
                read_bulk_payload(buf, after_line, n as usize)?.map(|(p, next)| {
                    (
                        RespValue::Error {
                            code: extract_error_code(p),
                            val: ByteStr::from(p),
                        },
                        next,
                    )
                }),
            )
        }
        b'=' => {
            let n = parse_i64(line)?;
            if n < 4 {
                return Err(RespDecodeError::InvalidVerbatim);
            }
            let Some((p, next)) = read_bulk_payload(buf, after_line, n as usize)? else {
                return Ok(None);
            };
            if p[3] != b':' {
                return Err(RespDecodeError::InvalidVerbatim);
            }
            let format = std::str::from_utf8(&p[..3])
                .map_err(|_| RespDecodeError::InvalidUtf8("verbatim format"))?
                .to_owned();
            Ok(Some((
                RespValue::Verb {
                    format,
                    val: ByteStr::from(&p[4..]),
                },
                next,
            )))
        }
        b'_' => {
            if !line.is_empty() {
                return Err(RespDecodeError::InvalidNull);
            }
            Ok(Some((RespValue::Nil, after_line)))
        }
        b'#' => match line {
            b"t" => Ok(Some((RespValue::Bool { val: true }, after_line))),
            b"f" => Ok(Some((RespValue::Bool { val: false }, after_line))),
            other => Err(RespDecodeError::InvalidBool(other.to_vec())),
        },
        b',' => {
            if line.is_empty() {
                return Err(RespDecodeError::InvalidDouble);
            }
            let raw = std::str::from_utf8(line)
                .map_err(|_| RespDecodeError::InvalidUtf8("double"))?
                .to_owned();
            Ok(Some((RespValue::Double { raw }, after_line)))
        }
        b'(' => {
            let raw =
                std::str::from_utf8(line).map_err(|_| RespDecodeError::InvalidUtf8("bignum"))?;
            let digits = raw
                .strip_prefix('-')
                .or_else(|| raw.strip_prefix('+'))
                .unwrap_or(raw);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(RespDecodeError::InvalidBignum(raw.to_owned()));
            }
            Ok(Some((
                RespValue::Bignum {
                    raw: raw.to_owned(),
                },
                after_line,
            )))
        }
        b'*' | b'~' => match parse_nullable_len(line)? {
            None => Ok(Some((RespValue::Nil, after_line))),
            Some(len) => Ok(
                decode_seq(buf, after_line, len, depth)?.map(|(elements, next)| {
                    let v = if prefix == b'*' {
                        RespValue::Array { elements }
                    } else {
                        RespValue::Set { elements }
                    };
                    (v, next)
                }),
            ),
        },
        b'>' => {
            let n = parse_i64(line)?;
            if n < 0 {
                return Err(RespDecodeError::InvalidLength(n));
            }
            Ok(decode_seq(buf, after_line, n as usize, depth)?
                .map(|(elements, next)| (RespValue::Push { elements }, next)))
        }
        b'%' | b'|' => match parse_nullable_len(line)? {
            None => Ok(Some((RespValue::Nil, after_line))),
            Some(len) => Ok(
                decode_pairs(buf, after_line, len, depth)?.map(|(entries, next)| {
                    let v = if prefix == b'%' {
                        RespValue::Map { entries }
                    } else {
                        RespValue::Attr { entries }
                    };
                    (v, next)
                }),
            ),
        },
        other => Err(RespDecodeError::UnknownPrefix(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn decode_byte_by_byte(wire: &[u8]) -> RespValue {
        let mut buf = Vec::with_capacity(wire.len());
        for (i, &b) in wire.iter().enumerate() {
            buf.push(b);
            match RespDecoder::try_decode(&buf).unwrap() {
                Some((val, consumed)) => {
                    assert_eq!(i + 1, wire.len());
                    assert_eq!(consumed, wire.len());
                    return val;
                }
                None => assert!(i + 1 < wire.len()),
            }
        }
        panic!("empty wire input");
    }

    #[test]
    fn encode_command_formats_multibulk() {
        let mut out = Vec::new();
        encode_command(&[b"SET", b"k:0", b"\x00\xff\r\n"], &mut out);
        assert_eq!(
            out,
            b"*3\r\n$3\r\nSET\r\n$3\r\nk:0\r\n$4\r\n\x00\xff\r\n\r\n"
        );

        let mut out2 = Vec::new();
        encode_command_bytes(
            &[
                ByteStr::from("SET"),
                ByteStr::from("k:0"),
                ByteStr::from(b"\x00\xff\r\n".as_slice()),
            ],
            &mut out2,
        );
        assert_eq!(out, out2);
    }

    #[test]
    fn decode_all_14_variants_and_null_aliases_byte_by_byte() {
        let samples = vec![
            RespValue::Nil,
            RespValue::Status {
                val: ByteStr::from("OK"),
            },
            RespValue::Error {
                code: "WRONGTYPE".into(),
                val: ByteStr::from("WRONGTYPE Operation against wrong kind"),
            },
            RespValue::Error {
                code: "ERR".into(),
                val: ByteStr::from(b"ERR multi\r\nline blob\x00\xff".as_slice()),
            },
            RespValue::Int { val: i64::MIN },
            RespValue::Bulk {
                val: ByteStr::from(vec![0x00, b'\r', b'\n', 0xff]),
            },
            RespValue::Verb {
                format: "txt".into(),
                val: ByteStr::from("hello\r\nworld"),
            },
            RespValue::Double { raw: "-inf".into() },
            RespValue::Bool { val: true },
            RespValue::Bool { val: false },
            RespValue::Bignum {
                raw: "-3492890328409238509324850943850943825024385".into(),
            },
            RespValue::Array {
                elements: vec![RespValue::Int { val: 1 }, RespValue::Nil],
            },
            RespValue::Set {
                elements: vec![RespValue::Bulk {
                    val: ByteStr::from("a"),
                }],
            },
            RespValue::Push {
                elements: vec![
                    RespValue::Bulk {
                        val: ByteStr::from("invalidate"),
                    },
                    RespValue::Nil,
                ],
            },
            RespValue::Map {
                entries: vec![[
                    RespValue::Bulk {
                        val: ByteStr::from("k"),
                    },
                    RespValue::Int { val: 7 },
                ]],
            },
            RespValue::Attr {
                entries: vec![[
                    RespValue::Bulk {
                        val: ByteStr::from("ttl"),
                    },
                    RespValue::Double { raw: "1.5".into() },
                ]],
            },
        ];

        for sample in &samples {
            let mut wire = Vec::new();
            encode_resp_value(sample, &mut wire);
            assert_eq!(&decode_byte_by_byte(&wire), sample);
        }

        for null_wire in [
            b"$-1\r\n".as_slice(),
            b"*-1\r\n",
            b"%-1\r\n",
            b"~-1\r\n",
            b"_\r\n",
        ] {
            assert_eq!(decode_byte_by_byte(null_wire), RespValue::Nil);
        }

        // Standalone attribute frame immediately followed by a normal reply.
        let mut combined = Vec::new();
        let attr = RespValue::Attr {
            entries: vec![[
                RespValue::Status {
                    val: ByteStr::from("k"),
                },
                RespValue::Int { val: 1 },
            ]],
        };
        let reply = RespValue::Status {
            val: ByteStr::from("PONG"),
        };
        encode_resp_value(&attr, &mut combined);
        encode_resp_value(&reply, &mut combined);
        let (v1, n1) = RespDecoder::try_decode(&combined).unwrap().unwrap();
        let (v2, n2) = RespDecoder::try_decode(&combined[n1..]).unwrap().unwrap();
        assert_eq!((v1, v2, n1 + n2), (attr, reply, combined.len()));
    }

    #[test]
    fn decode_rejects_malformed_and_deeply_nested_frames() {
        assert!(matches!(
            decode_resp(b"?bad\r\n"),
            Err(RespDecodeError::UnknownPrefix(b'?'))
        ));
        assert!(matches!(
            decode_resp(b"$-2\r\n"),
            Err(RespDecodeError::InvalidLength(-2))
        ));
        assert!(matches!(
            decode_resp(b"$3\r\nabcXX"),
            Err(RespDecodeError::MissingCrlf)
        ));
        assert!(matches!(
            decode_resp(b"#x\r\n"),
            Err(RespDecodeError::InvalidBool(_))
        ));
        assert!(matches!(
            decode_resp(b"=3\r\ntxt\r\n"),
            Err(RespDecodeError::InvalidVerbatim)
        ));
        assert!(matches!(
            decode_resp(b"=5\r\ntxtX1\r\n"),
            Err(RespDecodeError::InvalidVerbatim)
        ));
        assert!(matches!(
            decode_resp(b"_extra\r\n"),
            Err(RespDecodeError::InvalidNull)
        ));
        assert!(matches!(
            decode_resp(b"(bad\r\n"),
            Err(RespDecodeError::InvalidBignum(_))
        ));
        assert!(matches!(
            decode_resp(b"*999999999\r\n"),
            Err(RespDecodeError::LengthLimitExceeded(_))
        ));
        assert_eq!(
            decode_resp(b"*500000\r\n").unwrap(),
            DecodeStatus::Incomplete
        );

        let mut deep = Vec::new();
        for _ in 0..=MAX_RESP_DEPTH + 1 {
            deep.extend_from_slice(b"*1\r\n");
        }
        deep.extend_from_slice(b":0\r\n");
        assert_eq!(decode_resp(&deep), Err(RespDecodeError::DepthLimitExceeded));
    }

    fn arb_line_safe_bytes() -> impl Strategy<Value = ByteStr> {
        prop::collection::vec(
            any::<u8>().prop_filter("no CR/LF", |&b| b != b'\r' && b != b'\n'),
            0..=32,
        )
        .prop_map(ByteStr)
    }

    fn arb_any_bytes() -> impl Strategy<Value = ByteStr> {
        prop::collection::vec(any::<u8>(), 0..=32).prop_map(ByteStr)
    }

    fn arb_resp_value() -> impl Strategy<Value = RespValue> {
        let leaf = prop_oneof![
            Just(RespValue::Nil),
            arb_line_safe_bytes().prop_map(|val| RespValue::Status { val }),
            ("[A-Z]{2,8}", prop::option::of(arb_any_bytes())).prop_map(|(code, tail)| {
                let mut raw = code.as_bytes().to_vec();
                if let Some(t) = tail {
                    raw.push(b' ');
                    raw.extend_from_slice(t.as_bytes());
                }
                RespValue::Error {
                    code,
                    val: ByteStr(raw),
                }
            }),
            any::<i64>().prop_map(|val| RespValue::Int { val }),
            arb_any_bytes().prop_map(|val| RespValue::Bulk { val }),
            ("[a-z]{3}", arb_any_bytes()).prop_map(|(format, val)| RespValue::Verb { format, val }),
            prop_oneof![
                Just("inf".to_string()),
                Just("-inf".to_string()),
                Just("nan".to_string()),
                (-100_000i64..=100_000i64).prop_map(|n| format!("{n}.5")),
            ]
            .prop_map(|raw| RespValue::Double { raw }),
            any::<bool>().prop_map(|val| RespValue::Bool { val }),
            "-?[0-9]{1,30}".prop_map(|raw| RespValue::Bignum { raw }),
        ];

        leaf.prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..=4)
                    .prop_map(|elements| RespValue::Array { elements }),
                prop::collection::vec(inner.clone(), 0..=4)
                    .prop_map(|elements| RespValue::Set { elements }),
                prop::collection::vec(inner.clone(), 0..=4)
                    .prop_map(|elements| RespValue::Push { elements }),
                prop::collection::vec((inner.clone(), inner.clone()), 0..=3).prop_map(|ps| {
                    RespValue::Map {
                        entries: ps.into_iter().map(|(k, v)| [k, v]).collect(),
                    }
                }),
                prop::collection::vec((inner.clone(), inner), 0..=2).prop_map(|ps| {
                    RespValue::Attr {
                        entries: ps.into_iter().map(|(k, v)| [k, v]).collect(),
                    }
                }),
            ]
        })
    }

    proptest! {
        #[test]
        fn prop_chunked_1byte_roundtrip_all_14_variants(val in arb_resp_value()) {
            let mut wire = Vec::new();
            encode_resp_value(&val, &mut wire);
            prop_assert_eq!(decode_byte_by_byte(&wire), val);
        }
    }

    #[test]
    fn inline_command_encoder_accepts_safe_ascii_and_rejects_unsafe_tokens() {
        let mut out = Vec::new();
        assert!(encode_inline_command_bytes(
            &[
                ByteStr::from("SET"),
                ByteStr::from("k:0"),
                ByteStr::from("v1")
            ],
            &mut out
        ));
        assert_eq!(out, b"SET k:0 v1\r\n");

        out.clear();
        assert!(encode_inline_command_bytes(
            &[ByteStr::from("PING")],
            &mut out
        ));
        assert_eq!(out, b"PING\r\n");

        for unsafe_argv in [
            vec![ByteStr::from("SET"), ByteStr::from("k"), ByteStr::from("")],
            vec![
                ByteStr::from("SET"),
                ByteStr::from("k"),
                ByteStr::from("a b"),
            ],
            vec![
                ByteStr::from("SET"),
                ByteStr::from("k"),
                ByteStr::from("a\r\nb"),
            ],
            vec![
                ByteStr::from("SET"),
                ByteStr::from("k"),
                ByteStr::from(vec![0u8]),
            ],
            vec![
                ByteStr::from("SET"),
                ByteStr::from("k"),
                ByteStr::from("a\"b"),
            ],
            vec![
                ByteStr::from("SET"),
                ByteStr::from("k"),
                ByteStr::from("a\\b"),
            ],
            vec![
                ByteStr::from("SET"),
                ByteStr::from("k"),
                ByteStr::from(vec![0xffu8]),
            ],
            vec![ByteStr::from("*1"), ByteStr::from("k")],
        ] {
            out.clear();
            assert!(
                !encode_inline_command_bytes(&unsafe_argv, &mut out),
                "must reject unsafe inline argv {unsafe_argv:?}"
            );
            assert!(out.is_empty());
        }
    }
}
