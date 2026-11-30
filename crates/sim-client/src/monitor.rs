// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Lossless `sdssplitargs` (exact inverse of Valkey's `sdscatrepr`) and
//! `MONITOR` frame parser matching `replicationFeedMonitors` (`src/replication.c`).

use dst_schema::ByteStr;

/// Parsed `MONITOR` frame emitted by Valkey's `replicationFeedMonitors`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMonitorFrame {
    pub server_ts_raw: String,
    pub db: u32,
    pub client_addr: String,
    pub argv: Vec<ByteStr>,
}

fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Lossless byte-level implementation of Valkey's `sdssplitargs()` (`src/sds.c`).
pub fn sdssplitargs_bytes(bytes: &[u8]) -> Result<Vec<ByteStr>, String> {
    let mut out = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && is_c_space(bytes[i]) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let mut tok = Vec::new();
        let mut inq = false;
        let mut insq = false;
        let mut done = false;

        while !done {
            if inq {
                if i >= bytes.len() {
                    return Err("unterminated double quote in sdssplitargs".into());
                }
                if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
                    if let (Some(hi), Some(lo)) =
                        (hex_nibble(bytes[i + 2]), hex_nibble(bytes[i + 3]))
                    {
                        tok.push((hi << 4) | lo);
                        i += 4;
                    } else {
                        tok.push(b'x');
                        i += 2;
                    }
                } else if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let c = match bytes[i + 1] {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'b' => 0x08,
                        b'a' => 0x07,
                        other => other,
                    };
                    tok.push(c);
                    i += 2;
                } else if bytes[i] == b'"' {
                    inq = false;
                    i += 1;
                } else {
                    tok.push(bytes[i]);
                    i += 1;
                }
            } else if insq {
                if i >= bytes.len() {
                    return Err("unterminated single quote in sdssplitargs".into());
                }
                if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    tok.push(b'\'');
                    i += 2;
                } else if bytes[i] == b'\'' {
                    insq = false;
                    i += 1;
                } else {
                    tok.push(bytes[i]);
                    i += 1;
                }
            } else if i >= bytes.len() {
                done = true;
            } else {
                match bytes[i] {
                    b' ' | b'\n' | b'\r' | b'\t' | 0x0b | 0x0c => {
                        done = true;
                        i += 1;
                    }
                    b'"' => {
                        inq = true;
                        i += 1;
                    }
                    b'\'' => {
                        insq = true;
                        i += 1;
                    }
                    b => {
                        tok.push(b);
                        i += 1;
                    }
                }
            }

            if i >= bytes.len() && (inq || insq) {
                return Err("unterminated quote in sdssplitargs".into());
            }
        }

        out.push(ByteStr::from(tok));
    }

    Ok(out)
}

/// Lossless `sdssplitargs` matching Valkey's `src/sds.c`, preserving raw `\xHH` bytes.
pub fn sdssplitargs(line: &str) -> Result<Vec<ByteStr>, String> {
    sdssplitargs_bytes(line.as_bytes())
}

/// Parses a `MONITOR` status line `<sec>.<usec> [<db> <peer>] "<arg0>" "<arg1>" ...`.
///
/// Returns `None` for non-monitor status replies (such as the initial `+OK`).
pub fn parse_monitor_line(raw: &[u8]) -> Option<ParsedMonitorFrame> {
    let sp = raw.iter().position(|&b| b == b' ')?;
    let ts_bytes = &raw[..sp];
    let ts_str = std::str::from_utf8(ts_bytes).ok()?;
    let (sec, usec) = ts_str.split_once('.')?;
    if sec.is_empty()
        || usec.is_empty()
        || !sec.bytes().all(|b| b.is_ascii_digit())
        || !usec.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }

    let after_ts = &raw[sp + 1..];
    if *after_ts.first()? != b'[' {
        return None;
    }

    // Track nested brackets so IPv6 peers like `[0 [::1]:1234]` find the outer `]`.
    let mut depth = 0usize;
    let mut close_idx = None;
    for (idx, &b) in after_ts.iter().enumerate() {
        match b {
            b'[' => depth += 1,
            b']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    close_idx = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let close_idx = close_idx?;
    let inner = std::str::from_utf8(&after_ts[1..close_idx]).ok()?;
    let (db_str, peer) = inner.split_once(' ')?;
    if db_str.is_empty() || peer.is_empty() || !db_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let db = db_str.parse::<u32>().ok()?;

    let rest = &after_ts[close_idx + 1..];
    if let Some(&first) = rest.first() {
        if first != b' ' {
            return None;
        }
    }
    let argv = sdssplitargs_bytes(rest).ok()?;
    if argv.is_empty() {
        return None;
    }

    Some(ParsedMonitorFrame {
        server_ts_raw: ts_str.to_owned(),
        db,
        client_addr: peer.to_owned(),
        argv,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdssplitargs_decodes_escapes_hex_and_quotes_losslessly() {
        let line = r#""SET" "k:0" "a\"b\\c\n\r\t\a\b\x00\xff\x80\xfe" "" 'it\'s ok' bare"#;
        let args = sdssplitargs(line).unwrap();
        assert_eq!(args.len(), 6);
        assert_eq!(args[0], "SET");
        assert_eq!(args[1], "k:0");
        assert_eq!(
            args[2].as_bytes(),
            &[
                b'a', b'"', b'b', b'\\', b'c', b'\n', b'\r', b'\t', 0x07, 0x08, 0x00, 0xff, 0x80,
                0xfe
            ]
        );
        assert_eq!(args[3], "");
        assert_eq!(args[4], "it's ok");
        assert_eq!(args[5], "bare");
        assert!(sdssplitargs("\"unterminated").is_err());
        assert!(sdssplitargs("'unterminated").is_err());
    }

    #[test]
    fn parse_monitor_line_handles_ipv4_lua_unix_ipv6_many_args_and_binary() {
        assert_eq!(parse_monitor_line(b"OK"), None);

        let f1 = parse_monitor_line(
            br#"946684805.013000 [0 11.0.0.10:40112] "MGET" "k1" "k2" "k3" "k4" "k5""#,
        )
        .unwrap();
        assert_eq!(f1.server_ts_raw, "946684805.013000");
        assert_eq!(f1.db, 0);
        assert_eq!(f1.client_addr, "11.0.0.10:40112");
        assert_eq!(f1.argv.len(), 6);
        assert_eq!(f1.argv[0], "MGET");
        assert_eq!(f1.argv[5], "k5");

        let f2 = parse_monitor_line(br#"946684805.014000 [2 lua] "SET" "k" "\x00\xff""#).unwrap();
        assert_eq!(f2.db, 2);
        assert_eq!(f2.client_addr, "lua");
        assert_eq!(f2.argv[2].as_bytes(), &[0x00, 0xff]);

        let f3 =
            parse_monitor_line(br#"946684805.015000 [1 unix:/tmp/valkey.sock] "PING""#).unwrap();
        assert_eq!(f3.db, 1);
        assert_eq!(f3.client_addr, "unix:/tmp/valkey.sock");
        assert_eq!(f3.argv, vec![ByteStr::from("PING")]);

        let f4 = parse_monitor_line(br#"946684805.016000 [0 [::1]:1234] "GET" "k:0""#).unwrap();
        assert_eq!(f4.db, 0);
        assert_eq!(f4.client_addr, "[::1]:1234");
        assert_eq!(f4.argv, vec![ByteStr::from("GET"), ByteStr::from("k:0")]);
    }

    /// Reference implementation of Valkey's `sdscatrepr()` (`src/sds.c:944`) to verify
    /// 100% byte-identical round-trip across all 256 byte values and adversarial sequences.
    fn ref_sdscatrepr(input: &[u8]) -> Vec<u8> {
        let mut out = vec![b'"'];
        for &b in input {
            if (0x20..=0x7e).contains(&b) && b != b'\\' && b != b'"' {
                out.push(b);
            } else {
                match b {
                    b'\\' => out.extend_from_slice(b"\\\\"),
                    b'"' => out.extend_from_slice(b"\\\""),
                    b'\n' => out.extend_from_slice(b"\\n"),
                    b'\r' => out.extend_from_slice(b"\\r"),
                    b'\t' => out.extend_from_slice(b"\\t"),
                    0x07 => out.extend_from_slice(b"\\a"),
                    0x08 => out.extend_from_slice(b"\\b"),
                    other => out.extend_from_slice(format!("\\x{other:02x}").as_bytes()),
                }
            }
        }
        out.push(b'"');
        out
    }

    #[test]
    fn parse_monitor_line_roundtrips_all_256_bytes_and_hostile_escapes() {
        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        let hostile: &[&[u8]] = &[
            b"",
            b"\x00\r\n$3\r\n*2\r\n\"\\\\x00\x80\xfe\xff",
            &all_bytes,
            b"\\x00\\n\\r\\t\\a\\b\"'",
        ];
        for &payload in hostile {
            let mut line = br#"946684805.017000 [0 127.0.0.1:5000] "SET" "bin:k" "#.to_vec();
            line.extend_from_slice(&ref_sdscatrepr(payload));
            let parsed = parse_monitor_line(&line).expect("parse binary monitor line");
            assert_eq!(parsed.argv.len(), 3);
            assert_eq!(parsed.argv[0], "SET");
            assert_eq!(parsed.argv[1], "bin:k");
            assert_eq!(parsed.argv[2].as_bytes(), payload);
        }
    }
}
