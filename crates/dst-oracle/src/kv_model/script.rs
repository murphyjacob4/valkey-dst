// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Valkey Functions (`FUNCTION LOAD`/`DELETE`/`FLUSH`) state-machine replay and deterministic
//! M3 Lua (`EVAL*`) / Function (`FCALL*`) catalog reply verification.

use super::{hash, list, parse_valkey_i64, string, DbId, KvState, KvValue, ModelError, ReplyMatch};
use dst_schema::{ByteStr, RespValue};

/// Exact M3 `eval_cas` Lua script body.
pub const EVAL_CAS_BODY: &str = "local cur = server.call('GET', KEYS[1]); if (not cur) or cur == ARGV[1] then server.call('SET', KEYS[1], ARGV[2]); return 1 else return 0 end";
/// Exact 40-char lowercase SHA-1 of [`EVAL_CAS_BODY`].
pub const EVAL_CAS_SHA1: &str = "912cd46104d75637129fec2999e59375c3243f66";

/// Exact M3 `eval_encode_loop` Lua script body.
pub const EVAL_ENCODE_LOOP_BODY: &str = "local n = tonumber(ARGV[1]); for i=1,n do server.call('HSET', KEYS[1], 'lf'..i, ARGV[2]..i) end; return server.call('HLEN', KEYS[1])";
/// Exact 40-char lowercase SHA-1 of [`EVAL_ENCODE_LOOP_BODY`].
pub const EVAL_ENCODE_LOOP_SHA1: &str = "6323bc3c680a9185b3cb475cd0d7ef1fa1c3e2a5";

/// Exact M3 `eval_ro_read` Lua script body.
pub const EVAL_RO_READ_BODY: &str =
    "return {server.call('GET', KEYS[1]), server.call('HLEN', KEYS[2])}";
/// Exact 40-char lowercase SHA-1 of [`EVAL_RO_READ_BODY`].
pub const EVAL_RO_READ_SHA1: &str = "e7734d67e2c36722ea2f59b9e0a7880a7cad3cb4";

/// Exact M3 `eval_partial_err` Lua script body.
pub const EVAL_PARTIAL_ERR_BODY: &str =
    "server.call('SET', KEYS[1], ARGV[1]); return server.call('INCR', KEYS[2])";
/// Exact 40-char lowercase SHA-1 of [`EVAL_PARTIAL_ERR_BODY`].
pub const EVAL_PARTIAL_ERR_SHA1: &str = "4c3b6869248b4e653cd103ba22e920c903c41f47";

/// Known deterministic M3 Lua scripts and Valkey Functions with exact reply verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogScript {
    DstGetSet,
    DstRoGet2,
    DstMultiRmw,
    DstPartialErr,
    DstTmpRead,
    EvalCas,
    EvalEncodeLoop,
    EvalRoRead,
    EvalPartialErr,
}

impl CatalogScript {
    /// Returns the Valkey Function library name required for this catalog entry, if any.
    pub fn required_library(self) -> Option<&'static str> {
        match self {
            Self::DstGetSet | Self::DstRoGet2 | Self::DstMultiRmw | Self::DstPartialErr => {
                Some("dstlib")
            }
            Self::DstTmpRead => Some("dsttmp"),
            Self::EvalCas | Self::EvalEncodeLoop | Self::EvalRoRead | Self::EvalPartialErr => None,
        }
    }

    /// Returns `true` for read-only catalog scripts/functions that never mutate state.
    pub fn is_read_only(self) -> bool {
        matches!(self, Self::DstRoGet2 | Self::DstTmpRead | Self::EvalRoRead)
    }
}

/// Identifies whether `(cmd_upper, args)` invokes a known M3 catalog script or function.
pub fn identify_catalog_script(cmd_upper: &str, args: &[ByteStr]) -> Option<CatalogScript> {
    let first = args.first()?.as_str()?;
    match cmd_upper {
        "FCALL" | "FCALL_RO" => match first {
            "dst_get_set" => Some(CatalogScript::DstGetSet),
            "dst_ro_get2" => Some(CatalogScript::DstRoGet2),
            "dst_multi_rmw" => Some(CatalogScript::DstMultiRmw),
            "dst_partial_err" => Some(CatalogScript::DstPartialErr),
            "dst_tmp_read" => Some(CatalogScript::DstTmpRead),
            _ => None,
        },
        "EVAL" | "EVAL_RO" => match first {
            EVAL_CAS_BODY => Some(CatalogScript::EvalCas),
            EVAL_ENCODE_LOOP_BODY => Some(CatalogScript::EvalEncodeLoop),
            EVAL_RO_READ_BODY => Some(CatalogScript::EvalRoRead),
            EVAL_PARTIAL_ERR_BODY => Some(CatalogScript::EvalPartialErr),
            _ => None,
        },
        "EVALSHA" | "EVALSHA_RO" => {
            if first.eq_ignore_ascii_case(EVAL_CAS_SHA1) {
                Some(CatalogScript::EvalCas)
            } else if first.eq_ignore_ascii_case(EVAL_ENCODE_LOOP_SHA1) {
                Some(CatalogScript::EvalEncodeLoop)
            } else if first.eq_ignore_ascii_case(EVAL_RO_READ_SHA1) {
                Some(CatalogScript::EvalRoRead)
            } else if first.eq_ignore_ascii_case(EVAL_PARTIAL_ERR_SHA1) {
                Some(CatalogScript::EvalPartialErr)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Parses Valkey's `#!<engine> name=<lib_name>\n...` function library shebang header
/// (mirroring `functionExtractLibMetaData` + `functionsVerifyName` in `src/functions.c`).
pub fn parse_function_shebang_lib_name(code: &str) -> Result<String, String> {
    if !code.starts_with("#!") {
        return Err("missing `#!` library metadata shebang".to_owned());
    }
    let Some(nl_idx) = code.find('\n') else {
        return Err("missing newline terminating library metadata shebang".to_owned());
    };
    let shebang = &code[..nl_idx];
    let parts = split_shebang_args(shebang)?;
    if parts.is_empty() || !parts[0].starts_with("#!") || parts[0].len() <= 2 {
        return Err("missing engine in library metadata shebang".to_owned());
    }
    let mut name: Option<String> = None;
    for part in parts.iter().skip(1) {
        if part.len() >= 5 && part[..5].eq_ignore_ascii_case("name=") {
            if name.is_some() {
                return Err("duplicate name= attribute in library metadata shebang".to_owned());
            }
            name = Some(part[5..].to_owned());
        } else {
            return Err(format!("invalid metadata value given: {part}"));
        }
    }
    let lib_name = name.ok_or_else(|| "library name was not given".to_owned())?;
    if lib_name.is_empty()
        || !lib_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!("invalid library name `{lib_name}`"));
    }
    Ok(lib_name)
}

/// Minimal `sdsnsplitargs`-compatible tokenizer for `#!lua name=<lib>` shebang lines.
fn split_shebang_args(line: &str) -> Result<Vec<String>, String> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let mut cur = String::new();
        let mut in_dq = false;
        let mut in_sq = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_dq {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    cur.push(bytes[i] as char);
                    i += 1;
                } else if b == b'"' {
                    in_dq = false;
                    i += 1;
                } else {
                    cur.push(b as char);
                    i += 1;
                }
            } else if in_sq {
                if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    cur.push('\'');
                    i += 2;
                } else if b == b'\'' {
                    in_sq = false;
                    i += 1;
                } else {
                    cur.push(b as char);
                    i += 1;
                }
            } else if b.is_ascii_whitespace() {
                break;
            } else if b == b'"' {
                in_dq = true;
                i += 1;
            } else if b == b'\'' {
                in_sq = true;
                i += 1;
            } else {
                cur.push(b as char);
                i += 1;
            }
        }
        if in_dq || in_sq {
            return Err("unterminated quote in library metadata shebang".to_owned());
        }
        out.push(cur);
    }
    Ok(out)
}

/// Parses `FUNCTION LOAD [REPLACE] <code>` args (starting at `"LOAD"`).
/// Returns `(replace, code_str, lib_name)`.
pub fn parse_function_load_args(args: &[ByteStr]) -> Result<(bool, &str, String), String> {
    if args.len() < 2 {
        return Err("FUNCTION LOAD missing library code".to_owned());
    }
    let mut replace = false;
    for opt in &args[1..args.len() - 1] {
        let opt_s = opt
            .as_str()
            .ok_or_else(|| "FUNCTION LOAD non-UTF-8 option".to_owned())?;
        if opt_s.eq_ignore_ascii_case("REPLACE") {
            replace = true;
        } else {
            return Err(format!("FUNCTION LOAD unknown option `{opt_s}`"));
        }
    }
    let code_str = args[args.len() - 1]
        .as_str()
        .ok_or_else(|| "FUNCTION LOAD non-UTF-8 library code".to_owned())?;
    let lib_name = parse_function_shebang_lib_name(code_str)?;
    Ok((replace, code_str, lib_name))
}

/// Returns `true` if `args` (after `"FUNCTION"`) names a mutating subcommand.
pub fn is_mutating_function_subcmd(args: &[ByteStr]) -> bool {
    args.first().and_then(ByteStr::as_str).is_some_and(|sub| {
        sub.eq_ignore_ascii_case("LOAD")
            || sub.eq_ignore_ascii_case("DELETE")
            || sub.eq_ignore_ascii_case("FLUSH")
            || sub.eq_ignore_ascii_case("RESTORE")
    })
}

/// Replays a propagated `FUNCTION` command (`LOAD [REPLACE]`, `DELETE`, `FLUSH`) onto `state`.
pub fn apply_function_cmd(
    state: &mut KvState,
    args: &[ByteStr],
) -> Result<Vec<Vec<u8>>, ModelError> {
    let Some(sub) = args.first().and_then(ByteStr::as_str) else {
        return Ok(Vec::new());
    };
    if sub.eq_ignore_ascii_case("LOAD") {
        let (_replace, code_str, lib_name) =
            parse_function_load_args(args).map_err(ModelError::InvalidArgument)?;
        state.functions_mut().insert(lib_name, code_str.to_owned());
        return Ok(Vec::new());
    }
    if sub.eq_ignore_ascii_case("DELETE") {
        if let Some(lib_name) = args.get(1).and_then(ByteStr::as_str) {
            state.functions_mut().remove(lib_name);
        }
        return Ok(Vec::new());
    }
    if sub.eq_ignore_ascii_case("FLUSH") {
        state.functions_mut().clear();
        return Ok(Vec::new());
    }
    Ok(Vec::new())
}

/// Verifies a client reply for a mutating `FUNCTION` command that produced an EU.
pub fn check_function_write_reply(
    pre: &KvState,
    args: &[ByteStr],
    reply: &RespValue,
) -> ReplyMatch {
    let Some(sub) = args.first().and_then(ByteStr::as_str) else {
        return ReplyMatch::Mismatch("FUNCTION missing subcommand".to_owned());
    };
    if sub.eq_ignore_ascii_case("LOAD") {
        let Ok((replace, _code, lib_name)) = parse_function_load_args(args) else {
            return ReplyMatch::Mismatch("FUNCTION LOAD invalid args for executed EU".to_owned());
        };
        if !replace && pre.functions().contains_key(&lib_name) {
            return ReplyMatch::Mismatch(format!(
                "FUNCTION LOAD without REPLACE succeeded while library `{lib_name}` already existed"
            ));
        }
        return match reply.as_bulk().and_then(ByteStr::as_str) {
            Some(got) if got == lib_name => ReplyMatch::Match,
            _ => ReplyMatch::Mismatch(format!(
                "FUNCTION LOAD expected Bulk({lib_name:?}), got {reply:?}"
            )),
        };
    }
    if sub.eq_ignore_ascii_case("DELETE") {
        let Some(lib_name) = args.get(1).and_then(ByteStr::as_str) else {
            return ReplyMatch::Mismatch("FUNCTION DELETE missing library name".to_owned());
        };
        if !pre.functions().contains_key(lib_name) {
            return ReplyMatch::Mismatch(format!(
                "FUNCTION DELETE succeeded while library `{lib_name}` was absent"
            ));
        }
        return match reply.as_status().and_then(ByteStr::as_str) {
            Some(s) if s.eq_ignore_ascii_case("OK") => ReplyMatch::Match,
            _ => ReplyMatch::Mismatch(format!(
                "FUNCTION DELETE expected Status(OK), got {reply:?}"
            )),
        };
    }
    if sub.eq_ignore_ascii_case("FLUSH") {
        return match reply.as_status().and_then(ByteStr::as_str) {
            Some(s) if s.eq_ignore_ascii_case("OK") => ReplyMatch::Match,
            _ => ReplyMatch::Mismatch(format!("FUNCTION FLUSH expected Status(OK), got {reply:?}")),
        };
    }
    ReplyMatch::Match
}

/// Validates a non-mutating `FUNCTION` command reply (e.g. `-ERR Library not found` or
/// `-ERR Library '...' already exists` without `REPLACE`) against `state`.
pub fn is_valid_noop_function_reply(state: &KvState, args: &[ByteStr], reply: &RespValue) -> bool {
    let Some(sub) = args.first().and_then(ByteStr::as_str) else {
        return matches!(reply, RespValue::Error { .. });
    };
    if sub.eq_ignore_ascii_case("DELETE") {
        let Some((code, _)) = reply.as_error() else {
            return false;
        };
        if !code.eq_ignore_ascii_case("ERR") {
            return false;
        }
        return match args.get(1).and_then(ByteStr::as_str) {
            Some(lib_name) => !state.functions().contains_key(lib_name),
            None => true,
        };
    }
    if sub.eq_ignore_ascii_case("LOAD") {
        let Some((code, _)) = reply.as_error() else {
            return false;
        };
        if !code.eq_ignore_ascii_case("ERR") {
            return false;
        }
        return match parse_function_load_args(args) {
            Ok((false, _, lib_name)) => state.functions().contains_key(&lib_name),
            Ok((true, _, _)) => false,
            Err(_) => true,
        };
    }
    if sub.eq_ignore_ascii_case("FLUSH") {
        // Valid `FUNCTION FLUSH` always sets `server.dirty++` and emits an EU; only syntax errors
        // (`args.len() > 2` or invalid mode) can execute without an EU.
        let Some((code, _)) = reply.as_error() else {
            return false;
        };
        if !code.eq_ignore_ascii_case("ERR") {
            return false;
        }
        return args.len() > 2
            || args.get(1).and_then(ByteStr::as_str).is_some_and(|m| {
                !m.eq_ignore_ascii_case("SYNC") && !m.eq_ignore_ascii_case("ASYNC")
            });
    }
    // Read-only subcommands (`LIST`, `STATS`, `DUMP`, `HELP`).
    true
}

/// Validates a `SCRIPT LOAD` or `SCRIPT FLUSH` reply.
pub fn check_script_cmd_reply(args: &[ByteStr], reply: &RespValue) -> ReplyMatch {
    let Some(sub) = args.first().and_then(ByteStr::as_str) else {
        return ReplyMatch::Match;
    };
    if sub.eq_ignore_ascii_case("FLUSH") {
        if matches!(reply, RespValue::Error { .. }) {
            return ReplyMatch::Match;
        }
        return match reply.as_status().and_then(ByteStr::as_str) {
            Some(s) if s.eq_ignore_ascii_case("OK") => ReplyMatch::Match,
            _ => ReplyMatch::Mismatch(format!("SCRIPT FLUSH expected Status(OK), got {reply:?}")),
        };
    }
    if sub.eq_ignore_ascii_case("LOAD") {
        if matches!(reply, RespValue::Error { .. }) {
            return ReplyMatch::Match;
        }
        let Some(got_sha) = reply.as_bulk().and_then(ByteStr::as_str) else {
            return ReplyMatch::Mismatch(format!(
                "SCRIPT LOAD expected 40-hex Bulk SHA-1, got {reply:?}"
            ));
        };
        if got_sha.len() != 40 || !got_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return ReplyMatch::Mismatch(format!("SCRIPT LOAD returned invalid SHA-1 `{got_sha}`"));
        }
        if let Some(body) = args.get(1).and_then(ByteStr::as_str) {
            let expected = match body {
                EVAL_CAS_BODY => Some(EVAL_CAS_SHA1),
                EVAL_ENCODE_LOOP_BODY => Some(EVAL_ENCODE_LOOP_SHA1),
                EVAL_RO_READ_BODY => Some(EVAL_RO_READ_SHA1),
                EVAL_PARTIAL_ERR_BODY => Some(EVAL_PARTIAL_ERR_SHA1),
                _ => None,
            };
            if let Some(exp) = expected {
                if !got_sha.eq_ignore_ascii_case(exp) {
                    return ReplyMatch::Mismatch(format!(
                        "SCRIPT LOAD SHA-1 mismatch: got `{got_sha}`, expected `{exp}`"
                    ));
                }
            }
        }
        return ReplyMatch::Match;
    }
    ReplyMatch::Match
}

/// Splits `(args)` of `EVAL*`/`FCALL*` into `(keys, script_argv)`.
fn split_script_keys_and_argv(args: &[ByteStr]) -> Option<(&[ByteStr], &[ByteStr])> {
    let n_raw = args.get(1)?;
    let n = parse_valkey_i64(n_raw.as_bytes()).and_then(|v| usize::try_from(v).ok())?;
    if args.len() < 2 + n {
        return None;
    }
    Some((&args[2..2 + n], &args[2 + n..]))
}

/// Extracts `"v1"` / `"v2"` return tag from `dsttmp` source code if present.
fn dsttmp_expected_tag(code: &str) -> Option<&'static [u8]> {
    if code.contains("'v1'") || code.contains("\"v1\"") {
        Some(b"v1")
    } else if code.contains("'v2'") || code.contains("\"v2\"") {
        Some(b"v2")
    } else {
        None
    }
}

fn is_plausibly_wrongtype(
    state: &KvState,
    db: DbId,
    key: &[u8],
    expected_type: &str,
    wall_range_ms: (i64, i64),
) -> bool {
    let entry = state.get(db, key);
    super::is_plausibly_alive(entry, wall_range_ms)
        && entry.is_some_and(|e| e.value.type_name() != expected_type)
}

/// Validates a read-only `EVAL_RO` / `EVALSHA_RO` / `FCALL_RO` (or non-mutating catalog read)
/// reply against `state` at `wall_range_ms`.
pub fn check_script_read_reply(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Some(cat) = identify_catalog_script(cmd_upper, args) else {
        return ReplyMatch::Match;
    };
    let Some((keys, script_argv)) = split_script_keys_and_argv(args) else {
        return if matches!(reply, RespValue::Error { .. }) {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch(format!("{cmd_upper}: invalid numkeys in args"))
        };
    };

    if let Some((code, msg)) = reply.as_error() {
        let msg_s = msg.to_lossy_string();
        if code.eq_ignore_ascii_case("ERR") && msg_s.contains("Function not found") {
            return match cat.required_library() {
                Some(lib) if !state.functions().contains_key(lib) => ReplyMatch::Match,
                Some(lib) => ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: returned Function not found while library `{lib}` is loaded"
                )),
                None => ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: unexpected Function not found for EVAL script"
                )),
            };
        }
        if code.eq_ignore_ascii_case("WRONGTYPE") {
            let justified = match cat {
                CatalogScript::DstRoGet2 => keys.iter().take(2).any(|k| {
                    is_plausibly_wrongtype(state, db, k.as_bytes(), "string", wall_range_ms)
                }),
                CatalogScript::DstTmpRead => keys.first().is_some_and(|k| {
                    is_plausibly_wrongtype(state, db, k.as_bytes(), "string", wall_range_ms)
                }),
                CatalogScript::EvalRoRead => {
                    keys.first().is_some_and(|k| {
                        is_plausibly_wrongtype(state, db, k.as_bytes(), "string", wall_range_ms)
                    }) || keys.get(1).is_some_and(|k| {
                        is_plausibly_wrongtype(state, db, k.as_bytes(), "hash", wall_range_ms)
                    })
                }
                CatalogScript::EvalEncodeLoop => keys.first().is_some_and(|k| {
                    is_plausibly_wrongtype(state, db, k.as_bytes(), "hash", wall_range_ms)
                }),
                _ => true,
            };
            return if justified {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("{cmd_upper}: unjustified -WRONGTYPE reply"))
            };
        }
        return ReplyMatch::Mismatch(format!(
            "{cmd_upper}: unexpected error -{code} {msg_s:?} for read reply"
        ));
    }

    if let Some(lib) = cat.required_library() {
        if !state.functions().contains_key(lib) {
            return ReplyMatch::Mismatch(format!(
                "{cmd_upper}: succeeded while required library `{lib}` is not loaded"
            ));
        }
    }

    match cat {
        CatalogScript::DstRoGet2 => {
            if keys.len() < 2 {
                return ReplyMatch::Mismatch("dst_ro_get2 requires 2 keys".to_owned());
            }
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!(
                    "dst_ro_get2: expected 2-element Array, got {reply:?}"
                ));
            };
            if elements.len() != 2 {
                return ReplyMatch::Mismatch(format!(
                    "dst_ro_get2: expected len 2, got {}",
                    elements.len()
                ));
            }
            let r0 = string::check_read_reply(
                state,
                db,
                "GET",
                &keys[0..1],
                &elements[0],
                wall_range_ms,
            );
            if !r0.is_match() {
                return r0;
            }
            string::check_read_reply(state, db, "GET", &keys[1..2], &elements[1], wall_range_ms)
        }
        CatalogScript::DstTmpRead => {
            if keys.is_empty() {
                return ReplyMatch::Mismatch("dst_tmp_read requires 1 key".to_owned());
            }
            let lib_code = state
                .functions()
                .get("dsttmp")
                .map(String::as_str)
                .unwrap_or("");
            if let Some(expected_tag) = dsttmp_expected_tag(lib_code) {
                let RespValue::Array { elements } = reply else {
                    return ReplyMatch::Mismatch(format!(
                        "dst_tmp_read: expected 2-element Array [tag, val], got {reply:?}"
                    ));
                };
                if elements.len() != 2 {
                    return ReplyMatch::Mismatch(format!(
                        "dst_tmp_read: expected len 2, got {}",
                        elements.len()
                    ));
                }
                let got_tag = elements[0].as_bulk().map(ByteStr::as_bytes);
                if got_tag != Some(expected_tag) {
                    return ReplyMatch::Mismatch(format!(
                        "dst_tmp_read: tag mismatch got={:?}, expected={:?}",
                        got_tag, expected_tag
                    ));
                }
                string::check_read_reply(state, db, "GET", &keys[0..1], &elements[1], wall_range_ms)
            } else {
                // Single-value fallback if a test loads a custom `dsttmp` returning `GET(KEYS[1])`.
                string::check_read_reply(state, db, "GET", &keys[0..1], reply, wall_range_ms)
            }
        }
        CatalogScript::EvalRoRead => {
            if keys.len() < 2 {
                return ReplyMatch::Mismatch("eval_ro_read requires 2 keys".to_owned());
            }
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!(
                    "eval_ro_read: expected 2-element Array, got {reply:?}"
                ));
            };
            if elements.len() != 2 {
                return ReplyMatch::Mismatch(format!(
                    "eval_ro_read: expected len 2, got {}",
                    elements.len()
                ));
            }
            let r0 = string::check_read_reply(
                state,
                db,
                "GET",
                &keys[0..1],
                &elements[0],
                wall_range_ms,
            );
            if !r0.is_match() {
                return r0;
            }
            hash::check_read_reply(state, db, "HLEN", &keys[1..2], &elements[1], wall_range_ms)
        }
        CatalogScript::EvalEncodeLoop => {
            let n = script_argv
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .unwrap_or(1);
            if n > 0 {
                return ReplyMatch::Mismatch(
                    "eval_encode_loop with n > 0 cannot be a non-mutating read".to_owned(),
                );
            }
            if keys.is_empty() {
                return ReplyMatch::Mismatch("eval_encode_loop requires 1 key".to_owned());
            }
            hash::check_read_reply(state, db, "HLEN", &keys[0..1], reply, wall_range_ms)
        }
        _ => ReplyMatch::Mismatch(format!(
            "{cmd_upper}: mutating catalog script {cat:?} cannot succeed as a pure read"
        )),
    }
}

/// Validates a non-mutating `EVAL`/`EVALSHA`/`FCALL` (no matching EU) reply against `state`.
pub fn is_valid_noop_script_reply(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    let Some(cat) = identify_catalog_script(cmd_upper, args) else {
        return true;
    };
    if cat.is_read_only() {
        return check_script_read_reply(state, db, cmd_upper, args, reply, wall_range_ms)
            .is_match();
    }
    let Some((keys, script_argv)) = split_script_keys_and_argv(args) else {
        return matches!(reply, RespValue::Error { .. });
    };

    if let Some((code, msg)) = reply.as_error() {
        let msg_s = msg.to_lossy_string();
        if code.eq_ignore_ascii_case("ERR") && msg_s.contains("Function not found") {
            return cat
                .required_library()
                .is_some_and(|lib| !state.functions().contains_key(lib));
        }
        return true;
    }

    if let Some(lib) = cat.required_library() {
        if !state.functions().contains_key(lib) {
            return false;
        }
    }

    match cat {
        CatalogScript::EvalCas => {
            if reply.as_int() != Some(0) || keys.is_empty() || script_argv.len() < 2 {
                return false;
            }
            let entry = state.get(db, keys[0].as_bytes());
            super::is_plausibly_alive(entry, wall_range_ms)
                && matches!(
                    entry.map(|e| &e.value),
                    Some(KvValue::String(cur)) if cur.as_slice() != script_argv[0].as_bytes()
                )
        }
        CatalogScript::EvalEncodeLoop => {
            let n = script_argv
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .unwrap_or(1);
            n <= 0
                && !keys.is_empty()
                && hash::check_read_reply(state, db, "HLEN", &keys[0..1], reply, wall_range_ms)
                    .is_match()
        }
        CatalogScript::DstGetSet
        | CatalogScript::DstMultiRmw
        | CatalogScript::DstPartialErr
        | CatalogScript::EvalPartialErr => false,
        CatalogScript::DstRoGet2 | CatalogScript::DstTmpRead | CatalogScript::EvalRoRead => {
            unreachable!("handled above")
        }
    }
}

/// Verifies a client reply for a mutating `EVAL`/`EVALSHA`/`FCALL` that produced an EU,
/// returning `(ReplyMatch, observed_pre_keys)`.
pub fn check_mutating_script_reply(
    pre: &KvState,
    post: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> (ReplyMatch, Vec<(DbId, Vec<u8>)>) {
    if matches!(cmd_upper, "EVAL_RO" | "EVALSHA_RO" | "FCALL_RO") {
        return (
            ReplyMatch::Mismatch(format!(
                "{cmd_upper}: read-only script command unexpectedly emitted client mutation EU"
            )),
            Vec::new(),
        );
    }
    let Some(cat) = identify_catalog_script(cmd_upper, args) else {
        return (ReplyMatch::Match, Vec::new());
    };
    if cat.is_read_only() {
        return (
            ReplyMatch::Mismatch(format!(
                "{cmd_upper}: read-only catalog script {cat:?} unexpectedly emitted client mutation EU"
            )),
            Vec::new(),
        );
    }
    if let Some(lib) = cat.required_library() {
        if !pre.functions().contains_key(lib) {
            return (
                ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: executed while required library `{lib}` was not loaded in pre-state"
                )),
                Vec::new(),
            );
        }
    }
    let Some((keys, script_argv)) = split_script_keys_and_argv(args) else {
        return (
            ReplyMatch::Mismatch(format!(
                "{cmd_upper}: invalid numkeys for mutating script EU"
            )),
            Vec::new(),
        );
    };

    match cat {
        CatalogScript::DstGetSet => {
            if keys.is_empty() || script_argv.is_empty() {
                return (
                    ReplyMatch::Mismatch("dst_get_set requires 1 key and 1 arg".to_owned()),
                    Vec::new(),
                );
            }
            let RespValue::Array { elements } = reply else {
                return (
                    ReplyMatch::Mismatch(format!(
                        "dst_get_set: expected 2-element Array, got {reply:?}"
                    )),
                    Vec::new(),
                );
            };
            if elements.len() != 2 {
                return (
                    ReplyMatch::Mismatch(format!(
                        "dst_get_set: expected len 2, got {}",
                        elements.len()
                    )),
                    Vec::new(),
                );
            }
            let r_old =
                string::check_read_reply(pre, db, "GET", &keys[0..1], &elements[0], wall_range_ms);
            if !r_old.is_match() {
                return (r_old, vec![(db, keys[0].as_bytes().to_vec())]);
            }
            let got_new = elements[1].as_bulk().map(ByteStr::as_bytes);
            if got_new != Some(script_argv[0].as_bytes()) {
                return (
                    ReplyMatch::Mismatch(format!(
                        "dst_get_set: returned new_val {:?} != expected {:?}",
                        got_new,
                        script_argv[0].as_bytes()
                    )),
                    vec![(db, keys[0].as_bytes().to_vec())],
                );
            }
            (ReplyMatch::Match, vec![(db, keys[0].as_bytes().to_vec())])
        }
        CatalogScript::DstMultiRmw => {
            if keys.len() < 3 || script_argv.len() < 3 {
                return (
                    ReplyMatch::Mismatch("dst_multi_rmw requires 3 keys and 3 args".to_owned()),
                    Vec::new(),
                );
            }
            let m = list::check_read_reply(post, db, "LLEN", &keys[2..3], reply, wall_range_ms);
            (m, vec![(db, keys[2].as_bytes().to_vec())])
        }
        CatalogScript::DstPartialErr | CatalogScript::EvalPartialErr => {
            if keys.len() < 2 || script_argv.is_empty() {
                return (
                    ReplyMatch::Mismatch(format!("{cat:?} requires 2 keys and 1 arg")),
                    Vec::new(),
                );
            }
            let Some(got) = reply.as_int() else {
                return (
                    ReplyMatch::Mismatch(format!(
                        "{cat:?}: expected Int reply on Ok outcome, got {reply:?}"
                    )),
                    vec![(db, keys[1].as_bytes().to_vec())],
                );
            };
            let expected_bytes = got.to_string().into_bytes();
            let post_ok = matches!(
                post.get(db, keys[1].as_bytes()).map(|e| &e.value),
                Some(KvValue::String(v)) if v == &expected_bytes
            );
            let m = if post_ok {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "{cat:?}: INCR reply {got} does not match post-state {:?}",
                    post.get(db, keys[1].as_bytes())
                ))
            };
            (m, vec![(db, keys[1].as_bytes().to_vec())])
        }
        CatalogScript::EvalCas => {
            if keys.is_empty() || script_argv.len() < 2 {
                return (
                    ReplyMatch::Mismatch("eval_cas requires 1 key and 2 args".to_owned()),
                    Vec::new(),
                );
            }
            if reply.as_int() != Some(1) {
                return (
                    ReplyMatch::Mismatch(format!(
                        "eval_cas: mutating EU expected Int(1), got {reply:?}"
                    )),
                    vec![(db, keys[0].as_bytes().to_vec())],
                );
            }
            let entry = pre.get(db, keys[0].as_bytes());
            let cond_ok = super::is_plausibly_expired(entry, wall_range_ms)
                || (super::is_plausibly_alive(entry, wall_range_ms)
                    && matches!(
                        entry.map(|e| &e.value),
                        Some(KvValue::String(cur)) if cur.as_slice() == script_argv[0].as_bytes()
                    ));
            let m = if cond_ok {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "eval_cas: mutated and returned 1 when pre-state {:?} did not match expected {:?}",
                    entry.map(|e| &e.value),
                    script_argv[0]
                ))
            };
            (m, vec![(db, keys[0].as_bytes().to_vec())])
        }
        CatalogScript::EvalEncodeLoop => {
            if keys.is_empty() || script_argv.len() < 2 {
                return (
                    ReplyMatch::Mismatch("eval_encode_loop requires 1 key and 2 args".to_owned()),
                    Vec::new(),
                );
            }
            let m = hash::check_read_reply(post, db, "HLEN", &keys[0..1], reply, wall_range_ms);
            (m, vec![(db, keys[0].as_bytes().to_vec())])
        }
        CatalogScript::DstRoGet2 | CatalogScript::DstTmpRead | CatalogScript::EvalRoRead => {
            unreachable!("handled above")
        }
    }
}

/// Execution mode of a canonical `--dst_dyn:{pcall|call|ro}` dynamic Lua script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DynamicScriptMode {
    /// `EVAL` with `server.pcall(...)` per command (per-element errors returned inside `out`).
    Pcall,
    /// `EVAL` with `server.call(...)` per command (aborts mid-script on first error).
    Call,
    /// `EVAL_RO` with `server.pcall(...)` per read-only command.
    Ro,
}

/// One resolved sub-command extracted from a `--dst_dyn:` Lua script with `KEYS[]`/`ARGV[]`
/// already substituted from the outer `EVAL` / `EVAL_RO` arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicSubCmd {
    pub cmd: ByteStr,
    pub args: Vec<ByteStr>,
}

/// Parsed representation of a canonical `--dst_dyn:{pcall|call|ro}` Lua script invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicScriptPlan {
    pub mode: DynamicScriptMode,
    pub commands: Vec<DynamicSubCmd>,
}

/// Fast check for whether `(cmd_upper, args)` is a `--dst_dyn:` dynamic Lua script.
pub fn is_dynamic_script(cmd_upper: &str, args: &[ByteStr]) -> bool {
    matches!(cmd_upper, "EVAL" | "EVAL_RO")
        && args
            .first()
            .and_then(ByteStr::as_str)
            .is_some_and(|s| s.starts_with("--dst_dyn:"))
}

/// Parses a canonical `--dst_dyn:{pcall|call|ro}` Lua script into its resolved [`DynamicScriptPlan`].
///
/// Expected canonical format:
/// ```lua
/// --dst_dyn:pcall
/// local out = {}
/// out[1] = server.pcall('SET', KEYS[1], ARGV[1])
/// out[2] = server.pcall('PING')
/// return out
/// ```
pub fn parse_dynamic_script(cmd_upper: &str, args: &[ByteStr]) -> Option<DynamicScriptPlan> {
    if !matches!(cmd_upper, "EVAL" | "EVAL_RO") {
        return None;
    }
    let script = args.first()?.as_str()?;
    let mut lines = script.split('\n');
    let header = lines.next()?;
    let mode = match header {
        "--dst_dyn:pcall" => DynamicScriptMode::Pcall,
        "--dst_dyn:call" => DynamicScriptMode::Call,
        "--dst_dyn:ro" => DynamicScriptMode::Ro,
        _ => return None,
    };
    let (keys, script_argv) = split_script_keys_and_argv(args)?;

    if lines.next()? != "local out = {}" {
        return None;
    }

    let expected_call_prefix = match mode {
        DynamicScriptMode::Call => "server.call(",
        DynamicScriptMode::Pcall | DynamicScriptMode::Ro => "server.pcall(",
    };

    let mut commands = Vec::new();
    let mut saw_return = false;
    for line in lines {
        if saw_return {
            if line.is_empty() {
                continue;
            }
            return None;
        }
        if line == "return out" {
            saw_return = true;
            continue;
        }
        let expected_lhs = format!("out[{}] = {expected_call_prefix}", commands.len() + 1);
        let rest = line.strip_prefix(&expected_lhs)?;
        let inner = rest.strip_suffix(')')?;
        let mut parts = inner.split(',');
        let raw_cmd = parts.next()?.trim();
        let cmd_str = raw_cmd.strip_prefix('\'')?.strip_suffix('\'')?;
        if cmd_str.is_empty() || !cmd_str.is_ascii() {
            return None;
        }
        let mut sub_args = Vec::new();
        for tok in parts {
            let tok = tok.trim();
            if let Some(idx_s) = tok.strip_prefix("KEYS[").and_then(|s| s.strip_suffix(']')) {
                let idx = idx_s.parse::<usize>().ok()?;
                if idx == 0 || idx > keys.len() {
                    return None;
                }
                sub_args.push(keys[idx - 1].clone());
            } else if let Some(idx_s) = tok.strip_prefix("ARGV[").and_then(|s| s.strip_suffix(']'))
            {
                let idx = idx_s.parse::<usize>().ok()?;
                if idx == 0 || idx > script_argv.len() {
                    return None;
                }
                sub_args.push(script_argv[idx - 1].clone());
            } else {
                return None;
            }
        }
        commands.push(DynamicSubCmd {
            cmd: ByteStr::from(cmd_str),
            args: sub_args,
        });
    }

    if !saw_return || commands.is_empty() {
        return None;
    }
    Some(DynamicScriptPlan { mode, commands })
}

/// Extracts the 0-based sub-command index from a Valkey Lua error message of the form
/// `"... script: on @user_script:<line>."` for a canonical `--dst_dyn:` script (where line 1 is
/// `--dst_dyn:...`, line 2 is `local out = {}`, and line `3 + k` is `out[k + 1] = ...`).
pub fn parse_lua_error_sub_idx(err_msg: &str) -> Option<usize> {
    let marker = "@user_script:";
    let pos = err_msg.rfind(marker)?;
    let tail = &err_msg[pos + marker.len()..];
    let digits_len = tail.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    let line = tail[..digits_len].parse::<usize>().ok()?;
    line.checked_sub(3)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bs(items: &[&str]) -> Vec<ByteStr> {
        items.iter().map(|&s| ByteStr::from(s)).collect()
    }

    #[test]
    fn parse_dynamic_script_all_modes_and_binary_substitution() {
        let pcall_src = "--dst_dyn:pcall\nlocal out = {}\nout[1] = server.pcall('SET', KEYS[1], ARGV[1])\nout[2] = server.pcall('PING')\nout[3] = server.pcall('HSETEX', KEYS[2], ARGV[2], ARGV[3], ARGV[4], ARGV[5], ARGV[6], ARGV[7])\nreturn out";
        let bin_val = ByteStr::new(vec![0x00, 0xff, 0x0a, b'\'', b',']);
        let args = vec![
            ByteStr::from(pcall_src),
            ByteStr::from("2"),
            ByteStr::from("k1"),
            ByteStr::from("h1"),
            bin_val.clone(),
            ByteStr::from("PX"),
            ByteStr::from("5000"),
            ByteStr::from("FIELDS"),
            ByteStr::from("1"),
            ByteStr::from("f0"),
            ByteStr::from("v0"),
        ];
        assert!(is_dynamic_script("EVAL", &args));
        let plan = parse_dynamic_script("EVAL", &args).expect("parse pcall");
        assert_eq!(plan.mode, DynamicScriptMode::Pcall);
        assert_eq!(plan.commands.len(), 3);
        assert_eq!(plan.commands[0].cmd, ByteStr::from("SET"));
        assert_eq!(plan.commands[0].args, vec![ByteStr::from("k1"), bin_val]);
        assert_eq!(plan.commands[1].cmd, ByteStr::from("PING"));
        assert!(plan.commands[1].args.is_empty());
        assert_eq!(plan.commands[2].cmd, ByteStr::from("HSETEX"));
        assert_eq!(plan.commands[2].args.len(), 7);

        // Call mode with 0 keys (PUBLISH).
        let call_src = "--dst_dyn:call\nlocal out = {}\nout[1] = server.call('PUBLISH', ARGV[1], ARGV[2])\nreturn out";
        let call_args = bs(&[call_src, "0", "ch:1", "hello"]);
        let call_plan = parse_dynamic_script("EVAL", &call_args).expect("parse call");
        assert_eq!(call_plan.mode, DynamicScriptMode::Call);
        assert_eq!(call_plan.commands.len(), 1);
        assert_eq!(call_plan.commands[0].cmd, ByteStr::from("PUBLISH"));
        assert_eq!(call_plan.commands[0].args, bs(&["ch:1", "hello"]));

        // RO mode.
        let ro_src = "--dst_dyn:ro\nlocal out = {}\nout[1] = server.pcall('GET', KEYS[1])\nout[2] = server.pcall('GEODIST', KEYS[2], ARGV[1], ARGV[2], ARGV[3])\nreturn out";
        let ro_args = bs(&[ro_src, "2", "s1", "g1", "m1", "m2", "km"]);
        let ro_plan = parse_dynamic_script("EVAL_RO", &ro_args).expect("parse ro");
        assert_eq!(ro_plan.mode, DynamicScriptMode::Ro);
        assert_eq!(ro_plan.commands.len(), 2);

        // Reject malformed scripts (mismatched server.call vs pcall, out-of-range KEYS, missing return).
        let bad_fn =
            "--dst_dyn:call\nlocal out = {}\nout[1] = server.pcall('GET', KEYS[1])\nreturn out";
        assert!(parse_dynamic_script("EVAL", &bs(&[bad_fn, "1", "k"])).is_none());
        let bad_key_idx =
            "--dst_dyn:pcall\nlocal out = {}\nout[1] = server.pcall('GET', KEYS[2])\nreturn out";
        assert!(parse_dynamic_script("EVAL", &bs(&[bad_key_idx, "1", "k"])).is_none());
        let bad_seq = "--dst_dyn:pcall\nlocal out = {}\nout[2] = server.pcall('PING')\nreturn out";
        assert!(parse_dynamic_script("EVAL", &bs(&[bad_seq, "0"])).is_none());
    }

    #[test]
    fn parse_lua_error_sub_idx_extracts_command_index() {
        assert_eq!(
            parse_lua_error_sub_idx(
                "Operation against a key holding the wrong kind of value script: on @user_script:3."
            ),
            Some(0)
        );
        assert_eq!(
            parse_lua_error_sub_idx("value is not an integer script: on @user_script:5."),
            Some(2)
        );
        assert_eq!(parse_lua_error_sub_idx("plain error without line"), None);
    }
}
