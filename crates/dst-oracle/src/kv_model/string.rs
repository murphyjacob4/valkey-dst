// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! String command family model (`SET*`, `GET*`, `MGET`/`MSET*`, `INCR*`/`DECR*`,
//! `APPEND`, `STRLEN`, `GETRANGE`/`SETRANGE`).

use super::expiry::{is_plausibly_alive, is_plausibly_expired};
use super::{
    floats_approx_eq, format_valkey_f64, parse_valkey_i64, resp_as_ordered_f64, resp_is_ok, DbId,
    KvEntry, KvState, KvValue, ModelError, OrderedF64, ReplyMatch,
};
use dst_schema::{ByteStr, RespValue};

const MAX_SETRANGE_OFFSET: i64 = 536_870_911;

#[derive(Clone, Copy, Debug, Default)]
struct SetOptions {
    nx: bool,
    xx: bool,
    get: bool,
    keep_ttl: bool,
    expire_at_ms: Option<i64>,
    has_expiry_opt: bool,
    has_abs_expiry: bool,
}

fn parse_set_options(
    args: &[ByteStr],
    wall_ms: i64,
    allow_get: bool,
) -> Result<SetOptions, ModelError> {
    let mut opts = SetOptions::default();
    let mut i = 0;
    while i < args.len() {
        let Some(tok) = args[i].as_str() else {
            return Err(ModelError::InvalidArgument("non-UTF-8 SET option".into()));
        };
        if tok.eq_ignore_ascii_case("NX") {
            opts.nx = true;
            i += 1;
        } else if tok.eq_ignore_ascii_case("XX") {
            opts.xx = true;
            i += 1;
        } else if allow_get && tok.eq_ignore_ascii_case("GET") {
            opts.get = true;
            i += 1;
        } else if tok.eq_ignore_ascii_case("KEEPTTL") {
            if opts.has_expiry_opt {
                return Err(ModelError::InvalidArgument(
                    "multiple expiry options in SET".into(),
                ));
            }
            opts.keep_ttl = true;
            opts.has_expiry_opt = true;
            i += 1;
        } else if tok.eq_ignore_ascii_case("EX")
            || tok.eq_ignore_ascii_case("PX")
            || tok.eq_ignore_ascii_case("EXAT")
            || tok.eq_ignore_ascii_case("PXAT")
        {
            if opts.has_expiry_opt {
                return Err(ModelError::InvalidArgument(
                    "multiple expiry options in SET".into(),
                ));
            }
            let Some(val_arg) = args.get(i + 1) else {
                return Err(ModelError::InvalidArity("SET expiry option".into()));
            };
            let v = parse_valkey_i64(val_arg.as_bytes()).ok_or_else(|| {
                ModelError::InvalidArgument("invalid integer expiry in SET".into())
            })?;
            if v <= 0 {
                return Err(ModelError::InvalidArgument(
                    "non-positive expiry in SET/MSETEX".into(),
                ));
            }
            let exp_ms = if tok.eq_ignore_ascii_case("EX") {
                wall_ms.saturating_add(v.saturating_mul(1_000))
            } else if tok.eq_ignore_ascii_case("PX") {
                wall_ms.saturating_add(v)
            } else if tok.eq_ignore_ascii_case("EXAT") {
                opts.has_abs_expiry = true;
                v.saturating_mul(1_000)
            } else {
                opts.has_abs_expiry = true;
                v
            };
            opts.expire_at_ms = Some(exp_ms);
            opts.has_expiry_opt = true;
            i += 2;
        } else {
            return Err(ModelError::InvalidArgument(format!(
                "unsupported SET option: {tok}"
            )));
        }
    }
    if opts.nx && opts.xx {
        return Err(ModelError::InvalidArgument(
            "NX and XX are mutually exclusive".into(),
        ));
    }
    Ok(opts)
}

fn slice_getrange(bytes: &[u8], start: i64, end: i64) -> &[u8] {
    if bytes.is_empty() {
        return b"";
    }
    let len = bytes.len() as i64;
    let mut s = if start < 0 { len + start } else { start };
    let mut e = if end < 0 { len + end } else { end };
    if s < 0 {
        s = 0;
    }
    if e < 0 {
        e = 0;
    }
    if e >= len {
        e = len - 1;
    }
    if s > e || s >= len {
        return b"";
    }
    &bytes[s as usize..=e as usize]
}

fn apply_incr_by(state: &mut KvState, db: DbId, key: &[u8], delta: i64) -> Result<i64, ModelError> {
    let (cur_val, exp) = match state.get(db, key) {
        None => (0i64, None),
        Some(KvEntry {
            value: KvValue::String(b),
            expire_at_ms,
            ..
        }) => {
            let v = parse_valkey_i64(b)
                .ok_or_else(|| ModelError::InvalidArgument("value is not an integer".into()))?;
            (v, *expire_at_ms)
        }
        Some(_) => return Err(ModelError::WrongType),
    };
    let next = cur_val.checked_add(delta).ok_or_else(|| {
        ModelError::InvalidArgument("increment or decrement would overflow".into())
    })?;
    state.set_value(
        db,
        key.to_vec(),
        KvValue::String(next.to_string().into_bytes()),
        exp,
    );
    Ok(next)
}

/// Applies a propagated String command to `state`, returning touched keys.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_ms: i64,
) -> Result<Vec<Vec<u8>>, ModelError> {
    match cmd_upper {
        "SET" => {
            if args.len() < 2 {
                return Err(ModelError::InvalidArity("SET".into()));
            }
            let key = args[0].as_bytes();
            let val = args[1].as_bytes().to_vec();
            let opts = parse_set_options(&args[2..], wall_ms, true)?;
            let existing = state.get(db, key);
            if opts.nx && existing.is_some() {
                return Ok(vec![key.to_vec()]);
            }
            if opts.xx && existing.is_none() {
                return Ok(vec![key.to_vec()]);
            }
            let expire_at_ms = if opts.keep_ttl {
                existing.and_then(|e| e.expire_at_ms)
            } else {
                opts.expire_at_ms
            };
            state.set_value(db, key.to_vec(), KvValue::String(val), expire_at_ms);
            Ok(vec![key.to_vec()])
        }
        "SETNX" => {
            if args.len() != 2 {
                return Err(ModelError::InvalidArity("SETNX".into()));
            }
            let key = args[0].as_bytes();
            if state.get(db, key).is_none() {
                state.set_value(
                    db,
                    key.to_vec(),
                    KvValue::String(args[1].as_bytes().to_vec()),
                    None,
                );
            }
            Ok(vec![key.to_vec()])
        }
        "SETEX" | "PSETEX" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity(cmd_upper.into()));
            }
            let key = args[0].as_bytes();
            let ttl = parse_valkey_i64(args[1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument(format!("{cmd_upper}: invalid ttl")))?;
            let exp_ms = if cmd_upper == "SETEX" {
                wall_ms.saturating_add(ttl.saturating_mul(1_000))
            } else {
                wall_ms.saturating_add(ttl)
            };
            state.set_value(
                db,
                key.to_vec(),
                KvValue::String(args[2].as_bytes().to_vec()),
                Some(exp_ms),
            );
            Ok(vec![key.to_vec()])
        }
        "GETSET" => {
            if args.len() != 2 {
                return Err(ModelError::InvalidArity("GETSET".into()));
            }
            let key = args[0].as_bytes();
            state.set_value(
                db,
                key.to_vec(),
                KvValue::String(args[1].as_bytes().to_vec()),
                None,
            );
            Ok(vec![key.to_vec()])
        }
        "GETDEL" => {
            if args.len() != 1 {
                return Err(ModelError::InvalidArity("GETDEL".into()));
            }
            let key = args[0].as_bytes();
            if let Some(e) = state.get(db, key) {
                if !matches!(e.value, KvValue::String(_)) {
                    return Err(ModelError::WrongType);
                }
                state.remove_entry(db, key);
            }
            Ok(vec![key.to_vec()])
        }
        "GETEX" => {
            if args.is_empty() {
                return Err(ModelError::InvalidArity("GETEX".into()));
            }
            let key = args[0].as_bytes();
            if args.len() == 1 {
                return Ok(vec![key.to_vec()]);
            }
            let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) else {
                return Ok(vec![key.to_vec()]);
            };
            if !matches!(entry.value, KvValue::String(_)) {
                return Err(ModelError::WrongType);
            }
            let Some(opt) = args[1].as_str() else {
                return Err(ModelError::InvalidArgument("non-UTF-8 GETEX option".into()));
            };
            if opt.eq_ignore_ascii_case("PERSIST") {
                entry.expire_at_ms = None;
            } else {
                let Some(val_arg) = args.get(2) else {
                    return Err(ModelError::InvalidArity("GETEX".into()));
                };
                let v = parse_valkey_i64(val_arg.as_bytes())
                    .ok_or_else(|| ModelError::InvalidArgument("invalid GETEX expiry".into()))?;
                let exp_ms = if opt.eq_ignore_ascii_case("EX") {
                    wall_ms.saturating_add(v.saturating_mul(1_000))
                } else if opt.eq_ignore_ascii_case("PX") {
                    wall_ms.saturating_add(v)
                } else if opt.eq_ignore_ascii_case("EXAT") {
                    v.saturating_mul(1_000)
                } else if opt.eq_ignore_ascii_case("PXAT") {
                    v
                } else {
                    return Err(ModelError::InvalidArgument(format!(
                        "unsupported GETEX option: {opt}"
                    )));
                };
                entry.expire_at_ms = Some(exp_ms);
            }
            Ok(vec![key.to_vec()])
        }
        "MSET" => {
            if args.len() < 2 || !args.len().is_multiple_of(2) {
                return Err(ModelError::InvalidArity("MSET".into()));
            }
            let mut touched = Vec::with_capacity(args.len() / 2);
            for pair in args.chunks_exact(2) {
                let key = pair[0].as_bytes().to_vec();
                let val = pair[1].as_bytes().to_vec();
                state.set_value(db, key.clone(), KvValue::String(val), None);
                touched.push(key);
            }
            Ok(touched)
        }
        "MSETNX" => {
            if args.len() < 2 || !args.len().is_multiple_of(2) {
                return Err(ModelError::InvalidArity("MSETNX".into()));
            }
            let any_exists = args
                .chunks_exact(2)
                .any(|pair| state.get(db, pair[0].as_bytes()).is_some());
            let mut touched = Vec::with_capacity(args.len() / 2);
            for pair in args.chunks_exact(2) {
                let key = pair[0].as_bytes().to_vec();
                if !any_exists {
                    state.set_value(
                        db,
                        key.clone(),
                        KvValue::String(pair[1].as_bytes().to_vec()),
                        None,
                    );
                }
                touched.push(key);
            }
            Ok(touched)
        }
        "MSETEX" => {
            let Some(num_raw) = args.first() else {
                return Err(ModelError::InvalidArity("MSETEX".into()));
            };
            let numkeys = parse_valkey_i64(num_raw.as_bytes())
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n > 0)
                .ok_or_else(|| ModelError::InvalidArgument("MSETEX invalid numkeys".into()))?;
            let pairs_end = 1usize
                .checked_add(numkeys.saturating_mul(2))
                .ok_or_else(|| ModelError::InvalidArity("MSETEX".into()))?;
            if args.len() < pairs_end {
                return Err(ModelError::InvalidArity("MSETEX".into()));
            }
            let pairs = &args[1..pairs_end];
            let opts = parse_set_options(&args[pairs_end..], wall_ms, false)?;
            let cond_ok = if opts.nx {
                pairs
                    .chunks_exact(2)
                    .all(|p| state.get(db, p[0].as_bytes()).is_none())
            } else if opts.xx {
                pairs
                    .chunks_exact(2)
                    .all(|p| state.get(db, p[0].as_bytes()).is_some())
            } else {
                true
            };
            let mut touched = Vec::with_capacity(numkeys);
            for pair in pairs.chunks_exact(2) {
                let key = pair[0].as_bytes().to_vec();
                if cond_ok {
                    let exp = if opts.keep_ttl {
                        state.get(db, &key).and_then(|e| e.expire_at_ms)
                    } else {
                        opts.expire_at_ms
                    };
                    state.set_value(
                        db,
                        key.clone(),
                        KvValue::String(pair[1].as_bytes().to_vec()),
                        exp,
                    );
                }
                touched.push(key);
            }
            Ok(touched)
        }
        "INCR" => {
            if args.len() != 1 {
                return Err(ModelError::InvalidArity("INCR".into()));
            }
            apply_incr_by(state, db, args[0].as_bytes(), 1)?;
            Ok(vec![args[0].as_bytes().to_vec()])
        }
        "DECR" => {
            if args.len() != 1 {
                return Err(ModelError::InvalidArity("DECR".into()));
            }
            apply_incr_by(state, db, args[0].as_bytes(), -1)?;
            Ok(vec![args[0].as_bytes().to_vec()])
        }
        "INCRBY" => {
            if args.len() != 2 {
                return Err(ModelError::InvalidArity("INCRBY".into()));
            }
            let delta = parse_valkey_i64(args[1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("INCRBY invalid delta".into()))?;
            apply_incr_by(state, db, args[0].as_bytes(), delta)?;
            Ok(vec![args[0].as_bytes().to_vec()])
        }
        "DECRBY" => {
            if args.len() != 2 {
                return Err(ModelError::InvalidArity("DECRBY".into()));
            }
            let delta = parse_valkey_i64(args[1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("DECRBY invalid delta".into()))?;
            let neg = delta.checked_neg().ok_or_else(|| {
                ModelError::InvalidArgument("DECRBY delta negation overflow".into())
            })?;
            apply_incr_by(state, db, args[0].as_bytes(), neg)?;
            Ok(vec![args[0].as_bytes().to_vec()])
        }
        "INCRBYFLOAT" => {
            if args.len() != 2 {
                return Err(ModelError::InvalidArity("INCRBYFLOAT".into()));
            }
            let key = args[0].as_bytes();
            let delta = OrderedF64::parse_valkey(args[1].as_bytes())
                .filter(|d| d.get().is_finite())
                .ok_or_else(|| ModelError::InvalidArgument("INCRBYFLOAT invalid delta".into()))?;
            let (cur, exp) = match state.get(db, key) {
                None => (0.0f64, None),
                Some(KvEntry {
                    value: KvValue::String(b),
                    expire_at_ms,
                    ..
                }) => {
                    let v = OrderedF64::parse_valkey(b)
                        .filter(|x| x.get().is_finite())
                        .ok_or_else(|| {
                            ModelError::InvalidArgument("value is not a valid float".into())
                        })?;
                    (v.get(), *expire_at_ms)
                }
                Some(_) => return Err(ModelError::WrongType),
            };
            let next = cur + delta.get();
            if !next.is_finite() {
                return Err(ModelError::InvalidArgument(
                    "increment would produce NaN or Infinity".into(),
                ));
            }
            let encoded = format_valkey_f64(next);
            state.set_value(db, key.to_vec(), KvValue::String(encoded), exp);
            Ok(vec![key.to_vec()])
        }
        "APPEND" => {
            if args.len() != 2 {
                return Err(ModelError::InvalidArity("APPEND".into()));
            }
            let key = args[0].as_bytes();
            let suffix = args[1].as_bytes();
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::String(s),
                    ..
                }) => {
                    s.extend_from_slice(suffix);
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    state.set_value(db, key.to_vec(), KvValue::String(suffix.to_vec()), None);
                }
            }
            Ok(vec![key.to_vec()])
        }
        "SETRANGE" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity("SETRANGE".into()));
            }
            let key = args[0].as_bytes();
            let offset_i64 = parse_valkey_i64(args[1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("SETRANGE invalid offset".into()))?;
            if !(0..=MAX_SETRANGE_OFFSET).contains(&offset_i64) {
                return Err(ModelError::InvalidArgument(
                    "SETRANGE offset out of range".into(),
                ));
            }
            let offset = offset_i64 as usize;
            let patch = args[2].as_bytes();
            if patch.is_empty() {
                if let Some(e) = state.get(db, key) {
                    if !matches!(e.value, KvValue::String(_)) {
                        return Err(ModelError::WrongType);
                    }
                }
                return Ok(vec![key.to_vec()]);
            }
            let end = offset.saturating_add(patch.len());
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::String(s),
                    ..
                }) => {
                    if s.len() < end {
                        s.resize(end, 0);
                    }
                    s[offset..end].copy_from_slice(patch);
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut buf = vec![0u8; end];
                    buf[offset..end].copy_from_slice(patch);
                    state.set_value(db, key.to_vec(), KvValue::String(buf), None);
                }
            }
            Ok(vec![key.to_vec()])
        }
        _ => Err(ModelError::UnknownCommand(cmd_upper.into())),
    }
}

/// Checks a single-key `GET`-like reply against `entry` within `wall_range_ms`.
pub(crate) fn check_get_entry(
    cmd: &str,
    entry: Option<&KvEntry>,
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    if reply.is_nil() {
        return if is_plausibly_expired(entry, wall_range_ms) {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch(format!("{cmd}: got Nil, but key is definitely alive"))
        };
    }
    let Some(bulk) = reply.as_bulk() else {
        return ReplyMatch::Mismatch(format!("{cmd}: expected Bulk or Nil, got {reply:?}"));
    };
    if !is_plausibly_alive(entry, wall_range_ms) {
        return ReplyMatch::Mismatch(format!("{cmd}: got {bulk:?}, but key is absent/expired"));
    }
    match &entry.unwrap().value {
        KvValue::String(expected)
            if super::hll::hll_bytes_equivalent(expected.as_slice(), bulk.as_bytes()) =>
        {
            ReplyMatch::Match
        }
        KvValue::String(expected) => ReplyMatch::Mismatch(format!(
            "{cmd}: value mismatch (got {:?}, expected {:?})",
            bulk,
            ByteStr::new(expected.clone())
        )),
        other => ReplyMatch::Mismatch(format!(
            "{cmd}: got Bulk for non-string type {}",
            other.type_name()
        )),
    }
}

/// Validates a read-only String command reply against `state`.
pub fn check_read_reply(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    match cmd_upper {
        "GET" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("GET missing key".into());
            };
            check_get_entry("GET", state.get(db, key), reply, wall_range_ms)
        }
        "MGET" => {
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("MGET: expected Array, got {reply:?}"));
            };
            if elements.len() != args.len() {
                return ReplyMatch::Mismatch(format!(
                    "MGET: reply len {} != keys len {}",
                    elements.len(),
                    args.len()
                ));
            }
            for (i, (arg, elem)) in args.iter().zip(elements.iter()).enumerate() {
                let entry = state.get(db, arg.as_bytes());
                // Valkey MGET returns Nil (never WRONGTYPE) for non-string keys.
                let str_entry = entry.filter(|e| matches!(e.value, KvValue::String(_)));
                if elem.is_nil() {
                    if str_entry.is_some() && !is_plausibly_expired(str_entry, wall_range_ms) {
                        return ReplyMatch::Mismatch(format!(
                            "MGET[{i}]: got Nil for definitely alive string key"
                        ));
                    }
                } else if let ReplyMatch::Mismatch(msg) =
                    check_get_entry("MGET", str_entry, elem, wall_range_ms)
                {
                    return ReplyMatch::Mismatch(format!("MGET[{i}]: {msg}"));
                }
            }
            ReplyMatch::Match
        }
        "STRLEN" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("STRLEN missing key".into());
            };
            let Some(n) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("STRLEN: expected Int, got {reply:?}"));
            };
            let entry = state.get(db, key);
            if n == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!("STRLEN: got {n}, but key is absent/expired"));
            }
            match &entry.unwrap().value {
                KvValue::String(s) if s.len() as i64 == n => ReplyMatch::Match,
                KvValue::String(s) => {
                    ReplyMatch::Mismatch(format!("STRLEN: got {n}, expected {}", s.len()))
                }
                other => ReplyMatch::Mismatch(format!(
                    "STRLEN: got {n} for non-string type {}",
                    other.type_name()
                )),
            }
        }
        "GETRANGE" | "SUBSTR" => {
            if args.len() != 3 {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid arity"));
            }
            let Some(bulk) = reply.as_bulk() else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Bulk, got {reply:?}"));
            };
            let (Some(start), Some(end)) = (
                parse_valkey_i64(args[1].as_bytes()),
                parse_valkey_i64(args[2].as_bytes()),
            ) else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid range bounds"));
            };
            let entry = state.get(db, args[0].as_bytes());
            if bulk.is_empty() && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: got non-empty slice for absent/expired key"
                ));
            }
            match &entry.unwrap().value {
                KvValue::String(s) => {
                    let expected = slice_getrange(s, start, end);
                    if bulk.as_bytes() == expected {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch(format!(
                            "{cmd_upper}: got {:?}, expected {:?}",
                            bulk,
                            ByteStr::new(expected.to_vec())
                        ))
                    }
                }
                other => ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: non-string type {}",
                    other.type_name()
                )),
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported string read command {cmd_upper}")),
    }
}

/// Validates a mutated String command reply against `prev_state -> next_state`.
pub fn check_write_reply(
    prev_state: &KvState,
    next_state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    match cmd_upper {
        "SET" => {
            if args.len() < 2 {
                return ReplyMatch::Mismatch("SET: missing args".into());
            }
            let has_get = args[2..]
                .iter()
                .any(|a| a.as_str().is_some_and(|s| s.eq_ignore_ascii_case("GET")));
            if has_get {
                check_get_entry(
                    "SET GET",
                    prev_state.get(db, args[0].as_bytes()),
                    reply,
                    wall_range_ms,
                )
            } else if resp_is_ok(reply) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("SET: expected +OK, got {reply:?}"))
            }
        }
        "SETNX" | "MSETNX" | "MSETEX" => {
            if reply.as_int() == Some(1) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int(1), got {reply:?}"))
            }
        }
        "SETEX" | "PSETEX" | "MSET" => {
            if resp_is_ok(reply) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("{cmd_upper}: expected +OK, got {reply:?}"))
            }
        }
        "GETSET" | "GETDEL" | "GETEX" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: missing key"));
            };
            check_get_entry(cmd_upper, prev_state.get(db, key), reply, wall_range_ms)
        }
        "INCR" | "DECR" | "INCRBY" | "DECRBY" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: missing key"));
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int, got {reply:?}"));
            };
            match next_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::String(b),
                    ..
                }) if parse_valkey_i64(b) == Some(got) => ReplyMatch::Match,
                other => {
                    ReplyMatch::Mismatch(format!("{cmd_upper}: got {got}, next state is {other:?}"))
                }
            }
        }
        "INCRBYFLOAT" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("INCRBYFLOAT: missing key".into());
            };
            let Some(got) = resp_as_ordered_f64(reply) else {
                return ReplyMatch::Mismatch(format!(
                    "INCRBYFLOAT: expected float bulk/double, got {reply:?}"
                ));
            };
            match next_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::String(b),
                    ..
                }) => match OrderedF64::parse_valkey(b) {
                    Some(exp) if floats_approx_eq(got.get(), exp.get()) => ReplyMatch::Match,
                    exp => ReplyMatch::Mismatch(format!(
                        "INCRBYFLOAT: got {}, expected {exp:?}",
                        got.get()
                    )),
                },
                other => ReplyMatch::Mismatch(format!("INCRBYFLOAT: next state is {other:?}")),
            }
        }
        "APPEND" | "SETRANGE" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: missing key"));
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int, got {reply:?}"));
            };
            let expected_len = match next_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::String(s),
                    ..
                }) => s.len() as i64,
                None => 0,
                Some(other) => {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}: next state non-string {}",
                        other.value.type_name()
                    ));
                }
            };
            if got == expected_len {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: got len {got}, expected {expected_len}"
                ))
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported string write command {cmd_upper}")),
    }
}

/// Checks whether a non-mutating String write reply (e.g., `SET NX -> Nil`, `SETNX -> 0`) is valid.
pub fn is_valid_noop(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    match cmd_upper {
        "SET" => {
            if args.len() < 2 {
                return false;
            }
            let Ok(opts) = parse_set_options(&args[2..], wall_range_ms.0, true) else {
                return false;
            };
            let entry = state.get(db, args[0].as_bytes());
            if opts.nx {
                if !is_plausibly_alive(entry, wall_range_ms) {
                    return false;
                }
                if opts.get {
                    return check_get_entry("SET NX GET", entry, reply, wall_range_ms).is_match();
                }
                return reply.is_nil();
            }
            if opts.xx {
                return is_plausibly_expired(entry, wall_range_ms) && reply.is_nil();
            }
            if opts.has_abs_expiry
                && opts.expire_at_ms.is_some_and(|exp| exp <= wall_range_ms.1)
                && is_plausibly_expired(entry, wall_range_ms)
            {
                return if opts.get {
                    reply.is_nil()
                } else {
                    resp_is_ok(reply)
                };
            }
            false
        }
        "SETNX" => {
            args.len() == 2
                && reply.as_int() == Some(0)
                && is_plausibly_alive(state.get(db, args[0].as_bytes()), wall_range_ms)
        }
        "MSETNX" => {
            args.len() >= 2
                && args.len().is_multiple_of(2)
                && reply.as_int() == Some(0)
                && args
                    .chunks_exact(2)
                    .any(|p| is_plausibly_alive(state.get(db, p[0].as_bytes()), wall_range_ms))
        }
        "MSETEX" => {
            let Some(numkeys) = args
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|n| usize::try_from(n).ok())
            else {
                return false;
            };
            let pairs_end = 1 + numkeys.saturating_mul(2);
            if args.len() < pairs_end || reply.as_int() != Some(0) {
                return false;
            }
            let Ok(opts) = parse_set_options(&args[pairs_end..], wall_range_ms.0, false) else {
                return false;
            };
            let pairs = &args[1..pairs_end];
            if opts.nx {
                pairs
                    .chunks_exact(2)
                    .any(|p| is_plausibly_alive(state.get(db, p[0].as_bytes()), wall_range_ms))
            } else if opts.xx {
                pairs
                    .chunks_exact(2)
                    .any(|p| is_plausibly_expired(state.get(db, p[0].as_bytes()), wall_range_ms))
            } else {
                false
            }
        }
        "GETDEL" => {
            args.len() == 1
                && reply.is_nil()
                && is_plausibly_expired(state.get(db, args[0].as_bytes()), wall_range_ms)
        }
        "GETEX" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return false;
            };
            let entry = state.get(db, key);
            if args.len() == 1 {
                return check_get_entry("GETEX", entry, reply, wall_range_ms).is_match();
            }
            if is_plausibly_expired(entry, wall_range_ms) && reply.is_nil() {
                return true;
            }
            // GETEX k PERSIST on a persistent key does not mutate.
            if args
                .get(1)
                .and_then(ByteStr::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("PERSIST"))
                && entry.is_some_and(|e| e.expire_at_ms.is_none())
            {
                return check_get_entry("GETEX PERSIST", entry, reply, wall_range_ms).is_match();
            }
            false
        }
        "SETRANGE" => {
            if args.len() != 3 || !args[2].is_empty() {
                return false;
            }
            let entry = state.get(db, args[0].as_bytes());
            let Some(got) = reply.as_int() else {
                return false;
            };
            if got == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            is_plausibly_alive(entry, wall_range_ms)
                && matches!(entry.unwrap().value, KvValue::String(ref s) if s.len() as i64 == got)
        }
        _ => false,
    }
}

/// Checks whether `-ERR` on a String command is state-valid or argument-valid.
pub fn is_valid_err(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    match cmd_upper {
        "INCR" | "DECR" | "INCRBY" | "DECRBY" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return true;
            };
            let delta = match cmd_upper {
                "INCR" => 1i64,
                "DECR" => -1i64,
                "INCRBY" => match args.get(1).and_then(|a| parse_valkey_i64(a.as_bytes())) {
                    Some(d) => d,
                    None => return true,
                },
                "DECRBY" => match args
                    .get(1)
                    .and_then(|a| parse_valkey_i64(a.as_bytes()))
                    .and_then(i64::checked_neg)
                {
                    Some(d) => d,
                    None => return true,
                },
                _ => unreachable!(),
            };
            let entry = state.get(db, key);
            if !is_plausibly_alive(entry, wall_range_ms) {
                return false;
            }
            match &entry.unwrap().value {
                KvValue::String(b) => match parse_valkey_i64(b) {
                    None => true,
                    Some(cur) => cur.checked_add(delta).is_none(),
                },
                _ => false,
            }
        }
        "INCRBYFLOAT" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return true;
            };
            let Some(delta) = args
                .get(1)
                .and_then(|a| OrderedF64::parse_valkey(a.as_bytes()))
                .filter(|d| d.get().is_finite())
            else {
                return true;
            };
            let entry = state.get(db, key);
            if !is_plausibly_alive(entry, wall_range_ms) {
                return false;
            }
            match &entry.unwrap().value {
                KvValue::String(b) => match OrderedF64::parse_valkey(b) {
                    None => true,
                    Some(cur) => !cur.get().is_finite() || !(cur.get() + delta.get()).is_finite(),
                },
                _ => false,
            }
        }
        "SETRANGE" => {
            let Some(off) = args.get(1).and_then(|a| parse_valkey_i64(a.as_bytes())) else {
                return true;
            };
            !(0..=MAX_SETRANGE_OFFSET).contains(&off)
        }
        "SET" => args.len() < 2 || parse_set_options(&args[2..], wall_range_ms.0, true).is_err(),
        "MSETEX" => {
            let Some(numkeys) = args
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .filter(|&n| n >= 1 && n <= i32::MAX as i64)
                .and_then(|n| usize::try_from(n).ok())
            else {
                return true;
            };
            let Some(pairs_end) = numkeys.checked_mul(2).and_then(|p| p.checked_add(1)) else {
                return true;
            };
            args.len() < pairs_end
                || parse_set_options(&args[pairs_end..], wall_range_ms.0, false).is_err()
        }
        "SETEX" | "PSETEX" => {
            args.len() != 3
                || args
                    .get(1)
                    .and_then(|a| parse_valkey_i64(a.as_bytes()))
                    .is_none_or(|t| t <= 0)
        }
        _ => false,
    }
}
