// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Hash command family model (`HSET`/`HMSET`, `HSETNX`, `HGET`, `HMGET`, `HGETALL`,
//! `HDEL`, `HLEN`, `HEXISTS`, `HSTRLEN`, `HINCRBY`, `HINCRBYFLOAT`, `HKEYS`, `HVALS`).

use super::expiry::{is_plausibly_alive, is_plausibly_expired};
use super::{
    floats_approx_eq, format_valkey_f64, parse_valkey_i64, resp_as_ordered_f64, resp_is_ok, DbId,
    KvEntry, KvState, KvValue, ModelError, OrderedF64, ReplyMatch,
};
use dst_schema::{ByteStr, RespValue};
use std::collections::{BTreeMap, BTreeSet};

/// Applies a propagated Hash command to `state`, returning touched keys.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
) -> Result<Vec<Vec<u8>>, ModelError> {
    match cmd_upper {
        "HSET" | "HMSET" => {
            if args.len() < 3 || !(args.len() - 1).is_multiple_of(2) {
                return Err(ModelError::InvalidArity(cmd_upper.into()));
            }
            let key = args[0].as_bytes();
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::Hash(map),
                    ..
                }) => {
                    for pair in args[1..].chunks_exact(2) {
                        map.insert(pair[0].as_bytes().to_vec(), pair[1].as_bytes().to_vec());
                    }
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut map = BTreeMap::new();
                    for pair in args[1..].chunks_exact(2) {
                        map.insert(pair[0].as_bytes().to_vec(), pair[1].as_bytes().to_vec());
                    }
                    state.set_value(db, key.to_vec(), KvValue::Hash(map), None);
                }
            }
            Ok(vec![key.to_vec()])
        }
        "HSETNX" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity("HSETNX".into()));
            }
            let key = args[0].as_bytes();
            let field = args[1].as_bytes().to_vec();
            let val = args[2].as_bytes().to_vec();
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::Hash(map),
                    ..
                }) => {
                    map.entry(field).or_insert(val);
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut map = BTreeMap::new();
                    map.insert(field, val);
                    state.set_value(db, key.to_vec(), KvValue::Hash(map), None);
                }
            }
            Ok(vec![key.to_vec()])
        }
        "HDEL" => {
            if args.len() < 2 {
                return Err(ModelError::InvalidArity("HDEL".into()));
            }
            let key = args[0].as_bytes();
            let should_delete = match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                None => false,
                Some(KvEntry {
                    value: KvValue::Hash(map),
                    ..
                }) => {
                    for field in &args[1..] {
                        map.remove(field.as_bytes());
                    }
                    map.is_empty()
                }
                Some(_) => return Err(ModelError::WrongType),
            };
            if should_delete {
                state.remove_entry(db, key);
            }
            Ok(vec![key.to_vec()])
        }
        "HINCRBY" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity("HINCRBY".into()));
            }
            let key = args[0].as_bytes();
            let field = args[1].as_bytes();
            let delta = parse_valkey_i64(args[2].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("HINCRBY invalid delta".into()))?;
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::Hash(map),
                    ..
                }) => {
                    let cur = match map.get(field) {
                        None => 0i64,
                        Some(b) => parse_valkey_i64(b).ok_or_else(|| {
                            ModelError::InvalidArgument("hash value is not an integer".into())
                        })?,
                    };
                    let next = cur.checked_add(delta).ok_or_else(|| {
                        ModelError::InvalidArgument("HINCRBY would overflow".into())
                    })?;
                    map.insert(field.to_vec(), next.to_string().into_bytes());
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut map = BTreeMap::new();
                    map.insert(field.to_vec(), delta.to_string().into_bytes());
                    state.set_value(db, key.to_vec(), KvValue::Hash(map), None);
                }
            }
            Ok(vec![key.to_vec()])
        }
        "HINCRBYFLOAT" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity("HINCRBYFLOAT".into()));
            }
            let key = args[0].as_bytes();
            let field = args[1].as_bytes();
            let delta = OrderedF64::parse_valkey(args[2].as_bytes())
                .filter(|d| d.get().is_finite())
                .ok_or_else(|| ModelError::InvalidArgument("HINCRBYFLOAT invalid delta".into()))?;
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::Hash(map),
                    ..
                }) => {
                    let cur = match map.get(field) {
                        None => 0.0f64,
                        Some(b) => OrderedF64::parse_valkey(b)
                            .filter(|v| v.get().is_finite())
                            .ok_or_else(|| {
                                ModelError::InvalidArgument("hash value is not a float".into())
                            })?
                            .get(),
                    };
                    let next = cur + delta.get();
                    if !next.is_finite() {
                        return Err(ModelError::InvalidArgument(
                            "HINCRBYFLOAT produced NaN or Inf".into(),
                        ));
                    }
                    map.insert(field.to_vec(), format_valkey_f64(next));
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut map = BTreeMap::new();
                    map.insert(field.to_vec(), format_valkey_f64(delta.get()));
                    state.set_value(db, key.to_vec(), KvValue::Hash(map), None);
                }
            }
            Ok(vec![key.to_vec()])
        }
        _ => Err(ModelError::UnknownCommand(cmd_upper.into())),
    }
}

fn check_hget_field(
    cmd: &str,
    entry: Option<&KvEntry>,
    field: &[u8],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    if reply.is_nil() {
        if is_plausibly_expired(entry, wall_range_ms) {
            return ReplyMatch::Match;
        }
        return match &entry.unwrap().value {
            KvValue::Hash(map) if !map.contains_key(field) => ReplyMatch::Match,
            KvValue::Hash(_) => {
                ReplyMatch::Mismatch(format!("{cmd}: got Nil, but field exists on alive hash"))
            }
            other => ReplyMatch::Mismatch(format!(
                "{cmd}: got Nil for non-hash type {}",
                other.type_name()
            )),
        };
    }
    let Some(bulk) = reply.as_bulk() else {
        return ReplyMatch::Mismatch(format!("{cmd}: expected Bulk or Nil, got {reply:?}"));
    };
    if !is_plausibly_alive(entry, wall_range_ms) {
        return ReplyMatch::Mismatch(format!("{cmd}: got Bulk for absent/expired key"));
    }
    match &entry.unwrap().value {
        KvValue::Hash(map) => match map.get(field) {
            Some(exp) if exp.as_slice() == bulk.as_bytes() => ReplyMatch::Match,
            Some(exp) => ReplyMatch::Mismatch(format!(
                "{cmd}: field value mismatch (got {:?}, expected {:?})",
                bulk,
                ByteStr::new(exp.clone())
            )),
            None => ReplyMatch::Mismatch(format!("{cmd}: got Bulk for missing hash field")),
        },
        other => ReplyMatch::Mismatch(format!(
            "{cmd}: got Bulk for non-hash type {}",
            other.type_name()
        )),
    }
}

/// Validates a read-only Hash command reply against `state`.
pub fn check_read_reply(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Some(key) = args.first().map(ByteStr::as_bytes) else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: missing key"));
    };
    let entry = state.get(db, key);

    match cmd_upper {
        "HGET" => {
            if args.len() != 2 {
                return ReplyMatch::Mismatch("HGET invalid arity".into());
            }
            check_hget_field("HGET", entry, args[1].as_bytes(), reply, wall_range_ms)
        }
        "HMGET" => {
            if args.len() < 2 {
                return ReplyMatch::Mismatch("HMGET invalid arity".into());
            }
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("HMGET: expected Array, got {reply:?}"));
            };
            if elements.len() != args.len() - 1 {
                return ReplyMatch::Mismatch(format!(
                    "HMGET: len {} != fields {}",
                    elements.len(),
                    args.len() - 1
                ));
            }
            if elements.iter().all(RespValue::is_nil) && is_plausibly_expired(entry, wall_range_ms)
            {
                return ReplyMatch::Match;
            }
            for (i, (field, elem)) in args[1..].iter().zip(elements.iter()).enumerate() {
                if let ReplyMatch::Mismatch(m) =
                    check_hget_field("HMGET", entry, field.as_bytes(), elem, wall_range_ms)
                {
                    return ReplyMatch::Mismatch(format!("HMGET[{i}]: {m}"));
                }
            }
            ReplyMatch::Match
        }
        "HLEN" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("HLEN: expected Int, got {reply:?}"));
            };
            if got == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!("HLEN: got {got} for absent/expired key"));
            }
            match &entry.unwrap().value {
                KvValue::Hash(map) if map.len() as i64 == got => ReplyMatch::Match,
                KvValue::Hash(map) => {
                    ReplyMatch::Mismatch(format!("HLEN: got {got}, expected {}", map.len()))
                }
                other => ReplyMatch::Mismatch(format!("HLEN: non-hash type {}", other.type_name())),
            }
        }
        "HEXISTS" => {
            if args.len() != 2 {
                return ReplyMatch::Mismatch("HEXISTS invalid arity".into());
            }
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("HEXISTS: expected Int, got {reply:?}"));
            };
            if got == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!("HEXISTS: got {got} for absent/expired key"));
            }
            match &entry.unwrap().value {
                KvValue::Hash(map) => {
                    let expected = i64::from(map.contains_key(args[1].as_bytes()));
                    if got == expected {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch(format!("HEXISTS: got {got}, expected {expected}"))
                    }
                }
                other => {
                    ReplyMatch::Mismatch(format!("HEXISTS: non-hash type {}", other.type_name()))
                }
            }
        }
        "HSTRLEN" => {
            if args.len() != 2 {
                return ReplyMatch::Mismatch("HSTRLEN invalid arity".into());
            }
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("HSTRLEN: expected Int, got {reply:?}"));
            };
            if got == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!("HSTRLEN: got {got} for absent/expired key"));
            }
            match &entry.unwrap().value {
                KvValue::Hash(map) => {
                    let expected = map.get(args[1].as_bytes()).map_or(0, Vec::len) as i64;
                    if got == expected {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch(format!("HSTRLEN: got {got}, expected {expected}"))
                    }
                }
                other => {
                    ReplyMatch::Mismatch(format!("HSTRLEN: non-hash type {}", other.type_name()))
                }
            }
        }
        "HKEYS" => {
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("HKEYS: expected Array, got {reply:?}"));
            };
            if elements.is_empty() && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch("HKEYS: non-empty for absent/expired key".into());
            }
            match &entry.unwrap().value {
                KvValue::Hash(map) => {
                    let mut got = BTreeSet::new();
                    for elem in elements {
                        let Some(b) = elem.as_bulk() else {
                            return ReplyMatch::Mismatch("HKEYS: non-bulk element".into());
                        };
                        if !got.insert(b.as_bytes().to_vec()) {
                            return ReplyMatch::Mismatch("HKEYS: duplicate field in reply".into());
                        }
                    }
                    let expected: BTreeSet<Vec<u8>> = map.keys().cloned().collect();
                    if got == expected {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch(format!(
                            "HKEYS: field set mismatch (got {} fields, expected {})",
                            got.len(),
                            expected.len()
                        ))
                    }
                }
                other => {
                    ReplyMatch::Mismatch(format!("HKEYS: non-hash type {}", other.type_name()))
                }
            }
        }
        "HVALS" => {
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("HVALS: expected Array, got {reply:?}"));
            };
            if elements.is_empty() && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch("HVALS: non-empty for absent/expired key".into());
            }
            match &entry.unwrap().value {
                KvValue::Hash(map) => {
                    let mut got = Vec::with_capacity(elements.len());
                    for elem in elements {
                        let Some(b) = elem.as_bulk() else {
                            return ReplyMatch::Mismatch("HVALS: non-bulk element".into());
                        };
                        got.push(b.as_bytes().to_vec());
                    }
                    got.sort();
                    let mut expected: Vec<Vec<u8>> = map.values().cloned().collect();
                    expected.sort();
                    if got == expected {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch("HVALS: value multiset mismatch".into())
                    }
                }
                other => {
                    ReplyMatch::Mismatch(format!("HVALS: non-hash type {}", other.type_name()))
                }
            }
        }
        "HGETALL" => {
            let mut got_map = BTreeMap::new();
            match reply {
                RespValue::Array { elements } => {
                    if !elements.len().is_multiple_of(2) {
                        return ReplyMatch::Mismatch("HGETALL: odd array length".into());
                    }
                    for pair in elements.chunks_exact(2) {
                        let (Some(f), Some(v)) = (pair[0].as_bulk(), pair[1].as_bulk()) else {
                            return ReplyMatch::Mismatch(
                                "HGETALL: non-bulk field/value pair".into(),
                            );
                        };
                        if got_map
                            .insert(f.as_bytes().to_vec(), v.as_bytes().to_vec())
                            .is_some()
                        {
                            return ReplyMatch::Mismatch(
                                "HGETALL: duplicate field in reply".into(),
                            );
                        }
                    }
                }
                RespValue::Map { entries } => {
                    for [fk, fv] in entries {
                        let (Some(f), Some(v)) = (fk.as_bulk(), fv.as_bulk()) else {
                            return ReplyMatch::Mismatch("HGETALL: non-bulk map entry".into());
                        };
                        if got_map
                            .insert(f.as_bytes().to_vec(), v.as_bytes().to_vec())
                            .is_some()
                        {
                            return ReplyMatch::Mismatch(
                                "HGETALL: duplicate field in map reply".into(),
                            );
                        }
                    }
                }
                _ => {
                    return ReplyMatch::Mismatch(format!(
                        "HGETALL: expected Array or Map, got {reply:?}"
                    ));
                }
            }

            if got_map.is_empty() && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch("HGETALL: non-empty for absent/expired key".into());
            }
            match &entry.unwrap().value {
                KvValue::Hash(expected) if *expected == got_map => ReplyMatch::Match,
                KvValue::Hash(expected) => ReplyMatch::Mismatch(format!(
                    "HGETALL: map mismatch (got {} fields, expected {})",
                    got_map.len(),
                    expected.len()
                )),
                other => {
                    ReplyMatch::Mismatch(format!("HGETALL: non-hash type {}", other.type_name()))
                }
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported hash read command {cmd_upper}")),
    }
}

/// Validates a mutated Hash command reply against `prev_state -> next_state`.
pub fn check_write_reply(
    prev_state: &KvState,
    next_state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Some(key) = args.first().map(ByteStr::as_bytes) else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: missing key"));
    };
    let prev_entry = prev_state.get(db, key);
    let prev_map = match prev_entry {
        Some(KvEntry {
            value: KvValue::Hash(m),
            ..
        }) => Some(m),
        _ => None,
    };

    match cmd_upper {
        "HSET" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("HSET: expected Int, got {reply:?}"));
            };
            if args.len() < 3 || !(args.len() - 1).is_multiple_of(2) {
                return ReplyMatch::Mismatch("HSET: invalid arity".into());
            }
            let distinct_fields: BTreeSet<&[u8]> =
                args[1..].chunks_exact(2).map(|p| p[0].as_bytes()).collect();
            let added_if_alive = match prev_map {
                Some(m) => distinct_fields
                    .iter()
                    .filter(|&&f| !m.contains_key(f))
                    .count() as i64,
                None => distinct_fields.len() as i64,
            };
            let added_if_expired = distinct_fields.len() as i64;
            if (is_plausibly_alive(prev_entry, wall_range_ms) && got == added_if_alive)
                || (is_plausibly_expired(prev_entry, wall_range_ms) && got == added_if_expired)
            {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("HSET: got added={got}, expected {added_if_alive}"))
            }
        }
        "HMSET" => {
            if resp_is_ok(reply) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("HMSET: expected +OK, got {reply:?}"))
            }
        }
        "HSETNX" => {
            if reply.as_int() == Some(1) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("HSETNX: expected Int(1), got {reply:?}"))
            }
        }
        "HDEL" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("HDEL: expected Int, got {reply:?}"));
            };
            let distinct_fields: BTreeSet<&[u8]> =
                args[1..].iter().map(ByteStr::as_bytes).collect();
            let deleted = match prev_map {
                Some(m) => distinct_fields
                    .iter()
                    .filter(|&&f| m.contains_key(f))
                    .count() as i64,
                None => 0,
            };
            if got == deleted {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("HDEL: got {got}, expected {deleted}"))
            }
        }
        "HINCRBY" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("HINCRBY: expected Int, got {reply:?}"));
            };
            let Some(field) = args.get(1).map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("HINCRBY: missing field".into());
            };
            match next_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::Hash(m),
                    ..
                }) if m.get(field).and_then(|v| parse_valkey_i64(v)) == Some(got) => {
                    ReplyMatch::Match
                }
                other => ReplyMatch::Mismatch(format!("HINCRBY: got {got}, next state {other:?}")),
            }
        }
        "HINCRBYFLOAT" => {
            let Some(got) = resp_as_ordered_f64(reply) else {
                return ReplyMatch::Mismatch(format!(
                    "HINCRBYFLOAT: expected float, got {reply:?}"
                ));
            };
            let Some(field) = args.get(1).map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("HINCRBYFLOAT: missing field".into());
            };
            match next_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::Hash(m),
                    ..
                }) => match m.get(field).and_then(|v| OrderedF64::parse_valkey(v)) {
                    Some(exp) if floats_approx_eq(got.get(), exp.get()) => ReplyMatch::Match,
                    exp => ReplyMatch::Mismatch(format!(
                        "HINCRBYFLOAT: got {}, expected {exp:?}",
                        got.get()
                    )),
                },
                other => ReplyMatch::Mismatch(format!("HINCRBYFLOAT: next state {other:?}")),
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported hash write command {cmd_upper}")),
    }
}

/// Checks whether a non-mutating Hash write reply is valid at `state`.
pub fn is_valid_noop(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    let Some(key) = args.first().map(ByteStr::as_bytes) else {
        return false;
    };
    let entry = state.get(db, key);
    match cmd_upper {
        "HSETNX" => {
            if args.len() != 3 || reply.as_int() != Some(0) {
                return false;
            }
            is_plausibly_alive(entry, wall_range_ms)
                && matches!(
                    entry.unwrap().value,
                    KvValue::Hash(ref m) if m.contains_key(args[1].as_bytes())
                )
        }
        "HDEL" => {
            if args.len() < 2 || reply.as_int() != Some(0) {
                return false;
            }
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            matches!(
                entry,
                Some(KvEntry {
                    value: KvValue::Hash(m),
                    ..
                }) if args[1..].iter().all(|f| !m.contains_key(f.as_bytes()))
            )
        }
        "HSET" => {
            // HSET updating an existing field to its identical value can return 0.
            if args.len() < 3 || !(args.len() - 1).is_multiple_of(2) || reply.as_int() != Some(0) {
                return false;
            }
            is_plausibly_alive(entry, wall_range_ms)
                && matches!(
                    entry.unwrap().value,
                    KvValue::Hash(ref m)
                        if args[1..]
                            .chunks_exact(2)
                            .all(|p| m.get(p[0].as_bytes()).is_some_and(|v| v.as_slice() == p[1].as_bytes()))
                )
        }
        _ => false,
    }
}

/// Checks whether `-ERR` on a Hash command is state-valid or argument-valid.
pub fn is_valid_err(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    match cmd_upper {
        "HINCRBY" => {
            if args.len() != 3 {
                return true;
            }
            let Some(delta) = parse_valkey_i64(args[2].as_bytes()) else {
                return true;
            };
            let entry = state.get(db, args[0].as_bytes());
            if !is_plausibly_alive(entry, wall_range_ms) {
                return false;
            }
            match &entry.unwrap().value {
                KvValue::Hash(m) => match m.get(args[1].as_bytes()) {
                    None => false,
                    Some(v) => match parse_valkey_i64(v) {
                        None => true,
                        Some(cur) => cur.checked_add(delta).is_none(),
                    },
                },
                _ => false,
            }
        }
        "HINCRBYFLOAT" => {
            if args.len() != 3 {
                return true;
            }
            let Some(delta) =
                OrderedF64::parse_valkey(args[2].as_bytes()).filter(|d| d.get().is_finite())
            else {
                return true;
            };
            let entry = state.get(db, args[0].as_bytes());
            if !is_plausibly_alive(entry, wall_range_ms) {
                return false;
            }
            match &entry.unwrap().value {
                KvValue::Hash(m) => match m.get(args[1].as_bytes()) {
                    None => false,
                    Some(v) => match OrderedF64::parse_valkey(v) {
                        None => true,
                        Some(cur) => {
                            !cur.get().is_finite() || !(cur.get() + delta.get()).is_finite()
                        }
                    },
                },
                _ => false,
            }
        }
        _ => false,
    }
}
