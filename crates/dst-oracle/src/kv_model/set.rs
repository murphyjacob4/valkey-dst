// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Set command family model (`SADD`, `SREM`, `SISMEMBER`, `SMISMEMBER`, `SCARD`, `SMEMBERS`,
//! `SUNION`/`SINTER`/`SDIFF`, `SUNIONSTORE`/`SINTERSTORE`/`SDIFFSTORE`, `SMOVE`, `SPOP`,
//! `SRANDMEMBER`, `SINTERCARD`, `SSCAN`).

use super::expiry::{is_plausibly_alive, is_plausibly_expired};
use super::{
    glob_match, has_invalid_scan_args, is_valid_scan_cursor, parse_valkey_i64, DbId, KvEntry,
    KvState, KvValue, ModelError, ReplyMatch,
};
use dst_schema::{ByteStr, RespValue};
use std::collections::BTreeSet;

fn collect_set_algebra(
    state: &KvState,
    db: DbId,
    op: &str,
    src_keys: &[ByteStr],
    wall_range_ms: Option<(i64, i64)>,
) -> Result<BTreeSet<Vec<u8>>, ModelError> {
    let mut sets: Vec<BTreeSet<Vec<u8>>> = Vec::with_capacity(src_keys.len());
    for k in src_keys {
        let entry = state.get(db, k.as_bytes());
        let alive = match wall_range_ms {
            Some(wr) => is_plausibly_alive(entry, wr),
            None => entry.is_some(),
        };
        if !alive {
            sets.push(BTreeSet::new());
            continue;
        }
        match &entry.unwrap().value {
            KvValue::Set(s) => sets.push(s.clone()),
            _ => return Err(ModelError::WrongType),
        }
    }
    if sets.is_empty() {
        return Ok(BTreeSet::new());
    }
    match op {
        "UNION" => {
            let mut out = BTreeSet::new();
            for s in sets {
                out.extend(s);
            }
            Ok(out)
        }
        "INTER" => {
            let mut iter = sets.into_iter();
            let mut out = iter.next().unwrap_or_default();
            for s in iter {
                out.retain(|m| s.contains(m));
                if out.is_empty() {
                    break;
                }
            }
            Ok(out)
        }
        "DIFF" => {
            let mut iter = sets.into_iter();
            let mut out = iter.next().unwrap_or_default();
            for s in iter {
                for m in &s {
                    out.remove(m);
                }
                if out.is_empty() {
                    break;
                }
            }
            Ok(out)
        }
        _ => Err(ModelError::UnknownCommand(op.into())),
    }
}

fn reply_as_set_elements(reply: &RespValue) -> Option<&[RespValue]> {
    match reply {
        RespValue::Array { elements } | RespValue::Set { elements } => Some(elements.as_slice()),
        _ => None,
    }
}

fn parse_unique_bulk_set(elements: &[RespValue]) -> Result<BTreeSet<Vec<u8>>, String> {
    let mut out = BTreeSet::new();
    for elem in elements {
        let Some(b) = elem.as_bulk() else {
            return Err(format!("expected Bulk set member, got {elem:?}"));
        };
        if !out.insert(b.as_bytes().to_vec()) {
            return Err("duplicate set member in reply".into());
        }
    }
    Ok(out)
}

/// Applies a propagated Set command to `state`, returning touched keys.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
) -> Result<Vec<Vec<u8>>, ModelError> {
    match cmd_upper {
        "SADD" => {
            if args.len() < 2 {
                return Err(ModelError::InvalidArity("SADD".into()));
            }
            let key = args[0].as_bytes();
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::Set(set),
                    ..
                }) => {
                    for m in &args[1..] {
                        set.insert(m.as_bytes().to_vec());
                    }
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut set = BTreeSet::new();
                    for m in &args[1..] {
                        set.insert(m.as_bytes().to_vec());
                    }
                    state.set_value(db, key.to_vec(), KvValue::Set(set), None);
                }
            }
            Ok(vec![key.to_vec()])
        }
        "SREM" => {
            if args.len() < 2 {
                return Err(ModelError::InvalidArity("SREM".into()));
            }
            let key = args[0].as_bytes();
            let should_delete = match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                None => false,
                Some(KvEntry {
                    value: KvValue::Set(set),
                    ..
                }) => {
                    for m in &args[1..] {
                        set.remove(m.as_bytes());
                    }
                    set.is_empty()
                }
                Some(_) => return Err(ModelError::WrongType),
            };
            if should_delete {
                state.remove_entry(db, key);
            }
            Ok(vec![key.to_vec()])
        }
        "SMOVE" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity("SMOVE".into()));
            }
            let src = args[0].as_bytes();
            let dst = args[1].as_bytes();
            let member = args[2].as_bytes();

            if let Some(e) = state.get(db, src) {
                if !matches!(e.value, KvValue::Set(_)) {
                    return Err(ModelError::WrongType);
                }
            } else {
                return Ok(vec![src.to_vec(), dst.to_vec()]);
            }
            if let Some(e) = state.get(db, dst) {
                if !matches!(e.value, KvValue::Set(_)) {
                    return Err(ModelError::WrongType);
                }
            }

            if src == dst {
                return Ok(vec![src.to_vec()]);
            }

            let (removed, delete_src) = match state.db_mut(db).and_then(|t| t.get_mut(src)) {
                Some(KvEntry {
                    value: KvValue::Set(set),
                    ..
                }) => (set.remove(member), set.is_empty()),
                _ => (false, false),
            };
            if delete_src {
                state.remove_entry(db, src);
            }
            if removed {
                match state.db_mut(db).and_then(|t| t.get_mut(dst)) {
                    Some(KvEntry {
                        value: KvValue::Set(set),
                        ..
                    }) => {
                        set.insert(member.to_vec());
                    }
                    None => {
                        let mut set = BTreeSet::new();
                        set.insert(member.to_vec());
                        state.set_value(db, dst.to_vec(), KvValue::Set(set), None);
                    }
                    Some(_) => return Err(ModelError::WrongType),
                }
            }
            Ok(vec![src.to_vec(), dst.to_vec()])
        }
        "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" => {
            if args.len() < 2 {
                return Err(ModelError::InvalidArity(cmd_upper.into()));
            }
            let dst = args[0].as_bytes().to_vec();
            let op = match cmd_upper {
                "SUNIONSTORE" => "UNION",
                "SINTERSTORE" => "INTER",
                "SDIFFSTORE" => "DIFF",
                _ => unreachable!(),
            };
            let result = collect_set_algebra(state, db, op, &args[1..], None)?;
            if result.is_empty() {
                state.remove_entry(db, &dst);
            } else {
                state.set_value(db, dst.clone(), KvValue::Set(result), None);
            }
            let mut touched = vec![dst];
            for k in &args[1..] {
                touched.push(k.as_bytes().to_vec());
            }
            Ok(touched)
        }
        _ => Err(ModelError::UnknownCommand(cmd_upper.into())),
    }
}

/// Validates a read-only Set command reply against `state`.
pub fn check_read_reply(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    match cmd_upper {
        "SCARD" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("SCARD missing key".into());
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("SCARD: expected Int, got {reply:?}"));
            };
            let entry = state.get(db, key);
            if got == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!("SCARD: got {got} for absent/expired key"));
            }
            match &entry.unwrap().value {
                KvValue::Set(s) if s.len() as i64 == got => ReplyMatch::Match,
                KvValue::Set(s) => {
                    ReplyMatch::Mismatch(format!("SCARD: got {got}, expected {}", s.len()))
                }
                other => ReplyMatch::Mismatch(format!("SCARD: non-set type {}", other.type_name())),
            }
        }
        "SISMEMBER" => {
            if args.len() != 2 {
                return ReplyMatch::Mismatch("SISMEMBER invalid arity".into());
            }
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("SISMEMBER: expected Int, got {reply:?}"));
            };
            let entry = state.get(db, args[0].as_bytes());
            if got == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!(
                    "SISMEMBER: got {got} for absent/expired key"
                ));
            }
            match &entry.unwrap().value {
                KvValue::Set(s) => {
                    let expected = i64::from(s.contains(args[1].as_bytes()));
                    if got == expected {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch(format!("SISMEMBER: got {got}, expected {expected}"))
                    }
                }
                other => {
                    ReplyMatch::Mismatch(format!("SISMEMBER: non-set type {}", other.type_name()))
                }
            }
        }
        "SMISMEMBER" => {
            if args.len() < 2 {
                return ReplyMatch::Mismatch("SMISMEMBER invalid arity".into());
            }
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("SMISMEMBER: expected Array, got {reply:?}"));
            };
            if elements.len() != args.len() - 1 {
                return ReplyMatch::Mismatch("SMISMEMBER: reply length mismatch".into());
            }
            let entry = state.get(db, args[0].as_bytes());
            if elements.iter().all(|e| e.as_int() == Some(0))
                && is_plausibly_expired(entry, wall_range_ms)
            {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(
                    "SMISMEMBER: non-zero entry for absent/expired key".into(),
                );
            }
            match &entry.unwrap().value {
                KvValue::Set(s) => {
                    for (i, (m, elem)) in args[1..].iter().zip(elements.iter()).enumerate() {
                        let expected = i64::from(s.contains(m.as_bytes()));
                        if elem.as_int() != Some(expected) {
                            return ReplyMatch::Mismatch(format!(
                                "SMISMEMBER[{i}]: got {elem:?}, expected {expected}"
                            ));
                        }
                    }
                    ReplyMatch::Match
                }
                other => {
                    ReplyMatch::Mismatch(format!("SMISMEMBER: non-set type {}", other.type_name()))
                }
            }
        }
        "SMEMBERS" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("SMEMBERS missing key".into());
            };
            let Some(elements) = reply_as_set_elements(reply) else {
                return ReplyMatch::Mismatch(format!(
                    "SMEMBERS: expected Array/Set, got {reply:?}"
                ));
            };
            let got = match parse_unique_bulk_set(elements) {
                Ok(s) => s,
                Err(e) => return ReplyMatch::Mismatch(format!("SMEMBERS: {e}")),
            };
            let entry = state.get(db, key);
            if got.is_empty() && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch("SMEMBERS: non-empty for absent/expired key".into());
            }
            match &entry.unwrap().value {
                KvValue::Set(expected) if *expected == got => ReplyMatch::Match,
                KvValue::Set(expected) => ReplyMatch::Mismatch(format!(
                    "SMEMBERS: set mismatch (got {}, expected {})",
                    got.len(),
                    expected.len()
                )),
                other => {
                    ReplyMatch::Mismatch(format!("SMEMBERS: non-set type {}", other.type_name()))
                }
            }
        }
        "SUNION" | "SINTER" | "SDIFF" => {
            let Some(elements) = reply_as_set_elements(reply) else {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: expected Array/Set, got {reply:?}"
                ));
            };
            let got = match parse_unique_bulk_set(elements) {
                Ok(s) => s,
                Err(e) => return ReplyMatch::Mismatch(format!("{cmd_upper}: {e}")),
            };
            let op = &cmd_upper[1..];
            // Check exact match when all sources have unambiguous aliveness, or allow
            // boundary-expired sources to contribute empty.
            match collect_set_algebra(state, db, op, args, Some(wall_range_ms)) {
                Ok(expected) if expected == got => ReplyMatch::Match,
                Ok(_) => {
                    // Check if any source is in the expiry boundary; if not, definite mismatch.
                    let any_ambiguous = args.iter().any(|k| {
                        let e = state.get(db, k.as_bytes());
                        is_plausibly_alive(e, wall_range_ms)
                            && is_plausibly_expired(e, wall_range_ms)
                    });
                    if any_ambiguous {
                        // Also accept the definitely-alive-only algebra evaluation.
                        let mut def_sets: Vec<BTreeSet<Vec<u8>>> = Vec::new();
                        for k in args {
                            let e = state.get(db, k.as_bytes());
                            if let Some(entry) = e {
                                if !is_plausibly_expired(Some(entry), wall_range_ms) {
                                    if let KvValue::Set(s) = &entry.value {
                                        def_sets.push(s.clone());
                                        continue;
                                    }
                                }
                            }
                            def_sets.push(BTreeSet::new());
                        }
                        let alt = eval_set_op(op, def_sets);
                        if alt == got {
                            return ReplyMatch::Match;
                        }
                    }
                    ReplyMatch::Mismatch(format!("{cmd_upper}: result set mismatch"))
                }
                Err(e) => ReplyMatch::Mismatch(format!("{cmd_upper}: {e}")),
            }
        }
        "SINTERCARD" => {
            let Some(numkeys) = args
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|n| usize::try_from(n).ok())
            else {
                return ReplyMatch::Mismatch("SINTERCARD invalid numkeys".into());
            };
            if args.len() < 1 + numkeys {
                return ReplyMatch::Mismatch("SINTERCARD invalid arity".into());
            }
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("SINTERCARD: expected Int, got {reply:?}"));
            };
            let mut limit: usize = 0;
            if args.len() > 1 + numkeys
                && args
                    .get(1 + numkeys)
                    .and_then(ByteStr::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("LIMIT"))
            {
                if let Some(l) = args
                    .get(2 + numkeys)
                    .and_then(|a| parse_valkey_i64(a.as_bytes()))
                    .and_then(|v| usize::try_from(v).ok())
                {
                    limit = l;
                }
            }
            match collect_set_algebra(
                state,
                db,
                "INTER",
                &args[1..1 + numkeys],
                Some(wall_range_ms),
            ) {
                Ok(inter) => {
                    let expected = if limit > 0 {
                        inter.len().min(limit)
                    } else {
                        inter.len()
                    } as i64;
                    if got == expected {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch(format!("SINTERCARD: got {got}, expected {expected}"))
                    }
                }
                Err(e) => ReplyMatch::Mismatch(format!("SINTERCARD: {e}")),
            }
        }
        "SRANDMEMBER" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("SRANDMEMBER missing key".into());
            };
            let entry = state.get(db, key);
            if args.len() == 1 {
                if reply.is_nil() {
                    return if is_plausibly_expired(entry, wall_range_ms) {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch("SRANDMEMBER: got Nil for alive set".into())
                    };
                }
                let Some(b) = reply.as_bulk() else {
                    return ReplyMatch::Mismatch(format!(
                        "SRANDMEMBER: expected Bulk/Nil, got {reply:?}"
                    ));
                };
                if !is_plausibly_alive(entry, wall_range_ms) {
                    return ReplyMatch::Mismatch(
                        "SRANDMEMBER: got Bulk for absent/expired key".into(),
                    );
                }
                return match &entry.unwrap().value {
                    KvValue::Set(s) if s.contains(b.as_bytes()) => ReplyMatch::Match,
                    KvValue::Set(_) => {
                        ReplyMatch::Mismatch("SRANDMEMBER: returned member not in set".into())
                    }
                    other => ReplyMatch::Mismatch(format!(
                        "SRANDMEMBER: non-set type {}",
                        other.type_name()
                    )),
                };
            }
            let Some(count) = args.get(1).and_then(|a| parse_valkey_i64(a.as_bytes())) else {
                return ReplyMatch::Mismatch("SRANDMEMBER invalid count".into());
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!(
                    "SRANDMEMBER count: expected Array, got {reply:?}"
                ));
            };
            if elements.is_empty() && (count == 0 || is_plausibly_expired(entry, wall_range_ms)) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(
                    "SRANDMEMBER: non-empty array for absent/expired key".into(),
                );
            }
            match &entry.unwrap().value {
                KvValue::Set(s) => {
                    if count > 0 {
                        let expected_len = (count as usize).min(s.len());
                        match parse_unique_bulk_set(elements) {
                            Ok(got) if got.len() == expected_len && got.is_subset(s) => {
                                ReplyMatch::Match
                            }
                            Ok(_) => ReplyMatch::Mismatch(
                                "SRANDMEMBER: returned members not a valid distinct subset".into(),
                            ),
                            Err(e) => ReplyMatch::Mismatch(format!("SRANDMEMBER: {e}")),
                        }
                    } else {
                        let expected_len = count.unsigned_abs() as usize;
                        if elements.len() != expected_len {
                            return ReplyMatch::Mismatch(format!(
                                "SRANDMEMBER: len {} != expected {expected_len}",
                                elements.len()
                            ));
                        }
                        if elements
                            .iter()
                            .all(|e| e.as_bulk().is_some_and(|b| s.contains(b.as_bytes())))
                        {
                            ReplyMatch::Match
                        } else {
                            ReplyMatch::Mismatch("SRANDMEMBER: returned element not in set".into())
                        }
                    }
                }
                other => {
                    ReplyMatch::Mismatch(format!("SRANDMEMBER: non-set type {}", other.type_name()))
                }
            }
        }
        "SSCAN" => {
            if args.len() < 2 || !is_valid_scan_cursor(args[1].as_bytes()) {
                return ReplyMatch::Mismatch("SSCAN: invalid arity or cursor".into());
            }
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!(
                    "SSCAN: expected 2-element Array, got {reply:?}"
                ));
            };
            if elements.len() != 2 {
                return ReplyMatch::Mismatch("SSCAN: malformed cursor/items pair".into());
            }
            let Some(next_cursor) = elements[0].as_bulk() else {
                return ReplyMatch::Mismatch("SSCAN: cursor is not Bulk".into());
            };
            if !is_valid_scan_cursor(next_cursor.as_bytes()) {
                return ReplyMatch::Mismatch(format!(
                    "SSCAN: invalid next_cursor {:?}",
                    next_cursor
                ));
            }
            let RespValue::Array { elements: items } = &elements[1] else {
                return ReplyMatch::Mismatch("SSCAN: items payload is not Array".into());
            };

            let mut match_pat: Option<&[u8]> = None;
            let mut i = 2;
            while i < args.len() {
                if let Some(tok) = args[i].as_str() {
                    if tok.eq_ignore_ascii_case("MATCH") {
                        match_pat = args.get(i + 1).map(ByteStr::as_bytes);
                        i += 2;
                        continue;
                    } else if tok.eq_ignore_ascii_case("COUNT") {
                        i += 2;
                        continue;
                    }
                }
                i += 1;
            }

            let entry = state.get(db, args[0].as_bytes());
            if items.is_empty() {
                if !is_plausibly_alive(entry, wall_range_ms) {
                    return if next_cursor.as_bytes() == b"0" {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch(format!(
                            "SSCAN: non-zero next_cursor {:?} for absent/expired key",
                            next_cursor
                        ))
                    };
                }
                return if is_plausibly_expired(entry, wall_range_ms)
                    || entry.is_some_and(|e| matches!(e.value, KvValue::Set(_)))
                {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch("SSCAN: empty reply for non-set key".into())
                };
            }

            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(
                    "SSCAN: non-empty reply for absent/expired key".into(),
                );
            }
            let KvValue::Set(set) = &entry.unwrap().value else {
                return ReplyMatch::Mismatch(format!(
                    "SSCAN: non-set type {}",
                    entry.unwrap().value.type_name()
                ));
            };
            for elem in items {
                let Some(m) = elem.as_bulk() else {
                    return ReplyMatch::Mismatch("SSCAN: non-bulk member".into());
                };
                if let Some(pat) = match_pat {
                    if !glob_match(pat, m.as_bytes()) {
                        return ReplyMatch::Mismatch(
                            "SSCAN: member does not match MATCH pattern".into(),
                        );
                    }
                }
                if !set.contains(m.as_bytes()) {
                    return ReplyMatch::Mismatch("SSCAN: returned absent member".into());
                }
            }
            ReplyMatch::Match
        }
        _ => ReplyMatch::Mismatch(format!("unsupported set read command {cmd_upper}")),
    }
}

fn eval_set_op(op: &str, sets: Vec<BTreeSet<Vec<u8>>>) -> BTreeSet<Vec<u8>> {
    match op {
        "UNION" => {
            let mut out = BTreeSet::new();
            for s in sets {
                out.extend(s);
            }
            out
        }
        "INTER" => {
            let mut iter = sets.into_iter();
            let mut out = iter.next().unwrap_or_default();
            for s in iter {
                out.retain(|m| s.contains(m));
            }
            out
        }
        "DIFF" => {
            let mut iter = sets.into_iter();
            let mut out = iter.next().unwrap_or_default();
            for s in iter {
                for m in &s {
                    out.remove(m);
                }
            }
            out
        }
        _ => BTreeSet::new(),
    }
}

/// Validates a mutated Set command reply against `prev_state -> next_state`.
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
    let prev_set = match prev_state.get(db, key) {
        Some(KvEntry {
            value: KvValue::Set(s),
            ..
        }) => Some(s),
        _ => None,
    };
    let next_set = match next_state.get(db, key) {
        Some(KvEntry {
            value: KvValue::Set(s),
            ..
        }) => Some(s),
        _ => None,
    };

    match cmd_upper {
        "SADD" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("SADD: expected Int, got {reply:?}"));
            };
            let prev_len = prev_set.map_or(0, BTreeSet::len);
            let next_len = next_set.map_or(0, BTreeSet::len);
            let added_alive = next_len.saturating_sub(prev_len) as i64;
            let added_expired = next_len as i64;
            let prev_entry = prev_state.get(db, key);
            if (is_plausibly_alive(prev_entry, wall_range_ms) && got == added_alive)
                || (is_plausibly_expired(prev_entry, wall_range_ms) && got == added_expired)
            {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("SADD: got {got}, expected {added_alive}"))
            }
        }
        "SREM" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("SREM: expected Int, got {reply:?}"));
            };
            let prev_len = prev_set.map_or(0, BTreeSet::len);
            let next_len = next_set.map_or(0, BTreeSet::len);
            let removed = prev_len.saturating_sub(next_len) as i64;
            if got == removed {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("SREM: got {got}, expected {removed}"))
            }
        }
        "SMOVE" => {
            if reply.as_int() == Some(1) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("SMOVE: expected Int(1), got {reply:?}"))
            }
        }
        "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int, got {reply:?}"));
            };
            let expected = next_set.map_or(0, BTreeSet::len) as i64;
            if got == expected {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("{cmd_upper}: got {got}, expected {expected}"))
            }
        }
        "SPOP" => {
            let Some(prev) = prev_set else {
                return ReplyMatch::Mismatch("SPOP: mutated without prev set".into());
            };
            let removed: BTreeSet<Vec<u8>> = match next_set {
                Some(next) => prev.difference(next).cloned().collect(),
                None => prev.clone(),
            };
            if args.len() == 1 {
                match reply.as_bulk() {
                    Some(b) if removed.len() == 1 && removed.contains(b.as_bytes()) => {
                        ReplyMatch::Match
                    }
                    _ => ReplyMatch::Mismatch(format!(
                        "SPOP: got {reply:?}, expected single removed member"
                    )),
                }
            } else {
                let Some(elements) = reply_as_set_elements(reply) else {
                    return ReplyMatch::Mismatch(format!(
                        "SPOP count: expected Array/Set, got {reply:?}"
                    ));
                };
                match parse_unique_bulk_set(elements) {
                    Ok(got) if got == removed => ReplyMatch::Match,
                    Ok(_) => {
                        ReplyMatch::Mismatch("SPOP count: returned set != removed members".into())
                    }
                    Err(e) => ReplyMatch::Mismatch(format!("SPOP count: {e}")),
                }
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported set write command {cmd_upper}")),
    }
}

/// Checks whether a non-mutating Set write reply is valid at `state`.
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
        "SADD" => {
            if args.len() < 2 || reply.as_int() != Some(0) {
                return false;
            }
            is_plausibly_alive(entry, wall_range_ms)
                && matches!(
                    entry.unwrap().value,
                    KvValue::Set(ref s) if args[1..].iter().all(|m| s.contains(m.as_bytes()))
                )
        }
        "SREM" => {
            if args.len() < 2 || reply.as_int() != Some(0) {
                return false;
            }
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            matches!(
                entry,
                Some(KvEntry {
                    value: KvValue::Set(s),
                    ..
                }) if args[1..].iter().all(|m| !s.contains(m.as_bytes()))
            )
        }
        "SMOVE" => {
            if args.len() != 3 || reply.as_int() != Some(0) {
                return false;
            }
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            matches!(
                entry,
                Some(KvEntry {
                    value: KvValue::Set(s),
                    ..
                }) if !s.contains(args[2].as_bytes())
            )
        }
        "SPOP" => {
            if args.len() == 1 {
                return reply.is_nil() && is_plausibly_expired(entry, wall_range_ms);
            }
            if let Some(elements) = reply_as_set_elements(reply) {
                if elements.is_empty() {
                    if is_plausibly_expired(entry, wall_range_ms) {
                        return true;
                    }
                    return args.get(1).and_then(|a| parse_valkey_i64(a.as_bytes())) == Some(0);
                }
            }
            false
        }
        "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" => {
            // Storing an empty result onto an absent destination can be a 0-returning no-op.
            if args.len() < 2 || reply.as_int() != Some(0) {
                return false;
            }
            if !is_plausibly_expired(entry, wall_range_ms) {
                return false;
            }
            let op = match cmd_upper {
                "SUNIONSTORE" => "UNION",
                "SINTERSTORE" => "INTER",
                "SDIFFSTORE" => "DIFF",
                _ => return false,
            };
            collect_set_algebra(state, db, op, &args[1..], Some(wall_range_ms))
                .is_ok_and(|res| res.is_empty())
        }
        _ => false,
    }
}

/// Checks whether `-ERR` on a Set command is argument-valid.
pub fn is_valid_err(cmd_upper: &str, args: &[ByteStr]) -> bool {
    match cmd_upper {
        "SPOP" => args
            .get(1)
            .is_some_and(|a| parse_valkey_i64(a.as_bytes()).is_none_or(|c| c < 0)),
        "SRANDMEMBER" => args
            .get(1)
            .is_some_and(|a| parse_valkey_i64(a.as_bytes()).is_none()),
        "SSCAN" => has_invalid_scan_args(args, true, false, false, false),
        _ => false,
    }
}
