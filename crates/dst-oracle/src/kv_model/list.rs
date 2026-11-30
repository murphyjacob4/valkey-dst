// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! List command family model (`LPUSH`/`RPUSH`, `LPUSHX`/`RPUSHX`, `LPOP`/`RPOP`,
//! `BLPOP`/`BRPOP`, `LMOVE`/`BLMOVE`/`RPOPLPUSH`, `LLEN`, `LRANGE`, `LINDEX`, `LSET`, `LREM`,
//! `LTRIM`, `LINSERT`).

use super::expiry::{is_plausibly_alive, is_plausibly_expired};
use super::{
    parse_blocking_timeout_secs, parse_valkey_i64, resp_is_ok, DbId, KvEntry, KvState, KvValue,
    ModelError, ReplyMatch,
};
use dst_schema::{ByteStr, RespValue};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListEnd {
    Left,
    Right,
}

fn parse_list_end(arg: &ByteStr) -> Option<ListEnd> {
    let s = arg.as_str()?;
    if s.eq_ignore_ascii_case("LEFT") {
        Some(ListEnd::Left)
    } else if s.eq_ignore_ascii_case("RIGHT") {
        Some(ListEnd::Right)
    } else {
        None
    }
}

fn normalize_index(len: usize, idx: i64) -> Option<usize> {
    let len_i64 = len as i64;
    let norm = if idx < 0 { len_i64 + idx } else { idx };
    if norm < 0 || norm >= len_i64 {
        None
    } else {
        Some(norm as usize)
    }
}

fn normalize_range(len: usize, start: i64, stop: i64) -> Option<(usize, usize)> {
    if len == 0 {
        return None;
    }
    let len_i64 = len as i64;
    let mut s = if start < 0 { len_i64 + start } else { start };
    let mut e = if stop < 0 { len_i64 + stop } else { stop };
    if s < 0 {
        s = 0;
    }
    if s > e || s >= len_i64 {
        return None;
    }
    if e >= len_i64 {
        e = len_i64 - 1;
    }
    Some((s as usize, e as usize))
}

fn pop_from_list(list: &mut VecDeque<Vec<u8>>, end: ListEnd) -> Option<Vec<u8>> {
    match end {
        ListEnd::Left => list.pop_front(),
        ListEnd::Right => list.pop_back(),
    }
}

fn push_to_list(list: &mut VecDeque<Vec<u8>>, end: ListEnd, elem: Vec<u8>) {
    match end {
        ListEnd::Left => list.push_front(elem),
        ListEnd::Right => list.push_back(elem),
    }
}

fn lpop_rpop_apply(
    state: &mut KvState,
    db: DbId,
    args: &[ByteStr],
    end: ListEnd,
) -> Result<Vec<Vec<u8>>, ModelError> {
    if args.is_empty() || args.len() > 2 {
        return Err(ModelError::InvalidArity(
            if end == ListEnd::Left { "LPOP" } else { "RPOP" }.into(),
        ));
    }
    let key = args[0].as_bytes();
    let count = match args.get(1) {
        None => 1usize,
        Some(arg) => {
            let c = parse_valkey_i64(arg.as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("invalid pop count".into()))?;
            if c < 0 {
                return Err(ModelError::InvalidArgument(
                    "pop count must be non-negative".into(),
                ));
            }
            c as usize
        }
    };

    let should_delete = match state.db_mut(db).and_then(|t| t.get_mut(key)) {
        None => false,
        Some(KvEntry {
            value: KvValue::List(list),
            ..
        }) => {
            for _ in 0..count {
                if pop_from_list(list, end).is_none() {
                    break;
                }
            }
            list.is_empty()
        }
        Some(_) => return Err(ModelError::WrongType),
    };
    if should_delete {
        state.remove_entry(db, key);
    }
    Ok(vec![key.to_vec()])
}

fn lmove_apply(
    state: &mut KvState,
    db: DbId,
    src: &[u8],
    dst: &[u8],
    src_end: ListEnd,
    dst_end: ListEnd,
) -> Result<Vec<Vec<u8>>, ModelError> {
    match state.db_mut(db).and_then(|t| t.get_mut(src)) {
        None => return Ok(vec![src.to_vec(), dst.to_vec()]),
        Some(KvEntry {
            value: KvValue::List(list),
            ..
        }) => {
            if src == dst {
                if let Some(elem) = pop_from_list(list, src_end) {
                    push_to_list(list, dst_end, elem);
                }
                return Ok(vec![src.to_vec()]);
            }
        }
        Some(_) => return Err(ModelError::WrongType),
    }

    if let Some(dst_entry) = state.get(db, dst) {
        if !matches!(dst_entry.value, KvValue::List(_)) {
            return Err(ModelError::WrongType);
        }
    }

    let (elem, delete_src) = match state.db_mut(db).and_then(|t| t.get_mut(src)) {
        Some(KvEntry {
            value: KvValue::List(list),
            ..
        }) => (pop_from_list(list, src_end), list.is_empty()),
        _ => (None, false),
    };
    if delete_src {
        state.remove_entry(db, src);
    }
    if let Some(val) = elem {
        match state.db_mut(db).and_then(|t| t.get_mut(dst)) {
            Some(KvEntry {
                value: KvValue::List(list),
                ..
            }) => push_to_list(list, dst_end, val),
            None => {
                let mut list = VecDeque::new();
                push_to_list(&mut list, dst_end, val);
                state.set_value(db, dst.to_vec(), KvValue::List(list), None);
            }
            Some(_) => return Err(ModelError::WrongType),
        }
    }
    Ok(vec![src.to_vec(), dst.to_vec()])
}

/// Applies a propagated List command to `state`, returning touched keys.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
) -> Result<Vec<Vec<u8>>, ModelError> {
    match cmd_upper {
        "LPUSH" | "RPUSH" | "LPUSHX" | "RPUSHX" => {
            if args.len() < 2 {
                return Err(ModelError::InvalidArity(cmd_upper.into()));
            }
            let key = args[0].as_bytes();
            let end = if cmd_upper.starts_with('L') {
                ListEnd::Left
            } else {
                ListEnd::Right
            };
            let only_if_exists = cmd_upper.ends_with('X');

            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::List(list),
                    ..
                }) => {
                    for arg in &args[1..] {
                        push_to_list(list, end, arg.as_bytes().to_vec());
                    }
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    if !only_if_exists {
                        let mut list = VecDeque::with_capacity(args.len() - 1);
                        for arg in &args[1..] {
                            push_to_list(&mut list, end, arg.as_bytes().to_vec());
                        }
                        state.set_value(db, key.to_vec(), KvValue::List(list), None);
                    }
                }
            }
            Ok(vec![key.to_vec()])
        }
        "LPOP" => lpop_rpop_apply(state, db, args, ListEnd::Left),
        "RPOP" => lpop_rpop_apply(state, db, args, ListEnd::Right),
        "LMOVE" => {
            if args.len() != 4 {
                return Err(ModelError::InvalidArity("LMOVE".into()));
            }
            let src_end = parse_list_end(&args[2])
                .ok_or_else(|| ModelError::InvalidArgument("LMOVE invalid source end".into()))?;
            let dst_end = parse_list_end(&args[3])
                .ok_or_else(|| ModelError::InvalidArgument("LMOVE invalid dest end".into()))?;
            lmove_apply(
                state,
                db,
                args[0].as_bytes(),
                args[1].as_bytes(),
                src_end,
                dst_end,
            )
        }
        "RPOPLPUSH" => {
            if args.len() != 2 {
                return Err(ModelError::InvalidArity("RPOPLPUSH".into()));
            }
            lmove_apply(
                state,
                db,
                args[0].as_bytes(),
                args[1].as_bytes(),
                ListEnd::Right,
                ListEnd::Left,
            )
        }
        "LSET" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity("LSET".into()));
            }
            let key = args[0].as_bytes();
            let idx = parse_valkey_i64(args[1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("LSET invalid index".into()))?;
            let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) else {
                return Err(ModelError::InvalidArgument("LSET no such key".into()));
            };
            match &mut entry.value {
                KvValue::List(list) => {
                    let norm = normalize_index(list.len(), idx).ok_or_else(|| {
                        ModelError::InvalidArgument("LSET index out of range".into())
                    })?;
                    list[norm] = args[2].as_bytes().to_vec();
                }
                _ => return Err(ModelError::WrongType),
            }
            Ok(vec![key.to_vec()])
        }
        "LREM" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity("LREM".into()));
            }
            let key = args[0].as_bytes();
            let count = parse_valkey_i64(args[1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("LREM invalid count".into()))?;
            let target = args[2].as_bytes();

            let should_delete = match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                None => false,
                Some(KvEntry {
                    value: KvValue::List(list),
                    ..
                }) => {
                    if count == 0 {
                        list.retain(|e| e.as_slice() != target);
                    } else if count > 0 {
                        let mut rem = count as u64;
                        let mut kept = VecDeque::with_capacity(list.len());
                        while let Some(elem) = list.pop_front() {
                            if rem > 0 && elem.as_slice() == target {
                                rem -= 1;
                            } else {
                                kept.push_back(elem);
                            }
                        }
                        *list = kept;
                    } else {
                        let mut rem = count.unsigned_abs();
                        let mut kept = VecDeque::with_capacity(list.len());
                        while let Some(elem) = list.pop_back() {
                            if rem > 0 && elem.as_slice() == target {
                                rem -= 1;
                            } else {
                                kept.push_front(elem);
                            }
                        }
                        *list = kept;
                    }
                    list.is_empty()
                }
                Some(_) => return Err(ModelError::WrongType),
            };
            if should_delete {
                state.remove_entry(db, key);
            }
            Ok(vec![key.to_vec()])
        }
        "LTRIM" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity("LTRIM".into()));
            }
            let key = args[0].as_bytes();
            let start = parse_valkey_i64(args[1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("LTRIM invalid start".into()))?;
            let stop = parse_valkey_i64(args[2].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("LTRIM invalid stop".into()))?;

            let should_delete = match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                None => false,
                Some(KvEntry {
                    value: KvValue::List(list),
                    ..
                }) => match normalize_range(list.len(), start, stop) {
                    None => true,
                    Some((s, e)) => {
                        let kept: VecDeque<Vec<u8>> =
                            list.iter().skip(s).take(e - s + 1).cloned().collect();
                        *list = kept;
                        list.is_empty()
                    }
                },
                Some(_) => return Err(ModelError::WrongType),
            };
            if should_delete {
                state.remove_entry(db, key);
            }
            Ok(vec![key.to_vec()])
        }
        "LINSERT" => {
            if args.len() != 4 {
                return Err(ModelError::InvalidArity("LINSERT".into()));
            }
            let key = args[0].as_bytes();
            let Some(where_str) = args[1].as_str() else {
                return Err(ModelError::InvalidArgument(
                    "LINSERT invalid direction".into(),
                ));
            };
            let before = if where_str.eq_ignore_ascii_case("BEFORE") {
                true
            } else if where_str.eq_ignore_ascii_case("AFTER") {
                false
            } else {
                return Err(ModelError::InvalidArgument(
                    "LINSERT expected BEFORE/AFTER".into(),
                ));
            };
            let pivot = args[2].as_bytes();
            let elem = args[3].as_bytes().to_vec();
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                None => {}
                Some(KvEntry {
                    value: KvValue::List(list),
                    ..
                }) => {
                    if let Some(pos) = list.iter().position(|e| e.as_slice() == pivot) {
                        let insert_pos = if before { pos } else { pos + 1 };
                        list.insert(insert_pos, elem);
                    }
                }
                Some(_) => return Err(ModelError::WrongType),
            }
            Ok(vec![key.to_vec()])
        }
        _ => Err(ModelError::UnknownCommand(cmd_upper.into())),
    }
}

/// Validates a read-only List command reply against `state`.
pub fn check_read_reply(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    match cmd_upper {
        "LLEN" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("LLEN missing key".into());
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("LLEN: expected Int, got {reply:?}"));
            };
            let entry = state.get(db, key);
            if got == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!("LLEN: got {got} for absent/expired key"));
            }
            match &entry.unwrap().value {
                KvValue::List(list) if list.len() as i64 == got => ReplyMatch::Match,
                KvValue::List(list) => {
                    ReplyMatch::Mismatch(format!("LLEN: got {got}, expected {}", list.len()))
                }
                other => ReplyMatch::Mismatch(format!(
                    "LLEN: got {got} for non-list type {}",
                    other.type_name()
                )),
            }
        }
        "LRANGE" => {
            if args.len() != 3 {
                return ReplyMatch::Mismatch("LRANGE invalid arity".into());
            }
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("LRANGE: expected Array, got {reply:?}"));
            };
            let (Some(start), Some(stop)) = (
                parse_valkey_i64(args[1].as_bytes()),
                parse_valkey_i64(args[2].as_bytes()),
            ) else {
                return ReplyMatch::Mismatch("LRANGE invalid bounds".into());
            };
            let entry = state.get(db, args[0].as_bytes());
            if elements.is_empty() && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(
                    "LRANGE: non-empty array for absent/expired key".into(),
                );
            }
            match &entry.unwrap().value {
                KvValue::List(list) => {
                    let expected: Vec<&[u8]> = match normalize_range(list.len(), start, stop) {
                        None => Vec::new(),
                        Some((s, e)) => list
                            .iter()
                            .skip(s)
                            .take(e - s + 1)
                            .map(Vec::as_slice)
                            .collect(),
                    };
                    if elements.len() != expected.len() {
                        return ReplyMatch::Mismatch(format!(
                            "LRANGE: len {} != expected {}",
                            elements.len(),
                            expected.len()
                        ));
                    }
                    for (i, (got, exp)) in elements.iter().zip(expected.iter()).enumerate() {
                        if got.as_bulk().map(ByteStr::as_bytes) != Some(*exp) {
                            return ReplyMatch::Mismatch(format!(
                                "LRANGE[{i}]: got {got:?}, expected {:?}",
                                ByteStr::new(exp.to_vec())
                            ));
                        }
                    }
                    ReplyMatch::Match
                }
                other => {
                    ReplyMatch::Mismatch(format!("LRANGE: non-list type {}", other.type_name()))
                }
            }
        }
        "LINDEX" => {
            if args.len() != 2 {
                return ReplyMatch::Mismatch("LINDEX invalid arity".into());
            }
            let Some(idx) = parse_valkey_i64(args[1].as_bytes()) else {
                return ReplyMatch::Mismatch("LINDEX invalid index".into());
            };
            let entry = state.get(db, args[0].as_bytes());
            if reply.is_nil() {
                if is_plausibly_expired(entry, wall_range_ms) {
                    return ReplyMatch::Match;
                }
                if let Some(KvEntry {
                    value: KvValue::List(list),
                    ..
                }) = entry
                {
                    if normalize_index(list.len(), idx).is_none() {
                        return ReplyMatch::Match;
                    }
                }
                return ReplyMatch::Mismatch(format!("LINDEX: got Nil for valid index {idx}"));
            }
            let Some(bulk) = reply.as_bulk() else {
                return ReplyMatch::Mismatch(format!(
                    "LINDEX: expected Bulk or Nil, got {reply:?}"
                ));
            };
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch("LINDEX: got Bulk for absent/expired key".into());
            }
            match &entry.unwrap().value {
                KvValue::List(list) => match normalize_index(list.len(), idx) {
                    Some(i) if list[i].as_slice() == bulk.as_bytes() => ReplyMatch::Match,
                    Some(i) => ReplyMatch::Mismatch(format!(
                        "LINDEX({idx}): got {:?}, expected {:?}",
                        bulk,
                        ByteStr::new(list[i].clone())
                    )),
                    None => ReplyMatch::Mismatch(format!(
                        "LINDEX({idx}): got Bulk out of bounds (len={})",
                        list.len()
                    )),
                },
                other => {
                    ReplyMatch::Mismatch(format!("LINDEX: non-list type {}", other.type_name()))
                }
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported list read command {cmd_upper}")),
    }
}

/// Validates a mutated List command reply against `prev_state -> next_state`.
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
        "LPUSH" | "RPUSH" | "LPUSHX" | "RPUSHX" | "LINSERT" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: missing key"));
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int, got {reply:?}"));
            };
            let expected = match next_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::List(l),
                    ..
                }) => l.len() as i64,
                None => 0,
                Some(other) => {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}: next state non-list {}",
                        other.value.type_name()
                    ));
                }
            };
            if got == expected {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("{cmd_upper}: got len {got}, expected {expected}"))
            }
        }
        "LPOP" | "RPOP" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: missing key"));
            };
            let end = if cmd_upper == "LPOP" {
                ListEnd::Left
            } else {
                ListEnd::Right
            };
            let Some(KvEntry {
                value: KvValue::List(prev_list),
                ..
            }) = prev_state.get(db, key)
            else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: mutated pop without prev list"));
            };
            if let Some(count_arg) = args.get(1) {
                let Some(count) =
                    parse_valkey_i64(count_arg.as_bytes()).and_then(|c| usize::try_from(c).ok())
                else {
                    return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid count"));
                };
                let RespValue::Array { elements } = reply else {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper} count: expected Array, got {reply:?}"
                    ));
                };
                let take_n = count.min(prev_list.len());
                let expected: Vec<&[u8]> = match end {
                    ListEnd::Left => prev_list.iter().take(take_n).map(Vec::as_slice).collect(),
                    ListEnd::Right => prev_list
                        .iter()
                        .rev()
                        .take(take_n)
                        .map(Vec::as_slice)
                        .collect(),
                };
                if elements.len() != expected.len() {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}: popped {} != expected {}",
                        elements.len(),
                        expected.len()
                    ));
                }
                for (i, (got, exp)) in elements.iter().zip(expected.iter()).enumerate() {
                    if got.as_bulk().map(ByteStr::as_bytes) != Some(*exp) {
                        return ReplyMatch::Mismatch(format!("{cmd_upper}[{i}]: element mismatch"));
                    }
                }
                ReplyMatch::Match
            } else {
                let expected = match end {
                    ListEnd::Left => prev_list.front(),
                    ListEnd::Right => prev_list.back(),
                };
                match (reply.as_bulk(), expected) {
                    (Some(got), Some(exp)) if got.as_bytes() == exp.as_slice() => ReplyMatch::Match,
                    _ => ReplyMatch::Mismatch(format!(
                        "{cmd_upper}: got {reply:?}, expected {:?}",
                        expected.map(|v| ByteStr::new(v.clone()))
                    )),
                }
            }
        }
        "BLPOP" | "BRPOP" => {
            if args.len() < 2 {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid arity"));
            }
            let keys = &args[..args.len() - 1];
            let end = if cmd_upper == "BLPOP" {
                ListEnd::Left
            } else {
                ListEnd::Right
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: expected 2-element Array, got {reply:?}"
                ));
            };
            if elements.len() != 2 {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: expected 2-element Array, got len {}",
                    elements.len()
                ));
            }
            let (Some(got_key), Some(got_val)) = (elements[0].as_bulk(), elements[1].as_bulk())
            else {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: expected [Bulk(key), Bulk(val)], got {reply:?}"
                ));
            };
            let Some(key_pos) = keys.iter().position(|k| k.as_bytes() == got_key.as_bytes()) else {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: popped key {:?} is not in argument list",
                    got_key
                ));
            };
            // Valkey checks keys strictly left-to-right and pops the first non-empty list.
            for earlier in &keys[..key_pos] {
                if !is_plausibly_expired(prev_state.get(db, earlier.as_bytes()), wall_range_ms) {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}: popped key {:?}, but earlier key {:?} was definitely alive",
                        got_key, earlier
                    ));
                }
            }
            let Some(KvEntry {
                value: KvValue::List(prev_list),
                ..
            }) = prev_state.get(db, got_key.as_bytes())
            else {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: mutated pop without prev list for {:?}",
                    got_key
                ));
            };
            let expected = match end {
                ListEnd::Left => prev_list.front(),
                ListEnd::Right => prev_list.back(),
            };
            if expected.map(Vec::as_slice) != Some(got_val.as_bytes()) {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: got {got_val:?}, expected {:?}",
                    expected.map(|v| ByteStr::new(v.clone()))
                ));
            }
            let next_len = match next_state.get(db, got_key.as_bytes()) {
                Some(KvEntry {
                    value: KvValue::List(l),
                    ..
                }) => l.len(),
                None => 0,
                Some(other) => {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}: next state non-list {}",
                        other.value.type_name()
                    ));
                }
            };
            if next_len + 1 != prev_list.len() {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: next len {next_len} != prev len {} - 1",
                    prev_list.len()
                ));
            }
            ReplyMatch::Match
        }
        "LMOVE" | "BLMOVE" | "RPOPLPUSH" => {
            if (cmd_upper == "BLMOVE" && args.len() != 5) || args.len() < 2 {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid arity"));
            }
            let src_end = if cmd_upper == "RPOPLPUSH" {
                ListEnd::Right
            } else {
                match args.get(2).and_then(parse_list_end) {
                    Some(e) => e,
                    None => return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid src end")),
                }
            };
            if cmd_upper != "RPOPLPUSH" && args.get(3).and_then(parse_list_end).is_none() {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid dst end"));
            }
            let Some(KvEntry {
                value: KvValue::List(prev_src),
                ..
            }) = prev_state.get(db, args[0].as_bytes())
            else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: mutated without prev src list"));
            };
            let expected = match src_end {
                ListEnd::Left => prev_src.front(),
                ListEnd::Right => prev_src.back(),
            };
            match (reply.as_bulk(), expected) {
                (Some(got), Some(exp)) if got.as_bytes() == exp.as_slice() => ReplyMatch::Match,
                _ => ReplyMatch::Mismatch(format!("{cmd_upper}: moved element mismatch")),
            }
        }
        "LSET" | "LTRIM" => {
            if resp_is_ok(reply) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("{cmd_upper}: expected +OK, got {reply:?}"))
            }
        }
        "LREM" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("LREM: missing key".into());
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("LREM: expected Int, got {reply:?}"));
            };
            let prev_len = match prev_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::List(l),
                    ..
                }) if is_plausibly_alive(prev_state.get(db, key), wall_range_ms) => l.len(),
                _ => 0,
            };
            let next_len = match next_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::List(l),
                    ..
                }) => l.len(),
                _ => 0,
            };
            let removed = prev_len.saturating_sub(next_len) as i64;
            if got == removed {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("LREM: got {got}, expected {removed}"))
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported list write command {cmd_upper}")),
    }
}

/// Checks whether a non-mutating List write reply is valid at `state`.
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
        "LPUSHX" | "RPUSHX" => {
            reply.as_int() == Some(0) && is_plausibly_expired(entry, wall_range_ms)
        }
        "LPOP" | "RPOP" => {
            if reply.is_nil() {
                return is_plausibly_expired(entry, wall_range_ms);
            }
            // `LPOP k 0` on an existing list returns `[]` without mutating.
            if matches!(reply, RespValue::Array { elements } if elements.is_empty()) {
                return args.get(1).and_then(|a| parse_valkey_i64(a.as_bytes())) == Some(0)
                    && is_plausibly_alive(entry, wall_range_ms)
                    && matches!(entry.unwrap().value, KvValue::List(_));
            }
            false
        }
        "BLPOP" | "BRPOP" => {
            args.len() >= 2
                && reply.is_nil()
                && args[..args.len() - 1]
                    .iter()
                    .all(|k| is_plausibly_expired(state.get(db, k.as_bytes()), wall_range_ms))
        }
        "LMOVE" | "BLMOVE" | "RPOPLPUSH" => {
            reply.is_nil()
                && (cmd_upper != "BLMOVE" || args.len() == 5)
                && is_plausibly_expired(entry, wall_range_ms)
        }
        "LREM" => {
            if reply.as_int() != Some(0) {
                return false;
            }
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            let Some(target) = args.get(2).map(ByteStr::as_bytes) else {
                return false;
            };
            matches!(
                entry,
                Some(KvEntry {
                    value: KvValue::List(list),
                    ..
                }) if !list.iter().any(|e| e.as_slice() == target)
            )
        }
        "LTRIM" => {
            if !resp_is_ok(reply) {
                return false;
            }
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            let (Some(start), Some(stop)) = (
                args.get(1).and_then(|a| parse_valkey_i64(a.as_bytes())),
                args.get(2).and_then(|a| parse_valkey_i64(a.as_bytes())),
            ) else {
                return false;
            };
            matches!(
                entry,
                Some(KvEntry {
                    value: KvValue::List(list),
                    ..
                }) if normalize_range(list.len(), start, stop) == Some((0, list.len() - 1))
            )
        }
        "LINSERT" => {
            if reply.as_int() == Some(0) && is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            if reply.as_int() == Some(-1) {
                let Some(pivot) = args.get(2).map(ByteStr::as_bytes) else {
                    return false;
                };
                return is_plausibly_alive(entry, wall_range_ms)
                    && matches!(
                        entry.unwrap().value,
                        KvValue::List(ref list) if !list.iter().any(|e| e.as_slice() == pivot)
                    );
            }
            false
        }
        _ => false,
    }
}

/// Checks whether `-ERR` on a List command is state-valid or argument-valid.
pub fn is_valid_err(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    match cmd_upper {
        "LSET" => {
            if args.len() != 3 {
                return true;
            }
            let Some(idx) = parse_valkey_i64(args[1].as_bytes()) else {
                return true;
            };
            let entry = state.get(db, args[0].as_bytes());
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            matches!(
                entry,
                Some(KvEntry {
                    value: KvValue::List(list),
                    ..
                }) if normalize_index(list.len(), idx).is_none()
            )
        }
        "LPOP" | "RPOP" => args
            .get(1)
            .is_some_and(|a| parse_valkey_i64(a.as_bytes()).is_none_or(|c| c < 0)),
        "LREM" => args
            .get(1)
            .and_then(|a| parse_valkey_i64(a.as_bytes()))
            .is_none(),
        "LTRIM" | "LRANGE" => {
            args.len() != 3
                || parse_valkey_i64(args[1].as_bytes()).is_none()
                || parse_valkey_i64(args[2].as_bytes()).is_none()
        }
        "BLPOP" | "BRPOP" => {
            args.len() < 2 || args.last().and_then(parse_blocking_timeout_secs).is_none()
        }
        "BLMOVE" => {
            args.len() != 5
                || parse_list_end(&args[2]).is_none()
                || parse_list_end(&args[3]).is_none()
                || parse_blocking_timeout_secs(&args[4]).is_none()
        }
        "LINDEX" => args.len() != 2 || parse_valkey_i64(args[1].as_bytes()).is_none(),
        _ => false,
    }
}
