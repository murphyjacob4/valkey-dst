// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Sorted Set (`ZSetModel`) and command family model (`ZADD`, `ZREM`, `ZSCORE`, `ZMSCORE`,
//! `ZCARD`, `ZCOUNT`, `ZLEXCOUNT`, `ZRANK`, `ZREVRANK`, `ZINCRBY`, `ZRANGE*`, `ZREVRANGE*`,
//! `ZPOPMIN`, `ZPOPMAX`, `BZPOPMIN`, `BZPOPMAX`, `BZMPOP`, `ZREMRANGEBY*`, `ZSCAN`).

use super::expiry::{is_plausibly_alive, is_plausibly_expired};
use super::{
    floats_approx_eq, glob_match, has_invalid_scan_args, is_valid_scan_cursor,
    parse_blocking_timeout_secs, parse_valkey_i64, resp_as_ordered_f64, DbId, KvEntry, KvState,
    KvValue, ModelError, OrderedF64, ReplyMatch,
};
use dst_schema::{ByteStr, RespValue};
use std::collections::{BTreeMap, BTreeSet};

/// Ordered sorted-set representation matching Valkey's `(score, member)` ascending order
/// with `-0.0` canonicalized to `0.0` via [`OrderedF64`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZSetModel {
    scores: BTreeMap<Vec<u8>, OrderedF64>,
    ordered: BTreeSet<(OrderedF64, Vec<u8>)>,
}

impl ZSetModel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.scores.len()
    }

    pub fn is_empty(&self) -> bool {
        self.scores.is_empty()
    }

    pub fn score(&self, member: &[u8]) -> Option<OrderedF64> {
        self.scores.get(member).copied()
    }

    pub fn contains(&self, member: &[u8]) -> bool {
        self.scores.contains_key(member)
    }

    pub fn scores(&self) -> &BTreeMap<Vec<u8>, OrderedF64> {
        &self.scores
    }

    pub fn ordered(&self) -> &BTreeSet<(OrderedF64, Vec<u8>)> {
        &self.ordered
    }

    /// Inserts or updates `member` with `score`, returning the previous score if any.
    pub fn insert(&mut self, member: Vec<u8>, score: OrderedF64) -> Option<OrderedF64> {
        let prev = self.scores.insert(member.clone(), score);
        if let Some(old_score) = prev {
            if old_score == score {
                return prev;
            }
            self.ordered.remove(&(old_score, member.clone()));
        }
        self.ordered.insert((score, member));
        prev
    }

    /// Removes `member`, returning its former score if present.
    pub fn remove(&mut self, member: &[u8]) -> Option<OrderedF64> {
        let old_score = self.scores.remove(member)?;
        self.ordered.remove(&(old_score, member.to_vec()));
        Some(old_score)
    }

    /// Pops the lowest-scoring (tie-broken lexicographically smallest) `(member, score)`.
    pub fn pop_min(&mut self) -> Option<(Vec<u8>, OrderedF64)> {
        let (score, member) = self.ordered.pop_first()?;
        self.scores.remove(&member);
        Some((member, score))
    }

    /// Pops the highest-scoring (tie-broken lexicographically largest) `(member, score)`.
    pub fn pop_max(&mut self) -> Option<(Vec<u8>, OrderedF64)> {
        let (score, member) = self.ordered.pop_last()?;
        self.scores.remove(&member);
        Some((member, score))
    }

    /// Returns the 0-based ascending rank of `member`.
    pub fn rank(&self, member: &[u8]) -> Option<usize> {
        let score = self.scores.get(member)?;
        let target = (*score, member.to_vec());
        self.ordered.iter().position(|entry| entry == &target)
    }

    /// Returns the 0-based descending rank of `member`.
    pub fn rev_rank(&self, member: &[u8]) -> Option<usize> {
        let r = self.rank(member)?;
        Some(self.ordered.len() - 1 - r)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ZAddFlags {
    nx: bool,
    xx: bool,
    gt: bool,
    lt: bool,
    ch: bool,
    incr: bool,
}

#[derive(Clone, Copy, Debug)]
enum ScoreBound {
    Inclusive(OrderedF64),
    Exclusive(OrderedF64),
}

impl ScoreBound {
    fn parse(bytes: &[u8]) -> Option<Self> {
        if let Some(rest) = bytes.strip_prefix(b"(") {
            Some(Self::Exclusive(OrderedF64::parse_valkey(rest)?))
        } else {
            Some(Self::Inclusive(OrderedF64::parse_valkey(bytes)?))
        }
    }

    fn satisfies_min(self, s: OrderedF64) -> bool {
        match self {
            Self::Inclusive(v) => s >= v,
            Self::Exclusive(v) => s > v,
        }
    }

    fn satisfies_max(self, s: OrderedF64) -> bool {
        match self {
            Self::Inclusive(v) => s <= v,
            Self::Exclusive(v) => s < v,
        }
    }
}

#[derive(Clone, Debug)]
enum LexBound<'a> {
    NegInf,
    PosInf,
    Inclusive(&'a [u8]),
    Exclusive(&'a [u8]),
}

impl<'a> LexBound<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes == b"-" {
            Some(Self::NegInf)
        } else if bytes == b"+" {
            Some(Self::PosInf)
        } else if let Some(rest) = bytes.strip_prefix(b"[") {
            Some(Self::Inclusive(rest))
        } else {
            bytes.strip_prefix(b"(").map(Self::Exclusive)
        }
    }

    fn satisfies_min(&self, m: &[u8]) -> bool {
        match self {
            Self::NegInf => true,
            Self::PosInf => false,
            Self::Inclusive(v) => m >= *v,
            Self::Exclusive(v) => m > *v,
        }
    }

    fn satisfies_max(&self, m: &[u8]) -> bool {
        match self {
            Self::NegInf => false,
            Self::PosInf => true,
            Self::Inclusive(v) => m <= *v,
            Self::Exclusive(v) => m < *v,
        }
    }
}

type ZAddParsed<'a> = (ZAddFlags, Vec<(OrderedF64, &'a [u8])>);
type ZRangeEval<'a> = (Vec<(&'a [u8], OrderedF64)>, bool);

fn parse_zadd_args(args: &[ByteStr]) -> Result<ZAddParsed<'_>, ModelError> {
    if args.len() < 3 {
        return Err(ModelError::InvalidArity("ZADD".into()));
    }
    let mut flags = ZAddFlags::default();
    let mut idx = 1;
    while idx < args.len() {
        let Some(tok) = args[idx].as_str() else {
            break;
        };
        if tok.eq_ignore_ascii_case("NX") {
            flags.nx = true;
            idx += 1;
        } else if tok.eq_ignore_ascii_case("XX") {
            flags.xx = true;
            idx += 1;
        } else if tok.eq_ignore_ascii_case("GT") {
            flags.gt = true;
            idx += 1;
        } else if tok.eq_ignore_ascii_case("LT") {
            flags.lt = true;
            idx += 1;
        } else if tok.eq_ignore_ascii_case("CH") {
            flags.ch = true;
            idx += 1;
        } else if tok.eq_ignore_ascii_case("INCR") {
            flags.incr = true;
            idx += 1;
        } else {
            break;
        }
    }
    if flags.nx && (flags.xx || flags.gt || flags.lt) {
        return Err(ModelError::InvalidArgument(
            "ZADD: NX not compatible with XX/GT/LT".into(),
        ));
    }
    if flags.gt && flags.lt {
        return Err(ModelError::InvalidArgument(
            "ZADD: GT and LT are mutually exclusive".into(),
        ));
    }
    let rest = &args[idx..];
    if rest.is_empty() || !rest.len().is_multiple_of(2) {
        return Err(ModelError::InvalidArity("ZADD score/member pairs".into()));
    }
    if flags.incr && rest.len() != 2 {
        return Err(ModelError::InvalidArgument(
            "ZADD INCR supports only a single score-member pair".into(),
        ));
    }
    let mut pairs = Vec::with_capacity(rest.len() / 2);
    for chunk in rest.chunks_exact(2) {
        let score = OrderedF64::parse_valkey(chunk[0].as_bytes())
            .ok_or_else(|| ModelError::InvalidArgument("ZADD invalid score".into()))?;
        pairs.push((score, chunk[1].as_bytes()));
    }
    Ok((flags, pairs))
}

#[derive(Clone, Copy, Debug)]
struct ZAddOutcome {
    added: usize,
    changed: usize,
    incr_result: Option<OrderedF64>,
}

fn simulate_zadd(
    zset: &mut ZSetModel,
    flags: ZAddFlags,
    pairs: &[(OrderedF64, &[u8])],
) -> Result<ZAddOutcome, ModelError> {
    let mut added = 0usize;
    let mut changed = 0usize;
    let mut incr_result = None;

    for &(raw_score, member) in pairs {
        let existing = zset.score(member);
        if let Some(old_score) = existing {
            if flags.nx {
                continue;
            }
            let target = if flags.incr {
                OrderedF64::new(old_score.get() + raw_score.get()).ok_or_else(|| {
                    ModelError::InvalidArgument("resulting score is not a number (NaN)".into())
                })?
            } else {
                raw_score
            };
            if flags.gt && target <= old_score {
                continue;
            }
            if flags.lt && target >= old_score {
                continue;
            }
            if target != old_score {
                zset.insert(member.to_vec(), target);
                changed += 1;
            }
            if flags.incr {
                incr_result = Some(target);
            }
        } else {
            if flags.xx {
                continue;
            }
            zset.insert(member.to_vec(), raw_score);
            added += 1;
            if flags.incr {
                incr_result = Some(raw_score);
            }
        }
    }

    Ok(ZAddOutcome {
        added,
        changed,
        incr_result,
    })
}

fn normalize_rank_range(len: usize, start: i64, stop: i64) -> Option<(usize, usize)> {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RangeMode {
    Rank,
    Score,
    Lex,
}

fn eval_zrange<'a>(
    zset: &'a ZSetModel,
    cmd_upper: &str,
    args: &'a [ByteStr],
) -> Result<ZRangeEval<'a>, ModelError> {
    if args.len() < 3 {
        return Err(ModelError::InvalidArity(cmd_upper.into()));
    }
    let mut mode = match cmd_upper {
        "ZRANGE" | "ZREVRANGE" => RangeMode::Rank,
        "ZRANGEBYSCORE" | "ZREVRANGEBYSCORE" => RangeMode::Score,
        "ZRANGEBYLEX" | "ZREVRANGEBYLEX" => RangeMode::Lex,
        _ => return Err(ModelError::UnknownCommand(cmd_upper.into())),
    };
    let mut rev = matches!(
        cmd_upper,
        "ZREVRANGE" | "ZREVRANGEBYSCORE" | "ZREVRANGEBYLEX"
    );
    let mut with_scores = false;
    let mut limit: Option<(i64, i64)> = None;

    let mut idx = 3;
    while idx < args.len() {
        let Some(tok) = args[idx].as_str() else {
            return Err(ModelError::InvalidArgument(format!(
                "{cmd_upper}: non-UTF-8 option"
            )));
        };
        if tok.eq_ignore_ascii_case("BYSCORE") && cmd_upper == "ZRANGE" {
            mode = RangeMode::Score;
            idx += 1;
        } else if tok.eq_ignore_ascii_case("BYLEX") && cmd_upper == "ZRANGE" {
            mode = RangeMode::Lex;
            idx += 1;
        } else if tok.eq_ignore_ascii_case("REV") && cmd_upper == "ZRANGE" {
            rev = true;
            idx += 1;
        } else if tok.eq_ignore_ascii_case("WITHSCORES") {
            with_scores = true;
            idx += 1;
        } else if tok.eq_ignore_ascii_case("LIMIT") {
            let (Some(off), Some(cnt)) = (
                args.get(idx + 1)
                    .and_then(|a| parse_valkey_i64(a.as_bytes())),
                args.get(idx + 2)
                    .and_then(|a| parse_valkey_i64(a.as_bytes())),
            ) else {
                return Err(ModelError::InvalidArgument(format!(
                    "{cmd_upper}: invalid LIMIT"
                )));
            };
            limit = Some((off, cnt));
            idx += 3;
        } else {
            return Err(ModelError::InvalidArgument(format!(
                "{cmd_upper}: unsupported option {tok}"
            )));
        }
    }

    let mut out: Vec<(&'a [u8], OrderedF64)> = match mode {
        RangeMode::Rank => {
            let (Some(start), Some(stop)) = (
                parse_valkey_i64(args[1].as_bytes()),
                parse_valkey_i64(args[2].as_bytes()),
            ) else {
                return Err(ModelError::InvalidArgument(format!(
                    "{cmd_upper}: invalid rank bounds"
                )));
            };
            match normalize_rank_range(zset.len(), start, stop) {
                None => Vec::new(),
                Some((s, e)) => {
                    let take_n = e - s + 1;
                    if rev {
                        zset.ordered
                            .iter()
                            .rev()
                            .skip(s)
                            .take(take_n)
                            .map(|(sc, m)| (m.as_slice(), *sc))
                            .collect()
                    } else {
                        zset.ordered
                            .iter()
                            .skip(s)
                            .take(take_n)
                            .map(|(sc, m)| (m.as_slice(), *sc))
                            .collect()
                    }
                }
            }
        }
        RangeMode::Score => {
            let (min_raw, max_raw) = if rev {
                (args[2].as_bytes(), args[1].as_bytes())
            } else {
                (args[1].as_bytes(), args[2].as_bytes())
            };
            let min_b = ScoreBound::parse(min_raw)
                .ok_or_else(|| ModelError::InvalidArgument("invalid min score bound".into()))?;
            let max_b = ScoreBound::parse(max_raw)
                .ok_or_else(|| ModelError::InvalidArgument("invalid max score bound".into()))?;
            if rev {
                zset.ordered
                    .iter()
                    .rev()
                    .filter(|(sc, _)| min_b.satisfies_min(*sc) && max_b.satisfies_max(*sc))
                    .map(|(sc, m)| (m.as_slice(), *sc))
                    .collect()
            } else {
                zset.ordered
                    .iter()
                    .filter(|(sc, _)| min_b.satisfies_min(*sc) && max_b.satisfies_max(*sc))
                    .map(|(sc, m)| (m.as_slice(), *sc))
                    .collect()
            }
        }
        RangeMode::Lex => {
            let (min_raw, max_raw) = if rev {
                (args[2].as_bytes(), args[1].as_bytes())
            } else {
                (args[1].as_bytes(), args[2].as_bytes())
            };
            let min_b = LexBound::parse(min_raw)
                .ok_or_else(|| ModelError::InvalidArgument("invalid min lex bound".into()))?;
            let max_b = LexBound::parse(max_raw)
                .ok_or_else(|| ModelError::InvalidArgument("invalid max lex bound".into()))?;
            if rev {
                zset.ordered
                    .iter()
                    .rev()
                    .filter(|(_, m)| min_b.satisfies_min(m) && max_b.satisfies_max(m))
                    .map(|(sc, m)| (m.as_slice(), *sc))
                    .collect()
            } else {
                zset.ordered
                    .iter()
                    .filter(|(_, m)| min_b.satisfies_min(m) && max_b.satisfies_max(m))
                    .map(|(sc, m)| (m.as_slice(), *sc))
                    .collect()
            }
        }
    };

    if let Some((offset, count)) = limit {
        if offset < 0 || count == 0 {
            out.clear();
        } else {
            let off = offset as usize;
            if off >= out.len() {
                out.clear();
            } else if count < 0 {
                out = out.split_off(off);
            } else {
                let end = off.saturating_add(count as usize).min(out.len());
                out = out[off..end].to_vec();
            }
        }
    }

    Ok((out, with_scores))
}

/// Checks an array reply of `(member, score)` pairs supporting both RESP2 flat arrays
/// (`[m1, s1, m2, s2]`) and RESP3 nested arrays (`[[m1, s1], [m2, s2]]`).
fn check_scored_pairs_reply(
    cmd: &str,
    expected: &[(&[u8], OrderedF64)],
    reply: &RespValue,
) -> ReplyMatch {
    let RespValue::Array { elements } = reply else {
        return ReplyMatch::Mismatch(format!("{cmd}: expected Array, got {reply:?}"));
    };
    if expected.is_empty() {
        return if elements.is_empty() {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch(format!(
                "{cmd}: expected empty array, got {} elements",
                elements.len()
            ))
        };
    }

    // RESP3 nested array of 2-element arrays.
    if elements.len() == expected.len()
        && elements
            .first()
            .is_some_and(|e| matches!(e, RespValue::Array { elements: p } if p.len() == 2))
    {
        for (i, (elem, &(exp_m, exp_s))) in elements.iter().zip(expected.iter()).enumerate() {
            let RespValue::Array { elements: pair } = elem else {
                return ReplyMatch::Mismatch(format!("{cmd}[{i}]: expected 2-element pair"));
            };
            if pair.len() != 2
                || pair[0].as_bulk().map(ByteStr::as_bytes) != Some(exp_m)
                || !resp_as_ordered_f64(&pair[1])
                    .is_some_and(|got| floats_approx_eq(got.get(), exp_s.get()))
            {
                return ReplyMatch::Mismatch(format!(
                    "{cmd}[{i}]: pair mismatch (got {pair:?}, expected ({:?}, {}))",
                    ByteStr::new(exp_m.to_vec()),
                    exp_s.get()
                ));
            }
        }
        return ReplyMatch::Match;
    }

    // RESP2 flat array.
    if elements.len() != expected.len() * 2 {
        return ReplyMatch::Mismatch(format!(
            "{cmd}: array len {} != expected {} (or {})",
            elements.len(),
            expected.len() * 2,
            expected.len()
        ));
    }
    for (i, (chunk, &(exp_m, exp_s))) in elements.chunks_exact(2).zip(expected.iter()).enumerate() {
        if chunk[0].as_bulk().map(ByteStr::as_bytes) != Some(exp_m)
            || !resp_as_ordered_f64(&chunk[1])
                .is_some_and(|got| floats_approx_eq(got.get(), exp_s.get()))
        {
            return ReplyMatch::Mismatch(format!(
                "{cmd}[{i}]: pair mismatch (got ({:?}, {:?}), expected ({:?}, {}))",
                chunk[0],
                chunk[1],
                ByteStr::new(exp_m.to_vec()),
                exp_s.get()
            ));
        }
    }
    ReplyMatch::Match
}

/// Applies a propagated Sorted Set command to `state`, returning touched keys.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
) -> Result<Vec<Vec<u8>>, ModelError> {
    match cmd_upper {
        "ZADD" => {
            let (flags, pairs) = parse_zadd_args(args)?;
            let key = args[0].as_bytes();
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::ZSet(zset),
                    ..
                }) => {
                    simulate_zadd(zset, flags, &pairs)?;
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    if !flags.xx {
                        let mut zset = ZSetModel::new();
                        simulate_zadd(&mut zset, flags, &pairs)?;
                        if !zset.is_empty() {
                            state.set_value(db, key.to_vec(), KvValue::ZSet(zset), None);
                        }
                    }
                }
            }
            Ok(vec![key.to_vec()])
        }
        "ZREM" => {
            if args.len() < 2 {
                return Err(ModelError::InvalidArity("ZREM".into()));
            }
            let key = args[0].as_bytes();
            let should_delete = match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                None => false,
                Some(KvEntry {
                    value: KvValue::ZSet(zset),
                    ..
                }) => {
                    for m in &args[1..] {
                        zset.remove(m.as_bytes());
                    }
                    zset.is_empty()
                }
                Some(_) => return Err(ModelError::WrongType),
            };
            if should_delete {
                state.remove_entry(db, key);
            }
            Ok(vec![key.to_vec()])
        }
        "ZINCRBY" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity("ZINCRBY".into()));
            }
            let key = args[0].as_bytes();
            let delta = OrderedF64::parse_valkey(args[1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("ZINCRBY invalid increment".into()))?;
            let member = args[2].as_bytes();
            let flags = ZAddFlags {
                incr: true,
                ..Default::default()
            };
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::ZSet(zset),
                    ..
                }) => {
                    simulate_zadd(zset, flags, &[(delta, member)])?;
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut zset = ZSetModel::new();
                    simulate_zadd(&mut zset, flags, &[(delta, member)])?;
                    state.set_value(db, key.to_vec(), KvValue::ZSet(zset), None);
                }
            }
            Ok(vec![key.to_vec()])
        }
        "ZPOPMIN" | "ZPOPMAX" => {
            if args.is_empty() || args.len() > 2 {
                return Err(ModelError::InvalidArity(cmd_upper.into()));
            }
            let key = args[0].as_bytes();
            let count = match args.get(1) {
                None => 1usize,
                Some(a) => {
                    let c = parse_valkey_i64(a.as_bytes())
                        .ok_or_else(|| ModelError::InvalidArgument("ZPOP invalid count".into()))?;
                    if c < 0 {
                        return Err(ModelError::InvalidArgument(
                            "ZPOP count must be non-negative".into(),
                        ));
                    }
                    c as usize
                }
            };
            let is_min = cmd_upper == "ZPOPMIN";
            let should_delete = match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                None => false,
                Some(KvEntry {
                    value: KvValue::ZSet(zset),
                    ..
                }) => {
                    for _ in 0..count {
                        let popped = if is_min {
                            zset.pop_min()
                        } else {
                            zset.pop_max()
                        };
                        if popped.is_none() {
                            break;
                        }
                    }
                    zset.is_empty()
                }
                Some(_) => return Err(ModelError::WrongType),
            };
            if should_delete {
                state.remove_entry(db, key);
            }
            Ok(vec![key.to_vec()])
        }
        "ZREMRANGEBYRANK" | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity(cmd_upper.into()));
            }
            let key = args[0].as_bytes();
            let range_cmd = match cmd_upper {
                "ZREMRANGEBYRANK" => "ZRANGE",
                "ZREMRANGEBYSCORE" => "ZRANGEBYSCORE",
                "ZREMRANGEBYLEX" => "ZRANGEBYLEX",
                _ => unreachable!(),
            };
            let should_delete = match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                None => false,
                Some(KvEntry {
                    value: KvValue::ZSet(zset),
                    ..
                }) => {
                    let (matched, _) = eval_zrange(zset, range_cmd, args)?;
                    let members: Vec<Vec<u8>> =
                        matched.into_iter().map(|(m, _)| m.to_vec()).collect();
                    for m in members {
                        zset.remove(&m);
                    }
                    zset.is_empty()
                }
                Some(_) => return Err(ModelError::WrongType),
            };
            if should_delete {
                state.remove_entry(db, key);
            }
            Ok(vec![key.to_vec()])
        }
        _ => Err(ModelError::UnknownCommand(cmd_upper.into())),
    }
}

/// Validates a read-only Sorted Set command reply against `state`.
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
        "ZCARD" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("ZCARD: expected Int, got {reply:?}"));
            };
            if got == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!("ZCARD: got {got} for absent/expired key"));
            }
            match &entry.unwrap().value {
                KvValue::ZSet(z) if z.len() as i64 == got => ReplyMatch::Match,
                KvValue::ZSet(z) => {
                    ReplyMatch::Mismatch(format!("ZCARD: got {got}, expected {}", z.len()))
                }
                other => {
                    ReplyMatch::Mismatch(format!("ZCARD: non-zset type {}", other.type_name()))
                }
            }
        }
        "ZSCORE" => {
            if args.len() != 2 {
                return ReplyMatch::Mismatch("ZSCORE invalid arity".into());
            }
            let member = args[1].as_bytes();
            if reply.is_nil() {
                if is_plausibly_expired(entry, wall_range_ms) {
                    return ReplyMatch::Match;
                }
                return match &entry.unwrap().value {
                    KvValue::ZSet(z) if !z.contains(member) => ReplyMatch::Match,
                    KvValue::ZSet(_) => {
                        ReplyMatch::Mismatch("ZSCORE: got Nil for existing member".into())
                    }
                    other => {
                        ReplyMatch::Mismatch(format!("ZSCORE: non-zset type {}", other.type_name()))
                    }
                };
            }
            let Some(got) = resp_as_ordered_f64(reply) else {
                return ReplyMatch::Mismatch(format!(
                    "ZSCORE: expected float bulk/double or Nil, got {reply:?}"
                ));
            };
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch("ZSCORE: got score for absent/expired key".into());
            }
            match &entry.unwrap().value {
                KvValue::ZSet(z) => match z.score(member) {
                    Some(exp) if floats_approx_eq(got.get(), exp.get()) => ReplyMatch::Match,
                    Some(exp) => ReplyMatch::Mismatch(format!(
                        "ZSCORE: got {}, expected {}",
                        got.get(),
                        exp.get()
                    )),
                    None => ReplyMatch::Mismatch("ZSCORE: got score for absent member".into()),
                },
                other => {
                    ReplyMatch::Mismatch(format!("ZSCORE: non-zset type {}", other.type_name()))
                }
            }
        }
        "ZMSCORE" => {
            if args.len() < 2 {
                return ReplyMatch::Mismatch("ZMSCORE invalid arity".into());
            }
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("ZMSCORE: expected Array, got {reply:?}"));
            };
            if elements.len() != args.len() - 1 {
                return ReplyMatch::Mismatch("ZMSCORE: reply length mismatch".into());
            }
            if elements.iter().all(RespValue::is_nil) && is_plausibly_expired(entry, wall_range_ms)
            {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(
                    "ZMSCORE: non-nil score for absent/expired key".into(),
                );
            }
            match &entry.unwrap().value {
                KvValue::ZSet(z) => {
                    for (i, (m, elem)) in args[1..].iter().zip(elements.iter()).enumerate() {
                        match (z.score(m.as_bytes()), elem.is_nil()) {
                            (None, true) => {}
                            (Some(exp), false)
                                if resp_as_ordered_f64(elem)
                                    .is_some_and(|got| floats_approx_eq(got.get(), exp.get())) => {}
                            (exp, _) => {
                                return ReplyMatch::Mismatch(format!(
                                    "ZMSCORE[{i}]: got {elem:?}, expected {exp:?}"
                                ));
                            }
                        }
                    }
                    ReplyMatch::Match
                }
                other => {
                    ReplyMatch::Mismatch(format!("ZMSCORE: non-zset type {}", other.type_name()))
                }
            }
        }
        "ZCOUNT" | "ZLEXCOUNT" => {
            if args.len() != 3 {
                return ReplyMatch::Mismatch(format!("{cmd_upper} invalid arity"));
            }
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int, got {reply:?}"));
            };
            if got == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: got {got} for absent/expired key"
                ));
            }
            match &entry.unwrap().value {
                KvValue::ZSet(z) => {
                    let count = if cmd_upper == "ZCOUNT" {
                        let (Some(min_b), Some(max_b)) = (
                            ScoreBound::parse(args[1].as_bytes()),
                            ScoreBound::parse(args[2].as_bytes()),
                        ) else {
                            return ReplyMatch::Mismatch("ZCOUNT invalid score bounds".into());
                        };
                        z.ordered
                            .iter()
                            .filter(|(s, _)| min_b.satisfies_min(*s) && max_b.satisfies_max(*s))
                            .count() as i64
                    } else {
                        let (Some(min_b), Some(max_b)) = (
                            LexBound::parse(args[1].as_bytes()),
                            LexBound::parse(args[2].as_bytes()),
                        ) else {
                            return ReplyMatch::Mismatch("ZLEXCOUNT invalid lex bounds".into());
                        };
                        z.ordered
                            .iter()
                            .filter(|(_, m)| min_b.satisfies_min(m) && max_b.satisfies_max(m))
                            .count() as i64
                    };
                    if got == count {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch(format!("{cmd_upper}: got {got}, expected {count}"))
                    }
                }
                other => ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: non-zset type {}",
                    other.type_name()
                )),
            }
        }
        "ZRANK" | "ZREVRANK" => {
            if args.len() < 2 || args.len() > 3 {
                return ReplyMatch::Mismatch(format!("{cmd_upper} invalid arity"));
            }
            let with_score = args
                .get(2)
                .and_then(ByteStr::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("WITHSCORE"));
            let member = args[1].as_bytes();
            if reply.is_nil() {
                if is_plausibly_expired(entry, wall_range_ms) {
                    return ReplyMatch::Match;
                }
                return match &entry.unwrap().value {
                    KvValue::ZSet(z) if !z.contains(member) => ReplyMatch::Match,
                    KvValue::ZSet(_) => {
                        ReplyMatch::Mismatch(format!("{cmd_upper}: got Nil for existing member"))
                    }
                    other => ReplyMatch::Mismatch(format!(
                        "{cmd_upper}: non-zset type {}",
                        other.type_name()
                    )),
                };
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: got rank for absent/expired key"
                ));
            }
            match &entry.unwrap().value {
                KvValue::ZSet(z) => {
                    let rank = if cmd_upper == "ZRANK" {
                        z.rank(member)
                    } else {
                        z.rev_rank(member)
                    };
                    let Some(r) = rank else {
                        return ReplyMatch::Mismatch(format!(
                            "{cmd_upper}: got non-nil for absent member"
                        ));
                    };
                    if with_score {
                        let exp_s = z.score(member).unwrap();
                        match reply {
                            RespValue::Array { elements }
                                if elements.len() == 2
                                    && elements[0].as_int() == Some(r as i64)
                                    && resp_as_ordered_f64(&elements[1]).is_some_and(|got| {
                                        floats_approx_eq(got.get(), exp_s.get())
                                    }) =>
                            {
                                ReplyMatch::Match
                            }
                            _ => ReplyMatch::Mismatch(format!(
                                "{cmd_upper} WITHSCORE: got {reply:?}, expected [{r}, {}]",
                                exp_s.get()
                            )),
                        }
                    } else if reply.as_int() == Some(r as i64) {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch(format!(
                            "{cmd_upper}: got {reply:?}, expected Int({r})"
                        ))
                    }
                }
                other => ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: non-zset type {}",
                    other.type_name()
                )),
            }
        }
        "ZRANGE" | "ZREVRANGE" | "ZRANGEBYSCORE" | "ZREVRANGEBYSCORE" | "ZRANGEBYLEX"
        | "ZREVRANGEBYLEX" => {
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Array, got {reply:?}"));
            };
            if elements.is_empty() && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: non-empty array for absent/expired key"
                ));
            }
            match &entry.unwrap().value {
                KvValue::ZSet(z) => match eval_zrange(z, cmd_upper, args) {
                    Ok((expected, true)) => check_scored_pairs_reply(cmd_upper, &expected, reply),
                    Ok((expected, false)) => {
                        if elements.len() != expected.len() {
                            return ReplyMatch::Mismatch(format!(
                                "{cmd_upper}: len {} != expected {}",
                                elements.len(),
                                expected.len()
                            ));
                        }
                        for (i, (got, &(exp_m, _))) in
                            elements.iter().zip(expected.iter()).enumerate()
                        {
                            if got.as_bulk().map(ByteStr::as_bytes) != Some(exp_m) {
                                return ReplyMatch::Mismatch(format!(
                                    "{cmd_upper}[{i}]: member mismatch"
                                ));
                            }
                        }
                        ReplyMatch::Match
                    }
                    Err(e) => ReplyMatch::Mismatch(format!("{cmd_upper}: {e}")),
                },
                other => ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: non-zset type {}",
                    other.type_name()
                )),
            }
        }
        "ZSCAN" => {
            if args.len() < 2 || !is_valid_scan_cursor(args[1].as_bytes()) {
                return ReplyMatch::Mismatch("ZSCAN: invalid arity or cursor".into());
            }
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!(
                    "ZSCAN: expected 2-element Array, got {reply:?}"
                ));
            };
            if elements.len() != 2 {
                return ReplyMatch::Mismatch("ZSCAN: malformed cursor/items pair".into());
            }
            let Some(next_cursor) = elements[0].as_bulk() else {
                return ReplyMatch::Mismatch("ZSCAN: cursor is not Bulk".into());
            };
            if !is_valid_scan_cursor(next_cursor.as_bytes()) {
                return ReplyMatch::Mismatch(format!(
                    "ZSCAN: invalid next_cursor {:?}",
                    next_cursor
                ));
            }
            let RespValue::Array { elements: items } = &elements[1] else {
                return ReplyMatch::Mismatch("ZSCAN: items payload is not Array".into());
            };

            let mut match_pat: Option<&[u8]> = None;
            let mut no_scores = false;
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
                    } else if tok.eq_ignore_ascii_case("NOSCORES") {
                        no_scores = true;
                        i += 1;
                        continue;
                    }
                }
                i += 1;
            }

            if items.is_empty() {
                if !is_plausibly_alive(entry, wall_range_ms) {
                    return if next_cursor.as_bytes() == b"0" {
                        ReplyMatch::Match
                    } else {
                        ReplyMatch::Mismatch(format!(
                            "ZSCAN: non-zero next_cursor {:?} for absent/expired key",
                            next_cursor
                        ))
                    };
                }
                return if is_plausibly_expired(entry, wall_range_ms)
                    || entry.is_some_and(|e| matches!(e.value, KvValue::ZSet(_)))
                {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch("ZSCAN: empty reply for non-zset key".into())
                };
            }

            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(
                    "ZSCAN: non-empty reply for absent/expired key".into(),
                );
            }
            let KvValue::ZSet(z) = &entry.unwrap().value else {
                return ReplyMatch::Mismatch(format!(
                    "ZSCAN: non-zset type {}",
                    entry.unwrap().value.type_name()
                ));
            };
            if no_scores {
                for elem in items {
                    let Some(m) = elem.as_bulk() else {
                        return ReplyMatch::Mismatch("ZSCAN: non-bulk member".into());
                    };
                    if let Some(pat) = match_pat {
                        if !glob_match(pat, m.as_bytes()) {
                            return ReplyMatch::Mismatch(
                                "ZSCAN: member does not match MATCH pattern".into(),
                            );
                        }
                    }
                    if !z.contains(m.as_bytes()) {
                        return ReplyMatch::Mismatch("ZSCAN: returned absent member".into());
                    }
                }
            } else {
                if !items.len().is_multiple_of(2) {
                    return ReplyMatch::Mismatch("ZSCAN: odd items length".into());
                }
                for pair in items.chunks_exact(2) {
                    let Some(m) = pair[0].as_bulk() else {
                        return ReplyMatch::Mismatch("ZSCAN: non-bulk member".into());
                    };
                    if let Some(pat) = match_pat {
                        if !glob_match(pat, m.as_bytes()) {
                            return ReplyMatch::Mismatch(
                                "ZSCAN: member does not match MATCH pattern".into(),
                            );
                        }
                    }
                    let Some(exp_score) = z.score(m.as_bytes()) else {
                        return ReplyMatch::Mismatch("ZSCAN: returned absent member".into());
                    };
                    let Some(got_score) = resp_as_ordered_f64(&pair[1]) else {
                        return ReplyMatch::Mismatch("ZSCAN: invalid score element".into());
                    };
                    if !floats_approx_eq(got_score.get(), exp_score.get()) {
                        return ReplyMatch::Mismatch(format!(
                            "ZSCAN: score mismatch got {} != expected {}",
                            got_score.get(),
                            exp_score.get()
                        ));
                    }
                }
            }
            ReplyMatch::Match
        }
        _ => ReplyMatch::Mismatch(format!("unsupported zset read command {cmd_upper}")),
    }
}

struct ParsedBZMPop<'a> {
    keys: &'a [ByteStr],
    is_min: bool,
    count: usize,
}

fn parse_bzmpop_args(args: &[ByteStr]) -> Result<ParsedBZMPop<'_>, ModelError> {
    if args.len() < 4 {
        return Err(ModelError::InvalidArity("BZMPOP".into()));
    }
    if parse_blocking_timeout_secs(&args[0]).is_none() {
        return Err(ModelError::InvalidArgument("BZMPOP invalid timeout".into()));
    }
    let numkeys = parse_valkey_i64(args[1].as_bytes())
        .and_then(|n| {
            if n >= 1 {
                usize::try_from(n).ok()
            } else {
                None
            }
        })
        .ok_or_else(|| ModelError::InvalidArgument("BZMPOP invalid numkeys".into()))?;
    let where_idx = 2usize
        .checked_add(numkeys)
        .ok_or_else(|| ModelError::InvalidArgument("BZMPOP numkeys overflow".into()))?;
    if where_idx >= args.len() {
        return Err(ModelError::InvalidArity("BZMPOP missing MIN|MAX".into()));
    }
    let Some(where_tok) = args[where_idx].as_str() else {
        return Err(ModelError::InvalidArgument("BZMPOP invalid MIN|MAX".into()));
    };
    let is_min = if where_tok.eq_ignore_ascii_case("MIN") {
        true
    } else if where_tok.eq_ignore_ascii_case("MAX") {
        false
    } else {
        return Err(ModelError::InvalidArgument(format!(
            "BZMPOP expected MIN or MAX, got {where_tok}"
        )));
    };
    let mut count: Option<usize> = None;
    let mut j = where_idx + 1;
    while j < args.len() {
        let Some(opt) = args[j].as_str() else {
            return Err(ModelError::InvalidArgument(
                "BZMPOP non-UTF-8 option".into(),
            ));
        };
        if count.is_none() && opt.eq_ignore_ascii_case("COUNT") && j + 1 < args.len() {
            let c = parse_valkey_i64(args[j + 1].as_bytes())
                .and_then(|n| {
                    if n >= 1 {
                        usize::try_from(n).ok()
                    } else {
                        None
                    }
                })
                .ok_or_else(|| ModelError::InvalidArgument("BZMPOP invalid COUNT".into()))?;
            count = Some(c);
            j += 2;
        } else {
            return Err(ModelError::InvalidArgument(format!(
                "BZMPOP unsupported option {opt}"
            )));
        }
    }
    Ok(ParsedBZMPop {
        keys: &args[2..where_idx],
        is_min,
        count: count.unwrap_or(1),
    })
}

/// Extracts key slices from `BZMPOP timeout numkeys key [key ...] MIN|MAX [COUNT n]`.
pub(crate) fn extract_bzmpop_keys(args: &[ByteStr]) -> Vec<&[u8]> {
    let Some(numkeys) = args
        .get(1)
        .and_then(|a| parse_valkey_i64(a.as_bytes()))
        .and_then(|n| {
            if n >= 1 {
                usize::try_from(n).ok()
            } else {
                None
            }
        })
    else {
        return Vec::new();
    };
    let Some(end) = 2usize.checked_add(numkeys) else {
        return Vec::new();
    };
    if args.len() < end {
        return Vec::new();
    }
    args[2..end].iter().map(ByteStr::as_bytes).collect()
}

/// Validates a mutated Sorted Set command reply against `prev_state -> next_state`.
pub fn check_write_reply(
    prev_state: &KvState,
    next_state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    if matches!(cmd_upper, "BZPOPMIN" | "BZPOPMAX") {
        if args.len() < 2 {
            return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid arity"));
        }
        let keys = &args[..args.len() - 1];
        let RespValue::Array { elements } = reply else {
            return ReplyMatch::Mismatch(format!(
                "{cmd_upper}: expected 3-element Array, got {reply:?}"
            ));
        };
        if elements.len() != 3 {
            return ReplyMatch::Mismatch(format!(
                "{cmd_upper}: expected 3-element Array, got len {}",
                elements.len()
            ));
        }
        let (Some(got_key), Some(got_member), Some(got_score)) = (
            elements[0].as_bulk(),
            elements[1].as_bulk(),
            resp_as_ordered_f64(&elements[2]),
        ) else {
            return ReplyMatch::Mismatch(format!(
                "{cmd_upper}: expected [Bulk(key), Bulk(member), float(score)], got {reply:?}"
            ));
        };
        let Some(key_pos) = keys.iter().position(|k| k.as_bytes() == got_key.as_bytes()) else {
            return ReplyMatch::Mismatch(format!(
                "{cmd_upper}: popped key {:?} is not in argument list",
                got_key
            ));
        };
        for earlier in &keys[..key_pos] {
            if !is_plausibly_expired(prev_state.get(db, earlier.as_bytes()), wall_range_ms) {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: popped key {:?}, but earlier key {:?} was definitely alive",
                    got_key, earlier
                ));
            }
        }
        let Some(KvEntry {
            value: KvValue::ZSet(prev_z),
            ..
        }) = prev_state.get(db, got_key.as_bytes())
        else {
            return ReplyMatch::Mismatch(format!(
                "{cmd_upper}: mutated without prev zset for {:?}",
                got_key
            ));
        };
        let expected = if cmd_upper == "BZPOPMIN" {
            prev_z.ordered.first()
        } else {
            prev_z.ordered.last()
        };
        let Some((exp_score, exp_member)) = expected else {
            return ReplyMatch::Mismatch(format!("{cmd_upper}: prev zset was empty"));
        };
        if got_member.as_bytes() != exp_member.as_slice()
            || !floats_approx_eq(got_score.get(), exp_score.get())
        {
            return ReplyMatch::Mismatch(format!(
                "{cmd_upper}: got ({got_member:?}, {}), expected ({:?}, {})",
                got_score.get(),
                ByteStr::new(exp_member.clone()),
                exp_score.get()
            ));
        }
        let next_len = match next_state.get(db, got_key.as_bytes()) {
            Some(KvEntry {
                value: KvValue::ZSet(z),
                ..
            }) => z.len(),
            None => 0,
            Some(other) => {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: next state non-zset {}",
                    other.value.type_name()
                ));
            }
        };
        if next_len + 1 != prev_z.len() {
            return ReplyMatch::Mismatch(format!(
                "{cmd_upper}: next len {next_len} != prev len {} - 1",
                prev_z.len()
            ));
        }
        return ReplyMatch::Match;
    }

    if cmd_upper == "BZMPOP" {
        let Ok(parsed) = parse_bzmpop_args(args) else {
            return ReplyMatch::Mismatch("BZMPOP: invalid args".into());
        };
        let RespValue::Array { elements } = reply else {
            return ReplyMatch::Mismatch(format!(
                "BZMPOP: expected 2-element Array, got {reply:?}"
            ));
        };
        if elements.len() != 2 {
            return ReplyMatch::Mismatch(format!(
                "BZMPOP: expected 2-element Array, got len {}",
                elements.len()
            ));
        }
        let Some(got_key) = elements[0].as_bulk() else {
            return ReplyMatch::Mismatch(format!(
                "BZMPOP: expected Bulk key at [0], got {:?}",
                elements[0]
            ));
        };
        let RespValue::Array { elements: pairs } = &elements[1] else {
            return ReplyMatch::Mismatch(format!(
                "BZMPOP: expected Array of pairs at [1], got {:?}",
                elements[1]
            ));
        };
        let Some(key_pos) = parsed
            .keys
            .iter()
            .position(|k| k.as_bytes() == got_key.as_bytes())
        else {
            return ReplyMatch::Mismatch(format!(
                "BZMPOP: popped key {:?} is not in argument list",
                got_key
            ));
        };
        for earlier in &parsed.keys[..key_pos] {
            if !is_plausibly_expired(prev_state.get(db, earlier.as_bytes()), wall_range_ms) {
                return ReplyMatch::Mismatch(format!(
                    "BZMPOP: popped key {:?}, but earlier key {:?} was definitely alive",
                    got_key, earlier
                ));
            }
        }
        let Some(KvEntry {
            value: KvValue::ZSet(prev_z),
            ..
        }) = prev_state.get(db, got_key.as_bytes())
        else {
            return ReplyMatch::Mismatch(format!(
                "BZMPOP: mutated without prev zset for {:?}",
                got_key
            ));
        };
        let take_n = parsed.count.min(prev_z.len());
        let expected: Vec<(&[u8], OrderedF64)> = if parsed.is_min {
            prev_z
                .ordered
                .iter()
                .take(take_n)
                .map(|(sc, m)| (m.as_slice(), *sc))
                .collect()
        } else {
            prev_z
                .ordered
                .iter()
                .rev()
                .take(take_n)
                .map(|(sc, m)| (m.as_slice(), *sc))
                .collect()
        };
        if pairs.len() != expected.len() {
            return ReplyMatch::Mismatch(format!(
                "BZMPOP: popped {} pairs != expected {}",
                pairs.len(),
                expected.len()
            ));
        }
        for (i, (pair_val, &(exp_m, exp_s))) in pairs.iter().zip(expected.iter()).enumerate() {
            let RespValue::Array { elements: pair } = pair_val else {
                return ReplyMatch::Mismatch(format!("BZMPOP[{i}]: expected 2-element pair"));
            };
            if pair.len() != 2
                || pair[0].as_bulk().map(ByteStr::as_bytes) != Some(exp_m)
                || !resp_as_ordered_f64(&pair[1])
                    .is_some_and(|got| floats_approx_eq(got.get(), exp_s.get()))
            {
                return ReplyMatch::Mismatch(format!(
                    "BZMPOP[{i}]: pair mismatch (got {pair:?}, expected ({:?}, {}))",
                    ByteStr::new(exp_m.to_vec()),
                    exp_s.get()
                ));
            }
        }
        let next_len = match next_state.get(db, got_key.as_bytes()) {
            Some(KvEntry {
                value: KvValue::ZSet(z),
                ..
            }) => z.len(),
            None => 0,
            Some(other) => {
                return ReplyMatch::Mismatch(format!(
                    "BZMPOP: next state non-zset {}",
                    other.value.type_name()
                ));
            }
        };
        if next_len + take_n != prev_z.len() {
            return ReplyMatch::Mismatch(format!(
                "BZMPOP: next len {next_len} != prev len {} - {take_n}",
                prev_z.len()
            ));
        }
        return ReplyMatch::Match;
    }

    let Some(key) = args.first().map(ByteStr::as_bytes) else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: missing key"));
    };
    let prev_entry = prev_state.get(db, key);
    let prev_zset = match prev_entry {
        Some(KvEntry {
            value: KvValue::ZSet(z),
            ..
        }) => Some(z),
        _ => None,
    };
    let next_zset = match next_state.get(db, key) {
        Some(KvEntry {
            value: KvValue::ZSet(z),
            ..
        }) => Some(z),
        _ => None,
    };

    match cmd_upper {
        "ZADD" => {
            let Ok((flags, pairs)) = parse_zadd_args(args) else {
                return ReplyMatch::Mismatch("ZADD: invalid args".into());
            };
            let check_from = |base: Option<&ZSetModel>| -> bool {
                let mut sim = base.cloned().unwrap_or_default();
                let Ok(outcome) = simulate_zadd(&mut sim, flags, &pairs) else {
                    return false;
                };
                if flags.incr {
                    match outcome.incr_result {
                        None => reply.is_nil(),
                        Some(sc) => resp_as_ordered_f64(reply) == Some(sc),
                    }
                } else {
                    let expected = if flags.ch {
                        outcome.added + outcome.changed
                    } else {
                        outcome.added
                    } as i64;
                    reply.as_int() == Some(expected)
                }
            };
            if (is_plausibly_alive(prev_entry, wall_range_ms) && check_from(prev_zset))
                || (is_plausibly_expired(prev_entry, wall_range_ms) && check_from(None))
            {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("ZADD: reply {reply:?} does not match transition"))
            }
        }
        "ZINCRBY" => {
            if args.len() != 3 {
                return ReplyMatch::Mismatch("ZINCRBY: invalid arity".into());
            }
            let Some(got) = resp_as_ordered_f64(reply) else {
                return ReplyMatch::Mismatch(format!("ZINCRBY: expected float, got {reply:?}"));
            };
            match next_zset.and_then(|z| z.score(args[2].as_bytes())) {
                Some(exp) if exp == got => ReplyMatch::Match,
                exp => {
                    ReplyMatch::Mismatch(format!("ZINCRBY: got {}, expected {exp:?}", got.get()))
                }
            }
        }
        "ZREM" | "ZREMRANGEBYRANK" | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int, got {reply:?}"));
            };
            let prev_len = prev_zset.map_or(0, ZSetModel::len);
            let next_len = next_zset.map_or(0, ZSetModel::len);
            let removed = prev_len.saturating_sub(next_len) as i64;
            if got == removed {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("{cmd_upper}: got {got}, expected {removed}"))
            }
        }
        "ZPOPMIN" | "ZPOPMAX" => {
            let Some(prev) = prev_zset else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: mutated without prev zset"));
            };
            let count = match args.get(1) {
                None => 1usize,
                Some(a) => {
                    match parse_valkey_i64(a.as_bytes()).and_then(|c| usize::try_from(c).ok()) {
                        Some(c) => c,
                        None => return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid count")),
                    }
                }
            };
            let take_n = count.min(prev.len());
            let expected: Vec<(&[u8], OrderedF64)> = if cmd_upper == "ZPOPMIN" {
                prev.ordered
                    .iter()
                    .take(take_n)
                    .map(|(sc, m)| (m.as_slice(), *sc))
                    .collect()
            } else {
                prev.ordered
                    .iter()
                    .rev()
                    .take(take_n)
                    .map(|(sc, m)| (m.as_slice(), *sc))
                    .collect()
            };
            check_scored_pairs_reply(cmd_upper, &expected, reply)
        }
        _ => ReplyMatch::Mismatch(format!("unsupported zset write command {cmd_upper}")),
    }
}

/// Checks whether a non-mutating Sorted Set write reply is valid at `state`.
pub fn is_valid_noop(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    if matches!(cmd_upper, "BZPOPMIN" | "BZPOPMAX") {
        return args.len() >= 2
            && reply.is_nil()
            && args[..args.len() - 1]
                .iter()
                .all(|k| is_plausibly_expired(state.get(db, k.as_bytes()), wall_range_ms));
    }
    if cmd_upper == "BZMPOP" {
        return reply.is_nil()
            && parse_bzmpop_args(args).is_ok_and(|p| {
                p.keys
                    .iter()
                    .all(|k| is_plausibly_expired(state.get(db, k.as_bytes()), wall_range_ms))
            });
    }

    let Some(key) = args.first().map(ByteStr::as_bytes) else {
        return false;
    };
    let entry = state.get(db, key);
    let zset = match entry {
        Some(KvEntry {
            value: KvValue::ZSet(z),
            ..
        }) => Some(z),
        _ => None,
    };

    match cmd_upper {
        "ZADD" => {
            let Ok((flags, pairs)) = parse_zadd_args(args) else {
                return false;
            };
            let check_noop = |base: Option<&ZSetModel>| -> bool {
                let mut sim = base.cloned().unwrap_or_default();
                let Ok(outcome) = simulate_zadd(&mut sim, flags, &pairs) else {
                    return false;
                };
                if outcome.added != 0 || outcome.changed != 0 {
                    return false;
                }
                if flags.incr {
                    match outcome.incr_result {
                        None => reply.is_nil(),
                        Some(sc) => resp_as_ordered_f64(reply) == Some(sc),
                    }
                } else {
                    reply.as_int() == Some(0)
                }
            };
            (is_plausibly_alive(entry, wall_range_ms) && check_noop(zset))
                || (is_plausibly_expired(entry, wall_range_ms) && check_noop(None))
        }
        "ZREM" => {
            if args.len() < 2 || reply.as_int() != Some(0) {
                return false;
            }
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            zset.is_some_and(|z| args[1..].iter().all(|m| !z.contains(m.as_bytes())))
        }
        "ZPOPMIN" | "ZPOPMAX" => {
            if !matches!(reply, RespValue::Array { elements } if elements.is_empty()) {
                return false;
            }
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            args.get(1).and_then(|a| parse_valkey_i64(a.as_bytes())) == Some(0)
        }
        "ZREMRANGEBYRANK" | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" => {
            if args.len() != 3 || reply.as_int() != Some(0) {
                return false;
            }
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            let range_cmd = match cmd_upper {
                "ZREMRANGEBYRANK" => "ZRANGE",
                "ZREMRANGEBYSCORE" => "ZRANGEBYSCORE",
                "ZREMRANGEBYLEX" => "ZRANGEBYLEX",
                _ => return false,
            };
            zset.is_some_and(|z| eval_zrange(z, range_cmd, args).is_ok_and(|(v, _)| v.is_empty()))
        }
        _ => false,
    }
}

/// Checks whether `-ERR` on a Sorted Set command is state-valid or argument-valid.
pub fn is_valid_err(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    match cmd_upper {
        "ZADD" => {
            let Ok((flags, pairs)) = parse_zadd_args(args) else {
                return true;
            };
            if !flags.incr {
                return false;
            }
            let entry = state.get(db, args[0].as_bytes());
            if !is_plausibly_alive(entry, wall_range_ms) {
                return false;
            }
            if let Some(KvEntry {
                value: KvValue::ZSet(z),
                ..
            }) = entry
            {
                let mut sim = z.clone();
                return simulate_zadd(&mut sim, flags, &pairs).is_err();
            }
            false
        }
        "ZINCRBY" => {
            if args.len() != 3 {
                return true;
            }
            let Some(delta) = OrderedF64::parse_valkey(args[1].as_bytes()) else {
                return true;
            };
            let entry = state.get(db, args[0].as_bytes());
            if !is_plausibly_alive(entry, wall_range_ms) {
                return false;
            }
            if let Some(KvEntry {
                value: KvValue::ZSet(z),
                ..
            }) = entry
            {
                if let Some(old) = z.score(args[2].as_bytes()) {
                    return (old.get() + delta.get()).is_nan();
                }
            }
            false
        }
        "ZPOPMIN" | "ZPOPMAX" => args
            .get(1)
            .is_some_and(|a| parse_valkey_i64(a.as_bytes()).is_none_or(|c| c < 0)),
        "BZPOPMIN" | "BZPOPMAX" => {
            args.len() < 2 || args.last().and_then(parse_blocking_timeout_secs).is_none()
        }
        "BZMPOP" => parse_bzmpop_args(args).is_err(),
        "ZCOUNT" => {
            args.len() != 3
                || ScoreBound::parse(args[1].as_bytes()).is_none()
                || ScoreBound::parse(args[2].as_bytes()).is_none()
        }
        "ZLEXCOUNT" => {
            args.len() != 3
                || LexBound::parse(args[1].as_bytes()).is_none()
                || LexBound::parse(args[2].as_bytes()).is_none()
        }
        "ZRANGE" | "ZREVRANGE" | "ZRANGEBYSCORE" | "ZREVRANGEBYSCORE" | "ZRANGEBYLEX"
        | "ZREVRANGEBYLEX" => eval_zrange(&ZSetModel::new(), cmd_upper, args).is_err(),
        "ZSCAN" => has_invalid_scan_args(args, true, false, false, true),
        _ => false,
    }
}
