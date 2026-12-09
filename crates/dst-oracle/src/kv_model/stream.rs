// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Stream (`StreamId`, `StreamModel`, `ConsumerGroupModel`, `PelEntry`) and command family model
//! (`XADD`, `XLEN`, `XRANGE`, `XREVRANGE`, `XDEL`, `XTRIM`, `XGROUP`, `XREAD`, `XREADGROUP`,
//! `XACK`, `XPENDING`, `XCLAIM`, `XSETID`).

use super::expiry::{is_plausibly_alive, is_plausibly_expired};
use super::{
    parse_valkey_i64, resp_is_ok, DbId, KvEntry, KvState, KvValue, ModelError, ReplyMatch,
};
use dst_schema::{ByteStr, RespValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Canonical Valkey stream entry identifier `<ms>-<seq>`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId {
    pub ms: u64,
    pub seq: u64,
}

impl StreamId {
    pub const ZERO: Self = Self { ms: 0, seq: 0 };
    pub const MAX: Self = Self {
        ms: u64::MAX,
        seq: u64::MAX,
    };

    pub const fn new(ms: u64, seq: u64) -> Self {
        Self { ms, seq }
    }

    pub fn is_zero(self) -> bool {
        self.ms == 0 && self.seq == 0
    }

    pub fn checked_inc(self) -> Option<Self> {
        if self.seq < u64::MAX {
            Some(Self {
                ms: self.ms,
                seq: self.seq + 1,
            })
        } else if self.ms < u64::MAX {
            Some(Self {
                ms: self.ms + 1,
                seq: 0,
            })
        } else {
            None
        }
    }

    pub fn checked_dec(self) -> Option<Self> {
        if self.seq > 0 {
            Some(Self {
                ms: self.ms,
                seq: self.seq - 1,
            })
        } else if self.ms > 0 {
            Some(Self {
                ms: self.ms - 1,
                seq: u64::MAX,
            })
        } else {
            None
        }
    }

    /// Parses `<ms>-<seq>` or `<ms>` (defaulting `seq` to `default_seq`).
    pub fn parse_with_default_seq(bytes: &[u8], default_seq: u64) -> Option<Self> {
        let s = std::str::from_utf8(bytes).ok()?;
        if s.is_empty() {
            return None;
        }
        if let Some((ms_s, seq_s)) = s.split_once('-') {
            if ms_s.is_empty()
                || seq_s.is_empty()
                || !ms_s.bytes().all(|b| b.is_ascii_digit())
                || !seq_s.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            Some(Self {
                ms: ms_s.parse::<u64>().ok()?,
                seq: seq_s.parse::<u64>().ok()?,
            })
        } else {
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(Self {
                ms: s.parse::<u64>().ok()?,
                seq: default_seq,
            })
        }
    }

    /// Parses a strict stream ID (`<ms>-<seq>` or `<ms>` with `seq = 0`).
    pub fn parse_strict(bytes: &[u8]) -> Option<Self> {
        Self::parse_with_default_seq(bytes, 0)
    }

    /// Parses a range start bound (`-`, `+`, `(<id>`, `<ms>-<seq>`, or `<ms>`).
    pub fn parse_range_start(bytes: &[u8]) -> Option<Self> {
        if bytes == b"-" {
            return Some(Self::ZERO);
        }
        if bytes == b"+" {
            return Some(Self::MAX);
        }
        if let Some(rest) = bytes.strip_prefix(b"(") {
            return Self::parse_with_default_seq(rest, 0)?.checked_inc();
        }
        Self::parse_with_default_seq(bytes, 0)
    }

    /// Parses a range end bound (`-`, `+`, `(<id>`, `<ms>-<seq>`, or `<ms>`).
    pub fn parse_range_end(bytes: &[u8]) -> Option<Self> {
        if bytes == b"-" {
            return Some(Self::ZERO);
        }
        if bytes == b"+" {
            return Some(Self::MAX);
        }
        if let Some(rest) = bytes.strip_prefix(b"(") {
            return Self::parse_with_default_seq(rest, 0)?.checked_dec();
        }
        Self::parse_with_default_seq(bytes, u64::MAX)
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.ms, self.seq)
    }
}

/// Pending Entries List (PEL) metadata for one unacknowledged stream entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PelEntry {
    pub consumer: Vec<u8>,
    pub delivery_time_ms: i64,
    pub delivery_count: u64,
}

/// Stream consumer group state matching Valkey's `streamCG` (`src/stream.h`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumerGroupModel {
    pub last_delivered_id: StreamId,
    pub entries_read: Option<u64>,
    pub pel: BTreeMap<StreamId, PelEntry>,
    pub consumers: BTreeMap<Vec<u8>, BTreeSet<StreamId>>,
}

impl ConsumerGroupModel {
    pub fn new(last_delivered_id: StreamId, entries_read: Option<u64>) -> Self {
        Self {
            last_delivered_id,
            entries_read,
            pel: BTreeMap::new(),
            consumers: BTreeMap::new(),
        }
    }

    /// Inserts or reassigns a PEL entry for `id` owned by `consumer`.
    pub fn upsert_pel(
        &mut self,
        id: StreamId,
        consumer: Vec<u8>,
        delivery_time_ms: i64,
        delivery_count: u64,
    ) {
        if let Some(prev) = self.pel.get(&id) {
            if prev.consumer != consumer {
                if let Some(old_set) = self.consumers.get_mut(&prev.consumer) {
                    old_set.remove(&id);
                }
            }
        }
        self.consumers
            .entry(consumer.clone())
            .or_default()
            .insert(id);
        self.pel.insert(
            id,
            PelEntry {
                consumer,
                delivery_time_ms,
                delivery_count,
            },
        );
    }

    /// Removes `id` from both group and consumer PELs. Returns `true` if removed.
    pub fn ack_id(&mut self, id: StreamId) -> bool {
        if let Some(entry) = self.pel.remove(&id) {
            if let Some(cset) = self.consumers.get_mut(&entry.consumer) {
                cset.remove(&id);
            }
            true
        } else {
            false
        }
    }
}

/// Field/value payload of a single stream entry.
pub type StreamFields = Vec<(Vec<u8>, Vec<u8>)>;

type ExpectedStreamEntry<'a> = (StreamId, Option<&'a [(Vec<u8>, Vec<u8>)]>);
type ExpectedReadStream<'a> = (&'a [u8], Vec<ExpectedStreamEntry<'a>>);

/// Full Valkey stream state including entries, monotonic metadata, and consumer groups.
///
/// Unlike List/Hash/Set/ZSet, Valkey never auto-deletes an empty Stream on `XDEL`/`XTRIM`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamModel {
    pub entries: BTreeMap<StreamId, StreamFields>,
    pub last_generated_id: StreamId,
    pub max_deleted_entry_id: StreamId,
    pub entries_added: u64,
    pub groups: BTreeMap<Vec<u8>, ConsumerGroupModel>,
}

impl StreamModel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn apply_trim(&mut self, trim: &TrimSpec) -> usize {
        let mut removed_ids = Vec::new();
        match trim.strategy {
            TrimStrategy::MaxLen(maxlen) => {
                while self.entries.len() > maxlen {
                    if let Some((id, _)) = self.entries.pop_first() {
                        removed_ids.push(id);
                    } else {
                        break;
                    }
                }
            }
            TrimStrategy::MinId(min_id) => {
                while let Some(&first_id) = self.entries.keys().next() {
                    if first_id < min_id {
                        self.entries.pop_first();
                        removed_ids.push(first_id);
                    } else {
                        break;
                    }
                }
            }
        }
        if trim.del_ref {
            for id in &removed_ids {
                for g in self.groups.values_mut() {
                    g.ack_id(*id);
                }
            }
        }
        removed_ids.len()
    }
}

#[derive(Clone, Copy, Debug)]
enum TrimStrategy {
    MaxLen(usize),
    MinId(StreamId),
}

#[derive(Clone, Copy, Debug)]
struct TrimSpec {
    strategy: TrimStrategy,
    del_ref: bool,
}

#[derive(Clone, Debug)]
enum XAddIdSpec {
    Auto,
    AutoSeq(u64),
    Explicit(StreamId),
}

#[derive(Clone, Debug)]
struct ParsedXAdd<'a> {
    no_mkstream: bool,
    trim: Option<TrimSpec>,
    id_spec: XAddIdSpec,
    fields: Vec<(&'a [u8], &'a [u8])>,
}

fn parse_trim_options(
    args: &[ByteStr],
    start_idx: usize,
) -> Result<(Option<TrimSpec>, usize), ModelError> {
    let mut i = start_idx;
    let mut del_ref = false;
    while i < args.len() {
        let Some(tok) = args[i].as_str() else {
            break;
        };
        if tok.eq_ignore_ascii_case("KEEPREF") || tok.eq_ignore_ascii_case("ACKED") {
            i += 1;
        } else if tok.eq_ignore_ascii_case("DELREF") {
            del_ref = true;
            i += 1;
        } else {
            break;
        }
    }

    let Some(tok) = args.get(i).and_then(ByteStr::as_str) else {
        return Ok((None, i));
    };
    let is_maxlen = tok.eq_ignore_ascii_case("MAXLEN");
    let is_minid = tok.eq_ignore_ascii_case("MINID");
    if !is_maxlen && !is_minid {
        return Ok((None, i));
    }
    i += 1;

    if let Some(op) = args.get(i).and_then(ByteStr::as_str) {
        if op == "=" || op == "~" {
            i += 1;
        }
    }
    let Some(thresh_arg) = args.get(i) else {
        return Err(ModelError::InvalidArity("stream trim threshold".into()));
    };
    let strategy = if is_maxlen {
        let n = parse_valkey_i64(thresh_arg.as_bytes())
            .ok_or_else(|| ModelError::InvalidArgument("MAXLEN invalid threshold".into()))?;
        if n < 0 {
            return Err(ModelError::InvalidArgument(
                "MAXLEN threshold must be non-negative".into(),
            ));
        }
        TrimStrategy::MaxLen(n as usize)
    } else {
        let id = StreamId::parse_strict(thresh_arg.as_bytes())
            .ok_or_else(|| ModelError::InvalidArgument("MINID invalid stream ID".into()))?;
        TrimStrategy::MinId(id)
    };
    i += 1;

    if args
        .get(i)
        .and_then(ByteStr::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("LIMIT"))
    {
        let Some(lim_arg) = args.get(i + 1) else {
            return Err(ModelError::InvalidArity("stream trim LIMIT".into()));
        };
        let lim = parse_valkey_i64(lim_arg.as_bytes())
            .ok_or_else(|| ModelError::InvalidArgument("invalid trim LIMIT".into()))?;
        if lim < 0 {
            return Err(ModelError::InvalidArgument(
                "trim LIMIT must be non-negative".into(),
            ));
        }
        i += 2;
    }

    Ok((Some(TrimSpec { strategy, del_ref }), i))
}

fn parse_xadd(args: &[ByteStr]) -> Result<ParsedXAdd<'_>, ModelError> {
    if args.len() < 4 {
        return Err(ModelError::InvalidArity("XADD".into()));
    }
    let mut i = 1;
    let mut no_mkstream = false;
    let mut trim = None;

    loop {
        let Some(tok) = args.get(i).and_then(ByteStr::as_str) else {
            break;
        };
        if tok.eq_ignore_ascii_case("NOMKSTREAM") {
            no_mkstream = true;
            i += 1;
        } else if tok.eq_ignore_ascii_case("MAXLEN")
            || tok.eq_ignore_ascii_case("MINID")
            || tok.eq_ignore_ascii_case("KEEPREF")
            || tok.eq_ignore_ascii_case("DELREF")
            || tok.eq_ignore_ascii_case("ACKED")
        {
            let (t, next_i) = parse_trim_options(args, i)?;
            if t.is_some() {
                trim = t;
            }
            if next_i == i {
                break;
            }
            i = next_i;
        } else {
            break;
        }
    }

    let Some(id_arg) = args.get(i) else {
        return Err(ModelError::InvalidArity("XADD missing ID".into()));
    };
    let id_spec = if id_arg.as_bytes() == b"*" {
        XAddIdSpec::Auto
    } else if let Some(s) = id_arg.as_str() {
        if let Some(ms_part) = s.strip_suffix("-*") {
            if ms_part.is_empty() || !ms_part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ModelError::InvalidArgument("XADD invalid ms-* ID".into()));
            }
            let ms = ms_part
                .parse::<u64>()
                .map_err(|_| ModelError::InvalidArgument("XADD invalid ms".into()))?;
            XAddIdSpec::AutoSeq(ms)
        } else {
            let id = StreamId::parse_strict(id_arg.as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("XADD invalid ID".into()))?;
            if id.is_zero() {
                return Err(ModelError::InvalidArgument(
                    "The ID specified in XADD must be greater than 0-0".into(),
                ));
            }
            XAddIdSpec::Explicit(id)
        }
    } else {
        return Err(ModelError::InvalidArgument("XADD non-UTF-8 ID".into()));
    };
    i += 1;

    let fv = &args[i..];
    if fv.len() < 2 || !fv.len().is_multiple_of(2) {
        return Err(ModelError::InvalidArity("XADD field/value pairs".into()));
    }
    let mut fields = Vec::with_capacity(fv.len() / 2);
    for pair in fv.chunks_exact(2) {
        fields.push((pair[0].as_bytes(), pair[1].as_bytes()));
    }

    Ok(ParsedXAdd {
        no_mkstream,
        trim,
        id_spec,
        fields,
    })
}

fn resolve_xadd_id(
    last_id: StreamId,
    spec: &XAddIdSpec,
    wall_ms: i64,
) -> Result<StreamId, ModelError> {
    match *spec {
        XAddIdSpec::Auto => {
            let now_ms = wall_ms.max(0) as u64;
            if now_ms > last_id.ms {
                Ok(StreamId::new(now_ms, if now_ms == 0 { 1 } else { 0 }))
            } else {
                last_id
                    .checked_inc()
                    .ok_or_else(|| ModelError::InvalidArgument("stream ID exhausted".into()))
            }
        }
        XAddIdSpec::AutoSeq(ms) => {
            if ms < last_id.ms {
                Err(ModelError::InvalidArgument(
                    "XADD ID is smaller than stream top item".into(),
                ))
            } else if ms == last_id.ms {
                let next_seq = if ms == 0 && last_id.seq == 0 {
                    1
                } else {
                    last_id
                        .seq
                        .checked_add(1)
                        .ok_or_else(|| ModelError::InvalidArgument("stream seq overflow".into()))?
                };
                Ok(StreamId::new(ms, next_seq))
            } else {
                Ok(StreamId::new(ms, if ms == 0 { 1 } else { 0 }))
            }
        }
        XAddIdSpec::Explicit(id) => {
            if id <= last_id {
                Err(ModelError::InvalidArgument(
                    "XADD ID is equal or smaller than stream top item".into(),
                ))
            } else {
                Ok(id)
            }
        }
    }
}

pub(crate) struct ParsedXRead<'a> {
    pub(crate) group_consumer: Option<(&'a [u8], &'a [u8])>,
    pub(crate) count: Option<usize>,
    pub(crate) block_ms: Option<u64>,
    pub(crate) noack: bool,
    pub(crate) streams: Vec<(&'a [u8], &'a [u8])>,
}

pub(crate) fn parse_xread<'a>(
    cmd_upper: &str,
    args: &'a [ByteStr],
) -> Result<ParsedXRead<'a>, ModelError> {
    let mut i = 0;
    let mut group_consumer = None;
    let mut count = None;
    let mut block_ms = None;
    let mut noack = false;

    while i < args.len() {
        let Some(tok) = args[i].as_str() else {
            return Err(ModelError::InvalidArgument(format!(
                "{cmd_upper}: non-UTF-8 option"
            )));
        };
        if tok.eq_ignore_ascii_case("GROUP") && cmd_upper == "XREADGROUP" {
            let (Some(g), Some(c)) = (args.get(i + 1), args.get(i + 2)) else {
                return Err(ModelError::InvalidArity("XREADGROUP GROUP".into()));
            };
            group_consumer = Some((g.as_bytes(), c.as_bytes()));
            i += 3;
        } else if tok.eq_ignore_ascii_case("COUNT") {
            let Some(n_arg) = args.get(i + 1) else {
                return Err(ModelError::InvalidArity(format!("{cmd_upper} COUNT")));
            };
            let n = parse_valkey_i64(n_arg.as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument(format!("{cmd_upper} invalid COUNT")))?;
            if n < 0 {
                return Err(ModelError::InvalidArgument(format!(
                    "{cmd_upper} negative COUNT"
                )));
            }
            count = if n == 0 { None } else { Some(n as usize) };
            i += 2;
        } else if tok.eq_ignore_ascii_case("BLOCK") {
            let Some(b_arg) = args.get(i + 1) else {
                return Err(ModelError::InvalidArity(format!("{cmd_upper} BLOCK")));
            };
            let b = parse_valkey_i64(b_arg.as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument(format!("{cmd_upper} invalid BLOCK")))?;
            if b < 0 {
                return Err(ModelError::InvalidArgument(format!(
                    "{cmd_upper} negative BLOCK"
                )));
            }
            block_ms = Some(b as u64);
            i += 2;
        } else if tok.eq_ignore_ascii_case("NOACK") && cmd_upper == "XREADGROUP" {
            noack = true;
            i += 1;
        } else if tok.eq_ignore_ascii_case("STREAMS") {
            i += 1;
            break;
        } else {
            return Err(ModelError::InvalidArgument(format!(
                "{cmd_upper}: unexpected option {tok}"
            )));
        }
    }

    if cmd_upper == "XREADGROUP" && group_consumer.is_none() {
        return Err(ModelError::InvalidArity("XREADGROUP missing GROUP".into()));
    }
    let rest = &args[i..];
    if rest.len() < 2 || !rest.len().is_multiple_of(2) {
        return Err(ModelError::InvalidArity(format!("{cmd_upper} STREAMS")));
    }
    let half = rest.len() / 2;
    let mut streams = Vec::with_capacity(half);
    for k in 0..half {
        let req_id = rest[half + k].as_bytes();
        let valid_id = if cmd_upper == "XREADGROUP" {
            req_id == b">" || StreamId::parse_strict(req_id).is_some()
        } else {
            req_id == b"$" || req_id == b"+" || StreamId::parse_strict(req_id).is_some()
        };
        if !valid_id {
            return Err(ModelError::InvalidArgument(format!(
                "{cmd_upper}: invalid stream ID"
            )));
        }
        streams.push((rest[k].as_bytes(), req_id));
    }
    Ok(ParsedXRead {
        group_consumer,
        count,
        block_ms,
        noack,
        streams,
    })
}

pub(crate) struct ParsedXAutoClaim<'a> {
    pub(crate) key: &'a [u8],
    pub(crate) group: &'a [u8],
    pub(crate) consumer: &'a [u8],
    pub(crate) min_idle: i64,
    pub(crate) start_id: StreamId,
    pub(crate) count: usize,
    pub(crate) justid: bool,
}

pub(crate) fn parse_xautoclaim<'a>(
    args: &'a [ByteStr],
) -> Result<ParsedXAutoClaim<'a>, ModelError> {
    if args.len() < 5 {
        return Err(ModelError::InvalidArity("XAUTOCLAIM".into()));
    }
    let key = args[0].as_bytes();
    let group = args[1].as_bytes();
    let consumer = args[2].as_bytes();
    let raw_min_idle = parse_valkey_i64(args[3].as_bytes())
        .ok_or_else(|| ModelError::InvalidArgument("XAUTOCLAIM invalid min-idle".into()))?;
    let min_idle = raw_min_idle.max(0);
    let start_id = StreamId::parse_range_start(args[4].as_bytes())
        .ok_or_else(|| ModelError::InvalidArgument("XAUTOCLAIM invalid start ID".into()))?;

    let mut count: usize = 100;
    let mut justid = false;
    let mut j = 5;
    while j < args.len() {
        let Some(opt) = args[j].as_str() else {
            return Err(ModelError::InvalidArgument(
                "XAUTOCLAIM non-UTF-8 option".into(),
            ));
        };
        if opt.eq_ignore_ascii_case("COUNT") {
            let Some(c_arg) = args.get(j + 1) else {
                return Err(ModelError::InvalidArity("XAUTOCLAIM COUNT".into()));
            };
            let c = parse_valkey_i64(c_arg.as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("XAUTOCLAIM invalid COUNT".into()))?;
            if c <= 0 {
                return Err(ModelError::InvalidArgument(
                    "XAUTOCLAIM COUNT must be > 0".into(),
                ));
            }
            count = c as usize;
            j += 2;
        } else if opt.eq_ignore_ascii_case("JUSTID") {
            justid = true;
            j += 1;
        } else {
            return Err(ModelError::InvalidArgument(format!(
                "XAUTOCLAIM unknown option {opt}"
            )));
        }
    }

    Ok(ParsedXAutoClaim {
        key,
        group,
        consumer,
        min_idle,
        start_id,
        count,
        justid,
    })
}

/// Extracts stream key names from `XREAD` / `XREADGROUP` arguments for key-access analysis.
pub fn extract_xread_keys(cmd_upper: &str, args: &[ByteStr]) -> Vec<Vec<u8>> {
    match parse_xread(cmd_upper, args) {
        Ok(p) => p.streams.into_iter().map(|(k, _)| k.to_vec()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Returns `true` iff `args` is a valid `XREAD ... BLOCK <ms> ... STREAMS ...` command with at
/// least one `$` or `+` stream ID (which Valkey resolves at block time before waking on newly
/// appended entries).
pub(crate) fn xread_is_blocking_dollar(args: &[ByteStr]) -> bool {
    parse_xread("XREAD", args).is_ok_and(|p| {
        p.block_ms.is_some() && p.streams.iter().any(|(_, id)| *id == b"$" || *id == b"+")
    })
}

/// Fast pre-filter for `XREAD BLOCK ... $`: verifies that every stream entry returned in `reply`
/// actually exists with exact matching fields in `wake_state` (plausibly alive).
pub(crate) fn xread_reply_entries_present(
    wake_state: &KvState,
    db: DbId,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    let Ok(parsed) = parse_xread("XREAD", args) else {
        return false;
    };
    let Some(got_streams) = extract_xread_reply_streams(reply) else {
        return false;
    };
    if got_streams.is_empty() {
        return false;
    }
    let limit = parsed.count.unwrap_or(usize::MAX);
    for &(gk, gitems) in &got_streams {
        if gitems.is_empty() || gitems.len() > limit {
            return false;
        }
        if !parsed.streams.iter().any(|(k, _)| *k == gk) {
            return false;
        }
        let entry = wake_state.get(db, gk);
        if !is_plausibly_alive(entry, wall_range_ms) {
            return false;
        }
        let KvValue::Stream(s) = &entry.unwrap().value else {
            return false;
        };
        for item_val in gitems {
            let RespValue::Array { elements: item } = item_val else {
                return false;
            };
            if item.len() != 2 {
                return false;
            }
            let Some(id) = item[0]
                .as_bulk()
                .and_then(|b| StreamId::parse_strict(b.as_bytes()))
            else {
                return false;
            };
            let Some(exp_fields) = s.entries.get(&id) else {
                return false;
            };
            let RespValue::Array { elements: fv } = &item[1] else {
                return false;
            };
            if fv.len() != exp_fields.len() * 2 {
                return false;
            }
            for (pair, (ef, ev)) in fv.chunks_exact(2).zip(exp_fields.iter()) {
                if pair[0].as_bulk().map(ByteStr::as_bytes) != Some(ef.as_slice())
                    || pair[1].as_bulk().map(ByteStr::as_bytes) != Some(ev.as_slice())
                {
                    return false;
                }
            }
        }
    }
    true
}

/// Validates a woken `XREAD [COUNT n] BLOCK <ms> STREAMS ... $ ...` reply against an atomic
/// `(block_state, wake_state)` pair where `$` IDs were snapshotted at `block_state` (`t_stream.c:2554`)
/// and entries were delivered from `wake_state`.
pub(crate) fn check_xread_blocking_dollar_reply(
    block_state: &KvState,
    wake_state: &KvState,
    db: DbId,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Ok(parsed) = parse_xread("XREAD", args) else {
        return ReplyMatch::Mismatch("XREAD: invalid args".into());
    };
    let Some(got_streams) = extract_xread_reply_streams(reply) else {
        return ReplyMatch::Mismatch(format!("XREAD: expected Array/Map, got {reply:?}"));
    };
    if got_streams.is_empty() {
        return ReplyMatch::Mismatch("XREAD: unexpected empty non-nil stream list".into());
    }
    let limit = parsed.count.unwrap_or(usize::MAX);
    let mut got_idx = 0usize;

    for &(key, req_id) in &parsed.streams {
        let mut candidate_after_ids: Vec<StreamId> = Vec::with_capacity(2);
        if req_id == b"$" {
            let block_entry = block_state.get(db, key);
            if is_plausibly_alive(block_entry, wall_range_ms) {
                match &block_entry.unwrap().value {
                    KvValue::Stream(bs) => candidate_after_ids.push(bs.last_generated_id),
                    _ => {
                        if !is_plausibly_expired(block_entry, wall_range_ms) {
                            return ReplyMatch::Mismatch(
                                "XREAD BLOCK $: non-stream key at block time".into(),
                            );
                        }
                    }
                }
            }
            if is_plausibly_expired(block_entry, wall_range_ms)
                && !candidate_after_ids.contains(&StreamId::ZERO)
            {
                candidate_after_ids.push(StreamId::ZERO);
            }
        } else if req_id == b"+" {
            let block_entry = block_state.get(db, key);
            if is_plausibly_alive(block_entry, wall_range_ms) {
                match &block_entry.unwrap().value {
                    KvValue::Stream(bs) => {
                        if let Some((&last_id, _)) = bs.entries.iter().next_back() {
                            if let Some(prev_id) = last_id.checked_dec() {
                                candidate_after_ids.push(prev_id);
                            }
                        } else {
                            candidate_after_ids.push(StreamId::ZERO);
                        }
                    }
                    _ => {
                        if !is_plausibly_expired(block_entry, wall_range_ms) {
                            return ReplyMatch::Mismatch(
                                "XREAD BLOCK +: non-stream key at block time".into(),
                            );
                        }
                    }
                }
            }
            if is_plausibly_expired(block_entry, wall_range_ms)
                && !candidate_after_ids.contains(&StreamId::ZERO)
            {
                candidate_after_ids.push(StreamId::ZERO);
            }
        } else {
            let Some(id) = StreamId::parse_strict(req_id) else {
                return ReplyMatch::Mismatch("XREAD: invalid stream ID".into());
            };
            candidate_after_ids.push(id);
        }

        let wake_entry = wake_state.get(db, key);
        if !is_plausibly_alive(wake_entry, wall_range_ms) {
            continue;
        }
        let KvValue::Stream(ws) = &wake_entry.unwrap().value else {
            return ReplyMatch::Mismatch("XREAD: non-stream key at wake time".into());
        };

        let next_got_matches_key = got_streams.get(got_idx).is_some_and(|&(gk, _)| gk == key);
        if next_got_matches_key {
            let (_, gitems) = got_streams[got_idx];
            let matched = candidate_after_ids.iter().any(|&after_id| {
                let items: Vec<ExpectedStreamEntry<'_>> = ws
                    .entries
                    .iter()
                    .filter(|&(&id, _)| id > after_id)
                    .take(limit)
                    .map(|(&id, fv)| (id, Some(fv.as_slice())))
                    .collect();
                !items.is_empty() && check_stream_entry_list("XREAD", &items, gitems).is_match()
            });
            if matched {
                got_idx += 1;
                continue;
            }
            // Key could also have been skipped for this slot if a later duplicate key produced it,
            // only if an empty outcome is valid here; otherwise mismatch immediately.
            let can_be_empty = is_plausibly_expired(wake_entry, wall_range_ms)
                || candidate_after_ids.iter().any(|&after_id| {
                    ws.entries
                        .keys()
                        .next_back()
                        .is_none_or(|&max_id| max_id <= after_id)
                });
            if !can_be_empty {
                return ReplyMatch::Mismatch(
                    "XREAD BLOCK $: returned entries do not match block-time $ snapshot".into(),
                );
            }
        } else {
            let can_be_empty = is_plausibly_expired(wake_entry, wall_range_ms)
                || candidate_after_ids.iter().any(|&after_id| {
                    ws.entries
                        .keys()
                        .next_back()
                        .is_none_or(|&max_id| max_id <= after_id)
                });
            if !can_be_empty {
                return ReplyMatch::Mismatch(
                    "XREAD BLOCK $: missing stream with entries newer than block-time $".into(),
                );
            }
        }
    }

    if got_idx != got_streams.len() {
        return ReplyMatch::Mismatch(format!(
            "XREAD BLOCK $: unmatched extra streams ({got_idx} != {})",
            got_streams.len()
        ));
    }
    ReplyMatch::Match
}

fn parse_entries_read_opt(
    args: &[ByteStr],
    start: usize,
) -> Result<(bool, Option<u64>), ModelError> {
    let mut mkstream = false;
    let mut entries_read: Option<u64> = None;
    let mut i = start;
    while i < args.len() {
        let Some(tok) = args[i].as_str() else {
            return Err(ModelError::InvalidArgument(
                "XGROUP non-UTF-8 option".into(),
            ));
        };
        if tok.eq_ignore_ascii_case("MKSTREAM") {
            mkstream = true;
            i += 1;
        } else if tok.eq_ignore_ascii_case("ENTRIESREAD") {
            let Some(v_arg) = args.get(i + 1) else {
                return Err(ModelError::InvalidArity("XGROUP ENTRIESREAD".into()));
            };
            let v = parse_valkey_i64(v_arg.as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("XGROUP invalid ENTRIESREAD".into()))?;
            if v == -1 {
                entries_read = None;
            } else if v >= 0 {
                entries_read = Some(v as u64);
            } else {
                return Err(ModelError::InvalidArgument(
                    "XGROUP ENTRIESREAD must be >= 0 or -1".into(),
                ));
            }
            i += 2;
        } else {
            return Err(ModelError::InvalidArgument(format!(
                "XGROUP unsupported option {tok}"
            )));
        }
    }
    Ok((mkstream, entries_read))
}

fn apply_xgroup(
    state: &mut KvState,
    db: DbId,
    args: &[ByteStr],
) -> Result<Vec<Vec<u8>>, ModelError> {
    let Some(sub) = args.first().and_then(ByteStr::as_str) else {
        return Err(ModelError::InvalidArity("XGROUP".into()));
    };
    if sub.eq_ignore_ascii_case("CREATE") {
        if args.len() < 4 {
            return Err(ModelError::InvalidArity("XGROUP CREATE".into()));
        }
        let key = args[1].as_bytes();
        let group = args[2].as_bytes();
        let id_raw = args[3].as_bytes();
        let (mkstream, entries_read) = parse_entries_read_opt(args, 4)?;

        if state.get(db, key).is_none() {
            if !mkstream {
                return Err(ModelError::InvalidArgument(
                    "XGROUP CREATE requires existing key or MKSTREAM".into(),
                ));
            }
            state.set_value(db, key.to_vec(), KvValue::Stream(StreamModel::new()), None);
        }
        let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) else {
            return Ok(vec![key.to_vec()]);
        };
        let KvValue::Stream(stream) = &mut entry.value else {
            return Err(ModelError::WrongType);
        };
        let id = if id_raw == b"$" {
            stream.last_generated_id
        } else {
            StreamId::parse_strict(id_raw)
                .ok_or_else(|| ModelError::InvalidArgument("XGROUP CREATE invalid ID".into()))?
        };
        if stream.groups.contains_key(group) {
            return Err(ModelError::InvalidArgument(
                "BUSYGROUP Consumer Group name already exists".into(),
            ));
        }
        stream
            .groups
            .insert(group.to_vec(), ConsumerGroupModel::new(id, entries_read));
        return Ok(vec![key.to_vec()]);
    }
    if sub.eq_ignore_ascii_case("DESTROY") {
        if args.len() != 3 {
            return Err(ModelError::InvalidArity("XGROUP DESTROY".into()));
        }
        let key = args[1].as_bytes();
        let group = args[2].as_bytes();
        if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
            let KvValue::Stream(stream) = &mut entry.value else {
                return Err(ModelError::WrongType);
            };
            stream.groups.remove(group);
        }
        return Ok(vec![key.to_vec()]);
    }
    if sub.eq_ignore_ascii_case("CREATECONSUMER") {
        if args.len() != 4 {
            return Err(ModelError::InvalidArity("XGROUP CREATECONSUMER".into()));
        }
        let key = args[1].as_bytes();
        let group = args[2].as_bytes();
        let consumer = args[3].as_bytes();
        if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
            let KvValue::Stream(stream) = &mut entry.value else {
                return Err(ModelError::WrongType);
            };
            if let Some(cg) = stream.groups.get_mut(group) {
                cg.consumers.entry(consumer.to_vec()).or_default();
            }
        }
        return Ok(vec![key.to_vec()]);
    }
    if sub.eq_ignore_ascii_case("DELCONSUMER") {
        if args.len() != 4 {
            return Err(ModelError::InvalidArity("XGROUP DELCONSUMER".into()));
        }
        let key = args[1].as_bytes();
        let group = args[2].as_bytes();
        let consumer = args[3].as_bytes();
        if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
            let KvValue::Stream(stream) = &mut entry.value else {
                return Err(ModelError::WrongType);
            };
            if let Some(cg) = stream.groups.get_mut(group) {
                if let Some(owned_ids) = cg.consumers.remove(consumer) {
                    for id in owned_ids {
                        cg.pel.remove(&id);
                    }
                }
            }
        }
        return Ok(vec![key.to_vec()]);
    }
    if sub.eq_ignore_ascii_case("SETID") {
        if args.len() < 4 {
            return Err(ModelError::InvalidArity("XGROUP SETID".into()));
        }
        let key = args[1].as_bytes();
        let group = args[2].as_bytes();
        let id_raw = args[3].as_bytes();
        let (_, entries_read) = parse_entries_read_opt(args, 4)?;
        if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
            let KvValue::Stream(stream) = &mut entry.value else {
                return Err(ModelError::WrongType);
            };
            let id = if id_raw == b"$" {
                stream.last_generated_id
            } else {
                StreamId::parse_strict(id_raw)
                    .ok_or_else(|| ModelError::InvalidArgument("XGROUP SETID invalid ID".into()))?
            };
            if let Some(cg) = stream.groups.get_mut(group) {
                cg.last_delivered_id = id;
                cg.entries_read = entries_read;
            }
        }
        return Ok(vec![key.to_vec()]);
    }
    Err(ModelError::UnknownCommand(format!("XGROUP {sub}")))
}

fn apply_xclaim(
    state: &mut KvState,
    db: DbId,
    args: &[ByteStr],
    wall_ms: i64,
) -> Result<Vec<Vec<u8>>, ModelError> {
    if args.len() < 5 {
        return Err(ModelError::InvalidArity("XCLAIM".into()));
    }
    let key = args[0].as_bytes();
    let group_name = args[1].as_bytes();
    let consumer = args[2].as_bytes();
    let _min_idle = parse_valkey_i64(args[3].as_bytes())
        .ok_or_else(|| ModelError::InvalidArgument("XCLAIM invalid min-idle".into()))?;

    let mut ids = Vec::new();
    let mut j = 4;
    while j < args.len() {
        if let Some(id) = StreamId::parse_strict(args[j].as_bytes()) {
            ids.push(id);
            j += 1;
        } else {
            break;
        }
    }

    let mut delivery_time_ms: Option<i64> = None;
    let mut retry_count: Option<u64> = None;
    let mut force = false;
    let mut justid = false;
    let mut last_id: Option<StreamId> = None;

    while j < args.len() {
        let Some(opt) = args[j].as_str() else {
            return Err(ModelError::InvalidArgument(
                "XCLAIM non-UTF-8 option".into(),
            ));
        };
        if opt.eq_ignore_ascii_case("FORCE") {
            force = true;
            j += 1;
        } else if opt.eq_ignore_ascii_case("JUSTID") {
            justid = true;
            j += 1;
        } else if opt.eq_ignore_ascii_case("IDLE") {
            let idle = args
                .get(j + 1)
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .ok_or_else(|| ModelError::InvalidArgument("XCLAIM invalid IDLE".into()))?;
            delivery_time_ms = Some(wall_ms.saturating_sub(idle));
            j += 2;
        } else if opt.eq_ignore_ascii_case("TIME") {
            let t = args
                .get(j + 1)
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .ok_or_else(|| ModelError::InvalidArgument("XCLAIM invalid TIME".into()))?;
            delivery_time_ms = Some(t);
            j += 2;
        } else if opt.eq_ignore_ascii_case("RETRYCOUNT") {
            let r = args
                .get(j + 1)
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|v| u64::try_from(v).ok())
                .ok_or_else(|| ModelError::InvalidArgument("XCLAIM invalid RETRYCOUNT".into()))?;
            retry_count = Some(r);
            j += 2;
        } else if opt.eq_ignore_ascii_case("LASTID") {
            let lid = args
                .get(j + 1)
                .and_then(|a| StreamId::parse_strict(a.as_bytes()))
                .ok_or_else(|| ModelError::InvalidArgument("XCLAIM invalid LASTID".into()))?;
            last_id = Some(lid);
            j += 2;
        } else {
            return Err(ModelError::InvalidArgument(format!(
                "XCLAIM unrecognized option {opt}"
            )));
        }
    }

    if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
        let KvValue::Stream(stream) = &mut entry.value else {
            return Err(ModelError::WrongType);
        };
        let existing_entries = &stream.entries;
        if let Some(cg) = stream.groups.get_mut(group_name) {
            cg.consumers.entry(consumer.to_vec()).or_default();
            if let Some(lid) = last_id {
                if lid > cg.last_delivered_id {
                    cg.last_delivered_id = lid;
                }
            }
            let dtime = delivery_time_ms.unwrap_or(wall_ms);
            for id in ids {
                if !existing_entries.contains_key(&id) {
                    // Valkey PR #4973 (`src/t_stream.c:3419-3442`): if a dangling PEL entry
                    // already exists (`nack != NULL`), `XCLAIM` removes it from the PEL.
                    // Otherwise (`nack == NULL`), an obeyed propagated `FORCE JUSTID` replay
                    // (AOF, `CLUSTER MIGRATESLOTS` `slot_import`, or replication) recreates
                    // the dangling NACK instead of dropping it.
                    if cg.ack_id(id) {
                        continue;
                    }
                    if !(force && justid) {
                        continue;
                    }
                }
                if let Some(prev) = cg.pel.get(&id).cloned() {
                    let next_cnt = retry_count.unwrap_or(if justid {
                        prev.delivery_count
                    } else {
                        prev.delivery_count.saturating_add(1)
                    });
                    cg.upsert_pel(id, consumer.to_vec(), dtime, next_cnt);
                } else if force {
                    let next_cnt = retry_count.unwrap_or(if justid { 1 } else { 2 });
                    cg.upsert_pel(id, consumer.to_vec(), dtime, next_cnt);
                }
            }
        }
    }

    Ok(vec![key.to_vec()])
}

/// Applies a propagated Stream command to `state`, returning touched keys.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_ms: i64,
) -> Result<Vec<Vec<u8>>, ModelError> {
    match cmd_upper {
        "XADD" => {
            let parsed = parse_xadd(args)?;
            let key = args[0].as_bytes();
            if state.get(db, key).is_none() {
                if parsed.no_mkstream {
                    return Ok(vec![key.to_vec()]);
                }
                state.set_value(db, key.to_vec(), KvValue::Stream(StreamModel::new()), None);
            }
            let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) else {
                return Ok(vec![key.to_vec()]);
            };
            let KvValue::Stream(stream) = &mut entry.value else {
                return Err(ModelError::WrongType);
            };
            let id = resolve_xadd_id(stream.last_generated_id, &parsed.id_spec, wall_ms)?;
            let pairs: Vec<(Vec<u8>, Vec<u8>)> = parsed
                .fields
                .into_iter()
                .map(|(f, v)| (f.to_vec(), v.to_vec()))
                .collect();
            stream.entries.insert(id, pairs);
            stream.last_generated_id = id;
            stream.entries_added = stream.entries_added.saturating_add(1);
            if let Some(trim) = parsed.trim {
                stream.apply_trim(&trim);
            }
            Ok(vec![key.to_vec()])
        }
        "XDEL" => {
            if args.len() < 2 {
                return Err(ModelError::InvalidArity("XDEL".into()));
            }
            let key = args[0].as_bytes();
            let mut ids = Vec::with_capacity(args.len() - 1);
            for a in &args[1..] {
                ids.push(
                    StreamId::parse_strict(a.as_bytes())
                        .ok_or_else(|| ModelError::InvalidArgument("XDEL invalid ID".into()))?,
                );
            }
            if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
                let KvValue::Stream(stream) = &mut entry.value else {
                    return Err(ModelError::WrongType);
                };
                for id in ids {
                    if stream.entries.remove(&id).is_some() && id > stream.max_deleted_entry_id {
                        stream.max_deleted_entry_id = id;
                    }
                }
                // Valkey does NOT delete an empty stream key on XDEL.
            }
            Ok(vec![key.to_vec()])
        }
        "XTRIM" => {
            if args.len() < 3 {
                return Err(ModelError::InvalidArity("XTRIM".into()));
            }
            let key = args[0].as_bytes();
            let (trim_opt, end_i) = parse_trim_options(args, 1)?;
            let Some(trim) = trim_opt else {
                return Err(ModelError::InvalidArgument(
                    "XTRIM missing MAXLEN/MINID".into(),
                ));
            };
            if end_i != args.len() {
                return Err(ModelError::InvalidArgument(
                    "XTRIM trailing arguments".into(),
                ));
            }
            if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
                let KvValue::Stream(stream) = &mut entry.value else {
                    return Err(ModelError::WrongType);
                };
                stream.apply_trim(&trim);
                // Valkey does NOT delete an empty stream key on XTRIM.
            }
            Ok(vec![key.to_vec()])
        }
        "XGROUP" => apply_xgroup(state, db, args),
        "XCLAIM" => apply_xclaim(state, db, args, wall_ms),
        "XREADGROUP" => {
            let parsed = parse_xread("XREADGROUP", args)?;
            let (group_name, consumer_name) = parsed.group_consumer.unwrap();
            let mut touched = Vec::with_capacity(parsed.streams.len());
            for (key, req_id) in parsed.streams {
                touched.push(key.to_vec());
                if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
                    let KvValue::Stream(stream) = &mut entry.value else {
                        return Err(ModelError::WrongType);
                    };
                    if let Some(cg) = stream.groups.get_mut(group_name) {
                        cg.consumers.entry(consumer_name.to_vec()).or_default();
                        if req_id == b">" {
                            let start_after = cg.last_delivered_id;
                            let limit = parsed.count.unwrap_or(usize::MAX);
                            let to_deliver: Vec<StreamId> = stream
                                .entries
                                .keys()
                                .copied()
                                .filter(|&id| id > start_after)
                                .take(limit)
                                .collect();
                            for id in to_deliver {
                                cg.last_delivered_id = id;
                                if let Some(r) = cg.entries_read.as_mut() {
                                    *r = r.saturating_add(1);
                                }
                                if !parsed.noack {
                                    cg.upsert_pel(id, consumer_name.to_vec(), wall_ms, 1);
                                }
                            }
                        }
                    }
                }
            }
            Ok(touched)
        }
        "XACK" => {
            if args.len() < 3 {
                return Err(ModelError::InvalidArity("XACK".into()));
            }
            let key = args[0].as_bytes();
            let group_name = args[1].as_bytes();
            let mut ids = Vec::with_capacity(args.len() - 2);
            for a in &args[2..] {
                ids.push(
                    StreamId::parse_strict(a.as_bytes())
                        .ok_or_else(|| ModelError::InvalidArgument("XACK invalid ID".into()))?,
                );
            }
            if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
                let KvValue::Stream(stream) = &mut entry.value else {
                    return Err(ModelError::WrongType);
                };
                if let Some(cg) = stream.groups.get_mut(group_name) {
                    for id in ids {
                        cg.ack_id(id);
                    }
                }
            }
            Ok(vec![key.to_vec()])
        }
        "XSETID" => {
            if args.len() < 2 {
                return Err(ModelError::InvalidArity("XSETID".into()));
            }
            let key = args[0].as_bytes();
            let id = StreamId::parse_strict(args[1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("XSETID invalid ID".into()))?;
            let mut entries_added: Option<u64> = None;
            let mut max_del_id: Option<StreamId> = None;
            let mut i = 2;
            while i < args.len() {
                let Some(opt) = args[i].as_str() else {
                    return Err(ModelError::InvalidArgument(
                        "XSETID non-UTF-8 option".into(),
                    ));
                };
                if opt.eq_ignore_ascii_case("ENTRIESADDED") {
                    let v = args
                        .get(i + 1)
                        .and_then(|a| parse_valkey_i64(a.as_bytes()))
                        .and_then(|n| u64::try_from(n).ok())
                        .ok_or_else(|| {
                            ModelError::InvalidArgument("XSETID invalid ENTRIESADDED".into())
                        })?;
                    entries_added = Some(v);
                    i += 2;
                } else if opt.eq_ignore_ascii_case("MAXDELETEDID") {
                    let mid = args
                        .get(i + 1)
                        .and_then(|a| StreamId::parse_strict(a.as_bytes()))
                        .ok_or_else(|| {
                            ModelError::InvalidArgument("XSETID invalid MAXDELETEDID".into())
                        })?;
                    max_del_id = Some(mid);
                    i += 2;
                } else {
                    return Err(ModelError::InvalidArgument(format!(
                        "XSETID unsupported option {opt}"
                    )));
                }
            }
            if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
                let KvValue::Stream(stream) = &mut entry.value else {
                    return Err(ModelError::WrongType);
                };
                stream.last_generated_id = id;
                if let Some(ea) = entries_added {
                    stream.entries_added = ea;
                }
                if let Some(mid) = max_del_id {
                    if !mid.is_zero() {
                        stream.max_deleted_entry_id = mid;
                    }
                }
            }
            Ok(vec![key.to_vec()])
        }
        _ => Err(ModelError::UnknownCommand(cmd_upper.into())),
    }
}

fn check_stream_entry_list(
    cmd: &str,
    expected: &[ExpectedStreamEntry<'_>],
    elements: &[RespValue],
) -> ReplyMatch {
    if elements.len() != expected.len() {
        return ReplyMatch::Mismatch(format!(
            "{cmd}: entry count {} != expected {}",
            elements.len(),
            expected.len()
        ));
    }
    for (i, (elem, (exp_id, exp_fields))) in elements.iter().zip(expected.iter()).enumerate() {
        let RespValue::Array { elements: item } = elem else {
            return ReplyMatch::Mismatch(format!("{cmd}[{i}]: expected 2-element entry array"));
        };
        if item.len() != 2 {
            return ReplyMatch::Mismatch(format!("{cmd}[{i}]: entry len {} != 2", item.len()));
        }
        let got_id = item[0]
            .as_bulk()
            .and_then(|b| StreamId::parse_strict(b.as_bytes()));
        if got_id != Some(*exp_id) {
            return ReplyMatch::Mismatch(format!("{cmd}[{i}]: id {got_id:?} != expected {exp_id}"));
        }
        match (exp_fields, &item[1]) {
            (None, RespValue::Nil) => {}
            (Some(fields), RespValue::Array { elements: fv }) => {
                if fv.len() != fields.len() * 2 {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd}[{i}]: field/val len {} != expected {}",
                        fv.len(),
                        fields.len() * 2
                    ));
                }
                for (j, (pair, (ef, ev))) in fv.chunks_exact(2).zip(fields.iter()).enumerate() {
                    if pair[0].as_bulk().map(ByteStr::as_bytes) != Some(ef.as_slice())
                        || pair[1].as_bulk().map(ByteStr::as_bytes) != Some(ev.as_slice())
                    {
                        return ReplyMatch::Mismatch(format!(
                            "{cmd}[{i}].fv[{j}]: field/value mismatch"
                        ));
                    }
                }
            }
            _ => {
                return ReplyMatch::Mismatch(format!(
                    "{cmd}[{i}]: unexpected fields payload {:?}",
                    item[1]
                ));
            }
        }
    }
    ReplyMatch::Match
}

pub(crate) fn extract_xread_reply_streams(reply: &RespValue) -> Option<Vec<(&[u8], &[RespValue])>> {
    match reply {
        RespValue::Array { elements } => {
            let mut out = Vec::with_capacity(elements.len());
            for elem in elements {
                let RespValue::Array { elements: pair } = elem else {
                    return None;
                };
                if pair.len() != 2 {
                    return None;
                }
                let key = pair[0].as_bulk()?.as_bytes();
                let RespValue::Array { elements: entries } = &pair[1] else {
                    return None;
                };
                out.push((key, entries.as_slice()));
            }
            Some(out)
        }
        RespValue::Map { entries } => {
            let mut out = Vec::with_capacity(entries.len());
            for [k, v] in entries {
                let key = k.as_bulk()?.as_bytes();
                let RespValue::Array { elements: items } = v else {
                    return None;
                };
                out.push((key, items.as_slice()));
            }
            Some(out)
        }
        _ => None,
    }
}

/// Validates a read-only Stream command reply against `state`.
pub fn check_read_reply(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    match cmd_upper {
        "XLEN" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("XLEN missing key".into());
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("XLEN: expected Int, got {reply:?}"));
            };
            let entry = state.get(db, key);
            if got == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!("XLEN: got {got} for absent/expired key"));
            }
            match &entry.unwrap().value {
                KvValue::Stream(s) if s.len() as i64 == got => ReplyMatch::Match,
                KvValue::Stream(s) => {
                    ReplyMatch::Mismatch(format!("XLEN: got {got}, expected {}", s.len()))
                }
                other => {
                    ReplyMatch::Mismatch(format!("XLEN: non-stream type {}", other.type_name()))
                }
            }
        }
        "XRANGE" | "XREVRANGE" => {
            if args.len() < 3 {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid arity"));
            }
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Array, got {reply:?}"));
            };
            let rev = cmd_upper == "XREVRANGE";
            let (start_raw, end_raw) = if rev {
                (args[2].as_bytes(), args[1].as_bytes())
            } else {
                (args[1].as_bytes(), args[2].as_bytes())
            };
            let (Some(start_id), Some(end_id)) = (
                StreamId::parse_range_start(start_raw),
                StreamId::parse_range_end(end_raw),
            ) else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid range IDs"));
            };
            let mut count = usize::MAX;
            if args.len() > 3 {
                if args.len() == 5
                    && args[3]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("COUNT"))
                {
                    let Some(c) = parse_valkey_i64(args[4].as_bytes()) else {
                        return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid COUNT"));
                    };
                    count = if c <= 0 { 0 } else { c as usize };
                } else {
                    return ReplyMatch::Mismatch(format!("{cmd_upper}: unsupported options"));
                }
            }
            let entry = state.get(db, args[0].as_bytes());
            if elements.is_empty() && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: non-empty reply for absent/expired key"
                ));
            }
            match &entry.unwrap().value {
                KvValue::Stream(s) => {
                    let expected: Vec<ExpectedStreamEntry<'_>> = if start_id > end_id || count == 0
                    {
                        Vec::new()
                    } else if rev {
                        s.entries
                            .range(start_id..=end_id)
                            .rev()
                            .take(count)
                            .map(|(id, fv)| (*id, Some(fv.as_slice())))
                            .collect()
                    } else {
                        s.entries
                            .range(start_id..=end_id)
                            .take(count)
                            .map(|(id, fv)| (*id, Some(fv.as_slice())))
                            .collect()
                    };
                    check_stream_entry_list(cmd_upper, &expected, elements)
                }
                other => ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: non-stream type {}",
                    other.type_name()
                )),
            }
        }
        "XREAD" => {
            let Ok(parsed) = parse_xread("XREAD", args) else {
                return ReplyMatch::Mismatch("XREAD: invalid args".into());
            };
            let limit = parsed.count.unwrap_or(usize::MAX);
            let mut expected_streams: Vec<ExpectedReadStream<'_>> = Vec::new();
            for (key, req_id) in &parsed.streams {
                let entry = state.get(db, key);
                if !is_plausibly_alive(entry, wall_range_ms) {
                    continue;
                }
                let KvValue::Stream(s) = &entry.unwrap().value else {
                    return ReplyMatch::Mismatch("XREAD: non-stream key".into());
                };
                let items: Vec<ExpectedStreamEntry<'_>> = if *req_id == b"+" {
                    if limit == 0 {
                        Vec::new()
                    } else {
                        s.entries
                            .iter()
                            .next_back()
                            .map(|(&id, fv)| (id, Some(fv.as_slice())))
                            .into_iter()
                            .collect()
                    }
                } else {
                    let after_id = if *req_id == b"$" {
                        s.last_generated_id
                    } else {
                        let Some(id) = StreamId::parse_strict(req_id) else {
                            return ReplyMatch::Mismatch("XREAD: invalid stream ID".into());
                        };
                        id
                    };
                    s.entries
                        .iter()
                        .filter(|&(&id, _)| id > after_id)
                        .take(limit)
                        .map(|(&id, fv)| (id, Some(fv.as_slice())))
                        .collect()
                };
                if !items.is_empty() {
                    expected_streams.push((*key, items));
                }
            }
            if reply.is_nil() {
                if expected_streams.is_empty() {
                    return ReplyMatch::Match;
                }
                // Also valid if all matched streams were plausibly expired.
                let all_plausibly_exp = expected_streams
                    .iter()
                    .all(|(k, _)| is_plausibly_expired(state.get(db, k), wall_range_ms));
                return if all_plausibly_exp {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch("XREAD: got Nil, but matching entries exist".into())
                };
            }
            let Some(got_streams) = extract_xread_reply_streams(reply) else {
                return ReplyMatch::Mismatch(format!("XREAD: expected Array/Map, got {reply:?}"));
            };
            if got_streams.len() != expected_streams.len() {
                return ReplyMatch::Mismatch(format!(
                    "XREAD: stream count {} != expected {}",
                    got_streams.len(),
                    expected_streams.len()
                ));
            }
            for ((gk, gitems), (ek, eitems)) in got_streams.iter().zip(expected_streams.iter()) {
                if gk != ek {
                    return ReplyMatch::Mismatch("XREAD: stream key order mismatch".into());
                }
                if let ReplyMatch::Mismatch(m) = check_stream_entry_list("XREAD", eitems, gitems) {
                    return ReplyMatch::Mismatch(m);
                }
            }
            ReplyMatch::Match
        }
        "XPENDING" => {
            if args.len() < 2 {
                return ReplyMatch::Mismatch("XPENDING: invalid arity".into());
            }
            let entry = state.get(db, args[0].as_bytes());
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(
                    "XPENDING: key absent/expired (expected NOGROUP)".into(),
                );
            }
            let KvValue::Stream(stream) = &entry.unwrap().value else {
                return ReplyMatch::Mismatch("XPENDING: non-stream key".into());
            };
            let Some(cg) = stream.groups.get(args[1].as_bytes()) else {
                return ReplyMatch::Mismatch("XPENDING: missing group (expected NOGROUP)".into());
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("XPENDING: expected Array, got {reply:?}"));
            };
            if args.len() == 2 {
                // Summary form: [pel_len, min_id, max_id, [[consumer, count], ...]]
                if elements.len() != 4 {
                    return ReplyMatch::Mismatch(format!(
                        "XPENDING summary: len {} != 4",
                        elements.len()
                    ));
                }
                if elements[0].as_int() != Some(cg.pel.len() as i64) {
                    return ReplyMatch::Mismatch(format!(
                        "XPENDING summary: pel len {:?} != {}",
                        elements[0],
                        cg.pel.len()
                    ));
                }
                if cg.pel.is_empty() {
                    if elements[1].is_nil()
                        && elements[2].is_nil()
                        && (elements[3].is_nil()
                            || matches!(&elements[3], RespValue::Array { elements: e } if e.is_empty()))
                    {
                        return ReplyMatch::Match;
                    }
                    return ReplyMatch::Mismatch(
                        "XPENDING summary: expected nil bounds for empty PEL".into(),
                    );
                }
                let min_id = *cg.pel.keys().next().unwrap();
                let max_id = *cg.pel.keys().next_back().unwrap();
                let got_min = elements[1]
                    .as_bulk()
                    .and_then(|b| StreamId::parse_strict(b.as_bytes()));
                let got_max = elements[2]
                    .as_bulk()
                    .and_then(|b| StreamId::parse_strict(b.as_bytes()));
                if got_min != Some(min_id) || got_max != Some(max_id) {
                    return ReplyMatch::Mismatch(format!(
                        "XPENDING summary: bounds ({got_min:?}, {got_max:?}) != ({min_id}, {max_id})"
                    ));
                }
                let RespValue::Array { elements: got_cons } = &elements[3] else {
                    return ReplyMatch::Mismatch("XPENDING summary: consumers not Array".into());
                };
                let mut got_map = BTreeMap::new();
                for c_item in got_cons {
                    let RespValue::Array { elements: pair } = c_item else {
                        return ReplyMatch::Mismatch(
                            "XPENDING summary: consumer item not pair".into(),
                        );
                    };
                    if pair.len() != 2 {
                        return ReplyMatch::Mismatch(
                            "XPENDING summary: consumer pair len != 2".into(),
                        );
                    }
                    let Some(cname) = pair[0].as_bulk() else {
                        return ReplyMatch::Mismatch(
                            "XPENDING summary: consumer name not bulk".into(),
                        );
                    };
                    let Some(cnt) = pair[1]
                        .as_bulk()
                        .and_then(|b| parse_valkey_i64(b.as_bytes()))
                        .or_else(|| pair[1].as_int())
                    else {
                        return ReplyMatch::Mismatch(
                            "XPENDING summary: consumer count invalid".into(),
                        );
                    };
                    got_map.insert(cname.as_bytes().to_vec(), cnt as usize);
                }
                let expected_map: BTreeMap<Vec<u8>, usize> = cg
                    .consumers
                    .iter()
                    .filter(|(_, ids)| !ids.is_empty())
                    .map(|(k, ids)| (k.clone(), ids.len()))
                    .collect();
                return if got_map == expected_map {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch("XPENDING summary: consumer counts mismatch".into())
                };
            }

            // Extended range form: XPENDING key group [IDLE ms] start end count [consumer]
            let mut idx = 2;
            let mut min_idle: Option<i64> = None;
            if args
                .get(idx)
                .and_then(ByteStr::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("IDLE"))
            {
                let Some(v) = args
                    .get(idx + 1)
                    .and_then(|a| parse_valkey_i64(a.as_bytes()))
                else {
                    return ReplyMatch::Mismatch("XPENDING invalid IDLE".into());
                };
                min_idle = Some(v);
                idx += 2;
            }
            if args.len() != idx + 3 && args.len() != idx + 4 {
                return ReplyMatch::Mismatch("XPENDING extended invalid arity".into());
            }
            let (Some(start_id), Some(end_id), Some(count_i64)) = (
                StreamId::parse_range_start(args[idx].as_bytes()),
                StreamId::parse_range_end(args[idx + 1].as_bytes()),
                parse_valkey_i64(args[idx + 2].as_bytes()),
            ) else {
                return ReplyMatch::Mismatch("XPENDING extended invalid bounds".into());
            };
            let count = count_i64.max(0) as usize;
            let filter_consumer = args.get(idx + 3).map(ByteStr::as_bytes);
            if min_idle.is_some_and(|m| m > 0) {
                // With positive IDLE filter, wall-clock window may include or exclude boundary
                // entries; validate count bound, strict ascending ID order, PEL membership,
                // consumer match, non-negative elapsed_ms, and exact delivery_count.
                if elements.len() > count {
                    return ReplyMatch::Mismatch(format!(
                        "XPENDING IDLE: len {} > count {count}",
                        elements.len()
                    ));
                }
                let mut prev_id: Option<StreamId> = None;
                for item in elements {
                    let RespValue::Array { elements: row } = item else {
                        return ReplyMatch::Mismatch("XPENDING row not Array".into());
                    };
                    if row.len() != 4 {
                        return ReplyMatch::Mismatch("XPENDING row len != 4".into());
                    }
                    let Some(id) = row[0]
                        .as_bulk()
                        .and_then(|b| StreamId::parse_strict(b.as_bytes()))
                    else {
                        return ReplyMatch::Mismatch("XPENDING row invalid ID".into());
                    };
                    if prev_id.is_some_and(|p| id <= p) {
                        return ReplyMatch::Mismatch(format!(
                            "XPENDING row {id} not strictly ascending"
                        ));
                    }
                    prev_id = Some(id);
                    let Some(pel_e) = cg.pel.get(&id) else {
                        return ReplyMatch::Mismatch(format!("XPENDING row {id} not in PEL"));
                    };
                    let elapsed_ok = row[2].as_int().is_some_and(|ms| ms >= 0);
                    let dc_ok = row[3].as_int().is_some_and(|dc| {
                        dc == pel_e.delivery_count as i64 && (dc >= 1 || pel_e.delivery_count == 0)
                    });
                    if id < start_id
                        || id > end_id
                        || row[1].as_bulk().map(ByteStr::as_bytes)
                            != Some(pel_e.consumer.as_slice())
                        || filter_consumer.is_some_and(|fc| fc != pel_e.consumer.as_slice())
                        || !elapsed_ok
                        || !dc_ok
                    {
                        return ReplyMatch::Mismatch(format!("XPENDING row {id} mismatch"));
                    }
                }
                return ReplyMatch::Match;
            }

            let expected: Vec<(StreamId, &PelEntry)> = if start_id > end_id || count == 0 {
                Vec::new()
            } else {
                cg.pel
                    .range(start_id..=end_id)
                    .filter(|(_, e)| filter_consumer.is_none_or(|fc| e.consumer.as_slice() == fc))
                    .take(count)
                    .map(|(&id, e)| (id, e))
                    .collect()
            };
            if elements.len() != expected.len() {
                return ReplyMatch::Mismatch(format!(
                    "XPENDING extended: len {} != expected {}",
                    elements.len(),
                    expected.len()
                ));
            }
            for (i, (item, &(exp_id, exp_pel))) in elements.iter().zip(expected.iter()).enumerate()
            {
                let RespValue::Array { elements: row } = item else {
                    return ReplyMatch::Mismatch(format!("XPENDING[{i}]: row not Array"));
                };
                let elapsed_ok = row
                    .get(2)
                    .and_then(RespValue::as_int)
                    .is_some_and(|ms| ms >= 0);
                let dc_ok = row.get(3).and_then(RespValue::as_int).is_some_and(|dc| {
                    dc == exp_pel.delivery_count as i64 && (dc >= 1 || exp_pel.delivery_count == 0)
                });
                if row.len() != 4
                    || row[0]
                        .as_bulk()
                        .and_then(|b| StreamId::parse_strict(b.as_bytes()))
                        != Some(exp_id)
                    || row[1].as_bulk().map(ByteStr::as_bytes) != Some(exp_pel.consumer.as_slice())
                    || !elapsed_ok
                    || !dc_ok
                {
                    return ReplyMatch::Mismatch(format!("XPENDING[{i}]: entry mismatch"));
                }
            }
            ReplyMatch::Match
        }
        _ => ReplyMatch::Mismatch(format!("unsupported stream read command {cmd_upper}")),
    }
}

/// Validates a mutated Stream command reply against `prev_state -> next_state`.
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
        "XADD" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("XADD missing key".into());
            };
            let Some(got_id) = reply
                .as_bulk()
                .and_then(|b| StreamId::parse_strict(b.as_bytes()))
            else {
                return ReplyMatch::Mismatch(format!(
                    "XADD: expected StreamId bulk, got {reply:?}"
                ));
            };
            match next_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::Stream(s),
                    ..
                }) if s.last_generated_id == got_id => ReplyMatch::Match,
                other => ReplyMatch::Mismatch(format!(
                    "XADD: got id {got_id}, next stream state is {other:?}"
                )),
            }
        }
        "XDEL" | "XTRIM" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch(format!("{cmd_upper} missing key"));
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int, got {reply:?}"));
            };
            let prev_len = match prev_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::Stream(s),
                    ..
                }) => s.len(),
                _ => 0,
            };
            let next_len = match next_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::Stream(s),
                    ..
                }) => s.len(),
                _ => 0,
            };
            let removed = prev_len.saturating_sub(next_len) as i64;
            if got == removed {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("{cmd_upper}: got {got}, expected {removed}"))
            }
        }
        "XACK" => {
            if args.len() < 3 {
                return ReplyMatch::Mismatch("XACK invalid arity".into());
            }
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("XACK: expected Int, got {reply:?}"));
            };
            let key = args[0].as_bytes();
            let group = args[1].as_bytes();
            let prev_pel = match prev_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::Stream(s),
                    ..
                }) => s.groups.get(group).map_or(0, |g| g.pel.len()),
                _ => 0,
            };
            let next_pel = match next_state.get(db, key) {
                Some(KvEntry {
                    value: KvValue::Stream(s),
                    ..
                }) => s.groups.get(group).map_or(0, |g| g.pel.len()),
                _ => 0,
            };
            let acked = prev_pel.saturating_sub(next_pel) as i64;
            if got == acked {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("XACK: got {got}, expected {acked}"))
            }
        }
        "XSETID" => {
            if resp_is_ok(reply) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("XSETID: expected +OK, got {reply:?}"))
            }
        }
        "XGROUP" => {
            let Some(sub) = args.first().and_then(ByteStr::as_str) else {
                return ReplyMatch::Mismatch("XGROUP missing subcommand".into());
            };
            if sub.eq_ignore_ascii_case("CREATE") || sub.eq_ignore_ascii_case("SETID") {
                if resp_is_ok(reply) {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch(format!("XGROUP {sub}: expected +OK, got {reply:?}"))
                }
            } else if sub.eq_ignore_ascii_case("DESTROY")
                || sub.eq_ignore_ascii_case("CREATECONSUMER")
            {
                if reply.as_int() == Some(1) {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch(format!("XGROUP {sub}: expected Int(1), got {reply:?}"))
                }
            } else if sub.eq_ignore_ascii_case("DELCONSUMER") {
                if args.len() != 4 {
                    return ReplyMatch::Mismatch("XGROUP DELCONSUMER invalid arity".into());
                }
                let Some(got) = reply.as_int() else {
                    return ReplyMatch::Mismatch(format!(
                        "XGROUP DELCONSUMER: expected Int, got {reply:?}"
                    ));
                };
                let expected = match prev_state.get(db, args[1].as_bytes()) {
                    Some(KvEntry {
                        value: KvValue::Stream(s),
                        ..
                    }) => s
                        .groups
                        .get(args[2].as_bytes())
                        .and_then(|g| g.consumers.get(args[3].as_bytes()))
                        .map_or(0, BTreeSet::len) as i64,
                    _ => 0,
                };
                if got == expected {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch(format!(
                        "XGROUP DELCONSUMER: got {got}, expected {expected}"
                    ))
                }
            } else {
                ReplyMatch::Mismatch(format!("unsupported XGROUP subcommand {sub}"))
            }
        }
        "XREADGROUP" => {
            let Ok(parsed) = parse_xread("XREADGROUP", args) else {
                return ReplyMatch::Mismatch("XREADGROUP invalid args".into());
            };
            // Valkey #4961 (`src/t_stream.c:2562`): `XREADGROUP` (both `NOACK` and non-`NOACK`)
            // on a brand-new consumer propagates `XGROUP CREATECONSUMER` even when zero entries
            // are delivered and the command returns or times out with `Nil`.
            if reply.is_nil() {
                return if is_valid_noop(prev_state, db, "XREADGROUP", args, reply, wall_range_ms) {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch(
                        "XREADGROUP: got Nil, but undelivered entries exist".into(),
                    )
                };
            }
            let (group_name, consumer_name) = parsed.group_consumer.unwrap();
            let limit = parsed.count.unwrap_or(usize::MAX);
            let Some(got_streams) = extract_xread_reply_streams(reply) else {
                return ReplyMatch::Mismatch(format!(
                    "XREADGROUP: expected Array/Map, got {reply:?}"
                ));
            };
            let mut expected_streams = Vec::new();
            for (key, req_id) in &parsed.streams {
                let Some(KvEntry {
                    value: KvValue::Stream(s),
                    ..
                }) = prev_state.get(db, key)
                else {
                    continue;
                };
                let Some(cg) = s.groups.get(group_name) else {
                    continue;
                };
                if *req_id == b">" {
                    let items: Vec<ExpectedStreamEntry<'_>> = s
                        .entries
                        .iter()
                        .filter(|&(&id, _)| id > cg.last_delivered_id)
                        .take(limit)
                        .map(|(&id, fv)| (id, Some(fv.as_slice())))
                        .collect();
                    if !items.is_empty() {
                        expected_streams.push((*key, items));
                    }
                } else if let Some(after_id) = StreamId::parse_strict(req_id) {
                    let items: Vec<ExpectedStreamEntry<'_>> = cg
                        .consumers
                        .get(consumer_name)
                        .into_iter()
                        .flat_map(|ids| ids.iter().copied())
                        .filter(|&id| id > after_id)
                        .take(limit)
                        .map(|id| (id, s.entries.get(&id).map(Vec::as_slice)))
                        .collect();
                    expected_streams.push((*key, items));
                }
            }
            if got_streams.len() != expected_streams.len() {
                return ReplyMatch::Mismatch(format!(
                    "XREADGROUP: stream count {} != expected {}",
                    got_streams.len(),
                    expected_streams.len()
                ));
            }
            for ((gk, gitems), (ek, eitems)) in got_streams.iter().zip(expected_streams.iter()) {
                if gk != ek {
                    return ReplyMatch::Mismatch("XREADGROUP: key order mismatch".into());
                }
                if let ReplyMatch::Mismatch(m) =
                    check_stream_entry_list("XREADGROUP", eitems, gitems)
                {
                    return ReplyMatch::Mismatch(m);
                }
            }
            ReplyMatch::Match
        }
        "XCLAIM" => {
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("XCLAIM: expected Array, got {reply:?}"));
            };
            let _ = wall_range_ms;
            if args.len() < 5 {
                return ReplyMatch::Mismatch("XCLAIM: invalid arity".into());
            }
            let Some(min_idle) = parse_valkey_i64(args[3].as_bytes()) else {
                return ReplyMatch::Mismatch("XCLAIM: invalid min-idle".into());
            };
            let mut req_ids = Vec::new();
            let mut j = 4;
            while j < args.len() {
                if let Some(id) = StreamId::parse_strict(args[j].as_bytes()) {
                    req_ids.push(id);
                    j += 1;
                } else {
                    break;
                }
            }
            let mut force = false;
            let mut justid = false;
            while j < args.len() {
                let Some(opt) = args[j].as_str() else {
                    return ReplyMatch::Mismatch("XCLAIM: non-UTF-8 option".into());
                };
                if opt.eq_ignore_ascii_case("FORCE") {
                    force = true;
                    j += 1;
                } else if opt.eq_ignore_ascii_case("JUSTID") {
                    justid = true;
                    j += 1;
                } else if opt.eq_ignore_ascii_case("IDLE")
                    || opt.eq_ignore_ascii_case("TIME")
                    || opt.eq_ignore_ascii_case("RETRYCOUNT")
                    || opt.eq_ignore_ascii_case("LASTID")
                {
                    j += 2;
                } else {
                    return ReplyMatch::Mismatch(format!("XCLAIM: unknown option {opt}"));
                }
            }
            let Some(KvEntry {
                value: KvValue::Stream(prev_stream),
                ..
            }) = prev_state.get(db, args[0].as_bytes())
            else {
                return ReplyMatch::Mismatch("XCLAIM: prev key absent or non-stream".into());
            };
            let Some(prev_cg) = prev_stream.groups.get(args[1].as_bytes()) else {
                return ReplyMatch::Mismatch("XCLAIM: prev group missing".into());
            };

            let claimable: Vec<ExpectedStreamEntry<'_>> = req_ids
                .iter()
                .filter_map(|id| {
                    let fields = prev_stream.entries.get(id)?;
                    if prev_cg.pel.contains_key(id) || force {
                        Some((*id, Some(fields.as_slice())))
                    } else {
                        None
                    }
                })
                .collect();

            if min_idle <= 0 && elements.len() != claimable.len() {
                return ReplyMatch::Mismatch(format!(
                    "XCLAIM (min_idle<=0): reply len {} != claimable {}",
                    elements.len(),
                    claimable.len()
                ));
            }
            if elements.len() > claimable.len() {
                return ReplyMatch::Mismatch(format!(
                    "XCLAIM: reply len {} > claimable {}",
                    elements.len(),
                    claimable.len()
                ));
            }

            if justid {
                let mut cursor = 0usize;
                for (i, item) in elements.iter().enumerate() {
                    let Some(got_id) = item
                        .as_bulk()
                        .and_then(|b| StreamId::parse_strict(b.as_bytes()))
                    else {
                        return ReplyMatch::Mismatch(format!(
                            "XCLAIM JUSTID[{i}]: invalid StreamId {item:?}"
                        ));
                    };
                    if min_idle <= 0 {
                        if claimable[i].0 != got_id {
                            return ReplyMatch::Mismatch(format!(
                                "XCLAIM JUSTID[{i}]: got {got_id}, expected {}",
                                claimable[i].0
                            ));
                        }
                    } else {
                        let Some(rel) =
                            claimable[cursor..].iter().position(|(id, _)| *id == got_id)
                        else {
                            return ReplyMatch::Mismatch(format!(
                                "XCLAIM JUSTID[{i}]: {got_id} not in remaining claimable IDs"
                            ));
                        };
                        cursor += rel + 1;
                    }
                }
                ReplyMatch::Match
            } else if min_idle <= 0 {
                check_stream_entry_list("XCLAIM", &claimable, elements)
            } else {
                let mut cursor = 0usize;
                for (i, item) in elements.iter().enumerate() {
                    let RespValue::Array { elements: pair } = item else {
                        return ReplyMatch::Mismatch(format!("XCLAIM[{i}]: entry not Array"));
                    };
                    let Some(got_id) = pair
                        .first()
                        .and_then(RespValue::as_bulk)
                        .and_then(|b| StreamId::parse_strict(b.as_bytes()))
                    else {
                        return ReplyMatch::Mismatch(format!("XCLAIM[{i}]: invalid entry ID"));
                    };
                    let Some(rel) = claimable[cursor..].iter().position(|(id, _)| *id == got_id)
                    else {
                        return ReplyMatch::Mismatch(format!(
                            "XCLAIM[{i}]: {got_id} not in remaining claimable IDs"
                        ));
                    };
                    let expected_entry = claimable[cursor + rel];
                    cursor += rel + 1;
                    if let ReplyMatch::Mismatch(m) = check_stream_entry_list(
                        "XCLAIM",
                        &[expected_entry],
                        std::slice::from_ref(item),
                    ) {
                        return ReplyMatch::Mismatch(m);
                    }
                }
                ReplyMatch::Match
            }
        }
        "XAUTOCLAIM" => {
            let Ok(parsed) = parse_xautoclaim(args) else {
                return ReplyMatch::Mismatch("XAUTOCLAIM: invalid args".into());
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!(
                    "XAUTOCLAIM: expected 3-element Array, got {reply:?}"
                ));
            };
            if elements.len() != 3 {
                return ReplyMatch::Mismatch(format!(
                    "XAUTOCLAIM: reply len {} != 3",
                    elements.len()
                ));
            }
            let Some(got_cursor) = elements[0]
                .as_bulk()
                .and_then(|b| StreamId::parse_strict(b.as_bytes()))
            else {
                return ReplyMatch::Mismatch(format!(
                    "XAUTOCLAIM: invalid cursor {:?}",
                    elements[0]
                ));
            };
            let RespValue::Array {
                elements: got_claimed_elems,
            } = &elements[1]
            else {
                return ReplyMatch::Mismatch(format!(
                    "XAUTOCLAIM: claimed list not Array: {:?}",
                    elements[1]
                ));
            };
            let RespValue::Array {
                elements: got_deleted_elems,
            } = &elements[2]
            else {
                return ReplyMatch::Mismatch(format!(
                    "XAUTOCLAIM: deleted list not Array: {:?}",
                    elements[2]
                ));
            };

            let Some(KvEntry {
                value: KvValue::Stream(prev_stream),
                ..
            }) = prev_state.get(db, parsed.key)
            else {
                return ReplyMatch::Mismatch("XAUTOCLAIM: prev key absent or non-stream".into());
            };
            let Some(prev_cg) = prev_stream.groups.get(parsed.group) else {
                return ReplyMatch::Mismatch("XAUTOCLAIM: prev group missing".into());
            };
            let Some(KvEntry {
                value: KvValue::Stream(next_stream),
                ..
            }) = next_state.get(db, parsed.key)
            else {
                return ReplyMatch::Mismatch("XAUTOCLAIM: next key absent or non-stream".into());
            };
            let Some(next_cg) = next_stream.groups.get(parsed.group) else {
                return ReplyMatch::Mismatch("XAUTOCLAIM: next group missing".into());
            };
            if !next_cg.consumers.contains_key(parsed.consumer) {
                return ReplyMatch::Mismatch(
                    "XAUTOCLAIM: caller consumer missing from next group state".into(),
                );
            }

            let mut got_deleted = Vec::with_capacity(got_deleted_elems.len());
            for (i, item) in got_deleted_elems.iter().enumerate() {
                let Some(id) = item
                    .as_bulk()
                    .and_then(|b| StreamId::parse_strict(b.as_bytes()))
                else {
                    return ReplyMatch::Mismatch(format!(
                        "XAUTOCLAIM deleted[{i}]: invalid StreamId {item:?}"
                    ));
                };
                if next_cg.pel.contains_key(&id) {
                    return ReplyMatch::Mismatch(format!(
                        "XAUTOCLAIM deleted[{i}]: {id} still present in next PEL"
                    ));
                }
                got_deleted.push(id);
            }

            let mut got_claimed_ids = Vec::with_capacity(got_claimed_elems.len());
            for (i, item) in got_claimed_elems.iter().enumerate() {
                let id = if parsed.justid {
                    let Some(id) = item
                        .as_bulk()
                        .and_then(|b| StreamId::parse_strict(b.as_bytes()))
                    else {
                        return ReplyMatch::Mismatch(format!(
                            "XAUTOCLAIM JUSTID[{i}]: invalid StreamId {item:?}"
                        ));
                    };
                    id
                } else {
                    let RespValue::Array { elements: pair } = item else {
                        return ReplyMatch::Mismatch(format!(
                            "XAUTOCLAIM claimed[{i}]: expected 2-element entry array"
                        ));
                    };
                    let Some(id) = pair
                        .first()
                        .and_then(RespValue::as_bulk)
                        .and_then(|b| StreamId::parse_strict(b.as_bytes()))
                    else {
                        return ReplyMatch::Mismatch(format!(
                            "XAUTOCLAIM claimed[{i}]: invalid entry ID"
                        ));
                    };
                    let Some(fields) = prev_stream.entries.get(&id) else {
                        return ReplyMatch::Mismatch(format!(
                            "XAUTOCLAIM claimed[{i}]: {id} absent from prev stream"
                        ));
                    };
                    if let ReplyMatch::Mismatch(m) = check_stream_entry_list(
                        "XAUTOCLAIM",
                        &[(id, Some(fields.as_slice()))],
                        std::slice::from_ref(item),
                    ) {
                        return ReplyMatch::Mismatch(m);
                    }
                    id
                };
                if next_cg
                    .pel
                    .get(&id)
                    .is_none_or(|p| p.consumer.as_slice() != parsed.consumer)
                {
                    return ReplyMatch::Mismatch(format!(
                        "XAUTOCLAIM claimed[{i}]: {id} not owned by caller consumer in next PEL"
                    ));
                }
                got_claimed_ids.push(id);
            }

            if parsed.min_idle == 0 {
                let mut exp_claimed = Vec::new();
                let mut exp_deleted = Vec::new();
                let mut rem = parsed.count;
                let mut iter = prev_cg.pel.range(parsed.start_id..);
                while rem > 0 {
                    let Some((&id, _)) = iter.next() else {
                        break;
                    };
                    if prev_stream.entries.contains_key(&id) {
                        exp_claimed.push(id);
                    } else {
                        exp_deleted.push(id);
                    }
                    rem -= 1;
                }
                let exp_cursor = iter.next().map_or(StreamId::ZERO, |(&id, _)| id);
                if got_cursor != exp_cursor {
                    return ReplyMatch::Mismatch(format!(
                        "XAUTOCLAIM (min_idle=0): cursor {got_cursor} != expected {exp_cursor}"
                    ));
                }
                if got_deleted != exp_deleted {
                    return ReplyMatch::Mismatch(format!(
                        "XAUTOCLAIM (min_idle=0): deleted {got_deleted:?} != expected {exp_deleted:?}"
                    ));
                }
                if got_claimed_ids != exp_claimed {
                    return ReplyMatch::Mismatch(format!(
                        "XAUTOCLAIM (min_idle=0): claimed {got_claimed_ids:?} != expected {exp_claimed:?}"
                    ));
                }
                return ReplyMatch::Match;
            }

            // min_idle > 0: validate attempts/count bounds, exact dangling deletions in visited
            // prefix, and subsequence membership of claimed live entries.
            if got_claimed_ids.len() + got_deleted.len() > parsed.count {
                return ReplyMatch::Mismatch(format!(
                    "XAUTOCLAIM: claimed+deleted {} > count {}",
                    got_claimed_ids.len() + got_deleted.len(),
                    parsed.count
                ));
            }
            let attempts = parsed.count.saturating_mul(10);
            let visited: Vec<StreamId> = if got_cursor.is_zero() {
                prev_cg
                    .pel
                    .range(parsed.start_id..)
                    .map(|(&id, _)| id)
                    .collect()
            } else {
                if !prev_cg.pel.contains_key(&got_cursor) || got_cursor < parsed.start_id {
                    return ReplyMatch::Mismatch(format!(
                        "XAUTOCLAIM: cursor {got_cursor} not in prev PEL >= {}",
                        parsed.start_id
                    ));
                }
                prev_cg
                    .pel
                    .range(parsed.start_id..got_cursor)
                    .map(|(&id, _)| id)
                    .collect()
            };
            if visited.len() > attempts {
                return ReplyMatch::Mismatch(format!(
                    "XAUTOCLAIM: visited {} > attempts {attempts}",
                    visited.len()
                ));
            }
            if !got_cursor.is_zero()
                && visited.len() < attempts
                && got_claimed_ids.len() + got_deleted.len() < parsed.count
            {
                return ReplyMatch::Mismatch(format!(
                    "XAUTOCLAIM: stopped early at cursor {got_cursor} after {} visited (< {attempts}) and {} returned (< {})",
                    visited.len(),
                    got_claimed_ids.len() + got_deleted.len(),
                    parsed.count
                ));
            }
            let exp_deleted: Vec<StreamId> = visited
                .iter()
                .copied()
                .filter(|id| !prev_stream.entries.contains_key(id))
                .collect();
            if got_deleted != exp_deleted {
                return ReplyMatch::Mismatch(format!(
                    "XAUTOCLAIM: deleted {got_deleted:?} != expected {exp_deleted:?}"
                ));
            }
            let live_visited: Vec<StreamId> = visited
                .iter()
                .copied()
                .filter(|id| prev_stream.entries.contains_key(id))
                .collect();
            let mut cur = 0usize;
            for (i, &cid) in got_claimed_ids.iter().enumerate() {
                let Some(rel) = live_visited[cur..].iter().position(|&id| id == cid) else {
                    return ReplyMatch::Mismatch(format!(
                        "XAUTOCLAIM claimed[{i}]: {cid} not in remaining visited live PEL entries"
                    ));
                };
                cur += rel + 1;
            }
            ReplyMatch::Match
        }
        _ => ReplyMatch::Mismatch(format!("unsupported stream write command {cmd_upper}")),
    }
}

/// Checks whether a non-mutating Stream write reply is valid at `state`.
pub fn is_valid_noop(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    match cmd_upper {
        "XADD" => {
            let Ok(parsed) = parse_xadd(args) else {
                return false;
            };
            parsed.no_mkstream
                && reply.is_nil()
                && is_plausibly_expired(state.get(db, args[0].as_bytes()), wall_range_ms)
        }
        "XDEL" => {
            if args.len() < 2 || reply.as_int() != Some(0) {
                return false;
            }
            let entry = state.get(db, args[0].as_bytes());
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            matches!(
                entry,
                Some(KvEntry {
                    value: KvValue::Stream(s),
                    ..
                }) if args[1..]
                    .iter()
                    .all(|a| StreamId::parse_strict(a.as_bytes()).is_some_and(|id| !s.entries.contains_key(&id)))
            )
        }
        "XTRIM" => {
            if args.len() < 3 || reply.as_int() != Some(0) {
                return false;
            }
            let entry = state.get(db, args[0].as_bytes());
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            let Ok((Some(trim), _)) = parse_trim_options(args, 1) else {
                return false;
            };
            matches!(
                entry,
                Some(KvEntry {
                    value: KvValue::Stream(s),
                    ..
                }) if match trim.strategy {
                    TrimStrategy::MaxLen(n) => s.entries.len() <= n,
                    TrimStrategy::MinId(min_id) => s.entries.keys().next().is_none_or(|&first| first >= min_id),
                }
            )
        }
        "XACK" => {
            if args.len() < 3 || reply.as_int() != Some(0) {
                return false;
            }
            let entry = state.get(db, args[0].as_bytes());
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            let Some(KvEntry {
                value: KvValue::Stream(s),
                ..
            }) = entry
            else {
                return false;
            };
            let Some(cg) = s.groups.get(args[1].as_bytes()) else {
                return true;
            };
            args[2..].iter().all(|a| {
                StreamId::parse_strict(a.as_bytes()).is_some_and(|id| !cg.pel.contains_key(&id))
            })
        }
        "XGROUP" => {
            let Some(sub) = args.first().and_then(ByteStr::as_str) else {
                return false;
            };
            if args.len() < 3 {
                return false;
            }
            let entry = state.get(db, args[1].as_bytes());
            if !is_plausibly_alive(entry, wall_range_ms) {
                return false;
            }
            let KvValue::Stream(s) = &entry.unwrap().value else {
                return false;
            };
            if sub.eq_ignore_ascii_case("DESTROY") {
                reply.as_int() == Some(0) && !s.groups.contains_key(args[2].as_bytes())
            } else if sub.eq_ignore_ascii_case("CREATECONSUMER") {
                args.len() == 4
                    && reply.as_int() == Some(0)
                    && s.groups
                        .get(args[2].as_bytes())
                        .is_some_and(|cg| cg.consumers.contains_key(args[3].as_bytes()))
            } else if sub.eq_ignore_ascii_case("DELCONSUMER") {
                args.len() == 4
                    && reply.as_int() == Some(0)
                    && s.groups
                        .get(args[2].as_bytes())
                        .is_some_and(|cg| !cg.consumers.contains_key(args[3].as_bytes()))
            } else {
                false
            }
        }
        "XREADGROUP" => {
            let Ok(parsed) = parse_xread("XREADGROUP", args) else {
                return false;
            };
            let (group_name, consumer_name) = parsed.group_consumer.unwrap();
            if reply.is_nil() {
                return parsed.streams.iter().all(|(key, req_id)| {
                    let Some(KvEntry {
                        value: KvValue::Stream(s),
                        ..
                    }) = state.get(db, key)
                    else {
                        return false;
                    };
                    let Some(cg) = s.groups.get(group_name) else {
                        return false;
                    };
                    if *req_id == b">" {
                        s.entries
                            .keys()
                            .next_back()
                            .is_none_or(|&max_id| max_id <= cg.last_delivered_id)
                    } else {
                        false
                    }
                });
            }
            // Reading history (`0` or concrete ID) does not mutate stream/PEL state.
            let Some(got_streams) = extract_xread_reply_streams(reply) else {
                return false;
            };
            let limit = parsed.count.unwrap_or(usize::MAX);
            if got_streams.len() != parsed.streams.len() {
                return false;
            }
            for ((gk, gitems), (ek, req_id)) in got_streams.iter().zip(parsed.streams.iter()) {
                if gk != ek || *req_id == b">" {
                    return false;
                }
                let Some(after_id) = StreamId::parse_strict(req_id) else {
                    return false;
                };
                let Some(KvEntry {
                    value: KvValue::Stream(s),
                    ..
                }) = state.get(db, ek)
                else {
                    return false;
                };
                let Some(cg) = s.groups.get(group_name) else {
                    return false;
                };
                let expected: Vec<ExpectedStreamEntry<'_>> = cg
                    .consumers
                    .get(consumer_name)
                    .into_iter()
                    .flat_map(|ids| ids.iter().copied())
                    .filter(|&id| id > after_id)
                    .take(limit)
                    .map(|id| (id, s.entries.get(&id).map(Vec::as_slice)))
                    .collect();
                if !check_stream_entry_list("XREADGROUP", &expected, gitems).is_match() {
                    return false;
                }
            }
            true
        }
        "XCLAIM" => matches!(reply, RespValue::Array { elements } if elements.is_empty()),
        "XAUTOCLAIM" => {
            let Ok(parsed) = parse_xautoclaim(args) else {
                return false;
            };
            let RespValue::Array { elements } = reply else {
                return false;
            };
            if elements.len() != 3 {
                return false;
            }
            let Some(got_cursor) = elements[0]
                .as_bulk()
                .and_then(|b| StreamId::parse_strict(b.as_bytes()))
            else {
                return false;
            };
            let claimed_empty =
                matches!(&elements[1], RespValue::Array { elements: e } if e.is_empty());
            let deleted_empty =
                matches!(&elements[2], RespValue::Array { elements: e } if e.is_empty());
            if !claimed_empty || !deleted_empty {
                return false;
            }
            let entry = state.get(db, parsed.key);
            if !is_plausibly_alive(entry, wall_range_ms) {
                return false;
            }
            let KvValue::Stream(s) = &entry.unwrap().value else {
                return false;
            };
            let Some(cg) = s.groups.get(parsed.group) else {
                return false;
            };
            if parsed.min_idle == 0 {
                return got_cursor.is_zero() && cg.pel.range(parsed.start_id..).next().is_none();
            }
            let attempts = parsed.count.saturating_mul(10);
            if got_cursor.is_zero() {
                let mut visited = 0usize;
                for (&id, _) in cg.pel.range(parsed.start_id..) {
                    visited += 1;
                    if visited > attempts || !s.entries.contains_key(&id) {
                        return false;
                    }
                }
                true
            } else {
                if !cg.pel.contains_key(&got_cursor) || got_cursor < parsed.start_id {
                    return false;
                }
                let mut visited = 0usize;
                for (&id, _) in cg.pel.range(parsed.start_id..got_cursor) {
                    visited += 1;
                    if !s.entries.contains_key(&id) {
                        return false;
                    }
                }
                visited == attempts
            }
        }
        _ => false,
    }
}

/// Checks whether `-BUSYGROUP`, `-NOGROUP`, or `-ERR` on a Stream command is state-valid.
pub fn is_valid_semantic_error(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    error_code: &str,
    wall_range_ms: (i64, i64),
) -> bool {
    match error_code {
        "BUSYGROUP" => {
            if cmd_upper != "XGROUP" || args.len() < 3 {
                return false;
            }
            if !args[0]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("CREATE"))
            {
                return false;
            }
            let entry = state.get(db, args[1].as_bytes());
            is_plausibly_alive(entry, wall_range_ms)
                && matches!(
                    entry.unwrap().value,
                    KvValue::Stream(ref s) if s.groups.contains_key(args[2].as_bytes())
                )
        }
        "NOGROUP" => match cmd_upper {
            "XGROUP" => {
                if args.len() < 3 {
                    return false;
                }
                let Some(sub) = args[0].as_str() else {
                    return false;
                };
                if !(sub.eq_ignore_ascii_case("SETID")
                    || sub.eq_ignore_ascii_case("CREATECONSUMER")
                    || sub.eq_ignore_ascii_case("DELCONSUMER"))
                {
                    return false;
                }
                let entry = state.get(db, args[1].as_bytes());
                is_plausibly_expired(entry, wall_range_ms)
                    || matches!(
                        entry,
                        Some(KvEntry {
                            value: KvValue::Stream(s),
                            ..
                        }) if !s.groups.contains_key(args[2].as_bytes())
                    )
            }
            "XREADGROUP" => {
                let Ok(parsed) = parse_xread("XREADGROUP", args) else {
                    return false;
                };
                let (group_name, _) = parsed.group_consumer.unwrap();
                parsed.streams.iter().any(|(key, _)| {
                    let entry = state.get(db, key);
                    is_plausibly_expired(entry, wall_range_ms)
                        || matches!(
                            entry,
                            Some(KvEntry {
                                value: KvValue::Stream(s),
                                ..
                            }) if !s.groups.contains_key(group_name)
                        )
                })
            }
            "XPENDING" | "XCLAIM" | "XAUTOCLAIM" => {
                if args.len() < 2 {
                    return false;
                }
                let entry = state.get(db, args[0].as_bytes());
                is_plausibly_expired(entry, wall_range_ms)
                    || matches!(
                        entry,
                        Some(KvEntry {
                            value: KvValue::Stream(s),
                            ..
                        }) if !s.groups.contains_key(args[1].as_bytes())
                    )
            }
            _ => false,
        },
        "ERR" => match cmd_upper {
            "XADD" => {
                let Ok(parsed) = parse_xadd(args) else {
                    return true;
                };
                let entry = state.get(db, args[0].as_bytes());
                if !is_plausibly_alive(entry, wall_range_ms) {
                    return false;
                }
                if let Some(KvEntry {
                    value: KvValue::Stream(s),
                    ..
                }) = entry
                {
                    return resolve_xadd_id(s.last_generated_id, &parsed.id_spec, wall_range_ms.0)
                        .is_err();
                }
                false
            }
            "XGROUP" => {
                let Some(sub) = args.first().and_then(ByteStr::as_str) else {
                    return true;
                };
                if sub.eq_ignore_ascii_case("CREATE") {
                    if args.len() < 4 {
                        return true;
                    }
                    let Ok((mkstream, _)) = parse_entries_read_opt(args, 4) else {
                        return true;
                    };
                    if args[3].as_bytes() != b"$"
                        && StreamId::parse_strict(args[3].as_bytes()).is_none()
                    {
                        return true;
                    }
                    !mkstream
                        && is_plausibly_expired(state.get(db, args[1].as_bytes()), wall_range_ms)
                } else if sub.eq_ignore_ascii_case("DESTROY")
                    || sub.eq_ignore_ascii_case("SETID")
                    || sub.eq_ignore_ascii_case("CREATECONSUMER")
                    || sub.eq_ignore_ascii_case("DELCONSUMER")
                {
                    args.len() < 3
                        || is_plausibly_expired(state.get(db, args[1].as_bytes()), wall_range_ms)
                } else {
                    true
                }
            }
            "XSETID" => {
                if args.len() < 2 {
                    return true;
                }
                let Some(id) = StreamId::parse_strict(args[1].as_bytes()) else {
                    return true;
                };
                let entry = state.get(db, args[0].as_bytes());
                if is_plausibly_expired(entry, wall_range_ms) {
                    return true;
                }
                if let Some(KvEntry {
                    value: KvValue::Stream(s),
                    ..
                }) = entry
                {
                    return id < s.max_deleted_entry_id
                        || s.entries.keys().next_back().is_some_and(|&top| id < top);
                }
                false
            }
            "XTRIM" => args.len() < 3 || parse_trim_options(args, 1).is_err(),
            "XDEL" => {
                args.len() < 2
                    || args[1..]
                        .iter()
                        .any(|a| StreamId::parse_strict(a.as_bytes()).is_none())
            }
            "XACK" => {
                args.len() < 3
                    || args[2..]
                        .iter()
                        .any(|a| StreamId::parse_strict(a.as_bytes()).is_none())
            }
            "XRANGE" | "XREVRANGE" => {
                args.len() < 3
                    || StreamId::parse_range_start(args[1].as_bytes()).is_none()
                    || StreamId::parse_range_end(args[2].as_bytes()).is_none()
            }
            "XREAD" | "XREADGROUP" => parse_xread(cmd_upper, args).is_err(),
            "XAUTOCLAIM" => parse_xautoclaim(args).is_err(),
            "XCLAIM" => {
                if args.len() < 5 || parse_valkey_i64(args[3].as_bytes()).is_none() {
                    return true;
                }
                let mut j = 4;
                let mut id_count = 0usize;
                while j < args.len() && StreamId::parse_strict(args[j].as_bytes()).is_some() {
                    id_count += 1;
                    j += 1;
                }
                if id_count == 0 {
                    return true;
                }
                while j < args.len() {
                    let Some(opt) = args[j].as_str() else {
                        return true;
                    };
                    if opt.eq_ignore_ascii_case("FORCE") || opt.eq_ignore_ascii_case("JUSTID") {
                        j += 1;
                    } else if opt.eq_ignore_ascii_case("IDLE")
                        || opt.eq_ignore_ascii_case("TIME")
                        || opt.eq_ignore_ascii_case("RETRYCOUNT")
                    {
                        if args
                            .get(j + 1)
                            .and_then(|a| parse_valkey_i64(a.as_bytes()))
                            .is_none()
                        {
                            return true;
                        }
                        j += 2;
                    } else if opt.eq_ignore_ascii_case("LASTID") {
                        if args
                            .get(j + 1)
                            .and_then(|a| StreamId::parse_strict(a.as_bytes()))
                            .is_none()
                        {
                            return true;
                        }
                        j += 2;
                    } else {
                        return true;
                    }
                }
                false
            }
            "XPENDING" => {
                if args.len() == 2 {
                    false
                } else {
                    let mut idx = 2;
                    let bad_idle = if args
                        .get(idx)
                        .and_then(ByteStr::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("IDLE"))
                    {
                        let ok = args
                            .get(idx + 1)
                            .and_then(|a| parse_valkey_i64(a.as_bytes()))
                            .is_some();
                        idx += 2;
                        !ok
                    } else {
                        false
                    };
                    bad_idle
                        || (args.len() != idx + 3 && args.len() != idx + 4)
                        || StreamId::parse_range_start(args[idx].as_bytes()).is_none()
                        || StreamId::parse_range_end(args[idx + 1].as_bytes()).is_none()
                        || parse_valkey_i64(args[idx + 2].as_bytes()).is_none()
                }
            }
            _ => false,
        },
        _ => false,
    }
}
