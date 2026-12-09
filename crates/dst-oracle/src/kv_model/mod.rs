// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Multi-DB + hash-slot 6-type Valkey state machine (`KvState`), propagated command
//! replay, exact numeric TTL/reply verification, and key-access extraction.

pub mod bitmap;
pub mod dump_restore;
pub mod expiry;
pub mod geo;
pub mod hash;
pub mod hll;
pub mod list;
pub mod script;
pub mod set;
pub mod sort;
pub mod stream;
pub mod string;
pub mod zset;

pub use expiry::{
    check_ttl_reply, is_definitely_alive, is_definitely_expired, is_plausibly_alive,
    is_plausibly_expired,
};
pub use hash::{HashFieldEntry, HashModel};
pub use stream::{ConsumerGroupModel, PelEntry, StreamId, StreamModel};
pub use zset::ZSetModel;

use dst_schema::{ByteStr, ClientHistoryRecord, RespValue};
pub use sim_client::crc16::key_hash_slot;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::hash::{Hash, Hasher};

/// Logical Valkey database index (`0..dbnum`).
pub type DbId = u32;

/// Valkey Cluster hash slot (`0..16384`).
pub type SlotId = u16;

/// Default number of databases matching Valkey's `databases 16`.
pub const DEFAULT_DBNUM: u32 = 16;

/// Stable identifier of an atomic `ExecutionUnit` within a node incarnation.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct ExecutionUnitId {
    pub node_id: String,
    pub boot_id: u32,
    pub eu_idx: usize,
}

/// Totally ordered IEEE-754 `f64` rejecting `NaN` and canonicalizing `-0.0` to `0.0`.
#[derive(Clone, Copy, Debug)]
pub struct OrderedF64(f64);

impl OrderedF64 {
    /// Creates an `OrderedF64`, returning `None` if `v` is `NaN` and normalizing `-0.0` to `0.0`.
    pub fn new(v: f64) -> Option<Self> {
        if v.is_nan() {
            return None;
        }
        Some(Self(if v == 0.0 { 0.0 } else { v }))
    }

    /// Returns the underlying `f64`.
    pub fn get(self) -> f64 {
        self.0
    }

    /// Parses a Valkey floating-point argument (`inf`, `+inf`, `-inf`, `infinity`, `-infinity`,
    /// decimal/scientific floats), rejecting `NaN` and leading/trailing whitespace or garbage.
    pub fn parse_valkey(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty()
            || bytes[0].is_ascii_whitespace()
            || bytes[bytes.len() - 1].is_ascii_whitespace()
        {
            return None;
        }
        let s = std::str::from_utf8(bytes).ok()?;
        if s.eq_ignore_ascii_case("inf")
            || s.eq_ignore_ascii_case("+inf")
            || s.eq_ignore_ascii_case("infinity")
            || s.eq_ignore_ascii_case("+infinity")
        {
            return Some(Self(f64::INFINITY));
        }
        if s.eq_ignore_ascii_case("-inf") || s.eq_ignore_ascii_case("-infinity") {
            return Some(Self(f64::NEG_INFINITY));
        }
        let v = s.parse::<f64>().ok()?;
        Self::new(v)
    }
}

impl PartialEq for OrderedF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for OrderedF64 {}

impl PartialOrd for OrderedF64 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrderedF64 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl Hash for OrderedF64 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.to_bits().hash(state);
    }
}

impl fmt::Display for OrderedF64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_infinite() {
            if self.0.is_sign_positive() {
                f.write_str("inf")
            } else {
                f.write_str("-inf")
            }
        } else {
            write!(f, "{}", self.0)
        }
    }
}

/// Value variants for all 6 Valkey core data types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvValue {
    String(Vec<u8>),
    List(VecDeque<Vec<u8>>),
    Hash(HashModel),
    Set(BTreeSet<Vec<u8>>),
    ZSet(ZSetModel),
    Stream(StreamModel),
}

impl KvValue {
    /// Returns the Valkey `TYPE` reply string for this value.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::String(_) => "string",
            Self::List(_) => "list",
            Self::Hash(_) => "hash",
            Self::Set(_) => "set",
            Self::ZSet(_) => "zset",
            Self::Stream(_) => "stream",
        }
    }
}

/// Single keyspace entry storing hash slot, typed value, and optional absolute millisecond TTL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvEntry {
    pub slot: SlotId,
    pub value: KvValue,
    pub expire_at_ms: Option<i64>,
}

/// Single Valkey database table with deterministic `BTreeMap` storage and `by_slot` index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DbTable {
    entries: BTreeMap<Vec<u8>, KvEntry>,
    by_slot: BTreeMap<SlotId, BTreeSet<Vec<u8>>>,
}

impl DbTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn entries(&self) -> &BTreeMap<Vec<u8>, KvEntry> {
        &self.entries
    }

    pub fn keys(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.entries.keys()
    }

    pub fn get(&self, key: &[u8]) -> Option<&KvEntry> {
        self.entries.get(key)
    }

    pub fn get_mut(&mut self, key: &[u8]) -> Option<&mut KvEntry> {
        self.entries.get_mut(key)
    }

    /// Inserts or replaces `key`, maintaining `by_slot` via `sim_client::crc16::key_hash_slot`.
    pub fn insert(&mut self, key: Vec<u8>, mut entry: KvEntry) -> Option<KvEntry> {
        let slot = key_hash_slot(&key);
        entry.slot = slot;
        self.by_slot.entry(slot).or_default().insert(key.clone());
        self.entries.insert(key, entry)
    }

    /// Removes `key`, updating `by_slot` and pruning empty slot buckets.
    pub fn remove(&mut self, key: &[u8]) -> Option<KvEntry> {
        let removed = self.entries.remove(key)?;
        if let Some(bucket) = self.by_slot.get_mut(&removed.slot) {
            bucket.remove(key);
            if bucket.is_empty() {
                self.by_slot.remove(&removed.slot);
            }
        }
        Some(removed)
    }

    /// Removes all entries and slot index buckets in this DB.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.by_slot.clear();
    }

    /// Returns the sorted key set mapped to `slot`, if any.
    pub fn keys_in_slot(&self, slot: SlotId) -> Option<&BTreeSet<Vec<u8>>> {
        self.by_slot.get(&slot)
    }

    /// Deletes all entries whose `expire_at_ms < wall_ms` (matching `rdb.c:4154` and
    /// `expire.c:981`), and purges expired hash fields (`rdb.c:2450,2568`), removing any hash that
    /// becomes empty (`rdb.c:2604`). Returns the number of keys removed.
    pub fn purge_expired_before(&mut self, wall_ms: i64) -> usize {
        let expired: Vec<Vec<u8>> = self
            .entries
            .iter()
            .filter(|(_, e)| e.expire_at_ms.is_some_and(|exp| exp < wall_ms))
            .map(|(k, _)| k.clone())
            .collect();
        let mut count = expired.len();
        for k in expired {
            self.remove(&k);
        }
        let mut emptied_hashes = Vec::new();
        for (k, entry) in &mut self.entries {
            if let KvValue::Hash(h) = &mut entry.value {
                h.purge_expired_before(wall_ms);
                if h.is_empty() {
                    emptied_hashes.push(k.clone());
                }
            }
        }
        count += emptied_hashes.len();
        for k in emptied_hashes {
            self.remove(&k);
        }
        count
    }

    /// Purges hash fields with `expire_at_ms <= wall_ms` and removes hashes that become empty,
    /// leaving top-level key expirations untouched. Mirrors `rewriteHashObject()` (`src/aof.c:2932`)
    /// during pure-RESP `.base.aof` rewrites (`rewriteObjectRio()` still emits expired top-level keys).
    pub fn purge_expired_hash_fields_at_or_before(&mut self, wall_ms: i64) -> usize {
        let mut count = 0;
        let mut emptied_hashes = Vec::new();
        for (k, entry) in &mut self.entries {
            if let KvValue::Hash(h) = &mut entry.value {
                count += h.purge_expired_at_or_before(wall_ms);
                if h.is_empty() {
                    emptied_hashes.push(k.clone());
                }
            }
        }
        for k in emptied_hashes {
            self.remove(&k);
        }
        count
    }
}

/// Multi-database Valkey state container (`0..dbnum`, default `16`) plus loaded Valkey
/// Function libraries (`library_name -> full source code including shebang`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvState {
    dbs: Vec<DbTable>,
    functions: BTreeMap<String, String>,
}

impl Default for KvState {
    fn default() -> Self {
        Self::new(DEFAULT_DBNUM)
    }
}

impl KvState {
    pub fn new(dbnum: u32) -> Self {
        let n = dbnum.max(1) as usize;
        Self {
            dbs: vec![DbTable::new(); n],
            functions: BTreeMap::new(),
        }
    }

    pub fn functions(&self) -> &BTreeMap<String, String> {
        &self.functions
    }

    pub fn functions_mut(&mut self) -> &mut BTreeMap<String, String> {
        &mut self.functions
    }

    pub fn empty() -> Self {
        Self::default()
    }

    pub fn dbnum(&self) -> u32 {
        self.dbs.len() as u32
    }

    pub fn dbs(&self) -> &[DbTable] {
        &self.dbs
    }

    pub fn db(&self, db: DbId) -> Option<&DbTable> {
        self.dbs.get(db as usize)
    }

    pub fn db_mut(&mut self, db: DbId) -> Option<&mut DbTable> {
        self.dbs.get_mut(db as usize)
    }

    fn ensure_db_mut(&mut self, db: DbId) -> Result<&mut DbTable, ModelError> {
        let idx = db as usize;
        if idx >= 65_536 {
            return Err(ModelError::InvalidArgument(format!(
                "invalid DB index {db}"
            )));
        }
        if idx >= self.dbs.len() {
            self.dbs.resize_with(idx + 1, DbTable::new);
        }
        Ok(&mut self.dbs[idx])
    }

    pub fn get(&self, db: DbId, key: &[u8]) -> Option<&KvEntry> {
        self.db(db)?.get(key)
    }

    pub fn set_entry(&mut self, db: DbId, key: Vec<u8>, entry: KvEntry) -> Option<KvEntry> {
        let idx = db as usize;
        if idx >= self.dbs.len() {
            if idx >= 65_536 {
                return None;
            }
            self.dbs.resize_with(idx + 1, DbTable::new);
        }
        self.dbs[idx].insert(key, entry)
    }

    pub fn set_value(
        &mut self,
        db: DbId,
        key: Vec<u8>,
        value: KvValue,
        expire_at_ms: Option<i64>,
    ) -> Option<KvEntry> {
        let slot = key_hash_slot(&key);
        self.set_entry(
            db,
            key,
            KvEntry {
                slot,
                value,
                expire_at_ms,
            },
        )
    }

    pub fn remove_entry(&mut self, db: DbId, key: &[u8]) -> Option<KvEntry> {
        self.db_mut(db)?.remove(key)
    }

    pub fn keys_in_slot(&self, db: DbId, slot: SlotId) -> Option<&BTreeSet<Vec<u8>>> {
        self.db(db)?.keys_in_slot(slot)
    }

    /// Removes all keys across every DB with `expire_at_ms < wall_ms`.
    pub fn purge_expired_before(&mut self, wall_ms: i64) -> usize {
        self.dbs
            .iter_mut()
            .map(|t| t.purge_expired_before(wall_ms))
            .sum()
    }

    /// Mirrors `rewriteHashObject()` (`src/aof.c:2932`) omitting volatile hash fields with
    /// `expiry <= commandTimeSnapshot()` during pure-RESP `.base.aof` rewrites.
    pub fn purge_expired_hash_fields_at_or_before(&mut self, wall_ms: i64) -> usize {
        self.dbs
            .iter_mut()
            .map(|t| t.purge_expired_hash_fields_at_or_before(wall_ms))
            .sum()
    }

    pub fn flush_db(&mut self, db: DbId) {
        if let Some(table) = self.db_mut(db) {
            table.clear();
        }
    }

    pub fn flush_all(&mut self) {
        for table in &mut self.dbs {
            table.clear();
        }
    }

    pub fn swap_db(&mut self, db_a: DbId, db_b: DbId) -> Result<(), ModelError> {
        let a = db_a as usize;
        let b = db_b as usize;
        if a >= 65_536 || b >= 65_536 {
            return Err(ModelError::InvalidArgument(format!(
                "SWAPDB invalid DB indices {db_a}, {db_b}"
            )));
        }
        let max_needed = a.max(b) + 1;
        if max_needed > self.dbs.len() {
            self.dbs.resize_with(max_needed, DbTable::new);
        }
        self.dbs.swap(a, b);
        Ok(())
    }
}

/// Errors produced when replaying malformed or unrecognized propagated commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelError {
    UnknownCommand(String),
    InvalidArity(String),
    InvalidArgument(String),
    WrongType,
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCommand(cmd) => write!(f, "unknown command: {cmd}"),
            Self::InvalidArity(msg) => write!(f, "invalid arity: {msg}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::WrongType => f.write_str("WRONGTYPE operation against wrong key type"),
        }
    }
}

impl std::error::Error for ModelError {}

/// Classification hook for module or feature-specific commands (`CustomCommandModel`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustomOpBehavior {
    NormalMutatingWrite,
    LocalUnloggedWrite,
    AsyncTimerWrite,
    ReadOnly,
}

/// Extension trait for feature/module commands (e.g., `RBW.*`) plugged into `KvModel`.
pub trait CustomCommandModel: Send + Sync {
    fn command_names(&self) -> &'static [&'static str];
    fn classify_client_op(&self, op: &ClientHistoryRecord) -> CustomOpBehavior;
    fn apply_propagated(
        &self,
        db: DbId,
        argv: &[ByteStr],
        state: &mut KvState,
    ) -> Result<(), ModelError>;
}

/// Result of comparing an observed RESP reply against `KvState`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplyMatch {
    Match,
    Mismatch(String),
}

impl ReplyMatch {
    pub fn is_match(&self) -> bool {
        matches!(self, Self::Match)
    }
}

/// Key-access classification used by `linearizability.rs` for per-key dependency tracking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyAccess {
    ReadKeys(Vec<Vec<u8>>),
    WriteKeys(Vec<Vec<u8>>),
    AllKeysInDb,
    AllDbs,
    Keyless,
}

/// Parses a strict Valkey base-10 signed 64-bit integer matching `src/util.c:string2ll`.
pub fn parse_valkey_i64(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() {
        return None;
    }
    if bytes == b"0" {
        return Some(0);
    }
    let (digits, neg) = if let Some(rest) = bytes.strip_prefix(b"-") {
        (rest, true)
    } else {
        (bytes, false)
    };
    if digits.is_empty() || digits[0] < b'1' || digits[0] > b'9' {
        return None;
    }
    if !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let _ = neg;
    s.parse::<i64>().ok()
}

/// Returns `true` iff `bytes` is a valid unsigned base-10 `SCAN`/`*SCAN` cursor (`u64`).
pub(crate) fn is_valid_scan_cursor(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(u8::is_ascii_digit)
        && std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .is_some()
}

/// Returns `true` iff `SCAN`/`HSCAN`/`SSCAN`/`ZSCAN` arguments would be rejected with `-ERR`
/// by Valkey's `parseScanCursorOrReply` / `parseScanOptionsOrReply` (`src/db.c`).
pub(crate) fn has_invalid_scan_args(
    args: &[ByteStr],
    has_key: bool,
    allow_type: bool,
    allow_novalues: bool,
    allow_noscores: bool,
) -> bool {
    let cursor_idx = usize::from(has_key);
    let Some(cursor) = args.get(cursor_idx) else {
        return true;
    };
    if !is_valid_scan_cursor(cursor.as_bytes()) {
        return true;
    }
    let mut i = cursor_idx + 1;
    while i < args.len() {
        let Some(tok) = args[i].as_str() else {
            return true;
        };
        if tok.eq_ignore_ascii_case("MATCH") {
            if i + 1 >= args.len() {
                return true;
            }
            i += 2;
        } else if tok.eq_ignore_ascii_case("COUNT") {
            let Some(cnt) = args.get(i + 1).and_then(|a| parse_valkey_i64(a.as_bytes())) else {
                return true;
            };
            if cnt < 1 {
                return true;
            }
            i += 2;
        } else if allow_type && tok.eq_ignore_ascii_case("TYPE") {
            if i + 1 >= args.len() {
                return true;
            }
            i += 2;
        } else if (allow_novalues && tok.eq_ignore_ascii_case("NOVALUES"))
            || (allow_noscores && tok.eq_ignore_ascii_case("NOSCORES"))
        {
            i += 1;
        } else {
            return true;
        }
    }
    false
}

pub(crate) fn resp_as_ordered_f64(v: &RespValue) -> Option<OrderedF64> {
    match v {
        RespValue::Bulk { val } => OrderedF64::parse_valkey(val.as_bytes()),
        RespValue::Double { raw } => OrderedF64::parse_valkey(raw.as_bytes()),
        _ => None,
    }
}

/// Parses a Valkey `UNIT_SECONDS` blocking timeout (`getTimeoutFromObjectOrReply`, `src/timeout.c:163`),
/// accepting finite non-negative floating-point seconds whose millisecond conversion fits in `i64`.
pub(crate) fn parse_blocking_timeout_secs(arg: &ByteStr) -> Option<f64> {
    let v = OrderedF64::parse_valkey(arg.as_bytes())?.get();
    if !v.is_finite() || v < 0.0 || v * 1000.0 > (i64::MAX as f64) {
        return None;
    }
    Some(v)
}

pub(crate) fn resp_is_ok(v: &RespValue) -> bool {
    matches!(v, RespValue::Status { val } if val.as_bytes().eq_ignore_ascii_case(b"OK"))
}

pub(crate) fn format_valkey_f64(v: f64) -> Vec<u8> {
    let norm = if v == 0.0 { 0.0 } else { v };
    format!("{norm}").into_bytes()
}

pub(crate) fn floats_approx_eq(a: f64, b: f64) -> bool {
    if a == b {
        return true;
    }
    if !a.is_finite() || !b.is_finite() {
        return false;
    }
    let scale = a.abs().max(b.abs()).max(1.0);
    (a - b).abs() <= 1e-12 * scale
}

fn cmd_to_upper(cmd: &[u8]) -> Option<String> {
    if cmd.is_empty() || cmd.len() > 64 {
        return None;
    }
    let s = std::str::from_utf8(cmd).ok()?;
    Some(s.to_ascii_uppercase())
}

/// Valkey-compatible glob matcher (`*`, `?`, `[abc]`, `[^a]`, `[a-z]`, `\x`) matching
/// `src/util.c:stringmatchlen`.
pub fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let mut p = 0usize;
    let mut t = 0usize;
    let mut star_p: Option<usize> = None;
    let mut star_t: usize = 0;

    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            while p < pattern.len() && pattern[p] == b'*' {
                p += 1;
            }
            if p == pattern.len() {
                return true;
            }
            star_p = Some(p);
            star_t = t;
            continue;
        }
        if p < pattern.len() {
            if pattern[p] == b'?' {
                p += 1;
                t += 1;
                continue;
            }
            if pattern[p] == b'\\' {
                if p + 1 < pattern.len() && pattern[p + 1] == text[t] {
                    p += 2;
                    t += 1;
                    continue;
                }
            } else if pattern[p] == b'[' {
                if let Some((matched, next_p)) = match_char_class(&pattern[p + 1..], text[t]) {
                    if matched {
                        p += 1 + next_p;
                        t += 1;
                        continue;
                    }
                }
            } else if pattern[p] == text[t] {
                p += 1;
                t += 1;
                continue;
            }
        }
        if let Some(sp) = star_p {
            star_t += 1;
            t = star_t;
            p = sp;
        } else {
            return false;
        }
    }

    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

fn match_char_class(pat: &[u8], ch: u8) -> Option<(bool, usize)> {
    let mut i = 0;
    let mut negated = false;
    if i < pat.len() && pat[i] == b'^' {
        negated = true;
        i += 1;
    }
    let mut matched = false;
    while i < pat.len() {
        if pat[i] == b']' {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        let c = if pat[i] == b'\\' && i + 1 < pat.len() {
            i += 1;
            pat[i]
        } else {
            pat[i]
        };
        if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            let hi = pat[i + 2];
            let (lo, hi) = if c <= hi { (c, hi) } else { (hi, c) };
            if ch >= lo && ch <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if ch == c {
                matched = true;
            }
            i += 1;
        }
    }
    // Unclosed '[': treat as matching end-of-pattern like Valkey's stringmatchlen.
    Some((if negated { !matched } else { matched }, pat.len()))
}

/// Applies one propagated command (`argv[0]` = command name, `argv[1..]` = args) onto `state`,
/// returning the list of touched keys (empty for DB-wide or administrative no-op commands).
pub fn apply_propagated_argv(
    state: &mut KvState,
    db: DbId,
    argv: &[ByteStr],
    wall_ms: i64,
    custom_models: &[&dyn CustomCommandModel],
) -> Result<Vec<Vec<u8>>, ModelError> {
    let Some(cmd_raw) = argv.first() else {
        return Err(ModelError::InvalidArity("empty argv".into()));
    };
    let Some(cmd_upper) = cmd_to_upper(cmd_raw.as_bytes()) else {
        return Err(ModelError::UnknownCommand(cmd_raw.to_lossy_string()));
    };
    let args = &argv[1..];

    // Check custom command plug-ins first.
    for model in custom_models {
        if model
            .command_names()
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&cmd_upper))
        {
            model.apply_propagated(db, argv, state)?;
            return Ok(args
                .first()
                .map(|k| vec![k.as_bytes().to_vec()])
                .unwrap_or_default());
        }
    }

    state.ensure_db_mut(db)?;

    match cmd_upper.as_str() {
        // Keyspace & DB commands.
        "DEL" | "UNLINK" => {
            if args.is_empty() {
                return Err(ModelError::InvalidArity(cmd_upper));
            }
            let mut touched = Vec::with_capacity(args.len());
            for k in args {
                state.remove_entry(db, k.as_bytes());
                touched.push(k.as_bytes().to_vec());
            }
            Ok(touched)
        }
        "SELECT" => Ok(Vec::new()),
        "FLUSHDB" => {
            state.flush_db(db);
            Ok(Vec::new())
        }
        "FLUSHALL" => {
            state.flush_all();
            Ok(Vec::new())
        }
        "SWAPDB" => {
            if args.len() != 2 {
                return Err(ModelError::InvalidArity("SWAPDB".into()));
            }
            let a = parse_valkey_i64(args[0].as_bytes())
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| ModelError::InvalidArgument("SWAPDB invalid db1".into()))?;
            let b = parse_valkey_i64(args[1].as_bytes())
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| ModelError::InvalidArgument("SWAPDB invalid db2".into()))?;
            state.swap_db(a, b)?;
            Ok(Vec::new())
        }
        "RENAME" | "RENAMENX" => {
            if args.len() != 2 {
                return Err(ModelError::InvalidArity(cmd_upper));
            }
            let src = args[0].as_bytes();
            let dst = args[1].as_bytes();
            if src == dst {
                return Ok(vec![src.to_vec()]);
            }
            if cmd_upper == "RENAMENX"
                && state
                    .get(db, dst)
                    .is_some_and(|e| e.expire_at_ms.is_none_or(|exp| wall_ms <= exp))
            {
                return Ok(vec![src.to_vec(), dst.to_vec()]);
            }
            if let Some(entry) = state.remove_entry(db, src) {
                state.set_entry(db, dst.to_vec(), entry);
            }
            Ok(vec![src.to_vec(), dst.to_vec()])
        }
        "COPY" => {
            if args.len() < 2 {
                return Err(ModelError::InvalidArity("COPY".into()));
            }
            let src = args[0].as_bytes();
            let dst = args[1].as_bytes();
            let mut dst_db = db;
            let mut replace = false;
            let mut i = 2;
            while i < args.len() {
                let Some(tok) = args[i].as_str() else {
                    return Err(ModelError::InvalidArgument("COPY non-UTF-8 option".into()));
                };
                if tok.eq_ignore_ascii_case("DB") {
                    let d = args
                        .get(i + 1)
                        .and_then(|a| parse_valkey_i64(a.as_bytes()))
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| ModelError::InvalidArgument("COPY invalid DB".into()))?;
                    dst_db = d;
                    i += 2;
                } else if tok.eq_ignore_ascii_case("REPLACE") {
                    replace = true;
                    i += 1;
                } else {
                    return Err(ModelError::InvalidArgument(format!(
                        "COPY unsupported option {tok}"
                    )));
                }
            }
            if let Some(entry) = state.get(db, src).cloned() {
                let dst_alive = state
                    .get(dst_db, dst)
                    .is_some_and(|e| e.expire_at_ms.is_none_or(|exp| wall_ms <= exp));
                if replace || !dst_alive {
                    state.set_entry(dst_db, dst.to_vec(), entry);
                }
            }
            Ok(vec![src.to_vec(), dst.to_vec()])
        }
        "MOVE" => {
            if args.len() < 2 || args.len() > 3 {
                return Err(ModelError::InvalidArity("MOVE".into()));
            }
            let replace = match args.get(2) {
                None => false,
                Some(tok) if tok.as_bytes().eq_ignore_ascii_case(b"REPLACE") => true,
                Some(tok) => {
                    return Err(ModelError::InvalidArgument(format!(
                        "MOVE unsupported option {}",
                        tok.to_lossy_string()
                    )));
                }
            };
            let key = args[0].as_bytes();
            let dst_db = parse_valkey_i64(args[1].as_bytes())
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| ModelError::InvalidArgument("MOVE invalid DB".into()))?;
            let dst_alive = state
                .get(dst_db, key)
                .is_some_and(|e| e.expire_at_ms.is_none_or(|exp| wall_ms <= exp));
            if dst_db != db && (replace || !dst_alive) {
                if let Some(entry) = state.remove_entry(db, key) {
                    state.set_entry(dst_db, key.to_vec(), entry);
                }
            }
            Ok(vec![key.to_vec()])
        }

        // Expiry commands.
        "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" => {
            expiry::apply_propagated(state, db, &cmd_upper, args, wall_ms)
        }

        // String commands.
        "SET" | "SETNX" | "SETEX" | "PSETEX" | "GETSET" | "GETDEL" | "GETEX" | "MSET"
        | "MSETNX" | "MSETEX" | "INCR" | "DECR" | "INCRBY" | "DECRBY" | "INCRBYFLOAT"
        | "APPEND" | "SETRANGE" => string::apply_propagated(state, db, &cmd_upper, args, wall_ms),

        // Bitmap & Bitfield commands.
        "SETBIT" | "BITOP" | "BITFIELD" => bitmap::apply_propagated(state, db, &cmd_upper, args),

        // HyperLogLog commands (including single-key cache-updating `PFCOUNT`).
        "PFADD" | "PFMERGE" | "PFCOUNT" => hll::apply_propagated(state, db, &cmd_upper, args),

        // List commands.
        "LPUSH" | "RPUSH" | "LPUSHX" | "RPUSHX" | "LPOP" | "RPOP" | "LMOVE" | "RPOPLPUSH"
        | "LSET" | "LREM" | "LTRIM" | "LINSERT" => {
            list::apply_propagated(state, db, &cmd_upper, args)
        }

        // Hash commands (including Valkey 9.x Hash Field Expiration).
        "HSET" | "HMSET" | "HSETNX" | "HSETEX" | "HDEL" | "HGETDEL" | "HEXPIRE" | "HPEXPIRE"
        | "HEXPIREAT" | "HPEXPIREAT" | "HPERSIST" | "HINCRBY" | "HINCRBYFLOAT" => {
            hash::apply_propagated(state, db, &cmd_upper, args, wall_ms)
        }

        // Set commands.
        "SADD" | "SREM" | "SMOVE" | "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" => {
            set::apply_propagated(state, db, &cmd_upper, args)
        }

        // Sorted Set commands.
        "ZADD" | "ZREM" | "ZINCRBY" | "ZPOPMIN" | "ZPOPMAX" | "ZREMRANGEBYRANK"
        | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" => {
            zset::apply_propagated(state, db, &cmd_upper, args)
        }

        // Geo commands (backed by `KvValue::ZSet`).
        "GEOADD" | "GEOSEARCHSTORE" => geo::apply_propagated(state, db, &cmd_upper, args),

        // Stream commands.
        "XADD" | "XDEL" | "XTRIM" | "XGROUP" | "XCLAIM" | "XREADGROUP" | "XACK" | "XSETID" => {
            stream::apply_propagated(state, db, &cmd_upper, args, wall_ms)
        }

        // SORT ... STORE and RESTORE.
        "SORT" => sort::apply_propagated(state, db, args),
        "RESTORE" => dump_restore::apply_propagated(state, db, args, wall_ms),

        // Cluster administrative commands (handle `CLUSTER FLUSHSLOT <slot> [ASYNC|SYNC]`).
        "CLUSTER" => {
            if args
                .first()
                .and_then(|a| cmd_to_upper(a.as_bytes()))
                .as_deref()
                == Some("FLUSHSLOT")
            {
                if let Some(slot_raw) = args.get(1).and_then(|a| parse_valkey_i64(a.as_bytes())) {
                    if (0..16384).contains(&slot_raw) {
                        let target_slot = slot_raw as SlotId;
                        let to_del: Vec<Vec<u8>> = state
                            .db(db)
                            .map(|t| {
                                t.entries()
                                    .keys()
                                    .filter(|k| key_hash_slot(k) == target_slot)
                                    .cloned()
                                    .collect()
                            })
                            .unwrap_or_default();
                        if let Some(tbl) = state.db_mut(db) {
                            for k in &to_del {
                                tbl.remove(k);
                            }
                        }
                        return Ok(to_del);
                    }
                }
            }
            Ok(Vec::new())
        }

        "FUNCTION" => script::apply_function_cmd(state, args),

        // Non-data / administrative commands that may appear in traces/AOF safely as no-ops.
        "PING" | "PUBLISH" | "SPUBLISH" | "CONFIG" | "CLIENT" | "WAIT" | "WAITAOF" | "BGSAVE"
        | "BGREWRITEAOF" | "SAVE" | "MULTI" | "EXEC" | "DISCARD" | "REPLCONF" | "SCRIPT"
        | "DEBUG" | "READONLY" | "READWRITE" | "AUTH" | "HELLO" => Ok(Vec::new()),

        _ => Err(ModelError::UnknownCommand(cmd_upper)),
    }
}

/// Extracts the exact keys read or written by a client command for linearizability analysis.
pub fn extract_op_keys(cmd: &[u8], args: &[ByteStr]) -> KeyAccess {
    let Some(cmd_upper) = cmd_to_upper(cmd) else {
        return KeyAccess::Keyless;
    };

    match cmd_upper.as_str() {
        // Single-key reads (key at args[0]).
        "GET" | "STRLEN" | "GETRANGE" | "SUBSTR" | "GETBIT" | "BITCOUNT" | "BITPOS"
        | "BITFIELD_RO" | "TYPE" | "TTL" | "PTTL" | "EXPIRETIME" | "PEXPIRETIME" | "DUMP"
        | "LLEN" | "LRANGE" | "LINDEX" | "LPOS" | "HGET" | "HMGET" | "HGETALL" | "HLEN"
        | "HEXISTS" | "HKEYS" | "HVALS" | "HSTRLEN" | "HRANDFIELD" | "HSCAN" | "HTTL" | "HPTTL"
        | "HEXPIRETIME" | "HPEXPIRETIME" | "SISMEMBER" | "SMISMEMBER" | "SCARD" | "SMEMBERS"
        | "SRANDMEMBER" | "SSCAN" | "ZSCORE" | "ZMSCORE" | "ZCARD" | "ZCOUNT" | "ZLEXCOUNT"
        | "ZRANK" | "ZREVRANK" | "ZRANGE" | "ZREVRANGE" | "ZRANGEBYSCORE" | "ZREVRANGEBYSCORE"
        | "ZRANGEBYLEX" | "ZREVRANGEBYLEX" | "ZRANDMEMBER" | "ZSCAN" | "GEODIST" | "GEOPOS"
        | "GEOHASH" | "GEOSEARCH" | "XLEN" | "XRANGE" | "XREVRANGE" | "XPENDING" => args
            .first()
            .map(|k| KeyAccess::ReadKeys(vec![k.as_bytes().to_vec()]))
            .unwrap_or(KeyAccess::Keyless),

        // Multi-key reads (all args are keys).
        "MGET" | "EXISTS" | "TOUCH" | "SUNION" | "SINTER" | "SDIFF" | "PFCOUNT" => {
            KeyAccess::ReadKeys(args.iter().map(|k| k.as_bytes().to_vec()).collect())
        }

        "SINTERCARD" | "ZUNION" | "ZINTER" | "ZDIFF" => {
            let num = args
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0);
            if num == 0 || args.len() < 1 + num {
                KeyAccess::Keyless
            } else {
                KeyAccess::ReadKeys(
                    args[1..1 + num]
                        .iter()
                        .map(|k| k.as_bytes().to_vec())
                        .collect(),
                )
            }
        }

        "XREAD" => {
            let keys = stream::extract_xread_keys("XREAD", args);
            if keys.is_empty() {
                KeyAccess::Keyless
            } else {
                KeyAccess::ReadKeys(keys)
            }
        }

        "XINFO" => args
            .get(1)
            .map(|k| KeyAccess::ReadKeys(vec![k.as_bytes().to_vec()]))
            .unwrap_or(KeyAccess::Keyless),

        // Single-key writes (key at args[0]).
        "SET" | "SETNX" | "SETEX" | "PSETEX" | "GETSET" | "GETDEL" | "INCR" | "DECR" | "INCRBY"
        | "DECRBY" | "INCRBYFLOAT" | "APPEND" | "SETRANGE" | "SETBIT" | "PFADD" | "EXPIRE"
        | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" | "RESTORE" | "LPUSH" | "RPUSH"
        | "LPUSHX" | "RPUSHX" | "LPOP" | "RPOP" | "LSET" | "LREM" | "LTRIM" | "LINSERT"
        | "HSET" | "HMSET" | "HSETNX" | "HSETEX" | "HDEL" | "HGETDEL" | "HEXPIRE" | "HPEXPIRE"
        | "HEXPIREAT" | "HPEXPIREAT" | "HPERSIST" | "HINCRBY" | "HINCRBYFLOAT" | "SADD"
        | "SREM" | "SPOP" | "ZADD" | "ZREM" | "ZINCRBY" | "ZPOPMIN" | "ZPOPMAX"
        | "ZREMRANGEBYRANK" | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" | "GEOADD" | "XADD"
        | "XDEL" | "XTRIM" | "XACK" | "XCLAIM" | "XAUTOCLAIM" | "XSETID" => args
            .first()
            .map(|k| KeyAccess::WriteKeys(vec![k.as_bytes().to_vec()]))
            .unwrap_or(KeyAccess::Keyless),

        "BITFIELD" => match args.first() {
            Some(k) if bitmap::bitfield_is_pure_read(args) => {
                KeyAccess::ReadKeys(vec![k.as_bytes().to_vec()])
            }
            Some(k) => KeyAccess::WriteKeys(vec![k.as_bytes().to_vec()]),
            None => KeyAccess::Keyless,
        },

        "BITOP" => {
            if args.len() >= 3 {
                KeyAccess::WriteKeys(args[1..].iter().map(|k| k.as_bytes().to_vec()).collect())
            } else {
                KeyAccess::Keyless
            }
        }

        "SORT" | "SORT_RO" => sort::extract_sort_keys(&cmd_upper, args),

        "GETEX" => match args.first() {
            Some(k) if args.len() == 1 => KeyAccess::ReadKeys(vec![k.as_bytes().to_vec()]),
            Some(k) => KeyAccess::WriteKeys(vec![k.as_bytes().to_vec()]),
            None => KeyAccess::Keyless,
        },

        "HGETEX" => match args.first() {
            Some(k) if hash::hgetex_is_pure_read(args) => {
                KeyAccess::ReadKeys(vec![k.as_bytes().to_vec()])
            }
            Some(k) => KeyAccess::WriteKeys(vec![k.as_bytes().to_vec()]),
            None => KeyAccess::Keyless,
        },

        // Two-key writes (args[0], args[1]).
        "RENAME" | "RENAMENX" | "LMOVE" | "BLMOVE" | "RPOPLPUSH" | "SMOVE" | "GEOSEARCHSTORE" => {
            if args.len() >= 2 {
                KeyAccess::WriteKeys(vec![
                    args[0].as_bytes().to_vec(),
                    args[1].as_bytes().to_vec(),
                ])
            } else {
                KeyAccess::Keyless
            }
        }

        // Blocking multi-key pops (`key [key ...] timeout`).
        "BLPOP" | "BRPOP" | "BZPOPMIN" | "BZPOPMAX" => {
            if args.len() >= 2 {
                KeyAccess::WriteKeys(
                    args[..args.len() - 1]
                        .iter()
                        .map(|k| k.as_bytes().to_vec())
                        .collect(),
                )
            } else {
                KeyAccess::Keyless
            }
        }

        "BZMPOP" => {
            let keys = zset::extract_bzmpop_keys(args);
            if keys.is_empty() {
                KeyAccess::Keyless
            } else {
                KeyAccess::WriteKeys(keys.into_iter().map(ToOwned::to_owned).collect())
            }
        }

        // COPY with DB option crosses databases; without DB it touches [src, dst].
        "COPY" => {
            let has_db = args.get(2..).is_some_and(|rest| {
                rest.iter()
                    .any(|a| a.as_str().is_some_and(|s| s.eq_ignore_ascii_case("DB")))
            });
            if has_db {
                KeyAccess::AllDbs
            } else if args.len() >= 2 {
                KeyAccess::WriteKeys(vec![
                    args[0].as_bytes().to_vec(),
                    args[1].as_bytes().to_vec(),
                ])
            } else {
                KeyAccess::Keyless
            }
        }

        // Multi-key writes (all args are keys).
        "DEL" | "UNLINK" | "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" | "PFMERGE" => {
            KeyAccess::WriteKeys(args.iter().map(|k| k.as_bytes().to_vec()).collect())
        }

        // Interleaved key-value pairs.
        "MSET" | "MSETNX" => KeyAccess::WriteKeys(
            args.iter()
                .step_by(2)
                .map(|k| k.as_bytes().to_vec())
                .collect(),
        ),

        "MSETEX" => {
            let num = args
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0);
            if num == 0 || args.len() < 1 + num.saturating_mul(2) {
                KeyAccess::Keyless
            } else {
                KeyAccess::WriteKeys(
                    (0..num)
                        .map(|i| args[1 + i * 2].as_bytes().to_vec())
                        .collect(),
                )
            }
        }

        "XGROUP" => args
            .get(1)
            .map(|k| KeyAccess::WriteKeys(vec![k.as_bytes().to_vec()]))
            .unwrap_or(KeyAccess::Keyless),

        "XREADGROUP" => {
            let keys = stream::extract_xread_keys("XREADGROUP", args);
            if keys.is_empty() {
                KeyAccess::Keyless
            } else {
                KeyAccess::WriteKeys(keys)
            }
        }

        "ZUNIONSTORE" | "ZINTERSTORE" | "ZDIFFSTORE" => {
            let num = args
                .get(1)
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0);
            if args.len() < 2 + num {
                KeyAccess::Keyless
            } else {
                let mut keys = vec![args[0].as_bytes().to_vec()];
                keys.extend(args[2..2 + num].iter().map(|k| k.as_bytes().to_vec()));
                KeyAccess::WriteKeys(keys)
            }
        }

        "EVAL" | "EVALSHA" | "FCALL" => {
            let num = args
                .get(1)
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0);
            if num == 0 || args.len() < 2 + num {
                KeyAccess::Keyless
            } else {
                KeyAccess::WriteKeys(
                    args[2..2 + num]
                        .iter()
                        .map(|k| k.as_bytes().to_vec())
                        .collect(),
                )
            }
        }

        "EVAL_RO" | "EVALSHA_RO" | "FCALL_RO" => {
            let num = args
                .get(1)
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0);
            if num == 0 || args.len() < 2 + num {
                KeyAccess::Keyless
            } else {
                KeyAccess::ReadKeys(
                    args[2..2 + num]
                        .iter()
                        .map(|k| k.as_bytes().to_vec())
                        .collect(),
                )
            }
        }

        // DB-wide operations.
        "KEYS" | "SCAN" | "DBSIZE" | "RANDOMKEY" | "FLUSHDB" => KeyAccess::AllKeysInDb,

        // Cross-DB operations.
        "FLUSHALL" | "SWAPDB" | "MOVE" => KeyAccess::AllDbs,

        _ => KeyAccess::Keyless,
    }
}

/// Returns `(expected_type_name, checked_keys)` for commands that can emit `-WRONGTYPE`.
fn wrongtype_target_keys<'a>(
    cmd_upper: &str,
    args: &'a [ByteStr],
) -> Option<(&'static str, Vec<&'a [u8]>)> {
    match cmd_upper {
        "SET" => {
            let has_get = args.get(2..).is_some_and(|rest| {
                rest.iter()
                    .any(|a| a.as_str().is_some_and(|s| s.eq_ignore_ascii_case("GET")))
            });
            if has_get {
                args.first().map(|k| ("string", vec![k.as_bytes()]))
            } else {
                None
            }
        }
        "GET" | "GETDEL" | "GETEX" | "GETSET" | "APPEND" | "STRLEN" | "GETRANGE" | "SUBSTR"
        | "SETRANGE" | "INCR" | "DECR" | "INCRBY" | "DECRBY" | "INCRBYFLOAT" | "SETBIT"
        | "GETBIT" | "BITCOUNT" | "BITPOS" | "BITFIELD" | "BITFIELD_RO" => {
            args.first().map(|k| ("string", vec![k.as_bytes()]))
        }
        "BITOP" => args
            .get(2..)
            .map(|srcs| ("string", srcs.iter().map(ByteStr::as_bytes).collect())),
        "LPUSH" | "RPUSH" | "LPUSHX" | "RPUSHX" | "LPOP" | "RPOP" | "LLEN" | "LRANGE"
        | "LINDEX" | "LSET" | "LREM" | "LTRIM" | "LINSERT" | "LPOS" => {
            args.first().map(|k| ("list", vec![k.as_bytes()]))
        }
        "BLPOP" | "BRPOP" => {
            if args.len() >= 2 {
                Some((
                    "list",
                    args[..args.len() - 1]
                        .iter()
                        .map(ByteStr::as_bytes)
                        .collect(),
                ))
            } else {
                None
            }
        }
        "LMOVE" | "BLMOVE" | "RPOPLPUSH" => {
            let mut ks = Vec::new();
            if let Some(a) = args.first() {
                ks.push(a.as_bytes());
            }
            if let Some(b) = args.get(1) {
                ks.push(b.as_bytes());
            }
            Some(("list", ks))
        }
        "HSET" | "HMSET" | "HSETNX" | "HSETEX" | "HGET" | "HMGET" | "HGETEX" | "HGETDEL"
        | "HDEL" | "HLEN" | "HEXISTS" | "HINCRBY" | "HINCRBYFLOAT" | "HKEYS" | "HVALS"
        | "HGETALL" | "HSTRLEN" | "HRANDFIELD" | "HSCAN" | "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT"
        | "HPEXPIREAT" | "HPERSIST" | "HTTL" | "HPTTL" | "HEXPIRETIME" | "HPEXPIRETIME" => {
            args.first().map(|k| ("hash", vec![k.as_bytes()]))
        }
        "SADD" | "SREM" | "SISMEMBER" | "SMISMEMBER" | "SCARD" | "SMEMBERS" | "SPOP"
        | "SRANDMEMBER" | "SSCAN" => args.first().map(|k| ("set", vec![k.as_bytes()])),
        "SMOVE" => {
            let mut ks = Vec::new();
            if let Some(a) = args.first() {
                ks.push(a.as_bytes());
            }
            if let Some(b) = args.get(1) {
                ks.push(b.as_bytes());
            }
            Some(("set", ks))
        }
        "SUNION" | "SINTER" | "SDIFF" => {
            Some(("set", args.iter().map(ByteStr::as_bytes).collect()))
        }
        "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" => args
            .get(1..)
            .map(|srcs| ("set", srcs.iter().map(ByteStr::as_bytes).collect())),
        "SINTERCARD" => {
            let num = args
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|n| usize::try_from(n).ok())?;
            if args.len() < 1 + num {
                return None;
            }
            Some((
                "set",
                args[1..1 + num].iter().map(ByteStr::as_bytes).collect(),
            ))
        }
        "ZADD" | "ZREM" | "ZSCORE" | "ZMSCORE" | "ZCARD" | "ZCOUNT" | "ZLEXCOUNT" | "ZRANK"
        | "ZREVRANK" | "ZINCRBY" | "ZRANGE" | "ZREVRANGE" | "ZRANGEBYSCORE"
        | "ZREVRANGEBYSCORE" | "ZRANGEBYLEX" | "ZREVRANGEBYLEX" | "ZPOPMIN" | "ZPOPMAX"
        | "ZREMRANGEBYRANK" | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" | "ZSCAN" | "GEOADD"
        | "GEODIST" | "GEOPOS" | "GEOHASH" | "GEOSEARCH" => {
            args.first().map(|k| ("zset", vec![k.as_bytes()]))
        }
        "GEOSEARCHSTORE" => args.get(1).map(|k| ("zset", vec![k.as_bytes()])),
        "BZPOPMIN" | "BZPOPMAX" => {
            if args.len() >= 2 {
                Some((
                    "zset",
                    args[..args.len() - 1]
                        .iter()
                        .map(ByteStr::as_bytes)
                        .collect(),
                ))
            } else {
                None
            }
        }
        "BZMPOP" => {
            let ks = zset::extract_bzmpop_keys(args);
            if ks.is_empty() {
                None
            } else {
                Some(("zset", ks))
            }
        }
        "XADD" | "XLEN" | "XRANGE" | "XREVRANGE" | "XDEL" | "XTRIM" | "XACK" | "XPENDING"
        | "XCLAIM" | "XAUTOCLAIM" | "XSETID" => {
            args.first().map(|k| ("stream", vec![k.as_bytes()]))
        }
        "XGROUP" => args.get(1).map(|k| ("stream", vec![k.as_bytes()])),
        "XREAD" | "XREADGROUP" => {
            let mut ks = Vec::new();
            if let Some(pos) = args.iter().position(|a| {
                a.as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("STREAMS"))
            }) {
                let rest = &args[pos + 1..];
                let half = rest.len() / 2;
                for k in &rest[..half] {
                    ks.push(k.as_bytes());
                }
            }
            Some(("stream", ks))
        }
        _ => None,
    }
}

/// Validates semantic RESP error replies (`WRONGTYPE`, `ERR`, `BUSYGROUP`, `NOGROUP`) per Finding #12.
pub(crate) fn check_semantic_error(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    code: &str,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    if code == "WRONGTYPE" {
        if matches!(cmd_upper, "PFADD" | "PFCOUNT" | "PFMERGE") {
            return if hll::is_valid_wrongtype(state, db, cmd_upper, args, wall_range_ms) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: -WRONGTYPE, but all target keys are absent or valid HLLs"
                ))
            };
        }
        if matches!(cmd_upper, "SORT" | "SORT_RO") {
            return if sort::is_valid_wrongtype(state, db, args, wall_range_ms) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: -WRONGTYPE, but target key is absent or list/set/zset"
                ))
            };
        }
        let Some((expected_ty, keys)) = wrongtype_target_keys(cmd_upper, args) else {
            return ReplyMatch::Mismatch(format!(
                "{cmd_upper}: -WRONGTYPE is never valid for this command"
            ));
        };
        // For LMOVE/BLMOVE/RPOPLPUSH/SMOVE, if src is definitely absent/expired, dst is never checked.
        if matches!(cmd_upper, "LMOVE" | "BLMOVE" | "RPOPLPUSH" | "SMOVE") {
            let src_entry = keys.first().and_then(|k| state.get(db, k));
            if !is_plausibly_alive(src_entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: -WRONGTYPE when source key is absent/expired"
                ));
            }
        }
        let has_wrong_type = keys.iter().any(|k| {
            let entry = state.get(db, k);
            is_plausibly_alive(entry, wall_range_ms)
                && entry.unwrap().value.type_name() != expected_ty
        });
        return if has_wrong_type {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch(format!(
                "{cmd_upper}: -WRONGTYPE, but no plausibly alive target key has type != {expected_ty}"
            ))
        };
    }

    if code == "BUSYGROUP" || code == "NOGROUP" {
        return if stream::is_valid_semantic_error(state, db, cmd_upper, args, code, wall_range_ms) {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch(format!(
                "{cmd_upper}: -{code} does not match stream/group state"
            ))
        };
    }

    if code == "BUSYKEY" {
        return if cmd_upper == "RESTORE"
            && dump_restore::is_valid_busykey(state, db, args, wall_range_ms)
        {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch(format!(
                "{cmd_upper}: -BUSYKEY does not match target key state"
            ))
        };
    }

    if code == "INVALIDOBJ" {
        return if matches!(cmd_upper, "PFADD" | "PFCOUNT" | "PFMERGE")
            && hll::is_valid_invalidobj(state, db, cmd_upper, args, wall_range_ms)
        {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch(format!(
                "{cmd_upper}: -INVALIDOBJ does not match HLL key state"
            ))
        };
    }

    if code == "ERR" {
        let valid = match cmd_upper {
            "RENAME" | "RENAMENX" => {
                args.len() != 2
                    || is_plausibly_expired(state.get(db, args[0].as_bytes()), wall_range_ms)
            }
            "COPY" => {
                if args.len() < 2 {
                    true
                } else {
                    let mut dst_db = db;
                    let mut bad_arg = false;
                    let mut i = 2;
                    while i < args.len() {
                        if args[i]
                            .as_str()
                            .is_some_and(|s| s.eq_ignore_ascii_case("DB"))
                        {
                            match args.get(i + 1).and_then(|a| parse_valkey_i64(a.as_bytes())) {
                                Some(v) if v >= 0 && (v as u32) < state.dbnum() => {
                                    dst_db = v as u32;
                                }
                                _ => bad_arg = true,
                            }
                            i += 2;
                        } else if args[i]
                            .as_str()
                            .is_some_and(|s| s.eq_ignore_ascii_case("REPLACE"))
                        {
                            i += 1;
                        } else {
                            bad_arg = true;
                            break;
                        }
                    }
                    bad_arg || (dst_db == db && args[0] == args[1])
                }
            }
            "MOVE" => {
                if args.len() < 2
                    || args.len() > 3
                    || args
                        .get(2)
                        .is_some_and(|t| !t.as_bytes().eq_ignore_ascii_case(b"REPLACE"))
                {
                    true
                } else {
                    match args.get(1).and_then(|a| parse_valkey_i64(a.as_bytes())) {
                        Some(v) if v >= 0 && (v as u32) < state.dbnum() => (v as u32) == db,
                        _ => true,
                    }
                }
            }
            "SELECT" => match args.first().and_then(|a| parse_valkey_i64(a.as_bytes())) {
                Some(v) => v < 0 || (v as u32) >= state.dbnum(),
                None => true,
            },
            "SWAPDB" => {
                args.len() != 2
                    || args.iter().any(|a| {
                        parse_valkey_i64(a.as_bytes())
                            .is_none_or(|v| v < 0 || (v as u32) >= state.dbnum())
                    })
            }
            "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" => {
                expiry::is_valid_err(cmd_upper, args)
            }
            "SET" | "SETEX" | "PSETEX" | "MSETEX" | "INCR" | "DECR" | "INCRBY" | "DECRBY"
            | "INCRBYFLOAT" | "SETRANGE" => {
                string::is_valid_err(state, db, cmd_upper, args, wall_range_ms)
            }
            "SETBIT" | "GETBIT" | "BITCOUNT" | "BITPOS" | "BITOP" | "BITFIELD" | "BITFIELD_RO" => {
                bitmap::is_valid_err(state, db, cmd_upper, args, wall_range_ms)
            }
            "GEOADD" | "GEODIST" | "GEOPOS" | "GEOHASH" | "GEOSEARCH" | "GEOSEARCHSTORE" => {
                geo::is_valid_err(state, db, cmd_upper, args, wall_range_ms)
            }
            "SORT" | "SORT_RO" => sort::is_valid_err(state, db, cmd_upper, args, wall_range_ms),
            "RESTORE" => dump_restore::is_valid_restore_err(args, wall_range_ms),
            "DUMP" => args.len() != 1,
            "LSET" | "LPOP" | "RPOP" | "BLPOP" | "BRPOP" | "BLMOVE" | "LREM" | "LTRIM"
            | "LRANGE" | "LINDEX" => list::is_valid_err(state, db, cmd_upper, args, wall_range_ms),
            "HINCRBY" | "HINCRBYFLOAT" | "HSETEX" | "HGETEX" | "HGETDEL" | "HEXPIRE"
            | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" | "HPERSIST" | "HTTL" | "HPTTL"
            | "HEXPIRETIME" | "HPEXPIRETIME" | "HRANDFIELD" | "HSCAN" => {
                hash::is_valid_err(state, db, cmd_upper, args, wall_range_ms)
            }
            "SCAN" => has_invalid_scan_args(args, false, true, false, false),
            "SPOP" | "SRANDMEMBER" | "SSCAN" => set::is_valid_err(cmd_upper, args),
            "ZADD" | "ZINCRBY" | "ZPOPMIN" | "ZPOPMAX" | "BZPOPMIN" | "BZPOPMAX" | "BZMPOP"
            | "ZCOUNT" | "ZLEXCOUNT" | "ZRANGE" | "ZREVRANGE" | "ZRANGEBYSCORE"
            | "ZREVRANGEBYSCORE" | "ZRANGEBYLEX" | "ZREVRANGEBYLEX" | "ZSCAN" => {
                zset::is_valid_err(state, db, cmd_upper, args, wall_range_ms)
            }
            "XADD" | "XGROUP" | "XSETID" | "XTRIM" | "XDEL" | "XACK" | "XRANGE" | "XREVRANGE"
            | "XREAD" | "XREADGROUP" | "XPENDING" | "XCLAIM" | "XAUTOCLAIM" => {
                stream::is_valid_semantic_error(state, db, cmd_upper, args, code, wall_range_ms)
            }
            _ => false,
        };
        return if valid {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch(format!(
                "{cmd_upper}: -ERR reply is not justified by current keyspace state"
            ))
        };
    }

    ReplyMatch::Mismatch(format!(
        "{cmd_upper}: unexpected error code -{code} for state-verified op"
    ))
}

fn check_exists_reply(
    state: &KvState,
    db: DbId,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Some(got) = reply.as_int() else {
        return ReplyMatch::Mismatch(format!("EXISTS: expected Int, got {reply:?}"));
    };
    if got < 0 || got > args.len() as i64 {
        return ReplyMatch::Mismatch(format!("EXISTS: reply {got} outside [0, {}]", args.len()));
    }
    let mut mults: BTreeMap<&[u8], usize> = BTreeMap::new();
    for k in args {
        *mults.entry(k.as_bytes()).or_insert(0) += 1;
    }
    let mut base = 0usize;
    let mut ambig: Vec<usize> = Vec::new();
    for (k, mult) in mults {
        let entry = state.get(db, k);
        if is_definitely_alive(entry, wall_range_ms) {
            base += mult;
        } else if is_plausibly_alive(entry, wall_range_ms) {
            ambig.push(mult);
        }
    }
    let got_usize = got as usize;
    if got_usize < base {
        return ReplyMatch::Mismatch(format!(
            "EXISTS: got {got}, but at least {base} keys are definitely alive"
        ));
    }
    let rem = got_usize - base;
    let ambig_sum: usize = ambig.iter().sum();
    if rem > ambig_sum {
        return ReplyMatch::Mismatch(format!(
            "EXISTS: got {got}, but at most {} keys are plausibly alive",
            base + ambig_sum
        ));
    }
    if ambig.len() <= 20 {
        let mut reachable = BTreeSet::new();
        reachable.insert(0usize);
        for m in ambig {
            let next: Vec<usize> = reachable.iter().map(|&s| s + m).collect();
            reachable.extend(next);
        }
        if !reachable.contains(&rem) {
            return ReplyMatch::Mismatch(format!(
                "EXISTS: count {got} is unreachable for ambiguous key multiplicities"
            ));
        }
    }
    ReplyMatch::Match
}

/// Validates a read-only command reply (including semantic errors) against `state` at `wall_range_ms`.
pub fn check_read_reply(
    state: &KvState,
    db: DbId,
    cmd: &[u8],
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Some(cmd_upper) = cmd_to_upper(cmd) else {
        return ReplyMatch::Mismatch("invalid command name".into());
    };

    if matches!(
        cmd_upper.as_str(),
        "EVAL_RO" | "EVALSHA_RO" | "FCALL_RO" | "EVAL" | "EVALSHA" | "FCALL"
    ) {
        return script::check_script_read_reply(state, db, &cmd_upper, args, reply, wall_range_ms);
    }

    if let Some((code, _)) = reply.as_error() {
        return check_semantic_error(state, db, &cmd_upper, args, code, wall_range_ms);
    }

    match cmd_upper.as_str() {
        // Keyspace & DB reads.
        "EXISTS" => check_exists_reply(state, db, args, reply, wall_range_ms),
        "TYPE" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("TYPE missing key".into());
            };
            let Some(status) = reply.as_status().and_then(ByteStr::as_str) else {
                return ReplyMatch::Mismatch(format!("TYPE: expected Status, got {reply:?}"));
            };
            let entry = state.get(db, key);
            if status == "none" {
                if is_plausibly_expired(entry, wall_range_ms) {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch("TYPE: got none for definitely alive key".into())
                }
            } else if is_plausibly_alive(entry, wall_range_ms)
                && entry.unwrap().value.type_name() == status
            {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "TYPE: got {status}, state entry is {:?}",
                    entry.map(|e| e.value.type_name())
                ))
            }
        }
        "TTL" | "PTTL" | "EXPIRETIME" | "PEXPIRETIME" => {
            let Some(key) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch(format!("{cmd_upper} missing key"));
            };
            expiry::check_ttl_reply(&cmd_upper, state.get(db, key), reply, wall_range_ms)
        }
        "DBSIZE" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("DBSIZE: expected Int, got {reply:?}"));
            };
            // Valkey's `DBSIZE` (`kvstoreSize(db->keys)`) counts expired keys not yet purged
            // by active/lazy expiry, so the upper bound is the full table entry count.
            let (min_alive, max_alive) = match state.db(db) {
                None => (0i64, 0i64),
                Some(table) => {
                    let lo = table
                        .entries()
                        .values()
                        .filter(|e| is_definitely_alive(Some(e), wall_range_ms))
                        .count() as i64;
                    let hi = table.len() as i64;
                    (lo, hi)
                }
            };
            if got >= min_alive && got <= max_alive {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "DBSIZE: got {got}, expected in [{min_alive}, {max_alive}]"
                ))
            }
        }
        "RANDOMKEY" => {
            if reply.is_nil() {
                let any_def_alive = state.db(db).is_some_and(|t| {
                    t.entries()
                        .values()
                        .any(|e| is_definitely_alive(Some(e), wall_range_ms))
                });
                return if !any_def_alive {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch("RANDOMKEY: got Nil on non-empty DB".into())
                };
            }
            let Some(k) = reply.as_bulk() else {
                return ReplyMatch::Mismatch(format!(
                    "RANDOMKEY: expected Bulk/Nil, got {reply:?}"
                ));
            };
            if is_plausibly_alive(state.get(db, k.as_bytes()), wall_range_ms) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("RANDOMKEY: returned absent/expired key {k:?}"))
            }
        }
        "KEYS" => {
            let Some(pat) = args.first().map(ByteStr::as_bytes) else {
                return ReplyMatch::Mismatch("KEYS missing pattern".into());
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("KEYS: expected Array, got {reply:?}"));
            };
            let mut got = BTreeSet::new();
            for elem in elements {
                let Some(b) = elem.as_bulk() else {
                    return ReplyMatch::Mismatch("KEYS: non-bulk key".into());
                };
                if !got.insert(b.as_bytes().to_vec()) {
                    return ReplyMatch::Mismatch("KEYS: duplicate key in reply".into());
                }
                if !glob_match(pat, b.as_bytes()) {
                    return ReplyMatch::Mismatch(format!(
                        "KEYS: returned key {b:?} does not match pattern"
                    ));
                }
                if !is_plausibly_alive(state.get(db, b.as_bytes()), wall_range_ms) {
                    return ReplyMatch::Mismatch(format!(
                        "KEYS: returned absent/expired key {b:?}"
                    ));
                }
            }
            if let Some(table) = state.db(db) {
                for (k, e) in table.entries() {
                    if glob_match(pat, k)
                        && is_definitely_alive(Some(e), wall_range_ms)
                        && !got.contains(k)
                    {
                        return ReplyMatch::Mismatch(format!(
                            "KEYS: missing definitely alive matching key {:?}",
                            ByteStr::new(k.clone())
                        ));
                    }
                }
            }
            ReplyMatch::Match
        }
        "SCAN" => {
            if args.is_empty() || !is_valid_scan_cursor(args[0].as_bytes()) {
                return ReplyMatch::Mismatch("SCAN: invalid request cursor".into());
            }
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!(
                    "SCAN: expected 2-element Array, got {reply:?}"
                ));
            };
            if elements.len() != 2 {
                return ReplyMatch::Mismatch("SCAN: malformed cursor/keys pair".into());
            }
            let Some(next_cursor) = elements[0].as_bulk() else {
                return ReplyMatch::Mismatch("SCAN: cursor is not Bulk".into());
            };
            if !is_valid_scan_cursor(next_cursor.as_bytes()) {
                return ReplyMatch::Mismatch(format!(
                    "SCAN: invalid next_cursor {:?}",
                    next_cursor
                ));
            }
            let RespValue::Array { elements: keys } = &elements[1] else {
                return ReplyMatch::Mismatch("SCAN: keys payload is not Array".into());
            };
            let mut match_pat: Option<&[u8]> = None;
            let mut type_filter: Option<&str> = None;
            let mut i = 1;
            while i < args.len() {
                if let Some(tok) = args[i].as_str() {
                    if tok.eq_ignore_ascii_case("MATCH") {
                        match_pat = args.get(i + 1).map(ByteStr::as_bytes);
                        i += 2;
                        continue;
                    } else if tok.eq_ignore_ascii_case("TYPE") {
                        type_filter = args.get(i + 1).and_then(ByteStr::as_str);
                        i += 2;
                        continue;
                    } else if tok.eq_ignore_ascii_case("COUNT") {
                        i += 2;
                        continue;
                    }
                }
                i += 1;
            }
            for elem in keys {
                let Some(b) = elem.as_bulk() else {
                    return ReplyMatch::Mismatch("SCAN: non-bulk key".into());
                };
                if let Some(pat) = match_pat {
                    if !glob_match(pat, b.as_bytes()) {
                        return ReplyMatch::Mismatch(format!(
                            "SCAN: returned key {b:?} does not match MATCH pattern"
                        ));
                    }
                }
                let entry = state.get(db, b.as_bytes());
                if !is_plausibly_alive(entry, wall_range_ms) {
                    return ReplyMatch::Mismatch(format!(
                        "SCAN: returned absent/expired key {b:?}"
                    ));
                }
                if let Some(tf) = type_filter {
                    if !entry.unwrap().value.type_name().eq_ignore_ascii_case(tf) {
                        return ReplyMatch::Mismatch(format!(
                            "SCAN: returned key {b:?} with wrong type (filter {tf})"
                        ));
                    }
                }
            }
            ReplyMatch::Match
        }
        "PING" => match args.first() {
            None => {
                if matches!(reply, RespValue::Status { val } if val.as_bytes().eq_ignore_ascii_case(b"PONG"))
                {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch(format!("PING: expected +PONG, got {reply:?}"))
                }
            }
            Some(msg) => {
                if reply.as_bulk() == Some(msg) {
                    ReplyMatch::Match
                } else {
                    ReplyMatch::Mismatch(format!("PING: expected {msg:?}, got {reply:?}"))
                }
            }
        },
        "ECHO" => match args.first() {
            Some(msg) if reply.as_bulk() == Some(msg) => ReplyMatch::Match,
            _ => ReplyMatch::Mismatch(format!("ECHO: reply mismatch {reply:?}")),
        },
        "SELECT" => {
            if resp_is_ok(reply) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("SELECT: expected +OK, got {reply:?}"))
            }
        }

        // String reads.
        "GET" | "MGET" | "STRLEN" | "GETRANGE" | "SUBSTR" => {
            string::check_read_reply(state, db, &cmd_upper, args, reply, wall_range_ms)
        }

        // Bitmap & Bitfield reads.
        "GETBIT" | "BITCOUNT" | "BITPOS" | "BITFIELD_RO" | "BITFIELD" => {
            bitmap::check_read_reply(state, db, &cmd_upper, args, reply, wall_range_ms)
        }

        // HyperLogLog reads.
        "PFCOUNT" => hll::check_read_reply(state, db, &cmd_upper, args, reply, wall_range_ms),

        // List reads.
        "LLEN" | "LRANGE" | "LINDEX" => {
            list::check_read_reply(state, db, &cmd_upper, args, reply, wall_range_ms)
        }

        // Hash reads.
        "HGET" | "HMGET" | "HGETEX" | "HLEN" | "HEXISTS" | "HSTRLEN" | "HKEYS" | "HVALS"
        | "HGETALL" | "HRANDFIELD" | "HSCAN" | "HTTL" | "HPTTL" | "HEXPIRETIME"
        | "HPEXPIRETIME" => {
            hash::check_read_reply(state, db, &cmd_upper, args, reply, wall_range_ms)
        }

        // Set reads.
        "SCARD" | "SISMEMBER" | "SMISMEMBER" | "SMEMBERS" | "SUNION" | "SINTER" | "SDIFF"
        | "SINTERCARD" | "SRANDMEMBER" | "SSCAN" => {
            set::check_read_reply(state, db, &cmd_upper, args, reply, wall_range_ms)
        }

        // Sorted Set reads.
        "ZCARD" | "ZSCORE" | "ZMSCORE" | "ZCOUNT" | "ZLEXCOUNT" | "ZRANK" | "ZREVRANK"
        | "ZRANGE" | "ZREVRANGE" | "ZRANGEBYSCORE" | "ZREVRANGEBYSCORE" | "ZRANGEBYLEX"
        | "ZREVRANGEBYLEX" | "ZSCAN" => {
            zset::check_read_reply(state, db, &cmd_upper, args, reply, wall_range_ms)
        }

        // Geo reads.
        "GEODIST" | "GEOPOS" | "GEOHASH" | "GEOSEARCH" => {
            geo::check_read_reply(state, db, &cmd_upper, args, reply, wall_range_ms)
        }

        // Stream reads.
        "XLEN" | "XRANGE" | "XREVRANGE" | "XREAD" | "XPENDING" => {
            stream::check_read_reply(state, db, &cmd_upper, args, reply, wall_range_ms)
        }

        // SORT / SORT_RO & DUMP reads.
        "SORT" | "SORT_RO" => {
            sort::check_read_reply(state, db, &cmd_upper, args, reply, wall_range_ms)
        }
        "DUMP" => dump_restore::check_dump_reply(state, db, args, reply, wall_range_ms),

        _ => ReplyMatch::Mismatch(format!("unsupported read command {cmd_upper}")),
    }
}

/// Validates a mutated write command's reply against the `prev_state -> next_state` transition.
pub fn check_write_reply(
    prev_state: &KvState,
    next_state: &KvState,
    db: DbId,
    cmd: &[u8],
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Some(cmd_upper) = cmd_to_upper(cmd) else {
        return ReplyMatch::Mismatch("invalid command name".into());
    };

    if let Some((code, _)) = reply.as_error() {
        return check_semantic_error(prev_state, db, &cmd_upper, args, code, wall_range_ms);
    }

    match cmd_upper.as_str() {
        "DEL" | "UNLINK" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int, got {reply:?}"));
            };
            let distinct: BTreeSet<&[u8]> = args.iter().map(ByteStr::as_bytes).collect();
            let mut min_del = 0i64;
            let mut max_del = 0i64;
            for k in distinct {
                let e = prev_state.get(db, k);
                if is_definitely_alive(e, wall_range_ms) {
                    min_del += 1;
                    max_del += 1;
                } else if is_plausibly_alive(e, wall_range_ms) {
                    max_del += 1;
                }
            }
            if got >= min_del && got <= max_del {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: got {got}, expected in [{min_del}, {max_del}]"
                ))
            }
        }
        "RENAME" | "FLUSHDB" | "FLUSHALL" | "SWAPDB" => {
            if resp_is_ok(reply) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("{cmd_upper}: expected +OK, got {reply:?}"))
            }
        }
        "RENAMENX" | "COPY" | "MOVE" => {
            if reply.as_int() == Some(1) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int(1), got {reply:?}"))
            }
        }
        "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" => {
            expiry::check_write_reply(&cmd_upper, reply)
        }
        "SET" | "SETNX" | "SETEX" | "PSETEX" | "GETSET" | "GETDEL" | "GETEX" | "MSET"
        | "MSETNX" | "MSETEX" | "INCR" | "DECR" | "INCRBY" | "DECRBY" | "INCRBYFLOAT"
        | "APPEND" | "SETRANGE" => string::check_write_reply(
            prev_state,
            next_state,
            db,
            &cmd_upper,
            args,
            reply,
            wall_range_ms,
        ),
        "SETBIT" | "BITOP" | "BITFIELD" => bitmap::check_write_reply(
            prev_state,
            next_state,
            db,
            &cmd_upper,
            args,
            reply,
            wall_range_ms,
        ),
        "PFADD" | "PFMERGE" | "PFCOUNT" => hll::check_write_reply(
            prev_state,
            next_state,
            db,
            &cmd_upper,
            args,
            reply,
            wall_range_ms,
        ),
        "GEOADD" | "GEOSEARCHSTORE" => geo::check_write_reply(
            prev_state,
            next_state,
            db,
            &cmd_upper,
            args,
            reply,
            wall_range_ms,
        ),
        "SORT" => sort::check_write_reply(prev_state, next_state, db, args, reply, wall_range_ms),
        "RESTORE" => dump_restore::check_restore_write_reply(reply),
        "LPUSH" | "RPUSH" | "LPUSHX" | "RPUSHX" | "LPOP" | "RPOP" | "BLPOP" | "BRPOP" | "LMOVE"
        | "BLMOVE" | "RPOPLPUSH" | "LSET" | "LREM" | "LTRIM" | "LINSERT" => {
            list::check_write_reply(
                prev_state,
                next_state,
                db,
                &cmd_upper,
                args,
                reply,
                wall_range_ms,
            )
        }
        "HSET" | "HMSET" | "HSETNX" | "HSETEX" | "HDEL" | "HGETDEL" | "HGETEX" | "HEXPIRE"
        | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" | "HPERSIST" | "HINCRBY" | "HINCRBYFLOAT" => {
            hash::check_write_reply(
                prev_state,
                next_state,
                db,
                &cmd_upper,
                args,
                reply,
                wall_range_ms,
            )
        }
        "SADD" | "SREM" | "SMOVE" | "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" | "SPOP" => {
            set::check_write_reply(
                prev_state,
                next_state,
                db,
                &cmd_upper,
                args,
                reply,
                wall_range_ms,
            )
        }
        "ZADD" | "ZREM" | "ZINCRBY" | "ZPOPMIN" | "ZPOPMAX" | "BZPOPMIN" | "BZPOPMAX"
        | "BZMPOP" | "ZREMRANGEBYRANK" | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" => {
            zset::check_write_reply(
                prev_state,
                next_state,
                db,
                &cmd_upper,
                args,
                reply,
                wall_range_ms,
            )
        }
        "XADD" | "XDEL" | "XTRIM" | "XACK" | "XSETID" | "XGROUP" | "XREADGROUP" | "XCLAIM"
        | "XAUTOCLAIM" => stream::check_write_reply(
            prev_state,
            next_state,
            db,
            &cmd_upper,
            args,
            reply,
            wall_range_ms,
        ),
        _ => ReplyMatch::Mismatch(format!("unsupported write command {cmd_upper}")),
    }
}

/// Returns `true` iff `reply` is a valid non-mutating write reply (conditional no-op or
/// state-valid semantic error like `-WRONGTYPE`/`-ERR`/`-BUSYGROUP`/`-NOGROUP`) at `state`.
pub fn is_valid_noop_write_reply(
    state: &KvState,
    db: DbId,
    cmd: &[u8],
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    let Some(cmd_upper) = cmd_to_upper(cmd) else {
        return false;
    };

    if cmd_upper == "FUNCTION" {
        return script::is_valid_noop_function_reply(state, args, reply);
    }
    if matches!(
        cmd_upper.as_str(),
        "EVAL" | "EVALSHA" | "EVAL_RO" | "EVALSHA_RO" | "FCALL" | "FCALL_RO"
    ) {
        return script::is_valid_noop_script_reply(
            state,
            db,
            &cmd_upper,
            args,
            reply,
            wall_range_ms,
        );
    }

    if let Some((code, _)) = reply.as_error() {
        return check_semantic_error(state, db, &cmd_upper, args, code, wall_range_ms).is_match();
    }

    match cmd_upper.as_str() {
        "DEL" | "UNLINK" => {
            reply.as_int() == Some(0)
                && args
                    .iter()
                    .all(|k| is_plausibly_expired(state.get(db, k.as_bytes()), wall_range_ms))
        }
        "RENAME" => {
            // `RENAME k k` on an existing key returns +OK without mutating.
            args.len() == 2
                && args[0] == args[1]
                && resp_is_ok(reply)
                && is_plausibly_alive(state.get(db, args[0].as_bytes()), wall_range_ms)
        }
        "RENAMENX" => {
            args.len() == 2
                && reply.as_int() == Some(0)
                && is_plausibly_alive(state.get(db, args[0].as_bytes()), wall_range_ms)
                && is_plausibly_alive(state.get(db, args[1].as_bytes()), wall_range_ms)
        }
        "COPY" => {
            if args.len() < 2 || reply.as_int() != Some(0) {
                return false;
            }
            let src = args[0].as_bytes();
            let dst = args[1].as_bytes();
            let mut dst_db = db;
            let mut replace = false;
            let mut i = 2;
            while i < args.len() {
                if args[i]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("DB"))
                {
                    if let Some(v) = args
                        .get(i + 1)
                        .and_then(|a| parse_valkey_i64(a.as_bytes()))
                        .and_then(|n| u32::try_from(n).ok())
                    {
                        dst_db = v;
                    } else {
                        return false;
                    }
                    i += 2;
                } else if args[i]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("REPLACE"))
                {
                    replace = true;
                    i += 1;
                } else {
                    return false;
                }
            }
            is_plausibly_expired(state.get(db, src), wall_range_ms)
                || (!replace && is_plausibly_alive(state.get(dst_db, dst), wall_range_ms))
        }
        "MOVE" => {
            if args.len() < 2 || args.len() > 3 || reply.as_int() != Some(0) {
                return false;
            }
            let replace = match args.get(2) {
                None => false,
                Some(tok) if tok.as_bytes().eq_ignore_ascii_case(b"REPLACE") => true,
                Some(_) => return false,
            };
            let Some(dst_db) =
                parse_valkey_i64(args[1].as_bytes()).and_then(|n| u32::try_from(n).ok())
            else {
                return false;
            };
            if dst_db == db {
                return false;
            }
            let key = args[0].as_bytes();
            is_plausibly_expired(state.get(db, key), wall_range_ms)
                || (!replace && is_plausibly_alive(state.get(dst_db, key), wall_range_ms))
        }
        "FLUSHDB" | "FLUSHALL" | "SWAPDB" => resp_is_ok(reply),
        "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" => {
            expiry::is_valid_noop(state, db, &cmd_upper, args, reply, wall_range_ms)
        }
        "SET" | "SETNX" | "MSETNX" | "MSETEX" | "GETDEL" | "GETEX" | "SETRANGE" => {
            string::is_valid_noop(state, db, &cmd_upper, args, reply, wall_range_ms)
        }
        "SETBIT" | "BITOP" | "BITFIELD" => {
            bitmap::is_valid_noop(state, db, &cmd_upper, args, reply, wall_range_ms)
        }
        "PFADD" | "PFCOUNT" => {
            hll::is_valid_noop(state, db, &cmd_upper, args, reply, wall_range_ms)
        }
        "GEOADD" | "GEOSEARCHSTORE" => {
            geo::is_valid_noop(state, db, &cmd_upper, args, reply, wall_range_ms)
        }
        "SORT" => sort::is_valid_noop(state, db, args, reply, wall_range_ms),
        "RESTORE" => dump_restore::is_valid_restore_noop(state, db, args, reply, wall_range_ms),
        "LPUSHX" | "RPUSHX" | "LPOP" | "RPOP" | "BLPOP" | "BRPOP" | "LMOVE" | "BLMOVE"
        | "RPOPLPUSH" | "LREM" | "LTRIM" | "LINSERT" => {
            list::is_valid_noop(state, db, &cmd_upper, args, reply, wall_range_ms)
        }
        "HSET" | "HSETNX" | "HSETEX" | "HDEL" | "HGETDEL" | "HGETEX" | "HEXPIRE" | "HPEXPIRE"
        | "HEXPIREAT" | "HPEXPIREAT" | "HPERSIST" => {
            hash::is_valid_noop(state, db, &cmd_upper, args, reply, wall_range_ms)
        }
        "SADD" | "SREM" | "SMOVE" | "SPOP" | "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" => {
            set::is_valid_noop(state, db, &cmd_upper, args, reply, wall_range_ms)
        }
        "ZADD" | "ZREM" | "ZPOPMIN" | "ZPOPMAX" | "BZPOPMIN" | "BZPOPMAX" | "BZMPOP"
        | "ZREMRANGEBYRANK" | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" => {
            zset::is_valid_noop(state, db, &cmd_upper, args, reply, wall_range_ms)
        }
        "XADD" | "XDEL" | "XTRIM" | "XACK" | "XGROUP" | "XREADGROUP" | "XCLAIM" | "XAUTOCLAIM" => {
            stream::is_valid_noop(state, db, &cmd_upper, args, reply, wall_range_ms)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bs(items: &[&str]) -> Vec<ByteStr> {
        items.iter().map(|&s| ByteStr::from(s)).collect()
    }

    fn apply(state: &mut KvState, db: DbId, argv: &[&str], wall_ms: i64) -> Vec<Vec<u8>> {
        apply_propagated_argv(state, db, &bs(argv), wall_ms, &[]).expect("apply succeeded")
    }

    fn bulk(s: &str) -> RespValue {
        RespValue::Bulk {
            val: ByteStr::from(s),
        }
    }

    fn status(s: &str) -> RespValue {
        RespValue::Status {
            val: ByteStr::from(s),
        }
    }

    fn err(code: &str, msg: &str) -> RespValue {
        RespValue::Error {
            code: code.to_owned(),
            val: ByteStr::from(msg),
        }
    }

    #[test]
    fn ordered_f64_canonicalizes_neg_zero_and_rejects_nan() {
        assert!(OrderedF64::new(f64::NAN).is_none());
        let pz = OrderedF64::new(0.0).unwrap();
        let nz = OrderedF64::new(-0.0).unwrap();
        assert_eq!(pz, nz);
        assert_eq!(pz.get().to_bits(), 0.0f64.to_bits());

        assert_eq!(
            OrderedF64::parse_valkey(b"-0.0"),
            Some(OrderedF64::new(0.0).unwrap())
        );
        assert_eq!(
            OrderedF64::parse_valkey(b"inf"),
            Some(OrderedF64::new(f64::INFINITY).unwrap())
        );
        assert_eq!(
            OrderedF64::parse_valkey(b"+Infinity"),
            Some(OrderedF64::new(f64::INFINITY).unwrap())
        );
        assert_eq!(
            OrderedF64::parse_valkey(b"-inf"),
            Some(OrderedF64::new(f64::NEG_INFINITY).unwrap())
        );
        assert!(OrderedF64::parse_valkey(b"nan").is_none());
        assert!(OrderedF64::parse_valkey(b" 1.0").is_none());
        assert!(OrderedF64::parse_valkey(b"1.0 ").is_none());
        assert!(OrderedF64::parse_valkey(b"1.0abc").is_none());
    }

    #[test]
    fn multi_db_slot_indexing_and_keyspace_ops() {
        let mut st = KvState::new(16);
        let k1 = "{user1}:a";
        let k2 = "{user1}:b";
        let slot = key_hash_slot(k1.as_bytes());
        assert_eq!(slot, key_hash_slot(k2.as_bytes()));

        apply(&mut st, 0, &["SET", k1, "v1", "PXAT", "10500"], 10_000);
        apply(&mut st, 0, &["SET", k2, "v2"], 10_000);
        assert_eq!(st.keys_in_slot(0, slot).unwrap().len(), 2);

        // COPY to DB 2 preserves value and TTL.
        apply(&mut st, 0, &["COPY", k1, "copied", "DB", "2"], 10_000);
        let c = st.get(2, b"copied").unwrap();
        assert_eq!(c.value, KvValue::String(b"v1".to_vec()));
        assert_eq!(c.expire_at_ms, Some(10_500));

        // SWAPDB 0 <-> 2.
        apply(&mut st, 0, &["SWAPDB", "0", "2"], 10_000);
        assert!(st.get(0, b"copied").is_some());
        assert!(st.get(2, k1.as_bytes()).is_some());

        // RENAME updates slot index cleanly.
        apply(&mut st, 2, &["RENAME", k1, "other_slot_key"], 10_000);
        assert_eq!(st.keys_in_slot(2, slot).unwrap().len(), 1);
        assert!(st
            .keys_in_slot(2, key_hash_slot(b"other_slot_key"))
            .unwrap()
            .contains(b"other_slot_key".as_slice()));

        // purge_expired_before removes keys with exp < wall_ms only.
        assert_eq!(st.purge_expired_before(10_500), 0); // 10_500 not strictly < 10_500
        assert_eq!(st.purge_expired_before(10_501), 2); // copied in db0 & other_slot_key in db2
        assert!(st.get(0, b"copied").is_none());
        assert!(st.get(2, b"other_slot_key").is_none());
        assert!(st.get(2, k2.as_bytes()).is_some());

        // FLUSHDB clears only targeted DB.
        apply(&mut st, 2, &["FLUSHDB"], 10_600);
        assert!(st.db(2).unwrap().is_empty());
    }

    #[test]
    fn purge_expired_hash_fields_at_or_before_matches_resp_aof_rewrite() {
        // Regression for wave4e replication_side_effects_completeness seed_470116:
        // `rewriteHashObject()` (`src/aof.c:2932`) only emits volatile hash fields with
        // `expiry > commandTimeSnapshot()`, dropping empty hashes while `rewriteObjectRio()`
        // still emits expired top-level keys.
        let mut st = KvState::empty();
        apply(
            &mut st,
            1,
            &["HSETEX", "h:7", "PXAT", "10500", "FIELDS", "1", "f4", "v"],
            10_000,
        );
        apply(
            &mut st,
            1,
            &[
                "HSETEX", "h:mixed", "PXAT", "10500", "FIELDS", "1", "f_exp", "v1",
            ],
            10_000,
        );
        apply(
            &mut st,
            1,
            &[
                "HSETEX", "h:mixed", "PXAT", "10501", "FIELDS", "1", "f_live", "v2",
            ],
            10_000,
        );
        apply(
            &mut st,
            1,
            &["SET", "s:exp", "still_emitted", "PXAT", "10500"],
            10_000,
        );

        assert_eq!(st.purge_expired_hash_fields_at_or_before(10_499), 0);
        assert!(st.get(1, b"h:7").is_some());

        // At wall_ms=10_500: fields with exp <= 10_500 are purged (`h:7` deleted, `h:mixed` keeps
        // only `f_live`, and top-level `s:exp` is preserved).
        assert_eq!(st.purge_expired_hash_fields_at_or_before(10_500), 2);
        assert!(st.get(1, b"h:7").is_none());
        match &st.get(1, b"h:mixed").unwrap().value {
            KvValue::Hash(h) => {
                assert!(h.get(b"f_exp").is_none());
                assert!(h.get(b"f_live").is_some());
            }
            other => panic!("expected hash, got {other:?}"),
        }
        assert!(st.get(1, b"s:exp").is_some());
    }

    #[test]
    fn exact_numeric_pttl_ttl_and_pexpiretime_window_algebra() {
        let mut st = KvState::empty();
        // Key expires at 1_000_050 ms.
        apply(&mut st, 0, &["SET", "k", "v", "PXAT", "1000050"], 1_000_000);
        apply(&mut st, 0, &["SET", "persist_k", "v"], 1_000_000);

        // Wall window [1_000_000, 1_000_010] (ClockModel adds `±1ms` before passing `wall_range_ms`):
        // PTTL is exact against the passed window: [max(0, 50-10)=40, 50-0=50].
        let wr = (1_000_000, 1_000_010);
        assert!(check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: 40 },
            wr
        )
        .is_match());
        assert!(check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: 50 },
            wr
        )
        .is_match());
        assert!(!check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: 39 },
            wr
        )
        .is_match());
        assert!(!check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: 51 },
            wr
        )
        .is_match());
        // Blind Spot #1: bogus huge PTTL MUST fail!
        assert!(!check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: 999_999_999 },
            wr
        )
        .is_match());
        // -2 invalid while definitely alive.
        assert!(!check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: -2 },
            wr
        )
        .is_match());

        // Exact PEXPIRETIME & EXPIRETIME equality.
        assert!(check_read_reply(
            &st,
            0,
            b"PEXPIRETIME",
            &bs(&["k"]),
            &RespValue::Int { val: 1_000_050 },
            wr
        )
        .is_match());
        assert!(!check_read_reply(
            &st,
            0,
            b"PEXPIRETIME",
            &bs(&["k"]),
            &RespValue::Int { val: 1_000_051 },
            wr
        )
        .is_match());
        assert!(check_read_reply(
            &st,
            0,
            b"EXPIRETIME",
            &bs(&["k"]),
            &RespValue::Int { val: 1_000 },
            wr
        )
        .is_match());

        // Persistent key returns -1; missing key returns -2.
        assert!(check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["persist_k"]),
            &RespValue::Int { val: -1 },
            wr
        )
        .is_match());
        assert!(check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["missing"]),
            &RespValue::Int { val: -2 },
            wr
        )
        .is_match());

        // Boundary window [1_000_045, 1_000_055]: BOTH -2 and PTTL in [0, 5] are valid!
        let boundary = (1_000_045, 1_000_055);
        assert!(check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: -2 },
            boundary
        )
        .is_match());
        assert!(check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: 0 },
            boundary
        )
        .is_match());
        assert!(check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: 5 },
            boundary
        )
        .is_match());
        assert!(!check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: 6 },
            boundary
        )
        .is_match());

        // Past expiry [1_000_051, 1_000_060]: only -2 is valid!
        let after = (1_000_051, 1_000_060);
        assert!(check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: -2 },
            after
        )
        .is_match());
        assert!(!check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: 0 },
            after
        )
        .is_match());

        // Exact boundary `w_lo == exp_ms` and `w_hi == exp_ms` for liveness helpers & PTTL=0.
        let e = st.get(0, b"k");
        assert!(expiry::is_plausibly_alive(e, (1_000_050, 1_000_060)));
        assert!(!expiry::is_plausibly_alive(e, (1_000_051, 1_000_060)));
        assert!(!expiry::is_plausibly_expired(e, (1_000_040, 1_000_050)));
        assert!(expiry::is_plausibly_expired(e, (1_000_040, 1_000_051)));
        assert!(expiry::is_definitely_alive(e, (1_000_040, 1_000_050)));
        assert!(!expiry::is_definitely_alive(e, (1_000_040, 1_000_051)));
        assert!(check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: 0 },
            (1_000_050, 1_000_060)
        )
        .is_match());
        assert!(!check_read_reply(
            &st,
            0,
            b"PTTL",
            &bs(&["k"]),
            &RespValue::Int { val: -3 },
            (1_000_040, 1_000_045)
        )
        .is_match());

        // ExpireFlags conflict detection & NX/XX/GT/LT exact equality boundaries.
        assert!(expiry::ExpireFlags::parse(&bs(&["NX"])).is_ok());
        assert!(expiry::ExpireFlags::parse(&bs(&["XX"])).is_ok());
        assert!(expiry::ExpireFlags::parse(&bs(&["GT"])).is_ok());
        assert!(expiry::ExpireFlags::parse(&bs(&["LT"])).is_ok());
        assert!(expiry::ExpireFlags::parse(&bs(&["XX", "GT"])).is_ok());
        assert!(expiry::ExpireFlags::parse(&bs(&["NX", "XX"])).is_err());
        assert!(expiry::ExpireFlags::parse(&bs(&["NX", "GT"])).is_err());
        assert!(expiry::ExpireFlags::parse(&bs(&["GT", "LT"])).is_err());

        let nx = expiry::ExpireFlags::parse(&bs(&["NX"])).unwrap();
        assert!(nx.allows_update(None, 500));
        assert!(!nx.allows_update(Some(400), 500));
        let xx = expiry::ExpireFlags::parse(&bs(&["XX"])).unwrap();
        assert!(!xx.allows_update(None, 500));
        assert!(xx.allows_update(Some(400), 500));
        let gt = expiry::ExpireFlags::parse(&bs(&["GT"])).unwrap();
        assert!(!gt.allows_update(Some(500), 500));
        assert!(gt.allows_update(Some(500), 501));
        let lt = expiry::ExpireFlags::parse(&bs(&["LT"])).unwrap();
        assert!(!lt.allows_update(Some(500), 500));
        assert!(lt.allows_update(Some(500), 499));
        assert!(lt.allows_update(None, 500));
    }

    #[test]
    fn empty_container_auto_delete_rules_for_all_6_types() {
        let mut st = KvState::empty();

        // List: auto-deleted on empty.
        apply(&mut st, 0, &["LPUSH", "l", "a"], 100);
        apply(&mut st, 0, &["LPOP", "l"], 100);
        assert!(st.get(0, b"l").is_none());

        // Hash: auto-deleted on empty.
        apply(&mut st, 0, &["HSET", "h", "f", "v"], 100);
        apply(&mut st, 0, &["HDEL", "h", "f"], 100);
        assert!(st.get(0, b"h").is_none());

        // Set: auto-deleted on empty.
        apply(&mut st, 0, &["SADD", "s", "m"], 100);
        apply(&mut st, 0, &["SREM", "s", "m"], 100);
        assert!(st.get(0, b"s").is_none());

        // ZSet: auto-deleted on empty.
        apply(&mut st, 0, &["ZADD", "z", "1.5", "m"], 100);
        apply(&mut st, 0, &["ZPOPMIN", "z"], 100);
        assert!(st.get(0, b"z").is_none());

        // Stream: NOT auto-deleted on XDEL or XTRIM!
        apply(&mut st, 0, &["XADD", "st", "100-0", "k", "v"], 100);
        apply(&mut st, 0, &["XDEL", "st", "100-0"], 100);
        let Some(KvEntry {
            value: KvValue::Stream(sm),
            ..
        }) = st.get(0, b"st")
        else {
            panic!("empty stream must stay present after XDEL");
        };
        assert!(sm.is_empty());
        assert_eq!(sm.max_deleted_entry_id, StreamId::new(100, 0));
        assert_eq!(sm.entries_added, 1);

        apply(&mut st, 0, &["XADD", "st", "101-0", "k", "v"], 101);
        apply(&mut st, 0, &["XTRIM", "st", "MAXLEN", "=", "0"], 101);
        let Some(KvEntry {
            value: KvValue::Stream(sm2),
            ..
        }) = st.get(0, b"st")
        else {
            panic!("empty stream must stay present after XTRIM");
        };
        assert!(sm2.is_empty());
        // XTRIM does not advance max_deleted_entry_id.
        assert_eq!(sm2.max_deleted_entry_id, StreamId::new(100, 0));
    }

    #[test]
    fn zset_ordering_range_and_pop_semantics() {
        let mut st = KvState::empty();
        apply(
            &mut st,
            0,
            &["ZADD", "z", "-0.0", "b", "0", "a", "2.5", "c", "inf", "d"],
            100,
        );
        let wr = (100, 101);

        // Tie-break on equal score (0.0) is lexicographic: "a" before "b".
        let reply = RespValue::Array {
            elements: vec![
                bulk("a"),
                bulk("0"),
                bulk("b"),
                bulk("0"),
                bulk("c"),
                bulk("2.5"),
                bulk("d"),
                bulk("inf"),
            ],
        };
        assert!(check_read_reply(
            &st,
            0,
            b"ZRANGE",
            &bs(&["z", "0", "-1", "WITHSCORES"]),
            &reply,
            wr
        )
        .is_match());

        // REV + BYSCORE + LIMIT + exclusive bound.
        let rev_reply = RespValue::Array {
            elements: vec![bulk("c"), bulk("b")],
        };
        assert!(check_read_reply(
            &st,
            0,
            b"ZRANGE",
            &bs(&["z", "(inf", "0", "BYSCORE", "REV", "LIMIT", "0", "2"]),
            &rev_reply,
            wr
        )
        .is_match());

        // ZCOUNT with exclusive bound.
        assert!(check_read_reply(
            &st,
            0,
            b"ZCOUNT",
            &bs(&["z", "(0", "inf"]),
            &RespValue::Int { val: 2 },
            wr
        )
        .is_match());

        // ZPOPMAX check_write_reply.
        let prev = st.clone();
        apply(&mut st, 0, &["ZPOPMAX", "z", "2"], 100);
        let pop_reply = RespValue::Array {
            elements: vec![bulk("d"), bulk("inf"), bulk("c"), bulk("2.5")],
        };
        assert!(
            check_write_reply(&prev, &st, 0, b"ZPOPMAX", &bs(&["z", "2"]), &pop_reply, wr)
                .is_match()
        );
    }

    #[test]
    fn stream_consumer_groups_xclaim_xreadgroup_and_xack() {
        let mut st = KvState::empty();
        let wr = (1_000, 1_002);
        apply(&mut st, 0, &["XADD", "s", "1000-0", "f", "v1"], 1_000);
        apply(&mut st, 0, &["XADD", "s", "1000-1", "f", "v2"], 1_000);
        apply(&mut st, 0, &["XGROUP", "CREATE", "s", "g1", "0"], 1_000);

        // Simulate Valkey's exact XREADGROUP propagation: XCLAIM + XGROUP SETID.
        let prev = st.clone();
        apply(
            &mut st,
            0,
            &[
                "XCLAIM",
                "s",
                "g1",
                "c1",
                "0",
                "1000-0",
                "TIME",
                "1000",
                "RETRYCOUNT",
                "1",
                "FORCE",
                "JUSTID",
                "LASTID",
                "1000-0",
            ],
            1_000,
        );
        apply(
            &mut st,
            0,
            &["XGROUP", "SETID", "s", "g1", "1000-0", "ENTRIESREAD", "1"],
            1_000,
        );

        let xrg_reply = RespValue::Array {
            elements: vec![RespValue::Array {
                elements: vec![
                    bulk("s"),
                    RespValue::Array {
                        elements: vec![RespValue::Array {
                            elements: vec![
                                bulk("1000-0"),
                                RespValue::Array {
                                    elements: vec![bulk("f"), bulk("v1")],
                                },
                            ],
                        }],
                    },
                ],
            }],
        };
        assert!(check_write_reply(
            &prev,
            &st,
            0,
            b"XREADGROUP",
            &bs(&["GROUP", "g1", "c1", "COUNT", "1", "STREAMS", "s", ">"]),
            &xrg_reply,
            wr
        )
        .is_match());

        // XPENDING summary matches 1 pending item for c1.
        let pend_reply = RespValue::Array {
            elements: vec![
                RespValue::Int { val: 1 },
                bulk("1000-0"),
                bulk("1000-0"),
                RespValue::Array {
                    elements: vec![RespValue::Array {
                        elements: vec![bulk("c1"), bulk("1")],
                    }],
                },
            ],
        };
        assert!(
            check_read_reply(&st, 0, b"XPENDING", &bs(&["s", "g1"]), &pend_reply, wr).is_match()
        );

        // XACK clears PEL.
        let prev_ack = st.clone();
        apply(&mut st, 0, &["XACK", "s", "g1", "1000-0"], 1_001);
        assert!(check_write_reply(
            &prev_ack,
            &st,
            0,
            b"XACK",
            &bs(&["s", "g1", "1000-0"]),
            &RespValue::Int { val: 1 },
            wr
        )
        .is_match());
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"XACK",
            &bs(&["s", "g1", "1000-0"]),
            &RespValue::Int { val: 0 },
            wr
        ));
    }

    #[test]
    fn semantic_errors_and_noop_write_validation() {
        let mut st = KvState::empty();
        let wr = (100, 102);
        apply(&mut st, 0, &["SET", "str_int", "42"], 100);
        apply(&mut st, 0, &["SET", "str_bad", "hello"], 100);
        apply(&mut st, 0, &["LPUSH", "mylist", "x"], 100);
        apply(&mut st, 0, &["ZADD", "myz", "inf", "m"], 100);
        apply(&mut st, 0, &["XADD", "myst", "1-0", "a", "b"], 100);
        apply(&mut st, 0, &["XGROUP", "CREATE", "myst", "g", "0"], 100);

        let wt = err(
            "WRONGTYPE",
            "Operation against a key holding the wrong kind of value",
        );
        let e_err = err("ERR", "semantic error");
        let busy = err("BUSYGROUP", "Consumer Group name already exists");
        let nogrp = err("NOGROUP", "No such consumer group");

        // Finding #12: WRONGTYPE valid ONLY when target key holds a different type.
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"LPUSH",
            &bs(&["str_int", "a"]),
            &wt,
            wr
        ));
        assert!(!is_valid_noop_write_reply(
            &st,
            0,
            b"LPUSH",
            &bs(&["mylist", "a"]),
            &wt,
            wr
        ));
        assert!(!is_valid_noop_write_reply(
            &st,
            0,
            b"LPUSH",
            &bs(&["absent", "a"]),
            &wt,
            wr
        ));
        assert!(check_read_reply(&st, 0, b"GET", &bs(&["mylist"]), &wt, wr).is_match());
        assert!(!check_read_reply(&st, 0, b"GET", &bs(&["str_int"]), &wt, wr).is_match());

        // INCR -ERR valid on non-integer string, invalid on valid integer string.
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"INCR",
            &bs(&["str_bad"]),
            &e_err,
            wr
        ));
        assert!(!is_valid_noop_write_reply(
            &st,
            0,
            b"INCR",
            &bs(&["str_int"]),
            &e_err,
            wr
        ));

        // LSET -ERR valid on absent key or OOB index, invalid on in-bounds index 0.
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"LSET",
            &bs(&["absent", "0", "v"]),
            &e_err,
            wr
        ));
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"LSET",
            &bs(&["mylist", "5", "v"]),
            &e_err,
            wr
        ));
        assert!(!is_valid_noop_write_reply(
            &st,
            0,
            b"LSET",
            &bs(&["mylist", "0", "v"]),
            &e_err,
            wr
        ));

        // RENAME -ERR valid on absent source, invalid on alive source.
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"RENAME",
            &bs(&["absent", "dst"]),
            &e_err,
            wr
        ));
        assert!(!is_valid_noop_write_reply(
            &st,
            0,
            b"RENAME",
            &bs(&["str_int", "dst"]),
            &e_err,
            wr
        ));

        // ZINCRBY NaN (-inf + inf).
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"ZINCRBY",
            &bs(&["myz", "-inf", "m"]),
            &e_err,
            wr
        ));
        assert!(!is_valid_noop_write_reply(
            &st,
            0,
            b"ZINCRBY",
            &bs(&["myz", "1", "m"]),
            &e_err,
            wr
        ));

        // BUSYGROUP / NOGROUP match group presence.
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"XGROUP",
            &bs(&["CREATE", "myst", "g", "0"]),
            &busy,
            wr
        ));
        assert!(!is_valid_noop_write_reply(
            &st,
            0,
            b"XGROUP",
            &bs(&["CREATE", "myst", "g2", "0"]),
            &busy,
            wr
        ));
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"XREADGROUP",
            &bs(&["GROUP", "missing_g", "c", "STREAMS", "myst", ">"]),
            &nogrp,
            wr
        ));
        assert!(!is_valid_noop_write_reply(
            &st,
            0,
            b"XREADGROUP",
            &bs(&["GROUP", "g", "c", "STREAMS", "myst", ">"]),
            &nogrp,
            wr
        ));

        // Common no-op writes.
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"SET",
            &bs(&["str_int", "v", "NX"]),
            &RespValue::Nil,
            wr
        ));
        assert!(!is_valid_noop_write_reply(
            &st,
            0,
            b"SET",
            &bs(&["absent", "v", "NX"]),
            &RespValue::Nil,
            wr
        ));
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"SET",
            &bs(&["absent", "v", "XX"]),
            &RespValue::Nil,
            wr
        ));
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"DEL",
            &bs(&["absent"]),
            &RespValue::Int { val: 0 },
            wr
        ));
        assert!(!is_valid_noop_write_reply(
            &st,
            0,
            b"DEL",
            &bs(&["str_int"]),
            &RespValue::Int { val: 0 },
            wr
        ));
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"PERSIST",
            &bs(&["str_int"]),
            &RespValue::Int { val: 0 },
            wr
        ));
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"LPUSHX",
            &bs(&["absent", "a"]),
            &RespValue::Int { val: 0 },
            wr
        ));
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"LPOP",
            &bs(&["absent"]),
            &RespValue::Nil,
            wr
        ));
    }

    #[test]
    fn extract_op_keys_and_custom_command_model() {
        assert_eq!(
            extract_op_keys(b"GET", &bs(&["k1"])),
            KeyAccess::ReadKeys(vec![b"k1".to_vec()])
        );
        assert_eq!(
            extract_op_keys(b"MSET", &bs(&["k1", "v1", "k2", "v2"])),
            KeyAccess::WriteKeys(vec![b"k1".to_vec(), b"k2".to_vec()])
        );
        assert_eq!(
            extract_op_keys(
                b"XREADGROUP",
                &bs(&["GROUP", "g", "c", "STREAMS", "s1", "s2", ">", ">"])
            ),
            KeyAccess::WriteKeys(vec![b"s1".to_vec(), b"s2".to_vec()])
        );
        assert_eq!(extract_op_keys(b"FLUSHDB", &[]), KeyAccess::AllKeysInDb);
        assert_eq!(
            extract_op_keys(b"SWAPDB", &bs(&["0", "1"])),
            KeyAccess::AllDbs
        );
        assert_eq!(
            extract_op_keys(b"COPY", &bs(&["a", "b", "DB", "1"])),
            KeyAccess::AllDbs
        );
        assert_eq!(
            extract_op_keys(b"COPY", &bs(&["a", "b"])),
            KeyAccess::WriteKeys(vec![b"a".to_vec(), b"b".to_vec()])
        );
        assert_eq!(extract_op_keys(b"PING", &[]), KeyAccess::Keyless);

        struct DummyCustom;
        impl CustomCommandModel for DummyCustom {
            fn command_names(&self) -> &'static [&'static str] {
                &["MOD.SET"]
            }
            fn classify_client_op(&self, _op: &ClientHistoryRecord) -> CustomOpBehavior {
                CustomOpBehavior::NormalMutatingWrite
            }
            fn apply_propagated(
                &self,
                db: DbId,
                argv: &[ByteStr],
                state: &mut KvState,
            ) -> Result<(), ModelError> {
                state.set_value(
                    db,
                    argv[1].as_bytes().to_vec(),
                    KvValue::String(argv[2].as_bytes().to_vec()),
                    None,
                );
                Ok(())
            }
        }

        let mut st = KvState::empty();
        let custom = DummyCustom;
        let models: &[&dyn CustomCommandModel] = &[&custom];
        apply_propagated_argv(&mut st, 0, &bs(&["MOD.SET", "mk", "mv"]), 0, models).unwrap();
        assert_eq!(
            st.get(0, b"mk").map(|e| &e.value),
            Some(&KvValue::String(b"mv".to_vec()))
        );
    }

    #[test]
    fn glob_match_valkey_patterns() {
        assert!(glob_match(b"user:*", b"user:123"));
        assert!(glob_match(b"h?llo", b"hello"));
        assert!(!glob_match(b"h?llo", b"hllo"));
        assert!(glob_match(b"h[ae]llo", b"hallo"));
        assert!(!glob_match(b"h[ae]llo", b"hillo"));
        assert!(glob_match(b"h[^e]llo", b"hallo"));
        assert!(!glob_match(b"h[^e]llo", b"hello"));
        assert!(glob_match(b"h[a-c]llo", b"hbllo"));
        assert!(glob_match(b"a\\*b", b"a*b"));
        assert!(!glob_match(b"a\\*b", b"axxb"));
        assert!(glob_match(b"*", b"anything"));
    }

    #[test]
    fn hash_set_and_string_end_to_end_replies() {
        let mut st = KvState::empty();
        let wr = (100, 102);

        // Strings: APPEND, SETRANGE, GETRANGE, INCRBY, INCRBYFLOAT.
        apply(&mut st, 0, &["SET", "s", "hello"], 100);
        let prev = st.clone();
        apply(&mut st, 0, &["APPEND", "s", " world"], 100);
        assert!(check_write_reply(
            &prev,
            &st,
            0,
            b"APPEND",
            &bs(&["s", " world"]),
            &RespValue::Int { val: 11 },
            wr
        )
        .is_match());
        assert!(check_read_reply(
            &st,
            0,
            b"GETRANGE",
            &bs(&["s", "-5", "-1"]),
            &bulk("world"),
            wr
        )
        .is_match());

        let prev2 = st.clone();
        apply(&mut st, 0, &["SET", "cnt", "10"], 100);
        assert!(check_write_reply(
            &prev2,
            &st,
            0,
            b"SET",
            &bs(&["cnt", "10"]),
            &status("OK"),
            wr
        )
        .is_match());
        let prev3 = st.clone();
        apply(&mut st, 0, &["INCRBY", "cnt", "5"], 100);
        assert!(check_write_reply(
            &prev3,
            &st,
            0,
            b"INCRBY",
            &bs(&["cnt", "5"]),
            &RespValue::Int { val: 15 },
            wr
        )
        .is_match());

        // Hash: HSET, HGETALL (both RESP2 Array and RESP3 Map), HINCRBY.
        let prev_h = st.clone();
        apply(&mut st, 0, &["HSET", "h", "a", "1", "b", "2"], 100);
        assert!(check_write_reply(
            &prev_h,
            &st,
            0,
            b"HSET",
            &bs(&["h", "a", "1", "b", "2"]),
            &RespValue::Int { val: 2 },
            wr
        )
        .is_match());
        let hga_resp2 = RespValue::Array {
            elements: vec![bulk("b"), bulk("2"), bulk("a"), bulk("1")],
        };
        assert!(check_read_reply(&st, 0, b"HGETALL", &bs(&["h"]), &hga_resp2, wr).is_match());
        let hga_resp3 = RespValue::Map {
            entries: vec![[bulk("a"), bulk("1")], [bulk("b"), bulk("2")]],
        };
        assert!(check_read_reply(&st, 0, b"HGETALL", &bs(&["h"]), &hga_resp3, wr).is_match());

        // Set: SADD, SUNIONSTORE, SPOP (propagated as SREM), SMEMBERS (RESP3 Set).
        apply(&mut st, 0, &["SADD", "s1", "a", "b"], 100);
        apply(&mut st, 0, &["SADD", "s2", "b", "c"], 100);
        apply(&mut st, 0, &["SUNIONSTORE", "su", "s1", "s2"], 100);
        let sm_resp3 = RespValue::Set {
            elements: vec![bulk("c"), bulk("a"), bulk("b")],
        };
        assert!(check_read_reply(&st, 0, b"SMEMBERS", &bs(&["su"]), &sm_resp3, wr).is_match());
        let prev_spop = st.clone();
        apply(&mut st, 0, &["SREM", "su", "b"], 100);
        assert!(
            check_write_reply(&prev_spop, &st, 0, b"SPOP", &bs(&["su"]), &bulk("b"), wr).is_match()
        );

        // CLUSTER FLUSHSLOT deletes only keys belonging to the requested hash slot.
        let mut cst = KvState::new(1);
        apply(&mut cst, 0, &["SET", "{a}:k1", "v1"], 100);
        apply(&mut cst, 0, &["SET", "{a}:k2", "v2"], 100);
        apply(&mut cst, 0, &["SET", "{b}:k3", "v3"], 100);
        let slot_a = key_hash_slot(b"{a}:k1");
        assert_eq!(slot_a, key_hash_slot(b"{a}:k2"));
        assert_ne!(slot_a, key_hash_slot(b"{b}:k3"));
        let slot_a_str = slot_a.to_string();
        apply(&mut cst, 0, &["CLUSTER", "FLUSHSLOT", &slot_a_str], 110);
        assert!(cst.get(0, b"{a}:k1").is_none());
        assert!(cst.get(0, b"{a}:k2").is_none());
        assert!(cst.get(0, b"{b}:k3").is_some());

        // MOVE key dst_db [REPLACE]: overwrites existing destination when REPLACE is set,
        // rejects overwrite without REPLACE, and validates no-op / arity / option errors.
        let mut mst = KvState::new(4);
        apply(&mut mst, 0, &["SET", "k", "from_db0"], 100);
        apply(&mut mst, 1, &["SET", "k", "from_db1"], 100);
        // Without REPLACE: no-op reply 0 is valid when dst already exists; apply preserves dst.
        assert!(is_valid_noop_write_reply(
            &mst,
            0,
            b"MOVE",
            &bs(&["k", "1"]),
            &RespValue::Int { val: 0 },
            wr
        ));
        // With REPLACE: reply 0 is NOT a valid no-op when src exists and dst_db != db.
        assert!(!is_valid_noop_write_reply(
            &mst,
            0,
            b"MOVE",
            &bs(&["k", "1", "REPLACE"]),
            &RespValue::Int { val: 0 },
            wr
        ));
        // With REPLACE: overwrites dst key and removes src key.
        apply(&mut mst, 0, &["MOVE", "k", "1", "REPLACE"], 110);
        assert!(mst.get(0, b"k").is_none());
        assert!(check_read_reply(&mst, 1, b"GET", &bs(&["k"]), &bulk("from_db0"), wr).is_match());
        // With REPLACE when src is missing: reply 0 IS a valid no-op.
        assert!(is_valid_noop_write_reply(
            &mst,
            0,
            b"MOVE",
            &bs(&["k", "1", "REPLACE"]),
            &RespValue::Int { val: 0 },
            wr
        ));
        // Invalid 3rd option rejected by apply_propagated_argv.
        assert!(
            apply_propagated_argv(&mut mst, 1, &bs(&["MOVE", "k", "0", "BOGUS"]), 120, &[])
                .is_err()
        );
    }

    #[test]
    fn milestone4_lset_msetex_xdel_xread_plus_xautoclaim_and_keyword_hash_keys() {
        let wr = (1000, 1000);
        let mut st = KvState::new(4);

        // 1. LSET: positive, negative, OOB, missing key, WRONGTYPE.
        apply(&mut st, 0, &["RPUSH", "l:0", "a", "b", "c"], 1000);
        let prev = st.clone();
        apply(&mut st, 0, &["LSET", "l:0", "-1", "z"], 1000);
        assert!(check_write_reply(
            &prev,
            &st,
            0,
            b"LSET",
            &bs(&["l:0", "-1", "z"]),
            &RespValue::Status {
                val: ByteStr::from("OK")
            },
            wr
        )
        .is_match());
        assert!(check_read_reply(
            &st,
            0,
            b"LRANGE",
            &bs(&["l:0", "0", "-1"]),
            &RespValue::Array {
                elements: vec![bulk("a"), bulk("b"), bulk("z")]
            },
            wr
        )
        .is_match());
        let err_reply = RespValue::Error {
            code: "ERR".into(),
            val: ByteStr::from("ERR index out of range"),
        };
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"LSET",
            &bs(&["l:0", "99", "x"]),
            &err_reply,
            wr
        ));
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"LSET",
            &bs(&["missing_l", "0", "x"]),
            &err_reply,
            wr
        ));
        assert!(!is_valid_noop_write_reply(
            &st,
            0,
            b"LSET",
            &bs(&["l:0", "1", "x"]),
            &err_reply,
            wr
        ));

        // 2. MSETEX: NX/XX/PX/KEEPTTL + invalid options.
        let prev = st.clone();
        apply(
            &mut st,
            0,
            &["MSETEX", "2", "k1", "v1", "k2", "v2", "PXAT", "5000"],
            1000,
        );
        assert!(check_write_reply(
            &prev,
            &st,
            0,
            b"MSETEX",
            &bs(&["2", "k1", "v1", "k2", "v2", "PX", "4000"]),
            &RespValue::Int { val: 1 },
            wr
        )
        .is_match());
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"MSETEX",
            &bs(&["2", "k1", "x", "k3", "y", "NX", "EX", "5"]),
            &RespValue::Int { val: 0 },
            wr
        ));
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"MSETEX",
            &bs(&["2", "k1", "x", "k3", "y", "XX", "EX", "5"]),
            &RespValue::Int { val: 0 },
            wr
        ));
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"MSETEX",
            &bs(&["2", "k1", "x", "k2", "y", "PX", "0"]),
            &RespValue::Error {
                code: "ERR".into(),
                val: ByteStr::from("ERR invalid expire time")
            },
            wr
        ));

        // 3. XDEL + XREAD + (including PR #4810 detection when last entry is deleted).
        apply(&mut st, 0, &["XADD", "st:0", "1000-0", "f", "v1"], 1000);
        apply(&mut st, 0, &["XADD", "st:0", "2000-0", "f", "v2"], 1000);
        apply(&mut st, 0, &["XDEL", "st:0", "2000-0"], 1000);
        // Spec requires returning the remaining last entry `1000-0`, NOT `Nil` (PR #4810 bug!).
        assert!(check_read_reply(
            &st,
            0,
            b"XREAD",
            &bs(&["COUNT", "2", "STREAMS", "st:0", "+"]),
            &RespValue::Array {
                elements: vec![RespValue::Array {
                    elements: vec![
                        bulk("st:0"),
                        RespValue::Array {
                            elements: vec![RespValue::Array {
                                elements: vec![
                                    bulk("1000-0"),
                                    RespValue::Array {
                                        elements: vec![bulk("f"), bulk("v1")]
                                    }
                                ]
                            }]
                        }
                    ]
                }]
            },
            wr
        )
        .is_match());
        assert!(!check_read_reply(
            &st,
            0,
            b"XREAD",
            &bs(&["COUNT", "2", "STREAMS", "st:0", "+"]),
            &RespValue::Nil,
            wr
        )
        .is_match());

        // 4. XAUTOCLAIM: live claim, dangling PEL cleanup, noop, NOGROUP, WRONGTYPE.
        apply(&mut st, 0, &["XGROUP", "CREATE", "st:0", "g0", "0"], 1000);
        apply(&mut st, 0, &["XADD", "st:0", "3000-0", "f", "v3"], 1000);
        apply(
            &mut st,
            0,
            &["XREADGROUP", "GROUP", "g0", "c1", "STREAMS", "st:0", ">"],
            1000,
        );
        // Delete 1000-0 so it becomes dangling in c1's PEL, leaving 3000-0 live.
        apply(&mut st, 0, &["XDEL", "st:0", "1000-0"], 1000);
        let prev = st.clone();
        // Dangling deletion propagates XCLAIM with old owner c1; live claim propagates with c2.
        apply(
            &mut st,
            0,
            &[
                "XCLAIM", "st:0", "g0", "c1", "0", "1000-0", "FORCE", "JUSTID",
            ],
            1000,
        );
        apply(
            &mut st,
            0,
            &[
                "XCLAIM", "st:0", "g0", "c2", "0", "3000-0", "FORCE", "JUSTID",
            ],
            1000,
        );
        assert!(check_write_reply(
            &prev,
            &st,
            0,
            b"XAUTOCLAIM",
            &bs(&["st:0", "g0", "c2", "0", "0-0", "COUNT", "2", "JUSTID"]),
            &RespValue::Array {
                elements: vec![
                    bulk("0-0"),
                    RespValue::Array {
                        elements: vec![bulk("3000-0")]
                    },
                    RespValue::Array {
                        elements: vec![bulk("1000-0")]
                    },
                ]
            },
            wr
        )
        .is_match());
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"XAUTOCLAIM",
            &bs(&["st:0", "no_such_grp", "c2", "0", "0-0"]),
            &RespValue::Error {
                code: "NOGROUP".into(),
                val: ByteStr::from("NOGROUP")
            },
            wr
        ));
        assert!(is_valid_noop_write_reply(
            &st,
            0,
            b"XAUTOCLAIM",
            &bs(&["l:0", "g0", "c2", "0", "0-0"]),
            &RespValue::Error {
                code: "WRONGTYPE".into(),
                val: ByteStr::from("WRONGTYPE")
            },
            wr
        ));

        // 5. Keyword-colliding hash keys (`nx`, `fields`) with HSETEX/HGETEX/HGETDEL.
        for kw in ["nx", "xx", "fnx", "fxx", "fields"] {
            let prev = st.clone();
            apply(
                &mut st,
                0,
                &["HSETEX", kw, "PXAT", "5000", "FIELDS", "1", "f0", "val"],
                1000,
            );
            assert!(check_write_reply(
                &prev,
                &st,
                0,
                b"HSETEX",
                &bs(&[kw, "FNX", "PX", "4000", "FIELDS", "1", "f0", "val"]),
                &RespValue::Int { val: 1 },
                wr
            )
            .is_match());
            assert!(
                check_read_reply(&st, 0, b"HGET", &bs(&[kw, "f0"]), &bulk("val"), wr).is_match()
            );
        }
    }

    #[test]
    fn xclaim_propagated_force_justid_recreates_dangling_pel_entry() {
        // Valkey PR #4973 (`src/t_stream.c:3419-3442`): AOF rewrite, `CLUSTER MIGRATESLOTS`
        // (`cause=slot_import`), and replication replay deleted PEL entries as obeyed
        // `XCLAIM ... TIME <ms> RETRYCOUNT <cnt> FORCE JUSTID` when `!exists && nack == NULL`.
        let mut st = KvState::empty();
        let wr = (2_500, 2_510);

        // Simulate `slot_import` / AOF rebuild where `2000-0` was XDEL'd before migration.
        apply(&mut st, 0, &["XADD", "st:0", "1000-0", "f", "v1"], 2_500);
        apply(&mut st, 0, &["XADD", "st:0", "3000-0", "f", "v3"], 2_500);
        apply(
            &mut st,
            0,
            &[
                "XSETID",
                "st:0",
                "3000-0",
                "ENTRIESADDED",
                "3",
                "MAXDELETEDID",
                "2000-0",
            ],
            2_500,
        );
        apply(
            &mut st,
            0,
            &[
                "XGROUP",
                "CREATE",
                "st:0",
                "g0",
                "3000-0",
                "ENTRIESREAD",
                "3",
            ],
            2_500,
        );
        apply(
            &mut st,
            0,
            &[
                "XCLAIM",
                "st:0",
                "g0",
                "c0",
                "0",
                "1000-0",
                "TIME",
                "1500",
                "RETRYCOUNT",
                "1",
                "FORCE",
                "JUSTID",
                "LASTID",
                "3000-0",
            ],
            2_500,
        );
        apply(
            &mut st,
            0,
            &[
                "XCLAIM",
                "st:0",
                "g0",
                "c0",
                "0",
                "2000-0",
                "TIME",
                "1750",
                "RETRYCOUNT",
                "3",
                "FORCE",
                "JUSTID",
                "LASTID",
                "3000-0",
            ],
            2_500,
        );
        apply(
            &mut st,
            0,
            &[
                "XCLAIM",
                "st:0",
                "g0",
                "c0",
                "0",
                "3000-0",
                "TIME",
                "2100",
                "RETRYCOUNT",
                "1",
                "FORCE",
                "JUSTID",
                "LASTID",
                "3000-0",
            ],
            2_500,
        );

        let KvValue::Stream(stream) = &st.get(0, b"st:0").unwrap().value else {
            panic!("expected stream");
        };
        let cg = stream.groups.get(b"g0".as_slice()).unwrap();
        let id2 = StreamId::new(2000, 0);
        assert_eq!(
            cg.pel.get(&id2),
            Some(&PelEntry {
                consumer: b"c0".to_vec(),
                delivery_time_ms: 1750,
                delivery_count: 3,
            })
        );
        assert!(cg.consumers.get(b"c0".as_slice()).unwrap().contains(&id2));
        assert_eq!(cg.last_delivered_id, StreamId::new(3000, 0));

        // XPENDING summary & extended must both observe the recreated dangling entry.
        let summary_reply = RespValue::Array {
            elements: vec![
                RespValue::Int { val: 3 },
                bulk("1000-0"),
                bulk("3000-0"),
                RespValue::Array {
                    elements: vec![RespValue::Array {
                        elements: vec![bulk("c0"), bulk("3")],
                    }],
                },
            ],
        };
        assert!(check_read_reply(
            &st,
            0,
            b"XPENDING",
            &bs(&["st:0", "g0"]),
            &summary_reply,
            wr
        )
        .is_match());
        let ext_reply = RespValue::Array {
            elements: vec![
                RespValue::Array {
                    elements: vec![
                        bulk("1000-0"),
                        bulk("c0"),
                        RespValue::Int { val: 1000 },
                        RespValue::Int { val: 1 },
                    ],
                },
                RespValue::Array {
                    elements: vec![
                        bulk("2000-0"),
                        bulk("c0"),
                        RespValue::Int { val: 750 },
                        RespValue::Int { val: 3 },
                    ],
                },
                RespValue::Array {
                    elements: vec![
                        bulk("3000-0"),
                        bulk("c0"),
                        RespValue::Int { val: 400 },
                        RespValue::Int { val: 1 },
                    ],
                },
            ],
        };
        assert!(check_read_reply(
            &st,
            0,
            b"XPENDING",
            &bs(&["st:0", "g0", "-", "+", "10"]),
            &ext_reply,
            wr
        )
        .is_match());

        // First XAUTOCLAIM COUNT 1 claims `1000-0` and returns cursor `2000-0` (the dangling entry).
        let prev1 = st.clone();
        apply(
            &mut st,
            0,
            &[
                "XCLAIM",
                "st:0",
                "g0",
                "c1",
                "0",
                "1000-0",
                "TIME",
                "2505",
                "RETRYCOUNT",
                "1",
                "FORCE",
                "JUSTID",
                "LASTID",
                "3000-0",
            ],
            2_505,
        );
        assert!(check_write_reply(
            &prev1,
            &st,
            0,
            b"XAUTOCLAIM",
            &bs(&["st:0", "g0", "c1", "0", "0-0", "COUNT", "1", "JUSTID"]),
            &RespValue::Array {
                elements: vec![
                    bulk("2000-0"),
                    RespValue::Array {
                        elements: vec![bulk("1000-0")],
                    },
                    RespValue::Array { elements: vec![] },
                ],
            },
            wr
        )
        .is_match());

        // Next XAUTOCLAIM starting at `2000-0` deletes the dangling NACK (now `nack != NULL`)
        // and returns cursor `3000-0` with `2000-0` in the deleted list.
        let prev2 = st.clone();
        apply(
            &mut st,
            0,
            &[
                "XCLAIM",
                "st:0",
                "g0",
                "c0",
                "0",
                "2000-0",
                "TIME",
                "1750",
                "RETRYCOUNT",
                "3",
                "FORCE",
                "JUSTID",
                "LASTID",
                "3000-0",
            ],
            2_506,
        );
        assert!(check_write_reply(
            &prev2,
            &st,
            0,
            b"XAUTOCLAIM",
            &bs(&["st:0", "g0", "c1", "0", "2000-0", "COUNT", "1", "JUSTID"]),
            &RespValue::Array {
                elements: vec![
                    bulk("3000-0"),
                    RespValue::Array { elements: vec![] },
                    RespValue::Array {
                        elements: vec![bulk("2000-0")],
                    },
                ],
            },
            wr
        )
        .is_match());

        let KvValue::Stream(stream_after) = &st.get(0, b"st:0").unwrap().value else {
            panic!("expected stream");
        };
        let cg_after = stream_after.groups.get(b"g0".as_slice()).unwrap();
        assert!(!cg_after.pel.contains_key(&id2));
        assert!(!cg_after
            .consumers
            .get(b"c0".as_slice())
            .unwrap()
            .contains(&id2));

        // Without explicit TIME/RETRYCOUNT, obeyed `FORCE JUSTID` on `!exists && nack == NULL`
        // defaults `delivery_time_ms` to `wall_ms` and `delivery_count` to 1.
        apply(
            &mut st,
            0,
            &[
                "XCLAIM", "st:0", "g0", "c2", "0", "2500-0", "FORCE", "JUSTID",
            ],
            2_600,
        );
        let KvValue::Stream(stream_def) = &st.get(0, b"st:0").unwrap().value else {
            panic!("expected stream");
        };
        assert_eq!(
            stream_def
                .groups
                .get(b"g0".as_slice())
                .unwrap()
                .pel
                .get(&StreamId::new(2500, 0)),
            Some(&PelEntry {
                consumer: b"c2".to_vec(),
                delivery_time_ms: 2_600,
                delivery_count: 1,
            })
        );
    }

    #[test]
    fn xclaim_dangling_pel_existing_nack_deleted_and_without_force_justid_ignored() {
        let mut st = KvState::empty();
        let wr = (2_000, 2_010);

        apply(&mut st, 0, &["XADD", "st:0", "1000-0", "f", "v1"], 1_000);
        apply(&mut st, 0, &["XADD", "st:0", "2000-0", "f", "v2"], 1_000);
        apply(&mut st, 0, &["XGROUP", "CREATE", "st:0", "g0", "0"], 1_000);
        apply(
            &mut st,
            0,
            &["XREADGROUP", "GROUP", "g0", "c0", "STREAMS", "st:0", ">"],
            1_000,
        );
        apply(&mut st, 0, &["XDEL", "st:0", "2000-0"], 1_500);

        // 1. Existing dangling NACK (`!exists && nack != NULL`) must be deleted even with
        //    `FORCE JUSTID` (`src/t_stream.c:3422-3433`), regardless of target consumer.
        let prev_del = st.clone();
        apply(
            &mut st,
            0,
            &[
                "XCLAIM",
                "st:0",
                "g0",
                "c0",
                "0",
                "2000-0",
                "TIME",
                "1000",
                "RETRYCOUNT",
                "1",
                "FORCE",
                "JUSTID",
                "LASTID",
                "2000-0",
            ],
            2_000,
        );
        let KvValue::Stream(stream) = &st.get(0, b"st:0").unwrap().value else {
            panic!("expected stream");
        };
        let cg = stream.groups.get(b"g0".as_slice()).unwrap();
        let id2 = StreamId::new(2000, 0);
        assert!(!cg.pel.contains_key(&id2));
        assert!(!cg.consumers.get(b"c0".as_slice()).unwrap().contains(&id2));

        // Direct client `XCLAIM ... <deleted_id> FORCE JUSTID` (non-obeyed) must return `[]`
        // and must NOT accept claiming the deleted entry in its reply.
        assert!(check_write_reply(
            &prev_del,
            &st,
            0,
            b"XCLAIM",
            &bs(&["st:0", "g0", "c1", "0", "2000-0", "FORCE", "JUSTID"]),
            &RespValue::Array { elements: vec![] },
            wr
        )
        .is_match());
        assert!(!check_write_reply(
            &prev_del,
            &st,
            0,
            b"XCLAIM",
            &bs(&["st:0", "g0", "c1", "0", "2000-0", "FORCE", "JUSTID"]),
            &RespValue::Array {
                elements: vec![bulk("2000-0")],
            },
            wr
        )
        .is_match());

        // 2. When `!exists && nack == NULL`, missing either `FORCE` or `JUSTID` must NOT
        //    recreate a dangling PEL entry (`src/t_stream.c:3434`).
        for opts in [
            &["TIME", "1500", "RETRYCOUNT", "2", "FORCE"][..],
            &["TIME", "1500", "RETRYCOUNT", "2", "JUSTID"][..],
            &["TIME", "1500", "RETRYCOUNT", "2"][..],
        ] {
            let mut argv = vec!["XCLAIM", "st:0", "g0", "c1", "0", "2000-0"];
            argv.extend_from_slice(opts);
            apply(&mut st, 0, &argv, 2_005);
            let KvValue::Stream(s) = &st.get(0, b"st:0").unwrap().value else {
                panic!("expected stream");
            };
            let g = s.groups.get(b"g0".as_slice()).unwrap();
            assert!(
                !g.pel.contains_key(&id2),
                "XCLAIM without both FORCE and JUSTID must not recreate dangling NACK (opts={opts:?})"
            );
            assert!(
                !g.consumers.get(b"c1".as_slice()).unwrap().contains(&id2),
                "consumer PEL must stay empty without both FORCE and JUSTID (opts={opts:?})"
            );
        }
    }
}
