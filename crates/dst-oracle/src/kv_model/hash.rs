// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Hash command family model covering core Hash commands (`HSET`/`HMSET`, `HSETNX`, `HGET`,
//! `HMGET`, `HGETALL`, `HDEL`, `HLEN`, `HEXISTS`, `HSTRLEN`, `HINCRBY`, `HINCRBYFLOAT`,
//! `HKEYS`, `HVALS`, `HRANDFIELD`, `HSCAN`) and Valkey 9.x Hash Field Expiration commands
//! (`HEXPIRE`, `HPEXPIRE`, `HEXPIREAT`, `HPEXPIREAT`, `HPERSIST`, `HTTL`, `HPTTL`,
//! `HEXPIRETIME`, `HPEXPIRETIME`, `HSETEX`, `HGETEX`, `HGETDEL`).

use super::expiry::{is_plausibly_alive, is_plausibly_expired, ExpireFlags};
use super::{
    floats_approx_eq, format_valkey_f64, glob_match, has_invalid_scan_args, is_valid_scan_cursor,
    parse_valkey_i64, resp_as_ordered_f64, resp_is_ok, DbId, KvEntry, KvState, KvValue, ModelError,
    OrderedF64, ReplyMatch,
};
use dst_schema::{ByteStr, RespValue};
use std::collections::{BTreeMap, BTreeSet};

/// Single hash field value and optional absolute millisecond expiration (`HPEXPIRETIME`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashFieldEntry {
    pub value: Vec<u8>,
    pub expire_at_ms: Option<i64>,
}

impl HashFieldEntry {
    /// Creates a persistent (no-TTL) hash field entry.
    pub fn plain(value: Vec<u8>) -> Self {
        Self {
            value,
            expire_at_ms: None,
        }
    }

    /// Creates a hash field entry with an explicit optional absolute millisecond expiry.
    pub fn with_expiry(value: Vec<u8>, expire_at_ms: Option<i64>) -> Self {
        Self {
            value,
            expire_at_ms,
        }
    }
}

/// Deterministic Hash value model storing per-field values and optional field-level TTLs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashModel {
    fields: BTreeMap<Vec<u8>, HashFieldEntry>,
}

impl HashModel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_fields(fields: BTreeMap<Vec<u8>, HashFieldEntry>) -> Self {
        Self { fields }
    }

    /// Constructs a `HashModel` from plain (persistent) field/value pairs.
    pub fn from_plain(pairs: BTreeMap<Vec<u8>, Vec<u8>>) -> Self {
        let fields = pairs
            .into_iter()
            .map(|(k, v)| (k, HashFieldEntry::plain(v)))
            .collect();
        Self { fields }
    }

    pub fn fields(&self) -> &BTreeMap<Vec<u8>, HashFieldEntry> {
        &self.fields
    }

    pub fn fields_mut(&mut self) -> &mut BTreeMap<Vec<u8>, HashFieldEntry> {
        &mut self.fields
    }

    pub fn len(&self) -> usize {
        self.fields.len()
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    pub fn get(&self, field: &[u8]) -> Option<&HashFieldEntry> {
        self.fields.get(field)
    }

    pub fn get_mut(&mut self, field: &[u8]) -> Option<&mut HashFieldEntry> {
        self.fields.get_mut(field)
    }

    pub fn contains_key(&self, field: &[u8]) -> bool {
        self.fields.contains_key(field)
    }

    pub fn insert(&mut self, field: Vec<u8>, entry: HashFieldEntry) -> Option<HashFieldEntry> {
        self.fields.insert(field, entry)
    }

    pub fn insert_plain(&mut self, field: Vec<u8>, value: Vec<u8>) -> Option<HashFieldEntry> {
        self.fields.insert(field, HashFieldEntry::plain(value))
    }

    pub fn remove(&mut self, field: &[u8]) -> Option<HashFieldEntry> {
        self.fields.remove(field)
    }

    pub fn has_volatile_fields(&self) -> bool {
        self.fields.values().any(|fe| fe.expire_at_ms.is_some())
    }

    /// Deletes all fields with `expire_at_ms < wall_ms` (matching `rdb.c:2450,2568`).
    pub fn purge_expired_before(&mut self, wall_ms: i64) -> usize {
        let expired: Vec<Vec<u8>> = self
            .fields
            .iter()
            .filter(|(_, fe)| fe.expire_at_ms.is_some_and(|exp| exp < wall_ms))
            .map(|(f, _)| f.clone())
            .collect();
        let count = expired.len();
        for f in expired {
            self.fields.remove(&f);
        }
        count
    }

    /// Removes fields with `expire_at_ms <= wall_ms`, matching `rewriteHashObject()` in
    /// `src/aof.c:2932` (`if (expiry > commandTimeSnapshot())`).
    pub fn purge_expired_at_or_before(&mut self, wall_ms: i64) -> usize {
        let expired: Vec<Vec<u8>> = self
            .fields
            .iter()
            .filter(|(_, fe)| fe.expire_at_ms.is_some_and(|exp| exp <= wall_ms))
            .map(|(f, _)| f.clone())
            .collect();
        let count = expired.len();
        for f in expired {
            self.fields.remove(&f);
        }
        count
    }
}

/// Returns `true` iff `fe` could be observed as alive at some instant in `[w_lo, w_hi]`
/// (`timestampIsExpired`: expired iff `now > exp`).
pub fn field_is_plausibly_alive(fe: &HashFieldEntry, wall_range_ms: (i64, i64)) -> bool {
    fe.expire_at_ms.is_none_or(|exp| wall_range_ms.0 <= exp)
}

/// Returns `true` iff `fe` could be observed as expired on a read path (`now > exp`).
pub fn field_is_plausibly_expired_read(fe: &HashFieldEntry, wall_range_ms: (i64, i64)) -> bool {
    fe.expire_at_ms.is_some_and(|exp| wall_range_ms.1 > exp)
}

/// Returns `true` iff `fe` is guaranteed alive across the entire window on a read path.
pub fn field_is_definitely_alive_read(fe: &HashFieldEntry, wall_range_ms: (i64, i64)) -> bool {
    fe.expire_at_ms.is_none_or(|exp| wall_range_ms.1 <= exp)
}

/// Returns `true` iff `fe` could be treated as expired by `checkAlreadyExpired` (`exp <= now`).
fn field_is_plausibly_expired_write(fe: &HashFieldEntry, wall_range_ms: (i64, i64)) -> bool {
    fe.expire_at_ms.is_some_and(|exp| wall_range_ms.1 >= exp)
}

/// Returns `true` iff `fe` is guaranteed expired by `checkAlreadyExpired` (`exp <= now`).
fn field_is_definitely_expired_write(fe: &HashFieldEntry, wall_range_ms: (i64, i64)) -> bool {
    fe.expire_at_ms.is_some_and(|exp| wall_range_ms.0 >= exp)
}

/// Expiry option on `HSETEX` / `HGETEX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldExpireSpec {
    None,
    Ex(i64),
    Px(i64),
    Exat(i64),
    Pxat(i64),
    KeepTtl,
    Persist,
}

impl FieldExpireSpec {
    fn is_explicit_expire(self) -> bool {
        matches!(
            self,
            Self::Ex(_) | Self::Px(_) | Self::Exat(_) | Self::Pxat(_)
        )
    }

    fn compute_ms(self, wall_ms: i64) -> Result<Option<i64>, ModelError> {
        match self {
            Self::None | Self::KeepTtl | Self::Persist => Ok(None),
            Self::Ex(v) => convert_expire_to_unix_ms(v, wall_ms, true).map(Some),
            Self::Px(v) => convert_expire_to_unix_ms(v, wall_ms, false).map(Some),
            Self::Exat(v) => convert_expire_to_unix_ms(v, 0, true).map(Some),
            Self::Pxat(v) => convert_expire_to_unix_ms(v, 0, false).map(Some),
        }
    }

    fn compute_range_ms(self, wall_range_ms: (i64, i64)) -> Result<Option<(i64, i64)>, ModelError> {
        match self {
            Self::None | Self::KeepTtl | Self::Persist => Ok(None),
            Self::Ex(v) => Ok(Some((
                convert_expire_to_unix_ms(v, wall_range_ms.0, true)?,
                convert_expire_to_unix_ms(v, wall_range_ms.1, true)?,
            ))),
            Self::Px(v) => Ok(Some((
                convert_expire_to_unix_ms(v, wall_range_ms.0, false)?,
                convert_expire_to_unix_ms(v, wall_range_ms.1, false)?,
            ))),
            Self::Exat(v) => {
                let ms = convert_expire_to_unix_ms(v, 0, true)?;
                Ok(Some((ms, ms)))
            }
            Self::Pxat(v) => {
                let ms = convert_expire_to_unix_ms(v, 0, false)?;
                Ok(Some((ms, ms)))
            }
        }
    }
}

/// Exact mirror of Valkey's `convertExpireArgumentToUnixTime` (`src/expire.c:731-755`).
fn convert_expire_to_unix_ms(
    raw_val: i64,
    basetime_ms: i64,
    is_seconds: bool,
) -> Result<i64, ModelError> {
    if raw_val < 0 {
        return Err(ModelError::InvalidArgument(
            "invalid expire time (negative)".to_owned(),
        ));
    }
    let scaled = if is_seconds {
        raw_val
            .checked_mul(1_000)
            .ok_or_else(|| ModelError::InvalidArgument("expire time overflow".to_owned()))?
    } else {
        raw_val
    };
    scaled
        .checked_add(basetime_ms)
        .ok_or_else(|| ModelError::InvalidArgument("expire time overflow".to_owned()))
}

#[derive(Clone, Debug)]
struct ParsedHSetEx<'a> {
    key: &'a [u8],
    nx: bool,
    xx: bool,
    fnx: bool,
    fxx: bool,
    expire: FieldExpireSpec,
    pairs: Vec<(&'a [u8], &'a [u8])>,
}

fn parse_hsetex_args<'a>(args: &'a [ByteStr]) -> Result<ParsedHSetEx<'a>, ModelError> {
    if args.len() < 5 {
        return Err(ModelError::InvalidArity("HSETEX".to_owned()));
    }
    let key = args[0].as_bytes();
    let fields_kw_idx = args
        .iter()
        .enumerate()
        .skip(1)
        .take(args.len().saturating_sub(2))
        .find(|(_, a)| a.as_bytes().eq_ignore_ascii_case(b"FIELDS"))
        .map(|(idx, _)| idx)
        .ok_or_else(|| ModelError::InvalidArgument("HSETEX missing FIELDS".to_owned()))?;

    let mut nx = false;
    let mut xx = false;
    let mut fnx = false;
    let mut fxx = false;
    let mut expire = FieldExpireSpec::None;

    let mut i = 1;
    while i < fields_kw_idx {
        let Some(opt) = args[i].as_str() else {
            return Err(ModelError::InvalidArgument(
                "HSETEX non-UTF-8 option".to_owned(),
            ));
        };
        if opt.eq_ignore_ascii_case("NX") {
            if xx {
                return Err(ModelError::InvalidArgument(
                    "HSETEX conflicting NX/XX".to_owned(),
                ));
            }
            nx = true;
            i += 1;
        } else if opt.eq_ignore_ascii_case("XX") {
            if nx {
                return Err(ModelError::InvalidArgument(
                    "HSETEX conflicting NX/XX".to_owned(),
                ));
            }
            xx = true;
            i += 1;
        } else if opt.eq_ignore_ascii_case("FNX") {
            if fxx {
                return Err(ModelError::InvalidArgument(
                    "HSETEX conflicting FNX/FXX".to_owned(),
                ));
            }
            fnx = true;
            i += 1;
        } else if opt.eq_ignore_ascii_case("FXX") {
            if fnx {
                return Err(ModelError::InvalidArgument(
                    "HSETEX conflicting FNX/FXX".to_owned(),
                ));
            }
            fxx = true;
            i += 1;
        } else if opt.eq_ignore_ascii_case("KEEPTTL") {
            if !matches!(expire, FieldExpireSpec::None | FieldExpireSpec::KeepTtl) {
                return Err(ModelError::InvalidArgument(
                    "HSETEX conflicting KEEPTTL".to_owned(),
                ));
            }
            expire = FieldExpireSpec::KeepTtl;
            i += 1;
        } else if opt.eq_ignore_ascii_case("EX")
            || opt.eq_ignore_ascii_case("PX")
            || opt.eq_ignore_ascii_case("EXAT")
            || opt.eq_ignore_ascii_case("PXAT")
        {
            if i + 1 >= fields_kw_idx {
                return Err(ModelError::InvalidArgument(format!(
                    "HSETEX {opt} missing value"
                )));
            }
            let val = parse_valkey_i64(args[i + 1].as_bytes()).ok_or_else(|| {
                ModelError::InvalidArgument(format!("HSETEX {opt} invalid integer"))
            })?;
            let new_spec = if opt.eq_ignore_ascii_case("EX") {
                if !matches!(expire, FieldExpireSpec::None | FieldExpireSpec::Ex(_)) {
                    return Err(ModelError::InvalidArgument(
                        "HSETEX conflicting expire flags".to_owned(),
                    ));
                }
                FieldExpireSpec::Ex(val)
            } else if opt.eq_ignore_ascii_case("PX") {
                if !matches!(expire, FieldExpireSpec::None | FieldExpireSpec::Px(_)) {
                    return Err(ModelError::InvalidArgument(
                        "HSETEX conflicting expire flags".to_owned(),
                    ));
                }
                FieldExpireSpec::Px(val)
            } else if opt.eq_ignore_ascii_case("EXAT") {
                if !matches!(expire, FieldExpireSpec::None | FieldExpireSpec::Exat(_)) {
                    return Err(ModelError::InvalidArgument(
                        "HSETEX conflicting expire flags".to_owned(),
                    ));
                }
                FieldExpireSpec::Exat(val)
            } else {
                if !matches!(expire, FieldExpireSpec::None | FieldExpireSpec::Pxat(_)) {
                    return Err(ModelError::InvalidArgument(
                        "HSETEX conflicting expire flags".to_owned(),
                    ));
                }
                FieldExpireSpec::Pxat(val)
            };
            expire = new_spec;
            i += 2;
        } else {
            return Err(ModelError::InvalidArgument(format!(
                "HSETEX unsupported option `{opt}`"
            )));
        }
    }

    let num_fields = parse_valkey_i64(args[fields_kw_idx + 1].as_bytes())
        .ok_or_else(|| ModelError::InvalidArgument("HSETEX invalid numfields".to_owned()))?;
    let rest = &args[fields_kw_idx + 2..];
    if num_fields <= 0 || !rest.len().is_multiple_of(2) || (rest.len() / 2) as i64 != num_fields {
        return Err(ModelError::InvalidArgument(
            "HSETEX numfields mismatch".to_owned(),
        ));
    }
    let pairs = rest
        .chunks_exact(2)
        .map(|p| (p[0].as_bytes(), p[1].as_bytes()))
        .collect();
    Ok(ParsedHSetEx {
        key,
        nx,
        xx,
        fnx,
        fxx,
        expire,
        pairs,
    })
}

#[derive(Clone, Debug)]
struct ParsedHGetEx<'a> {
    option: FieldExpireSpec,
    fields: Vec<&'a [u8]>,
}

fn parse_hgetex_args<'a>(args: &'a [ByteStr]) -> Result<ParsedHGetEx<'a>, ModelError> {
    if args.len() < 4 {
        return Err(ModelError::InvalidArity("HGETEX".to_owned()));
    }
    let fields_kw_idx = args
        .iter()
        .enumerate()
        .skip(1)
        .take(args.len().saturating_sub(2))
        .find(|(_, a)| a.as_bytes().eq_ignore_ascii_case(b"FIELDS"))
        .map(|(idx, _)| idx)
        .ok_or_else(|| ModelError::InvalidArgument("HGETEX missing FIELDS".to_owned()))?;

    let mut option = FieldExpireSpec::None;
    let mut i = 1;
    while i < fields_kw_idx {
        let Some(opt) = args[i].as_str() else {
            return Err(ModelError::InvalidArgument(
                "HGETEX non-UTF-8 option".to_owned(),
            ));
        };
        if opt.eq_ignore_ascii_case("PERSIST") {
            if !matches!(option, FieldExpireSpec::None | FieldExpireSpec::Persist) {
                return Err(ModelError::InvalidArgument(
                    "HGETEX conflicting PERSIST".to_owned(),
                ));
            }
            option = FieldExpireSpec::Persist;
            i += 1;
        } else if opt.eq_ignore_ascii_case("EX")
            || opt.eq_ignore_ascii_case("PX")
            || opt.eq_ignore_ascii_case("EXAT")
            || opt.eq_ignore_ascii_case("PXAT")
        {
            if i + 1 >= fields_kw_idx {
                return Err(ModelError::InvalidArgument(format!(
                    "HGETEX {opt} missing value"
                )));
            }
            let val = parse_valkey_i64(args[i + 1].as_bytes()).ok_or_else(|| {
                ModelError::InvalidArgument(format!("HGETEX {opt} invalid integer"))
            })?;
            let new_opt = if opt.eq_ignore_ascii_case("EX") {
                if !matches!(option, FieldExpireSpec::None | FieldExpireSpec::Ex(_)) {
                    return Err(ModelError::InvalidArgument(
                        "HGETEX conflicting expire flags".to_owned(),
                    ));
                }
                FieldExpireSpec::Ex(val)
            } else if opt.eq_ignore_ascii_case("PX") {
                if !matches!(option, FieldExpireSpec::None | FieldExpireSpec::Px(_)) {
                    return Err(ModelError::InvalidArgument(
                        "HGETEX conflicting expire flags".to_owned(),
                    ));
                }
                FieldExpireSpec::Px(val)
            } else if opt.eq_ignore_ascii_case("EXAT") {
                if !matches!(option, FieldExpireSpec::None | FieldExpireSpec::Exat(_)) {
                    return Err(ModelError::InvalidArgument(
                        "HGETEX conflicting expire flags".to_owned(),
                    ));
                }
                FieldExpireSpec::Exat(val)
            } else {
                if !matches!(option, FieldExpireSpec::None | FieldExpireSpec::Pxat(_)) {
                    return Err(ModelError::InvalidArgument(
                        "HGETEX conflicting expire flags".to_owned(),
                    ));
                }
                FieldExpireSpec::Pxat(val)
            };
            option = new_opt;
            i += 2;
        } else {
            return Err(ModelError::InvalidArgument(format!(
                "HGETEX unsupported option `{opt}`"
            )));
        }
    }

    let num_fields = parse_valkey_i64(args[fields_kw_idx + 1].as_bytes())
        .ok_or_else(|| ModelError::InvalidArgument("HGETEX invalid numfields".to_owned()))?;
    let rest = &args[fields_kw_idx + 2..];
    if num_fields <= 0 || rest.len() as i64 != num_fields {
        return Err(ModelError::InvalidArgument(
            "HGETEX numfields mismatch".to_owned(),
        ));
    }
    let fields = rest.iter().map(ByteStr::as_bytes).collect();
    Ok(ParsedHGetEx { option, fields })
}

#[derive(Clone, Debug)]
struct ParsedHExpire<'a> {
    key: &'a [u8],
    raw_val: i64,
    flags: ExpireFlags,
    fields: Vec<&'a [u8]>,
}

fn parse_hexpire_args<'a>(
    cmd_upper: &str,
    args: &'a [ByteStr],
) -> Result<ParsedHExpire<'a>, ModelError> {
    if args.len() < 5 {
        return Err(ModelError::InvalidArity(cmd_upper.to_owned()));
    }
    let key = args[0].as_bytes();
    let fields_kw_idx = args
        .iter()
        .enumerate()
        .skip(2)
        .take(args.len().saturating_sub(3))
        .find(|(_, a)| a.as_bytes().eq_ignore_ascii_case(b"FIELDS"))
        .map(|(idx, _)| idx)
        .ok_or_else(|| ModelError::InvalidArgument(format!("{cmd_upper} missing FIELDS")))?;

    let flags = ExpireFlags::parse(&args[2..fields_kw_idx])?;
    let num_fields = parse_valkey_i64(args[fields_kw_idx + 1].as_bytes())
        .ok_or_else(|| ModelError::InvalidArgument(format!("{cmd_upper} invalid numfields")))?;
    let rest = &args[fields_kw_idx + 2..];
    if num_fields <= 0 || rest.len() as i64 != num_fields {
        return Err(ModelError::InvalidArgument(format!(
            "{cmd_upper} numfields mismatch"
        )));
    }
    let raw_val = parse_valkey_i64(args[1].as_bytes())
        .ok_or_else(|| ModelError::InvalidArgument(format!("{cmd_upper} invalid integer")))?;
    let fields = rest.iter().map(ByteStr::as_bytes).collect();
    Ok(ParsedHExpire {
        key,
        raw_val,
        flags,
        fields,
    })
}

fn parse_fields_only_args<'a>(
    cmd_upper: &str,
    args: &'a [ByteStr],
) -> Result<(&'a [u8], Vec<&'a [u8]>), ModelError> {
    if args.len() < 4 {
        return Err(ModelError::InvalidArity(cmd_upper.to_owned()));
    }
    if !args[1].as_bytes().eq_ignore_ascii_case(b"FIELDS") {
        return Err(ModelError::InvalidArgument(format!(
            "{cmd_upper} expected FIELDS keyword"
        )));
    }
    let num_fields = parse_valkey_i64(args[2].as_bytes())
        .ok_or_else(|| ModelError::InvalidArgument(format!("{cmd_upper} invalid numfields")))?;
    let rest = &args[3..];
    if num_fields <= 0 || rest.len() as i64 != num_fields {
        return Err(ModelError::InvalidArgument(format!(
            "{cmd_upper} numfields mismatch"
        )));
    }
    Ok((
        args[0].as_bytes(),
        rest.iter().map(ByteStr::as_bytes).collect(),
    ))
}

fn compute_hexpire_when_ms(cmd_upper: &str, raw_val: i64, wall_ms: i64) -> Result<i64, ModelError> {
    match cmd_upper {
        "HEXPIRE" => convert_expire_to_unix_ms(raw_val, wall_ms, true),
        "HPEXPIRE" => convert_expire_to_unix_ms(raw_val, wall_ms, false),
        "HEXPIREAT" => convert_expire_to_unix_ms(raw_val, 0, true),
        "HPEXPIREAT" => convert_expire_to_unix_ms(raw_val, 0, false),
        _ => Err(ModelError::UnknownCommand(cmd_upper.to_owned())),
    }
}

fn compute_hexpire_range_ms(
    cmd_upper: &str,
    raw_val: i64,
    wall_range_ms: (i64, i64),
) -> Result<(i64, i64), ModelError> {
    let lo = compute_hexpire_when_ms(cmd_upper, raw_val, wall_range_ms.0)?;
    let hi = compute_hexpire_when_ms(cmd_upper, raw_val, wall_range_ms.1)?;
    Ok((lo, hi))
}

/// Returns `true` iff `HGETEX` args contain no expiry/persist option before `FIELDS`.
pub fn hgetex_is_pure_read(args: &[ByteStr]) -> bool {
    args.get(1)
        .is_some_and(|a| a.as_bytes().eq_ignore_ascii_case(b"FIELDS"))
}

/// Returns `true` iff `HGETEX` args specify `PERSIST` before `FIELDS`.
pub fn hgetex_has_persist(args: &[ByteStr]) -> bool {
    parse_hgetex_args(args).is_ok_and(|p| matches!(p.option, FieldExpireSpec::Persist))
}

/// Returns `true` iff `HSETEX` args specify an explicit expiry option (`EX`/`PX`/`EXAT`/`PXAT`).
pub fn hsetex_has_expiry(args: &[ByteStr]) -> bool {
    parse_hsetex_args(args).is_ok_and(|p| p.expire.is_explicit_expire())
}

/// Applies a propagated Hash command to `state`, returning touched keys.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_ms: i64,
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
                    // `HSET`/`HMSET` always clear any prior field-level TTL (`t_hash.c:1703`).
                    for pair in args[1..].chunks_exact(2) {
                        map.insert_plain(pair[0].as_bytes().to_vec(), pair[1].as_bytes().to_vec());
                    }
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut map = HashModel::new();
                    for pair in args[1..].chunks_exact(2) {
                        map.insert_plain(pair[0].as_bytes().to_vec(), pair[1].as_bytes().to_vec());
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
                    map.fields_mut()
                        .entry(field)
                        .or_insert_with(|| HashFieldEntry::plain(val));
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut map = HashModel::new();
                    map.insert_plain(field, val);
                    state.set_value(db, key.to_vec(), KvValue::Hash(map), None);
                }
            }
            Ok(vec![key.to_vec()])
        }
        "HSETEX" => {
            let parsed = parse_hsetex_args(args)?;
            let key = parsed.key;
            let when_ms = parsed.expire.compute_ms(wall_ms)?;
            let keep_ttl = matches!(parsed.expire, FieldExpireSpec::KeepTtl);

            // Enforce optional NX/XX/FNX/FXX if ever replayed directly (Valkey strips them on
            // propagation, `t_hash.c:1879-1884`, so this is a no-op on live traces).
            let existing_is_some = state.get(db, key).is_some();
            if (parsed.nx && existing_is_some) || (parsed.xx && !existing_is_some) {
                return Ok(vec![key.to_vec()]);
            }
            if parsed.fnx || parsed.fxx {
                match state.get(db, key) {
                    None => {
                        if parsed.fxx {
                            return Ok(vec![key.to_vec()]);
                        }
                    }
                    Some(KvEntry {
                        value: KvValue::Hash(map),
                        ..
                    }) => {
                        for &(f, _) in &parsed.pairs {
                            let exists = map.contains_key(f);
                            if (parsed.fnx && exists) || (parsed.fxx && !exists) {
                                return Ok(vec![key.to_vec()]);
                            }
                        }
                    }
                    Some(_) => return Err(ModelError::WrongType),
                }
            }

            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::Hash(map),
                    ..
                }) => {
                    for (f, v) in parsed.pairs {
                        let exp = if keep_ttl {
                            map.get(f).and_then(|fe| fe.expire_at_ms)
                        } else {
                            when_ms
                        };
                        map.insert(f.to_vec(), HashFieldEntry::with_expiry(v.to_vec(), exp));
                    }
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut map = HashModel::new();
                    for (f, v) in parsed.pairs {
                        let exp = if keep_ttl { None } else { when_ms };
                        map.insert(f.to_vec(), HashFieldEntry::with_expiry(v.to_vec(), exp));
                    }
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
        "HGETDEL" => {
            let (key, fields) = parse_fields_only_args("HGETDEL", args)?;
            let should_delete = match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                None => false,
                Some(KvEntry {
                    value: KvValue::Hash(map),
                    ..
                }) => {
                    for field in fields {
                        map.remove(field);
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
        "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" => {
            let parsed = parse_hexpire_args(cmd_upper, args)?;
            let when_ms = compute_hexpire_when_ms(cmd_upper, parsed.raw_val, wall_ms)?;
            match state.db_mut(db).and_then(|t| t.get_mut(parsed.key)) {
                None => {}
                Some(KvEntry {
                    value: KvValue::Hash(map),
                    ..
                }) => {
                    for field in parsed.fields {
                        if let Some(fe) = map.get_mut(field) {
                            if parsed.flags.allows_update(fe.expire_at_ms, when_ms) {
                                fe.expire_at_ms = Some(when_ms);
                            }
                        }
                    }
                }
                Some(_) => return Err(ModelError::WrongType),
            }
            Ok(vec![parsed.key.to_vec()])
        }
        "HPERSIST" => {
            let (key, fields) = parse_fields_only_args("HPERSIST", args)?;
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                None => {}
                Some(KvEntry {
                    value: KvValue::Hash(map),
                    ..
                }) => {
                    for field in fields {
                        if let Some(fe) = map.get_mut(field) {
                            fe.expire_at_ms = None;
                        }
                    }
                }
                Some(_) => return Err(ModelError::WrongType),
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
                    // `HINCRBY` preserves the existing field's TTL (`t_hash.c:1242,1263`).
                    let (cur, prev_exp) = match map.get(field) {
                        None => (0i64, None),
                        Some(fe) => {
                            let v = parse_valkey_i64(&fe.value).ok_or_else(|| {
                                ModelError::InvalidArgument("hash value is not an integer".into())
                            })?;
                            (v, fe.expire_at_ms)
                        }
                    };
                    let next = cur.checked_add(delta).ok_or_else(|| {
                        ModelError::InvalidArgument("HINCRBY would overflow".into())
                    })?;
                    map.insert(
                        field.to_vec(),
                        HashFieldEntry::with_expiry(next.to_string().into_bytes(), prev_exp),
                    );
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut map = HashModel::new();
                    map.insert_plain(field.to_vec(), delta.to_string().into_bytes());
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
                    // `HINCRBYFLOAT` preserves the existing field's TTL (`t_hash.c:1323,1347`).
                    let (cur, prev_exp) = match map.get(field) {
                        None => (0.0f64, None),
                        Some(fe) => {
                            let v = OrderedF64::parse_valkey(&fe.value)
                                .filter(|x| x.get().is_finite())
                                .ok_or_else(|| {
                                    ModelError::InvalidArgument("hash value is not a float".into())
                                })?
                                .get();
                            (v, fe.expire_at_ms)
                        }
                    };
                    let next = cur + delta.get();
                    if !next.is_finite() {
                        return Err(ModelError::InvalidArgument(
                            "HINCRBYFLOAT produced NaN or Inf".into(),
                        ));
                    }
                    map.insert(
                        field.to_vec(),
                        HashFieldEntry::with_expiry(format_valkey_f64(next), prev_exp),
                    );
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut map = HashModel::new();
                    map.insert_plain(field.to_vec(), format_valkey_f64(delta.get()));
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
            KvValue::Hash(map) => match map.get(field) {
                None => ReplyMatch::Match,
                Some(fe) if field_is_plausibly_expired_read(fe, wall_range_ms) => ReplyMatch::Match,
                Some(_) => ReplyMatch::Mismatch(format!(
                    "{cmd}: got Nil, but field is definitely alive on alive hash"
                )),
            },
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
            Some(fe) if !field_is_plausibly_alive(fe, wall_range_ms) => {
                ReplyMatch::Mismatch(format!(
                    "{cmd}: got Bulk for expired hash field (exp={:?}, wall={wall_range_ms:?})",
                    fe.expire_at_ms
                ))
            }
            Some(fe) if fe.value.as_slice() == bulk.as_bytes() => ReplyMatch::Match,
            Some(fe) => ReplyMatch::Mismatch(format!(
                "{cmd}: field value mismatch (got {:?}, expected {:?})",
                bulk,
                ByteStr::new(fe.value.clone())
            )),
            None => ReplyMatch::Mismatch(format!("{cmd}: got Bulk for missing hash field")),
        },
        other => ReplyMatch::Mismatch(format!(
            "{cmd}: got Bulk for non-hash type {}",
            other.type_name()
        )),
    }
}

fn check_httl_field(
    cmd_upper: &str,
    entry: Option<&KvEntry>,
    field: &[u8],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Some(r) = reply.as_int() else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int element, got {reply:?}"));
    };

    if r == -2 {
        if is_plausibly_expired(entry, wall_range_ms) {
            return ReplyMatch::Match;
        }
        return match &entry.unwrap().value {
            KvValue::Hash(map) => match map.get(field) {
                None => ReplyMatch::Match,
                Some(fe) if field_is_plausibly_expired_read(fe, wall_range_ms) => ReplyMatch::Match,
                Some(fe) => ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: got -2, but field is definitely alive (exp={:?}, wall={wall_range_ms:?})",
                    fe.expire_at_ms
                )),
            },
            other => ReplyMatch::Mismatch(format!(
                "{cmd_upper}: got -2 for non-hash type {}",
                other.type_name()
            )),
        };
    }

    if r == -1 {
        if !is_plausibly_alive(entry, wall_range_ms) {
            return ReplyMatch::Mismatch(format!("{cmd_upper}: got -1 for absent/expired key"));
        }
        return match &entry.unwrap().value {
            KvValue::Hash(map) => match map.get(field) {
                Some(fe) if fe.expire_at_ms.is_none() => ReplyMatch::Match,
                other => ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: got -1 (no TTL), but field entry is {other:?}"
                )),
            },
            other => {
                ReplyMatch::Mismatch(format!("{cmd_upper}: non-hash type {}", other.type_name()))
            }
        };
    }

    if r < -2 {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid negative reply {r}"));
    }

    if !is_plausibly_alive(entry, wall_range_ms) {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: got {r} >= 0 for absent/expired key"));
    }
    let KvValue::Hash(map) = &entry.unwrap().value else {
        return ReplyMatch::Mismatch(format!(
            "{cmd_upper}: non-hash type {}",
            entry.unwrap().value.type_name()
        ));
    };
    let Some(fe) = map.get(field) else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: got {r} >= 0 for missing field"));
    };
    let Some(exp_ms) = fe.expire_at_ms else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: got {r} >= 0 for persistent field"));
    };

    let (w_lo, w_hi) = wall_range_ms;
    if w_lo > exp_ms {
        return ReplyMatch::Mismatch(format!(
            "{cmd_upper}: got {r} >= 0, but field expired before window (exp_ms={exp_ms}, w_lo={w_lo})"
        ));
    }

    let p_lo = exp_ms.saturating_sub(w_hi).max(0);
    let p_hi = exp_ms.saturating_sub(w_lo).max(0);
    match cmd_upper {
        "HPTTL" => {
            if r >= p_lo && r <= p_hi {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "HPTTL={r} outside valid window [{p_lo}, {p_hi}] (exp_ms={exp_ms}, wall_range={wall_range_ms:?})"
                ))
            }
        }
        "HTTL" => {
            let t_lo = p_lo.saturating_add(500) / 1_000;
            let t_hi = p_hi.saturating_add(500) / 1_000;
            if r >= t_lo && r <= t_hi {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "HTTL={r} outside valid window [{t_lo}, {t_hi}] (exp_ms={exp_ms}, wall_range={wall_range_ms:?})"
                ))
            }
        }
        "HPEXPIRETIME" => {
            let expected = exp_ms.max(0);
            if r == expected {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("HPEXPIRETIME={r} != expected {expected}"))
            }
        }
        "HEXPIRETIME" => {
            let expected = exp_ms.max(0).saturating_add(500) / 1_000;
            if r == expected {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("HEXPIRETIME={r} != expected {expected}"))
            }
        }
        _ => ReplyMatch::Mismatch(format!("unexpected hash TTL command {cmd_upper}")),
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
        "HGETEX" => {
            let Ok(parsed) = parse_hgetex_args(args) else {
                return ReplyMatch::Mismatch("HGETEX: invalid arguments".into());
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("HGETEX: expected Array, got {reply:?}"));
            };
            if elements.len() != parsed.fields.len() {
                return ReplyMatch::Mismatch(format!(
                    "HGETEX: len {} != fields {}",
                    elements.len(),
                    parsed.fields.len()
                ));
            }
            if elements.iter().all(RespValue::is_nil) && is_plausibly_expired(entry, wall_range_ms)
            {
                return ReplyMatch::Match;
            }
            for (i, (field, elem)) in parsed.fields.iter().zip(elements.iter()).enumerate() {
                if let ReplyMatch::Mismatch(m) =
                    check_hget_field("HGETEX", entry, field, elem, wall_range_ms)
                {
                    return ReplyMatch::Mismatch(format!("HGETEX[{i}]: {m}"));
                }
            }
            ReplyMatch::Match
        }
        "HTTL" | "HPTTL" | "HEXPIRETIME" | "HPEXPIRETIME" => {
            let Ok((_, fields)) = parse_fields_only_args(cmd_upper, args) else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid arguments"));
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Array, got {reply:?}"));
            };
            if elements.len() != fields.len() {
                return ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: len {} != fields {}",
                    elements.len(),
                    fields.len()
                ));
            }
            for (i, (field, elem)) in fields.iter().zip(elements.iter()).enumerate() {
                if let ReplyMatch::Mismatch(m) =
                    check_httl_field(cmd_upper, entry, field, elem, wall_range_ms)
                {
                    return ReplyMatch::Mismatch(format!("{cmd_upper}[{i}]: {m}"));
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
                // Valkey's `HLEN` (`t_hash.c:1629`) returns physical `hashTypeLength(o)`, which
                // includes logically-expired fields until the active reaper deletes them.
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
            if got != 0 && got != 1 {
                return ReplyMatch::Mismatch(format!("HEXISTS: expected 0 or 1, got {got}"));
            }
            if got == 0 && is_plausibly_expired(entry, wall_range_ms) {
                return ReplyMatch::Match;
            }
            if !is_plausibly_alive(entry, wall_range_ms) {
                return ReplyMatch::Mismatch(format!("HEXISTS: got {got} for absent/expired key"));
            }
            match &entry.unwrap().value {
                KvValue::Hash(map) => match map.get(args[1].as_bytes()) {
                    None => {
                        if got == 0 {
                            ReplyMatch::Match
                        } else {
                            ReplyMatch::Mismatch("HEXISTS: got 1 for missing field".into())
                        }
                    }
                    Some(fe) => {
                        let ok = if got == 1 {
                            field_is_plausibly_alive(fe, wall_range_ms)
                        } else {
                            field_is_plausibly_expired_read(fe, wall_range_ms)
                        };
                        if ok {
                            ReplyMatch::Match
                        } else {
                            ReplyMatch::Mismatch(format!(
                                "HEXISTS: got {got} incompatible with field expiry {:?}",
                                fe.expire_at_ms
                            ))
                        }
                    }
                },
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
                KvValue::Hash(map) => match map.get(args[1].as_bytes()) {
                    None => {
                        if got == 0 {
                            ReplyMatch::Match
                        } else {
                            ReplyMatch::Mismatch(format!("HSTRLEN: got {got} for missing field"))
                        }
                    }
                    Some(fe) => {
                        if got == 0 && field_is_plausibly_expired_read(fe, wall_range_ms) {
                            return ReplyMatch::Match;
                        }
                        if field_is_plausibly_alive(fe, wall_range_ms)
                            && fe.value.len() as i64 == got
                        {
                            ReplyMatch::Match
                        } else {
                            ReplyMatch::Mismatch(format!(
                                "HSTRLEN: got {got}, expected {} (exp={:?})",
                                fe.value.len(),
                                fe.expire_at_ms
                            ))
                        }
                    }
                },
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
                        match map.get(b.as_bytes()) {
                            Some(fe) if field_is_plausibly_alive(fe, wall_range_ms) => {}
                            _ => {
                                return ReplyMatch::Mismatch(format!(
                                    "HKEYS: returned missing/expired field {b:?}"
                                ));
                            }
                        }
                    }
                    for (f, fe) in map.fields() {
                        if field_is_definitely_alive_read(fe, wall_range_ms) && !got.contains(f) {
                            return ReplyMatch::Mismatch(format!(
                                "HKEYS: missing definitely-alive field {:?}",
                                ByteStr::new(f.clone())
                            ));
                        }
                    }
                    ReplyMatch::Match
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
                    let mut got_counts: BTreeMap<&[u8], usize> = BTreeMap::new();
                    for elem in elements {
                        let Some(b) = elem.as_bulk() else {
                            return ReplyMatch::Mismatch("HVALS: non-bulk element".into());
                        };
                        *got_counts.entry(b.as_bytes()).or_insert(0) += 1;
                    }
                    let mut bounds: BTreeMap<&[u8], (usize, usize)> = BTreeMap::new();
                    for fe in map.fields().values() {
                        let b = bounds.entry(fe.value.as_slice()).or_insert((0, 0));
                        if field_is_definitely_alive_read(fe, wall_range_ms) {
                            b.0 += 1;
                            b.1 += 1;
                        } else if field_is_plausibly_alive(fe, wall_range_ms) {
                            b.1 += 1;
                        }
                    }
                    for (val, &cnt) in &got_counts {
                        let max_allowed = bounds.get(val).map_or(0, |&(_, hi)| hi);
                        if cnt > max_allowed {
                            return ReplyMatch::Mismatch(
                                "HVALS: value multiset exceeds plausibly-alive fields".into(),
                            );
                        }
                    }
                    for (val, &(lo, _)) in &bounds {
                        let cnt = got_counts.get(val).copied().unwrap_or(0);
                        if cnt < lo {
                            return ReplyMatch::Mismatch(
                                "HVALS: missing definitely-alive field value".into(),
                            );
                        }
                    }
                    ReplyMatch::Match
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
                KvValue::Hash(expected) => {
                    for (f, v) in &got_map {
                        match expected.get(f) {
                            Some(fe)
                                if field_is_plausibly_alive(fe, wall_range_ms)
                                    && fe.value == *v => {}
                            _ => {
                                return ReplyMatch::Mismatch(format!(
                                    "HGETALL: unexpected or mismatched field {:?}",
                                    ByteStr::new(f.clone())
                                ));
                            }
                        }
                    }
                    for (f, fe) in expected.fields() {
                        if field_is_definitely_alive_read(fe, wall_range_ms)
                            && !got_map.contains_key(f)
                        {
                            return ReplyMatch::Mismatch(format!(
                                "HGETALL: missing definitely-alive field {:?}",
                                ByteStr::new(f.clone())
                            ));
                        }
                    }
                    ReplyMatch::Match
                }
                other => {
                    ReplyMatch::Mismatch(format!("HGETALL: non-hash type {}", other.type_name()))
                }
            }
        }
        "HRANDFIELD" => check_hrandfield_reply(entry, args, reply, wall_range_ms),
        "HSCAN" => check_hscan_reply(entry, args, reply, wall_range_ms),
        _ => ReplyMatch::Mismatch(format!("unsupported hash read command {cmd_upper}")),
    }
}

fn check_hrandfield_reply(
    entry: Option<&KvEntry>,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    if args.is_empty() || args.len() > 3 {
        return ReplyMatch::Mismatch("HRANDFIELD: invalid arity".into());
    }
    if args.len() == 1 {
        if reply.is_nil() {
            return if is_plausibly_expired(entry, wall_range_ms) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch("HRANDFIELD: got Nil for definitely-alive hash".into())
            };
        }
        let Some(f) = reply.as_bulk() else {
            return ReplyMatch::Mismatch(format!(
                "HRANDFIELD: expected Bulk or Nil, got {reply:?}"
            ));
        };
        if !is_plausibly_alive(entry, wall_range_ms) {
            return ReplyMatch::Mismatch("HRANDFIELD: got Bulk for absent/expired key".into());
        }
        return match &entry.unwrap().value {
            KvValue::Hash(map) => match map.get(f.as_bytes()) {
                Some(fe) if field_is_plausibly_alive(fe, wall_range_ms) => ReplyMatch::Match,
                _ => {
                    ReplyMatch::Mismatch(format!("HRANDFIELD: returned absent/expired field {f:?}"))
                }
            },
            other => {
                ReplyMatch::Mismatch(format!("HRANDFIELD: non-hash type {}", other.type_name()))
            }
        };
    }

    let Some(raw_count) = parse_valkey_i64(args[1].as_bytes()) else {
        return ReplyMatch::Mismatch("HRANDFIELD: invalid count".into());
    };
    let with_values = if let Some(opt) = args.get(2) {
        if opt.as_bytes().eq_ignore_ascii_case(b"WITHVALUES") {
            true
        } else {
            return ReplyMatch::Mismatch("HRANDFIELD: invalid third arg".into());
        }
    } else {
        false
    };
    let RespValue::Array { elements } = reply else {
        return ReplyMatch::Mismatch(format!("HRANDFIELD: expected Array, got {reply:?}"));
    };
    if raw_count == 0 {
        return if elements.is_empty() {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch("HRANDFIELD: expected empty array for count=0".into())
        };
    }

    let mut pairs: Vec<(&[u8], Option<&[u8]>)> = Vec::new();
    if with_values {
        if elements
            .first()
            .is_some_and(|e| matches!(e, RespValue::Array { .. }))
        {
            // RESP3 nested `[[f, v], ...]`.
            for elem in elements {
                let RespValue::Array { elements: pair } = elem else {
                    return ReplyMatch::Mismatch(
                        "HRANDFIELD: expected 2-element pair array".into(),
                    );
                };
                if pair.len() != 2 {
                    return ReplyMatch::Mismatch("HRANDFIELD: malformed pair array".into());
                }
                let (Some(f), Some(v)) = (pair[0].as_bulk(), pair[1].as_bulk()) else {
                    return ReplyMatch::Mismatch("HRANDFIELD: non-bulk pair element".into());
                };
                pairs.push((f.as_bytes(), Some(v.as_bytes())));
            }
        } else {
            // RESP2 flat `[f1, v1, ...]`.
            if !elements.len().is_multiple_of(2) {
                return ReplyMatch::Mismatch("HRANDFIELD: odd array length with WITHVALUES".into());
            }
            for chunk in elements.chunks_exact(2) {
                let (Some(f), Some(v)) = (chunk[0].as_bulk(), chunk[1].as_bulk()) else {
                    return ReplyMatch::Mismatch("HRANDFIELD: non-bulk pair element".into());
                };
                pairs.push((f.as_bytes(), Some(v.as_bytes())));
            }
        }
    } else {
        for elem in elements {
            let Some(f) = elem.as_bulk() else {
                return ReplyMatch::Mismatch("HRANDFIELD: non-bulk field element".into());
            };
            pairs.push((f.as_bytes(), None));
        }
    }

    if pairs.is_empty() {
        return if is_plausibly_expired(entry, wall_range_ms) {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch("HRANDFIELD: empty reply for definitely-alive hash".into())
        };
    }

    if !is_plausibly_alive(entry, wall_range_ms) {
        return ReplyMatch::Mismatch("HRANDFIELD: non-empty reply for absent/expired key".into());
    }
    let KvValue::Hash(map) = &entry.unwrap().value else {
        return ReplyMatch::Mismatch(format!(
            "HRANDFIELD: non-hash type {}",
            entry.unwrap().value.type_name()
        ));
    };

    let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
    for &(f, opt_v) in &pairs {
        if raw_count > 0 && !seen.insert(f) {
            return ReplyMatch::Mismatch("HRANDFIELD: duplicate field for positive count".into());
        }
        match map.get(f) {
            Some(fe) if field_is_plausibly_alive(fe, wall_range_ms) => {
                if let Some(v) = opt_v {
                    if fe.value.as_slice() != v {
                        return ReplyMatch::Mismatch("HRANDFIELD: field value mismatch".into());
                    }
                }
            }
            _ => {
                return ReplyMatch::Mismatch("HRANDFIELD: returned absent/expired field".into());
            }
        }
    }

    let min_live = map
        .fields()
        .values()
        .filter(|fe| field_is_definitely_alive_read(fe, wall_range_ms))
        .count();
    let max_live = map
        .fields()
        .values()
        .filter(|fe| field_is_plausibly_alive(fe, wall_range_ms))
        .count();

    if raw_count > 0 {
        let want = raw_count as usize;
        let max_expected = want.min(max_live);
        let min_expected = if entry
            .unwrap()
            .expire_at_ms
            .is_none_or(|exp| wall_range_ms.1 <= exp)
        {
            want.min(min_live)
        } else {
            0
        };
        if pairs.len() < min_expected || pairs.len() > max_expected {
            return ReplyMatch::Mismatch(format!(
                "HRANDFIELD: returned {} fields, expected in [{min_expected}, {max_expected}]",
                pairs.len()
            ));
        }
    } else {
        let want = raw_count.unsigned_abs() as usize;
        if pairs.len() != want {
            return ReplyMatch::Mismatch(format!(
                "HRANDFIELD: returned {} fields for negative count {raw_count}",
                pairs.len()
            ));
        }
    }
    ReplyMatch::Match
}

fn check_hscan_reply(
    entry: Option<&KvEntry>,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    if args.len() < 2 || !is_valid_scan_cursor(args[1].as_bytes()) {
        return ReplyMatch::Mismatch("HSCAN: invalid arity or cursor".into());
    }
    let RespValue::Array { elements } = reply else {
        return ReplyMatch::Mismatch(format!("HSCAN: expected 2-element Array, got {reply:?}"));
    };
    if elements.len() != 2 {
        return ReplyMatch::Mismatch("HSCAN: malformed cursor/items pair".into());
    }
    let Some(next_cursor) = elements[0].as_bulk() else {
        return ReplyMatch::Mismatch("HSCAN: cursor is not Bulk".into());
    };
    if !is_valid_scan_cursor(next_cursor.as_bytes()) {
        return ReplyMatch::Mismatch(format!("HSCAN: invalid next_cursor {:?}", next_cursor));
    }
    let RespValue::Array { elements: items } = &elements[1] else {
        return ReplyMatch::Mismatch("HSCAN: items payload is not Array".into());
    };

    let mut match_pat: Option<&[u8]> = None;
    let mut no_values = false;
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
            } else if tok.eq_ignore_ascii_case("NOVALUES") {
                no_values = true;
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
                    "HSCAN: non-zero next_cursor {:?} for absent/expired key",
                    next_cursor
                ))
            };
        }
        return if is_plausibly_expired(entry, wall_range_ms)
            || entry.is_some_and(|e| matches!(e.value, KvValue::Hash(_)))
        {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch("HSCAN: empty reply for non-hash key".into())
        };
    }

    if !is_plausibly_alive(entry, wall_range_ms) {
        return ReplyMatch::Mismatch("HSCAN: non-empty reply for absent/expired key".into());
    }
    let KvValue::Hash(map) = &entry.unwrap().value else {
        return ReplyMatch::Mismatch(format!(
            "HSCAN: non-hash type {}",
            entry.unwrap().value.type_name()
        ));
    };

    if no_values {
        for elem in items {
            let Some(f) = elem.as_bulk() else {
                return ReplyMatch::Mismatch("HSCAN: non-bulk field".into());
            };
            if let Some(pat) = match_pat {
                if !glob_match(pat, f.as_bytes()) {
                    return ReplyMatch::Mismatch(
                        "HSCAN: field does not match MATCH pattern".into(),
                    );
                }
            }
            match map.get(f.as_bytes()) {
                Some(fe) if field_is_plausibly_alive(fe, wall_range_ms) => {}
                _ => {
                    return ReplyMatch::Mismatch("HSCAN: returned absent/expired field".into());
                }
            }
        }
    } else {
        if !items.len().is_multiple_of(2) {
            return ReplyMatch::Mismatch("HSCAN: odd items length".into());
        }
        for pair in items.chunks_exact(2) {
            let (Some(f), Some(v)) = (pair[0].as_bulk(), pair[1].as_bulk()) else {
                return ReplyMatch::Mismatch("HSCAN: non-bulk field/value".into());
            };
            if let Some(pat) = match_pat {
                if !glob_match(pat, f.as_bytes()) {
                    return ReplyMatch::Mismatch(
                        "HSCAN: field does not match MATCH pattern".into(),
                    );
                }
            }
            match map.get(f.as_bytes()) {
                Some(fe)
                    if field_is_plausibly_alive(fe, wall_range_ms)
                        && fe.value.as_slice() == v.as_bytes() => {}
                _ => {
                    return ReplyMatch::Mismatch(
                        "HSCAN: returned absent/expired/mismatched field".into(),
                    );
                }
            }
        }
    }
    ReplyMatch::Match
}

#[derive(Clone, Copy, Debug)]
enum LocalFieldState {
    Deleted,
    /// Updated to the command's single `when` timestamp during this `HEXPIRE*` call.
    UpdatedToCommandWhen,
}

fn check_hexpire_array_reply(
    cmd_upper: &str,
    entry: Option<&KvEntry>,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
    expect_mutated: bool,
) -> ReplyMatch {
    let Ok(parsed) = parse_hexpire_args(cmd_upper, args) else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid arguments"));
    };
    let Ok((when_lo, when_hi)) = compute_hexpire_range_ms(cmd_upper, parsed.raw_val, wall_range_ms)
    else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid expire time"));
    };
    let RespValue::Array { elements } = reply else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Array, got {reply:?}"));
    };
    if elements.len() != parsed.fields.len() {
        return ReplyMatch::Mismatch(format!(
            "{cmd_upper}: reply len {} != fields {}",
            elements.len(),
            parsed.fields.len()
        ));
    }

    let prev_map = match entry {
        Some(KvEntry {
            value: KvValue::Hash(m),
            ..
        }) => Some(m),
        _ => None,
    };
    let key_plausibly_alive = is_plausibly_alive(entry, wall_range_ms) && prev_map.is_some();
    let key_plausibly_expired = is_plausibly_expired(entry, wall_range_ms);

    let mut local: BTreeMap<&[u8], LocalFieldState> = BTreeMap::new();
    let mut any_mutated = false;

    for (idx, (&field, elem)) in parsed.fields.iter().zip(elements.iter()).enumerate() {
        let Some(code) = elem.as_int() else {
            return ReplyMatch::Mismatch(format!("{cmd_upper}[{idx}]: expected Int, got {elem:?}"));
        };
        if !matches!(code, -2 | 0 | 1 | 2) {
            return ReplyMatch::Mismatch(format!("{cmd_upper}[{idx}]: invalid status code {code}"));
        }

        match code {
            -2 => {
                if key_plausibly_expired {
                    continue;
                }
                let missing_or_expired = match local.get(field) {
                    Some(LocalFieldState::Deleted) => true,
                    Some(LocalFieldState::UpdatedToCommandWhen) => false,
                    None => match prev_map.and_then(|m| m.get(field)) {
                        None => true,
                        Some(fe) => field_is_plausibly_expired_read(fe, wall_range_ms),
                    },
                };
                if !missing_or_expired {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}[{idx}]: got -2 for definitely-alive field"
                    ));
                }
            }
            0 => {
                if !key_plausibly_alive {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}[{idx}]: got 0 for absent/expired key"
                    ));
                }
                let cond_can_fail = match local.get(field) {
                    Some(LocalFieldState::Deleted) => false,
                    Some(LocalFieldState::UpdatedToCommandWhen) => {
                        parsed.flags.nx || parsed.flags.gt || parsed.flags.lt
                    }
                    None => match prev_map.and_then(|m| m.get(field)) {
                        Some(fe) if field_is_plausibly_alive(fe, wall_range_ms) => {
                            !parsed.flags.allows_update(fe.expire_at_ms, when_lo)
                                || !parsed.flags.allows_update(fe.expire_at_ms, when_hi)
                        }
                        _ => false,
                    },
                };
                if !cond_can_fail {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}[{idx}]: got 0 (condition failed) when flags {:?} would succeed",
                        parsed.flags
                    ));
                }
            }
            1 => {
                any_mutated = true;
                if !key_plausibly_alive {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}[{idx}]: got 1 for absent/expired key"
                    ));
                }
                if when_hi <= wall_range_ms.0 {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}[{idx}]: got 1, but when_hi={when_hi} <= w_lo={} (must expire ASAP -> 2)",
                        wall_range_ms.0
                    ));
                }
                let cond_can_pass = match local.get(field) {
                    Some(LocalFieldState::Deleted) => false,
                    Some(LocalFieldState::UpdatedToCommandWhen) => {
                        !(parsed.flags.nx || parsed.flags.gt || parsed.flags.lt)
                    }
                    None => match prev_map.and_then(|m| m.get(field)) {
                        Some(fe) if field_is_plausibly_alive(fe, wall_range_ms) => {
                            parsed.flags.allows_update(fe.expire_at_ms, when_lo)
                                || parsed.flags.allows_update(fe.expire_at_ms, when_hi)
                        }
                        _ => false,
                    },
                };
                if !cond_can_pass {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}[{idx}]: got 1 when field missing/expired or condition {:?} failed",
                        parsed.flags
                    ));
                }
                local.insert(field, LocalFieldState::UpdatedToCommandWhen);
            }
            2 => {
                any_mutated = true;
                if !key_plausibly_alive {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}[{idx}]: got 2 for absent/expired key"
                    ));
                }
                if when_lo > wall_range_ms.1 {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}[{idx}]: got 2 (immediate expire), but when_lo={when_lo} > w_hi={}",
                        wall_range_ms.1
                    ));
                }
                let cond_can_pass = match local.get(field) {
                    Some(LocalFieldState::Deleted) => false,
                    Some(LocalFieldState::UpdatedToCommandWhen) => {
                        !(parsed.flags.nx || parsed.flags.gt || parsed.flags.lt)
                    }
                    None => match prev_map.and_then(|m| m.get(field)) {
                        Some(fe) if field_is_plausibly_alive(fe, wall_range_ms) => {
                            parsed.flags.allows_update(fe.expire_at_ms, when_lo)
                                || parsed.flags.allows_update(fe.expire_at_ms, when_hi)
                        }
                        _ => false,
                    },
                };
                if !cond_can_pass {
                    return ReplyMatch::Mismatch(format!(
                        "{cmd_upper}[{idx}]: got 2 when field missing/expired or condition {:?} failed",
                        parsed.flags
                    ));
                }
                local.insert(field, LocalFieldState::Deleted);
            }
            _ => unreachable!(),
        }
    }

    if expect_mutated && !any_mutated {
        return ReplyMatch::Mismatch(format!(
            "{cmd_upper}: mutated EU had no 1 or 2 status in reply {reply:?}"
        ));
    }
    if !expect_mutated && any_mutated {
        return ReplyMatch::Mismatch(format!(
            "{cmd_upper}: unpropagated noop had 1 or 2 status in reply {reply:?}"
        ));
    }
    ReplyMatch::Match
}

fn check_hpersist_array_reply(
    entry: Option<&KvEntry>,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
    expect_mutated: bool,
) -> ReplyMatch {
    let Ok((_, fields)) = parse_fields_only_args("HPERSIST", args) else {
        return ReplyMatch::Mismatch("HPERSIST: invalid arguments".into());
    };
    let RespValue::Array { elements } = reply else {
        return ReplyMatch::Mismatch(format!("HPERSIST: expected Array, got {reply:?}"));
    };
    if elements.len() != fields.len() {
        return ReplyMatch::Mismatch(format!(
            "HPERSIST: reply len {} != fields {}",
            elements.len(),
            fields.len()
        ));
    }

    let prev_map = match entry {
        Some(KvEntry {
            value: KvValue::Hash(m),
            ..
        }) => Some(m),
        _ => None,
    };
    let key_plausibly_alive = is_plausibly_alive(entry, wall_range_ms) && prev_map.is_some();
    let key_plausibly_expired = is_plausibly_expired(entry, wall_range_ms);

    let mut persisted: BTreeSet<&[u8]> = BTreeSet::new();
    let mut any_mutated = false;

    for (idx, (&field, elem)) in fields.iter().zip(elements.iter()).enumerate() {
        let Some(code) = elem.as_int() else {
            return ReplyMatch::Mismatch(format!("HPERSIST[{idx}]: expected Int, got {elem:?}"));
        };
        match code {
            -2 => {
                if key_plausibly_expired {
                    continue;
                }
                let missing_or_expired = !persisted.contains(field)
                    && match prev_map.and_then(|m| m.get(field)) {
                        None => true,
                        Some(fe) => field_is_plausibly_expired_read(fe, wall_range_ms),
                    };
                if !missing_or_expired {
                    return ReplyMatch::Mismatch(format!(
                        "HPERSIST[{idx}]: got -2 for definitely-alive field"
                    ));
                }
            }
            -1 => {
                if !key_plausibly_alive {
                    return ReplyMatch::Mismatch(format!(
                        "HPERSIST[{idx}]: got -1 for absent/expired key"
                    ));
                }
                let already_persistent = persisted.contains(field)
                    || prev_map.and_then(|m| m.get(field)).is_some_and(|fe| {
                        field_is_plausibly_alive(fe, wall_range_ms) && fe.expire_at_ms.is_none()
                    });
                if !already_persistent {
                    return ReplyMatch::Mismatch(format!(
                        "HPERSIST[{idx}]: got -1 when field is missing or has TTL"
                    ));
                }
            }
            1 => {
                any_mutated = true;
                if !key_plausibly_alive {
                    return ReplyMatch::Mismatch(format!(
                        "HPERSIST[{idx}]: got 1 for absent/expired key"
                    ));
                }
                let had_ttl = !persisted.contains(field)
                    && prev_map.and_then(|m| m.get(field)).is_some_and(|fe| {
                        field_is_plausibly_alive(fe, wall_range_ms) && fe.expire_at_ms.is_some()
                    });
                if !had_ttl {
                    return ReplyMatch::Mismatch(format!(
                        "HPERSIST[{idx}]: got 1 when field is absent/expired or had no TTL"
                    ));
                }
                persisted.insert(field);
            }
            _ => {
                return ReplyMatch::Mismatch(format!(
                    "HPERSIST[{idx}]: invalid status code {code}"
                ));
            }
        }
    }

    if expect_mutated && !any_mutated {
        return ReplyMatch::Mismatch(format!(
            "HPERSIST: mutated EU had no 1 status in reply {reply:?}"
        ));
    }
    if !expect_mutated && any_mutated {
        return ReplyMatch::Mismatch(format!(
            "HPERSIST: unpropagated noop had 1 status in reply {reply:?}"
        ));
    }
    ReplyMatch::Match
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
            let added_if_expired = distinct_fields.len() as i64;
            if is_plausibly_expired(prev_entry, wall_range_ms) && got == added_if_expired {
                return ReplyMatch::Match;
            }
            if is_plausibly_alive(prev_entry, wall_range_ms) {
                let mut min_added = 0i64;
                let mut max_added = 0i64;
                for &f in &distinct_fields {
                    match prev_map.and_then(|m| m.get(f)) {
                        None => {
                            min_added += 1;
                            max_added += 1;
                        }
                        Some(fe) => {
                            // `hashTypeSet` (`t_hash.c:519,599`) uses `checkAlreadyExpired`
                            // (`exp <= now`) to decide whether an overwritten field counts as new.
                            if field_is_definitely_expired_write(fe, wall_range_ms) {
                                min_added += 1;
                                max_added += 1;
                            } else if field_is_plausibly_expired_write(fe, wall_range_ms) {
                                max_added += 1;
                            }
                        }
                    }
                }
                if got >= min_added && got <= max_added {
                    return ReplyMatch::Match;
                }
                return ReplyMatch::Mismatch(format!(
                    "HSET: got added={got}, expected in [{min_added}, {max_added}]"
                ));
            }
            ReplyMatch::Mismatch(format!(
                "HSET: got added={got}, expected {added_if_expired}"
            ))
        }
        "HMSET" => {
            if resp_is_ok(reply) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("HMSET: expected +OK, got {reply:?}"))
            }
        }
        "HSETNX" | "HSETEX" => {
            if reply.as_int() == Some(1) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("{cmd_upper}: expected Int(1), got {reply:?}"))
            }
        }
        "HDEL" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("HDEL: expected Int, got {reply:?}"));
            };
            let distinct_fields: BTreeSet<&[u8]> =
                args[1..].iter().map(ByteStr::as_bytes).collect();
            let mut min_del = 0i64;
            let mut max_del = 0i64;
            if let Some(m) = prev_map {
                for &f in &distinct_fields {
                    if let Some(fe) = m.get(f) {
                        if field_is_definitely_alive_read(fe, wall_range_ms) {
                            min_del += 1;
                            max_del += 1;
                        } else if field_is_plausibly_alive(fe, wall_range_ms) {
                            max_del += 1;
                        }
                    }
                }
            }
            if got >= min_del && got <= max_del {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "HDEL: got {got}, expected in [{min_del}, {max_del}]"
                ))
            }
        }
        "HGETDEL" => {
            let Ok((_, fields)) = parse_fields_only_args("HGETDEL", args) else {
                return ReplyMatch::Mismatch("HGETDEL: invalid arguments".into());
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("HGETDEL: expected Array, got {reply:?}"));
            };
            if elements.len() != fields.len() {
                return ReplyMatch::Mismatch(format!(
                    "HGETDEL: len {} != fields {}",
                    elements.len(),
                    fields.len()
                ));
            }
            let mut deleted_in_cmd: BTreeSet<&[u8]> = BTreeSet::new();
            for (i, (&field, elem)) in fields.iter().zip(elements.iter()).enumerate() {
                if deleted_in_cmd.contains(field) {
                    if !elem.is_nil() {
                        return ReplyMatch::Mismatch(format!(
                            "HGETDEL[{i}]: duplicate field should be Nil after earlier deletion"
                        ));
                    }
                    continue;
                }
                if let ReplyMatch::Mismatch(m) =
                    check_hget_field("HGETDEL", prev_entry, field, elem, wall_range_ms)
                {
                    return ReplyMatch::Mismatch(format!("HGETDEL[{i}]: {m}"));
                }
                deleted_in_cmd.insert(field);
            }
            ReplyMatch::Match
        }
        "HGETEX" => {
            let Ok(parsed) = parse_hgetex_args(args) else {
                return ReplyMatch::Mismatch("HGETEX: invalid arguments".into());
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("HGETEX: expected Array, got {reply:?}"));
            };
            if elements.len() != parsed.fields.len() {
                return ReplyMatch::Mismatch(format!(
                    "HGETEX: len {} != fields {}",
                    elements.len(),
                    parsed.fields.len()
                ));
            }
            let (may_expire_asap, must_expire_asap) =
                match parsed.option.compute_range_ms(wall_range_ms) {
                    Ok(Some((w_lo, w_hi))) => (w_lo <= wall_range_ms.1, w_hi <= wall_range_ms.0),
                    _ => (false, false),
                };
            let mut deleted_in_cmd: BTreeSet<&[u8]> = BTreeSet::new();
            for (i, (&field, elem)) in parsed.fields.iter().zip(elements.iter()).enumerate() {
                if deleted_in_cmd.contains(field) {
                    if must_expire_asap {
                        if !elem.is_nil() {
                            return ReplyMatch::Mismatch(format!(
                                "HGETEX[{i}]: duplicate field should be Nil after immediate expiry"
                            ));
                        }
                        continue;
                    }
                    if may_expire_asap && elem.is_nil() {
                        continue;
                    }
                }
                if let ReplyMatch::Mismatch(m) =
                    check_hget_field("HGETEX", prev_entry, field, elem, wall_range_ms)
                {
                    return ReplyMatch::Mismatch(format!("HGETEX[{i}]: {m}"));
                }
                if may_expire_asap {
                    deleted_in_cmd.insert(field);
                }
            }
            ReplyMatch::Match
        }
        "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" => {
            check_hexpire_array_reply(cmd_upper, prev_entry, args, reply, wall_range_ms, true)
        }
        "HPERSIST" => check_hpersist_array_reply(prev_entry, args, reply, wall_range_ms, true),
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
                }) if m.get(field).and_then(|fe| parse_valkey_i64(&fe.value)) == Some(got) => {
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
                }) => match m
                    .get(field)
                    .and_then(|fe| OrderedF64::parse_valkey(&fe.value))
                {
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
                    KvValue::Hash(ref m)
                        if m.get(args[1].as_bytes())
                            .is_some_and(|fe| field_is_plausibly_alive(fe, wall_range_ms))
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
                }) if args[1..].iter().all(|f| {
                    m.get(f.as_bytes())
                        .is_none_or(|fe| field_is_plausibly_expired_read(fe, wall_range_ms))
                })
            )
        }
        "HSET" => {
            // HSET updating an existing persistent field to its identical value can return 0.
            if args.len() < 3 || !(args.len() - 1).is_multiple_of(2) || reply.as_int() != Some(0) {
                return false;
            }
            is_plausibly_alive(entry, wall_range_ms)
                && matches!(
                    entry.unwrap().value,
                    KvValue::Hash(ref m)
                        if args[1..].chunks_exact(2).all(|p| {
                            m.get(p[0].as_bytes()).is_some_and(|fe| {
                                field_is_plausibly_alive(fe, wall_range_ms)
                                    && fe.value.as_slice() == p[1].as_bytes()
                            })
                        })
                )
        }
        "HSETEX" => {
            let Ok(parsed) = parse_hsetex_args(args) else {
                return false;
            };
            let prev_map = match entry {
                Some(KvEntry {
                    value: KvValue::Hash(m),
                    ..
                }) => Some(m),
                _ => None,
            };
            match reply.as_int() {
                Some(0) => {
                    if parsed.nx && is_plausibly_alive(entry, wall_range_ms) {
                        return true;
                    }
                    if parsed.xx && is_plausibly_expired(entry, wall_range_ms) {
                        return true;
                    }
                    if parsed.fnx && is_plausibly_alive(entry, wall_range_ms) {
                        if let Some(m) = prev_map {
                            if parsed.pairs.iter().any(|&(f, _)| {
                                m.get(f)
                                    .is_some_and(|fe| field_is_plausibly_alive(fe, wall_range_ms))
                            }) {
                                return true;
                            }
                        }
                    }
                    if parsed.fxx {
                        if is_plausibly_expired(entry, wall_range_ms) {
                            return true;
                        }
                        if let Some(m) = prev_map {
                            if parsed.pairs.iter().any(|&(f, _)| {
                                m.get(f).is_none_or(|fe| {
                                    field_is_plausibly_expired_read(fe, wall_range_ms)
                                })
                            }) {
                                return true;
                            }
                        }
                    }
                    false
                }
                // Valkey (`t_hash.c:1907-2003`) returns `Int(1)` with zero propagation when
                // `HSETEX` has an already-expired TTL (`when <= now`) and none of the target
                // fields existed physically in the hash (so `changes == 0`).
                Some(1) => {
                    let Ok(Some((when_lo, _))) = parsed.expire.compute_range_ms(wall_range_ms)
                    else {
                        return false;
                    };
                    if when_lo > wall_range_ms.1 {
                        return false;
                    }
                    if parsed.nx && !is_plausibly_expired(entry, wall_range_ms) {
                        return false;
                    }
                    if parsed.xx && !is_plausibly_alive(entry, wall_range_ms) {
                        return false;
                    }
                    if parsed.fxx {
                        // FXX requires all fields to exist, so `set_expired` would have deleted >= 1.
                        return false;
                    }
                    if is_plausibly_expired(entry, wall_range_ms) {
                        return true;
                    }
                    prev_map.is_some_and(|m| parsed.pairs.iter().all(|&(f, _)| !m.contains_key(f)))
                }
                _ => false,
            }
        }
        "HGETDEL" => {
            let Ok((_, fields)) = parse_fields_only_args("HGETDEL", args) else {
                return false;
            };
            let RespValue::Array { elements } = reply else {
                return false;
            };
            if elements.len() != fields.len() || !elements.iter().all(RespValue::is_nil) {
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
                }) if fields.iter().all(|&f| {
                    m.get(f)
                        .is_none_or(|fe| field_is_plausibly_expired_read(fe, wall_range_ms))
                })
            )
        }
        "HGETEX" => {
            let Ok(parsed) = parse_hgetex_args(args) else {
                return false;
            };
            if !check_read_reply(state, db, "HGETEX", args, reply, wall_range_ms).is_match() {
                return false;
            }
            if matches!(parsed.option, FieldExpireSpec::None) {
                return true;
            }
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            let Some(KvEntry {
                value: KvValue::Hash(m),
                ..
            }) = entry
            else {
                return false;
            };
            match parsed.option {
                FieldExpireSpec::Persist => parsed.fields.iter().all(|&f| {
                    m.get(f).is_none_or(|fe| {
                        field_is_plausibly_expired_read(fe, wall_range_ms)
                            || fe.expire_at_ms.is_none()
                    })
                }),
                FieldExpireSpec::Ex(_)
                | FieldExpireSpec::Px(_)
                | FieldExpireSpec::Exat(_)
                | FieldExpireSpec::Pxat(_) => parsed.fields.iter().all(|&f| {
                    m.get(f)
                        .is_none_or(|fe| field_is_plausibly_expired_read(fe, wall_range_ms))
                }),
                FieldExpireSpec::None | FieldExpireSpec::KeepTtl => true,
            }
        }
        "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" => {
            check_hexpire_array_reply(cmd_upper, entry, args, reply, wall_range_ms, false)
                .is_match()
        }
        "HPERSIST" => {
            check_hpersist_array_reply(entry, args, reply, wall_range_ms, false).is_match()
        }
        _ => false,
    }
}

/// Checks whether a Hash write command with `ClientOutcome::Unknown` (no observed reply) could
/// legitimately have executed on `state` at `wall_range_ms` with zero propagated mutations
/// (used by `NoLostVisibility` MONITOR corroboration for array-returning commands).
pub fn is_plausible_unknown_noop(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    let Some(key) = args.first().map(ByteStr::as_bytes) else {
        return false;
    };
    let entry = state.get(db, key);
    let hash_map = match entry {
        Some(KvEntry {
            value: KvValue::Hash(m),
            ..
        }) => Some(m),
        _ => None,
    };

    match cmd_upper {
        "HGETDEL" => {
            let Ok((_, fields)) = parse_fields_only_args("HGETDEL", args) else {
                return false;
            };
            is_plausibly_expired(entry, wall_range_ms)
                || hash_map.is_some_and(|m| {
                    fields.iter().all(|&f| {
                        m.get(f)
                            .is_none_or(|fe| field_is_plausibly_expired_read(fe, wall_range_ms))
                    })
                })
        }
        "HGETEX" => {
            let Ok(parsed) = parse_hgetex_args(args) else {
                return false;
            };
            if matches!(parsed.option, FieldExpireSpec::None) {
                return true;
            }
            if is_plausibly_expired(entry, wall_range_ms) {
                return true;
            }
            let Some(m) = hash_map else {
                return false;
            };
            match parsed.option {
                FieldExpireSpec::Persist => parsed.fields.iter().all(|&f| {
                    m.get(f).is_none_or(|fe| {
                        field_is_plausibly_expired_read(fe, wall_range_ms)
                            || fe.expire_at_ms.is_none()
                    })
                }),
                _ => parsed.fields.iter().all(|&f| {
                    m.get(f)
                        .is_none_or(|fe| field_is_plausibly_expired_read(fe, wall_range_ms))
                }),
            }
        }
        "HPERSIST" => {
            let Ok((_, fields)) = parse_fields_only_args("HPERSIST", args) else {
                return false;
            };
            is_plausibly_expired(entry, wall_range_ms)
                || hash_map.is_some_and(|m| {
                    fields.iter().all(|&f| {
                        m.get(f).is_none_or(|fe| {
                            field_is_plausibly_expired_read(fe, wall_range_ms)
                                || fe.expire_at_ms.is_none()
                        })
                    })
                })
        }
        "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" => {
            let Ok(parsed) = parse_hexpire_args(cmd_upper, args) else {
                return false;
            };
            let Ok((when_lo, when_hi)) =
                compute_hexpire_range_ms(cmd_upper, parsed.raw_val, wall_range_ms)
            else {
                return false;
            };
            is_plausibly_expired(entry, wall_range_ms)
                || hash_map.is_some_and(|m| {
                    parsed.fields.iter().all(|&f| {
                        m.get(f).is_none_or(|fe| {
                            field_is_plausibly_expired_read(fe, wall_range_ms)
                                || !parsed.flags.allows_update(fe.expire_at_ms, when_lo)
                                || !parsed.flags.allows_update(fe.expire_at_ms, when_hi)
                        })
                    })
                })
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
                    Some(fe) if !field_is_plausibly_alive(fe, wall_range_ms) => false,
                    Some(fe) => match parse_valkey_i64(&fe.value) {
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
                    Some(fe) if !field_is_plausibly_alive(fe, wall_range_ms) => false,
                    Some(fe) => match OrderedF64::parse_valkey(&fe.value) {
                        None => true,
                        Some(cur) => {
                            !cur.get().is_finite() || !(cur.get() + delta.get()).is_finite()
                        }
                    },
                },
                _ => false,
            }
        }
        "HSETEX" => match parse_hsetex_args(args) {
            Err(_) => true,
            Ok(p) => p.expire.compute_range_ms(wall_range_ms).is_err(),
        },
        "HGETEX" => match parse_hgetex_args(args) {
            Err(_) => true,
            Ok(p) => p.option.compute_range_ms(wall_range_ms).is_err(),
        },
        "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" => {
            match parse_hexpire_args(cmd_upper, args) {
                Err(_) => true,
                Ok(p) => compute_hexpire_range_ms(cmd_upper, p.raw_val, wall_range_ms).is_err(),
            }
        }
        "HPERSIST" | "HGETDEL" | "HTTL" | "HPTTL" | "HEXPIRETIME" | "HPEXPIRETIME" => {
            parse_fields_only_args(cmd_upper, args).is_err()
        }
        "HRANDFIELD" => {
            args.is_empty()
                || args.len() > 3
                || (args.len() >= 2 && parse_valkey_i64(args[1].as_bytes()).is_none())
                || (args.len() == 3 && !args[2].as_bytes().eq_ignore_ascii_case(b"WITHVALUES"))
        }
        "HSCAN" => has_invalid_scan_args(args, true, false, true, false),
        _ => false,
    }
}
