// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Key expiration metadata (`PEXPIREAT`/`PERSIST`) and exact numeric `PTTL`/`TTL`/
//! `PEXPIRETIME`/`EXPIRETIME` window algebra matching `src/expire.c`.

use super::{parse_valkey_i64, DbId, KvEntry, KvState, KvValue, ModelError, ReplyMatch};
use dst_schema::{ByteStr, RespValue};

/// Parsed optional flags on `EXPIRE`/`PEXPIRE`/`EXPIREAT`/`PEXPIREAT`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExpireFlags {
    pub nx: bool,
    pub xx: bool,
    pub gt: bool,
    pub lt: bool,
}

impl ExpireFlags {
    pub fn parse(args: &[ByteStr]) -> Result<Self, ModelError> {
        let mut flags = Self::default();
        for arg in args {
            let Some(s) = arg.as_str() else {
                return Err(ModelError::InvalidArgument(format!(
                    "non-UTF-8 expire option: {arg}"
                )));
            };
            if s.eq_ignore_ascii_case("NX") {
                flags.nx = true;
            } else if s.eq_ignore_ascii_case("XX") {
                flags.xx = true;
            } else if s.eq_ignore_ascii_case("GT") {
                flags.gt = true;
            } else if s.eq_ignore_ascii_case("LT") {
                flags.lt = true;
            } else {
                return Err(ModelError::InvalidArgument(format!(
                    "unsupported expire option: {s}"
                )));
            }
        }
        if (flags.nx && (flags.xx || flags.gt || flags.lt)) || (flags.gt && flags.lt) {
            return Err(ModelError::InvalidArgument(
                "conflicting NX/XX/GT/LT expire options".to_owned(),
            ));
        }
        Ok(flags)
    }

    pub fn allows_update(self, current_expire: Option<i64>, new_expire_ms: i64) -> bool {
        if self.nx && current_expire.is_some() {
            return false;
        }
        if self.xx && current_expire.is_none() {
            return false;
        }
        if self.gt {
            // Valkey treats no-expiry as +infinity, so GT fails when no expiry is set.
            match current_expire {
                None => return false,
                Some(cur) if new_expire_ms <= cur => return false,
                Some(_) => {}
            }
        }
        if self.lt {
            if let Some(cur) = current_expire {
                if new_expire_ms >= cur {
                    return false;
                }
            }
        }
        true
    }
}

/// Returns `true` iff `entry` is a non-empty `KvValue::Hash` whose fields are ALL plausibly
/// expired in `[w_lo_ms, w_hi_ms]` (`now > field_exp` for some `now` in the window).
fn is_hash_all_fields_plausibly_expired(entry: &KvEntry, wall_range_ms: (i64, i64)) -> bool {
    match &entry.value {
        KvValue::Hash(h) => {
            !h.is_empty()
                && h.fields()
                    .values()
                    .all(|fe| fe.expire_at_ms.is_some_and(|exp| wall_range_ms.1 > exp))
        }
        _ => false,
    }
}

/// Returns `true` iff `entry` could be observed as alive at some wall clock instant in
/// `[w_lo_ms, w_hi_ms]` (Valkey expires when `now > exp_ms`).
///
/// Note: in Valkey 9.2, a hash object whose fields have all lazily expired stays physically
/// present in `db->keys` until active expiry (`dbReclaimExpiredFields`) or `rdbLoad` deletes it,
/// so `lookupKeyRead` can still return the hash object (`TYPE -> hash`, `EXISTS -> 1`,
/// `HLEN -> physical_len`, `GET -> -WRONGTYPE`).
pub fn is_plausibly_alive(entry: Option<&KvEntry>, wall_range_ms: (i64, i64)) -> bool {
    let Some(e) = entry else {
        return false;
    };
    e.expire_at_ms.is_none_or(|exp| wall_range_ms.0 <= exp)
}

/// Returns `true` iff `entry` is absent or could be observed as expired at some wall clock
/// instant in `[w_lo_ms, w_hi_ms]` (including a hash whose fields are all plausibly expired).
pub fn is_plausibly_expired(entry: Option<&KvEntry>, wall_range_ms: (i64, i64)) -> bool {
    let Some(e) = entry else {
        return true;
    };
    e.expire_at_ms.is_some_and(|exp| wall_range_ms.1 > exp)
        || is_hash_all_fields_plausibly_expired(e, wall_range_ms)
}

/// Returns `true` iff `entry` is guaranteed alive across the entire `[w_lo_ms, w_hi_ms]` window.
pub fn is_definitely_alive(entry: Option<&KvEntry>, wall_range_ms: (i64, i64)) -> bool {
    entry.is_some_and(|e| {
        e.expire_at_ms.is_none_or(|exp| wall_range_ms.1 <= exp)
            && !is_hash_all_fields_plausibly_expired(e, wall_range_ms)
    })
}

/// Returns `true` iff `entry` is guaranteed absent or expired across the entire window.
pub fn is_definitely_expired(entry: Option<&KvEntry>, wall_range_ms: (i64, i64)) -> bool {
    !is_plausibly_alive(entry, wall_range_ms)
}

/// Exact numeric reply validator for `PTTL`, `TTL`, `PEXPIRETIME`, and `EXPIRETIME`
/// (`src/expire.c:905-947`).
pub fn check_ttl_reply(
    cmd_upper: &str,
    entry: Option<&KvEntry>,
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Some(r) = reply.as_int() else {
        return ReplyMatch::Mismatch(format!(
            "{cmd_upper}: expected integer reply, got {reply:?}"
        ));
    };

    if r == -2 {
        return if is_plausibly_expired(entry, wall_range_ms) {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch(format!(
                "{cmd_upper}: got -2 (absent/expired), but key is definitely alive (expire_at_ms={:?}, wall_range={wall_range_ms:?})",
                entry.and_then(|e| e.expire_at_ms)
            ))
        };
    }

    if r == -1 {
        return if is_plausibly_alive(entry, wall_range_ms)
            && entry.is_some_and(|e| e.expire_at_ms.is_none())
        {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch(format!(
                "{cmd_upper}: got -1 (no TTL), but entry expire_at_ms={:?} (wall_range={wall_range_ms:?})",
                entry.map(|e| e.expire_at_ms)
            ))
        };
    }

    if r < -2 {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: invalid negative reply {r}"));
    }

    let Some(e) = entry else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: got {r} >= 0 for missing key"));
    };
    let Some(exp_ms) = e.expire_at_ms else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: got {r} >= 0 for persistent key"));
    };

    let (w_lo, w_hi) = wall_range_ms;
    if w_lo > exp_ms {
        return ReplyMatch::Mismatch(format!(
            "{cmd_upper}: got {r} >= 0, but key expired before window (exp_ms={exp_ms}, w_lo={w_lo})"
        ));
    }

    // `wall_range_ms` already includes ClockModel's `±1ms` millisecond-truncation slack,
    // so compute exact `[exp_ms - w_hi, exp_ms - w_lo]` without double-counting another `±1ms`.
    let p_lo = exp_ms.saturating_sub(w_hi).max(0);
    let p_hi = exp_ms.saturating_sub(w_lo).max(0);

    match cmd_upper {
        "PTTL" => {
            if r >= p_lo && r <= p_hi {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "PTTL={r} outside valid window [{p_lo}, {p_hi}] (exp_ms={exp_ms}, wall_range={wall_range_ms:?})"
                ))
            }
        }
        "TTL" => {
            let t_lo = p_lo.saturating_add(500) / 1_000;
            let t_hi = p_hi.saturating_add(500) / 1_000;
            if r >= t_lo && r <= t_hi {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "TTL={r} outside valid window [{t_lo}, {t_hi}] (exp_ms={exp_ms}, wall_range={wall_range_ms:?})"
                ))
            }
        }
        "PEXPIRETIME" => {
            let expected = exp_ms.max(0);
            if r == expected {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("PEXPIRETIME={r} != expected {expected}"))
            }
        }
        "EXPIRETIME" => {
            let expected = exp_ms.max(0).saturating_add(500) / 1_000;
            if r == expected {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("EXPIRETIME={r} != expected {expected}"))
            }
        }
        _ => ReplyMatch::Mismatch(format!("unexpected TTL command {cmd_upper}")),
    }
}

/// Applies propagated `EXPIRE`, `PEXPIRE`, `EXPIREAT`, `PEXPIREAT`, or `PERSIST`.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_ms: i64,
) -> Result<Vec<Vec<u8>>, ModelError> {
    match cmd_upper {
        "PERSIST" => {
            if args.len() != 1 {
                return Err(ModelError::InvalidArity("PERSIST".to_owned()));
            }
            let key = args[0].as_bytes();
            if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
                entry.expire_at_ms = None;
            }
            Ok(vec![key.to_vec()])
        }
        "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" => {
            if args.len() < 2 {
                return Err(ModelError::InvalidArity(cmd_upper.to_owned()));
            }
            let key = args[0].as_bytes();
            let raw_val = parse_valkey_i64(args[1].as_bytes()).ok_or_else(|| {
                ModelError::InvalidArgument(format!("{cmd_upper}: invalid integer"))
            })?;
            let flags = ExpireFlags::parse(&args[2..])?;

            let when_ms = match cmd_upper {
                "EXPIRE" => wall_ms.saturating_add(raw_val.saturating_mul(1_000)),
                "PEXPIRE" => wall_ms.saturating_add(raw_val),
                "EXPIREAT" => raw_val.saturating_mul(1_000),
                "PEXPIREAT" => raw_val,
                _ => unreachable!(),
            };

            if let Some(entry) = state.db_mut(db).and_then(|t| t.get_mut(key)) {
                if flags.allows_update(entry.expire_at_ms, when_ms) {
                    entry.expire_at_ms = Some(when_ms);
                }
            }
            Ok(vec![key.to_vec()])
        }
        _ => Err(ModelError::UnknownCommand(cmd_upper.to_owned())),
    }
}

/// Checks a mutated write reply for `EXPIRE*`/`PERSIST`.
pub fn check_write_reply(cmd_upper: &str, reply: &RespValue) -> ReplyMatch {
    match reply.as_int() {
        Some(1) => ReplyMatch::Match,
        _ => ReplyMatch::Mismatch(format!(
            "{cmd_upper}: expected Int(1) on mutated expiry command, got {reply:?}"
        )),
    }
}

/// Checks whether a 0-returning `EXPIRE*`/`PERSIST` no-op reply is valid at `state`.
pub fn is_valid_noop(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    if reply.as_int() != Some(0) {
        return false;
    }
    let Some(key) = args.first().map(ByteStr::as_bytes) else {
        return false;
    };
    let entry = state.get(db, key);
    if is_plausibly_expired(entry, wall_range_ms) {
        return true;
    }
    let Some(e) = entry else {
        return true;
    };

    if cmd_upper == "PERSIST" {
        return e.expire_at_ms.is_none();
    }

    if args.len() < 2 {
        return false;
    }
    let Some(raw_val) = parse_valkey_i64(args[1].as_bytes()) else {
        return false;
    };
    let Ok(flags) = ExpireFlags::parse(&args[2..]) else {
        return false;
    };

    let (when_lo, when_hi) = match cmd_upper {
        "EXPIRE" => (
            wall_range_ms
                .0
                .saturating_add(raw_val.saturating_mul(1_000)),
            wall_range_ms
                .1
                .saturating_add(raw_val.saturating_mul(1_000)),
        ),
        "PEXPIRE" => (
            wall_range_ms.0.saturating_add(raw_val),
            wall_range_ms.1.saturating_add(raw_val),
        ),
        "EXPIREAT" => {
            let ms = raw_val.saturating_mul(1_000);
            (ms, ms)
        }
        "PEXPIREAT" => (raw_val, raw_val),
        _ => return false,
    };

    // Valid no-op if some instant in `[when_lo, when_hi]` violates the NX/XX/GT/LT condition.
    !flags.allows_update(e.expire_at_ms, when_lo) || !flags.allows_update(e.expire_at_ms, when_hi)
}

/// Checks whether `-ERR` on `EXPIRE*`/`PERSIST` is argument-valid.
pub fn is_valid_err(cmd_upper: &str, args: &[ByteStr]) -> bool {
    match cmd_upper {
        "PERSIST" => args.len() != 1,
        "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" => {
            args.len() < 2
                || parse_valkey_i64(args[1].as_bytes()).is_none()
                || ExpireFlags::parse(&args[2..]).is_err()
        }
        _ => false,
    }
}
