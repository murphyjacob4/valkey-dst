// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Canonical Valkey command metadata, key/cross-DB access extraction, read/script/blocking
//! classification, and sub-element argument parsers shared across `dst-oracle`.
//!
//! Keeping command argument-layout rules here prevents drift between `kv_model`, `durability`,
//! `linearizability`, and the individual safety invariants (`AckedDurable`, `NoLostVisibility`,
//! `TrackingCompleteness`, `ClientPauseSafety`, `NoFdOrEventLoopLeak`).

use super::bitmap::bitfield_is_pure_read;
use super::hash::hgetex_is_pure_read;
use super::script::{identify_catalog_script, CatalogScript};
use super::sort::{self, sort_is_pure_read};
use super::stream;
use super::zset;
use super::{parse_valkey_i64, DbId};
use dst_schema::ByteStr;
use std::collections::BTreeSet;

/// Key-access classification used by `linearizability.rs` and other per-key dependency analyses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyAccess {
    ReadKeys(Vec<Vec<u8>>),
    WriteKeys(Vec<Vec<u8>>),
    AllKeysInDb,
    AllDbs,
    Keyless,
}

/// Multi-DB mutation target classification for a propagated Valkey command.
///
/// Unlike [`KeyAccess`] (which includes read-only source keys for linearizability dependency
/// tracking), [`WrittenDbKeys`] lists ONLY the `(db, key)` targets that the command creates,
/// overwrites, mutates, expires, or deletes — excluding read-only sources of `COPY`, `BITOP`,
/// `SORT ... STORE`, `PFMERGE`, `GEOSEARCHSTORE`, and `*STORE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WrittenDbKeys {
    /// Known non-keyspace / administrative command (mutates no keys).
    None,
    /// Specific `(db, key)` targets mutated by the command.
    Keys(Vec<(DbId, Vec<u8>)>),
    /// All keys in a specific database (`FLUSHDB`).
    AllKeysInDb(DbId),
    /// All keys across all databases (`FLUSHALL`).
    AllDbs,
    /// Two databases swapped atomically (`SWAPDB db1 db2`).
    SwapDb(DbId, DbId),
    /// Unrecognized / custom plugin command; callers choose fallback policy.
    Unknown,
}

/// Multi-DB key-touch classification for a command (includes BOTH read-only sources and written
/// destinations, resolving exact cross-DB targets for `COPY` and `MOVE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TouchedDbKeys {
    /// Known non-keyspace / administrative command (touches no keys).
    None,
    /// Specific `(db, key)` targets read or written by the command.
    Keys(Vec<(DbId, Vec<u8>)>),
    /// All keys in a specific database (`FLUSHDB`, `KEYS`, `SCAN`, dynamic `SORT`).
    AllKeysInDb(DbId),
    /// All keys across all databases (`FLUSHALL`, `SWAPDB`).
    AllDbs,
    /// Unrecognized / custom plugin command; callers choose fallback policy.
    Unknown,
}

/// Converts a raw Valkey command name to ASCII uppercase, rejecting empty or >64-byte names.
pub(crate) fn cmd_to_upper(cmd: &[u8]) -> Option<String> {
    if cmd.is_empty() || cmd.len() > 64 {
        return None;
    }
    let s = std::str::from_utf8(cmd).ok()?;
    Some(s.to_ascii_uppercase())
}

/// Returns `true` iff `cmd_upper` is a Valkey scripting / Functions execution command.
pub fn is_script_cmd(cmd_upper: &str) -> bool {
    matches!(
        cmd_upper,
        "EVAL" | "EVALSHA" | "EVAL_RO" | "EVALSHA_RO" | "FCALL" | "FCALL_RO"
    )
}

/// Returns `true` iff `(cmd_upper, args)` is a Valkey command that may block the client
/// connection (`BLPOP`, `BRPOP`, `BRPOPLPUSH`, `BLMOVE`, `BLMPOP`, `BZPOPMIN`, `BZPOPMAX`,
/// `BZMPOP`, `WAIT`, `WAITAOF`, or `XREAD`/`XREADGROUP` with a `BLOCK` option before `STREAMS`).
pub fn is_blocking_cmd(cmd_upper: &str, args: &[ByteStr]) -> bool {
    match cmd_upper {
        "BLPOP" | "BRPOP" | "BRPOPLPUSH" | "BLMOVE" | "BLMPOP" | "BZPOPMIN" | "BZPOPMAX"
        | "BZMPOP" | "WAIT" | "WAITAOF" => true,
        "XREAD" | "XREADGROUP" => {
            let mut i = 0usize;
            while i < args.len() {
                let Some(tok) = args[i].as_str() else {
                    return false;
                };
                if tok.eq_ignore_ascii_case("STREAMS") {
                    return false;
                }
                if tok.eq_ignore_ascii_case("BLOCK") {
                    return true;
                }
                if tok.eq_ignore_ascii_case("GROUP") && cmd_upper == "XREADGROUP" {
                    i += 3;
                } else if tok.eq_ignore_ascii_case("COUNT") {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            false
        }
        _ => false,
    }
}

/// Returns `true` iff `(cmd_upper, args)` is strictly read-only and guaranteed never to mutate
/// keyspace state or propagate a trace record.
///
/// Notable Valkey semantics enforced here:
/// - `GETEX` is pure-read only when called without expiry/persist options (`args.len() == 1`).
/// - `HGETEX` is pure-read only when no expiry/persist option precedes `FIELDS`.
/// - `BITFIELD` is pure-read only when every subcommand is `GET`.
/// - `SORT` is pure-read only when it parses cleanly with no `STORE` clause.
/// - `PFCOUNT` is pure-read only when given multiple keys (`args.len() > 1`); single-key
///   `PFCOUNT` can update the HLL cached cardinality header and propagate (`src/hyperloglog.c`).
/// - `EVAL_RO`/`EVALSHA_RO`/`FCALL_RO` and read-only catalog scripts are pure-read.
pub fn is_pure_read_cmd(cmd_upper: &str, args: &[ByteStr]) -> bool {
    if cmd_upper == "GETEX" {
        return args.len() == 1;
    }
    if cmd_upper == "HGETEX" {
        return hgetex_is_pure_read(args);
    }
    if cmd_upper == "BITFIELD" {
        return bitfield_is_pure_read(args);
    }
    if cmd_upper == "SORT" {
        return sort_is_pure_read(args);
    }
    if cmd_upper == "PFCOUNT" {
        // Multi-key `PFCOUNT` never propagates; single-key `PFCOUNT` may mutate the HLL
        // cardinality cache and propagate (`src/hyperloglog.c:1805`).
        return args.len() > 1;
    }
    if matches!(cmd_upper, "EVAL_RO" | "EVALSHA_RO" | "FCALL_RO") {
        return true;
    }
    if is_script_cmd(cmd_upper)
        && identify_catalog_script(cmd_upper, args).is_some_and(CatalogScript::is_read_only)
    {
        return true;
    }
    matches!(
        cmd_upper,
        "GET"
            | "MGET"
            | "STRLEN"
            | "GETRANGE"
            | "SUBSTR"
            | "GETBIT"
            | "BITCOUNT"
            | "BITPOS"
            | "BITFIELD_RO"
            | "TYPE"
            | "TTL"
            | "PTTL"
            | "EXPIRETIME"
            | "PEXPIRETIME"
            | "EXISTS"
            | "DBSIZE"
            | "RANDOMKEY"
            | "KEYS"
            | "SCAN"
            | "DUMP"
            | "SORT_RO"
            | "LLEN"
            | "LRANGE"
            | "LINDEX"
            | "LPOS"
            | "HGET"
            | "HMGET"
            | "HGETALL"
            | "HLEN"
            | "HEXISTS"
            | "HKEYS"
            | "HVALS"
            | "HSTRLEN"
            | "HRANDFIELD"
            | "HSCAN"
            | "HTTL"
            | "HPTTL"
            | "HEXPIRETIME"
            | "HPEXPIRETIME"
            | "SISMEMBER"
            | "SMISMEMBER"
            | "SCARD"
            | "SMEMBERS"
            | "SRANDMEMBER"
            | "SUNION"
            | "SINTER"
            | "SDIFF"
            | "SINTERCARD"
            | "SSCAN"
            | "ZSCORE"
            | "ZMSCORE"
            | "ZCARD"
            | "ZCOUNT"
            | "ZLEXCOUNT"
            | "ZRANK"
            | "ZREVRANK"
            | "ZRANGE"
            | "ZREVRANGE"
            | "ZRANGEBYSCORE"
            | "ZREVRANGEBYSCORE"
            | "ZRANGEBYLEX"
            | "ZREVRANGEBYLEX"
            | "ZRANDMEMBER"
            | "ZUNION"
            | "ZINTER"
            | "ZDIFF"
            | "ZSCAN"
            | "GEODIST"
            | "GEOPOS"
            | "GEOHASH"
            | "GEOSEARCH"
            | "XLEN"
            | "XRANGE"
            | "XREVRANGE"
            | "XREAD"
            | "XPENDING"
            | "XINFO"
    )
}

/// Returns `true` iff `cmd_upper` mutates individual hash fields (leaving untouched sibling
/// fields' pre-boot expiry state intact).
pub fn is_hash_field_write_cmd(cmd_upper: &str) -> bool {
    matches!(
        cmd_upper,
        "HSET"
            | "HMSET"
            | "HSETNX"
            | "HSETEX"
            | "HDEL"
            | "HGETDEL"
            | "HGETEX"
            | "HEXPIRE"
            | "HPEXPIRE"
            | "HEXPIREAT"
            | "HPEXPIREAT"
            | "HPERSIST"
            | "HINCRBY"
            | "HINCRBYFLOAT"
    )
}

/// Returns `true` iff `cmd_upper` is a known non-keyspace / administrative / pubsub command.
pub(crate) fn is_non_keyspace_cmd(cmd_upper: &str) -> bool {
    matches!(
        cmd_upper,
        "SELECT"
            | "PING"
            | "ECHO"
            | "PUBLISH"
            | "SPUBLISH"
            | "CONFIG"
            | "CLIENT"
            | "WAIT"
            | "WAITAOF"
            | "BGSAVE"
            | "BGREWRITEAOF"
            | "SAVE"
            | "MULTI"
            | "EXEC"
            | "DISCARD"
            | "REPLCONF"
            | "SCRIPT"
            | "FUNCTION"
            | "DEBUG"
            | "AUTH"
            | "HELLO"
            | "ACL"
            | "INFO"
            | "ROLE"
            | "TIME"
            | "QUIT"
            | "RESET"
            | "WATCH"
            | "UNWATCH"
            | "COMMAND"
            | "LATENCY"
            | "MEMORY"
            | "OBJECT"
            | "SLOWLOG"
            | "SUBSCRIBE"
            | "UNSUBSCRIBE"
            | "PSUBSCRIBE"
            | "PUNSUBSCRIBE"
            | "SSUBSCRIBE"
            | "SUNSUBSCRIBE"
            | "MONITOR"
            | "SYNC"
            | "PSYNC"
            | "FAILOVER"
            | "REPLICAOF"
            | "SLAVEOF"
            | "SHUTDOWN"
            | "LASTSAVE"
    )
}

/// Parses `(dst_db, dst_key)` from `COPY src dst [DB dst_db] [REPLACE]`.
pub fn parse_copy_dst(src_db: DbId, args: &[ByteStr]) -> Option<(DbId, Vec<u8>)> {
    if args.len() < 2 {
        return None;
    }
    let dst = args[1].as_bytes().to_vec();
    let mut dst_db = src_db;
    let mut i = 2usize;
    while i < args.len() {
        if args[i]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("DB"))
        {
            if let Some(d) = args
                .get(i + 1)
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|v| u32::try_from(v).ok())
            {
                dst_db = d;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    Some((dst_db, dst))
}

/// Parses `(dst_db, key)` from `MOVE key dst_db [REPLACE]`.
pub fn parse_move_dst(args: &[ByteStr]) -> Option<(DbId, Vec<u8>)> {
    if args.len() < 2 || args.len() > 3 {
        return None;
    }
    if args
        .get(2)
        .is_some_and(|t| !t.as_bytes().eq_ignore_ascii_case(b"REPLACE"))
    {
        return None;
    }
    let dst_db = parse_valkey_i64(args[1].as_bytes()).and_then(|v| u32::try_from(v).ok())?;
    Some((dst_db, args[0].as_bytes().to_vec()))
}

/// Parses `(db1, db2)` from `SWAPDB db1 db2`.
pub fn parse_swapdb_args(args: &[ByteStr]) -> Option<(DbId, DbId)> {
    if args.len() != 2 {
        return None;
    }
    let a = parse_valkey_i64(args[0].as_bytes()).and_then(|v| u32::try_from(v).ok())?;
    let b = parse_valkey_i64(args[1].as_bytes()).and_then(|v| u32::try_from(v).ok())?;
    Some((a, b))
}

/// Parses the destination key from `SORT key [BY ...] [LIMIT ...] [GET ...] [ASC|DESC] [ALPHA] [STORE dst]`.
pub fn parse_sort_store_dst(args: &[ByteStr]) -> Option<Vec<u8>> {
    sort::parse_sort_store_dst(args).map(ToOwned::to_owned)
}

/// Returns the `[numkeys, k1, v1, ..., kN, vN]` prefix of `MSETEX` args when `numkeys >= 1`
/// and all `numkeys` key-value pairs are present.
pub fn msetex_pairs_prefix(args: &[ByteStr]) -> Option<&[ByteStr]> {
    let numkeys = args
        .first()
        .and_then(|a| parse_valkey_i64(a.as_bytes()))
        .filter(|&n| n >= 1)
        .and_then(|n| usize::try_from(n).ok())?;
    let pairs_end = numkeys.checked_mul(2)?.checked_add(1)?;
    if args.len() < pairs_end {
        return None;
    }
    Some(&args[..pairs_end])
}

/// Extracts target keys from `MSETEX numkeys k1 v1 [k2 v2 ...] [NX|XX] [EX|PX|EXAT|PXAT|KEEPTTL]`.
pub fn extract_msetex_keys(args: &[ByteStr]) -> Vec<&[u8]> {
    let Some(prefix) = msetex_pairs_prefix(args) else {
        return Vec::new();
    };
    prefix[1..]
        .chunks_exact(2)
        .map(|pair| pair[0].as_bytes())
        .collect()
}

/// Extracts `numkeys` consecutive key arguments starting at `numkeys_idx + 1`.
/// Returns `None` if `numkeys` is missing, negative, zero (when `!allow_zero`), overflows, or
/// exceeds `args.len()`.
fn extract_counted_keys(
    args: &[ByteStr],
    numkeys_idx: usize,
    allow_zero: bool,
) -> Option<Vec<&[u8]>> {
    let num = args
        .get(numkeys_idx)
        .and_then(|a| parse_valkey_i64(a.as_bytes()))
        .and_then(|n| usize::try_from(n).ok())?;
    if !allow_zero && num == 0 {
        return None;
    }
    let start = numkeys_idx.checked_add(1)?;
    let end = start.checked_add(num)?;
    if args.len() < end {
        return None;
    }
    Some(args[start..end].iter().map(ByteStr::as_bytes).collect())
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

        "SINTERCARD" | "ZUNION" | "ZINTER" | "ZDIFF" => extract_counted_keys(args, 0, false)
            .map(|ks| KeyAccess::ReadKeys(ks.into_iter().map(ToOwned::to_owned).collect()))
            .unwrap_or(KeyAccess::Keyless),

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
            Some(k) if bitfield_is_pure_read(args) => {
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
            Some(k) if hgetex_is_pure_read(args) => {
                KeyAccess::ReadKeys(vec![k.as_bytes().to_vec()])
            }
            Some(k) => KeyAccess::WriteKeys(vec![k.as_bytes().to_vec()]),
            None => KeyAccess::Keyless,
        },

        // Two-key writes (args[0], args[1]).
        "RENAME" | "RENAMENX" | "LMOVE" | "BLMOVE" | "RPOPLPUSH" | "BRPOPLPUSH" | "SMOVE"
        | "GEOSEARCHSTORE" | "ZRANGESTORE" => {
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

        // Counted multi-key pops (`numkeys key [key ...] ...`).
        "LMPOP" | "ZMPOP" => extract_counted_keys(args, 0, false)
            .map(|ks| KeyAccess::WriteKeys(ks.into_iter().map(ToOwned::to_owned).collect()))
            .unwrap_or(KeyAccess::Keyless),

        // Blocking counted multi-key pops (`timeout numkeys key [key ...] ...`).
        "BLMPOP" | "BZMPOP" => {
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
            let keys = extract_msetex_keys(args);
            if keys.is_empty() {
                KeyAccess::Keyless
            } else {
                KeyAccess::WriteKeys(keys.into_iter().map(ToOwned::to_owned).collect())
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
            let Some(src_keys) = extract_counted_keys(args, 1, true) else {
                return KeyAccess::Keyless;
            };
            let mut keys = Vec::with_capacity(1 + src_keys.len());
            keys.push(args[0].as_bytes().to_vec());
            keys.extend(src_keys.into_iter().map(ToOwned::to_owned));
            KeyAccess::WriteKeys(keys)
        }

        "EVAL" | "EVALSHA" | "FCALL" => extract_counted_keys(args, 1, false)
            .map(|ks| KeyAccess::WriteKeys(ks.into_iter().map(ToOwned::to_owned).collect()))
            .unwrap_or(KeyAccess::Keyless),

        "EVAL_RO" | "EVALSHA_RO" | "FCALL_RO" => extract_counted_keys(args, 1, false)
            .map(|ks| KeyAccess::ReadKeys(ks.into_iter().map(ToOwned::to_owned).collect()))
            .unwrap_or(KeyAccess::Keyless),

        // DB-wide operations.
        "KEYS" | "SCAN" | "DBSIZE" | "RANDOMKEY" | "FLUSHDB" => KeyAccess::AllKeysInDb,

        // Cross-DB operations.
        "FLUSHALL" | "SWAPDB" | "MOVE" => KeyAccess::AllDbs,

        _ => KeyAccess::Keyless,
    }
}

/// Extracts ONLY the `(db, key)` targets actually mutated/written/overwritten/deleted by a
/// propagated Valkey command (excluding read-only source keys of `COPY`, `BITOP`, `SORT ... STORE`,
/// `PFMERGE`, `GEOSEARCHSTORE`, and `*STORE`).
pub fn extract_written_db_keys(
    default_db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
) -> WrittenDbKeys {
    if is_non_keyspace_cmd(cmd_upper) {
        return WrittenDbKeys::None;
    }

    match cmd_upper {
        "SWAPDB" => match parse_swapdb_args(args) {
            Some((a, b)) => WrittenDbKeys::SwapDb(a, b),
            None => WrittenDbKeys::None,
        },
        "FLUSHALL" => WrittenDbKeys::AllDbs,
        "FLUSHDB" => WrittenDbKeys::AllKeysInDb(default_db),

        // Cross-DB commands with exact destination DB resolution.
        "COPY" => match parse_copy_dst(default_db, args) {
            Some(target) => WrittenDbKeys::Keys(vec![target]),
            None => WrittenDbKeys::Keys(Vec::new()),
        },
        "MOVE" => match parse_move_dst(args) {
            Some((dst_db, key)) => {
                if dst_db == default_db {
                    WrittenDbKeys::Keys(vec![(default_db, key)])
                } else {
                    WrittenDbKeys::Keys(vec![(default_db, key.clone()), (dst_db, key)])
                }
            }
            None => WrittenDbKeys::Keys(Vec::new()),
        },

        // Multi-key commands that mutate ONLY their destination key (sources are read-only).
        "BITOP" => match args.get(1) {
            Some(dst) => WrittenDbKeys::Keys(vec![(default_db, dst.as_bytes().to_vec())]),
            None => WrittenDbKeys::Keys(Vec::new()),
        },
        "SORT" => match parse_sort_store_dst(args) {
            Some(dst) => WrittenDbKeys::Keys(vec![(default_db, dst)]),
            None => WrittenDbKeys::Keys(Vec::new()),
        },
        "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" | "PFMERGE" | "GEOSEARCHSTORE"
        | "ZUNIONSTORE" | "ZINTERSTORE" | "ZDIFFSTORE" | "ZRANGESTORE" => match args.first() {
            Some(dst) => WrittenDbKeys::Keys(vec![(default_db, dst.as_bytes().to_vec())]),
            None => WrittenDbKeys::Keys(Vec::new()),
        },

        // Two-key commands that mutate BOTH `src` and `dst`.
        "RENAME" | "RENAMENX" | "LMOVE" | "BLMOVE" | "RPOPLPUSH" | "BRPOPLPUSH" | "SMOVE" => {
            if args.len() >= 2 {
                WrittenDbKeys::Keys(vec![
                    (default_db, args[0].as_bytes().to_vec()),
                    (default_db, args[1].as_bytes().to_vec()),
                ])
            } else {
                WrittenDbKeys::Keys(Vec::new())
            }
        }

        // All-args key deletions.
        "DEL" | "UNLINK" => WrittenDbKeys::Keys(
            args.iter()
                .map(|k| (default_db, k.as_bytes().to_vec()))
                .collect(),
        ),

        // Interleaved key-value pair writes.
        "MSET" | "MSETNX" => WrittenDbKeys::Keys(
            args.chunks(2)
                .map(|pair| (default_db, pair[0].as_bytes().to_vec()))
                .collect(),
        ),

        // Counted key-value pair write (`MSETEX numkeys k1 v1 ... [opts]`).
        "MSETEX" => WrittenDbKeys::Keys(
            extract_msetex_keys(args)
                .into_iter()
                .map(|k| (default_db, k.to_vec()))
                .collect(),
        ),

        // Stream group / consumer mutations.
        "XGROUP" => match args.get(1) {
            Some(k) => WrittenDbKeys::Keys(vec![(default_db, k.as_bytes().to_vec())]),
            None => WrittenDbKeys::Keys(Vec::new()),
        },
        "XREADGROUP" => WrittenDbKeys::Keys(
            stream::extract_xread_keys("XREADGROUP", args)
                .into_iter()
                .map(|k| (default_db, k))
                .collect(),
        ),

        // Single-key `PFCOUNT` cache update mutates the raw HLL header bytes; multi-key never writes.
        "PFCOUNT" => {
            if args.len() == 1 {
                WrittenDbKeys::Keys(vec![(default_db, args[0].as_bytes().to_vec())])
            } else {
                WrittenDbKeys::Keys(Vec::new())
            }
        }

        // Multi-key pops (if ever encountered unrewritten).
        "BLPOP" | "BRPOP" | "BZPOPMIN" | "BZPOPMAX" => {
            if args.len() >= 2 {
                WrittenDbKeys::Keys(
                    args[..args.len() - 1]
                        .iter()
                        .map(|k| (default_db, k.as_bytes().to_vec()))
                        .collect(),
                )
            } else {
                WrittenDbKeys::Keys(Vec::new())
            }
        }
        "LMPOP" | "ZMPOP" => WrittenDbKeys::Keys(
            extract_counted_keys(args, 0, false)
                .unwrap_or_default()
                .into_iter()
                .map(|k| (default_db, k.to_vec()))
                .collect(),
        ),
        "BLMPOP" | "BZMPOP" => WrittenDbKeys::Keys(
            zset::extract_bzmpop_keys(args)
                .into_iter()
                .map(|k| (default_db, k.to_vec()))
                .collect(),
        ),

        // Standard single-key mutating commands (`key` at `args[0]`).
        "SET" | "SETEX" | "PSETEX" | "SETNX" | "GETSET" | "GETDEL" | "GETEX" | "APPEND"
        | "INCR" | "DECR" | "INCRBY" | "DECRBY" | "INCRBYFLOAT" | "SETRANGE" | "EXPIRE"
        | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" | "SETBIT" | "BITFIELD" | "GEOADD"
        | "PFADD" | "RESTORE" | "LPUSH" | "LPUSHX" | "RPUSH" | "RPUSHX" | "LPOP" | "RPOP"
        | "LSET" | "LREM" | "LTRIM" | "LINSERT" | "HSET" | "HMSET" | "HSETNX" | "HSETEX"
        | "HDEL" | "HGETDEL" | "HGETEX" | "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT"
        | "HPERSIST" | "HINCRBY" | "HINCRBYFLOAT" | "SADD" | "SREM" | "SPOP" | "ZADD" | "ZREM"
        | "ZINCRBY" | "ZPOPMIN" | "ZPOPMAX" | "ZREMRANGEBYRANK" | "ZREMRANGEBYSCORE"
        | "ZREMRANGEBYLEX" | "XADD" | "XDEL" | "XTRIM" | "XACK" | "XCLAIM" | "XAUTOCLAIM"
        | "XSETID" => match args.first() {
            Some(k) => WrittenDbKeys::Keys(vec![(default_db, k.as_bytes().to_vec())]),
            None => WrittenDbKeys::Keys(Vec::new()),
        },

        _ => WrittenDbKeys::Unknown,
    }
}

/// Extracts ALL `(db, key)` targets touched (read OR written) by a command, resolving exact
/// cross-DB targets for `COPY` and `MOVE`.
pub fn extract_touched_db_keys(
    default_db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
) -> TouchedDbKeys {
    if is_non_keyspace_cmd(cmd_upper) {
        return TouchedDbKeys::None;
    }

    match cmd_upper {
        "FLUSHALL" | "SWAPDB" => TouchedDbKeys::AllDbs,
        "FLUSHDB" => TouchedDbKeys::AllKeysInDb(default_db),
        "COPY" => {
            let mut keys = Vec::new();
            if let Some(src) = args.first() {
                keys.push((default_db, src.as_bytes().to_vec()));
            }
            if let Some(dst) = parse_copy_dst(default_db, args) {
                if !keys.contains(&dst) {
                    keys.push(dst);
                }
            }
            TouchedDbKeys::Keys(keys)
        }
        "MOVE" => {
            let mut keys = Vec::new();
            if let Some(src) = args.first() {
                keys.push((default_db, src.as_bytes().to_vec()));
            }
            if let Some(dst) = parse_move_dst(args) {
                if !keys.contains(&dst) {
                    keys.push(dst);
                }
            }
            TouchedDbKeys::Keys(keys)
        }
        _ => match extract_op_keys(cmd_upper.as_bytes(), args) {
            KeyAccess::ReadKeys(ks) | KeyAccess::WriteKeys(ks) => {
                TouchedDbKeys::Keys(ks.into_iter().map(|k| (default_db, k)).collect())
            }
            KeyAccess::AllKeysInDb => TouchedDbKeys::AllKeysInDb(default_db),
            KeyAccess::AllDbs => TouchedDbKeys::AllDbs,
            KeyAccess::Keyless => TouchedDbKeys::Unknown,
        },
    }
}

/// Returns `(expected_type_name, checked_keys)` for commands that can emit `-WRONGTYPE`.
pub(crate) fn wrongtype_target_keys<'a>(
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
        "LMOVE" | "BLMOVE" | "RPOPLPUSH" | "BRPOPLPUSH" => {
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
        "SINTERCARD" => extract_counted_keys(args, 0, true).map(|ks| ("set", ks)),
        "ZADD" | "ZREM" | "ZSCORE" | "ZMSCORE" | "ZCARD" | "ZCOUNT" | "ZLEXCOUNT" | "ZRANK"
        | "ZREVRANK" | "ZINCRBY" | "ZRANGE" | "ZREVRANGE" | "ZRANGEBYSCORE"
        | "ZREVRANGEBYSCORE" | "ZRANGEBYLEX" | "ZREVRANGEBYLEX" | "ZSCAN" | "GEOADD"
        | "GEODIST" | "GEOPOS" | "GEOHASH" | "GEOSEARCH" => {
            args.first().map(|k| ("zset", vec![k.as_bytes()]))
        }
        "GEOSEARCHSTORE" | "ZRANGESTORE" => args.get(1).map(|k| ("zset", vec![k.as_bytes()])),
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

/// Returns the slice immediately following the `FIELDS` keyword (`[numfields, f1, ...]`)
/// in `HSETEX` / `HGETEX` / `HGETDEL` / `HEXPIRE*` / `HPERSIST` args (`args[0]` is key).
pub fn parse_hash_fields_tail(args: &[ByteStr]) -> Option<&[ByteStr]> {
    let idx = args
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, a)| a.as_bytes().eq_ignore_ascii_case(b"FIELDS"))
        .map(|(i, _)| i)?;
    args.get(idx + 1..)
}

/// Extracts target hash field names from Hash / Hash-field-expiration command arguments
/// (`args[0]` is key).
pub fn extract_hash_fields<'a>(cmd_upper: &str, args: &'a [ByteStr]) -> BTreeSet<&'a [u8]> {
    let mut fields = BTreeSet::new();
    match cmd_upper {
        "HDEL" => {
            for f in args.get(1..).unwrap_or(&[]) {
                fields.insert(f.as_bytes());
            }
        }
        "HSET" | "HMSET" | "HSETNX" => {
            for pair in args.get(1..).unwrap_or(&[]).chunks(2) {
                if !pair.is_empty() {
                    fields.insert(pair[0].as_bytes());
                }
            }
        }
        "HINCRBY" | "HINCRBYFLOAT" => {
            if let Some(f) = args.get(1) {
                fields.insert(f.as_bytes());
            }
        }
        "HSETEX" => {
            if let Some(tail) = parse_hash_fields_tail(args) {
                for pair in tail.get(1..).unwrap_or(&[]).chunks(2) {
                    if !pair.is_empty() {
                        fields.insert(pair[0].as_bytes());
                    }
                }
            }
        }
        "HGETEX" | "HGETDEL" | "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" | "HPERSIST" => {
            if let Some(tail) = parse_hash_fields_tail(args) {
                for f in tail.get(1..).unwrap_or(&[]) {
                    fields.insert(f.as_bytes());
                }
            }
        }
        _ => {}
    }
    fields
}

/// Extracts member names from `GEOADD key [NX|XX] [CH] lon lat member [...]`.
pub fn extract_geoadd_members(args: &[ByteStr]) -> BTreeSet<&[u8]> {
    let mut i = 1usize;
    while i < args.len() {
        let Some(s) = args[i].as_str() else {
            break;
        };
        if s.eq_ignore_ascii_case("NX")
            || s.eq_ignore_ascii_case("XX")
            || s.eq_ignore_ascii_case("CH")
        {
            i += 1;
        } else {
            break;
        }
    }
    let mut members = BTreeSet::new();
    for chunk in args[i..].chunks_exact(3) {
        members.insert(chunk[2].as_bytes());
    }
    members
}

/// Extracts member names from `ZADD key [NX|XX] [GT|LT] [CH] [INCR] score member [...]`.
pub fn extract_zadd_members(args: &[ByteStr]) -> BTreeSet<&[u8]> {
    let mut i = 1usize;
    while i < args.len() {
        let Some(s) = args[i].as_str() else {
            break;
        };
        if s.eq_ignore_ascii_case("NX")
            || s.eq_ignore_ascii_case("XX")
            || s.eq_ignore_ascii_case("GT")
            || s.eq_ignore_ascii_case("LT")
            || s.eq_ignore_ascii_case("CH")
            || s.eq_ignore_ascii_case("INCR")
        {
            i += 1;
        } else {
            break;
        }
    }
    let mut members = BTreeSet::new();
    for chunk in args[i..].chunks_exact(2) {
        members.insert(chunk[1].as_bytes());
    }
    members
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bs(items: &[&str]) -> Vec<ByteStr> {
        items.iter().map(|s| ByteStr::from(*s)).collect()
    }

    #[test]
    fn is_pure_read_cmd_enforces_pfcount_and_arg_dependent_rules() {
        // PFCOUNT: single-key may mutate HLL cache and propagate; multi-key is pure-read.
        assert!(!is_pure_read_cmd("PFCOUNT", &bs(&["hll:1"])));
        assert!(!is_pure_read_cmd("PFCOUNT", &bs(&[])));
        assert!(is_pure_read_cmd("PFCOUNT", &bs(&["hll:1", "hll:2"])));
        assert!(is_pure_read_cmd(
            "PFCOUNT",
            &bs(&["hll:1", "hll:2", "hll:3"])
        ));

        // BITFIELD vs BITFIELD_RO.
        assert!(is_pure_read_cmd(
            "BITFIELD_RO",
            &bs(&["k", "GET", "u8", "0"])
        ));
        assert!(is_pure_read_cmd("BITFIELD", &bs(&["k", "GET", "u8", "0"])));
        assert!(!is_pure_read_cmd(
            "BITFIELD",
            &bs(&["k", "SET", "u8", "0", "1"])
        ));
        assert!(!is_pure_read_cmd(
            "BITFIELD",
            &bs(&["k", "GET", "u8", "0", "INCRBY", "u8", "0", "1"])
        ));

        // GETEX / HGETEX.
        assert!(is_pure_read_cmd("GETEX", &bs(&["k"])));
        assert!(!is_pure_read_cmd("GETEX", &bs(&["k", "EX", "10"])));
        assert!(!is_pure_read_cmd("GETEX", &bs(&["k", "PERSIST"])));
        assert!(is_pure_read_cmd("HGETEX", &bs(&["h", "FIELDS", "1", "f1"])));
        assert!(!is_pure_read_cmd(
            "HGETEX",
            &bs(&["h", "EX", "10", "FIELDS", "1", "f1"])
        ));
        assert!(!is_pure_read_cmd(
            "HGETEX",
            &bs(&["h", "PERSIST", "FIELDS", "1", "f1"])
        ));

        // SORT vs SORT ... STORE vs SORT_RO.
        assert!(is_pure_read_cmd("SORT", &bs(&["k", "DESC", "ALPHA"])));
        assert!(!is_pure_read_cmd(
            "SORT",
            &bs(&["k", "DESC", "STORE", "out"])
        ));
        assert!(is_pure_read_cmd("SORT_RO", &bs(&["k", "DESC"])));

        // Standard reads vs mutations.
        assert!(is_pure_read_cmd("GET", &bs(&["k"])));
        assert!(is_pure_read_cmd("SINTERCARD", &bs(&["2", "s1", "s2"])));
        assert!(is_pure_read_cmd("ZRANDMEMBER", &bs(&["z1"])));
        assert!(is_pure_read_cmd("ZUNION", &bs(&["2", "z1", "z2"])));
        assert!(is_pure_read_cmd("EVAL_RO", &bs(&["return 1", "0"])));
        assert!(!is_pure_read_cmd("EXPIRE", &bs(&["k", "10"])));
        assert!(!is_pure_read_cmd("SET", &bs(&["k", "v"])));
        assert!(!is_pure_read_cmd("MSETEX", &bs(&["1", "k", "v"])));
        assert!(!is_pure_read_cmd("EVAL", &bs(&["return 1", "0"])));
    }

    #[test]
    fn is_blocking_and_script_cmd_classification() {
        assert!(is_script_cmd("EVAL"));
        assert!(is_script_cmd("EVALSHA"));
        assert!(is_script_cmd("EVAL_RO"));
        assert!(is_script_cmd("EVALSHA_RO"));
        assert!(is_script_cmd("FCALL"));
        assert!(is_script_cmd("FCALL_RO"));
        assert!(!is_script_cmd("SCRIPT"));
        assert!(!is_script_cmd("FUNCTION"));

        assert!(is_blocking_cmd("BLPOP", &bs(&["k1", "1"])));
        assert!(is_blocking_cmd("BRPOPLPUSH", &bs(&["s", "d", "1"])));
        assert!(is_blocking_cmd("BLMPOP", &bs(&["1", "1", "k", "LEFT"])));
        assert!(is_blocking_cmd("WAIT", &bs(&["1", "100"])));
        assert!(is_blocking_cmd("WAITAOF", &bs(&["1", "0", "100"])));
        assert!(is_blocking_cmd(
            "XREAD",
            &bs(&["BLOCK", "100", "STREAMS", "s1", "$"])
        ));
        assert!(!is_blocking_cmd("XREAD", &bs(&["STREAMS", "BLOCK", "0-0"])));
        assert!(is_blocking_cmd(
            "XREADGROUP",
            &bs(&["GROUP", "g1", "c1", "BLOCK", "100", "STREAMS", "s1", ">"])
        ));
        assert!(!is_blocking_cmd(
            "XREADGROUP",
            &bs(&["GROUP", "BLOCK", "c1", "STREAMS", "s1", ">"])
        ));
    }

    #[test]
    fn extract_op_keys_and_db_targets_edge_cases() {
        // MSETEX: numkeys must not be treated as a key.
        assert_eq!(
            extract_op_keys(
                b"MSETEX",
                &bs(&["2", "k1", "v1", "k2", "v2", "NX", "PXAT", "99999"])
            ),
            KeyAccess::WriteKeys(vec![b"k1".to_vec(), b"k2".to_vec()])
        );
        assert_eq!(
            extract_op_keys(b"MSETEX", &bs(&["0", "k1", "v1"])),
            KeyAccess::Keyless
        );
        assert_eq!(
            extract_written_db_keys(
                1,
                "MSETEX",
                &bs(&["2", "k1", "v1", "k2", "v2", "PX", "500"])
            ),
            WrittenDbKeys::Keys(vec![(1, b"k1".to_vec()), (1, b"k2".to_vec())])
        );

        // COPY with and without DB.
        assert_eq!(
            parse_copy_dst(0, &bs(&["src", "dst", "DB", "3", "REPLACE"])),
            Some((3, b"dst".to_vec()))
        );
        assert_eq!(
            extract_op_keys(b"COPY", &bs(&["src", "dst", "DB", "3"])),
            KeyAccess::AllDbs
        );
        assert_eq!(
            extract_written_db_keys(0, "COPY", &bs(&["src", "dst", "DB", "3", "REPLACE"])),
            WrittenDbKeys::Keys(vec![(3, b"dst".to_vec())])
        );
        assert_eq!(
            extract_touched_db_keys(0, "COPY", &bs(&["src", "dst", "DB", "3", "REPLACE"])),
            TouchedDbKeys::Keys(vec![(0, b"src".to_vec()), (3, b"dst".to_vec())])
        );

        // MOVE.
        assert_eq!(
            parse_move_dst(&bs(&["k1", "2", "REPLACE"])),
            Some((2, b"k1".to_vec()))
        );
        assert_eq!(
            extract_op_keys(b"MOVE", &bs(&["k1", "2"])),
            KeyAccess::AllDbs
        );
        assert_eq!(
            extract_written_db_keys(0, "MOVE", &bs(&["k1", "2"])),
            WrittenDbKeys::Keys(vec![(0, b"k1".to_vec()), (2, b"k1".to_vec())])
        );
        assert_eq!(
            extract_touched_db_keys(0, "MOVE", &bs(&["k1", "2"])),
            TouchedDbKeys::Keys(vec![(0, b"k1".to_vec()), (2, b"k1".to_vec())])
        );

        // RENAME, LMOVE, SMOVE.
        for cmd in ["RENAME", "LMOVE", "SMOVE"] {
            assert_eq!(
                extract_op_keys(cmd.as_bytes(), &bs(&["a", "b", "LEFT", "RIGHT"])),
                KeyAccess::WriteKeys(vec![b"a".to_vec(), b"b".to_vec()])
            );
            assert_eq!(
                extract_written_db_keys(0, cmd, &bs(&["a", "b", "LEFT", "RIGHT"])),
                WrittenDbKeys::Keys(vec![(0, b"a".to_vec()), (0, b"b".to_vec())])
            );
        }

        // BITOP: op at args[0], dst at args[1], read-only sources at args[2..].
        assert_eq!(
            extract_op_keys(b"BITOP", &bs(&["OR", "dst", "s1", "s2"])),
            KeyAccess::WriteKeys(vec![b"dst".to_vec(), b"s1".to_vec(), b"s2".to_vec()])
        );
        assert_eq!(
            extract_written_db_keys(0, "BITOP", &bs(&["OR", "dst", "s1", "s2"])),
            WrittenDbKeys::Keys(vec![(0, b"dst".to_vec())])
        );

        // SORT ... STORE vs read-only SORT (including GET pattern literally named "STORE").
        assert_eq!(
            parse_sort_store_dst(&bs(&["src", "DESC", "STORE", "dst"])),
            Some(b"dst".to_vec())
        );
        assert_eq!(parse_sort_store_dst(&bs(&["src", "GET", "STORE"])), None);
        assert_eq!(
            extract_written_db_keys(0, "SORT", &bs(&["src", "ALPHA", "STORE", "dst"])),
            WrittenDbKeys::Keys(vec![(0, b"dst".to_vec())])
        );

        // XGROUP & XREADGROUP.
        assert_eq!(
            extract_op_keys(b"XGROUP", &bs(&["CREATE", "st:1", "g1", "$"])),
            KeyAccess::WriteKeys(vec![b"st:1".to_vec()])
        );
        assert_eq!(
            extract_written_db_keys(0, "XGROUP", &bs(&["CREATE", "st:1", "g1", "$"])),
            WrittenDbKeys::Keys(vec![(0, b"st:1".to_vec())])
        );
        assert_eq!(
            extract_op_keys(
                b"XREADGROUP",
                &bs(&["GROUP", "g1", "c1", "STREAMS", "s1", "s2", ">", ">"])
            ),
            KeyAccess::WriteKeys(vec![b"s1".to_vec(), b"s2".to_vec()])
        );
        assert_eq!(
            extract_written_db_keys(
                0,
                "XREADGROUP",
                &bs(&["GROUP", "g1", "c1", "STREAMS", "s1", "s2", ">", ">"])
            ),
            WrittenDbKeys::Keys(vec![(0, b"s1".to_vec()), (0, b"s2".to_vec())])
        );

        // EVAL numkeys.
        assert_eq!(
            extract_op_keys(b"EVAL", &bs(&["return 1", "2", "k1", "k2", "arg1"])),
            KeyAccess::WriteKeys(vec![b"k1".to_vec(), b"k2".to_vec()])
        );
        assert_eq!(
            extract_op_keys(b"EVAL_RO", &bs(&["return 1", "1", "k1"])),
            KeyAccess::ReadKeys(vec![b"k1".to_vec()])
        );
        assert_eq!(
            extract_op_keys(b"EVAL", &bs(&["return 1", "0"])),
            KeyAccess::Keyless
        );

        // Counted multi-key pops & Z*STORE.
        assert_eq!(
            extract_op_keys(b"LMPOP", &bs(&["2", "l1", "l2", "LEFT"])),
            KeyAccess::WriteKeys(vec![b"l1".to_vec(), b"l2".to_vec()])
        );
        assert_eq!(
            extract_op_keys(b"BLMPOP", &bs(&["1", "2", "l1", "l2", "RIGHT"])),
            KeyAccess::WriteKeys(vec![b"l1".to_vec(), b"l2".to_vec()])
        );
        assert_eq!(
            extract_op_keys(b"ZMPOP", &bs(&["1", "z1", "MIN"])),
            KeyAccess::WriteKeys(vec![b"z1".to_vec()])
        );
        assert_eq!(
            extract_op_keys(b"BZMPOP", &bs(&["1", "2", "z1", "z2", "MAX"])),
            KeyAccess::WriteKeys(vec![b"z1".to_vec(), b"z2".to_vec()])
        );
        assert_eq!(
            extract_op_keys(b"ZUNIONSTORE", &bs(&["dst", "2", "z1", "z2"])),
            KeyAccess::WriteKeys(vec![b"dst".to_vec(), b"z1".to_vec(), b"z2".to_vec()])
        );
        assert_eq!(
            extract_written_db_keys(0, "ZUNIONSTORE", &bs(&["dst", "2", "z1", "z2"])),
            WrittenDbKeys::Keys(vec![(0, b"dst".to_vec())])
        );

        // DB-wide / cross-DB / non-keyspace / PFCOUNT / custom commands.
        assert_eq!(
            extract_written_db_keys(3, "FLUSHDB", &[]),
            WrittenDbKeys::AllKeysInDb(3)
        );
        assert_eq!(
            extract_written_db_keys(0, "FLUSHALL", &[]),
            WrittenDbKeys::AllDbs
        );
        assert_eq!(
            extract_written_db_keys(0, "SWAPDB", &bs(&["1", "4"])),
            WrittenDbKeys::SwapDb(1, 4)
        );
        assert_eq!(
            extract_written_db_keys(0, "PUBLISH", &bs(&["ch", "msg"])),
            WrittenDbKeys::None
        );
        assert_eq!(
            extract_written_db_keys(0, "PFCOUNT", &bs(&["hll:1"])),
            WrittenDbKeys::Keys(vec![(0, b"hll:1".to_vec())])
        );
        assert_eq!(
            extract_written_db_keys(0, "PFCOUNT", &bs(&["hll:1", "hll:2"])),
            WrittenDbKeys::Keys(Vec::new())
        );
        assert_eq!(
            extract_written_db_keys(0, "CUSTOM_PLUGIN_CMD", &bs(&["k1", "v1"])),
            WrittenDbKeys::Unknown
        );
    }

    #[test]
    fn sub_element_extractors_parse_hash_zset_and_geo_args() {
        let hsetex_args = bs(&[
            "h:1", "FNX", "PX", "1000", "FIELDS", "2", "f1", "v1", "f2", "v2",
        ]);
        let fields = extract_hash_fields("HSETEX", &hsetex_args);
        assert_eq!(fields, BTreeSet::from([b"f1".as_slice(), b"f2".as_slice()]));

        let hexpire_args = bs(&["h:1", "60", "NX", "FIELDS", "2", "f1", "f3"]);
        let exp_fields = extract_hash_fields("HEXPIRE", &hexpire_args);
        assert_eq!(
            exp_fields,
            BTreeSet::from([b"f1".as_slice(), b"f3".as_slice()])
        );

        let zadd_args = bs(&["z:1", "NX", "CH", "1.5", "m1", "2.0", "m2"]);
        let zmembers = extract_zadd_members(&zadd_args);
        assert_eq!(
            zmembers,
            BTreeSet::from([b"m1".as_slice(), b"m2".as_slice()])
        );

        let geoadd_args = bs(&["g:1", "NX", "CH", "13.36", "38.11", "palermo"]);
        let gmembers = extract_geoadd_members(&geoadd_args);
        assert_eq!(gmembers, BTreeSet::from([b"palermo".as_slice()]));
    }
}
