// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Command-specific trace record consumers (stream, hash, zset, set) and no-op / TTL option
//! matching helpers.

use crate::durability::ExecutionUnit;
use crate::kv_model::command_meta::cmd_to_upper;
use crate::kv_model::hash::{hgetex_has_persist, hsetex_has_expiry};
use crate::kv_model::stream::{extract_xread_reply_streams, parse_xread};
use crate::kv_model::{
    apply_propagated_argv, extract_op_keys, parse_valkey_i64, CustomCommandModel, DbId, KeyAccess,
    KvState,
};
use dst_schema::{ByteStr, MutateCause, RespValue};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn record_mutated_keys(
    rec: &crate::durability::MutateSubOp,
    mutated_keys: &mut BTreeSet<(DbId, Vec<u8>)>,
    mutated_dbs: &mut BTreeSet<DbId>,
    mutated_all_dbs: &mut bool,
) {
    if let Some(rcmd) = rec.argv.first().map(ByteStr::as_bytes) {
        match extract_op_keys(rcmd, &rec.argv[1..]) {
            KeyAccess::ReadKeys(ks) | KeyAccess::WriteKeys(ks) => {
                for k in ks {
                    mutated_keys.insert((rec.db, k));
                }
            }
            KeyAccess::AllKeysInDb => {
                mutated_dbs.insert(rec.db);
            }
            KeyAccess::AllDbs => {
                *mutated_all_dbs = true;
            }
            KeyAccess::Keyless => {}
        }
    }
}

pub(super) fn is_createconsumer_only_eu(eu: &ExecutionUnit) -> bool {
    !eu.records.is_empty()
        && eu.records.iter().all(|r| {
            r.argv
                .first()
                .and_then(ByteStr::as_str)
                .is_some_and(|c| c.eq_ignore_ascii_case("XGROUP"))
                && r.argv
                    .get(1)
                    .and_then(ByteStr::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("CREATECONSUMER"))
        })
}

pub(super) fn record_is_xgroup_createconsumer(
    r: &crate::durability::MutateSubOp,
    cur_db: DbId,
    key: &[u8],
    group: &[u8],
    consumer: &[u8],
) -> bool {
    r.db == cur_db
        && r.cause != MutateCause::Internal
        && r.argv
            .first()
            .and_then(ByteStr::as_str)
            .is_some_and(|c| c.eq_ignore_ascii_case("XGROUP"))
        && r.argv
            .get(1)
            .and_then(ByteStr::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("CREATECONSUMER"))
        && r.argv.get(2).map(ByteStr::as_bytes) == Some(key)
        && r.argv.get(3).map(ByteStr::as_bytes) == Some(group)
        && r.argv.get(4).map(ByteStr::as_bytes) == Some(consumer)
}

fn zadd_or_geoadd_has_ch_or_nx(cmd_upper: &str, args: &[ByteStr]) -> bool {
    let mut found = false;
    for a in args.get(1..).unwrap_or(&[]) {
        let Some(s) = a.as_str() else {
            break;
        };
        if s.eq_ignore_ascii_case("CH") || s.eq_ignore_ascii_case("NX") {
            found = true;
        } else if s.eq_ignore_ascii_case("XX")
            || (cmd_upper == "ZADD"
                && (s.eq_ignore_ascii_case("GT")
                    || s.eq_ignore_ascii_case("LT")
                    || s.eq_ignore_ascii_case("INCR")))
        {
            continue;
        } else {
            break;
        }
    }
    found
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HSetExTtlMode {
    None,
    KeepTtl,
    ExplicitExpire,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExOptionKind {
    None,
    Persist,
    KeepTtl,
    RelativeExpire,
    AbsoluteExpire,
}

fn classify_ttl_options(opts: &[ByteStr]) -> ExOptionKind {
    let mut kind = ExOptionKind::None;
    let mut i = 0usize;
    while i < opts.len() {
        if let Some(s) = opts[i].as_str() {
            if s.eq_ignore_ascii_case("PERSIST") {
                kind = ExOptionKind::Persist;
                i += 1;
                continue;
            }
            if s.eq_ignore_ascii_case("KEEPTTL") {
                kind = ExOptionKind::KeepTtl;
                i += 1;
                continue;
            }
            if s.eq_ignore_ascii_case("EX") || s.eq_ignore_ascii_case("PX") {
                kind = ExOptionKind::RelativeExpire;
                i += 2;
                continue;
            }
            if s.eq_ignore_ascii_case("EXAT") || s.eq_ignore_ascii_case("PXAT") {
                kind = ExOptionKind::AbsoluteExpire;
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    kind
}

fn hash_pre_fields_opts(args: &[ByteStr]) -> &[ByteStr] {
    let fields_pos = args
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(idx, a)| a.as_bytes().eq_ignore_ascii_case(b"FIELDS").then_some(idx))
        .unwrap_or(args.len());
    args.get(1..fields_pos).unwrap_or(&[])
}

/// Classifies the TTL option of `HSETEX key [opts...] FIELDS ...` (`args[0]` is key).
pub(crate) fn hsetex_ttl_mode(args: &[ByteStr]) -> HSetExTtlMode {
    match classify_ttl_options(hash_pre_fields_opts(args)) {
        ExOptionKind::KeepTtl => HSetExTtlMode::KeepTtl,
        ExOptionKind::RelativeExpire | ExOptionKind::AbsoluteExpire => {
            HSetExTtlMode::ExplicitExpire
        }
        ExOptionKind::None | ExOptionKind::Persist => HSetExTtlMode::None,
    }
}

/// Returns `true` iff `HGETEX` with `sub_args` (`sub_args[0]` is key) can legally propagate as
/// `rec_cmd` per Valkey's `hgetexCommand` (`src/t_hash.c:2042-2185`).
pub(crate) fn hgetex_allows_rec_cmd(sub_args: &[ByteStr], rec_cmd: &str) -> bool {
    match classify_ttl_options(hash_pre_fields_opts(sub_args)) {
        ExOptionKind::Persist => rec_cmd == "HPERSIST",
        ExOptionKind::RelativeExpire => rec_cmd == "HPEXPIREAT",
        ExOptionKind::AbsoluteExpire => matches!(rec_cmd, "HPEXPIREAT" | "HDEL"),
        ExOptionKind::None | ExOptionKind::KeepTtl => false,
    }
}

/// Returns `true` iff `GETEX` with `sub_args` (`sub_args[0]` is key) can legally propagate as
/// `rec_cmd` per Valkey's `getexCommand` (`src/t_string.c:380-433`).
pub(crate) fn getex_allows_rec_cmd(sub_args: &[ByteStr], rec_cmd: &str) -> bool {
    match classify_ttl_options(sub_args.get(1..).unwrap_or(&[])) {
        ExOptionKind::Persist => rec_cmd == "PERSIST",
        ExOptionKind::RelativeExpire => rec_cmd == "PEXPIREAT",
        ExOptionKind::AbsoluteExpire => matches!(rec_cmd, "PEXPIREAT" | "DEL" | "UNLINK"),
        ExOptionKind::None | ExOptionKind::KeepTtl => false,
    }
}

/// Returns `true` iff `HSETEX` with `sub_args` (`sub_args[0]` is key) can legally propagate as
/// `(rec_cmd, rec_args)` (`MutateCause::Client`) per Valkey's `hsetexCommand` (`src/t_hash.c`).
pub(crate) fn hsetex_allows_rec_cmd(
    sub_args: &[ByteStr],
    rec_cmd: &str,
    rec_args: &[ByteStr],
) -> bool {
    match classify_ttl_options(hash_pre_fields_opts(sub_args)) {
        ExOptionKind::None | ExOptionKind::Persist => {
            rec_cmd == "HSET"
                || (rec_cmd == "HSETEX" && hsetex_ttl_mode(rec_args) == HSetExTtlMode::None)
        }
        ExOptionKind::KeepTtl => {
            rec_cmd == "HSETEX" && hsetex_ttl_mode(rec_args) == HSetExTtlMode::KeepTtl
        }
        ExOptionKind::RelativeExpire => {
            rec_cmd == "HSETEX" && hsetex_ttl_mode(rec_args) == HSetExTtlMode::ExplicitExpire
        }
        ExOptionKind::AbsoluteExpire => {
            rec_cmd == "HDEL"
                || (rec_cmd == "HSETEX"
                    && hsetex_ttl_mode(rec_args) == HSetExTtlMode::ExplicitExpire)
        }
    }
}

/// Extracts the effective absolute millisecond expiry from `HSETEX` pre-`FIELDS` options
/// (`EXAT <sec>` -> `sec * 1000`, `PXAT <ms>` -> `ms`), taking the last expiry option if repeated.
pub(super) fn hsetex_abs_expire_ms(args: &[ByteStr]) -> Option<i64> {
    let opts = hash_pre_fields_opts(args);
    let mut i = 0usize;
    let mut abs_ms: Option<i64> = None;
    while i < opts.len() {
        let Some(tok) = opts[i].as_str() else {
            i += 1;
            continue;
        };
        if tok.eq_ignore_ascii_case("EXAT") {
            if let Some(val) = opts.get(i + 1).and_then(|v| parse_valkey_i64(v.as_bytes())) {
                abs_ms = val.checked_mul(1_000);
            }
            i += 2;
        } else if tok.eq_ignore_ascii_case("PXAT") {
            abs_ms = opts.get(i + 1).and_then(|v| parse_valkey_i64(v.as_bytes()));
            i += 2;
        } else if tok.eq_ignore_ascii_case("EX") || tok.eq_ignore_ascii_case("PX") {
            abs_ms = None;
            i += 2;
        } else if tok.eq_ignore_ascii_case("KEEPTTL") {
            abs_ms = None;
            i += 1;
        } else {
            i += 1;
        }
    }
    abs_ms
}

/// Returns `true` iff `SET key val [opts...]` can legally propagate as `DEL`/`UNLINK` (only
/// when an absolute `EXAT`/`PXAT` timestamp option is present).
pub(crate) fn set_allows_del(sub_args: &[ByteStr]) -> bool {
    matches!(
        classify_ttl_options(sub_args.get(2..).unwrap_or(&[])),
        ExOptionKind::AbsoluteExpire
    )
}

/// Returns `true` ONLY when `(cmd_upper, args, reply)` is 100% guaranteed by Valkey NEVER to
/// propagate any trace record regardless of pre-state (used to prevent a no-op sub-op in
/// `MULTI`/dynamic `EVAL` from stealing a subsequent sub-op's trace record on the same key).
pub(crate) fn is_definitely_noop_write_reply(
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
) -> bool {
    match cmd_upper {
        "SET" => {
            let mut has_nx = false;
            let mut has_xx = false;
            let mut has_get = false;
            for a in args.get(2..).unwrap_or(&[]) {
                if let Some(s) = a.as_str() {
                    if s.eq_ignore_ascii_case("NX") {
                        has_nx = true;
                    } else if s.eq_ignore_ascii_case("XX") {
                        has_xx = true;
                    } else if s.eq_ignore_ascii_case("GET") {
                        has_get = true;
                    }
                }
            }
            (has_nx && !has_get && reply.is_nil())
                || (has_xx && reply.is_nil())
                || (has_nx && has_get && reply.as_bulk().is_some())
        }
        "RENAME" => {
            args.len() == 2
                && args[0] == args[1]
                && matches!(reply, RespValue::Status { val } if val.as_bytes().eq_ignore_ascii_case(b"OK"))
        }
        "ZADD" | "GEOADD" => {
            reply.as_int() == Some(0) && zadd_or_geoadd_has_ch_or_nx(cmd_upper, args)
        }
        "DEL" | "UNLINK" | "RENAMENX" | "COPY" | "MOVE" | "SETNX" | "MSETNX" | "MSETEX"
        | "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" | "LPUSHX" | "RPUSHX"
        | "LREM" | "HSETNX" | "HDEL" | "SADD" | "SREM" | "SMOVE" | "ZREM" | "ZREMRANGEBYRANK"
        | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" | "XDEL" | "XTRIM" | "XACK" | "PFADD" => {
            reply.as_int() == Some(0)
        }
        "LINSERT" => matches!(reply.as_int(), Some(0 | -1)),
        "HSETEX" => reply.as_int() == Some(0),
        "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" => matches!(
            reply,
            RespValue::Array { elements }
                if !elements.is_empty()
                    && elements.iter().all(|e| matches!(e.as_int(), Some(-2 | 0)))
        ),
        "HPERSIST" => matches!(
            reply,
            RespValue::Array { elements }
                if !elements.is_empty()
                    && elements.iter().all(|e| matches!(e.as_int(), Some(-2 | -1)))
        ),
        "HGETDEL" | "HGETEX" => matches!(
            reply,
            RespValue::Array { elements } if elements.iter().all(RespValue::is_nil)
        ),
        "GETDEL" | "GETEX" | "LMOVE" | "RPOPLPUSH" | "BLPOP" | "BRPOP" | "BLMOVE"
        | "BRPOPLPUSH" | "BZPOPMIN" | "BZPOPMAX" | "BZMPOP" | "XADD" => reply.is_nil(),
        "LPOP" | "RPOP" | "SPOP" | "ZPOPMIN" | "ZPOPMAX" | "ZMPOP" | "LMPOP" => {
            reply.is_nil() || matches!(reply, RespValue::Array { elements } if elements.is_empty())
        }
        "SETRANGE" => args.get(2).is_some_and(ByteStr::is_empty) && reply.as_int().is_some(),
        "XGROUP" => {
            args.first().and_then(ByteStr::as_str).is_some_and(|s| {
                s.eq_ignore_ascii_case("DESTROY") || s.eq_ignore_ascii_case("CREATECONSUMER")
            }) && reply.as_int() == Some(0)
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn consume_xreadgroup_records(
    cur_db: DbId,
    sub_args: &[ByteStr],
    sub_reply: &RespValue,
    records: &[crate::durability::MutateSubOp],
    trace_pos: &mut usize,
    cur_state: &mut KvState,
    wall_ms: i64,
    custom_models: &[&dyn CustomCommandModel],
    mutated_keys: &mut BTreeSet<(DbId, Vec<u8>)>,
    mutated_dbs: &mut BTreeSet<DbId>,
    mutated_all_dbs: &mut bool,
) -> usize {
    let Ok(parsed) = parse_xread("XREADGROUP", sub_args) else {
        return 0;
    };
    let Some((group, consumer)) = parsed.group_consumer else {
        return 0;
    };
    let mut delivered_by_stream: BTreeMap<&[u8], usize> = BTreeMap::new();
    if let Some(reply_streams) = extract_xread_reply_streams(sub_reply) {
        for (k, items) in reply_streams {
            *delivered_by_stream.entry(k).or_insert(0) += items.len();
        }
    }
    let stream_set: BTreeSet<&[u8]> = parsed.streams.iter().map(|(k, _)| *k).collect();
    let new_id_streams: BTreeSet<&[u8]> = parsed
        .streams
        .iter()
        .filter(|(_, id)| *id == b">")
        .map(|(k, _)| *k)
        .collect();
    // Per stream: (saw_createconsumer, consumed_xclaims, saw_setid).
    // Valkey #4961 (`src/t_stream.c:2555-2564`): `streamReplyWithRange()` propagates `XCLAIM`s
    // (when `!noack && delivered > 0`) and `XGROUP SETID` (when `delivered > 0` on `>`), and then
    // `streamPropagateConsumerCreation()` propagates `XGROUP CREATECONSUMER` *after* it whenever
    // `consumer_created && (noack || delivered == 0)`.
    let mut progress: BTreeMap<&[u8], (bool, usize, bool)> = BTreeMap::new();
    let mut consumed = 0usize;

    while *trace_pos < records.len() {
        let r = &records[*trace_pos];
        if r.db != cur_db || r.cause == MutateCause::Internal {
            break;
        }
        let rcmd = r
            .argv
            .first()
            .and_then(|a| cmd_to_upper(a.as_bytes()))
            .unwrap_or_default();
        let take = match rcmd.as_str() {
            "XGROUP" => {
                let sub_op = r.argv.get(1).and_then(ByteStr::as_str).unwrap_or("");
                let key_b = r.argv.get(2).map(ByteStr::as_bytes);
                let grp_b = r.argv.get(3).map(ByteStr::as_bytes);
                if let (Some(k), Some(g)) = (key_b, grp_b) {
                    if g == group && stream_set.contains(k) {
                        let delivered = delivered_by_stream.get(k).copied().unwrap_or(0);
                        let st = progress.entry(k).or_insert((false, 0, false));
                        if sub_op.eq_ignore_ascii_case("CREATECONSUMER")
                            && (parsed.noack || delivered == 0)
                            && r.argv.get(4).map(ByteStr::as_bytes) == Some(consumer)
                            && !st.0
                            && st.1 == 0
                        {
                            st.0 = true;
                            true
                        } else if sub_op.eq_ignore_ascii_case("SETID")
                            && !st.0
                            && !st.2
                            && new_id_streams.contains(k)
                            && delivered > 0
                        {
                            st.2 = true;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            "XCLAIM" => {
                let key_b = r.argv.get(1).map(ByteStr::as_bytes);
                let grp_b = r.argv.get(2).map(ByteStr::as_bytes);
                let cons_b = r.argv.get(3).map(ByteStr::as_bytes);
                if !parsed.noack
                    && grp_b == Some(group)
                    && cons_b == Some(consumer)
                    && key_b.is_some_and(|k| stream_set.contains(k) && new_id_streams.contains(k))
                {
                    let k = key_b.unwrap();
                    let limit = delivered_by_stream.get(k).copied().unwrap_or(0);
                    let st = progress.entry(k).or_insert((false, 0, false));
                    if !st.0 && !st.2 && st.1 < limit {
                        st.1 += 1;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            "XREADGROUP" if consumed == 0 => true,
            _ => false,
        };
        if !take {
            break;
        }
        record_mutated_keys(r, mutated_keys, mutated_dbs, mutated_all_dbs);
        let _ = apply_propagated_argv(cur_state, r.db, &r.argv, wall_ms, custom_models);
        *trace_pos += 1;
        consumed += 1;
        if rcmd == "XREADGROUP" {
            break;
        }
    }
    consumed
}

pub(super) fn xclaim_requested_ids(sub_args: &[ByteStr]) -> BTreeSet<&[u8]> {
    let mut ids = BTreeSet::new();
    for a in sub_args.get(4..).unwrap_or(&[]) {
        if let Some(s) = a.as_str() {
            if s.eq_ignore_ascii_case("IDLE")
                || s.eq_ignore_ascii_case("TIME")
                || s.eq_ignore_ascii_case("RETRYCOUNT")
                || s.eq_ignore_ascii_case("FORCE")
                || s.eq_ignore_ascii_case("JUSTID")
                || s.eq_ignore_ascii_case("LASTID")
            {
                break;
            }
        }
        ids.insert(a.as_bytes());
    }
    ids
}

#[allow(clippy::too_many_arguments)]
pub(super) fn consume_xclaim_records(
    cur_db: DbId,
    sub_args: &[ByteStr],
    sub_reply: &RespValue,
    records: &[crate::durability::MutateSubOp],
    trace_pos: &mut usize,
    cur_state: &mut KvState,
    wall_ms: i64,
    custom_models: &[&dyn CustomCommandModel],
    mutated_keys: &mut BTreeSet<(DbId, Vec<u8>)>,
    mutated_dbs: &mut BTreeSet<DbId>,
    mutated_all_dbs: &mut bool,
) {
    let (Some(key), Some(group), Some(consumer)) = (
        sub_args.first().map(ByteStr::as_bytes),
        sub_args.get(1).map(ByteStr::as_bytes),
        sub_args.get(2).map(ByteStr::as_bytes),
    ) else {
        return;
    };
    let reply_empty = matches!(sub_reply, RespValue::Array { elements } if elements.is_empty());
    let req_ids = xclaim_requested_ids(sub_args);
    let mut consumed_ids: BTreeSet<&[u8]> = BTreeSet::new();
    // Record the first already-consumed record's ID if it was an XCLAIM.
    if *trace_pos > 0 {
        if let Some(prev) = records.get(*trace_pos - 1) {
            let prev_cmd = prev.argv.first().and_then(|a| cmd_to_upper(a.as_bytes()));
            if prev_cmd.as_deref() == Some("XCLAIM") {
                if let Some(id_b) = prev.argv.get(5).map(ByteStr::as_bytes) {
                    consumed_ids.insert(id_b);
                }
            } else {
                // First record was `XGROUP SETID` (possibly followed by trailing
                // `XGROUP CREATECONSUMER` when `consumer_created && arraylen == 0`, Valkey #4961)
                // or standalone `XGROUP CREATECONSUMER`.
                let prev_is_setid = prev_cmd.as_deref() == Some("XGROUP")
                    && prev
                        .argv
                        .get(1)
                        .and_then(ByteStr::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("SETID"));
                if prev_is_setid && reply_empty && *trace_pos < records.len() {
                    let r = &records[*trace_pos];
                    if record_is_xgroup_createconsumer(r, cur_db, key, group, consumer) {
                        record_mutated_keys(r, mutated_keys, mutated_dbs, mutated_all_dbs);
                        let _ =
                            apply_propagated_argv(cur_state, r.db, &r.argv, wall_ms, custom_models);
                        *trace_pos += 1;
                    }
                }
                return;
            }
        }
    }
    while *trace_pos < records.len() {
        let r = &records[*trace_pos];
        if r.db != cur_db || r.cause == MutateCause::Internal {
            break;
        }
        let rcmd = r
            .argv
            .first()
            .and_then(|a| cmd_to_upper(a.as_bytes()))
            .unwrap_or_default();
        // Note: when `XCLAIM` removes a dangling PEL entry owned by another consumer, Valkey
        // propagates `XCLAIM` with `nack->consumer` (the old owner, `t_stream.c:1587`), so we
        // match `(key, group)` and rely on `req_ids.contains(rec_id)` + `consumed_ids`.
        if rcmd != "XCLAIM"
            || r.argv.get(1).map(ByteStr::as_bytes) != Some(key)
            || r.argv.get(2).map(ByteStr::as_bytes) != Some(group)
        {
            break;
        }
        let Some(rec_id) = r.argv.get(5).map(ByteStr::as_bytes) else {
            break;
        };
        if !req_ids.contains(rec_id) || !consumed_ids.insert(rec_id) {
            break;
        }
        record_mutated_keys(r, mutated_keys, mutated_dbs, mutated_all_dbs);
        let _ = apply_propagated_argv(cur_state, r.db, &r.argv, wall_ms, custom_models);
        *trace_pos += 1;
    }
    // Valkey #4961: if `XCLAIM` deleted dangling PEL entries without claiming any live entry
    // (`arraylen == 0`), it appends `XGROUP CREATECONSUMER` for a newly created consumer.
    if reply_empty && *trace_pos < records.len() {
        let r = &records[*trace_pos];
        if record_is_xgroup_createconsumer(r, cur_db, key, group, consumer) {
            record_mutated_keys(r, mutated_keys, mutated_dbs, mutated_all_dbs);
            let _ = apply_propagated_argv(cur_state, r.db, &r.argv, wall_ms, custom_models);
            *trace_pos += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn consume_xautoclaim_records(
    cur_db: DbId,
    sub_args: &[ByteStr],
    sub_reply: &RespValue,
    records: &[crate::durability::MutateSubOp],
    trace_pos: &mut usize,
    cur_state: &mut KvState,
    wall_ms: i64,
    custom_models: &[&dyn CustomCommandModel],
    mutated_keys: &mut BTreeSet<(DbId, Vec<u8>)>,
    mutated_dbs: &mut BTreeSet<DbId>,
    mutated_all_dbs: &mut bool,
) {
    let (Some(key), Some(group), Some(consumer)) = (
        sub_args.first().map(ByteStr::as_bytes),
        sub_args.get(1).map(ByteStr::as_bytes),
        sub_args.get(2).map(ByteStr::as_bytes),
    ) else {
        return;
    };
    let (claimed, deleted, deleted_ids) = match sub_reply {
        RespValue::Array { elements } if elements.len() >= 2 => {
            let claimed = match &elements[1] {
                RespValue::Array { elements: e } => e.len(),
                _ => 0,
            };
            let mut deleted_ids: BTreeSet<&[u8]> = BTreeSet::new();
            let deleted = match elements.get(2) {
                Some(RespValue::Array { elements: d }) => {
                    for elem in d {
                        if let Some(b) = elem.as_bulk() {
                            deleted_ids.insert(b.as_bytes());
                        }
                    }
                    d.len()
                }
                _ => 0,
            };
            (claimed, deleted, deleted_ids)
        }
        _ => return,
    };
    let prev_was_createconsumer = *trace_pos > 0
        && records.get(*trace_pos - 1).is_some_and(|prev| {
            record_is_xgroup_createconsumer(prev, cur_db, key, group, consumer)
        });
    if prev_was_createconsumer {
        return;
    }
    let expected_total = claimed + deleted;
    let mut consumed = 1usize;
    while consumed < expected_total && *trace_pos < records.len() {
        let r = &records[*trace_pos];
        if r.db != cur_db || r.cause == MutateCause::Internal {
            break;
        }
        let rcmd = r
            .argv
            .first()
            .and_then(|a| cmd_to_upper(a.as_bytes()))
            .unwrap_or_default();
        // Valkey propagates dangling PEL deletions in `XAUTOCLAIM` with `nack->consumer` (the
        // previous owner, `t_stream.c:3618`), whereas live claims carry the caller `consumer`.
        let consumer_or_deleted_matches = r.argv.get(3).map(ByteStr::as_bytes) == Some(consumer)
            || r.argv
                .get(5)
                .map(ByteStr::as_bytes)
                .is_some_and(|id| deleted_ids.contains(id));
        if rcmd != "XCLAIM"
            || r.argv.get(1).map(ByteStr::as_bytes) != Some(key)
            || r.argv.get(2).map(ByteStr::as_bytes) != Some(group)
            || !consumer_or_deleted_matches
        {
            break;
        }
        record_mutated_keys(r, mutated_keys, mutated_dbs, mutated_all_dbs);
        let _ = apply_propagated_argv(cur_state, r.db, &r.argv, wall_ms, custom_models);
        *trace_pos += 1;
        consumed += 1;
    }
    // Valkey #4961: when `XAUTOCLAIM` claims 0 live entries (e.g. only deleting dangling PEL
    // entries) for a newly created consumer, it appends `XGROUP CREATECONSUMER`.
    if claimed == 0 && *trace_pos < records.len() {
        let r = &records[*trace_pos];
        if record_is_xgroup_createconsumer(r, cur_db, key, group, consumer) {
            record_mutated_keys(r, mutated_keys, mutated_dbs, mutated_all_dbs);
            let _ = apply_propagated_argv(cur_state, r.db, &r.argv, wall_ms, custom_models);
            *trace_pos += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn consume_spop_extra_records(
    cur_db: DbId,
    sub_args: &[ByteStr],
    sub_reply: &RespValue,
    first_rec_argv: &[ByteStr],
    records: &[crate::durability::MutateSubOp],
    trace_pos: &mut usize,
    cur_state: &mut KvState,
    wall_ms: i64,
    custom_models: &[&dyn CustomCommandModel],
    mutated_keys: &mut BTreeSet<(DbId, Vec<u8>)>,
    mutated_dbs: &mut BTreeSet<DbId>,
    mutated_all_dbs: &mut bool,
) {
    let first_cmd = first_rec_argv
        .first()
        .and_then(|a| cmd_to_upper(a.as_bytes()))
        .unwrap_or_default();
    if first_cmd != "SREM" {
        return;
    }
    let popped_count = match sub_reply {
        RespValue::Array { elements } => elements.len(),
        RespValue::Bulk { .. } => 1,
        _ => return,
    };
    let mut removed = first_rec_argv.len().saturating_sub(2);
    while removed < popped_count && *trace_pos < records.len() {
        let r = &records[*trace_pos];
        if r.db != cur_db || r.cause == MutateCause::Internal {
            break;
        }
        let rcmd = r
            .argv
            .first()
            .and_then(|a| cmd_to_upper(a.as_bytes()))
            .unwrap_or_default();
        if rcmd != "SREM" || r.argv.get(1) != sub_args.first() {
            break;
        }
        removed += r.argv.len().saturating_sub(2);
        record_mutated_keys(r, mutated_keys, mutated_dbs, mutated_all_dbs);
        let _ = apply_propagated_argv(cur_state, r.db, &r.argv, wall_ms, custom_models);
        *trace_pos += 1;
    }
}

pub(super) fn is_control_or_admin_cmd(cmd_upper: &str) -> bool {
    matches!(
        cmd_upper,
        "PING"
            | "ECHO"
            | "SELECT"
            | "CLIENT"
            | "HELLO"
            | "AUTH"
            | "INFO"
            | "CONFIG"
            | "SAVE"
            | "BGSAVE"
            | "BGREWRITEAOF"
            | "WAIT"
            | "WAITAOF"
            | "PUBLISH"
            | "SPUBLISH"
            | "SUBSCRIBE"
            | "UNSUBSCRIBE"
            | "PSUBSCRIBE"
            | "PUNSUBSCRIBE"
            | "SSUBSCRIBE"
            | "SUNSUBSCRIBE"
            | "MONITOR"
            | "DEBUG"
            | "REPLICAOF"
            | "SLAVEOF"
            | "READONLY"
            | "READWRITE"
            | "WATCH"
            | "UNWATCH"
            | "DISCARD"
            | "RESET"
            | "QUIT"
            | "SHUTDOWN"
            | "TIME"
            | "LASTSAVE"
            | "ROLE"
            | "COMMAND"
            | "ACL"
            | "SLOWLOG"
            | "LATENCY"
            | "MEMORY"
            | "OBJECT"
            | "MODULE"
            | "REPLCONF"
    )
}

pub(super) fn xautoclaim_reply_is_empty(reply: &RespValue) -> bool {
    matches!(
        reply,
        RespValue::Array { elements }
            if elements.len() == 3
                && matches!(&elements[1], RespValue::Array { elements: e } if e.is_empty())
                && matches!(&elements[2], RespValue::Array { elements: e } if e.is_empty())
    )
}

pub(super) fn is_potentially_noop_write_reply(
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
) -> bool {
    match cmd_upper {
        "SET" => {
            let mut has_cond = false;
            let mut has_get = false;
            let mut has_abs_ttl = false;
            for a in args.get(2..).unwrap_or(&[]) {
                if let Some(s) = a.as_str() {
                    if s.eq_ignore_ascii_case("NX") || s.eq_ignore_ascii_case("XX") {
                        has_cond = true;
                    } else if s.eq_ignore_ascii_case("GET") {
                        has_get = true;
                    } else if s.eq_ignore_ascii_case("EXAT") || s.eq_ignore_ascii_case("PXAT") {
                        has_abs_ttl = true;
                    }
                }
            }
            (has_cond && (reply.is_nil() || (has_get && reply.as_bulk().is_some())))
                || (has_abs_ttl
                    && ((!has_get
                        && matches!(reply, RespValue::Status { val } if val.as_bytes().eq_ignore_ascii_case(b"OK")))
                        || (has_get && reply.is_nil())))
        }
        "RENAME" => args.len() == 2 && args[0] == args[1],
        "DEL" | "UNLINK" | "RENAMENX" | "COPY" | "MOVE" | "SETNX" | "MSETNX" | "MSETEX"
        | "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" | "LPUSHX" | "RPUSHX"
        | "LREM" | "HSET" | "HSETNX" | "HDEL" | "SADD" | "SREM" | "SMOVE" | "SUNIONSTORE"
        | "SINTERSTORE" | "SDIFFSTORE" | "ZUNIONSTORE" | "ZINTERSTORE" | "ZDIFFSTORE" | "ZADD"
        | "ZREM" | "ZREMRANGEBYRANK" | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" | "XDEL" | "XTRIM"
        | "XACK" | "XGROUP" | "BITOP" | "GEOADD" | "GEOSEARCHSTORE" | "PFADD" | "SORT" => {
            reply.as_int() == Some(0) || reply.is_nil()
        }
        "LINSERT" => matches!(reply.as_int(), Some(0 | -1)),
        "SETBIT" => matches!(reply.as_int(), Some(0 | 1)),
        "BITFIELD" => matches!(reply, RespValue::Array { .. }),
        "PFCOUNT" => reply.as_int().is_some(),
        "RESTORE" => {
            matches!(reply, RespValue::Status { val } if val.as_bytes().eq_ignore_ascii_case(b"OK"))
        }
        "SETRANGE" => args.get(2).is_some_and(ByteStr::is_empty) && reply.as_int().is_some(),
        "GETDEL" | "GETEX" | "LPOP" | "RPOP" | "LMOVE" | "RPOPLPUSH" | "SPOP" | "XADD"
        | "XREADGROUP" => {
            reply.is_nil()
                || matches!(reply, RespValue::Array { elements } if elements.is_empty())
                || (cmd_upper == "GETEX" && reply.as_bulk().is_some())
                || (cmd_upper == "XREADGROUP"
                    && !args.iter().any(|a| a.as_bytes() == b">")
                    && matches!(reply, RespValue::Array { .. } | RespValue::Map { .. }))
        }
        "BLPOP" | "BRPOP" | "BLMOVE" | "BRPOPLPUSH" | "BZPOPMIN" | "BZPOPMAX" | "BZMPOP"
        | "ZMPOP" | "LMPOP" => reply.is_nil(),
        "ZPOPMIN" | "ZPOPMAX" | "XCLAIM" => {
            matches!(reply, RespValue::Array { elements } if elements.is_empty())
        }
        "XAUTOCLAIM" => xautoclaim_reply_is_empty(reply),
        "HSETEX" => {
            reply.as_int() == Some(0) || (reply.as_int() == Some(1) && hsetex_has_expiry(args))
        }
        "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" => {
            matches!(
                reply,
                RespValue::Array { elements }
                    if !elements.is_empty()
                        && elements.iter().all(|e| matches!(e.as_int(), Some(-2 | 0)))
            )
        }
        "HPERSIST" => {
            matches!(
                reply,
                RespValue::Array { elements }
                    if !elements.is_empty()
                        && elements.iter().all(|e| matches!(e.as_int(), Some(-2 | -1)))
            )
        }
        "HGETDEL" => {
            matches!(
                reply,
                RespValue::Array { elements } if elements.iter().all(RespValue::is_nil)
            )
        }
        "HGETEX" => {
            matches!(
                reply,
                RespValue::Array { elements }
                    if elements.iter().all(RespValue::is_nil)
                        || (hgetex_has_persist(args)
                            && elements.iter().all(|e| e.is_nil() || e.as_bulk().is_some()))
            )
        }
        "LTRIM" => {
            matches!(reply, RespValue::Status { val } if val.as_bytes().eq_ignore_ascii_case(b"OK"))
        }
        "FLUSHDB" | "FLUSHALL" | "SWAPDB" => {
            matches!(reply, RespValue::Status { val } if val.as_bytes().eq_ignore_ascii_case(b"OK"))
        }
        _ => false,
    }
}
