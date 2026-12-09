// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `AckedDurable` safety invariant (Blind Spot #3):
//!
//! - **Part A:** Every acknowledged (`Ok`) write matched to an `ExecutionUnit` under
//!   `appendonly yes` + `appendfsync always` must become durable (`durable_us <= complete_us`)
//!   before Valkey replies and must survive every subsequent crash/final snapshot.
//! - **Part B (`SWAPDB`-aware per-DB/per-key preload timeline):** When `workload.preload.enabled`
//!   is set, tracks each preloaded `(cur_db, key, expected_bytes)` across `SWAPDB` permutations
//!   and only untracks a key when an explicit mutation targets that exact `(cur_db, key)`,
//!   `FLUSHDB` runs on `cur_db`, or `FLUSHALL` runs.

use crate::durability::{
    is_aof_wait_rewrite_eu, is_pubsub_only_eu, is_readonly_pfcount_eu, DurableSnapshot,
    ExecutionUnit, MutateSubOp, NodeTimeline,
};
use crate::kv_model::{parse_valkey_i64, DbId, ExecutionUnitId, KvValue};
use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use dst_schema::{ByteStr, ClientHistoryRecord, ClientOutcome, PreloadSpec, RespValue};
use std::collections::{BTreeMap, BTreeSet};

/// Verifies crash durability of acknowledged `appendfsync always` writes and preloaded keys.
pub struct AckedDurable;

impl Invariant for AckedDurable {
    fn name(&self) -> &'static str {
        "AckedDurable"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        let nodes_with_simdisk: BTreeSet<&str> = ctx
            .disk_events
            .iter()
            .map(|ev| ev.node_id.as_str())
            .collect();

        // Track `(node_id, op_id, snap_id)` already reported in Part A to avoid duplicates in Part B.
        let mut reported_op_snap: BTreeSet<(String, u64, String)> = BTreeSet::new();

        // Part A: Acknowledged writes under `appendonly yes` + `appendfsync always`.
        for op in ctx.client_ops {
            if op.outcome != ClientOutcome::Ok {
                continue;
            }
            let Some(eu_id) = ctx
                .matched_eu_for_attempt(op.op_id, op.attempt)
                .or_else(|| ctx.matched_eu(op.op_id))
            else {
                continue;
            };
            let Some(timeline) = ctx.nodes.get(&eu_id.node_id) else {
                continue;
            };
            let Some(eu) = timeline.unit(&eu_id) else {
                continue;
            };
            if !eu.appendonly_on
                || eu.appendfsync_mode != "always"
                || is_readonly_pfcount_eu(eu)
                || is_pubsub_only_eu(eu)
            {
                continue;
            }

            let wait_rewrite = is_aof_wait_rewrite_eu(eu);
            let comp_us = op.complete_us.unwrap_or(op.invoke_us);
            let has_simdisk = nodes_with_simdisk.contains(eu_id.node_id.as_str());

            // During `AOF_WAIT_REWRITE` (`CONFIG SET appendonly yes` initial async rewrite),
            // writes append to `temp-appendonly.aof.incr` and intentionally become crash-durable
            // only once the rewrite commits `appendonly.aof.manifest` (not before client reply).
            if !wait_rewrite && has_simdisk && eu.durable_us.is_none_or(|dur_us| dur_us > comp_us) {
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "acked write op_id={} ({}) under appendfsync=always replied at {}us before durable_us={:?}",
                        op.op_id,
                        op.cmd.to_lossy_string(),
                        comp_us,
                        eu.durable_us
                    ),
                    node_id: Some(eu_id.node_id.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu_id.clone()),
                    evidence: serde_json::json!({
                        "complete_us": comp_us,
                        "durable_us": eu.durable_us,
                        "appendfsync_mode": eu.appendfsync_mode,
                        "cmd": op.cmd.to_lossy_string(),
                    }),
                });
            }

            for snap in &timeline.snapshots {
                if snap.t_us < eu.t_us {
                    continue;
                }
                if wait_rewrite && has_simdisk && eu.durable_us.is_none_or(|d| snap.t_us < d) {
                    continue;
                }
                if !snap.surviving_eus.contains(&eu.id) {
                    reported_op_snap.insert((
                        eu_id.node_id.clone(),
                        op.op_id,
                        snap.snap_id.clone(),
                    ));
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "acked write op_id={} ({}) under appendfsync=always was lost in snapshot `{}`",
                            op.op_id,
                            op.cmd.to_lossy_string(),
                            snap.snap_id
                        ),
                        node_id: Some(eu_id.node_id.clone()),
                        op_id: Some(op.op_id),
                        eu_id: Some(eu_id.clone()),
                        evidence: serde_json::json!({
                            "snap_id": snap.snap_id,
                            "snap_t_us": snap.t_us,
                            "complete_us": comp_us,
                            "durable_us": eu.durable_us,
                            "crash_policy": snap.crash_policy,
                        }),
                    });
                    break;
                }
            }
        }

        // Part B: SWAPDB-aware per-DB/per-key preload durability timeline (Blind Spot #3).
        if ctx.workload.preload.enabled {
            check_preload_timeline(ctx, &nodes_with_simdisk, &reported_op_snap, out);
        }
    }
}

#[derive(Clone, Debug)]
struct PreloadItem {
    node_id: String,
    op_id: u64,
    initial_db: DbId,
    key: Vec<u8>,
    expected_bytes: Vec<u8>,
    complete_us: u64,
    eu_id: Option<ExecutionUnitId>,
}

fn check_preload_timeline(
    ctx: &CheckContext<'_>,
    nodes_with_simdisk: &BTreeSet<&str>,
    reported_op_snap: &BTreeSet<(String, u64, String)>,
    out: &mut ViolationSink,
) {
    let items = collect_preload_items(ctx);
    if items.is_empty() {
        return;
    }

    let mut by_node: BTreeMap<String, Vec<PreloadItem>> = BTreeMap::new();
    for item in items {
        by_node.entry(item.node_id.clone()).or_default().push(item);
    }

    for (node_id, node_items) in by_node {
        let Some(timeline) = ctx.nodes.get(&node_id) else {
            continue;
        };
        if timeline.snapshots.is_empty() {
            continue;
        }
        let has_simdisk = nodes_with_simdisk.contains(node_id.as_str());

        for item in &node_items {
            let preload_eu = item.eu_id.as_ref().and_then(|id| timeline.unit(id));
            let preload_order_key = preload_eu.map(|eu| (eu.id.boot_id, eu.id.eu_idx));
            let preload_last_seq = preload_eu.map(|eu| (eu.id.boot_id, eu.last_seq));

            let preload_cut_t_us = preload_eu.map_or(item.complete_us, |eu| eu.t_us);
            for snap in &timeline.snapshots {
                if snap.t_us < preload_cut_t_us {
                    continue;
                }

                // Only enforce preload persistence once the preload write was expected to be
                // durable (explicitly fsynced/snapshotted by `snap.t_us`, or `appendfsync always`,
                // or non-simdisk test).
                let expected_durable = match preload_eu {
                    Some(eu) => {
                        eu.durable_us.is_some_and(|d| d <= snap.t_us)
                            || (eu.appendonly_on && eu.appendfsync_mode == "always")
                            || !has_simdisk
                    }
                    None => !has_simdisk || timeline.appendonly,
                };
                if !expected_durable {
                    continue;
                }

                let Some(cur_db) = trace_preload_db_in_snapshot(
                    timeline,
                    snap,
                    item,
                    preload_order_key,
                    preload_last_seq,
                ) else {
                    // Explicitly removed or mutated by a surviving EU before this snapshot.
                    continue;
                };

                let intact = match snap.predicted_state.get(cur_db, &item.key) {
                    Some(entry) => match &entry.value {
                        KvValue::String(bytes) => bytes == &item.expected_bytes,
                        _ => false,
                    },
                    None => false,
                };

                if !intact {
                    if reported_op_snap.contains(&(
                        node_id.clone(),
                        item.op_id,
                        snap.snap_id.clone(),
                    )) {
                        break;
                    }
                    let observed_type = snap
                        .predicted_state
                        .get(cur_db, &item.key)
                        .map(|e| e.value.type_name());
                    out.emit(Violation {
                        invariant: "AckedDurable",
                        category: InvariantCategory::Safety,
                        message: format!(
                            "preloaded key {:?} (op_id={}, initial_db={}, cur_db={cur_db}) missing or corrupted in snapshot `{}`",
                            ByteStr::from(item.key.as_slice()).to_lossy_string(),
                            item.op_id,
                            item.initial_db,
                            snap.snap_id
                        ),
                        node_id: Some(node_id.clone()),
                        op_id: Some(item.op_id),
                        eu_id: item.eu_id.clone(),
                        evidence: serde_json::json!({
                            "snap_id": snap.snap_id,
                            "snap_t_us": snap.t_us,
                            "initial_db": item.initial_db,
                            "cur_db": cur_db,
                            "key": ByteStr::from(item.key.as_slice()),
                            "expected_len": item.expected_bytes.len(),
                            "observed_type": observed_type,
                            "crash_policy": snap.crash_policy,
                        }),
                    });
                    break;
                }
            }
        }
    }
}

fn collect_preload_items(ctx: &CheckContext<'_>) -> Vec<PreloadItem> {
    let preload = &ctx.workload.preload;
    let start_us = ctx.workload.timing.start_ms.saturating_mul(1_000);
    let mut seen: BTreeSet<(String, Vec<u8>)> = BTreeSet::new();
    let mut items = Vec::new();

    for op in ctx.client_ops {
        if op.outcome != ClientOutcome::Ok {
            continue;
        }
        if !is_preload_set_op(op, preload, start_us) {
            continue;
        }
        let key = op.args[0].as_bytes().to_vec();
        if !seen.insert((op.target_node.clone(), key.clone())) {
            continue;
        }
        let eu_id = ctx
            .matched_eu_for_attempt(op.op_id, op.attempt)
            .or_else(|| ctx.matched_eu(op.op_id));
        items.push(PreloadItem {
            node_id: op.target_node.clone(),
            op_id: op.op_id,
            initial_db: op.db,
            key,
            expected_bytes: op.args[1].as_bytes().to_vec(),
            complete_us: op.complete_us.unwrap_or(op.invoke_us),
            eu_id,
        });
    }

    items
}

fn is_preload_set_op(op: &ClientHistoryRecord, preload: &PreloadSpec, start_us: u64) -> bool {
    if preload.target_node != "by_slot" && op.target_node != preload.target_node {
        return false;
    }
    if op.db != preload.db {
        return false;
    }
    if !op.cmd.as_bytes().eq_ignore_ascii_case(b"SET") || op.args.len() < 2 {
        return false;
    }
    let reply_ok = matches!(
        &op.reply,
        Some(RespValue::Status { val }) if val.as_bytes().eq_ignore_ascii_case(b"OK")
    );
    if !reply_ok {
        return false;
    }
    let key = op.args[0].as_bytes();
    if !preload.key_prefix.is_empty() {
        matches_preload_prefix(key, preload.key_prefix.as_bytes())
    } else {
        start_us > 0 && op.invoke_us < start_us
    }
}

fn matches_preload_prefix(key: &[u8], prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if key.starts_with(prefix) {
        return true;
    }
    // Support hash-tagged preload keys formatted as `{tag}:<prefix><idx>`.
    if key.starts_with(b"{") {
        if let Some(close) = key.iter().position(|&b| b == b'}') {
            if key.get(close + 1) == Some(&b':') {
                return key[close + 2..].starts_with(prefix);
            }
        }
    }
    false
}

/// Walks all surviving EUs in `snap` strictly after the preload write (or after the latest
/// covered `ReplSync { full_sync: true }` that replaced the node's DB state), following `SWAPDB`
/// permutations and returning `Some(cur_db)` iff `(cur_db, key)` was never explicitly
/// mutated or removed, or `None` if it was explicitly mutated/removed.
fn trace_preload_db_in_snapshot(
    timeline: &NodeTimeline,
    snap: &DurableSnapshot,
    item: &PreloadItem,
    preload_order_key: Option<(u32, usize)>,
    preload_last_seq: Option<(u32, u64)>,
) -> Option<DbId> {
    let mut cur_db = item.initial_db;

    // If a `FULLRESYNC` covered by `snap` replaced this node's DB strictly after the preload
    // write (for example, after failover + demotion + crash + resync from a primary that ran
    // `SWAPDB` while this node was offline), re-anchor `cur_db` from the reconstructed post-sync
    // `KvState` and only replay surviving EUs strictly after that full sync.
    let latest_post_preload_fs = timeline
        .repl_syncs
        .iter()
        .filter(|rs| {
            rs.full_sync
                && snap.covered_full_syncs.contains(&(rs.boot_id, rs.seq))
                && match preload_last_seq {
                    Some((pb, pseq)) => (rs.boot_id, rs.seq) > (pb, pseq),
                    None => rs.t_us > item.complete_us,
                }
        })
        .max_by_key(|rs| (rs.boot_id, rs.seq));

    let mut after_fs_cut: Option<(u32, u64)> = None;
    if let Some(rs) = latest_post_preload_fs {
        if let Some(&s_idx) = timeline.full_sync_state_indices.get(&(rs.boot_id, rs.seq)) {
            if let Some(fs_state) = timeline.states.get(s_idx) {
                let mut found_db: Option<DbId> = None;
                for d in 0..timeline.dbnum {
                    if let Some(entry) = fs_state.get(d, &item.key) {
                        if matches!(&entry.value, KvValue::String(b) if b == &item.expected_bytes) {
                            found_db = Some(d);
                            break;
                        }
                    }
                }
                if let Some(d) = found_db {
                    cur_db = d;
                    after_fs_cut = Some((rs.boot_id, rs.seq));
                }
            }
        }
    }

    let mut surviving_units: Vec<&ExecutionUnit> = timeline
        .units
        .iter()
        .filter(|eu| snap.surviving_eus.contains(&eu.id))
        .filter(|eu| match after_fs_cut {
            Some((fb, fseq)) => (eu.id.boot_id, eu.first_seq) > (fb, fseq),
            None => match preload_order_key {
                Some(pk) => (eu.id.boot_id, eu.id.eu_idx) > pk,
                None => eu.t_us > item.complete_us,
            },
        })
        .collect();
    surviving_units.sort_by_key(|eu| (eu.id.boot_id, eu.id.eu_idx));

    for eu in surviving_units {
        for sub in &eu.records {
            match apply_sub_to_preload_key(sub, cur_db, &item.key) {
                PreloadTransition::Unaffected => {}
                PreloadTransition::MovedToDb(new_db) => cur_db = new_db,
                PreloadTransition::RemovedOrMutated => return None,
            }
        }
    }

    Some(cur_db)
}

enum PreloadTransition {
    Unaffected,
    MovedToDb(DbId),
    RemovedOrMutated,
}

fn apply_sub_to_preload_key(sub: &MutateSubOp, cur_db: DbId, key: &[u8]) -> PreloadTransition {
    let Some(cmd_raw) = sub.argv.first().and_then(ByteStr::as_str) else {
        return PreloadTransition::Unaffected;
    };
    let cmd = cmd_raw.to_ascii_uppercase();
    let args = &sub.argv[1..];

    match cmd.as_str() {
        "SWAPDB" => {
            if args.len() == 2 {
                if let (Some(a), Some(b)) = (
                    parse_valkey_i64(args[0].as_bytes()).and_then(|v| u32::try_from(v).ok()),
                    parse_valkey_i64(args[1].as_bytes()).and_then(|v| u32::try_from(v).ok()),
                ) {
                    if cur_db == a {
                        return PreloadTransition::MovedToDb(b);
                    } else if cur_db == b {
                        return PreloadTransition::MovedToDb(a);
                    }
                }
            }
            PreloadTransition::Unaffected
        }
        "FLUSHALL" => PreloadTransition::RemovedOrMutated,
        "FLUSHDB" => {
            if sub.db == cur_db {
                PreloadTransition::RemovedOrMutated
            } else {
                PreloadTransition::Unaffected
            }
        }
        "COPY" => {
            // Only the destination `(dst_db, dst)` is overwritten; reading `src` does not mutate it.
            if args.len() >= 2 {
                let dst = args[1].as_bytes();
                let mut dst_db = sub.db;
                let mut i = 2;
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
                if dst_db == cur_db && dst == key {
                    return PreloadTransition::RemovedOrMutated;
                }
            }
            PreloadTransition::Unaffected
        }
        "MOVE" => {
            if (args.len() == 2 || args.len() == 3) && args[0].as_bytes() == key {
                let dst_db =
                    parse_valkey_i64(args[1].as_bytes()).and_then(|v| u32::try_from(v).ok());
                if sub.db == cur_db || dst_db == Some(cur_db) {
                    return PreloadTransition::RemovedOrMutated;
                }
            }
            PreloadTransition::Unaffected
        }
        "RENAME" | "RENAMENX" => {
            if sub.db == cur_db
                && args.len() == 2
                && (args[0].as_bytes() == key || args[1].as_bytes() == key)
            {
                PreloadTransition::RemovedOrMutated
            } else {
                PreloadTransition::Unaffected
            }
        }
        "DEL" | "UNLINK" => {
            if sub.db == cur_db && args.iter().any(|a| a.as_bytes() == key) {
                PreloadTransition::RemovedOrMutated
            } else {
                PreloadTransition::Unaffected
            }
        }
        "MSET" | "MSETNX" | "MSETEX" => {
            if sub.db == cur_db && args.chunks(2).any(|c| c[0].as_bytes() == key) {
                PreloadTransition::RemovedOrMutated
            } else {
                PreloadTransition::Unaffected
            }
        }
        "LMOVE" | "RPOPLPUSH" | "SMOVE" => {
            if sub.db == cur_db
                && args.len() >= 2
                && (args[0].as_bytes() == key || args[1].as_bytes() == key)
            {
                PreloadTransition::RemovedOrMutated
            } else {
                PreloadTransition::Unaffected
            }
        }
        "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" => {
            if sub.db == cur_db && args.first().is_some_and(|a| a.as_bytes() == key) {
                PreloadTransition::RemovedOrMutated
            } else {
                PreloadTransition::Unaffected
            }
        }
        "SELECT" | "PING" | "PUBLISH" | "SPUBLISH" | "CONFIG" | "CLIENT" | "WAIT" | "WAITAOF"
        | "BGSAVE" | "BGREWRITEAOF" | "SAVE" | "MULTI" | "EXEC" | "DISCARD" | "REPLCONF"
        | "SCRIPT" | "FUNCTION" | "DEBUG" | "CLUSTER" | "READONLY" | "READWRITE" | "AUTH"
        | "HELLO" => PreloadTransition::Unaffected,
        _ => {
            // Single-key mutations (SET, EXPIRE, PEXPIREAT, PERSIST, APPEND, INCR, HSET, ...):
            // key is args[0] on `sub.db`.
            if sub.db == cur_db && args.first().is_some_and(|a| a.as_bytes() == key) {
                PreloadTransition::RemovedOrMutated
            } else {
                PreloadTransition::Unaffected
            }
        }
    }
}
