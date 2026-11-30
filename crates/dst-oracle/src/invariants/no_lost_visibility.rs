// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `NoLostVisibility` safety invariant (Blind Spot #2):
//!
//! - **Part A:** Any `Ok` read that observed a durable write (`appendfsync always` or
//!   `durable_us <= complete_us`) must not have that producing write vanish in a subsequent
//!   crash/final snapshot.
//! - **Part B (Lossless 100% side-effect corroboration):** Verifies every non-bookkeeping
//!   `MONITOR` frame (across all command families, including `DEL`, `PEXPIRE`, `COPY`, `MOVE`,
//!   `EXEC`, and arbitrary-arity `MGET`), `KeyspaceNotify`, and `TrackingInvalidation` frame
//!   against executed `ExecutionUnit`s and non-`Failed` client operations.

use crate::durability::{
    is_aof_wait_rewrite_eu, is_pubsub_only_eu, is_readonly_pfcount_eu, ExecutionUnit, NodeTimeline,
};
use crate::kv_model::bitmap::{bitfield_is_plausible_unknown_noop, bitfield_is_pure_read};
use crate::kv_model::hash::{
    hgetex_has_persist, hgetex_is_pure_read, hsetex_has_expiry,
    is_plausible_unknown_noop as hash_is_plausible_unknown_noop,
};
use crate::kv_model::sort::sort_is_pure_read;
use crate::kv_model::{is_valid_noop_write_reply, DbId, ExecutionUnitId, KvState};
use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use dst_schema::{
    ByteStr, ClientHistoryRecord, ClientOutcome, EndpointSelector, MutateCause, ObserverPoolSpec,
    RespValue, SideEffectKind, SideEffectRecord,
};
use std::collections::{BTreeMap, BTreeSet};

/// Per-observer keyspace notification cursor: `(db, key, event) -> (timeline_idx, used_count_on_eu)`.
type KeyspaceCursor = BTreeMap<(DbId, Vec<u8>, Vec<u8>), (usize, usize)>;

/// Per-observer tracking invalidation cursor: `key -> min_unconsumed_timeline_idx`.
type TrackingCursor = BTreeMap<Vec<u8>, usize>;

/// Per-observer active `WATCH` state tracked by `client_addr`: `(boot_id, watch_recv_us, keys)`.
type MonitorWatchMap = BTreeMap<String, (Option<u32>, u64, Vec<Vec<u8>>)>;

/// Active outer `EVAL*`/`FCALL*` execution tracked per `(node_id, observer_id)` so immediately
/// following `[db lua]` `MONITOR` frames emitted by inner `server.call()` calls are corroborated
/// 1-to-1 against the outer script's client op and `ExecutionUnit`.
struct ActiveLuaMonitorCtx {
    boot_id: Option<u32>,
    outer_op_id: u64,
    outer_outcome: ClientOutcome,
    outer_is_catalog: bool,
    outer_eu_id: Option<ExecutionUnitId>,
    used_sub_indices: BTreeSet<usize>,
}

/// Bookkeeping / administrative commands logged by `MONITOR` that do not touch keyspace state.
const IGNORED_MONITOR_CMDS: &[&str] = &[
    "ACL",
    "ASKING",
    "AUTH",
    "BGREWRITEAOF",
    "BGSAVE",
    "CLIENT",
    "CLUSTER",
    "COMMAND",
    "CONFIG",
    "DEBUG",
    "DISCARD",
    "ECHO",
    "FAILOVER",
    "FUNCTION",
    "HELLO",
    "INFO",
    "LASTSAVE",
    "LATENCY",
    "MEMORY",
    "MONITOR",
    "MULTI",
    "OBJECT",
    "PING",
    "PSUBSCRIBE",
    "PSYNC",
    "PUNSUBSCRIBE",
    "QUIT",
    "READONLY",
    "READWRITE",
    "REPLCONF",
    "REPLICAOF",
    "RESET",
    "ROLE",
    "SAVE",
    "SCRIPT",
    "SELECT",
    "SHUTDOWN",
    "SLAVEOF",
    "SLOWLOG",
    "SSUBSCRIBE",
    "SUBSCRIBE",
    "SUNSUBSCRIBE",
    "SYNC",
    "TIME",
    "UNSUBSCRIBE",
    "UNWATCH",
    "WAIT",
    "WAITAOF",
    "WATCH",
];

/// Verifies that observed reads and side-effect frames never reveal phantom, rejected, or
/// subsequently lost durable mutations.
pub struct NoLostVisibility;

impl Invariant for NoLostVisibility {
    fn name(&self) -> &'static str {
        "NoLostVisibility"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        check_observed_read_survival(ctx, out);
        check_side_effect_corroboration(ctx, out);
    }
}

fn check_observed_read_survival(ctx: &CheckContext<'_>, out: &mut ViolationSink) {
    for op in ctx.client_ops {
        if op.outcome != ClientOutcome::Ok {
            continue;
        }
        let comp_us = op.complete_us.unwrap_or(op.invoke_us);
        for src_eu_id in ctx.read_source_eus(op.op_id) {
            let Some(timeline) = ctx.nodes.get(&src_eu_id.node_id) else {
                continue;
            };
            let Some(src_eu) = timeline.unit(src_eu_id) else {
                continue;
            };
            if is_readonly_pfcount_eu(src_eu) {
                continue;
            }
            let must_survive = (src_eu.appendonly_on
                && src_eu.appendfsync_mode == "always"
                && !is_aof_wait_rewrite_eu(src_eu))
                || src_eu.durable_us.is_some_and(|d| d <= comp_us);
            if !must_survive {
                continue;
            }
            for snap in &timeline.snapshots {
                if snap.t_us < src_eu.t_us {
                    continue;
                }
                if !snap.surviving_eus.contains(&src_eu.id) {
                    out.emit(Violation {
                        invariant: "NoLostVisibility",
                        category: InvariantCategory::Safety,
                        message: format!(
                            "read op_id={} observed durable write {:?} at {}us which vanished in snapshot `{}`",
                            op.op_id, src_eu.id, comp_us, snap.snap_id
                        ),
                        node_id: Some(src_eu_id.node_id.clone()),
                        op_id: Some(op.op_id),
                        eu_id: Some(src_eu_id.clone()),
                        evidence: serde_json::json!({
                            "snap_id": snap.snap_id,
                            "snap_t_us": snap.t_us,
                            "read_complete_us": comp_us,
                            "src_durable_us": src_eu.durable_us,
                            "appendfsync_mode": src_eu.appendfsync_mode,
                        }),
                    });
                    break;
                }
            }
        }
    }
}

fn check_side_effect_corroboration(ctx: &CheckContext<'_>, out: &mut ViolationSink) {
    if ctx.side_effects.is_empty() {
        return;
    }

    // Group side-effect records by `(node_id, observer_id)` sorted by ascending `seq`.
    let mut grouped: BTreeMap<(&str, &str), Vec<&SideEffectRecord>> = BTreeMap::new();
    for se in ctx.side_effects {
        grouped
            .entry((se.node_id.as_str(), se.observer_id.as_str()))
            .or_default()
            .push(se);
    }
    for list in grouped.values_mut() {
        list.sort_by_key(|se| (se.seq, se.recv_us));
    }

    // Index client ops per node for fast per-observer matching.
    let mut ops_by_node: BTreeMap<&str, Vec<(usize, &ClientHistoryRecord)>> = BTreeMap::new();
    for (idx, op) in ctx.client_ops.iter().enumerate() {
        ops_by_node
            .entry(op.target_node.as_str())
            .or_default()
            .push((idx, op));
    }
    let matched_client_eus: BTreeSet<&ExecutionUnitId> = ctx
        .lin
        .matched_eu_by_attempt
        .values()
        .chain(ctx.lin.matched_eu_by_op.values())
        .collect();

    for ((node_id, observer_id), records) in grouped {
        let timeline = ctx.nodes.get(node_id);
        let node_ops = ops_by_node.get(node_id).map(Vec::as_slice).unwrap_or(&[]);

        // Per-observer 1-to-1 consumption tracking for MONITOR, KeyspaceNotify, and
        // TrackingInvalidation frames.
        let mut used_op_slots: BTreeSet<(usize, Option<usize>)> = BTreeSet::new();
        let mut used_unattributed_subs: BTreeSet<(ExecutionUnitId, usize)> = BTreeSet::new();
        // `(db, key, event) -> (timeline_idx, used_count_on_eu)` for KeyspaceNotify.
        let mut ks_cursor: KeyspaceCursor = BTreeMap::new();
        // `key -> min_unconsumed_timeline_idx` for TrackingInvalidation.
        let mut tr_cursor: TrackingCursor = BTreeMap::new();
        // `client_addr -> (boot_id, watch_recv_us, watched_keys)` for MONITOR WATCH/EXEC tracking.
        let mut monitor_watches: MonitorWatchMap = BTreeMap::new();
        // Active outer `EVAL*`/`FCALL*` context for immediately following `[db lua]` MONITOR frames.
        let mut active_lua_ctx: Option<ActiveLuaMonitorCtx> = None;

        for (rec_idx, se) in records.iter().enumerate() {
            match &se.kind {
                SideEffectKind::Monitor {
                    db,
                    client_addr,
                    argv,
                    ..
                } => {
                    let next_mon_same_client =
                        records[rec_idx + 1..]
                            .iter()
                            .find_map(|next_se| match &next_se.kind {
                                SideEffectKind::Monitor {
                                    client_addr: next_addr,
                                    argv: next_argv,
                                    ..
                                } if !client_addr.is_empty() && next_addr == client_addr => {
                                    Some(next_argv.as_slice())
                                }
                                _ => None,
                            });
                    check_monitor_frame(
                        ctx,
                        node_id,
                        observer_id,
                        se,
                        *db,
                        client_addr,
                        argv,
                        next_mon_same_client,
                        timeline,
                        node_ops,
                        &matched_client_eus,
                        &mut used_op_slots,
                        &mut used_unattributed_subs,
                        &mut monitor_watches,
                        &mut active_lua_ctx,
                        out,
                    );
                }
                SideEffectKind::KeyspaceNotify { db, key, event, .. } => {
                    check_keyspace_notify(
                        node_id,
                        se,
                        *db,
                        key,
                        event,
                        timeline,
                        node_ops,
                        &mut ks_cursor,
                        out,
                    );
                }
                SideEffectKind::TrackingInvalidation {
                    flush: false,
                    keys: Some(keys),
                    ..
                } => {
                    check_tracking_invalidation(
                        node_id,
                        se,
                        keys,
                        timeline,
                        node_ops,
                        &mut tr_cursor,
                        out,
                    );
                }
                SideEffectKind::TrackingInvalidation { .. }
                | SideEffectKind::PubSub { .. }
                | SideEffectKind::TrackingArm { .. }
                | SideEffectKind::PubSubSubscribeAck { .. }
                | SideEffectKind::ObserverDisconnect { .. } => {}
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_monitor_frame(
    ctx: &CheckContext<'_>,
    node_id: &str,
    observer_id: &str,
    se: &SideEffectRecord,
    db: DbId,
    client_addr: &str,
    argv: &[ByteStr],
    next_mon_same_client: Option<&[ByteStr]>,
    timeline: Option<&NodeTimeline>,
    node_ops: &[(usize, &ClientHistoryRecord)],
    matched_client_eus: &BTreeSet<&ExecutionUnitId>,
    used_op_slots: &mut BTreeSet<(usize, Option<usize>)>,
    used_unattributed_subs: &mut BTreeSet<(ExecutionUnitId, usize)>,
    monitor_watches: &mut MonitorWatchMap,
    active_lua_ctx: &mut Option<ActiveLuaMonitorCtx>,
    out: &mut ViolationSink,
) {
    let Some(cmd_raw) = argv.first() else {
        out.emit(Violation {
            invariant: "NoLostVisibility",
            category: InvariantCategory::Safety,
            message: format!(
                "MONITOR observer `{observer_id}` seq={} recorded empty argv on node `{node_id}`",
                se.seq
            ),
            node_id: Some(node_id.to_owned()),
            op_id: None,
            eu_id: None,
            evidence: serde_json::json!({
                "seq": se.seq,
                "observer_id": observer_id,
                "recv_us": se.recv_us,
                "db": db,
                "argv": argv,
            }),
        });
        return;
    };

    let cmd_upper = cmd_raw.to_lossy_string().to_ascii_uppercase();
    let active_boot_info = timeline.and_then(|tl| active_boot_at(tl, se.recv_us));
    let active_boot_id = active_boot_info.map(|(bid, _)| bid);

    // Inner `server.call()` commands from Lua scripts / Valkey Functions appear with
    // `client_addr == "lua"` immediately following their outer `EVAL*`/`FCALL*` frame.
    if client_addr == "lua" {
        check_lua_monitor_frame(
            node_id,
            observer_id,
            se,
            db,
            &cmd_upper,
            argv,
            active_boot_id,
            timeline,
            active_lua_ctx,
            out,
        );
        return;
    }
    *active_lua_ctx = None;

    if cmd_upper == "WATCH" && argv.len() >= 2 && !client_addr.is_empty() {
        let keys: Vec<Vec<u8>> = argv[1..].iter().map(|k| k.as_bytes().to_vec()).collect();
        let entry = monitor_watches
            .entry(client_addr.to_owned())
            .or_insert_with(|| (active_boot_id, se.recv_us, Vec::new()));
        if entry.0 != active_boot_id {
            *entry = (active_boot_id, se.recv_us, keys);
        } else {
            entry.1 = entry.1.min(se.recv_us);
            entry.2.extend(keys);
        }
        return;
    }
    if matches!(cmd_upper.as_str(), "UNWATCH" | "DISCARD") && !client_addr.is_empty() {
        monitor_watches.remove(client_addr);
        return;
    }
    let watched_for_exec = if cmd_upper == "EXEC" && !client_addr.is_empty() {
        monitor_watches
            .remove(client_addr)
            .filter(|(bid, _, _)| *bid == active_boot_id)
    } else {
        None
    };

    if IGNORED_MONITOR_CMDS
        .binary_search(&cmd_upper.as_str())
        .is_ok()
    {
        return;
    }

    // 0. For pure read commands (e.g. `GET`, `MGET`, `PTTL`), prefer matching a standalone
    //    unconsumed pure-read `ClientHistoryRecord` in the active boot before checking `MULTI`
    //    sub-ops, so a standalone `GET` never steals an unrelated `MULTI`'s `GET` sub-op.
    if is_pure_read_command(&cmd_upper, &argv[1..]) {
        for &(op_idx, op) in node_ops {
            if op.outcome == ClientOutcome::Failed
                || op.invoke_us > se.recv_us
                || op.db != db
                || op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI")
                || used_op_slots.contains(&(op_idx, None))
            {
                continue;
            }
            if let Some((_, boot_start_us)) = active_boot_info {
                if op.complete_us.is_some_and(|c| c < boot_start_us)
                    || op.disconnect_us.is_some_and(|d| d < boot_start_us)
                {
                    continue;
                }
            }
            if argv_matches_cmd_args(argv, &op.cmd, &op.args) {
                used_op_slots.insert((op_idx, None));
                maybe_arm_lua_ctx(active_lua_ctx, active_boot_id, &cmd_upper, op, None);
                return;
            }
        }
    }

    // 1. Prefer matching an executed (non-Failed) client op + ExecutionUnit pair.
    if let Some((op_idx, sub_slot, op, eu_id)) = find_matching_executed_client_op(
        ctx,
        timeline,
        db,
        argv,
        &cmd_upper,
        se.recv_us,
        node_ops,
        used_op_slots,
    ) {
        used_op_slots.insert((op_idx, sub_slot));
        maybe_arm_lua_ctx(
            active_lua_ctx,
            active_boot_id,
            &cmd_upper,
            op,
            Some(eu_id.clone()),
        );
        if let Some(tl) = timeline {
            if let Some(eu) = tl.unit(&eu_id) {
                check_monitor_eu_survived(
                    node_id,
                    observer_id,
                    se,
                    argv,
                    Some(op.op_id),
                    tl,
                    eu,
                    out,
                );
            }
        }
        return;
    }

    // 2. Next, check direct match against unattributed (non-client-matched) ExecutionUnits on `node_id`.
    if let Some(tl) = timeline {
        let is_peer = is_peer_node_addr(ctx, node_id, client_addr);
        if let Some((eu, sub_idx)) = find_matching_eu_sub(
            tl,
            db,
            argv,
            se.recv_us,
            is_peer,
            matched_client_eus,
            used_unattributed_subs,
        ) {
            used_unattributed_subs.insert((eu.id.clone(), sub_idx));
            check_monitor_eu_survived(node_id, observer_id, se, argv, None, tl, eu, out);
            return;
        }
        // 2b. Replicated `MULTI..EXEC` from a peer Valkey node (e.g. primary -> replica stream
        //     observed by `MONITOR` on a replica or demoted primary): Valkey feeds `EXEC` to
        //     `MONITOR` after the transaction's replicated sub-commands, while `eu.records` holds
        //     only the propagated write sub-ops. Match 1-to-1 against a `MutateCause::Repl` EU
        //     in the active boot and enforce durability survival on that EU.
        if cmd_upper == "EXEC" && argv.len() == 1 && is_peer {
            if let Some(eu) = find_matching_replicated_exec_eu(
                tl,
                db,
                se.recv_us,
                active_boot_id,
                matched_client_eus,
                used_unattributed_subs,
            ) {
                used_unattributed_subs.insert((eu.id.clone(), usize::MAX));
                check_monitor_eu_survived(node_id, observer_id, se, argv, None, tl, eu, out);
                return;
            }
        }
    }

    // 3. Check matching non-EU client ops (pure reads, valid 0-returning/noop writes, or Failed ops).
    let mut matched_failed: Option<(usize, Option<usize>, &ClientHistoryRecord)> = None;
    let mut matched_uncommitted: Option<(usize, Option<usize>, &ClientHistoryRecord)> = None;

    for &(op_idx, op) in node_ops {
        if op.invoke_us > se.recv_us || op.db != db {
            continue;
        }
        // Prevent a post-reboot MONITOR frame from stealing a completed pre-crash op or an EU
        // executed in an earlier boot incarnation (R6 Blocker 4).
        if let Some((active_boot, boot_start_us)) = active_boot_info {
            if op.complete_us.is_some_and(|c| c < boot_start_us)
                || op.disconnect_us.is_some_and(|d| d < boot_start_us)
            {
                continue;
            }
            if ctx
                .matched_eu_for_attempt(op.op_id, op.attempt)
                .or_else(|| ctx.matched_eu(op.op_id))
                .is_some_and(|eu_id| eu_id.boot_id != active_boot)
            {
                continue;
            }
        }
        let Some(sub_slot) = match_client_op_slot(op, argv, &cmd_upper, op_idx, used_op_slots)
        else {
            continue;
        };

        if op.outcome == ClientOutcome::Failed {
            matched_failed = Some((op_idx, sub_slot, op));
            continue;
        }

        // Pure read commands (including arbitrary-arity MGET, GET, HGET, LRANGE, PTTL, etc.).
        if is_pure_read_command(&cmd_upper, &argv[1..]) {
            used_op_slots.insert((op_idx, sub_slot));
            maybe_arm_lua_ctx(active_lua_ctx, active_boot_id, &cmd_upper, op, None);
            return;
        }

        // Non-mutating `Ok` conditional write (0-returning, Nil, or semantic error), or read-only/
        // WATCH-aborted/all-noop `Ok` MULTI/EXEC.
        if op.outcome == ClientOutcome::Ok && is_valid_non_mutating_ok_op(op, &cmd_upper, sub_slot)
        {
            used_op_slots.insert((op_idx, sub_slot));
            maybe_arm_lua_ctx(active_lua_ctx, active_boot_id, &cmd_upper, op, None);
            return;
        }

        // `Unknown` script/function (`EVAL*`/`FCALL*`) that errored before mutating (e.g.
        // `-ERR Function not found`, `-WRONGTYPE`, `-OOM`) or disconnected before reply.
        if op.outcome == ClientOutcome::Unknown
            && sub_slot.is_none()
            && is_script_monitor_cmd(&cmd_upper)
        {
            used_op_slots.insert((op_idx, sub_slot));
            maybe_arm_lua_ctx(active_lua_ctx, active_boot_id, &cmd_upper, op, None);
            return;
        }

        // `Unknown` conditionally-noop single write (e.g. `DEL missing_key` with disconnect before `:0`):
        // only excuse if the key state in `[op.invoke_us, se.recv_us]` genuinely supports a 0-effect no-op.
        if op.outcome == ClientOutcome::Unknown
            && sub_slot.is_none()
            && cmd_upper != "EXEC"
            && timeline.is_some_and(|tl| {
                is_plausible_unknown_noop_write(ctx, tl, op, &cmd_upper, se.recv_us)
            })
        {
            used_op_slots.insert((op_idx, sub_slot));
            return;
        }

        // `Unknown` aborted `EXEC` (e.g. client sent `[WATCH k;] MULTI; ...; EXEC` and closed the
        // connection before reading `Nil` or `-EXECABORT`): in Valkey (`src/multi.c:194-225`), an
        // executed `EXEC` synchronously feeds every queued sub-command to `MONITOR` immediately
        // after `EXEC` on the same `client_addr`, whereas an aborted `EXEC` (dirty `WATCH` or
        // pre-exec/queueing error like `-MISCONF`, `-OOM`, `-NOREPLICAS`, `-READONLY`) feeds
        // `EXEC` with zero sub-commands.
        if op.outcome == ClientOutcome::Unknown
            && sub_slot.is_none()
            && cmd_upper == "EXEC"
            && op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI")
        {
            let first_sub_ran = next_mon_same_client.is_some_and(|next_argv| {
                op.sub_ops
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .any(|sub| argv_matches_cmd_args(next_argv, &sub.cmd, &sub.args))
            });
            let had_queue_error = op
                .sub_ops
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|sub| matches!(sub.queue_reply, Some(RespValue::Error { .. })));
            let had_exec_abort_cause = watched_for_exec.is_some()
                || had_queue_error
                || timeline.is_some_and(|tl| {
                    tl.maxmemory > 0
                        || tl.disk_errors.iter().any(|(bid, t_us, _, _)| {
                            active_boot_id.is_none_or(|b| *bid == b) && *t_us <= se.recv_us
                        })
                })
                || node_has_min_replicas_to_write(ctx, node_id)
                || node_was_replica_in_boot(ctx, timeline, node_id, active_boot_id);
            if !first_sub_ran && had_exec_abort_cause {
                used_op_slots.insert((op_idx, sub_slot));
                return;
            }
        }

        if matched_uncommitted.is_none() {
            matched_uncommitted = Some((op_idx, sub_slot, op));
        }
    }

    if let Some((op_idx, sub_slot, failed_op)) = matched_failed {
        // Finding #4: Valkey feeds `EXEC` to `MONITOR` (`src/multi.c:194`, `src/server.c:call`)
        // before aborting with `-EXECABORT` or `WATCH` dirty-CAS `Nil`, both of which
        // `sim_client` classifies as `Failed`.
        // Similarly, `evalCommand`/`evalShaCommand`/`fcallCommandGeneric` (`src/eval.c:698,712`,
        // `src/functions.c:661`) feed `EVAL*`/`FCALL*` to `MONITOR` *before* checking `-NOSCRIPT`
        // or running `scriptPrepareForRun()` (`-READONLY`, `-MISCONF`, `-NOREPLICAS`, `-OOM`, etc.).
        if cmd_upper == "EXEC"
            && sub_slot.is_none()
            && (is_execabort_error(failed_op) || is_watch_aborted_error(failed_op))
        {
            used_op_slots.insert((op_idx, sub_slot));
            return;
        }
        if is_script_monitor_cmd(&cmd_upper)
            && sub_slot.is_none()
            && is_script_preexec_monitor_error(failed_op)
        {
            used_op_slots.insert((op_idx, sub_slot));
            // Compat-mode `EVAL`/`EVALSHA` (no `#!lua` flags) can execute read-only inner
            // `server.call()` commands (e.g. `GET` in `eval_cas`) before a subsequent inner write
            // is rejected by `processCommand` (e.g. `-NOREPLICAS`/`-OOM`/`-READONLY`). Arm
            // `active_lua_ctx` with `outer_eu_id: None` so inner pure reads are corroborated while
            // any mutating `[lua]` command remains strictly rejected.
            maybe_arm_lua_ctx(active_lua_ctx, active_boot_id, &cmd_upper, failed_op, None);
            return;
        }
        if is_blocking_monitor_cmd(&cmd_upper, &argv[1..])
            && sub_slot.is_none()
            && is_blocking_post_monitor_error(failed_op)
        {
            // Valkey feeds `MONITOR` on the initial blocking invocation (`server.c:4386`) before
            // `blockForKeys()`. If the node subsequently demotes, redirects, or rejects on wakeup
            // (`-UNBLOCKED`, `-REDIRECT`, `-MOVED`, `-OOM`, `-NOREPLICAS`, `-READONLY`, etc.),
            // `sim-client` records `ClientOutcome::Failed` with zero mutation EU.
            used_op_slots.insert((op_idx, sub_slot));
            return;
        }
        used_op_slots.insert((op_idx, sub_slot));
        out.emit(Violation {
            invariant: "NoLostVisibility",
            category: InvariantCategory::Safety,
            message: format!(
                "MONITOR observer `{observer_id}` seq={} observed command from Failed op_id={} ({cmd_upper})",
                se.seq, failed_op.op_id
            ),
            node_id: Some(node_id.to_owned()),
            op_id: Some(failed_op.op_id),
            eu_id: None,
            evidence: serde_json::json!({
                "seq": se.seq,
                "observer_id": observer_id,
                "recv_us": se.recv_us,
                "db": db,
                "argv": argv,
                "op_id": failed_op.op_id,
                "outcome": "failed",
                "error": failed_op.error,
            }),
        });
        return;
    }

    if let Some((op_idx, sub_slot, uncomm_op)) = matched_uncommitted {
        used_op_slots.insert((op_idx, sub_slot));
        out.emit(Violation {
            invariant: "NoLostVisibility",
            category: InvariantCategory::Safety,
            message: format!(
                "MONITOR observer `{observer_id}` seq={} observed uncommitted mutating command `{cmd_upper}` (op_id={}, outcome={:?}) with no matching ExecutionUnit",
                se.seq, uncomm_op.op_id, uncomm_op.outcome
            ),
            node_id: Some(node_id.to_owned()),
            op_id: Some(uncomm_op.op_id),
            eu_id: None,
            evidence: serde_json::json!({
                "seq": se.seq,
                "observer_id": observer_id,
                "recv_us": se.recv_us,
                "db": db,
                "argv": argv,
                "op_id": uncomm_op.op_id,
                "outcome": uncomm_op.outcome,
                "reply": uncomm_op.reply,
            }),
        });
        return;
    }

    // Finding #4: `TrackingProbe` observers send periodic arming `MGET` commands on `db=0`
    // without logging them into `client_history.jsonl`. Also allow declared `bootstrap` /
    // `ValkeyAdmin` commands (which bypass `client_history.jsonl`).
    if is_tracking_probe_arming_mget(ctx, node_id, db, &cmd_upper, argv)
        || is_declared_bootstrap_or_admin_argv(ctx, node_id, argv)
    {
        return;
    }

    out.emit(Violation {
        invariant: "NoLostVisibility",
        category: InvariantCategory::Safety,
        message: format!(
            "MONITOR observer `{observer_id}` seq={} observed phantom/unmatched command `{cmd_upper}` on db={db}",
            se.seq
        ),
        node_id: Some(node_id.to_owned()),
        op_id: None,
        eu_id: None,
        evidence: serde_json::json!({
            "seq": se.seq,
            "observer_id": observer_id,
            "recv_us": se.recv_us,
            "db": db,
            "argv": argv,
        }),
    });
}

fn is_script_monitor_cmd(cmd_upper: &str) -> bool {
    matches!(
        cmd_upper,
        "EVAL" | "EVALSHA" | "EVAL_RO" | "EVALSHA_RO" | "FCALL" | "FCALL_RO"
    )
}

fn is_blocking_monitor_cmd(cmd_upper: &str, args: &[ByteStr]) -> bool {
    match cmd_upper {
        "BLPOP" | "BRPOP" | "BLMOVE" | "BZPOPMIN" | "BZPOPMAX" | "BZMPOP" => true,
        "XREAD" | "XREADGROUP" => {
            for arg in args {
                if let Some(tok) = arg.as_str() {
                    if tok.eq_ignore_ascii_case("STREAMS") {
                        return false;
                    }
                    if tok.eq_ignore_ascii_case("BLOCK") {
                        return true;
                    }
                }
            }
            false
        }
        _ => false,
    }
}

fn is_blocking_post_monitor_error(op: &ClientHistoryRecord) -> bool {
    let code_ok = |c: &str| {
        matches!(
            c,
            "UNBLOCKED"
                | "REDIRECT"
                | "MOVED"
                | "ASK"
                | "TRYAGAIN"
                | "CLUSTERDOWN"
                | "READONLY"
                | "MISCONF"
                | "NOREPLICAS"
                | "OOM"
                | "MASTERDOWN"
                | "LOADING"
                | "NOPERM"
        )
    };
    if let Some(RespValue::Error { code, .. }) = &op.reply {
        if code_ok(&code.to_ascii_uppercase()) {
            return true;
        }
    }
    if let Some(err) = &op.error {
        if let Some(rest) = err.strip_prefix("preexec:") {
            if code_ok(&rest.to_ascii_uppercase()) {
                return true;
            }
        }
    }
    false
}

fn is_script_preexec_monitor_error(op: &ClientHistoryRecord) -> bool {
    let code_ok = |c: &str| {
        matches!(
            c,
            "NOSCRIPT"
                | "READONLY"
                | "MISCONF"
                | "NOREPLICAS"
                | "OOM"
                | "MASTERDOWN"
                | "BUSY"
                | "ERR"
                | "CLUSTERDOWN"
                | "TRYAGAIN"
                | "CROSSSLOT"
                | "NOPERM"
                | "NOAUTH"
                | "WRONGPASS"
        )
    };
    if let Some(RespValue::Error { code, .. }) = &op.reply {
        if code_ok(&code.to_ascii_uppercase()) {
            return true;
        }
    }
    if let Some(err) = &op.error {
        if let Some(rest) = err.strip_prefix("preexec:") {
            if code_ok(&rest.to_ascii_uppercase()) {
                return true;
            }
        }
    }
    false
}

fn maybe_arm_lua_ctx(
    active_lua_ctx: &mut Option<ActiveLuaMonitorCtx>,
    boot_id: Option<u32>,
    cmd_upper: &str,
    op: &ClientHistoryRecord,
    eu_id: Option<ExecutionUnitId>,
) {
    if is_script_monitor_cmd(cmd_upper) {
        *active_lua_ctx = Some(ActiveLuaMonitorCtx {
            boot_id,
            outer_op_id: op.op_id,
            outer_outcome: op.outcome,
            outer_is_catalog: crate::kv_model::script::identify_catalog_script(cmd_upper, &op.args)
                .is_some(),
            outer_eu_id: eu_id,
            used_sub_indices: BTreeSet::new(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn check_lua_monitor_frame(
    node_id: &str,
    observer_id: &str,
    se: &SideEffectRecord,
    db: DbId,
    cmd_upper: &str,
    argv: &[ByteStr],
    active_boot_id: Option<u32>,
    timeline: Option<&NodeTimeline>,
    active_lua_ctx: &mut Option<ActiveLuaMonitorCtx>,
    out: &mut ViolationSink,
) {
    let Some(lua_ctx) = active_lua_ctx
        .as_mut()
        .filter(|c| c.boot_id == active_boot_id)
    else {
        out.emit(Violation {
            invariant: "NoLostVisibility",
            category: InvariantCategory::Safety,
            message: format!(
                "MONITOR observer `{observer_id}` seq={} observed phantom [lua] command `{cmd_upper}` on db={db} without an active outer script",
                se.seq
            ),
            node_id: Some(node_id.to_owned()),
            op_id: None,
            eu_id: None,
            evidence: serde_json::json!({
                "seq": se.seq,
                "observer_id": observer_id,
                "recv_us": se.recv_us,
                "db": db,
                "argv": argv,
            }),
        });
        return;
    };

    if IGNORED_MONITOR_CMDS.binary_search(&cmd_upper).is_ok()
        || is_pure_read_command(cmd_upper, &argv[1..])
    {
        return;
    }

    if let (Some(tl), Some(ref eu_id)) = (timeline, &lua_ctx.outer_eu_id) {
        if let Some(eu) = tl.unit(eu_id) {
            if let Some((sub_idx, _)) = eu.records.iter().enumerate().find(|(idx, sub)| {
                !lua_ctx.used_sub_indices.contains(idx)
                    && sub.db == db
                    && (argv_eq(&sub.argv, argv) || lua_rewritten_argv_matches(argv, &sub.argv))
            }) {
                lua_ctx.used_sub_indices.insert(sub_idx);
                check_monitor_eu_survived(
                    node_id,
                    observer_id,
                    se,
                    argv,
                    Some(lua_ctx.outer_op_id),
                    tl,
                    eu,
                    out,
                );
                return;
            }
        }
    }

    if lua_ctx.outer_outcome == ClientOutcome::Unknown
        || (lua_ctx.outer_outcome == ClientOutcome::Ok && !lua_ctx.outer_is_catalog)
    {
        return;
    }

    out.emit(Violation {
        invariant: "NoLostVisibility",
        category: InvariantCategory::Safety,
        message: format!(
            "MONITOR observer `{observer_id}` seq={} observed uncommitted [lua] mutating command `{cmd_upper}` inside Ok catalog script op_id={}",
            se.seq, lua_ctx.outer_op_id
        ),
        node_id: Some(node_id.to_owned()),
        op_id: Some(lua_ctx.outer_op_id),
        eu_id: lua_ctx.outer_eu_id.clone(),
        evidence: serde_json::json!({
            "seq": se.seq,
            "observer_id": observer_id,
            "recv_us": se.recv_us,
            "db": db,
            "argv": argv,
            "outer_op_id": lua_ctx.outer_op_id,
        }),
    });
}

/// Matches relative-TTL commands logged by `[lua]` MONITOR against their propagated absolute-TTL
/// argv in `ExecutionUnit.records` (e.g. `SET k v EX 5` -> `SET k v PXAT ...`, `EXPIRE` -> `PEXPIREAT`).
fn lua_rewritten_argv_matches(mon_argv: &[ByteStr], eu_argv: &[ByteStr]) -> bool {
    let (Some(m_cmd), Some(e_cmd)) = (
        mon_argv.first().and_then(ByteStr::as_str),
        eu_argv.first().and_then(ByteStr::as_str),
    ) else {
        return false;
    };
    let same_key = mon_argv.get(1).is_some() && mon_argv.get(1) == eu_argv.get(1);
    if !same_key {
        return false;
    }
    if (m_cmd.eq_ignore_ascii_case("EXPIRE")
        || m_cmd.eq_ignore_ascii_case("PEXPIRE")
        || m_cmd.eq_ignore_ascii_case("EXPIREAT"))
        && e_cmd.eq_ignore_ascii_case("PEXPIREAT")
    {
        return true;
    }
    if (m_cmd.eq_ignore_ascii_case("HEXPIRE")
        || m_cmd.eq_ignore_ascii_case("HPEXPIRE")
        || m_cmd.eq_ignore_ascii_case("HEXPIREAT"))
        && e_cmd.eq_ignore_ascii_case("HPEXPIREAT")
    {
        return true;
    }
    (m_cmd.eq_ignore_ascii_case("SET")
        || m_cmd.eq_ignore_ascii_case("SETEX")
        || m_cmd.eq_ignore_ascii_case("PSETEX"))
        && e_cmd.eq_ignore_ascii_case("SET")
        && mon_argv.get(2) == eu_argv.get(2)
}

fn active_boot_at(timeline: &NodeTimeline, t_us: u64) -> Option<(u32, u64)> {
    timeline
        .boots
        .iter()
        .rev()
        .find(|b| b.t_us <= t_us)
        .map(|b| (b.boot_id, b.t_us))
}

#[allow(clippy::too_many_arguments)]
fn find_matching_executed_client_op<'a>(
    ctx: &CheckContext<'_>,
    timeline: Option<&NodeTimeline>,
    db: DbId,
    argv: &[ByteStr],
    cmd_upper: &str,
    recv_us: u64,
    node_ops: &[(usize, &'a ClientHistoryRecord)],
    used_op_slots: &BTreeSet<(usize, Option<usize>)>,
) -> Option<(
    usize,
    Option<usize>,
    &'a ClientHistoryRecord,
    ExecutionUnitId,
)> {
    let active_boot = timeline
        .and_then(|tl| active_boot_at(tl, recv_us))
        .map(|(bid, _)| bid);
    const MAX_MONITOR_PRE_MUTATE_LEAD_US: u64 = 5_000;
    let is_blocking = is_blocking_monitor_cmd(cmd_upper, &argv[1..]);

    // Helper returning the eligible `ExecutionUnitId` for `op`, enforcing boot and time bounds.
    let eligible_eu = |op: &ClientHistoryRecord| -> Option<ExecutionUnitId> {
        if op.outcome == ClientOutcome::Failed || op.invoke_us > recv_us || op.db != db {
            return None;
        }
        let eu_id = ctx
            .matched_eu_for_attempt(op.op_id, op.attempt)
            .or_else(|| ctx.matched_eu(op.op_id))?;
        if active_boot.is_some_and(|b| eu_id.boot_id != b) {
            return None;
        }
        // Valkey feeds MONITOR (`src/server.c:call()`) *before* executing `c->cmd->proc(c)`,
        // while `DST_TRACE_MUTATE()` runs *after* inside `propagateNow()`. Under Shadow's
        // simulated syscall latency, a normal MONITOR frame can arrive slightly before `eu.t_us`
        // (<= 5ms). For blocking commands (`BLPOP`, `BZPOP*`, `BZMPOP`, `BLMOVE`, `XREAD* BLOCK`),
        // Valkey feeds MONITOR ONCE on initial block (`!reprocessing_command`, `server.c:4386`)
        // and does NOT re-feed MONITOR on wakeup (`unblockClientOnKey`), so `eu.t_us` legitimately
        // occurs up to the block duration later, strictly within `[op.invoke_us, op.complete_us]`.
        if timeline.and_then(|tl| tl.unit(&eu_id)).is_some_and(|eu| {
            (!is_blocking && eu.t_us > recv_us.saturating_add(MAX_MONITOR_PRE_MUTATE_LEAD_US))
                || eu.t_us < op.invoke_us
                || op.complete_us.is_some_and(|c| eu.t_us > c)
        }) {
            return None;
        }
        Some(eu_id)
    };

    // Pass 1: Prefer an exact `(cmd, args)` client op match across all `node_ops` before trying
    // rewritten propagated-EU fallbacks, so an earlier op cannot steal a later op's MONITOR frame.
    for &(op_idx, op) in node_ops {
        let Some(eu_id) = eligible_eu(op) else {
            continue;
        };
        if let Some(sub_slot) = match_client_op_slot(op, argv, cmd_upper, op_idx, used_op_slots) {
            return Some((op_idx, sub_slot, op, eu_id));
        }
    }

    // Pass 2: Allow matching a non-blocking single command against its rewritten propagated argv
    // (e.g. `PEXPIRE` -> `PEXPIREAT`). Blocking commands are excluded because Valkey always feeds
    // `c->original_argv` (the blocking command itself, `src/server.c:4387`) to `MONITOR`, never
    // the wakeup-rewritten `LPOP`/`RPOP`/`LMOVE`/`ZPOPMIN`/`ZPOPMAX` EU argv.
    for &(op_idx, op) in node_ops {
        if op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI")
            || used_op_slots.contains(&(op_idx, None))
        {
            continue;
        }
        let op_cmd_upper = op.cmd.to_lossy_string().to_ascii_uppercase();
        if is_blocking_monitor_cmd(&op_cmd_upper, &op.args) {
            continue;
        }
        let Some(eu_id) = eligible_eu(op) else {
            continue;
        };
        if timeline.and_then(|tl| tl.unit(&eu_id)).is_some_and(|eu| {
            eu.records
                .iter()
                .any(|r| r.db == db && argv_eq(&r.argv, argv))
        }) {
            return Some((op_idx, None, op, eu_id));
        }
    }
    None
}

fn match_client_op_slot(
    op: &ClientHistoryRecord,
    argv: &[ByteStr],
    cmd_upper: &str,
    op_idx: usize,
    used_op_slots: &BTreeSet<(usize, Option<usize>)>,
) -> Option<Option<usize>> {
    if op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI") {
        if cmd_upper == "EXEC" && argv.len() == 1 && !used_op_slots.contains(&(op_idx, None)) {
            return Some(None);
        }
        if let Some(subs) = &op.sub_ops {
            for (sub_idx, sub) in subs.iter().enumerate() {
                if used_op_slots.contains(&(op_idx, Some(sub_idx))) {
                    continue;
                }
                if argv_matches_cmd_args(argv, &sub.cmd, &sub.args) {
                    return Some(Some(sub_idx));
                }
            }
        }
        return None;
    }

    if !used_op_slots.contains(&(op_idx, None)) && argv_matches_cmd_args(argv, &op.cmd, &op.args) {
        return Some(None);
    }

    None
}

fn find_matching_eu_sub<'a>(
    timeline: &'a NodeTimeline,
    db: DbId,
    argv: &[ByteStr],
    recv_us: u64,
    is_peer: bool,
    matched_client_eus: &BTreeSet<&ExecutionUnitId>,
    used_subs: &BTreeSet<(ExecutionUnitId, usize)>,
) -> Option<(&'a ExecutionUnit, usize)> {
    let active_boot = active_boot_at(timeline, recv_us).map(|(bid, _)| bid);
    for eu in &timeline.units {
        if eu.t_us > recv_us
            || matched_client_eus.contains(&eu.id)
            || active_boot.is_some_and(|b| eu.id.boot_id != b)
        {
            continue;
        }
        for (sub_idx, sub) in eu.records.iter().enumerate() {
            if sub.db != db || used_subs.contains(&(eu.id.clone(), sub_idx)) {
                continue;
            }
            if argv_eq(&sub.argv, argv)
                || (is_peer
                    && eu.cause == MutateCause::Repl
                    && replicated_xclaim_argv_eq(&sub.argv, argv))
            {
                return Some((eu, sub_idx));
            }
        }
    }
    None
}

/// Valkey Quirk Q9 (`src/t_stream.c:3352`): on a clock-skewed replica receiving a replicated
/// `XCLAIM ... TIME <primary_ms> ...`, `xclaimCommand()` executes
/// `if (deliverytime < 0 || deliverytime > now) deliverytime = now;` before `streamPropagateXCLAIM()`.
/// Thus `MONITOR` observes `<primary_ms>` while `DST_TRACE_MUTATE` logs the clamped `<replica_ms>`
/// (`0 <= eu_ms <= mon_ms`) with all other arguments byte-identical.
fn replicated_xclaim_argv_eq(eu_argv: &[ByteStr], mon_argv: &[ByteStr]) -> bool {
    if eu_argv.len() != mon_argv.len() || eu_argv.len() < 8 {
        return false;
    }
    if !eu_argv[0].as_bytes().eq_ignore_ascii_case(b"XCLAIM")
        || !mon_argv[0].as_bytes().eq_ignore_ascii_case(b"XCLAIM")
    {
        return false;
    }
    let mut saw_time = false;
    for i in 1..eu_argv.len() {
        let is_time_val = eu_argv[i - 1].as_bytes().eq_ignore_ascii_case(b"TIME")
            && mon_argv[i - 1].as_bytes().eq_ignore_ascii_case(b"TIME");
        if is_time_val {
            saw_time = true;
            let Some(eu_ms) = std::str::from_utf8(eu_argv[i].as_bytes())
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
            else {
                return false;
            };
            let Some(mon_ms) = std::str::from_utf8(mon_argv[i].as_bytes())
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
            else {
                return false;
            };
            if eu_ms < 0 || eu_ms > mon_ms {
                return false;
            }
        } else if eu_argv[i].as_bytes() != mon_argv[i].as_bytes() {
            return false;
        }
    }
    saw_time
}

fn is_peer_node_addr(ctx: &CheckContext<'_>, node_id: &str, client_addr: &str) -> bool {
    if client_addr.is_empty() {
        return false;
    }
    let matches_workload = ctx.workload.nodes.iter().any(|n| {
        n.node_id != node_id
            && (format!("{}:{}", n.ip, n.port) == client_addr
                || n.tls_port
                    .is_some_and(|tp| tp > 0 && format!("{}:{tp}", n.ip) == client_addr))
    });
    if matches_workload {
        return true;
    }
    ctx.schedule.topology.nodes.iter().any(|n| {
        if n.node_id == node_id {
            return false;
        }
        if format!("{}:{}", n.ip, n.port) == client_addr {
            return true;
        }
        n.valkey_config
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case("tls-port") && !v.is_empty())
            .and_then(|(_, v)| v.last())
            .and_then(|s| s.trim().parse::<u16>().ok())
            .is_some_and(|tp| tp > 0 && format!("{}:{tp}", n.ip) == client_addr)
    })
}

fn find_matching_replicated_exec_eu<'a>(
    timeline: &'a NodeTimeline,
    db: DbId,
    recv_us: u64,
    active_boot_id: Option<u32>,
    matched_client_eus: &BTreeSet<&ExecutionUnitId>,
    used_subs: &BTreeSet<(ExecutionUnitId, usize)>,
) -> Option<&'a ExecutionUnit> {
    let mut fallback: Option<&'a ExecutionUnit> = None;
    for eu in &timeline.units {
        if eu.t_us > recv_us
            || eu.cause != MutateCause::Repl
            || matched_client_eus.contains(&eu.id)
            || active_boot_id.is_some_and(|b| eu.id.boot_id != b)
            || eu.records.is_empty()
            || used_subs.contains(&(eu.id.clone(), usize::MAX))
        {
            continue;
        }
        if eu.records.last().map(|r| r.db) != Some(db) {
            continue;
        }
        // Prefer an EU whose sub-commands were already observed on this MONITOR stream.
        if used_subs.contains(&(eu.id.clone(), 0)) {
            return Some(eu);
        }
        if fallback.is_none() {
            fallback = Some(eu);
        }
    }
    fallback
}

#[allow(clippy::too_many_arguments)]
fn check_monitor_eu_survived(
    node_id: &str,
    observer_id: &str,
    se: &SideEffectRecord,
    argv: &[ByteStr],
    op_id: Option<u64>,
    timeline: &NodeTimeline,
    eu: &ExecutionUnit,
    out: &mut ViolationSink,
) {
    // `PUBLISH` / `SPUBLISH` propagate strictly with `PROPAGATE_REPL` (never `PROPAGATE_AOF`,
    // `src/pubsub.c:680,774`), so they are never persisted in AOF or RDB snapshots.
    if is_pubsub_only_eu(eu) {
        return;
    }
    // For a blocking command whose `MONITOR` frame was flushed on the initial block tick strictly
    // before the command woke up and mutated (`se.recv_us < eu.t_us`), `MONITOR` never witnessed
    // `eu` pass through a post-mutation `beforeSleep() -> flushAppendOnlyFile()` `fdatasync`.
    // Only require crash survival if `eu` had already become durable by `se.recv_us` (while
    // immediate non-blocked executions with `se.recv_us >= eu.t_us` retain full `appendfsync always`
    // enforcement, and `AckedDurable` continues to check every `Ok` client reply).
    let is_pre_wakeup_blocking_monitor = se.recv_us < eu.t_us
        && argv
            .first()
            .map(|c| c.to_lossy_string().to_ascii_uppercase())
            .is_some_and(|cmd_upper| is_blocking_monitor_cmd(&cmd_upper, &argv[1..]));
    let must_survive = (!is_pre_wakeup_blocking_monitor
        && eu.appendonly_on
        && eu.appendfsync_mode == "always"
        && !is_aof_wait_rewrite_eu(eu))
        || eu.durable_us.is_some_and(|d| d <= se.recv_us);
    if !must_survive {
        return;
    }
    for snap in &timeline.snapshots {
        if snap.t_us < eu.t_us {
            continue;
        }
        if !snap.surviving_eus.contains(&eu.id) {
            out.emit(Violation {
                invariant: "NoLostVisibility",
                category: InvariantCategory::Safety,
                message: format!(
                    "MONITOR observer `{observer_id}` seq={} observed durable write {:?} which was lost in snapshot `{}`",
                    se.seq, eu.id, snap.snap_id
                ),
                node_id: Some(node_id.to_owned()),
                op_id,
                eu_id: Some(eu.id.clone()),
                evidence: serde_json::json!({
                    "seq": se.seq,
                    "observer_id": observer_id,
                    "recv_us": se.recv_us,
                    "snap_id": snap.snap_id,
                    "argv": argv,
                    "durable_us": eu.durable_us,
                }),
            });
            break;
        }
    }
}

fn eu_vanished_snap<'a>(tl: &'a NodeTimeline, eu: &ExecutionUnit, recv_us: u64) -> Option<&'a str> {
    let must_survive =
        (eu.appendonly_on && eu.appendfsync_mode == "always" && !is_aof_wait_rewrite_eu(eu))
            || eu.durable_us.is_some_and(|d| d <= recv_us);
    if !must_survive {
        return None;
    }
    tl.snapshots
        .iter()
        .find(|snap| snap.t_us >= eu.t_us && !snap.surviving_eus.contains(&eu.id))
        .map(|snap| snap.snap_id.as_str())
}

/// Under `appendfsync=always`, Valkey flushes observer output buffers in `beforeSleep` only
/// after `flushAppendOnlyFile` finishes `fdatasync`, so an EU whose `durable_us` is strictly
/// after `recv_us` has not yet emitted its notification when an earlier in-flight TCP push arrives.
fn eu_ready_for_notify(eu: &ExecutionUnit, recv_us: u64) -> bool {
    !(eu.appendonly_on
        && eu.appendfsync_mode == "always"
        && !is_aof_wait_rewrite_eu(eu)
        && eu.durable_us.is_some_and(|d| d > recv_us))
}

#[allow(clippy::too_many_arguments)]
fn check_keyspace_notify(
    node_id: &str,
    se: &SideEffectRecord,
    db: DbId,
    key: &ByteStr,
    event: &ByteStr,
    timeline: Option<&NodeTimeline>,
    node_ops: &[(usize, &ClientHistoryRecord)],
    ks_cursor: &mut KeyspaceCursor,
    out: &mut ViolationSink,
) {
    let Some(tl) = timeline else {
        out.emit(Violation {
            invariant: "NoLostVisibility",
            category: InvariantCategory::Safety,
            message: format!(
                "KeyspaceNotify seq={} reported event {:?} on unknown node `{node_id}` key {:?}",
                se.seq,
                event.to_lossy_string(),
                key.to_lossy_string()
            ),
            node_id: Some(node_id.to_owned()),
            op_id: None,
            eu_id: None,
            evidence: serde_json::json!({
                "seq": se.seq,
                "recv_us": se.recv_us,
                "db": db,
                "key": key,
                "event": event,
            }),
        });
        return;
    };

    let active_boot = active_boot_at(tl, se.recv_us);
    let active_boot_id = active_boot.map(|(bid, _)| bid);
    let active_boot_start = active_boot.map(|(_, t)| t).unwrap_or(0);
    let matching_eus: Vec<&ExecutionUnit> = tl
        .units
        .iter()
        .filter(|eu| eu.t_us <= se.recv_us && active_boot_id.is_none_or(|b| eu.id.boot_id == b))
        .filter(|eu| {
            eu.touched_all_dbs
                || eu.touched_all_in_db.contains(&db)
                || eu
                    .touched_keys
                    .iter()
                    .any(|(d, k)| *d == db && k == key.as_bytes())
        })
        .filter(|eu| eu_matches_hash_expiry_event(eu, db, key.as_bytes(), event.as_bytes()))
        .collect();

    if matching_eus.is_empty() {
        // Valkey commands that can emit a keyspace notification without propagating any mutation to
        // AOF/replication (and therefore without producing a `Mutate` EU in `node_trace.jsonl`):
        // 1. `XREADGROUP` on an empty stream lazily creates a 0-PEL consumer in memory and emits
        //    `xgroup-createconsumer` (`src/t_stream.c:streamCreateConsumer`).
        // 2. `LTRIM` on an existing list calls `notifyKeyspaceEvent(NOTIFY_LIST, "ltrim", ...)`
        //    unconditionally even when `ltrim + rtrim == 0` (`src/t_list.c:ltrimCommand`).
        // 3. `HSETEX` with an already-expired TTL (`set_expired`) where none of the target fields
        //    existed (`changes == 0`) emits `hset`/`hexpire`/`hexpired`/`del` with zero propagation
        //    (`src/t_hash.c:1986-1998`).
        // Corroborate strictly against a non-Failed, non-Error client op targeting `(db, key)`
        // during the active boot.
        let is_hsetex_unprop_event = event.as_bytes().eq_ignore_ascii_case(b"hset")
            || event.as_bytes().eq_ignore_ascii_case(b"hexpire")
            || event.as_bytes().eq_ignore_ascii_case(b"hexpired")
            || event.as_bytes().eq_ignore_ascii_case(b"del");
        let corroborated_unpropagated_notify = (event
            .as_bytes()
            .eq_ignore_ascii_case(b"xgroup-createconsumer")
            && node_ops.iter().any(|(_, op)| {
                op.outcome != ClientOutcome::Failed
                    && op.db == db
                    && op.invoke_us <= se.recv_us
                    && op.complete_us.unwrap_or(op.invoke_us) >= active_boot_start
                    && xreadgroup_touches_key(op, key.as_bytes())
            }))
            || (event.as_bytes().eq_ignore_ascii_case(b"ltrim")
                && node_ops.iter().any(|(_, op)| {
                    op.outcome != ClientOutcome::Failed
                        && op.db == db
                        && op.invoke_us <= se.recv_us
                        && op.complete_us.unwrap_or(op.invoke_us) >= active_boot_start
                        && ltrim_touches_key(op, key.as_bytes())
                }))
            || (is_hsetex_unprop_event
                && node_ops.iter().any(|(_, op)| {
                    op.outcome != ClientOutcome::Failed
                        && op.db == db
                        && op.invoke_us <= se.recv_us
                        && op.complete_us.unwrap_or(op.invoke_us) >= active_boot_start
                        && hsetex_with_expiry_touches_key(op, key.as_bytes())
                }));
        if corroborated_unpropagated_notify {
            return;
        }

        out.emit(Violation {
            invariant: "NoLostVisibility",
            category: InvariantCategory::Safety,
            message: format!(
                "KeyspaceNotify seq={} reported event {:?} for untouched/phantom key {:?} on db={db}",
                se.seq,
                event.to_lossy_string(),
                key.to_lossy_string()
            ),
            node_id: Some(node_id.to_owned()),
            op_id: None,
            eu_id: None,
            evidence: serde_json::json!({
                "seq": se.seq,
                "recv_us": se.recv_us,
                "db": db,
                "key": key,
                "event": event,
            }),
        });
        return;
    }

    let cursor_key = (db, key.as_bytes().to_vec(), event.as_bytes().to_vec());
    let (cur_idx, used_on_cur) = ks_cursor.get(&cursor_key).copied().unwrap_or((0, 0));
    let unconsumed: Vec<&ExecutionUnit> = matching_eus
        .iter()
        .copied()
        .filter(|eu| {
            eu.timeline_idx > cur_idx
                || (eu.timeline_idx == cur_idx && used_on_cur < eu.records.len().max(1))
        })
        .collect();

    // Match the earliest ready clean unconsumed EU in FIFO order (Valkey emits one Pub/Sub
    // keyspace message per mutation without coalescing; requiring `eu_ready_for_notify` prevents
    // an earlier in-flight TCP notification from prematurely consuming a later tick's EU whose
    // `fdatasync` has not yet completed at `recv_us`, while still advancing the cursor 1-to-1 so
    // a leaked lost-EU notification cannot steal an already-notified EU).
    if let Some(&clean_eu) = unconsumed.iter().find(|eu| {
        eu_ready_for_notify(eu, se.recv_us) && eu_vanished_snap(tl, eu, se.recv_us).is_none()
    }) {
        let next = if clean_eu.timeline_idx == cur_idx {
            (cur_idx, used_on_cur + 1)
        } else {
            (clean_eu.timeline_idx, 1)
        };
        ks_cursor.insert(cursor_key, next);
        return;
    }

    if let Some(&target_eu) = unconsumed.last().or_else(|| matching_eus.last()) {
        if let Some(snap_id) = eu_vanished_snap(tl, target_eu, se.recv_us) {
            out.emit(Violation {
                invariant: "NoLostVisibility",
                category: InvariantCategory::Safety,
                message: format!(
                    "KeyspaceNotify seq={} observed durable mutation {:?} on key {:?} which vanished in snapshot `{}`",
                    se.seq,
                    target_eu.id,
                    key.to_lossy_string(),
                    snap_id
                ),
                node_id: Some(node_id.to_owned()),
                op_id: None,
                eu_id: Some(target_eu.id.clone()),
                evidence: serde_json::json!({
                    "seq": se.seq,
                    "recv_us": se.recv_us,
                    "db": db,
                    "key": key,
                    "event": event,
                    "snap_id": snap_id,
                }),
            });
        }
    }
}

fn xreadgroup_args_touch_key(args: &[ByteStr], key: &[u8]) -> bool {
    let Some(streams_idx) = args
        .iter()
        .position(|a| a.as_bytes().eq_ignore_ascii_case(b"STREAMS"))
    else {
        return false;
    };
    let tail = &args[streams_idx + 1..];
    if tail.len() < 2 || !tail.len().is_multiple_of(2) {
        return false;
    }
    let key_count = tail.len() / 2;
    tail[..key_count].iter().any(|k| k.as_bytes() == key)
}

fn xreadgroup_touches_key(op: &ClientHistoryRecord, key: &[u8]) -> bool {
    if op.cmd.as_bytes().eq_ignore_ascii_case(b"XREADGROUP") {
        if matches!(op.reply, Some(RespValue::Error { .. })) {
            return false;
        }
        return xreadgroup_args_touch_key(&op.args, key);
    }
    if op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI") {
        if let Some(sub_ops) = &op.sub_ops {
            return sub_ops.iter().any(|sub| {
                sub.cmd.as_bytes().eq_ignore_ascii_case(b"XREADGROUP")
                    && xreadgroup_args_touch_key(&sub.args, key)
            });
        }
    }
    false
}

fn ltrim_touches_key(op: &ClientHistoryRecord, key: &[u8]) -> bool {
    if op.cmd.as_bytes().eq_ignore_ascii_case(b"LTRIM") {
        if matches!(op.reply, Some(RespValue::Error { .. })) {
            return false;
        }
        return op.args.first().is_some_and(|k| k.as_bytes() == key);
    }
    if op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI") {
        if let Some(sub_ops) = &op.sub_ops {
            return sub_ops.iter().any(|sub| {
                sub.cmd.as_bytes().eq_ignore_ascii_case(b"LTRIM")
                    && sub.args.first().is_some_and(|k| k.as_bytes() == key)
            });
        }
    }
    false
}

fn hsetex_with_expiry_touches_key(op: &ClientHistoryRecord, key: &[u8]) -> bool {
    if op.cmd.as_bytes().eq_ignore_ascii_case(b"HSETEX") {
        if matches!(op.reply, Some(RespValue::Error { .. })) {
            return false;
        }
        return op.args.first().is_some_and(|k| k.as_bytes() == key) && hsetex_has_expiry(&op.args);
    }
    if op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI") {
        if let Some(sub_ops) = &op.sub_ops {
            return sub_ops.iter().any(|sub| {
                sub.cmd.as_bytes().eq_ignore_ascii_case(b"HSETEX")
                    && sub.args.first().is_some_and(|k| k.as_bytes() == key)
                    && hsetex_has_expiry(&sub.args)
            });
        }
    }
    false
}

/// Strictly corroborates Valkey 9.x hash-field-expiration keyspace events (`hexpire`, `hpersist`,
/// `hexpired`) against EUs that actually executed a compatible hash command on `(db, key)`.
fn eu_matches_hash_expiry_event(eu: &ExecutionUnit, db: DbId, key: &[u8], event: &[u8]) -> bool {
    if event.eq_ignore_ascii_case(b"hexpire") {
        return eu.records.iter().any(|sub| {
            if sub.db != db || sub.argv.get(1).map(ByteStr::as_bytes) != Some(key) {
                return false;
            }
            let Some(cmd) = sub.argv.first().and_then(ByteStr::as_str) else {
                return false;
            };
            cmd.eq_ignore_ascii_case("HPEXPIREAT")
                || cmd.eq_ignore_ascii_case("HEXPIRE")
                || cmd.eq_ignore_ascii_case("HPEXPIRE")
                || cmd.eq_ignore_ascii_case("HEXPIREAT")
                || (cmd.eq_ignore_ascii_case("HSETEX") && hsetex_has_expiry(&sub.argv[1..]))
        });
    }
    if event.eq_ignore_ascii_case(b"hpersist") {
        return eu.records.iter().any(|sub| {
            sub.db == db
                && sub.argv.get(1).map(ByteStr::as_bytes) == Some(key)
                && sub
                    .argv
                    .first()
                    .and_then(ByteStr::as_str)
                    .is_some_and(|c| c.eq_ignore_ascii_case("HPERSIST"))
        });
    }
    if event.eq_ignore_ascii_case(b"hexpired") {
        return eu.records.iter().any(|sub| {
            if sub.db != db || sub.argv.get(1).map(ByteStr::as_bytes) != Some(key) {
                return false;
            }
            let Some(cmd) = sub.argv.first().and_then(ByteStr::as_str) else {
                return false;
            };
            cmd.eq_ignore_ascii_case("HDEL")
                || cmd.eq_ignore_ascii_case("HSET")
                || cmd.eq_ignore_ascii_case("HMSET")
                || cmd.eq_ignore_ascii_case("HSETNX")
                || cmd.eq_ignore_ascii_case("HINCRBY")
                || cmd.eq_ignore_ascii_case("HINCRBYFLOAT")
                || cmd.eq_ignore_ascii_case("HSETEX")
        });
    }
    true
}

fn check_tracking_invalidation(
    node_id: &str,
    se: &SideEffectRecord,
    keys: &[ByteStr],
    timeline: Option<&NodeTimeline>,
    node_ops: &[(usize, &ClientHistoryRecord)],
    tr_cursor: &mut TrackingCursor,
    out: &mut ViolationSink,
) {
    let active_boot = timeline.and_then(|tl| active_boot_at(tl, se.recv_us));
    let active_boot_id = active_boot.map(|(bid, _)| bid);
    let active_boot_start = active_boot.map(|(_, t)| t).unwrap_or(0);
    for key in keys {
        let Some(tl) = timeline else {
            out.emit(Violation {
                invariant: "NoLostVisibility",
                category: InvariantCategory::Safety,
                message: format!(
                    "TrackingInvalidation seq={} invalidated untouched/phantom key {:?} on unknown node `{node_id}`",
                    se.seq,
                    key.to_lossy_string()
                ),
                node_id: Some(node_id.to_owned()),
                op_id: None,
                eu_id: None,
                evidence: serde_json::json!({
                    "seq": se.seq,
                    "recv_us": se.recv_us,
                    "key": key,
                }),
            });
            continue;
        };

        let matching_eus: Vec<&ExecutionUnit> = tl
            .units
            .iter()
            .filter(|eu| eu.t_us <= se.recv_us && active_boot_id.is_none_or(|b| eu.id.boot_id == b))
            .filter(|eu| {
                eu.touched_all_dbs
                    || !eu.touched_all_in_db.is_empty()
                    || eu.touched_keys.iter().any(|(_, k)| k == key.as_bytes())
            })
            .collect();

        if matching_eus.is_empty() {
            // In Valkey (`src/t_stream.c:xreadCommand`), `XREADGROUP` lazily creates a 0-PEL
            // consumer and calls `signalModifiedKey` (sending a tracking invalidation) even when
            // no entries are delivered and nothing is propagated to AOF/replication.
            let corroborated_lazy_stream_consumer = node_ops.iter().any(|(_, op)| {
                op.outcome != ClientOutcome::Failed
                    && op.invoke_us <= se.recv_us
                    && op.complete_us.unwrap_or(op.invoke_us) >= active_boot_start
                    && xreadgroup_touches_key(op, key.as_bytes())
            });
            if corroborated_lazy_stream_consumer {
                continue;
            }
            out.emit(Violation {
                invariant: "NoLostVisibility",
                category: InvariantCategory::Safety,
                message: format!(
                    "TrackingInvalidation seq={} invalidated untouched/phantom key {:?} on node `{node_id}`",
                    se.seq,
                    key.to_lossy_string()
                ),
                node_id: Some(node_id.to_owned()),
                op_id: None,
                eu_id: None,
                evidence: serde_json::json!({
                    "seq": se.seq,
                    "recv_us": se.recv_us,
                    "key": key,
                }),
            });
            continue;
        }

        let key_bytes = key.as_bytes().to_vec();
        let min_idx = tr_cursor.get(&key_bytes).copied().unwrap_or(0);
        let unconsumed: Vec<&ExecutionUnit> = matching_eus
            .iter()
            .copied()
            .filter(|eu| eu.timeline_idx >= min_idx)
            .collect();

        // Match the earliest ready clean unconsumed EU in FIFO order, and advance the cursor past
        // all EUs coalesced into the same `durable_us` (`beforeSleep` flush batch). This avoids
        // prematurely stealing a later tick's not-yet-fsynced EU while still preventing a leaked
        // lost-EU push from stealing an earlier coalesced EU.
        if let Some(&clean_eu) = unconsumed.iter().find(|eu| {
            eu_ready_for_notify(eu, se.recv_us) && eu_vanished_snap(tl, eu, se.recv_us).is_none()
        }) {
            let batch_last_idx = if let Some(dur) = clean_eu.durable_us {
                unconsumed
                    .iter()
                    .filter(|eu| eu.durable_us == Some(dur))
                    .map(|eu| eu.timeline_idx)
                    .max()
                    .unwrap_or(clean_eu.timeline_idx)
            } else {
                clean_eu.timeline_idx
            };
            tr_cursor.insert(key_bytes, batch_last_idx + 1);
            continue;
        }

        if let Some(&target_eu) = unconsumed.last().or_else(|| matching_eus.last()) {
            if let Some(snap_id) = eu_vanished_snap(tl, target_eu, se.recv_us) {
                out.emit(Violation {
                    invariant: "NoLostVisibility",
                    category: InvariantCategory::Safety,
                    message: format!(
                        "TrackingInvalidation seq={} observed durable mutation {:?} on key {:?} which vanished in snapshot `{}`",
                        se.seq,
                        target_eu.id,
                        key.to_lossy_string(),
                        snap_id
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(target_eu.id.clone()),
                    evidence: serde_json::json!({
                        "seq": se.seq,
                        "recv_us": se.recv_us,
                        "key": key,
                        "snap_id": snap_id,
                    }),
                });
            }
        }
    }
}

fn argv_matches_cmd_args(argv: &[ByteStr], cmd: &ByteStr, args: &[ByteStr]) -> bool {
    if argv.len() != 1 + args.len() {
        return false;
    }
    argv[0].as_bytes().eq_ignore_ascii_case(cmd.as_bytes())
        && argv[1..].iter().zip(args.iter()).all(|(a, b)| a == b)
}

fn argv_eq(a: &[ByteStr], b: &[ByteStr]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    a[0].as_bytes().eq_ignore_ascii_case(b[0].as_bytes())
        && a[1..].iter().zip(&b[1..]).all(|(x, y)| x == y)
}

fn is_pure_read_command(cmd_upper: &str, args: &[ByteStr]) -> bool {
    match cmd_upper {
        "GET" | "MGET" | "STRLEN" | "GETRANGE" | "SUBSTR" | "GETBIT" | "BITCOUNT" | "BITPOS"
        | "BITFIELD_RO" | "EXISTS" | "TYPE" | "TTL" | "PTTL" | "EXPIRETIME" | "PEXPIRETIME"
        | "DUMP" | "SORT_RO" | "PFCOUNT" | "LLEN" | "LRANGE" | "LINDEX" | "LPOS" | "HGET"
        | "HMGET" | "HGETALL" | "HLEN" | "HEXISTS" | "HSTRLEN" | "HKEYS" | "HVALS"
        | "HRANDFIELD" | "HSCAN" | "HTTL" | "HPTTL" | "HEXPIRETIME" | "HPEXPIRETIME" | "SCARD"
        | "SISMEMBER" | "SMISMEMBER" | "SMEMBERS" | "SUNION" | "SINTER" | "SDIFF"
        | "SRANDMEMBER" | "ZCARD" | "ZSCORE" | "ZMSCORE" | "ZCOUNT" | "ZLEXCOUNT" | "ZRANK"
        | "ZREVRANK" | "ZRANGE" | "ZREVRANGE" | "ZRANGEBYSCORE" | "ZREVRANGEBYSCORE"
        | "ZRANGEBYLEX" | "ZREVRANGEBYLEX" | "GEODIST" | "GEOPOS" | "GEOHASH" | "GEOSEARCH"
        | "XLEN" | "XRANGE" | "XREVRANGE" | "XREAD" | "XPENDING" | "XINFO" | "KEYS" | "SCAN"
        | "RANDOMKEY" | "DBSIZE" | "EVAL_RO" | "EVALSHA_RO" | "FCALL_RO" => true,
        "GETEX" => args.len() == 1,
        "HGETEX" => hgetex_is_pure_read(args),
        "BITFIELD" => bitfield_is_pure_read(args),
        "SORT" => sort_is_pure_read(args),
        "EVAL" | "EVALSHA" | "FCALL" => {
            crate::kv_model::script::identify_catalog_script(cmd_upper, args)
                .is_some_and(crate::kv_model::script::CatalogScript::is_read_only)
        }
        // `XREADGROUP` with non-`>` IDs reads PEL without mutating state.
        "XREADGROUP" => !args.iter().any(|a| a.as_bytes() == b">"),
        _ => false,
    }
}

fn is_ok_status_noop_cmd(cmd_upper: &str, reply: &RespValue) -> bool {
    matches!(
        cmd_upper,
        "LTRIM" | "FLUSHDB" | "FLUSHALL" | "SWAPDB" | "RESTORE"
    ) && matches!(reply, RespValue::Status { val } if val.as_bytes().eq_ignore_ascii_case(b"OK"))
}

fn is_non_mutating_extended_reply(cmd_upper: &str, reply: &RespValue) -> bool {
    match cmd_upper {
        "SETBIT" => matches!(reply.as_int(), Some(0 | 1)),
        "BITFIELD" => matches!(reply, RespValue::Array { .. }),
        "PFCOUNT" | "PUBLISH" | "SPUBLISH" => reply.as_int().is_some(),
        _ => false,
    }
}

fn is_non_mutating_hash_expiry_reply(cmd_upper: &str, args: &[ByteStr], reply: &RespValue) -> bool {
    match cmd_upper {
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
        _ => false,
    }
}

fn is_valid_non_mutating_ok_op(
    op: &ClientHistoryRecord,
    cmd_upper: &str,
    sub_slot: Option<usize>,
) -> bool {
    let Some(reply) = &op.reply else {
        return false;
    };
    if matches!(reply, RespValue::Error { .. }) {
        return true;
    }
    if op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI") {
        // WATCH-aborted MULTI (`Nil`) or read-only/all-noop `Ok` MULTI (already validated in Phase B).
        if reply.is_nil() {
            return true;
        }
        if let RespValue::Array { elements } = reply {
            if let Some(sub_idx) = sub_slot {
                let sub_args = op
                    .sub_ops
                    .as_ref()
                    .and_then(|subs| subs.get(sub_idx))
                    .map(|s| s.args.as_slice())
                    .unwrap_or(&[]);
                return elements.get(sub_idx).is_some_and(|r| {
                    matches!(
                        r,
                        RespValue::Int { val: 0 } | RespValue::Nil | RespValue::Error { .. }
                    ) || is_ok_status_noop_cmd(cmd_upper, r)
                        || is_non_mutating_hash_expiry_reply(cmd_upper, sub_args, r)
                        || is_non_mutating_extended_reply(cmd_upper, r)
                });
            }
            if cmd_upper == "EXEC" {
                let Some(subs) = &op.sub_ops else {
                    return true;
                };
                return subs.iter().zip(elements.iter()).all(|(sub, r)| {
                    let sub_cmd = sub.cmd.to_lossy_string().to_ascii_uppercase();
                    is_pure_read_command(&sub_cmd, &sub.args)
                        || IGNORED_MONITOR_CMDS
                            .binary_search(&sub_cmd.as_str())
                            .is_ok()
                        || matches!(
                            r,
                            RespValue::Int { val: 0 } | RespValue::Nil | RespValue::Error { .. }
                        )
                        || is_ok_status_noop_cmd(&sub_cmd, r)
                        || is_non_mutating_hash_expiry_reply(&sub_cmd, &sub.args, r)
                        || is_non_mutating_extended_reply(&sub_cmd, r)
                });
            }
        }
        return false;
    }

    matches!(
        reply,
        RespValue::Int { val: 0 } | RespValue::Nil | RespValue::Error { .. }
    ) || matches!(reply, RespValue::Array { elements } if elements.is_empty())
        || is_ok_status_noop_cmd(cmd_upper, reply)
        || is_non_mutating_hash_expiry_reply(cmd_upper, &op.args, reply)
        || is_non_mutating_extended_reply(cmd_upper, reply)
}

fn is_plausible_unknown_noop_write(
    ctx: &CheckContext<'_>,
    timeline: &NodeTimeline,
    op: &ClientHistoryRecord,
    cmd_upper: &str,
    recv_us: u64,
) -> bool {
    // Conditionally-noop single writes and state-justified semantic rejections (`-WRONGTYPE`,
    // `-ERR`, e.g. `HSET`/`HINCRBY` on a key holding a `String`, or `INCR`/`HINCRBY` on a
    // non-integer value) can legitimately feed `MONITOR` and execute with 0 mutations when the
    // client abruptly disconnects before reading the reply (`outcome == Unknown`).
    let is_hash_array_noop_cmd = matches!(
        cmd_upper,
        "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" | "HPERSIST" | "HGETDEL" | "HGETEX"
    );
    let mut candidate_replies: Vec<RespValue> = if is_hash_array_noop_cmd {
        Vec::new()
    } else {
        match cmd_upper {
            "DEL" | "UNLINK" | "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST"
            | "SETNX" | "MSETNX" | "COPY" | "MOVE" | "LPUSHX" | "RPUSHX" | "LREM" | "HSETNX"
            | "HDEL" | "SADD" | "SREM" | "SMOVE" | "ZADD" | "ZREM" | "ZREMRANGEBYRANK"
            | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" | "XDEL" | "XTRIM" | "XACK" | "BITOP"
            | "GEOADD" | "GEOSEARCHSTORE" | "PFADD" | "SORT" => {
                vec![RespValue::Int { val: 0 }]
            }
            "SETBIT" => vec![RespValue::Int { val: 0 }, RespValue::Int { val: 1 }],
            "RESTORE" => vec![
                RespValue::Status {
                    val: ByteStr::from("OK"),
                },
                RespValue::Error {
                    code: "BUSYKEY".to_owned(),
                    val: ByteStr::from("BUSYKEY"),
                },
            ],
            "PFMERGE" => vec![RespValue::Error {
                code: "INVALIDOBJ".to_owned(),
                val: ByteStr::from("INVALIDOBJ"),
            }],
            "HSETEX" => {
                let mut v = vec![RespValue::Int { val: 0 }];
                if hsetex_has_expiry(&op.args) {
                    v.push(RespValue::Int { val: 1 });
                }
                v
            }
            "RENAME" => vec![RespValue::Status {
                val: ByteStr::from("OK"),
            }],
            "RENAMENX" => vec![RespValue::Int { val: 0 }],
            "SET" | "GETDEL" | "GETEX" | "LPOP" | "RPOP" | "BLPOP" | "BRPOP" | "LMOVE"
            | "BLMOVE" | "RPOPLPUSH" | "SPOP" | "BZPOPMIN" | "BZPOPMAX" | "BZMPOP" => {
                vec![RespValue::Nil]
            }
            "LTRIM" | "FLUSHDB" | "FLUSHALL" | "SWAPDB" => {
                vec![RespValue::Status {
                    val: ByteStr::from("OK"),
                }]
            }
            "XREADGROUP" => vec![
                RespValue::Nil,
                RespValue::Error {
                    code: "NOGROUP".to_owned(),
                    val: ByteStr::from("NOGROUP"),
                },
            ],
            "XGROUP" => vec![
                RespValue::Error {
                    code: "BUSYGROUP".to_owned(),
                    val: ByteStr::from("BUSYGROUP"),
                },
                RespValue::Error {
                    code: "NOGROUP".to_owned(),
                    val: ByteStr::from("NOGROUP"),
                },
            ],
            "ZPOPMIN" | "ZPOPMAX" => vec![RespValue::Array { elements: vec![] }],
            _ => Vec::new(),
        }
    };
    candidate_replies.push(RespValue::Error {
        code: "WRONGTYPE".to_owned(),
        val: ByteStr::from("WRONGTYPE"),
    });
    candidate_replies.push(RespValue::Error {
        code: "ERR".to_owned(),
        val: ByteStr::from("ERR"),
    });

    let wall_range = ctx
        .clock
        .wall_clock_range_ms(&timeline.node_id, op.invoke_us, recv_us);

    // Check ONLY states genuinely overlapping `[op.invoke_us, recv_us]` (never borrowing
    // stale pre-DEL states from earlier in history — R4 Blocker 2b).
    let active_boot = active_boot_at(timeline, recv_us).map(|(bid, _)| bid);
    let boot_at_invoke = active_boot_at(timeline, op.invoke_us)
        .map(|(bid, _)| bid)
        .or(active_boot);

    let mut candidate_states: Vec<&KvState> = Vec::new();
    // 1. State live right at `op.invoke_us`: the last EU strictly before `op.invoke_us` in the
    //    same boot incarnation, or that boot's `start_state` (or state `0` if `boots` is empty).
    if let Some(prior_eu) = timeline
        .units
        .iter()
        .rev()
        .find(|eu| eu.t_us < op.invoke_us && boot_at_invoke.is_none_or(|b| eu.id.boot_id == b))
    {
        if let Some(st) = timeline.states.get(prior_eu.timeline_idx) {
            candidate_states.push(st);
        }
    } else if let Some(b_rec) =
        boot_at_invoke.and_then(|bid| timeline.boots.iter().find(|b| b.boot_id == bid))
    {
        candidate_states.push(&b_rec.start_state);
    } else if let Some(st) = timeline.states.first() {
        candidate_states.push(st);
    }

    // 2. Any boot that started inside `(op.invoke_us, recv_us]`.
    for b in &timeline.boots {
        if b.t_us > op.invoke_us && b.t_us <= recv_us {
            candidate_states.push(&b.start_state);
        }
    }

    // 3. Post-states of EUs executing within `[op.invoke_us, recv_us]` in the active boot.
    for eu in &timeline.units {
        if eu.t_us >= op.invoke_us
            && eu.t_us <= recv_us
            && active_boot.is_none_or(|b| eu.id.boot_id == b)
        {
            if let Some(st) = timeline.states.get(eu.timeline_idx) {
                candidate_states.push(st);
            }
        }
    }

    if cmd_upper == "PUBLISH" || cmd_upper == "SPUBLISH" {
        return true;
    }

    for st in candidate_states {
        if is_hash_array_noop_cmd
            && hash_is_plausible_unknown_noop(st, op.db, cmd_upper, &op.args, wall_range)
        {
            return true;
        }
        if cmd_upper == "BITFIELD"
            && bitfield_is_plausible_unknown_noop(st, op.db, &op.args, wall_range)
        {
            return true;
        }
        for cand_reply in &candidate_replies {
            if is_valid_noop_write_reply(
                st,
                op.db,
                op.cmd.as_bytes(),
                &op.args,
                cand_reply,
                wall_range,
            ) {
                return true;
            }
        }
    }

    false
}

fn is_execabort_error(op: &ClientHistoryRecord) -> bool {
    if let Some(err) = &op.error {
        let trimmed = err.trim_start();
        if trimmed.starts_with("EXECABORT") || trimmed.starts_with("preexec:EXECABORT") {
            return true;
        }
    }
    matches!(
        &op.reply,
        Some(RespValue::Error { code, .. }) if code.eq_ignore_ascii_case("EXECABORT")
    )
}

fn node_has_min_replicas_to_write(ctx: &CheckContext<'_>, node_id: &str) -> bool {
    let in_conf = ctx
        .schedule
        .topology
        .nodes
        .iter()
        .find(|n| n.node_id == node_id)
        .is_some_and(|spec| {
            spec.valkey_config.iter().any(|(k, vals)| {
                (k.eq_ignore_ascii_case("min-replicas-to-write")
                    || k.eq_ignore_ascii_case("min-slaves-to-write"))
                    && vals
                        .iter()
                        .any(|v| v.trim().parse::<u64>().is_ok_and(|n| n > 0))
            })
        });
    if in_conf {
        return true;
    }
    ctx.schedule.atoms.iter().any(|atom| {
        if let dst_schema::FaultAction::ValkeyAdmin { pipeline, .. } = &atom.action {
            pipeline.iter().any(|cmd| {
                cmd.len() >= 4
                    && cmd[0].eq_ignore_ascii_case("CONFIG")
                    && cmd[1].eq_ignore_ascii_case("SET")
                    && (cmd[2].eq_ignore_ascii_case("min-replicas-to-write")
                        || cmd[2].eq_ignore_ascii_case("min-slaves-to-write"))
                    && cmd[3].trim().parse::<u64>().is_ok_and(|n| n > 0)
            })
        } else {
            false
        }
    })
}

fn node_was_replica_in_boot(
    ctx: &CheckContext<'_>,
    timeline: Option<&NodeTimeline>,
    node_id: &str,
    active_boot_id: Option<u32>,
) -> bool {
    if let Some(tl) = timeline {
        if tl.boots.iter().any(|b| {
            active_boot_id.is_none_or(|bid| b.boot_id == bid)
                && b.role == dst_schema::NodeRole::Replica
        }) || tl.role_changes.iter().any(|rc| {
            active_boot_id.is_none_or(|bid| rc.boot_id == bid)
                && rc.role == dst_schema::NodeRole::Replica
        }) {
            return true;
        }
    }
    ctx.schedule
        .topology
        .nodes
        .iter()
        .find(|n| n.node_id == node_id)
        .is_some_and(|n| n.initial_role == dst_schema::InitialRole::Replica)
}

fn is_watch_aborted_error(op: &ClientHistoryRecord) -> bool {
    op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI")
        && (op
            .error
            .as_deref()
            .is_some_and(|e| e.eq_ignore_ascii_case("watch_aborted"))
            || matches!(&op.reply, Some(RespValue::Nil)))
}

fn is_tracking_probe_arming_mget(
    ctx: &CheckContext<'_>,
    node_id: &str,
    db: DbId,
    cmd_upper: &str,
    argv: &[ByteStr],
) -> bool {
    if !matches!(cmd_upper, "MGET" | "GET" | "HGET" | "EXISTS") || argv.len() < 2 {
        return false;
    }
    // Check explicit `TrackingArm` side-effect records first (covers any DB / read command used
    // to arm `Standard`/`OPTIN` tracking probes).
    let arm_keys = if cmd_upper == "HGET" {
        &argv[1..2]
    } else {
        &argv[1..]
    };
    let matches_recorded_arm = ctx.side_effects.iter().any(|se| {
        se.node_id == node_id
            && matches!(
                &se.kind,
                SideEffectKind::TrackingArm {
                    db: arm_db,
                    keys,
                    ..
                } if *arm_db == db && arm_keys.iter().all(|k| keys.contains(k))
            )
    });
    if matches_recorded_arm {
        return true;
    }
    if cmd_upper != "MGET" || db != 0 {
        return false;
    }
    let node_role = ctx
        .workload
        .nodes
        .iter()
        .find(|n| n.node_id == node_id)
        .map(|n| n.role_hint);

    let mut prefixes: Vec<&str> = Vec::new();
    for obs in &ctx.workload.observer_pools {
        let ObserverPoolSpec::TrackingProbe {
            target,
            probe_keyspaces,
            ..
        } = obs
        else {
            continue;
        };
        let matches_node = match target {
            EndpointSelector::Node { node_id: id } => id == node_id,
            EndpointSelector::Role { role } => node_role == Some(*role),
            EndpointSelector::AllNodes => true,
        };
        if !matches_node {
            continue;
        }
        for ks_id in probe_keyspaces {
            if let Some(ks) = ctx.workload.keyspaces.iter().find(|k| k.id == *ks_id) {
                prefixes.push(ks.prefix.as_str());
            }
        }
    }
    if prefixes.is_empty() {
        return false;
    }

    argv[1..].iter().all(|key| {
        let Some(s) = key.as_str() else {
            return false;
        };
        let bare = if let Some(rest) = s.strip_prefix('{') {
            rest.split_once("}:").map_or(s, |(_, tail)| tail)
        } else {
            s
        };
        prefixes.iter().any(|pfx| bare.starts_with(pfx))
    })
}

fn is_declared_bootstrap_or_admin_argv(
    ctx: &CheckContext<'_>,
    node_id: &str,
    argv: &[ByteStr],
) -> bool {
    let matches_exact = |declared: &[String]| -> bool {
        declared.len() == argv.len()
            && declared.iter().enumerate().all(|(i, tok)| {
                if i == 0 {
                    argv[i]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case(tok))
                } else {
                    argv[i].as_bytes() == tok.as_bytes()
                }
            })
    };
    let node_role = ctx
        .workload
        .nodes
        .iter()
        .find(|n| n.node_id == node_id)
        .map(|n| n.role_hint);
    let in_bootstrap = ctx.workload.bootstrap.init_commands.iter().any(|ic| {
        let target_ok = match &ic.target {
            EndpointSelector::Node { node_id: id } => id == node_id,
            EndpointSelector::Role { role } => node_role == Some(*role),
            EndpointSelector::AllNodes => true,
        };
        target_ok && matches_exact(&ic.argv)
    });
    if in_bootstrap {
        return true;
    }
    ctx.schedule.atoms.iter().any(|atom| {
        if let dst_schema::FaultAction::ValkeyAdmin {
            pipeline,
            quiesce_undo,
            ..
        } = &atom.action
        {
            pipeline.iter().any(|c| matches_exact(c))
                || quiesce_undo
                    .as_ref()
                    .is_some_and(|u| u.iter().any(|c| matches_exact(c)))
        } else {
            false
        }
    })
}
