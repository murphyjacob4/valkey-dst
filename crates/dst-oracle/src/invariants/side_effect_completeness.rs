// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Side-effect completeness invariants (M6):
//!
//! 1. [`TrackingCompleteness`]: verifies that every unbroken `CLIENT TRACKING` observer connection
//!    segment (`Standard`, `OPTIN`, `BCAST [PREFIX ...]`, `NOLOOP`) receives all required
//!    invalidation frames (`TrackingInvalidation`) for subsequent mutations, expirations (including
//!    hash-field expiration `HDEL`), evictions, `FLUSHDB`/`FLUSHALL`, and `SWAPDB`.
//! 2. [`PubSubCompleteness`]: verifies that every unbroken `SUBSCRIBE` / `PSUBSCRIBE` /
//!    `SSUBSCRIBE` observer subscription segment receives every matching acknowledged `PUBLISH` /
//!    `SPUBLISH` (direct and replicated) with zero silent drops, zero duplicate/phantom
//!    deliveries, and strict per-publisher / execution-order FIFO delivery.

use crate::durability::{BootRecord, ExecutionUnit, NodeTimeline};
use crate::kv_model::script::parse_dynamic_script;
use crate::kv_model::{glob_match, parse_valkey_i64, KvState, KvValue};
use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use dst_schema::{
    ByteStr, ClientOutcome, FaultAction, MutateCause, PubSubSubKind, RespValue, SideEffectKind,
    SideEffectRecord, SimDiskPhase, TopologyMode, TrackingInvalidationMode,
};
use std::collections::{BTreeMap, BTreeSet};

/// Margin before an abrupt disconnect / crash where an in-flight invalidation or PubSub push frame
/// may legitimately still be in kernel TCP buffers when the socket is severed.
const DISCONNECT_DRAIN_MARGIN_US: u64 = 250_000;

/// Small margin at the very end of a multi-second run (e.g. an active-expiry cron firing right as
/// `sim-client` finishes closing observer sockets). Zero for sub-second synthetic unit tests.
const QUIESCE_END_MARGIN_US: u64 = 50_000;

/// Conservative RTT margin before a `Standard` re-arming read (`MGET`) to prove an earlier EU
/// executed strictly before the re-arming read was sent (TCP FIFO guarantees delivery prior to
/// the re-arm reply).
const REARM_FIFO_MARGIN_US: u64 = 250_000;

/// Maximum RTT + event-loop slack between an `Internal` lazy-expiry `DEL`/`UNLINK`/`HDEL`
/// triggered inside a `NOLOOP` observer's own `MGET` read and the resulting `TrackingArm` emitted
/// when that `MGET` reply arrives (`src/tracking.c:412`).
const NOLOOP_LAZY_EXPIRY_REARM_WINDOW_US: u64 = 100_000;

/// Upper bound on normal BCAST invalidation delivery latency after `max(eu.t_us, eu.durable_us)`
/// when no network delay/partition or `CLIENT PAUSE` overlaps the window, so a much-later
/// unrelated mutation to the same key cannot mask an earlier dropped invalidation.
const BCAST_NORMAL_DELIVERY_BOUND_US: u64 = 2_000_000;

// ============================================================================
// 1. TrackingCompleteness
// ============================================================================

/// Enforces `CLIENT TRACKING` invalidation completeness across `Standard`, `OPTIN`, `BCAST`, and
/// `NOLOOP` observer segments.
pub struct TrackingCompleteness;

impl Invariant for TrackingCompleteness {
    fn name(&self) -> &'static str {
        "TrackingCompleteness"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        let has_arms = ctx
            .side_effects
            .iter()
            .any(|se| matches!(se.kind, SideEffectKind::TrackingArm { .. }));
        if !has_arms {
            return;
        }

        let (run_start_us, observed_end_us) = compute_run_time_bounds(ctx);
        let observer_stop_us = observer_client_stop_us(ctx, observed_end_us);
        let run_span_us = observer_stop_us.saturating_sub(run_start_us);
        let pause_or_net_windows = collect_pause_or_net_fault_windows(ctx);

        // Group records by `(node_id, observer_id, conn_id)` sorted by `(seq, recv_us)`.
        let mut by_conn: BTreeMap<(&str, &str, &str), Vec<&SideEffectRecord>> = BTreeMap::new();
        for se in ctx.side_effects {
            if matches!(
                se.kind,
                SideEffectKind::TrackingArm { .. }
                    | SideEffectKind::TrackingInvalidation { .. }
                    | SideEffectKind::ObserverDisconnect { .. }
            ) {
                by_conn
                    .entry((
                        se.node_id.as_str(),
                        se.observer_id.as_str(),
                        se.conn_id.as_str(),
                    ))
                    .or_default()
                    .push(se);
            }
        }
        for list in by_conn.values_mut() {
            list.sort_by_key(|se| (se.seq, se.recv_us));
        }

        for ((node_id, observer_id, conn_id), records) in by_conn {
            let Some(tl) = ctx.nodes.get(node_id) else {
                continue;
            };
            let segments = split_observer_segments(&records);
            for seg in segments {
                let first_arm = seg
                    .records
                    .iter()
                    .find(|se| matches!(se.kind, SideEffectKind::TrackingArm { .. }));
                let Some(first_arm) = first_arm else {
                    continue;
                };
                let Some((boot_id, seg_end_us, ended_cleanly)) = resolve_segment_bounds(
                    tl,
                    first_arm.recv_us,
                    &seg,
                    observer_stop_us,
                    ctx.schedule.quiesce.no_quiesce,
                ) else {
                    continue;
                };
                let effective_end_us = if ended_cleanly {
                    seg_end_us
                } else {
                    abrupt_stall_adjusted_end_us(ctx, node_id, first_arm.recv_us, seg_end_us)
                };
                let margin_us = segment_end_margin_us(ended_cleanly, run_span_us);
                let cutoff_us = effective_end_us.saturating_sub(margin_us);

                let has_bcast = seg.records.iter().any(|se| {
                    matches!(
                        se.kind,
                        SideEffectKind::TrackingArm {
                            mode: TrackingInvalidationMode::Bcast,
                            ..
                        }
                    )
                });
                let has_standard = seg.records.iter().any(|se| {
                    matches!(
                        se.kind,
                        SideEffectKind::TrackingArm {
                            mode: TrackingInvalidationMode::Standard,
                            ..
                        }
                    )
                });

                // Pre-extract tracking effects for all EUs in this boot within the segment window.
                let boot_eus: Vec<(&ExecutionUnit, EuTrackingEffect)> = tl
                    .units
                    .iter()
                    .filter(|eu| {
                        eu.id.boot_id == boot_id
                            && eu.t_us > first_arm.recv_us
                            && eu.t_us <= cutoff_us
                    })
                    .filter_map(|eu| {
                        let prev_state = tl.states.get(eu.timeline_idx.saturating_sub(1));
                        let eff = extract_eu_tracking_effects(eu, prev_state);
                        if eff.is_flush_or_swapdb || !eff.modified_keys.is_empty() {
                            Some((eu, eff))
                        } else {
                            None
                        }
                    })
                    .collect();

                if boot_eus.is_empty() {
                    continue;
                }

                // Collect all `TrackingInvalidation` frames delivered in this segment.
                let invalidations: Vec<InvalidationFrame<'_>> = seg
                    .records
                    .iter()
                    .filter_map(|se| match &se.kind {
                        SideEffectKind::TrackingInvalidation { flush, keys, .. } => {
                            Some(InvalidationFrame {
                                seq: se.seq,
                                recv_us: se.recv_us,
                                flush: *flush,
                                keys: keys.as_deref().unwrap_or(&[]),
                            })
                        }
                        _ => None,
                    })
                    .collect();

                // Check 1-to-1 FIFO `flush: true` delivery for `FLUSHDB` / `FLUSHALL` / `SWAPDB`
                // (`src/tracking.c:487-515`: sends RESP NULL to EVERY tracking client, both
                // `Standard` and `BCAST`, regardless of `NOLOOP`).
                check_flush_and_swapdb_invalidations(
                    node_id,
                    observer_id,
                    conn_id,
                    first_arm.seq,
                    &boot_eus,
                    &invalidations,
                    out,
                );

                if has_bcast {
                    check_bcast_tracking_segment(
                        node_id,
                        observer_id,
                        conn_id,
                        &seg.records,
                        &boot_eus,
                        &invalidations,
                        run_span_us,
                        &pause_or_net_windows,
                        out,
                    );
                }

                if has_standard {
                    check_standard_tracking_segment(
                        node_id,
                        observer_id,
                        conn_id,
                        &seg.records,
                        &boot_eus,
                        &invalidations,
                        run_span_us,
                        out,
                    );
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct InvalidationFrame<'a> {
    seq: u64,
    recv_us: u64,
    flush: bool,
    keys: &'a [ByteStr],
}

impl<'a> InvalidationFrame<'a> {
    fn covers_key(&self, key: &[u8]) -> bool {
        self.flush || self.keys.iter().any(|k| k.as_bytes() == key)
    }
}

#[derive(Clone, Debug, Default)]
struct EuTrackingEffect {
    is_flush_or_swapdb: bool,
    is_swapdb: bool,
    modified_keys: BTreeSet<Vec<u8>>,
}

/// Computes the exact tracking invalidations Valkey is required to emit for `eu` (`signalModifiedKey`
/// / `trackingInvalidateKeysOnFlush`), excluding read-only source keys of multi-key copy/store
/// commands (`COPY`, `BITOP`, `SORT ... STORE`, `GEOSEARCHSTORE`, `PFMERGE`, `*STORE`),
/// non-existent keys in multi-key `DEL`/`UNLINK`, and `SMOVE` destination keys that already
/// contained the moved element.
fn extract_eu_tracking_effects(
    eu: &ExecutionUnit,
    prev_state: Option<&KvState>,
) -> EuTrackingEffect {
    let mut eff = EuTrackingEffect::default();
    // Roll a lightweight copy of `prev_state` only if the EU contains state-dependent
    // invalidation commands (`DEL`/`UNLINK`/`SMOVE`) inside a multi-sub-op EU; for single-record
    // EUs we read `prev_state` directly with zero clones.
    let mut rolling_opt: Option<KvState> = if eu.records.len() > 1
        && eu.records.iter().any(|sub| {
            sub.argv.first().and_then(ByteStr::as_str).is_some_and(|c| {
                c.eq_ignore_ascii_case("DEL")
                    || c.eq_ignore_ascii_case("UNLINK")
                    || c.eq_ignore_ascii_case("SMOVE")
            })
        }) {
        prev_state.cloned()
    } else {
        None
    };

    for (sub_idx, sub) in eu.records.iter().enumerate() {
        let Some(cmd_raw) = sub.argv.first().and_then(ByteStr::as_str) else {
            continue;
        };
        let cmd = cmd_raw.to_ascii_uppercase();
        let args = &sub.argv[1..];
        let state_before = rolling_opt.as_ref().or(prev_state);

        match cmd.as_str() {
            "FLUSHDB" | "FLUSHALL" => {
                eff.is_flush_or_swapdb = true;
            }
            "SWAPDB" => {
                // `SWAPDB id1 id2` is a no-op when `id1 == id2` (`src/db.c:1830`); otherwise
                // swapping databases changes key bindings across DBs and requires invalidation.
                let db1 = args.first().and_then(|a| parse_valkey_i64(a.as_bytes()));
                let db2 = args.get(1).and_then(|a| parse_valkey_i64(a.as_bytes()));
                if db1.is_some() && db2.is_some() && db1 != db2 {
                    eff.is_flush_or_swapdb = true;
                    eff.is_swapdb = true;
                }
            }
            // Non-keyspace commands: never call `signalModifiedKey`.
            "PUBLISH" | "SPUBLISH" | "FUNCTION" | "PING" | "SELECT" | "CONFIG" | "CLIENT"
            | "WAIT" | "WAITAOF" | "BGSAVE" | "BGREWRITEAOF" | "SAVE" | "MULTI" | "EXEC"
            | "DISCARD" | "REPLCONF" | "SCRIPT" | "DEBUG" | "READONLY" | "READWRITE" | "AUTH"
            | "HELLO" => {}
            "CLUSTER" => {
                if args
                    .first()
                    .and_then(ByteStr::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("FLUSHSLOT"))
                {
                    for (_, k) in &eu.touched_keys {
                        eff.modified_keys.insert(k.clone());
                    }
                }
            }
            // Replicated `PFCOUNT` on a replica skips `signalModifiedKey` if the replica already
            // warmed the HLL cardinality cache (`src/hyperloglog.c:1775`). Primary/standalone
            // `PFCOUNT` only emits an EU when cache was invalid and `signalModifiedKey` ran.
            "PFCOUNT" => {
                if sub.cause != MutateCause::Repl {
                    if let Some(k) = args.first() {
                        eff.modified_keys.insert(k.as_bytes().to_vec());
                    }
                }
            }
            // `DEL` / `UNLINK` propagate the full client argv even if some keys did not exist;
            // Valkey calls `signalModifiedKey` only for keys that actually existed (`src/db.c:919`).
            "DEL" | "UNLINK" => {
                for k in args {
                    let existed =
                        state_before.is_none_or(|st| st.get(sub.db, k.as_bytes()).is_some());
                    if existed {
                        eff.modified_keys.insert(k.as_bytes().to_vec());
                    }
                }
            }
            // Multi-key commands that mutate ONLY the destination key (sources are read-only).
            "COPY" | "BITOP" => {
                if let Some(dst) = args.get(1) {
                    eff.modified_keys.insert(dst.as_bytes().to_vec());
                }
            }
            "GEOSEARCHSTORE" | "PFMERGE" | "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE"
            | "ZUNIONSTORE" | "ZINTERSTORE" | "ZDIFFSTORE" | "ZRANGESTORE" => {
                if let Some(dst) = args.first() {
                    eff.modified_keys.insert(dst.as_bytes().to_vec());
                }
            }
            "SORT" => {
                for w in args.windows(2) {
                    if w[0]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("STORE"))
                    {
                        eff.modified_keys.insert(w[1].as_bytes().to_vec());
                    }
                }
            }
            // Two-key commands that unconditionally mutate BOTH `src` and `dst`.
            "RENAME" | "RENAMENX" | "LMOVE" | "RPOPLPUSH" => {
                if let Some(src) = args.first() {
                    eff.modified_keys.insert(src.as_bytes().to_vec());
                }
                if let Some(dst) = args.get(1) {
                    eff.modified_keys.insert(dst.as_bytes().to_vec());
                }
            }
            // `SMOVE src dst ele` (`src/t_set.c:691-699`) always calls `signalModifiedKey` on
            // `src`, and calls `signalModifiedKey` on `dst` only when `setTypeAdd(dstset, ele)`
            // actually adds a new member (i.e. `ele` was not already in a live `dst` set).
            "SMOVE" => {
                if let Some(src) = args.first() {
                    eff.modified_keys.insert(src.as_bytes().to_vec());
                }
                if let (Some(dst), Some(ele)) = (args.get(1), args.get(2)) {
                    let already_in_live_dst = state_before
                        .and_then(|st| st.get(sub.db, dst.as_bytes()))
                        .is_some_and(|entry| {
                            entry.expire_at_ms.is_none_or(|exp| exp > eu.wall_ms)
                                && matches!(
                                    &entry.value,
                                    KvValue::Set(members) if members.contains(ele.as_bytes())
                                )
                        });
                    if !already_in_live_dst {
                        eff.modified_keys.insert(dst.as_bytes().to_vec());
                    }
                }
            }
            // `MSET` / `MSETNX`: even indices are keys.
            "MSET" | "MSETNX" => {
                for pair in args.chunks(2) {
                    eff.modified_keys.insert(pair[0].as_bytes().to_vec());
                }
            }
            // `MSETEX numkeys k1 v1 ... [NX|XX] [EX|PX|EXAT|PXAT|KEEPTTL]`.
            "MSETEX" => {
                if let Some(n) = args
                    .first()
                    .and_then(|a| crate::kv_model::parse_valkey_i64(a.as_bytes()))
                    .filter(|&n| n >= 1)
                {
                    let n = n as usize;
                    for i in 0..n {
                        if let Some(k) = args.get(1 + i * 2) {
                            eff.modified_keys.insert(k.as_bytes().to_vec());
                        }
                    }
                }
            }
            // `XGROUP <subcmd> <key> ...` (`src/t_stream.c:2834-2879`).
            "XGROUP" => {
                if let Some(k) = args.get(1) {
                    eff.modified_keys.insert(k.as_bytes().to_vec());
                }
            }
            // `XREADGROUP`: only require invalidation if single-stream (`modified_stream` guard).
            "XREADGROUP" => {
                if let Some(pos) = args
                    .iter()
                    .position(|a| a.as_bytes().eq_ignore_ascii_case(b"STREAMS"))
                {
                    let tail = &args[pos + 1..];
                    if tail.len() == 2 {
                        eff.modified_keys.insert(tail[0].as_bytes().to_vec());
                    }
                }
            }
            // Standard single-key mutating commands (`key` at `args[0]`).
            "SET" | "SETEX" | "PSETEX" | "SETNX" | "GETSET" | "GETDEL" | "GETEX" | "APPEND"
            | "INCR" | "DECR" | "INCRBY" | "DECRBY" | "INCRBYFLOAT" | "SETRANGE" | "EXPIRE"
            | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" | "MOVE" | "SETBIT" | "BITFIELD"
            | "GEOADD" | "PFADD" | "RESTORE" | "LPUSH" | "LPUSHX" | "RPUSH" | "RPUSHX" | "LPOP"
            | "RPOP" | "LSET" | "LREM" | "LTRIM" | "LINSERT" | "HSET" | "HMSET" | "HSETNX"
            | "HSETEX" | "HDEL" | "HGETDEL" | "HGETEX" | "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT"
            | "HPEXPIREAT" | "HPERSIST" | "HINCRBY" | "HINCRBYFLOAT" | "SADD" | "SREM" | "SPOP"
            | "ZADD" | "ZREM" | "ZINCRBY" | "ZPOPMIN" | "ZPOPMAX" | "ZREMRANGEBYRANK"
            | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" | "XADD" | "XDEL" | "XTRIM" | "XACK"
            | "XCLAIM" | "XAUTOCLAIM" | "XSETID" => {
                if let Some(k) = args.first() {
                    eff.modified_keys.insert(k.as_bytes().to_vec());
                }
            }
            // Unknown / custom command: fall back to `eu.touched_keys` when single-sub-op.
            _ => {
                if eu.records.len() == 1 {
                    for (_, k) in &eu.touched_keys {
                        eff.modified_keys.insert(k.clone());
                    }
                }
            }
        }

        if let Some(ref mut st) = rolling_opt {
            if sub_idx + 1 < eu.records.len() {
                let _ =
                    crate::kv_model::apply_propagated_argv(st, sub.db, &sub.argv, eu.wall_ms, &[]);
            }
        }
    }

    eff
}

fn check_flush_and_swapdb_invalidations(
    node_id: &str,
    observer_id: &str,
    conn_id: &str,
    first_arm_seq: u64,
    boot_eus: &[(&ExecutionUnit, EuTrackingEffect)],
    invalidations: &[InvalidationFrame<'_>],
    out: &mut ViolationSink,
) {
    let flush_eus: Vec<(&ExecutionUnit, &EuTrackingEffect)> = boot_eus
        .iter()
        .filter(|(_, eff)| eff.is_flush_or_swapdb)
        .map(|(eu, eff)| (*eu, eff))
        .collect();
    if flush_eus.is_empty() {
        return;
    }

    let flush_frames: Vec<&InvalidationFrame<'_>> = invalidations
        .iter()
        .filter(|inv| inv.flush && inv.seq > first_arm_seq)
        .collect();

    // Match right-to-left: assign each `flush: true` frame (from latest to earliest) to the latest
    // unmatched flush/SWAPDB EU with `eu.t_us <= frame.recv_us`. This achieves the exact same
    // maximum cardinality matching as forward greedy matching while attributing any missing frame
    // to the actual offending EU (e.g. a `SWAPDB` followed by a valid `FLUSHDB` pins the blame on
    // `SWAPDB` instead of the later `FLUSHDB`).
    let mut eu_matched = vec![false; flush_eus.len()];
    let mut eu_search_hi = flush_eus.len();
    for frame in flush_frames.iter().rev() {
        while eu_search_hi > 0 && flush_eus[eu_search_hi - 1].0.t_us > frame.recv_us {
            eu_search_hi -= 1;
        }
        if eu_search_hi > 0 {
            eu_search_hi -= 1;
            eu_matched[eu_search_hi] = true;
        }
    }

    for ((eu, eff), matched) in flush_eus.into_iter().zip(eu_matched) {
        if matched {
            continue;
        }
        let cmd_label = if eff.is_swapdb {
            "SWAPDB"
        } else {
            "FLUSHDB/FLUSHALL"
        };
        out.emit(Violation {
            invariant: "TrackingCompleteness",
            category: InvariantCategory::Safety,
            message: format!(
                "tracking observer `{observer_id}` ({conn_id}) on `{node_id}` missed flush (`Nil`) invalidation for {cmd_label} EU {:?} at {}us",
                eu.id, eu.t_us
            ),
            node_id: Some(node_id.to_owned()),
            op_id: None,
            eu_id: Some(eu.id.clone()),
            evidence: serde_json::json!({
                "kind": if eff.is_swapdb { "missing_swapdb_invalidation" } else { "missing_flush_invalidation" },
                "observer_id": observer_id,
                "conn_id": conn_id,
                "eu_id": eu.id,
                "eu_t_us": eu.t_us,
                "is_swapdb": eff.is_swapdb,
            }),
        });
        // Report at most one missing flush/SWAPDB per observer segment to keep reports concise.
        break;
    }
}

#[allow(clippy::too_many_arguments)]
fn check_bcast_tracking_segment(
    node_id: &str,
    observer_id: &str,
    conn_id: &str,
    seg_records: &[&SideEffectRecord],
    boot_eus: &[(&ExecutionUnit, EuTrackingEffect)],
    invalidations: &[InvalidationFrame<'_>],
    run_span_us: u64,
    pause_or_net_windows: &[(u64, u64)],
    out: &mut ViolationSink,
) {
    // Find earliest `Bcast` arm and union of registered prefixes (`empty` => match all keys).
    let mut first_bcast: Option<(u64, u64, bool)> = None;
    let mut prefixes: Vec<Vec<u8>> = Vec::new();
    let mut match_all = false;
    for se in seg_records {
        if let SideEffectKind::TrackingArm {
            mode: TrackingInvalidationMode::Bcast,
            prefixes: pfx,
            noloop,
            ..
        } = &se.kind
        {
            if first_bcast.is_none() {
                first_bcast = Some((se.seq, se.recv_us, *noloop));
            }
            if pfx.is_empty() {
                match_all = true;
            } else {
                for p in pfx {
                    if p.as_bytes().is_empty() {
                        match_all = true;
                    } else if !prefixes.iter().any(|x| x.as_slice() == p.as_bytes()) {
                        prefixes.push(p.as_bytes().to_vec());
                    }
                }
            }
        }
    }
    let Some((arm_seq, arm_us, noloop)) = first_bcast else {
        return;
    };

    let key_matches_bcast = |key: &[u8]| -> bool {
        match_all || prefixes.iter().any(|p| key.starts_with(p.as_slice()))
    };

    for (eu, eff) in boot_eus {
        if eu.t_us <= arm_us {
            continue;
        }
        if noloop && eu.conn_id.as_deref() == Some(conn_id) {
            continue;
        }
        let ref_t = eu.durable_us.unwrap_or(eu.t_us).max(eu.t_us);
        for key in &eff.modified_keys {
            if !key_matches_bcast(key) {
                continue;
            }
            let covered = invalidations.iter().any(|inv| {
                if inv.seq <= arm_seq || inv.recv_us < eu.t_us || !inv.covers_key(key) {
                    return false;
                }
                if run_span_us < 1_000_000
                    || inv.recv_us <= ref_t.saturating_add(BCAST_NORMAL_DELIVERY_BOUND_US)
                {
                    return true;
                }
                // Allow longer delivery latency only when a network fault or `CLIENT PAUSE`
                // overlapped `[eu.t_us, inv.recv_us]`.
                pause_or_net_windows
                    .iter()
                    .any(|&(s, e)| s <= inv.recv_us && e >= eu.t_us)
            });
            if !covered {
                out.emit(Violation {
                    invariant: "TrackingCompleteness",
                    category: InvariantCategory::Safety,
                    message: format!(
                        "BCAST tracking observer `{observer_id}` ({conn_id}) on `{node_id}` missed invalidation for key {:?} mutated by EU {:?} at {}us",
                        ByteStr::from(key.as_slice()).to_lossy_string(),
                        eu.id,
                        eu.t_us
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    evidence: serde_json::json!({
                        "kind": "missing_bcast_invalidation",
                        "observer_id": observer_id,
                        "conn_id": conn_id,
                        "arm_us": arm_us,
                        "eu_id": eu.id,
                        "eu_t_us": eu.t_us,
                        "key": ByteStr::from(key.as_slice()),
                        "noloop": noloop,
                    }),
                });
                return;
            }
        }
    }
}

#[derive(Clone, Debug)]
struct StandardArmWindow {
    arm_seq: u64,
    arm_us: u64,
    noloop: bool,
    /// Subsequent re-arm timestamps `(seq, recv_us)` while the key stayed armed without an
    /// intervening invalidation.
    rearms: Vec<(u64, u64)>,
    /// First matching invalidation `(seq, recv_us)` that disarmed this window (`None` if still
    /// armed through `segment_end_us`).
    disarm: Option<(u64, u64)>,
}

#[allow(clippy::too_many_arguments)]
fn check_standard_tracking_segment(
    node_id: &str,
    observer_id: &str,
    conn_id: &str,
    seg_records: &[&SideEffectRecord],
    boot_eus: &[(&ExecutionUnit, EuTrackingEffect)],
    _invalidations: &[InvalidationFrame<'_>],
    run_span_us: u64,
    out: &mut ViolationSink,
) {
    // Build per-key armed intervals strictly in TCP FIFO `seq` order.
    let mut open_windows: BTreeMap<Vec<u8>, StandardArmWindow> = BTreeMap::new();
    let mut completed_windows: BTreeMap<Vec<u8>, Vec<StandardArmWindow>> = BTreeMap::new();

    for se in seg_records {
        match &se.kind {
            SideEffectKind::TrackingArm {
                mode: TrackingInvalidationMode::Standard,
                keys,
                noloop,
                ..
            } => {
                for k in keys {
                    let kb = k.as_bytes().to_vec();
                    if let Some(win) = open_windows.get_mut(&kb) {
                        win.rearms.push((se.seq, se.recv_us));
                    } else {
                        open_windows.insert(
                            kb,
                            StandardArmWindow {
                                arm_seq: se.seq,
                                arm_us: se.recv_us,
                                noloop: *noloop,
                                rearms: Vec::new(),
                                disarm: None,
                            },
                        );
                    }
                }
            }
            SideEffectKind::TrackingInvalidation { flush, keys, .. } => {
                if *flush {
                    for (kb, mut win) in std::mem::take(&mut open_windows) {
                        win.disarm = Some((se.seq, se.recv_us));
                        completed_windows.entry(kb).or_default().push(win);
                    }
                } else if let Some(inv_keys) = keys {
                    for k in inv_keys {
                        if let Some(mut win) = open_windows.remove(k.as_bytes()) {
                            win.disarm = Some((se.seq, se.recv_us));
                            completed_windows
                                .entry(k.as_bytes().to_vec())
                                .or_default()
                                .push(win);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    for (kb, win) in open_windows {
        completed_windows.entry(kb).or_default().push(win);
    }

    let rearm_margin = if run_span_us >= 1_000_000 {
        REARM_FIFO_MARGIN_US
    } else {
        0
    };

    for (key, windows) in &completed_windows {
        for win in windows {
            // Find the earliest EU in `boot_eus` that mutated `key` strictly after `win.arm_us`
            // (and strictly before `win.disarm`, if any).
            let mut noloop_disarmed_us: Option<u64> = None;
            for (eu, eff) in boot_eus {
                if eu.t_us <= win.arm_us {
                    continue;
                }
                if let Some((_, disarm_us)) = win.disarm {
                    if eu.t_us > disarm_us {
                        break;
                    }
                }
                if !eff.modified_keys.contains(key) {
                    continue;
                }
                if let Some(dis_t) = noloop_disarmed_us {
                    if eu.t_us >= dis_t {
                        // An earlier same-connection NOLOOP mutation already evicted `key` from
                        // `TrackingTable` (`src/tracking.c:412,432`); wait until a re-arm occurs.
                        let rearmed = win
                            .rearms
                            .iter()
                            .any(|&(_, r_us)| r_us > dis_t && eu.t_us > r_us);
                        if !rearmed {
                            continue;
                        }
                    }
                }
                let is_noloop_self_lazy_expiry =
                    win.noloop && is_internal_lazy_expiry_for_key(eu, key) && {
                        let ref_t = eu.durable_us.unwrap_or(eu.t_us).max(eu.t_us);
                        win.rearms.iter().any(|&(r_seq, r_us)| {
                            win.disarm.is_none_or(|(d_seq, _)| r_seq < d_seq)
                                && r_us >= eu.t_us
                                && r_us <= ref_t.saturating_add(NOLOOP_LAZY_EXPIRY_REARM_WINDOW_US)
                        })
                    };
                if is_noloop_self_lazy_expiry
                    || (win.noloop && eu.conn_id.as_deref() == Some(conn_id))
                {
                    noloop_disarmed_us = Some(eu.t_us);
                    continue;
                }

                // Case A: Window never received a disarming invalidation before segment end!
                if win.disarm.is_none() {
                    out.emit(Violation {
                        invariant: "TrackingCompleteness",
                        category: InvariantCategory::Safety,
                        message: format!(
                            "Standard tracking observer `{observer_id}` ({conn_id}) on `{node_id}` missed invalidation for armed key {:?} mutated by EU {:?} at {}us (armed at {}us)",
                            ByteStr::from(key.as_slice()).to_lossy_string(),
                            eu.id,
                            eu.t_us,
                            win.arm_us
                        ),
                        node_id: Some(node_id.to_owned()),
                        op_id: None,
                        eu_id: Some(eu.id.clone()),
                        evidence: serde_json::json!({
                            "kind": "missing_standard_invalidation",
                            "observer_id": observer_id,
                            "conn_id": conn_id,
                            "arm_seq": win.arm_seq,
                            "arm_us": win.arm_us,
                            "eu_id": eu.id,
                            "eu_t_us": eu.t_us,
                            "key": ByteStr::from(key.as_slice()),
                            "noloop": win.noloop,
                        }),
                    });
                    return;
                }

                // Case B: A later re-arm arrived strictly after `ref_t + rearm_margin` BEFORE
                // `win.disarm`, meaning `eu`'s invalidation was dropped before the re-arm read
                // was executed and a later mutation's invalidation closed the window!
                // Use `ref_t = eu.durable_us.unwrap_or(eu.t_us).max(eu.t_us)` because under
                // `appendfsync always` + `disk_delay`, `flushAppendOnlyFile()` stalls before
                // `handleClientsWithPendingWrites()`, so an earlier `MGET` reply queued prior to
                // `eu` and `eu`'s invalidation are flushed together when `fsync()` completes.
                if let Some((disarm_seq, disarm_us)) = win.disarm {
                    let ref_t = eu.durable_us.unwrap_or(eu.t_us).max(eu.t_us);
                    let dropped_before_rearm = win
                        .rearms
                        .iter()
                        .find(|&&(r_seq, r_us)| {
                            r_seq < disarm_seq && ref_t.saturating_add(rearm_margin) < r_us
                        })
                        .copied();
                    if let Some((rearm_seq, rearm_us)) = dropped_before_rearm {
                        out.emit(Violation {
                            invariant: "TrackingCompleteness",
                            category: InvariantCategory::Safety,
                            message: format!(
                                "Standard tracking observer `{observer_id}` ({conn_id}) on `{node_id}` missed invalidation for armed key {:?} mutated by EU {:?} at {}us before re-arm seq={} at {}us (next invalidation seq={} at {}us)",
                                ByteStr::from(key.as_slice()).to_lossy_string(),
                                eu.id,
                                eu.t_us,
                                rearm_seq,
                                rearm_us,
                                disarm_seq,
                                disarm_us
                            ),
                            node_id: Some(node_id.to_owned()),
                            op_id: None,
                            eu_id: Some(eu.id.clone()),
                            evidence: serde_json::json!({
                                "kind": "missing_standard_invalidation_before_rearm",
                                "observer_id": observer_id,
                                "conn_id": conn_id,
                                "arm_seq": win.arm_seq,
                                "arm_us": win.arm_us,
                                "rearm_seq": rearm_seq,
                                "rearm_us": rearm_us,
                                "disarm_seq": disarm_seq,
                                "disarm_us": disarm_us,
                                "eu_id": eu.id,
                                "eu_t_us": eu.t_us,
                                "key": ByteStr::from(key.as_slice()),
                            }),
                        });
                        return;
                    }
                }
                // `eu` was satisfied by `win.disarm`; `key` is disarmed for the rest of `win`.
                break;
            }
        }
    }
}

// ============================================================================
// 2. PubSubCompleteness
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SubKindKey {
    Message,
    Pmessage,
    Smessage,
}

impl From<PubSubSubKind> for SubKindKey {
    fn from(k: PubSubSubKind) -> Self {
        match k {
            PubSubSubKind::Message => Self::Message,
            PubSubSubKind::Pmessage => Self::Pmessage,
            PubSubSubKind::Smessage => Self::Smessage,
        }
    }
}

impl SubKindKey {
    fn to_schema(self) -> PubSubSubKind {
        match self {
            Self::Message => PubSubSubKind::Message,
            Self::Pmessage => PubSubSubKind::Pmessage,
            Self::Smessage => PubSubSubKind::Smessage,
        }
    }
}

/// Enforces `PUBLISH` / `SPUBLISH` delivery completeness, zero duplicate/phantom deliveries, and
/// strict per-publisher / execution-order FIFO ordering across unbroken `SUBSCRIBE`, `PSUBSCRIBE`,
/// and `SSUBSCRIBE` observer segments.
pub struct PubSubCompleteness;

impl Invariant for PubSubCompleteness {
    fn name(&self) -> &'static str {
        "PubSubCompleteness"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        let has_acks = ctx
            .side_effects
            .iter()
            .any(|se| matches!(se.kind, SideEffectKind::PubSubSubscribeAck { .. }));
        if !has_acks {
            return;
        }

        let (run_start_us, observed_end_us) = compute_run_time_bounds(ctx);
        let observer_stop_us = observer_client_stop_us(ctx, observed_end_us);
        let run_span_us = observer_stop_us.saturating_sub(run_start_us);
        let is_cluster = ctx.schedule.topology.mode == TopologyMode::Cluster;

        // Collect all executed & plausible publishes per `(node_id, boot_id)`.
        let all_publishes = collect_publishes(ctx);

        // Group PubSub-related side-effect records by `(node_id, observer_id, conn_id)`.
        let mut by_conn: BTreeMap<(&str, &str, &str), Vec<&SideEffectRecord>> = BTreeMap::new();
        for se in ctx.side_effects {
            if matches!(
                se.kind,
                SideEffectKind::PubSubSubscribeAck { .. }
                    | SideEffectKind::PubSub { .. }
                    | SideEffectKind::ObserverDisconnect { .. }
            ) {
                by_conn
                    .entry((
                        se.node_id.as_str(),
                        se.observer_id.as_str(),
                        se.conn_id.as_str(),
                    ))
                    .or_default()
                    .push(se);
            }
        }
        for list in by_conn.values_mut() {
            list.sort_by_key(|se| (se.seq, se.recv_us));
        }

        for ((node_id, observer_id, conn_id), records) in by_conn {
            let Some(tl) = ctx.nodes.get(node_id) else {
                continue;
            };
            let segments = split_observer_segments(&records);
            for seg in segments {
                let first_ack = seg
                    .records
                    .iter()
                    .find(|se| matches!(se.kind, SideEffectKind::PubSubSubscribeAck { .. }));
                let Some(first_ack) = first_ack else {
                    continue;
                };
                let Some((boot_id, seg_end_us, ended_cleanly)) = resolve_segment_bounds(
                    tl,
                    first_ack.recv_us,
                    &seg,
                    observer_stop_us,
                    ctx.schedule.quiesce.no_quiesce,
                ) else {
                    continue;
                };
                let effective_end_us = if ended_cleanly {
                    seg_end_us
                } else {
                    abrupt_stall_adjusted_end_us(ctx, node_id, first_ack.recv_us, seg_end_us)
                };
                let margin_us = segment_end_margin_us(ended_cleanly, run_span_us);
                let cutoff_us = effective_end_us.saturating_sub(margin_us);

                // Collect active subscriptions `(sub_kind, target) -> (ack_seq, ack_us)` in this
                // segment (ignoring `__keyspace@*__:*` / `__keyevent@*__:*` targets handled by
                // `NoLostVisibility::KeyspaceNotify`).
                let mut active_subs: BTreeMap<(SubKindKey, Vec<u8>), (u64, u64)> = BTreeMap::new();
                for se in &seg.records {
                    if let SideEffectKind::PubSubSubscribeAck { sub_kind, target } = &se.kind {
                        if is_keyspace_notify_target(target.as_bytes()) {
                            continue;
                        }
                        active_subs
                            .entry((SubKindKey::from(*sub_kind), target.as_bytes().to_vec()))
                            .or_insert((se.seq, se.recv_us));
                    }
                }
                if active_subs.is_empty() {
                    continue;
                }

                // Collect delivered `SideEffectKind::PubSub` frames in this segment.
                let delivered: Vec<DeliveredPubSub<'_>> = seg
                    .records
                    .iter()
                    .filter_map(|se| match &se.kind {
                        SideEffectKind::PubSub {
                            sub_kind,
                            pattern,
                            channel,
                            payload,
                        } => Some(DeliveredPubSub {
                            seq: se.seq,
                            recv_us: se.recv_us,
                            sub_kind: *sub_kind,
                            pattern: pattern.as_ref().map(ByteStr::as_bytes),
                            channel: channel.as_bytes(),
                            payload: payload.as_bytes(),
                        }),
                        _ => None,
                    })
                    .collect();

                // Build per-boot publish counts on `node_id` (or cluster-wide in Cluster mode) for
                // exact duplicate & phantom detection.
                let mut published_counts: BTreeMap<(bool, Vec<u8>, Vec<u8>), usize> =
                    BTreeMap::new();
                for p in &all_publishes {
                    let scope_ok = if is_cluster {
                        true
                    } else {
                        p.node_id == node_id && p.boot_id.is_none_or(|b| b == boot_id)
                    };
                    if scope_ok {
                        *published_counts
                            .entry((p.is_sharded, p.channel.clone(), p.payload.clone()))
                            .or_insert(0) += 1;
                    }
                }

                // Check 1: Zero duplicate / phantom deliveries per `(sub_kind, pattern, channel, payload)`.
                type DeliveredKey = (SubKindKey, Option<Vec<u8>>, Vec<u8>, Vec<u8>);
                let mut delivered_counts: BTreeMap<DeliveredKey, Vec<u64>> = BTreeMap::new();
                for d in &delivered {
                    delivered_counts
                        .entry((
                            SubKindKey::from(d.sub_kind),
                            d.pattern.map(|p| p.to_vec()),
                            d.channel.to_vec(),
                            d.payload.to_vec(),
                        ))
                        .or_default()
                        .push(d.seq);
                }
                for ((sub_kind_key, pattern, channel, payload), seqs) in &delivered_counts {
                    let sub_kind = sub_kind_key.to_schema();
                    let is_sharded = sub_kind == PubSubSubKind::Smessage;
                    let pub_cnt = published_counts
                        .get(&(is_sharded, channel.clone(), payload.clone()))
                        .copied()
                        .unwrap_or(0);
                    if seqs.len() > pub_cnt {
                        let kind = if pub_cnt == 0 {
                            "phantom_pubsub_delivery"
                        } else {
                            "duplicate_pubsub_delivery"
                        };
                        out.emit(Violation {
                            invariant: "PubSubCompleteness",
                            category: InvariantCategory::Safety,
                            message: format!(
                                "PubSub observer `{observer_id}` ({conn_id}) on `{node_id}` received {} {:?} frame(s) for channel {:?} payload {:?}, but only {} matching publish(es) occurred",
                                seqs.len(),
                                sub_kind,
                                ByteStr::from(channel.as_slice()).to_lossy_string(),
                                ByteStr::from(payload.as_slice()).to_lossy_string(),
                                pub_cnt
                            ),
                            node_id: Some(node_id.to_owned()),
                            op_id: None,
                            eu_id: None,
                            evidence: serde_json::json!({
                                "kind": kind,
                                "observer_id": observer_id,
                                "conn_id": conn_id,
                                "sub_kind": sub_kind,
                                "pattern": pattern.as_ref().map(|p| ByteStr::from(p.as_slice())),
                                "channel": ByteStr::from(channel.as_slice()),
                                "payload": ByteStr::from(payload.as_slice()),
                                "delivered_count": seqs.len(),
                                "published_count": pub_cnt,
                                "delivered_seqs": seqs,
                            }),
                        });
                    }
                }

                // Filter qualifying confirmed (`Ok` client op or `Repl`/script EU) publishes on
                // `node_id` in `boot_id`.
                let node_confirmed_pubs: Vec<&PublishEvent> = all_publishes
                    .iter()
                    .filter(|p| {
                        p.confirmed
                            && p.node_id == node_id
                            && p.boot_id.is_none_or(|b| b == boot_id)
                    })
                    .collect();

                // Check 2 (Completeness + receiver count) & Check 3 (Strict FIFO ordering) per
                // active subscription `(sub_kind, target)`.
                for ((sub_kind_key, target), &(ack_seq, ack_us)) in &active_subs {
                    let sub_kind = sub_kind_key.to_schema();
                    let matching_pubs: Vec<&PublishEvent> = node_confirmed_pubs
                        .iter()
                        .copied()
                        .filter(|p| {
                            pub_matches_sub(p.is_sharded, &p.channel, sub_kind, target)
                                && p.invoke_us > ack_us
                                && p.complete_us <= cutoff_us
                        })
                        .collect();

                    if matching_pubs.is_empty() {
                        continue;
                    }

                    // Collect delivered frames for this specific subscription after `ack_seq`.
                    let sub_delivered: Vec<&DeliveredPubSub<'_>> = delivered
                        .iter()
                        .filter(|d| {
                            d.seq > ack_seq
                                && d.sub_kind == sub_kind
                                && match sub_kind {
                                    PubSubSubKind::Pmessage => d.pattern == Some(target.as_slice()),
                                    PubSubSubKind::Message | PubSubSubKind::Smessage => {
                                        d.channel == target.as_slice()
                                    }
                                }
                        })
                        .collect();

                    // Match each qualifying publish to a distinct delivered frame in FIFO order.
                    let mut used_delivery_indices: BTreeSet<usize> = BTreeSet::new();
                    let mut unique_matched: Vec<(&PublishEvent, u64)> = Vec::new();
                    let mut missing_reported = false;

                    for p in &matching_pubs {
                        // Direct `Ok` client publish while our subscription was provably active
                        // must report `receivers >= 1`.
                        if p.reply_count == Some(0) {
                            out.emit(Violation {
                                invariant: "PubSubCompleteness",
                                category: InvariantCategory::Safety,
                                message: format!(
                                    "PUBLISH/SPUBLISH op_id={:?} on `{node_id}` channel {:?} payload {:?} returned 0 receivers despite active {:?} subscription {:?} on `{observer_id}` ({conn_id})",
                                    p.op_id,
                                    ByteStr::from(p.channel.as_slice()).to_lossy_string(),
                                    ByteStr::from(p.payload.as_slice()).to_lossy_string(),
                                    sub_kind,
                                    ByteStr::from(target.as_slice()).to_lossy_string()
                                ),
                                node_id: Some(node_id.to_owned()),
                                op_id: p.op_id,
                                eu_id: p.eu_id.clone(),
                                evidence: serde_json::json!({
                                    "kind": "pubsub_zero_receivers_reply",
                                    "observer_id": observer_id,
                                    "conn_id": conn_id,
                                    "sub_kind": sub_kind,
                                    "target": ByteStr::from(target.as_slice()),
                                    "channel": ByteStr::from(p.channel.as_slice()),
                                    "payload": ByteStr::from(p.payload.as_slice()),
                                    "ack_us": ack_us,
                                    "invoke_us": p.invoke_us,
                                    "complete_us": p.complete_us,
                                }),
                            });
                        }

                        let found = sub_delivered.iter().enumerate().find(|(idx, d)| {
                            !used_delivery_indices.contains(idx)
                                && d.channel == p.channel.as_slice()
                                && d.payload == p.payload.as_slice()
                                && d.recv_us >= p.invoke_us
                        });

                        if let Some((idx, d)) = found {
                            used_delivery_indices.insert(idx);
                            let pub_cnt = published_counts
                                .get(&(p.is_sharded, p.channel.clone(), p.payload.clone()))
                                .copied()
                                .unwrap_or(0);
                            if pub_cnt == 1 {
                                unique_matched.push((p, d.seq));
                            }
                        } else if !missing_reported {
                            missing_reported = true;
                            out.emit(Violation {
                                invariant: "PubSubCompleteness",
                                category: InvariantCategory::Safety,
                                message: format!(
                                    "PubSub observer `{observer_id}` ({conn_id}) on `{node_id}` missed {:?} delivery for channel {:?} payload {:?} (sub target {:?}, ack_us={ack_us}, pub=[{}, {}])",
                                    sub_kind,
                                    ByteStr::from(p.channel.as_slice()).to_lossy_string(),
                                    ByteStr::from(p.payload.as_slice()).to_lossy_string(),
                                    ByteStr::from(target.as_slice()).to_lossy_string(),
                                    p.invoke_us,
                                    p.complete_us
                                ),
                                node_id: Some(node_id.to_owned()),
                                op_id: p.op_id,
                                eu_id: p.eu_id.clone(),
                                evidence: serde_json::json!({
                                    "kind": "missing_pubsub_delivery",
                                    "observer_id": observer_id,
                                    "conn_id": conn_id,
                                    "sub_kind": sub_kind,
                                    "target": ByteStr::from(target.as_slice()),
                                    "channel": ByteStr::from(p.channel.as_slice()),
                                    "payload": ByteStr::from(p.payload.as_slice()),
                                    "ack_us": ack_us,
                                    "invoke_us": p.invoke_us,
                                    "complete_us": p.complete_us,
                                    "reply_count": p.reply_count,
                                    "is_replicated": p.is_replicated,
                                }),
                            });
                        }
                    }

                    // Check 3a: Execution-order / real-time FIFO across all uniquely published
                    // messages delivered on this subscription.
                    check_pubsub_fifo_order(
                        node_id,
                        observer_id,
                        conn_id,
                        sub_kind,
                        target,
                        &unique_matched,
                        out,
                    );
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct PublishEvent {
    node_id: String,
    boot_id: Option<u32>,
    is_sharded: bool,
    channel: Vec<u8>,
    payload: Vec<u8>,
    invoke_us: u64,
    complete_us: u64,
    /// Exact server trace `(first_seq, sub_idx)` when matched to an `ExecutionUnit` on `node_id`.
    eu_order: Option<(u64, usize)>,
    /// Publisher client connection + `(wire_seq, sub_idx)` when originating from a client op.
    pub_conn_wire: Option<(String, u64, usize)>,
    op_id: Option<u64>,
    eu_id: Option<crate::kv_model::ExecutionUnitId>,
    reply_count: Option<i64>,
    is_replicated: bool,
    /// `true` for confirmed `ClientOutcome::Ok` ops and executed `ExecutionUnit`s; `false` for
    /// `ClientOutcome::Unknown` ops (counted for duplicate/phantom checks, not required to arrive).
    confirmed: bool,
}

#[derive(Clone, Debug)]
struct DeliveredPubSub<'a> {
    seq: u64,
    recv_us: u64,
    sub_kind: PubSubSubKind,
    pattern: Option<&'a [u8]>,
    channel: &'a [u8],
    payload: &'a [u8],
}

fn collect_publishes(ctx: &CheckContext<'_>) -> Vec<PublishEvent> {
    let mut events = Vec::new();
    let mut covered_eus: BTreeSet<crate::kv_model::ExecutionUnitId> = BTreeSet::new();

    for op in ctx.client_ops {
        if op.outcome == ClientOutcome::Failed {
            continue;
        }
        let tl = ctx.nodes.get(&op.target_node);
        let matched_eu_id = ctx
            .matched_eu_for_attempt(op.op_id, op.attempt)
            .or_else(|| ctx.matched_eu(op.op_id));
        let matched_eu = matched_eu_id
            .as_ref()
            .and_then(|id| tl.and_then(|t| t.unit(id)));

        let cmd_upper = op.cmd.to_lossy_string().to_ascii_uppercase();
        if (cmd_upper == "PUBLISH" || cmd_upper == "SPUBLISH") && op.args.len() == 2 {
            let reply_count = match &op.reply {
                Some(RespValue::Int { val }) => Some(*val),
                Some(RespValue::Error { .. }) => continue,
                _ => None,
            };
            let confirmed = op.outcome == ClientOutcome::Ok && reply_count.is_some();
            let comp_us = op.complete_us.unwrap_or(op.invoke_us);
            let boot_id = matched_eu
                .map(|eu| eu.id.boot_id)
                .or_else(|| tl.and_then(|t| active_boot_at(t, op.invoke_us).map(|b| b.boot_id)));
            if let Some(ref eid) = matched_eu_id {
                covered_eus.insert(eid.clone());
            }
            events.push(PublishEvent {
                node_id: op.target_node.clone(),
                boot_id,
                is_sharded: cmd_upper == "SPUBLISH",
                channel: op.args[0].as_bytes().to_vec(),
                payload: op.args[1].as_bytes().to_vec(),
                invoke_us: op.invoke_us,
                complete_us: comp_us,
                eu_order: matched_eu.map(|eu| (eu.first_seq, 0)),
                pub_conn_wire: op.wire_seq.map(|w| (op.conn_id.clone(), w, 0)),
                op_id: Some(op.op_id),
                eu_id: matched_eu_id,
                reply_count,
                is_replicated: false,
                confirmed,
            });
        } else if cmd_upper == "MULTI" {
            let Some(subs) = op.sub_ops.as_deref() else {
                continue;
            };
            let reply_elems = match &op.reply {
                Some(RespValue::Array { elements }) => Some(elements.as_slice()),
                Some(RespValue::Nil | RespValue::Error { .. }) => continue,
                _ => None,
            };
            let comp_us = op.complete_us.unwrap_or(op.invoke_us);
            let boot_id = matched_eu
                .map(|eu| eu.id.boot_id)
                .or_else(|| tl.and_then(|t| active_boot_at(t, op.invoke_us).map(|b| b.boot_id)));
            if let Some(ref eid) = matched_eu_id {
                covered_eus.insert(eid.clone());
            }
            for (sub_idx, sc) in subs.iter().enumerate() {
                let sc_upper = sc.cmd.to_lossy_string().to_ascii_uppercase();
                if (sc_upper != "PUBLISH" && sc_upper != "SPUBLISH") || sc.args.len() != 2 {
                    continue;
                }
                let sub_reply = reply_elems.and_then(|els| els.get(sub_idx));
                let reply_count = match sub_reply {
                    Some(RespValue::Int { val }) => Some(*val),
                    Some(RespValue::Error { .. }) => continue,
                    _ => None,
                };
                let confirmed = op.outcome == ClientOutcome::Ok && reply_count.is_some();
                events.push(PublishEvent {
                    node_id: op.target_node.clone(),
                    boot_id,
                    is_sharded: sc_upper == "SPUBLISH",
                    channel: sc.args[0].as_bytes().to_vec(),
                    payload: sc.args[1].as_bytes().to_vec(),
                    invoke_us: op.invoke_us,
                    complete_us: comp_us,
                    eu_order: matched_eu.map(|eu| (eu.first_seq, sub_idx)),
                    pub_conn_wire: op.wire_seq.map(|w| (op.conn_id.clone(), w, sub_idx)),
                    op_id: Some(op.op_id),
                    eu_id: matched_eu_id.clone(),
                    reply_count,
                    is_replicated: false,
                    confirmed,
                });
            }
        } else if let Some(plan) = parse_dynamic_script(&cmd_upper, &op.args) {
            let comp_us = op.complete_us.unwrap_or(op.invoke_us);
            let boot_id = matched_eu
                .map(|eu| eu.id.boot_id)
                .or_else(|| tl.and_then(|t| active_boot_at(t, op.invoke_us).map(|b| b.boot_id)));
            if op.outcome == ClientOutcome::Ok {
                let Some(RespValue::Array { elements }) = &op.reply else {
                    continue;
                };
                if elements.len() != plan.commands.len() {
                    continue;
                }
                if let Some(ref eid) = matched_eu_id {
                    covered_eus.insert(eid.clone());
                }
                for (sub_idx, (sc, sub_reply)) in
                    plan.commands.iter().zip(elements.iter()).enumerate()
                {
                    let sc_upper = sc.cmd.to_lossy_string().to_ascii_uppercase();
                    if (sc_upper != "PUBLISH" && sc_upper != "SPUBLISH") || sc.args.len() != 2 {
                        continue;
                    }
                    let reply_count = match sub_reply {
                        RespValue::Int { val } => Some(*val),
                        RespValue::Error { .. } => continue,
                        _ => None,
                    };
                    let confirmed = reply_count.is_some();
                    events.push(PublishEvent {
                        node_id: op.target_node.clone(),
                        boot_id,
                        is_sharded: sc_upper == "SPUBLISH",
                        channel: sc.args[0].as_bytes().to_vec(),
                        payload: sc.args[1].as_bytes().to_vec(),
                        invoke_us: op.invoke_us,
                        complete_us: comp_us,
                        eu_order: matched_eu.map(|eu| (eu.first_seq, sub_idx)),
                        pub_conn_wire: op.wire_seq.map(|w| (op.conn_id.clone(), w, sub_idx)),
                        op_id: Some(op.op_id),
                        eu_id: matched_eu_id.clone(),
                        reply_count,
                        is_replicated: false,
                        confirmed,
                    });
                }
            } else if matched_eu.is_none() {
                // `Unknown` dynamic script without a matched EU (e.g. Cluster mode where PUBLISH
                // does not emit an EU, or aborted/disconnected before recording): emit unconfirmed
                // candidate publish events so legitimate deliveries are not flagged as phantom.
                for (sub_idx, sc) in plan.commands.iter().enumerate() {
                    let sc_upper = sc.cmd.to_lossy_string().to_ascii_uppercase();
                    if (sc_upper != "PUBLISH" && sc_upper != "SPUBLISH") || sc.args.len() != 2 {
                        continue;
                    }
                    events.push(PublishEvent {
                        node_id: op.target_node.clone(),
                        boot_id,
                        is_sharded: sc_upper == "SPUBLISH",
                        channel: sc.args[0].as_bytes().to_vec(),
                        payload: sc.args[1].as_bytes().to_vec(),
                        invoke_us: op.invoke_us,
                        complete_us: comp_us,
                        eu_order: None,
                        pub_conn_wire: op.wire_seq.map(|w| (op.conn_id.clone(), w, sub_idx)),
                        op_id: Some(op.op_id),
                        eu_id: None,
                        reply_count: None,
                        is_replicated: false,
                        confirmed: false,
                    });
                }
            }
            // Note: `Unknown` dynamic script WITH a matched EU intentionally leaves `matched_eu_id`
            // out of `covered_eus` so the EU-record scan below emits confirmed events exclusively
            // for the `PUBLISH`/`SPUBLISH` commands that actually committed before the abort.
        }
    }

    // Add replicated `PUBLISH`/`SPUBLISH` EUs (and any Lua/script-originated `PUBLISH`/`SPUBLISH`
    // EUs not already covered by a direct client op above).
    for (node_id, tl) in ctx.nodes {
        for eu in &tl.units {
            if covered_eus.contains(&eu.id) {
                continue;
            }
            for (sub_idx, sub) in eu.records.iter().enumerate() {
                if sub.argv.len() != 3 {
                    continue;
                }
                let Some(cmd_raw) = sub.argv[0].as_str() else {
                    continue;
                };
                let is_sharded = if cmd_raw.eq_ignore_ascii_case("PUBLISH") {
                    false
                } else if cmd_raw.eq_ignore_ascii_case("SPUBLISH") {
                    true
                } else {
                    continue;
                };
                events.push(PublishEvent {
                    node_id: node_id.clone(),
                    boot_id: Some(eu.id.boot_id),
                    is_sharded,
                    channel: sub.argv[1].as_bytes().to_vec(),
                    payload: sub.argv[2].as_bytes().to_vec(),
                    invoke_us: eu.t_us,
                    complete_us: eu.t_us,
                    eu_order: Some((eu.first_seq, sub_idx)),
                    pub_conn_wire: None,
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    reply_count: None,
                    is_replicated: eu.cause == MutateCause::Repl,
                    confirmed: true,
                });
            }
        }
    }

    events
}

fn check_pubsub_fifo_order(
    node_id: &str,
    observer_id: &str,
    conn_id: &str,
    sub_kind: PubSubSubKind,
    target: &[u8],
    matched: &[(&PublishEvent, u64)],
    out: &mut ViolationSink,
) {
    if matched.len() < 2 {
        return;
    }

    // 1. Server execution-order FIFO (`eu_order` strictly ordered within the same boot!).
    let mut by_eu: Vec<((u64, usize), &PublishEvent, u64)> = matched
        .iter()
        .filter_map(|&(p, seq)| p.eu_order.map(|ord| (ord, p, seq)))
        .collect();
    by_eu.sort_by_key(|&(ord, _, _)| ord);
    for pair in by_eu.windows(2) {
        let (_, p1, seq1) = pair[0];
        let (_, p2, seq2) = pair[1];
        if seq1 >= seq2 {
            emit_fifo_violation(
                node_id,
                observer_id,
                conn_id,
                sub_kind,
                target,
                "execution_order",
                p1,
                seq1,
                p2,
                seq2,
                out,
            );
            return;
        }
    }

    // 2. Per-publisher connection wire-order FIFO (`same conn_id, (wire_seq1, sub1) < (wire_seq2, sub2)`).
    type ConnWireEntry<'a> = ((u64, usize), &'a PublishEvent, u64);
    let mut by_pub_conn: BTreeMap<&str, Vec<ConnWireEntry<'_>>> = BTreeMap::new();
    for &(p, seq) in matched {
        if let Some((ref pc, ws, sub_idx)) = p.pub_conn_wire {
            by_pub_conn
                .entry(pc.as_str())
                .or_default()
                .push(((ws, sub_idx), p, seq));
        }
    }
    for mut list in by_pub_conn.into_values() {
        list.sort_by_key(|&(ord, _, _)| ord);
        for pair in list.windows(2) {
            let (_, p1, seq1) = pair[0];
            let (_, p2, seq2) = pair[1];
            if seq1 >= seq2 {
                emit_fifo_violation(
                    node_id,
                    observer_id,
                    conn_id,
                    sub_kind,
                    target,
                    "per_connection_wire_order",
                    p1,
                    seq1,
                    p2,
                    seq2,
                    out,
                );
                return;
            }
        }
    }

    // 3. Real-time happens-before FIFO (`p1.complete_us < p2.invoke_us` across any publishers).
    let mut by_complete: Vec<(&PublishEvent, u64)> = matched.to_vec();
    by_complete.sort_by_key(|&(p, seq)| (p.complete_us, seq));
    let mut by_invoke: Vec<(&PublishEvent, u64)> = matched.to_vec();
    by_invoke.sort_by_key(|&(p, seq)| (p.invoke_us, seq));

    let mut max_seen_seq: Option<(&PublishEvent, u64)> = None;
    let mut c_idx = 0usize;
    for (p2, seq2) in by_invoke {
        while c_idx < by_complete.len() && by_complete[c_idx].0.complete_us < p2.invoke_us {
            let (p1, seq1) = by_complete[c_idx];
            if max_seen_seq.is_none_or(|(_, ms)| seq1 > ms) {
                max_seen_seq = Some((p1, seq1));
            }
            c_idx += 1;
        }
        if let Some((p1, seq1)) = max_seen_seq {
            if seq1 >= seq2 {
                emit_fifo_violation(
                    node_id,
                    observer_id,
                    conn_id,
                    sub_kind,
                    target,
                    "realtime_happens_before",
                    p1,
                    seq1,
                    p2,
                    seq2,
                    out,
                );
                return;
            }
        }
    }

    // 4. `ArgExpr::Seq` payload order (`<prefix>:<worker_id>:<seq>` on same connection or
    //    replicated stream).
    type WorkerSeqKey = (String, String, Option<String>);
    type WorkerSeqEntry<'a> = (u64, &'a PublishEvent, u64);
    let mut by_worker_seq: BTreeMap<WorkerSeqKey, Vec<WorkerSeqEntry<'_>>> = BTreeMap::new();
    for &(p, seq) in matched {
        if let Some((pfx, wid, n)) = parse_seq_payload(&p.payload) {
            let conn_key = p.pub_conn_wire.as_ref().map(|(c, _, _)| c.clone());
            by_worker_seq
                .entry((pfx, wid, conn_key))
                .or_default()
                .push((n, p, seq));
        }
    }
    for mut list in by_worker_seq.into_values() {
        list.sort_by_key(|&(n, _, _)| n);
        for pair in list.windows(2) {
            let (n1, p1, seq1) = pair[0];
            let (n2, p2, seq2) = pair[1];
            if n1 < n2 && seq1 >= seq2 {
                emit_fifo_violation(
                    node_id,
                    observer_id,
                    conn_id,
                    sub_kind,
                    target,
                    "worker_seq_order",
                    p1,
                    seq1,
                    p2,
                    seq2,
                    out,
                );
                return;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_fifo_violation(
    node_id: &str,
    observer_id: &str,
    conn_id: &str,
    sub_kind: PubSubSubKind,
    target: &[u8],
    order_kind: &str,
    p1: &PublishEvent,
    seq1: u64,
    p2: &PublishEvent,
    seq2: u64,
    out: &mut ViolationSink,
) {
    out.emit(Violation {
        invariant: "PubSubCompleteness",
        category: InvariantCategory::Safety,
        message: format!(
            "PubSub FIFO violation ({order_kind}) on `{observer_id}` ({conn_id}) node `{node_id}` sub {:?} {:?}: earlier publish {:?} delivered at seq={seq1} after later publish {:?} at seq={seq2}",
            sub_kind,
            ByteStr::from(target).to_lossy_string(),
            ByteStr::from(p1.payload.as_slice()).to_lossy_string(),
            ByteStr::from(p2.payload.as_slice()).to_lossy_string(),
        ),
        node_id: Some(node_id.to_owned()),
        op_id: p2.op_id.or(p1.op_id),
        eu_id: p2.eu_id.clone().or_else(|| p1.eu_id.clone()),
        evidence: serde_json::json!({
            "kind": "pubsub_fifo_order_violation",
            "order_kind": order_kind,
            "observer_id": observer_id,
            "conn_id": conn_id,
            "sub_kind": sub_kind,
            "target": ByteStr::from(target),
            "earlier_payload": ByteStr::from(p1.payload.as_slice()),
            "earlier_delivered_seq": seq1,
            "earlier_op_id": p1.op_id,
            "later_payload": ByteStr::from(p2.payload.as_slice()),
            "later_delivered_seq": seq2,
            "later_op_id": p2.op_id,
        }),
    });
}

fn pub_matches_sub(
    is_sharded: bool,
    channel: &[u8],
    sub_kind: PubSubSubKind,
    target: &[u8],
) -> bool {
    match sub_kind {
        PubSubSubKind::Message => !is_sharded && channel == target,
        PubSubSubKind::Pmessage => !is_sharded && glob_match(target, channel),
        PubSubSubKind::Smessage => is_sharded && channel == target,
    }
}

fn is_keyspace_notify_target(target: &[u8]) -> bool {
    target.starts_with(b"__keyspace@") || target.starts_with(b"__keyevent@")
}

/// Parses `ArgExpr::Seq` payload `<prefix>:<worker_id>:<op_seq>`.
fn parse_seq_payload(payload: &[u8]) -> Option<(String, String, u64)> {
    let s = std::str::from_utf8(payload).ok()?;
    let (prefix_and_worker, seq_str) = s.rsplit_once(':')?;
    let (prefix, worker_id) = prefix_and_worker.rsplit_once(':')?;
    if prefix.is_empty() || worker_id.is_empty() {
        return None;
    }
    let n = seq_str.parse::<u64>().ok()?;
    Some((prefix.to_owned(), worker_id.to_owned(), n))
}

// ============================================================================
// Shared segment & timing helpers
// ============================================================================

struct ObserverSegment<'a> {
    records: Vec<&'a SideEffectRecord>,
    disconnect: Option<(u64, &'a str)>,
}

fn split_observer_segments<'a>(records: &[&'a SideEffectRecord]) -> Vec<ObserverSegment<'a>> {
    let mut out = Vec::new();
    let mut cur: Vec<&'a SideEffectRecord> = Vec::new();
    for &se in records {
        if let SideEffectKind::ObserverDisconnect { reason } = &se.kind {
            if !cur.is_empty() {
                out.push(ObserverSegment {
                    records: std::mem::take(&mut cur),
                    disconnect: Some((se.recv_us, reason.as_str())),
                });
            }
        } else {
            cur.push(se);
        }
    }
    if !cur.is_empty() {
        out.push(ObserverSegment {
            records: cur,
            disconnect: None,
        });
    }
    out
}

fn active_boot_at(tl: &NodeTimeline, t_us: u64) -> Option<&BootRecord> {
    tl.boots.iter().rev().find(|b| b.t_us <= t_us)
}

/// Returns `(boot_id, segment_end_us, ended_cleanly_at_quiesce)` for `seg`.
fn resolve_segment_bounds(
    tl: &NodeTimeline,
    first_active_us: u64,
    seg: &ObserverSegment<'_>,
    run_end_us: u64,
    no_quiesce: bool,
) -> Option<(u32, u64, bool)> {
    let boot = active_boot_at(tl, first_active_us)?;
    if boot.end_t_us.is_some_and(|e| e < first_active_us) {
        return None;
    }
    let next_boot_t = tl.boots.iter().find(|b| b.t_us > boot.t_us).map(|b| b.t_us);

    let mut seg_end_us = run_end_us;
    let mut ended_cleanly = !no_quiesce;

    if let Some((disc_us, reason)) = seg.disconnect {
        seg_end_us = seg_end_us.min(disc_us);
        let r_lower = reason.to_ascii_lowercase();
        if !(r_lower.contains("quiesce")
            || r_lower.contains("shutdown")
            || r_lower.contains("clean"))
        {
            ended_cleanly = false;
        }
    }
    if let Some(crash_us) = boot.end_t_us {
        if crash_us < seg_end_us {
            seg_end_us = crash_us;
            ended_cleanly = false;
        }
    }
    if let Some(nb_us) = next_boot_t {
        if nb_us < seg_end_us {
            seg_end_us = nb_us;
            ended_cleanly = false;
        }
    }
    Some((boot.boot_id, seg_end_us, ended_cleanly))
}

/// Returns `true` when `eu` is a `MutateCause::Internal` lazy-expiration `DEL`/`UNLINK`/`HDEL`
/// affecting `key` (`conn_id == None`). When triggered inside a `NOLOOP` observer's own `MGET`
/// read, `server.current_client` is that observer and Valkey's `src/tracking.c:412` intentionally
/// suppresses sending an invalidation frame to it.
fn is_internal_lazy_expiry_for_key(eu: &ExecutionUnit, key: &[u8]) -> bool {
    if eu.cause != MutateCause::Internal || eu.conn_id.is_some() {
        return false;
    }
    eu.records.iter().any(|sub| {
        let Some(cmd_raw) = sub.argv.first().and_then(ByteStr::as_str) else {
            return false;
        };
        if cmd_raw.eq_ignore_ascii_case("DEL") || cmd_raw.eq_ignore_ascii_case("UNLINK") {
            sub.argv[1..].iter().any(|a| a.as_bytes() == key)
        } else if cmd_raw.eq_ignore_ascii_case("HDEL") {
            sub.argv.get(1).is_some_and(|a| a.as_bytes() == key)
        } else {
            false
        }
    })
}

/// For an abruptly ended segment (`!ended_cleanly`), pulls `seg_end_us` back to the start of any
/// exact event-loop stall on `node_id` (`SimDiskPhase::Held` or `simfaults` `ProcessPause`) that
/// remained active through `seg_end_us`. When Valkey's main thread is blocked inside
/// `flushAppendOnlyFile()` (`write()`/`fsync()`) or `SIGSTOP`ped until `SIGKILL`, `beforeSleep()`
/// can never flush queued tracking invalidations or PubSub frames via `writeToClient()`.
fn abrupt_stall_adjusted_end_us(
    ctx: &CheckContext<'_>,
    node_id: &str,
    first_active_us: u64,
    seg_end_us: u64,
) -> u64 {
    let mut node_disk_evs: Vec<&dst_schema::SimDiskEventRecord> = ctx
        .disk_events
        .iter()
        .filter(|ev| ev.node_id == node_id)
        .collect();
    node_disk_evs.sort_by_key(|ev| (ev.t_us, ev.seq));

    let mut open_holds: Vec<(u64, dst_schema::SimDiskOp, u64)> = Vec::new();
    let mut intervals: Vec<(u64, u64)> = Vec::new();
    for ev in node_disk_evs {
        match ev.phase {
            SimDiskPhase::Held => {
                open_holds.push((ev.submit_us.min(ev.t_us), ev.op, ev.submit_us));
            }
            SimDiskPhase::Complete => {
                if let Some(pos) = open_holds
                    .iter()
                    .position(|&(_, op, sub_us)| op == ev.op && sub_us == ev.submit_us)
                {
                    let (held_start, _, _) = open_holds.remove(pos);
                    intervals.push((held_start, ev.t_us));
                }
            }
            SimDiskPhase::Crash => {
                for (held_start, _, _) in open_holds.drain(..) {
                    intervals.push((held_start, ev.t_us));
                }
            }
            SimDiskPhase::FinalSnapshot => {}
        }
    }
    for (held_start, _, _) in open_holds {
        intervals.push((held_start, u64::MAX));
    }

    if let Some(node_clock) = ctx.clock.node(node_id) {
        intervals.extend_from_slice(node_clock.pause_intervals());
    }

    // Include blackhole network partitions between `client` (where observers run) and `node_id`
    // that remain active up through the abrupt disconnect/crash: queued invalidation/PubSub TCP
    // packets are blackholed until the node dies and can never reach the observer.
    if let Some(sf_recs) = ctx.run.simfaults_traces.get(node_id) {
        let mut open_parts: Vec<(u64, u64)> = Vec::new();
        for ev in sf_recs {
            let touches_client_node = matches!(
                (ev.src.as_deref(), ev.dst.as_deref()),
                (Some("client"), Some(d)) if d == node_id
            ) || matches!(
                (ev.src.as_deref(), ev.dst.as_deref()),
                (Some(s), Some("client")) if s == node_id
            );
            if !touches_client_node {
                continue;
            }
            match ev.event {
                dst_schema::SimFaultsEventKind::PartitionApply => {
                    if ev.mode.as_deref().unwrap_or("blackhole") == "blackhole" {
                        let start_us = ev
                            .start_ms
                            .map(|m| m.saturating_mul(1_000))
                            .unwrap_or(ev.t_us)
                            .min(ev.t_us);
                        let end_us = ev
                            .end_ms
                            .map(|m| m.saturating_mul(1_000))
                            .unwrap_or(u64::MAX);
                        open_parts.push((start_us, end_us));
                    }
                }
                dst_schema::SimFaultsEventKind::PartitionHeal => {
                    for (start_us, planned_end) in open_parts.drain(..) {
                        intervals.push((start_us, planned_end.min(ev.t_us)));
                    }
                }
                _ => {}
            }
        }
        intervals.extend(open_parts);
    }

    let mut effective_end_us = seg_end_us;
    let tail_floor = seg_end_us.saturating_sub(DISCONNECT_DRAIN_MARGIN_US);
    for (stall_start, stall_end) in intervals {
        if stall_start >= first_active_us && stall_start <= seg_end_us && stall_end >= tail_floor {
            effective_end_us = effective_end_us.min(stall_start);
        }
    }
    effective_end_us
}

fn segment_end_margin_us(ended_cleanly: bool, run_span_us: u64) -> u64 {
    if run_span_us < 1_000_000 {
        0
    } else if ended_cleanly {
        QUIESCE_END_MARGIN_US
    } else {
        DISCONNECT_DRAIN_MARGIN_US
    }
}

/// Upper bound on when `sim-client` observer connections remain open during clean shutdown.
///
/// `sim-client` breaks its poll loop and closes all observer sockets at `stop_time_ms`, while
/// Shadow keeps `valkey-server` alive briefly (~250–300ms) during teardown where `serverCron` may
/// still emit active-expiry `DEL`/`HDEL` EUs. Cap open observer segments at `stop_time_ms * 1000`
/// whenever configured, falling back to `observed_run_end_us` only when `stop_time_ms == 0`.
fn observer_client_stop_us(ctx: &CheckContext<'_>, observed_run_end_us: u64) -> u64 {
    let wl_stop = ctx.workload.timing.stop_time_ms.saturating_mul(1_000);
    let sched_stop = ctx.schedule.quiesce.stop_time_ms.saturating_mul(1_000);
    match (wl_stop > 0, sched_stop > 0) {
        (true, true) => wl_stop.min(sched_stop),
        (true, false) => wl_stop,
        (false, true) => sched_stop,
        (false, false) => observed_run_end_us,
    }
}

fn compute_run_time_bounds(ctx: &CheckContext<'_>) -> (u64, u64) {
    let mut min_t = u64::MAX;
    let mut max_t = 0u64;
    let mut push = |t: u64| {
        min_t = min_t.min(t);
        max_t = max_t.max(t);
    };
    for tl in ctx.nodes.values() {
        for b in &tl.boots {
            push(b.t_us);
            if let Some(e) = b.end_t_us {
                push(e);
            }
        }
        for eu in &tl.units {
            push(eu.t_us);
        }
    }
    for op in ctx.client_ops {
        push(op.invoke_us);
        if let Some(c) = op.complete_us {
            push(c);
        }
    }
    for se in ctx.side_effects {
        push(se.recv_us);
    }
    for samples in ctx.node_samples.values() {
        for s in samples {
            push(s.t_us);
        }
    }
    if min_t == u64::MAX {
        (0, max_t)
    } else {
        (min_t, max_t)
    }
}

fn collect_pause_or_net_fault_windows(ctx: &CheckContext<'_>) -> Vec<(u64, u64)> {
    let mut wins = Vec::new();
    for atom in &ctx.schedule.atoms {
        let start = atom.window.after_ms.saturating_mul(1_000);
        let until = atom.window.until_ms.saturating_mul(1_000).max(start);
        match &atom.action {
            FaultAction::NetworkPartition { duration_ms, .. }
            | FaultAction::ProcessPause { duration_ms, .. }
            | FaultAction::DiskDelay { duration_ms, .. }
            | FaultAction::SocketIoFault { duration_ms, .. } => {
                wins.push((
                    start,
                    until.saturating_add(duration_ms.saturating_mul(1_000)),
                ));
            }
            FaultAction::DiskStall { release_ms, .. } => {
                wins.push((
                    start,
                    until.saturating_add(release_ms.saturating_mul(1_000)),
                ));
            }
            FaultAction::ValkeyAdmin { pipeline, .. } => {
                for cmd in pipeline {
                    if cmd.len() >= 3
                        && cmd[0].eq_ignore_ascii_case("CLIENT")
                        && cmd[1].eq_ignore_ascii_case("PAUSE")
                    {
                        if let Ok(ms) = cmd[2].parse::<u64>() {
                            wins.push((start, until.saturating_add(ms.saturating_mul(1_000))));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    wins
}
