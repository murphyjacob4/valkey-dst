// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! 3-log wire-coordinate matcher (`(node_id, conn_id, wire_seq) -> ExecutionUnit`) and
//! $O(N \log N)$ per-key interval linearizability + multi-key atomicity solver.

use crate::clock::ClockModel;
use crate::durability::{is_aof_wait_rewrite_eu, ExecutionUnit, NodeTimeline};
use crate::kv_model::bitmap::bitfield_is_pure_read;
use crate::kv_model::hash::{hgetex_has_persist, hgetex_is_pure_read, hsetex_has_expiry};
use crate::kv_model::script::{
    check_function_write_reply, check_mutating_script_reply, check_script_cmd_reply,
    identify_catalog_script, is_mutating_function_subcmd, CatalogScript,
};
use crate::kv_model::sort::sort_is_pure_read;
use crate::kv_model::stream::{
    check_xread_blocking_dollar_reply, extract_xread_keys, xread_is_blocking_dollar,
    xread_reply_entries_present,
};
use crate::kv_model::{
    apply_propagated_argv, check_read_reply, check_write_reply, extract_op_keys,
    is_plausibly_expired, is_valid_noop_write_reply, parse_valkey_i64, CustomCommandModel,
    CustomOpBehavior, DbId, ExecutionUnitId, KeyAccess, KvEntry, KvState, KvValue, ReplyMatch,
};
use crate::loader::LoadedRun;
use dst_schema::{
    ByteStr, ClientHistoryRecord, ClientOutcome, MutateCause, RespValue, SubOpRecord, TopologyMode,
};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

/// Safety violation detected by the wire matcher or real-time linearizability solver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinearizabilityViolation {
    /// Either `"Linearizable"` or `"MultiAtomic"`.
    pub invariant: &'static str,
    pub node_id: Option<String>,
    pub op_id: Option<u64>,
    pub eu_id: Option<ExecutionUnitId>,
    pub message: String,
    pub evidence: serde_json::Value,
}

/// Complete output of [`solve_linearizability`], consumed by `CheckContext` and invariants.
#[derive(Debug, Clone, Default)]
pub struct LinearizabilitySolution {
    pub matched_eu_by_op: BTreeMap<u64, ExecutionUnitId>,
    pub matched_eu_by_attempt: BTreeMap<(u64, u32), ExecutionUnitId>,
    pub read_source_eu_by_op: BTreeMap<u64, ExecutionUnitId>,
    pub read_source_eus_by_op: BTreeMap<u64, Vec<ExecutionUnitId>>,
    pub lin_point_by_attempt: BTreeMap<(u64, u32), usize>,
    pub feasible_bounds_by_attempt: BTreeMap<(u64, u32), (usize, usize)>,
    pub violations: Vec<LinearizabilityViolation>,
}

#[derive(Clone, Debug)]
struct VersionSpan {
    start_idx: usize,
    end_idx: usize,
    entry: Option<KvEntry>,
    producing_eu: Option<ExecutionUnitId>,
}

struct VersionIndex {
    max_idx: usize,
    spans_by_key: BTreeMap<(DbId, Vec<u8>), Vec<VersionSpan>>,
    /// State indices where `KvState.functions` changed (always includes `0`).
    function_change_starts: Vec<usize>,
}

impl VersionIndex {
    fn build(timeline: &NodeTimeline) -> Self {
        let max_idx = timeline.states.len().saturating_sub(1);
        let mut active: BTreeMap<(DbId, Vec<u8>), VersionSpan> = BTreeMap::new();
        let mut closed: BTreeMap<(DbId, Vec<u8>), Vec<VersionSpan>> = BTreeMap::new();
        let mut function_change_starts: Vec<usize> = vec![0];

        // Seed state 0 if non-empty.
        if let Some(s0) = timeline.states.first() {
            for (db_idx, table) in s0.dbs().iter().enumerate() {
                for (k, entry) in table.entries() {
                    active.insert(
                        (db_idx as DbId, k.clone()),
                        VersionSpan {
                            start_idx: 0,
                            end_idx: 0,
                            entry: Some(entry.clone()),
                            producing_eu: None,
                        },
                    );
                }
            }
        }

        let mut boot_at_state: BTreeMap<usize, u32> = BTreeMap::new();
        for (&boot_id, &state_idx) in &timeline.boot_start_state_idx {
            boot_at_state.insert(state_idx, boot_id);
        }
        let full_sync_states: BTreeSet<usize> =
            timeline.full_sync_state_indices.values().copied().collect();
        let mut unit_at_state: BTreeMap<usize, usize> = BTreeMap::new();
        for (u_idx, eu) in timeline.units.iter().enumerate() {
            unit_at_state.insert(eu.timeline_idx, u_idx);
        }

        for s in 1..=max_idx {
            let state = &timeline.states[s];
            if state.functions() != timeline.states[s - 1].functions() {
                function_change_starts.push(s);
            }
            if let Some(&boot_id) = boot_at_state.get(&s) {
                // Reboot transition: diff all keys in `active` UNION all keys in `states[s]`.
                let crash_snap = timeline
                    .boots
                    .iter()
                    .find(|b| b.boot_id == boot_id)
                    .and_then(|b| b.crash_before)
                    .and_then(|cid| timeline.crash_snapshot(cid));

                let mut candidate_keys: BTreeSet<(DbId, Vec<u8>)> =
                    active.keys().cloned().collect();
                for (db_idx, table) in state.dbs().iter().enumerate() {
                    for k in table.keys() {
                        candidate_keys.insert((db_idx as DbId, k.clone()));
                    }
                }

                for key_id in candidate_keys {
                    let new_entry = state.get(key_id.0, &key_id.1).cloned();
                    let cur_span = active.get(&key_id);
                    let cur_entry = cur_span.and_then(|sp| sp.entry.as_ref());
                    let cur_eu_vanished = cur_span
                        .and_then(|sp| sp.producing_eu.as_ref())
                        .is_some_and(|eu_id| {
                            crash_snap.is_some_and(|snap| !snap.surviving_eus.contains(eu_id))
                        });
                    if cur_entry != new_entry.as_ref() || cur_eu_vanished {
                        let prod = crash_snap.and_then(|snap| {
                            latest_surviving_eu_for_key(
                                timeline,
                                &snap.surviving_eus,
                                key_id.0,
                                &key_id.1,
                            )
                        });
                        close_and_open_span(&mut active, &mut closed, key_id, s, new_entry, prod);
                    }
                }
            } else if full_sync_states.contains(&s) {
                // Replica FULLRESYNC state replacement: diff all keys in `active` UNION `states[s]`.
                let mut candidate_keys: BTreeSet<(DbId, Vec<u8>)> =
                    active.keys().cloned().collect();
                for (db_idx, table) in state.dbs().iter().enumerate() {
                    for k in table.keys() {
                        candidate_keys.insert((db_idx as DbId, k.clone()));
                    }
                }
                for key_id in candidate_keys {
                    let new_entry = state.get(key_id.0, &key_id.1).cloned();
                    let cur_entry = active.get(&key_id).and_then(|sp| sp.entry.as_ref());
                    if cur_entry != new_entry.as_ref() {
                        close_and_open_span(&mut active, &mut closed, key_id, s, new_entry, None);
                    }
                }
            } else if let Some(&u_idx) = unit_at_state.get(&s) {
                let eu = &timeline.units[u_idx];
                let candidate_keys: BTreeSet<(DbId, Vec<u8>)> = if eu.touched_all_dbs {
                    let mut ks: BTreeSet<(DbId, Vec<u8>)> = active.keys().cloned().collect();
                    for (db_idx, table) in state.dbs().iter().enumerate() {
                        for k in table.keys() {
                            ks.insert((db_idx as DbId, k.clone()));
                        }
                    }
                    ks
                } else if !eu.touched_all_in_db.is_empty() {
                    let db_set: BTreeSet<DbId> = eu.touched_all_in_db.iter().copied().collect();
                    let mut ks: BTreeSet<(DbId, Vec<u8>)> = active
                        .keys()
                        .filter(|(d, _)| db_set.contains(d))
                        .cloned()
                        .collect();
                    for &d in &db_set {
                        if let Some(table) = state.db(d) {
                            for k in table.keys() {
                                ks.insert((d, k.clone()));
                            }
                        }
                    }
                    for pair in &eu.touched_keys {
                        ks.insert(pair.clone());
                    }
                    ks
                } else {
                    eu.touched_keys.iter().cloned().collect()
                };

                for key_id in candidate_keys {
                    let new_entry = state.get(key_id.0, &key_id.1).cloned();
                    let old_entry = active.get(&key_id).and_then(|sp| sp.entry.as_ref());
                    let explicitly_mutated =
                        eu.touched_keys.contains(&key_id) && eu_explicitly_mutates_key(eu, &key_id);
                    if old_entry != new_entry.as_ref()
                        || (explicitly_mutated && new_entry.is_some())
                    {
                        close_and_open_span(
                            &mut active,
                            &mut closed,
                            key_id,
                            s,
                            new_entry,
                            Some(eu.id.clone()),
                        );
                    }
                }
            }
        }

        for (key_id, mut span) in active {
            span.end_idx = max_idx;
            closed.entry(key_id).or_default().push(span);
        }

        Self {
            max_idx,
            spans_by_key: closed,
            function_change_starts,
        }
    }

    fn spans_for(&self, db: DbId, key: &[u8]) -> Option<&[VersionSpan]> {
        self.spans_by_key
            .get(&(db, key.to_vec()))
            .map(Vec::as_slice)
    }

    fn producing_eu_at(&self, db: DbId, key: &[u8], state_idx: usize) -> Option<ExecutionUnitId> {
        let spans = self.spans_for(db, key)?;
        let pos = spans
            .partition_point(|sp| sp.start_idx <= state_idx)
            .saturating_sub(1);
        let sp = spans.get(pos)?;
        if state_idx >= sp.start_idx && state_idx <= sp.end_idx {
            sp.producing_eu.clone()
        } else {
            None
        }
    }
}

fn close_and_open_span(
    active: &mut BTreeMap<(DbId, Vec<u8>), VersionSpan>,
    closed: &mut BTreeMap<(DbId, Vec<u8>), Vec<VersionSpan>>,
    key_id: (DbId, Vec<u8>),
    s: usize,
    new_entry: Option<KvEntry>,
    producing_eu: Option<ExecutionUnitId>,
) {
    if let Some(mut prev) = active.remove(&key_id) {
        prev.end_idx = s - 1;
        closed.entry(key_id.clone()).or_default().push(prev);
    } else if s > 0 {
        closed.entry(key_id.clone()).or_default().push(VersionSpan {
            start_idx: 0,
            end_idx: s - 1,
            entry: None,
            producing_eu: None,
        });
    }
    active.insert(
        key_id,
        VersionSpan {
            start_idx: s,
            end_idx: s,
            entry: new_entry,
            producing_eu,
        },
    );
}

fn eu_explicitly_mutates_key(eu: &ExecutionUnit, key_id: &(DbId, Vec<u8>)) -> bool {
    eu.records.iter().any(|sub| {
        let Some(cmd) = sub.argv.first() else {
            return false;
        };
        if cmd.as_bytes().eq_ignore_ascii_case(b"COPY") {
            // `COPY src dst [DB dst_db] [REPLACE]` reads `src` without mutating it;
            // only `(dst_db, dst)` is mutated.
            let Some(dst) = sub.argv.get(2) else {
                return false;
            };
            let mut dst_db = sub.db;
            let mut i = 3;
            while i + 1 < sub.argv.len() {
                if sub.argv[i].as_bytes().eq_ignore_ascii_case(b"DB") {
                    if let Ok(d) = std::str::from_utf8(sub.argv[i + 1].as_bytes())
                        .ok()
                        .and_then(|s| s.parse::<DbId>().ok())
                        .ok_or(())
                    {
                        dst_db = d;
                    }
                    break;
                }
                i += 1;
            }
            return dst_db == key_id.0 && dst.as_bytes() == key_id.1.as_slice();
        }
        true
    })
}

fn latest_surviving_eu_for_key(
    timeline: &NodeTimeline,
    surviving_eus: &BTreeSet<ExecutionUnitId>,
    db: DbId,
    key: &[u8],
) -> Option<ExecutionUnitId> {
    let target = (db, key.to_vec());
    timeline
        .units
        .iter()
        .rev()
        .find(|eu| {
            surviving_eus.contains(&eu.id)
                && (eu.touched_all_dbs
                    || eu.touched_all_in_db.contains(&db)
                    || eu.touched_keys.contains(&target))
        })
        .map(|eu| eu.id.clone())
}

type Intervals = Vec<(usize, usize)>;
type DbKey = (DbId, Vec<u8>);
type UnpinnedIntervals = (Intervals, Vec<DbKey>);

fn coalesce_intervals(mut raw: Vec<(usize, usize)>) -> Intervals {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(raw.len());
    for (lo, hi) in raw {
        if lo > hi {
            continue;
        }
        if let Some(last) = out.last_mut() {
            if lo <= last.1.saturating_add(1) {
                last.1 = last.1.max(hi);
                continue;
            }
        }
        out.push((lo, hi));
    }
    out
}

fn interval_intersect(a: &[(usize, usize)], b: &[(usize, usize)]) -> Intervals {
    let mut out = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        let lo = a[i].0.max(b[j].0);
        let hi = a[i].1.min(b[j].1);
        if lo <= hi {
            out.push((lo, hi));
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

fn interval_min_ge(iv: &[(usize, usize)], bound: usize) -> Option<usize> {
    let pos = iv.partition_point(|&(_, hi)| hi < bound);
    let &(lo, hi) = iv.get(pos)?;
    if hi >= bound {
        Some(lo.max(bound))
    } else {
        None
    }
}

fn interval_max_le(iv: &[(usize, usize)], bound: usize) -> Option<usize> {
    let pos = iv.partition_point(|&(lo, _)| lo <= bound);
    if pos == 0 {
        return None;
    }
    let &(lo, hi) = iv.get(pos - 1)?;
    if lo <= bound {
        Some(hi.min(bound))
    } else {
        None
    }
}

/// Runs Phase A (3-log wire matching & provenance checks) and Phase B ($O(N \log N)$ per-key
/// interval linearizability & multi-key atomicity checking) across every node in `run`.
pub fn solve_linearizability(
    run: &LoadedRun,
    clock: &ClockModel,
    nodes: &BTreeMap<String, NodeTimeline>,
    custom_models: &[&dyn CustomCommandModel],
) -> LinearizabilitySolution {
    let mut sol = LinearizabilitySolution::default();

    // Index every ExecutionUnit that carries client wire coordinates `(node_id, conn_id, wire_seq)`.
    let mut trace_by_wire: BTreeMap<(String, String, u64), (usize, ExecutionUnitId)> =
        BTreeMap::new();
    for (node_id, timeline) in nodes {
        for (u_idx, eu) in timeline.units.iter().enumerate() {
            if let (Some(cid), Some(wseq)) = (&eu.conn_id, eu.wire_seq) {
                let key = (node_id.clone(), cid.clone(), wseq);
                if let Some((_, existing_id)) = trace_by_wire.insert(key, (u_idx, eu.id.clone())) {
                    sol.violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(node_id.clone()),
                        op_id: None,
                        eu_id: Some(eu.id.clone()),
                        message: format!(
                            "duplicate node_trace wire coordinates ({node_id}, {cid}, {wseq}) for {:?} and {:?}",
                            existing_id, eu.id
                        ),
                        evidence: serde_json::json!({
                            "conn_id": cid,
                            "wire_seq": wseq,
                            "first_eu": existing_id,
                            "second_eu": eu.id,
                        }),
                    });
                }
            }
        }
    }

    // Track matched EUs and per-node Phase B solver inputs.
    let mut matched_units: BTreeSet<ExecutionUnitId> = BTreeSet::new();
    let mut ops_by_node: BTreeMap<String, Vec<&ClientHistoryRecord>> = BTreeMap::new();
    for op in &run.client_ops {
        ops_by_node
            .entry(op.target_node.clone())
            .or_default()
            .push(op);
    }

    // Phase A: exact 3-log wire matching & pinned write reply verification.
    let mut pinned_by_node: BTreeMap<String, Vec<PinnedOp>> = BTreeMap::new();
    let mut unpinned_ok_by_node: BTreeMap<String, Vec<&ClientHistoryRecord>> = BTreeMap::new();

    for (node_id, ops) in &ops_by_node {
        let Some(timeline) = nodes.get(node_id) else {
            continue;
        };

        for &op in ops {
            let wire_match = op.wire_seq.and_then(|wseq| {
                trace_by_wire
                    .get(&(op.target_node.clone(), op.conn_id.clone(), wseq))
                    .cloned()
            });

            if op.outcome == ClientOutcome::Failed {
                if let Some((u_idx, eu_id)) = wire_match {
                    matched_units.insert(eu_id.clone());
                    sol.matched_eu_by_attempt
                        .insert((op.op_id, op.attempt), eu_id.clone());
                    sol.matched_eu_by_op.insert(op.op_id, eu_id.clone());
                    let eu = &timeline.units[u_idx];
                    sol.violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(node_id.clone()),
                        op_id: Some(op.op_id),
                        eu_id: Some(eu_id),
                        message: format!(
                            "failed client op_id={} attempt={} ({}) executed on server at seq={}",
                            op.op_id,
                            op.attempt,
                            op.cmd.to_lossy_string(),
                            eu.first_seq
                        ),
                        evidence: serde_json::json!({
                            "op_id": op.op_id,
                            "attempt": op.attempt,
                            "conn_id": op.conn_id,
                            "wire_seq": op.wire_seq,
                            "error": op.error,
                            "eu_t_us": eu.t_us,
                        }),
                    });
                }
                continue;
            }

            if op.outcome == ClientOutcome::Unknown {
                let cmd_upper = cmd_to_upper(op.cmd.as_bytes()).unwrap_or_default();
                if let Some((u_idx, eu_id)) = wire_match {
                    let eu = &timeline.units[u_idx];
                    matched_units.insert(eu_id.clone());
                    sol.matched_eu_by_attempt
                        .insert((op.op_id, op.attempt), eu_id.clone());
                    sol.matched_eu_by_op.insert(op.op_id, eu_id.clone());
                    if matches!(cmd_upper.as_str(), "EVAL_RO" | "EVALSHA_RO" | "FCALL_RO") {
                        sol.violations.push(LinearizabilityViolation {
                            invariant: "Linearizable",
                            node_id: Some(node_id.clone()),
                            op_id: Some(op.op_id),
                            eu_id: Some(eu_id.clone()),
                            message: format!(
                                "read-only script op_id={} ({cmd_upper}) unexpectedly emitted client mutation EU",
                                op.op_id
                            ),
                            evidence: serde_json::json!({
                                "cmd": cmd_upper,
                                "eu_id": eu_id,
                            }),
                        });
                    }
                    if eu.t_us < op.invoke_us {
                        sol.violations.push(LinearizabilityViolation {
                            invariant: "Linearizable",
                            node_id: Some(node_id.clone()),
                            op_id: Some(op.op_id),
                            eu_id: Some(eu_id),
                            message: format!(
                                "unknown op_id={} executed at t_us={} before invoke_us={}",
                                op.op_id, eu.t_us, op.invoke_us
                            ),
                            evidence: serde_json::json!({
                                "invoke_us": op.invoke_us,
                                "eu_t_us": eu.t_us,
                            }),
                        });
                    }
                } else if matches!(cmd_upper.as_str(), "FCALL" | "FCALL_RO") {
                    // Verify that `-ERR Function not found` only occurs when the required Valkey
                    // Function library was plausibly absent during `[invoke_us, complete_us]`.
                    if let (Some(comp_us), Some(RespValue::Error { code, val })) =
                        (op.complete_us, &op.reply)
                    {
                        if code.eq_ignore_ascii_case("ERR")
                            && val.to_lossy_string().contains("Function not found")
                        {
                            if let Some(lib) = identify_catalog_script(&cmd_upper, &op.args)
                                .and_then(CatalogScript::required_library)
                            {
                                if !function_lib_plausibly_absent_during(
                                    timeline,
                                    lib,
                                    op.invoke_us,
                                    comp_us,
                                ) {
                                    sol.violations.push(LinearizabilityViolation {
                                        invariant: "Linearizable",
                                        node_id: Some(node_id.clone()),
                                        op_id: Some(op.op_id),
                                        eu_id: None,
                                        message: format!(
                                            "{cmd_upper} op_id={} returned Function not found while library `{lib}` was loaded throughout [{}, {}]us",
                                            op.op_id, op.invoke_us, comp_us
                                        ),
                                        evidence: serde_json::json!({
                                            "cmd": cmd_upper,
                                            "library": lib,
                                            "invoke_us": op.invoke_us,
                                            "complete_us": comp_us,
                                            "reply": op.reply,
                                        }),
                                    });
                                }
                            }
                        }
                    }
                }
                continue;
            }

            // ClientOutcome::Ok.
            let comp_us = op.complete_us.unwrap_or(op.invoke_us);
            let cmd_upper = cmd_to_upper(op.cmd.as_bytes()).unwrap_or_default();

            // Check CustomCommandModel classification first.
            if let Some(custom_behavior) = classify_custom_op(op, &cmd_upper, custom_models) {
                match wire_match {
                    Some((u_idx, eu_id)) => {
                        let eu = &timeline.units[u_idx];
                        matched_units.insert(eu_id.clone());
                        sol.matched_eu_by_attempt
                            .insert((op.op_id, op.attempt), eu_id.clone());
                        sol.matched_eu_by_op.insert(op.op_id, eu_id.clone());
                        check_time_bounds(op, eu, comp_us, node_id, &mut sol.violations);
                        pinned_by_node
                            .entry(node_id.clone())
                            .or_default()
                            .push(PinnedOp {
                                op_id: op.op_id,
                                attempt: op.attempt,
                                invoke_us: op.invoke_us,
                                complete_us: comp_us,
                                timeline_idx: eu.timeline_idx,
                                eu_id: eu_id.clone(),
                                observed_pre_keys: Vec::new(),
                            });
                        sol.lin_point_by_attempt
                            .insert((op.op_id, op.attempt), eu.timeline_idx);
                    }
                    None => {
                        if custom_behavior == CustomOpBehavior::NormalMutatingWrite
                            && op.reply.as_ref().is_none_or(|r| {
                                !matches!(r, RespValue::Error { .. } | RespValue::Nil)
                            })
                        {
                            sol.violations.push(LinearizabilityViolation {
                                invariant: "Linearizable",
                                node_id: Some(node_id.clone()),
                                op_id: Some(op.op_id),
                                eu_id: None,
                                message: format!(
                                    "acked custom write op_id={} ({cmd_upper}) missing from node_trace",
                                    op.op_id
                                ),
                                evidence: serde_json::json!({
                                    "cmd": cmd_upper,
                                    "conn_id": op.conn_id,
                                    "wire_seq": op.wire_seq,
                                }),
                            });
                        }
                    }
                }
                continue;
            }

            // Valkey Functions management commands (`FUNCTION LOAD/DELETE/FLUSH` mutate `KvState.functions`).
            if cmd_upper == "FUNCTION" {
                if is_mutating_function_subcmd(&op.args) {
                    match wire_match {
                        Some((u_idx, eu_id)) => {
                            let eu = &timeline.units[u_idx];
                            matched_units.insert(eu_id.clone());
                            sol.matched_eu_by_attempt
                                .insert((op.op_id, op.attempt), eu_id.clone());
                            sol.matched_eu_by_op.insert(op.op_id, eu_id.clone());
                            check_time_bounds(op, eu, comp_us, node_id, &mut sol.violations);
                            if let Some(reply) = &op.reply {
                                if let ReplyMatch::Mismatch(reason) = check_function_write_reply(
                                    &timeline.states[eu.timeline_idx - 1],
                                    &op.args,
                                    reply,
                                ) {
                                    sol.violations.push(LinearizabilityViolation {
                                        invariant: "Linearizable",
                                        node_id: Some(node_id.clone()),
                                        op_id: Some(op.op_id),
                                        eu_id: Some(eu_id.clone()),
                                        message: format!(
                                            "FUNCTION op_id={} reply mismatch: {reason}",
                                            op.op_id
                                        ),
                                        evidence: serde_json::json!({
                                            "args": op.args,
                                            "reply": reply,
                                            "reason": reason,
                                        }),
                                    });
                                }
                            }
                            pinned_by_node
                                .entry(node_id.clone())
                                .or_default()
                                .push(PinnedOp {
                                    op_id: op.op_id,
                                    attempt: op.attempt,
                                    invoke_us: op.invoke_us,
                                    complete_us: comp_us,
                                    timeline_idx: eu.timeline_idx,
                                    eu_id,
                                    observed_pre_keys: Vec::new(),
                                });
                            sol.lin_point_by_attempt
                                .insert((op.op_id, op.attempt), eu.timeline_idx);
                        }
                        None => {
                            if op
                                .reply
                                .as_ref()
                                .is_some_and(|r| matches!(r, RespValue::Error { .. }))
                            {
                                unpinned_ok_by_node
                                    .entry(node_id.clone())
                                    .or_default()
                                    .push(op);
                            } else {
                                sol.violations.push(LinearizabilityViolation {
                                    invariant: "Linearizable",
                                    node_id: Some(node_id.clone()),
                                    op_id: Some(op.op_id),
                                    eu_id: None,
                                    message: format!(
                                        "acked mutating FUNCTION op_id={} missing from node_trace",
                                        op.op_id
                                    ),
                                    evidence: serde_json::json!({
                                        "args": op.args,
                                        "reply": op.reply,
                                        "conn_id": op.conn_id,
                                        "wire_seq": op.wire_seq,
                                    }),
                                });
                            }
                        }
                    }
                } else if let Some((u_idx, eu_id)) = wire_match {
                    let eu = &timeline.units[u_idx];
                    matched_units.insert(eu_id.clone());
                    sol.matched_eu_by_attempt
                        .insert((op.op_id, op.attempt), eu_id.clone());
                    sol.matched_eu_by_op.insert(op.op_id, eu_id.clone());
                    check_time_bounds(op, eu, comp_us, node_id, &mut sol.violations);
                }
                continue;
            }

            // `SCRIPT LOAD`/`FLUSH` do not propagate to AOF/repl; still verify their replies.
            if cmd_upper == "SCRIPT" {
                if let Some((u_idx, eu_id)) = wire_match {
                    let eu = &timeline.units[u_idx];
                    matched_units.insert(eu_id.clone());
                    sol.matched_eu_by_attempt
                        .insert((op.op_id, op.attempt), eu_id.clone());
                    sol.matched_eu_by_op.insert(op.op_id, eu_id.clone());
                    check_time_bounds(op, eu, comp_us, node_id, &mut sol.violations);
                }
                if let Some(reply) = &op.reply {
                    if let ReplyMatch::Mismatch(reason) = check_script_cmd_reply(&op.args, reply) {
                        sol.violations.push(LinearizabilityViolation {
                            invariant: "Linearizable",
                            node_id: Some(node_id.clone()),
                            op_id: Some(op.op_id),
                            eu_id: None,
                            message: format!("SCRIPT op_id={} reply mismatch: {reason}", op.op_id),
                            evidence: serde_json::json!({
                                "args": op.args,
                                "reply": reply,
                                "reason": reason,
                            }),
                        });
                    }
                }
                continue;
            }

            // Skip non-KV control/admin commands from KV verification, but still record any
            // wire match (e.g., PUBLISH propagated to replicas) so reverse matching stays exact.
            if is_control_or_admin_cmd(&cmd_upper) {
                if let Some((u_idx, eu_id)) = wire_match {
                    let eu = &timeline.units[u_idx];
                    matched_units.insert(eu_id.clone());
                    sol.matched_eu_by_attempt
                        .insert((op.op_id, op.attempt), eu_id.clone());
                    sol.matched_eu_by_op.insert(op.op_id, eu_id.clone());
                    check_time_bounds(op, eu, comp_us, node_id, &mut sol.violations);
                }
                continue;
            }

            // Script & Valkey Function execution (`EVAL*`/`FCALL*`): verify catalog write replies
            // when pinned to an EU, and route `_RO` / catalog no-op replies into Phase B.
            if is_script_cmd(&cmd_upper) {
                match wire_match {
                    Some((u_idx, eu_id)) => {
                        let eu = &timeline.units[u_idx];
                        matched_units.insert(eu_id.clone());
                        sol.matched_eu_by_attempt
                            .insert((op.op_id, op.attempt), eu_id.clone());
                        sol.matched_eu_by_op.insert(op.op_id, eu_id.clone());
                        check_time_bounds(op, eu, comp_us, node_id, &mut sol.violations);
                        let wall_range = clock.wall_clock_range_ms(node_id, op.invoke_us, comp_us);
                        let observed_pre_keys = if let Some(reply) = &op.reply {
                            let (m, obs) = check_mutating_script_reply(
                                &timeline.states[eu.timeline_idx - 1],
                                &timeline.states[eu.timeline_idx],
                                op.db,
                                &cmd_upper,
                                &op.args,
                                reply,
                                wall_range,
                            );
                            if let ReplyMatch::Mismatch(reason) = m {
                                sol.violations.push(LinearizabilityViolation {
                                    invariant: "Linearizable",
                                    node_id: Some(node_id.clone()),
                                    op_id: Some(op.op_id),
                                    eu_id: Some(eu_id.clone()),
                                    message: format!(
                                        "{cmd_upper} op_id={} reply mismatch against EU state: {reason}",
                                        op.op_id
                                    ),
                                    evidence: serde_json::json!({
                                        "cmd": cmd_upper,
                                        "args": op.args,
                                        "reply": reply,
                                        "reason": reason,
                                    }),
                                });
                            }
                            obs
                        } else {
                            Vec::new()
                        };
                        pinned_by_node
                            .entry(node_id.clone())
                            .or_default()
                            .push(PinnedOp {
                                op_id: op.op_id,
                                attempt: op.attempt,
                                invoke_us: op.invoke_us,
                                complete_us: comp_us,
                                timeline_idx: eu.timeline_idx,
                                eu_id,
                                observed_pre_keys,
                            });
                        sol.lin_point_by_attempt
                            .insert((op.op_id, op.attempt), eu.timeline_idx);
                    }
                    None => {
                        if matches!(cmd_upper.as_str(), "EVAL_RO" | "EVALSHA_RO" | "FCALL_RO")
                            || identify_catalog_script(&cmd_upper, &op.args).is_some()
                        {
                            unpinned_ok_by_node
                                .entry(node_id.clone())
                                .or_default()
                                .push(op);
                        }
                    }
                }
                continue;
            }

            // MULTI..EXEC transactions.
            if cmd_upper == "MULTI" {
                let Some(reply) = &op.reply else {
                    continue;
                };
                match wire_match {
                    Some((u_idx, eu_id)) => {
                        let eu = &timeline.units[u_idx];
                        matched_units.insert(eu_id.clone());
                        sol.matched_eu_by_attempt
                            .insert((op.op_id, op.attempt), eu_id.clone());
                        sol.matched_eu_by_op.insert(op.op_id, eu_id.clone());
                        check_time_bounds(op, eu, comp_us, node_id, &mut sol.violations);

                        let wall_range = clock.wall_clock_range_ms(node_id, op.invoke_us, comp_us);
                        let observed_pre_keys = if let Some(subs) = &op.sub_ops {
                            verify_mutating_multi_reply(
                                op,
                                subs,
                                reply,
                                eu,
                                timeline,
                                wall_range,
                                custom_models,
                                &mut sol.violations,
                            )
                        } else {
                            Vec::new()
                        };
                        pinned_by_node
                            .entry(node_id.clone())
                            .or_default()
                            .push(PinnedOp {
                                op_id: op.op_id,
                                attempt: op.attempt,
                                invoke_us: op.invoke_us,
                                complete_us: comp_us,
                                timeline_idx: eu.timeline_idx,
                                eu_id,
                                observed_pre_keys,
                            });
                        sol.lin_point_by_attempt
                            .insert((op.op_id, op.attempt), eu.timeline_idx);
                    }
                    None => {
                        // WATCH-aborted MULTI (`reply == Nil`) is a valid non-mutating MULTI.
                        if reply.is_nil() {
                            continue;
                        }
                        // Otherwise must be a read-only or all-noop MULTI verified in Phase B.
                        unpinned_ok_by_node
                            .entry(node_id.clone())
                            .or_default()
                            .push(op);
                    }
                }
                continue;
            }

            // Standard single KV command.
            match wire_match {
                Some((u_idx, eu_id)) => {
                    let eu = &timeline.units[u_idx];
                    matched_units.insert(eu_id.clone());
                    sol.matched_eu_by_attempt
                        .insert((op.op_id, op.attempt), eu_id.clone());
                    sol.matched_eu_by_op.insert(op.op_id, eu_id.clone());
                    check_time_bounds(op, eu, comp_us, node_id, &mut sol.violations);

                    if let Some(reply) = &op.reply {
                        let wall_range = clock.wall_clock_range_ms(node_id, op.invoke_us, comp_us);
                        let prev_state = &timeline.states[eu.timeline_idx - 1];
                        let next_state = &timeline.states[eu.timeline_idx];
                        if let ReplyMatch::Mismatch(msg) = check_write_reply(
                            prev_state,
                            next_state,
                            op.db,
                            op.cmd.as_bytes(),
                            &op.args,
                            reply,
                            wall_range,
                        ) {
                            sol.violations.push(LinearizabilityViolation {
                                invariant: "Linearizable",
                                node_id: Some(node_id.clone()),
                                op_id: Some(op.op_id),
                                eu_id: Some(eu_id.clone()),
                                message: format!(
                                    "pinned write op_id={} ({cmd_upper}) reply mismatch: {msg}",
                                    op.op_id
                                ),
                                evidence: serde_json::json!({
                                    "cmd": cmd_upper,
                                    "reply": reply,
                                    "timeline_idx": eu.timeline_idx,
                                    "wall_range_ms": [wall_range.0, wall_range.1],
                                }),
                            });
                        }
                    }

                    pinned_by_node
                        .entry(node_id.clone())
                        .or_default()
                        .push(PinnedOp {
                            op_id: op.op_id,
                            attempt: op.attempt,
                            invoke_us: op.invoke_us,
                            complete_us: comp_us,
                            timeline_idx: eu.timeline_idx,
                            eu_id,
                            observed_pre_keys: Vec::new(),
                        });
                    sol.lin_point_by_attempt
                        .insert((op.op_id, op.attempt), eu.timeline_idx);
                }
                None => {
                    let Some(reply) = &op.reply else {
                        continue;
                    };
                    if is_pure_read_cmd(&cmd_upper, &op.args)
                        || matches!(reply, RespValue::Error { .. })
                        || is_potentially_noop_write_reply(&cmd_upper, &op.args, reply)
                    {
                        unpinned_ok_by_node
                            .entry(node_id.clone())
                            .or_default()
                            .push(op);
                    } else {
                        sol.violations.push(LinearizabilityViolation {
                            invariant: "Linearizable",
                            node_id: Some(node_id.clone()),
                            op_id: Some(op.op_id),
                            eu_id: None,
                            message: format!(
                                "acked write op_id={} ({cmd_upper}) missing from node_trace",
                                op.op_id
                            ),
                            evidence: serde_json::json!({
                                "cmd": cmd_upper,
                                "conn_id": op.conn_id,
                                "wire_seq": op.wire_seq,
                                "reply": reply,
                            }),
                        });
                    }
                }
            }
        }
    }

    // Reverse provenance checks on every ExecutionUnit in every node_trace (Blind Spot #5).
    for (node_id, timeline) in nodes {
        for eu in &timeline.units {
            if eu.cause == MutateCause::Client
                && !matched_units.contains(&eu.id)
                && !is_declared_bootstrap_or_admin_eu(run, node_id, eu)
            {
                sol.violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.clone()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "unmatched cause=client mutation {:?} (conn_id={:?}, wire_seq={:?}) in node_trace",
                        eu.id, eu.conn_id, eu.wire_seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "conn_id": eu.conn_id,
                        "wire_seq": eu.wire_seq,
                        "first_seq": eu.first_seq,
                        "maxmemory": timeline.maxmemory,
                    }),
                });
            }

            let is_cluster = run.schedule.topology.mode == TopologyMode::Cluster;
            // Corroborate every `cause == Internal` sub-op (both standalone and inside MULTI).
            let has_internal = eu
                .records
                .iter()
                .any(|sub| sub.cause == MutateCause::Internal);
            if has_internal {
                let wall_range = clock.wall_clock_range_ms(node_id, eu.t_us, eu.t_us);
                let wall_hi = wall_range.1.max(eu.wall_ms.saturating_add(1));
                let mut rolling = timeline.states[eu.timeline_idx - 1].clone();
                let mut emptied_hash_keys: BTreeSet<(DbId, Vec<u8>)> = BTreeSet::new();

                for sub in &eu.records {
                    let hdel_corroborated = if sub.cause == MutateCause::Internal {
                        check_internal_sub_op_corroboration(
                            node_id,
                            timeline.maxmemory,
                            is_cluster,
                            &timeline.cluster_configs,
                            &timeline.units,
                            nodes,
                            &run.client_ops,
                            eu,
                            sub,
                            &rolling,
                            wall_hi,
                            &emptied_hash_keys,
                            &mut sol.violations,
                        )
                    } else {
                        false
                    };
                    let _ = apply_propagated_argv(
                        &mut rolling,
                        sub.db,
                        &sub.argv,
                        eu.wall_ms,
                        custom_models,
                    );
                    if hdel_corroborated {
                        if let Some(k) = sub.argv.get(1) {
                            if rolling.get(sub.db, k.as_bytes()).is_none() {
                                emptied_hash_keys.insert((sub.db, k.as_bytes().to_vec()));
                            }
                        }
                    }
                }
            }
        }
    }

    // Phase B: Per-node VersionIndex & O(N log N) Real-Time Interval Linearizability Solver.
    for (node_id, timeline) in nodes {
        let pinned = pinned_by_node.remove(node_id).unwrap_or_default();
        let unpinned = unpinned_ok_by_node.remove(node_id).unwrap_or_default();
        if pinned.is_empty() && unpinned.is_empty() {
            continue;
        }

        let vindex = VersionIndex::build(timeline);
        solve_node_phase_b(
            node_id, timeline, &vindex, clock, &pinned, &unpinned, &mut sol,
        );
    }

    sol
}

#[derive(Clone, Debug)]
struct PinnedOp {
    op_id: u64,
    attempt: u32,
    invoke_us: u64,
    complete_us: u64,
    timeline_idx: usize,
    eu_id: ExecutionUnitId,
    /// Keys observed from the pre-MULTI state (`timeline_idx - 1`) by read sub-ops before any
    /// in-transaction write touched them.
    observed_pre_keys: Vec<(DbId, Vec<u8>)>,
}

#[derive(Clone, Debug)]
struct SweepItem {
    op_id: u64,
    attempt: u32,
    invoke_us: u64,
    complete_us: u64,
    is_pinned: bool,
    intervals: Intervals,
    boot_lo: usize,
    lo: usize,
    hi: usize,
    failed: bool,
    /// Keys read/observed by this unpinned op, for `read_source_eu` extraction.
    observed_keys: Vec<(DbId, Vec<u8>)>,
}

fn solve_node_phase_b(
    node_id: &str,
    timeline: &NodeTimeline,
    vindex: &VersionIndex,
    clock: &ClockModel,
    pinned: &[PinnedOp],
    unpinned: &[&ClientHistoryRecord],
    sol: &mut LinearizabilitySolution,
) {
    let max_idx = vindex.max_idx;

    // Step 1: Write-Write real-time precedence check in O(N log N).
    let mut by_invoke: Vec<&PinnedOp> = pinned.iter().collect();
    by_invoke.sort_by_key(|w| (w.invoke_us, w.timeline_idx, w.op_id));
    let mut by_complete: Vec<&PinnedOp> = pinned.iter().collect();
    by_complete.sort_by_key(|w| (w.complete_us, w.timeline_idx, w.op_id));

    let mut c_ptr = 0usize;
    let mut max_completed: Option<(usize, u64)> = None;
    for w in &by_invoke {
        while c_ptr < by_complete.len() && by_complete[c_ptr].complete_us < w.invoke_us {
            let done = by_complete[c_ptr];
            if max_completed.is_none_or(|(p, _)| done.timeline_idx > p) {
                max_completed = Some((done.timeline_idx, done.op_id));
            }
            c_ptr += 1;
        }
        if let Some((prev_p, prev_op_id)) = max_completed {
            if prev_p > w.timeline_idx {
                sol.violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(w.op_id),
                    eu_id: Some(w.eu_id.clone()),
                    message: format!(
                        "write-write real-time order inverted: op_id={prev_op_id} completed before op_id={} invoked, yet executed at timeline_idx {prev_p} > {}",
                        w.op_id, w.timeline_idx
                    ),
                    evidence: serde_json::json!({
                        "earlier_op_id": prev_op_id,
                        "earlier_timeline_idx": prev_p,
                        "later_op_id": w.op_id,
                        "later_timeline_idx": w.timeline_idx,
                    }),
                });
            }
        }
    }

    // Pre-compute pinned-write-only real-time bounds `[w_lo, w_hi]` for fast Category 4 DB scans.
    let write_complete_prefix: Vec<(u64, usize)> = {
        let mut cur_max = 0usize;
        by_complete
            .iter()
            .map(|w| {
                cur_max = cur_max.max(w.timeline_idx);
                (w.complete_us, cur_max)
            })
            .collect()
    };
    let write_invoke_suffix: Vec<(u64, usize)> = {
        let mut out = vec![(0u64, max_idx); by_invoke.len()];
        let mut cur_min = max_idx;
        for i in (0..by_invoke.len()).rev() {
            cur_min = cur_min.min(by_invoke[i].timeline_idx.saturating_sub(1));
            out[i] = (by_invoke[i].invoke_us, cur_min);
        }
        out
    };

    let mut items: Vec<SweepItem> = Vec::with_capacity(pinned.len() + unpinned.len());
    for w in pinned {
        items.push(SweepItem {
            op_id: w.op_id,
            attempt: w.attempt,
            invoke_us: w.invoke_us,
            complete_us: w.complete_us,
            is_pinned: true,
            intervals: vec![(w.timeline_idx, w.timeline_idx)],
            boot_lo: 0,
            lo: w.timeline_idx,
            hi: w.timeline_idx,
            failed: false,
            observed_keys: w.observed_pre_keys.clone(),
        });
    }

    // Compute feasible interval sets I(R) for all unpinned Ok ops (pure reads, no-op writes,
    // semantic errors, read-only MULTI).
    for &op in unpinned {
        let Some(reply) = &op.reply else {
            continue;
        };
        let comp_us = op.complete_us.unwrap_or(op.invoke_us);
        let wall_range = clock.wall_clock_range_ms(node_id, op.invoke_us, comp_us);

        let w_lo = {
            let pos = write_complete_prefix.partition_point(|&(c, _)| c < op.invoke_us);
            if pos == 0 {
                0
            } else {
                write_complete_prefix[pos - 1].1
            }
        };
        // A read invoked after Boot `b` started physically executed in Boot `b` or later;
        // it can never linearize at a pre-crash state from an earlier dead incarnation.
        let boot_lo = timeline
            .boots
            .iter()
            .rev()
            .find(|b| b.t_us <= op.invoke_us)
            .and_then(|b| timeline.boot_start_state_idx.get(&b.boot_id).copied())
            .unwrap_or(0);
        let w_lo = w_lo.max(boot_lo);
        let w_hi = {
            let pos = write_invoke_suffix.partition_point(|&(inv, _)| inv <= comp_us);
            if pos < write_invoke_suffix.len() {
                write_invoke_suffix[pos].1
            } else {
                max_idx
            }
        };

        let (iv, observed_keys) = match compute_unpinned_op_intervals(
            node_id,
            op,
            reply,
            timeline,
            vindex,
            wall_range,
            (w_lo, w_hi),
            &mut sol.violations,
        ) {
            Some(pair) => pair,
            None => continue,
        };

        if iv.is_empty() {
            continue;
        }
        let lo = iv[0].0;
        let hi = iv[iv.len() - 1].1;
        sol.feasible_bounds_by_attempt
            .insert((op.op_id, op.attempt), (lo, hi));
        items.push(SweepItem {
            op_id: op.op_id,
            attempt: op.attempt,
            invoke_us: op.invoke_us,
            complete_us: comp_us,
            is_pinned: false,
            intervals: iv,
            boot_lo,
            lo,
            hi,
            failed: false,
            observed_keys,
        });
    }

    // Step 2: Forward lower-bound sweep in O(N log N).
    let mut invoke_order: Vec<usize> = (0..items.len()).collect();
    invoke_order.sort_by_key(|&i| (items[i].invoke_us, !items[i].is_pinned, items[i].op_id));

    let mut done_heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::new();
    let mut max_rt_lo: usize = 0;

    for idx in invoke_order {
        let inv = items[idx].invoke_us;
        while let Some(&Reverse((comp, done_lo))) = done_heap.peek() {
            if comp < inv {
                done_heap.pop();
                max_rt_lo = max_rt_lo.max(done_lo);
            } else {
                break;
            }
        }

        if items[idx].is_pinned {
            let p = items[idx].lo;
            if max_rt_lo > p {
                items[idx].failed = true;
                sol.violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(items[idx].op_id),
                    eu_id: sol
                        .matched_eu_by_attempt
                        .get(&(items[idx].op_id, items[idx].attempt))
                        .cloned(),
                    message: format!(
                        "pinned write op_id={} at timeline_idx={p} precedes already-observed lower bound {max_rt_lo}",
                        items[idx].op_id
                    ),
                    evidence: serde_json::json!({
                        "op_id": items[idx].op_id,
                        "timeline_idx": p,
                        "rt_lo": max_rt_lo,
                    }),
                });
            }
            done_heap.push(Reverse((items[idx].complete_us, p)));
        } else {
            let min_lo = max_rt_lo.max(items[idx].boot_lo);
            match interval_min_ge(&items[idx].intervals, min_lo) {
                Some(lo) => {
                    items[idx].lo = lo;
                    done_heap.push(Reverse((items[idx].complete_us, lo)));
                }
                None => {
                    items[idx].failed = true;
                    sol.violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(node_id.to_owned()),
                        op_id: Some(items[idx].op_id),
                        eu_id: None,
                        message: format!(
                            "stale read/noop op_id={}: no feasible state >= real-time lower bound {min_lo}",
                            items[idx].op_id
                        ),
                        evidence: serde_json::json!({
                            "op_id": items[idx].op_id,
                            "rt_lo": min_lo,
                            "feasible_intervals": items[idx].intervals,
                        }),
                    });
                }
            }
        }
    }

    // Step 3: Backward upper-bound sweep in O(N log N).
    let mut comp_desc_order: Vec<usize> = (0..items.len()).filter(|&i| !items[i].failed).collect();
    comp_desc_order.sort_by_key(|&i| {
        (
            Reverse(items[i].complete_us),
            items[i].is_pinned,
            Reverse(items[i].op_id),
        )
    });

    let mut later_heap: BinaryHeap<(u64, usize)> = BinaryHeap::new();
    let mut min_rt_hi: usize = max_idx;

    for idx in comp_desc_order {
        let comp = items[idx].complete_us;
        while let Some(&(later_inv, later_hi_bound)) = later_heap.peek() {
            if later_inv > comp {
                later_heap.pop();
                min_rt_hi = min_rt_hi.min(later_hi_bound);
            } else {
                break;
            }
        }

        if items[idx].is_pinned {
            let p = items[idx].lo;
            if p > min_rt_hi {
                items[idx].failed = true;
                sol.violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(items[idx].op_id),
                    eu_id: sol
                        .matched_eu_by_attempt
                        .get(&(items[idx].op_id, items[idx].attempt))
                        .cloned(),
                    message: format!(
                        "pinned write op_id={} at timeline_idx={p} exceeds upper bound {min_rt_hi} from later operation",
                        items[idx].op_id
                    ),
                    evidence: serde_json::json!({
                        "op_id": items[idx].op_id,
                        "timeline_idx": p,
                        "rt_hi": min_rt_hi,
                    }),
                });
            }
            later_heap.push((items[idx].invoke_us, p.saturating_sub(1)));
        } else {
            match interval_max_le(&items[idx].intervals, min_rt_hi) {
                Some(hi) if hi >= items[idx].lo => {
                    items[idx].hi = hi;
                    later_heap.push((items[idx].invoke_us, hi));
                }
                hi_opt => {
                    items[idx].failed = true;
                    sol.violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(node_id.to_owned()),
                        op_id: Some(items[idx].op_id),
                        eu_id: None,
                        message: format!(
                            "future/inconsistent read op_id={}: feasible lower bound {} exceeds real-time upper bound {min_rt_hi}",
                            items[idx].op_id, items[idx].lo
                        ),
                        evidence: serde_json::json!({
                            "op_id": items[idx].op_id,
                            "lo": items[idx].lo,
                            "rt_hi": min_rt_hi,
                            "computed_hi": hi_opt,
                            "feasible_intervals": items[idx].intervals,
                        }),
                    });
                }
            }
        }
    }

    // Step 4: Greedy assignment p*(R) = R.lo and read_source_eu extraction (including read
    // sub-ops inside pinned mutating MULTI transactions reading pre-MULTI state `lo - 1`).
    for item in &items {
        if item.failed {
            continue;
        }
        let chosen = item.lo;
        if !item.is_pinned {
            sol.lin_point_by_attempt
                .insert((item.op_id, item.attempt), chosen);
        }

        if !item.observed_keys.is_empty() {
            let state_idx = if item.is_pinned {
                chosen.saturating_sub(1)
            } else {
                chosen
            };
            let mut src_set: BTreeSet<ExecutionUnitId> = BTreeSet::new();
            for (db, key) in &item.observed_keys {
                if let Some(eu_id) = vindex.producing_eu_at(*db, key, state_idx) {
                    src_set.insert(eu_id);
                }
            }
            if !src_set.is_empty() {
                let eus: Vec<ExecutionUnitId> = src_set.into_iter().collect();
                if let Some(latest) = eus.last() {
                    sol.read_source_eu_by_op.insert(item.op_id, latest.clone());
                }
                sol.read_source_eus_by_op.insert(item.op_id, eus);
            }
        }
    }

    // Step 5: Cross-crash illegal durability rollback detection (e.g. SabotageDropDurableBytes
    // or lost `appendfsync always` / durable writes observed after reboot).
    check_illegal_crash_rollback_observations(
        node_id, timeline, clock, pinned, unpinned, &items, sol,
    );
}

fn is_declared_bootstrap_or_admin_eu(run: &LoadedRun, node_id: &str, eu: &ExecutionUnit) -> bool {
    let Some(cid) = eu.conn_id.as_deref() else {
        return false;
    };
    let matches_cmd = |declared: &[String]| -> bool {
        let Some(cmd0) = declared.first() else {
            return false;
        };
        eu.records.iter().any(|sub| {
            sub.argv.first().and_then(ByteStr::as_str).is_some_and(|c| {
                c.eq_ignore_ascii_case(cmd0)
                    && (declared.len() < 2
                        || sub
                            .argv
                            .get(1)
                            .and_then(ByteStr::as_str)
                            .is_some_and(|a1| a1.eq_ignore_ascii_case(&declared[1])))
            })
        })
    };

    if cid.starts_with("boot") {
        let node_role = run
            .workload
            .nodes
            .iter()
            .find(|n| n.node_id == node_id)
            .map(|n| n.role_hint);
        return run.workload.bootstrap.init_commands.iter().any(|ic| {
            let target_ok = match &ic.target {
                dst_schema::EndpointSelector::Node { node_id: id } => id == node_id,
                dst_schema::EndpointSelector::Role { role } => node_role == Some(*role),
                dst_schema::EndpointSelector::AllNodes => true,
            };
            target_ok && matches_cmd(&ic.argv)
        });
    }

    // `sim-client` allocates `ValkeyAdmin` connections with prefix `"adm"` (`adm1`, `adm2`, ...);
    // `starts_with("adm")` matches both live `"adm*"` and synthetic `"admin*"` connections.
    if cid.starts_with("adm") {
        return run.schedule.atoms.iter().any(|atom| {
            if let dst_schema::FaultAction::ValkeyAdmin {
                pipeline,
                quiesce_undo,
                ..
            } = &atom.action
            {
                pipeline.iter().any(|c| matches_cmd(c))
                    || quiesce_undo
                        .as_ref()
                        .is_some_and(|u| u.iter().any(|c| matches_cmd(c)))
            } else {
                false
            }
        });
    }

    false
}

fn check_illegal_crash_rollback_observations(
    node_id: &str,
    timeline: &NodeTimeline,
    clock: &ClockModel,
    pinned: &[PinnedOp],
    unpinned: &[&ClientHistoryRecord],
    items: &[SweepItem],
    sol: &mut LinearizabilitySolution,
) {
    if timeline.boots.len() <= 1 {
        return;
    }

    // Map each EU id to its completing Ok client op (if any).
    let mut ok_pinned_by_eu: BTreeMap<&ExecutionUnitId, &PinnedOp> = BTreeMap::new();
    for p in pinned {
        ok_pinned_by_eu.insert(&p.eu_id, p);
    }

    // Map unpinned op_id/attempt to record for wall-clock expiry checks.
    let mut unpinned_by_attempt: BTreeMap<(u64, u32), &ClientHistoryRecord> = BTreeMap::new();
    for &op in unpinned {
        unpinned_by_attempt.insert((op.op_id, op.attempt), op);
    }

    for boot in timeline.boots.iter().skip(1) {
        let Some(crash_id) = boot.crash_before else {
            continue;
        };
        let Some(crash_snap) = timeline.crash_snapshot(crash_id) else {
            continue;
        };
        let Some(&boot_start_idx) = timeline.boot_start_state_idx.get(&boot.boot_id) else {
            continue;
        };

        // Find every Ok write from an earlier boot that MUST have survived (was durable or
        // executed under `appendfsync always`) yet is absent from `crash_snap.surviving_eus`.
        let mut lost_key_to_eu: BTreeMap<(DbId, Vec<u8>), (&ExecutionUnit, u64)> = BTreeMap::new();
        for eu in &timeline.units {
            if eu.id.boot_id >= boot.boot_id {
                continue;
            }
            let Some(pin) = ok_pinned_by_eu.get(&eu.id) else {
                continue;
            };
            let must_survive = eu.durable_us.is_some_and(|d| d <= crash_snap.t_us)
                || (eu.appendonly_on
                    && eu.appendfsync_mode == "always"
                    && !is_aof_wait_rewrite_eu(eu));
            if !must_survive || crash_snap.surviving_eus.contains(&eu.id) {
                continue;
            }
            for k in &eu.touched_keys {
                lost_key_to_eu.insert(k.clone(), (eu, pin.complete_us));
            }
            if eu.touched_all_dbs {
                for (db_idx, table) in timeline.states[eu.timeline_idx - 1]
                    .dbs()
                    .iter()
                    .enumerate()
                {
                    for k in table.keys() {
                        lost_key_to_eu.insert((db_idx as DbId, k.clone()), (eu, pin.complete_us));
                    }
                }
            } else if !eu.touched_all_in_db.is_empty() {
                for &db_id in &eu.touched_all_in_db {
                    if let Some(table) = timeline.states[eu.timeline_idx - 1].db(db_id) {
                        for k in table.keys() {
                            lost_key_to_eu.insert((db_id, k.clone()), (eu, pin.complete_us));
                        }
                    }
                }
            }
        }

        if lost_key_to_eu.is_empty() {
            continue;
        }

        // Compute the earliest post-reboot EU index overwriting each lost key within this boot.
        let mut overwritten_at: BTreeMap<(DbId, Vec<u8>), usize> = BTreeMap::new();
        for eu in &timeline.units {
            if eu.id.boot_id < boot.boot_id {
                continue;
            }
            for k in &eu.touched_keys {
                if lost_key_to_eu.contains_key(k) {
                    overwritten_at.entry(k.clone()).or_insert(eu.timeline_idx);
                }
            }
        }

        // Any solved post-reboot read/noop observing a lost key before it was overwritten sees
        // a rolled-back state that contradicts the completed durable write.
        for item in items {
            if item.failed || item.is_pinned || item.lo < boot_start_idx {
                continue;
            }
            let Some(&op) = unpinned_by_attempt.get(&(item.op_id, item.attempt)) else {
                continue;
            };
            let wall_range = clock.wall_clock_range_ms(node_id, item.invoke_us, item.complete_us);
            for k in &item.observed_keys {
                let Some(&(lost_eu, lost_comp_us)) = lost_key_to_eu.get(k) else {
                    continue;
                };
                if item.invoke_us <= lost_comp_us {
                    continue;
                }
                if overwritten_at.get(k).is_some_and(|&ov| item.lo >= ov) {
                    continue;
                }
                let expected = timeline.states[lost_eu.timeline_idx].get(k.0, &k.1);
                let observed = timeline.states[item.lo].get(k.0, &k.1);
                if expected != observed && !is_plausibly_expired(expected, wall_range) {
                    sol.violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(node_id.to_owned()),
                        op_id: Some(op.op_id),
                        eu_id: Some(lost_eu.id.clone()),
                        message: format!(
                            "post-crash op_id={} observed rolled-back key {:?} whose durable write {:?} disappeared across crash_{crash_id}",
                            op.op_id,
                            ByteStr::new(k.1.clone()),
                            lost_eu.id
                        ),
                        evidence: serde_json::json!({
                            "op_id": op.op_id,
                            "lost_eu": lost_eu.id,
                            "crash_id": crash_id,
                            "lin_point": item.lo,
                        }),
                    });
                    break;
                }
            }
        }

        // Also catch post-reboot read-modify-write ops (e.g., INCR, APPEND, GETSET, DEL, SET NX)
        // whose pre-state depended directly on a rolled-back key.
        for pin in pinned {
            if pin.timeline_idx <= boot_start_idx {
                continue;
            }
            let Some(eu) = timeline.unit(&pin.eu_id) else {
                continue;
            };
            if eu.id.boot_id < boot.boot_id {
                continue;
            }
            let wall_range = clock.wall_clock_range_ms(node_id, pin.invoke_us, pin.complete_us);
            for k in &eu.touched_keys {
                let Some(&(lost_eu, lost_comp_us)) = lost_key_to_eu.get(k) else {
                    continue;
                };
                if pin.invoke_us <= lost_comp_us {
                    continue;
                }
                if overwritten_at.get(k).copied() != Some(pin.timeline_idx) {
                    continue;
                }
                if !eu_reads_pre_state(eu) {
                    continue;
                }
                let expected = timeline.states[lost_eu.timeline_idx].get(k.0, &k.1);
                let observed = timeline.states[pin.timeline_idx - 1].get(k.0, &k.1);
                if expected != observed && !is_plausibly_expired(expected, wall_range) {
                    sol.violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(node_id.to_owned()),
                        op_id: Some(pin.op_id),
                        eu_id: Some(lost_eu.id.clone()),
                        message: format!(
                            "post-crash RMW op_id={} operated on rolled-back key {:?} whose durable write {:?} disappeared across crash_{crash_id}",
                            pin.op_id,
                            ByteStr::new(k.1.clone()),
                            lost_eu.id
                        ),
                        evidence: serde_json::json!({
                            "op_id": pin.op_id,
                            "lost_eu": lost_eu.id,
                            "crash_id": crash_id,
                            "timeline_idx": pin.timeline_idx,
                        }),
                    });
                    break;
                }
            }
        }
    }
}

fn eu_reads_pre_state(eu: &ExecutionUnit) -> bool {
    eu.records.iter().any(|sub| {
        let cmd = sub
            .argv
            .first()
            .and_then(|a| cmd_to_upper(a.as_bytes()))
            .unwrap_or_default();
        !matches!(
            cmd.as_str(),
            "SET" | "SETEX" | "PSETEX" | "MSET" | "FLUSHDB" | "FLUSHALL"
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_unpinned_op_intervals(
    node_id: &str,
    op: &ClientHistoryRecord,
    reply: &RespValue,
    timeline: &NodeTimeline,
    vindex: &VersionIndex,
    wall_range: (i64, i64),
    write_window: (usize, usize),
    violations: &mut Vec<LinearizabilityViolation>,
) -> Option<UnpinnedIntervals> {
    let cmd_upper = cmd_to_upper(op.cmd.as_bytes()).unwrap_or_default();

    // Read-only / all-noop MULTI..EXEC transaction.
    if cmd_upper == "MULTI" {
        if timeline.maxmemory > 0
            && matches!(reply, RespValue::Error { code, .. } if code.eq_ignore_ascii_case("OOM"))
        {
            // Pre-mutation `-OOM` rejection on `EXEC` under `maxmemory` (`noeviction`) commits
            // zero mutations and carries no matched ExecutionUnit.
            return Some((vec![(0, vindex.max_idx)], Vec::new()));
        }
        let Some(subs) = &op.sub_ops else {
            return Some((vec![(0, vindex.max_idx)], Vec::new()));
        };
        let RespValue::Array { elements } = reply else {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(node_id.to_owned()),
                op_id: Some(op.op_id),
                eu_id: None,
                message: format!(
                    "MULTI op_id={} expected Array or Nil reply, got {reply:?}",
                    op.op_id
                ),
                evidence: serde_json::json!({ "reply": reply }),
            });
            return None;
        };
        if elements.len() != subs.len() {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(node_id.to_owned()),
                op_id: Some(op.op_id),
                eu_id: None,
                message: format!(
                    "MULTI op_id={} reply length {} != sub_ops length {}",
                    op.op_id,
                    elements.len(),
                    subs.len()
                ),
                evidence: serde_json::json!({ "reply_len": elements.len(), "sub_ops_len": subs.len() }),
            });
            return None;
        }

        let mut cur_db = op.db;
        let mut combined: Option<Intervals> = None;
        let mut observed_keys = Vec::new();

        for (sub, sub_reply) in subs.iter().zip(elements.iter()) {
            let sub_cmd = cmd_to_upper(sub.cmd.as_bytes()).unwrap_or_default();
            if sub_cmd == "SELECT" {
                if !matches!(sub_reply, RespValue::Error { .. }) {
                    if let Some(d) = sub
                        .args
                        .first()
                        .and_then(|a| parse_valkey_i64(a.as_bytes()))
                        .and_then(|v| u32::try_from(v).ok())
                    {
                        cur_db = d;
                    }
                }
                continue;
            }
            if is_control_or_admin_cmd(&sub_cmd) || is_script_cmd(&sub_cmd) {
                continue;
            }
            // Dynamic ACL revocation between MULTI queueing and EXEC (`src/multi.c:377-395`)
            // rejects individual queued sub-commands with `-NOPERM` without touching keyspace state.
            if matches!(
                sub_reply,
                RespValue::Error { code, .. } if code.eq_ignore_ascii_case("NOPERM")
            ) {
                continue;
            }
            let is_read = is_pure_read_cmd(&sub_cmd, &sub.args);
            if !is_read
                && !matches!(sub_reply, RespValue::Error { .. })
                && !is_potentially_noop_write_reply(&sub_cmd, &sub.args, sub_reply)
            {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(op.op_id),
                    eu_id: None,
                    message: format!(
                        "acked mutating MULTI op_id={} (sub-op {sub_cmd}) missing from node_trace",
                        op.op_id
                    ),
                    evidence: serde_json::json!({ "sub_cmd": sub_cmd, "sub_reply": sub_reply }),
                });
                return None;
            }
            let (sub_iv, sub_keys) = compute_single_cmd_intervals(
                cur_db,
                &sub_cmd,
                &sub.args,
                sub_reply,
                is_read,
                timeline,
                vindex,
                wall_range,
                write_window,
            );
            observed_keys.extend(sub_keys);
            if sub_iv.is_empty() {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(op.op_id),
                    eu_id: None,
                    message: format!(
                        "read-only MULTI op_id={} sub-op {sub_cmd} reply never matched any state",
                        op.op_id
                    ),
                    evidence: serde_json::json!({ "sub_cmd": sub_cmd, "sub_reply": sub_reply }),
                });
                return None;
            }
            combined = Some(match combined {
                None => sub_iv,
                Some(prev) => interval_intersect(&prev, &sub_iv),
            });
        }

        let iv = combined.unwrap_or_else(|| vec![(0, vindex.max_idx)]);
        if iv.is_empty() {
            violations.push(LinearizabilityViolation {
                invariant: "MultiAtomic",
                node_id: Some(node_id.to_owned()),
                op_id: Some(op.op_id),
                eu_id: None,
                message: format!(
                    "torn read-only MULTI op_id={}: each sub-op matched individually, but no single atomic state satisfies all sub-ops",
                    op.op_id
                ),
                evidence: serde_json::json!({ "op_id": op.op_id }),
            });
            return None;
        }
        return Some((iv, observed_keys));
    }

    // MGET explicit MultiAtomic decomposition.
    if cmd_upper == "MGET" && !matches!(reply, RespValue::Error { .. }) {
        let RespValue::Array { elements } = reply else {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(node_id.to_owned()),
                op_id: Some(op.op_id),
                eu_id: None,
                message: format!(
                    "MGET op_id={} expected Array reply, got {reply:?}",
                    op.op_id
                ),
                evidence: serde_json::json!({ "reply": reply }),
            });
            return None;
        };
        if elements.len() != op.args.len() {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(node_id.to_owned()),
                op_id: Some(op.op_id),
                eu_id: None,
                message: format!(
                    "MGET op_id={} reply len {} != keys len {}",
                    op.op_id,
                    elements.len(),
                    op.args.len()
                ),
                evidence: serde_json::json!({ "reply_len": elements.len(), "keys_len": op.args.len() }),
            });
            return None;
        }

        let mut combined: Option<Intervals> = None;
        let mut observed_keys = Vec::with_capacity(op.args.len());
        for (arg, elem) in op.args.iter().zip(elements.iter()) {
            observed_keys.push((op.db, arg.as_bytes().to_vec()));
            let single_reply = RespValue::Array {
                elements: vec![elem.clone()],
            };
            let single_args = [arg.clone()];
            let key_iv = eval_single_key_intervals(op.db, arg.as_bytes(), timeline, vindex, |st| {
                check_read_reply(st, op.db, b"MGET", &single_args, &single_reply, wall_range)
                    .is_match()
            });
            if key_iv.is_empty() {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(op.op_id),
                    eu_id: None,
                    message: format!(
                        "MGET op_id={} returned impossible value {elem:?} for key {:?}",
                        op.op_id, arg
                    ),
                    evidence: serde_json::json!({ "key": arg, "elem": elem }),
                });
                return None;
            }
            combined = Some(match combined {
                None => key_iv,
                Some(prev) => interval_intersect(&prev, &key_iv),
            });
        }
        let iv = combined.unwrap_or_else(|| vec![(0, vindex.max_idx)]);
        if iv.is_empty() {
            violations.push(LinearizabilityViolation {
                invariant: "MultiAtomic",
                node_id: Some(node_id.to_owned()),
                op_id: Some(op.op_id),
                eu_id: None,
                message: format!(
                    "torn MGET op_id={}: each key reply existed individually, but no atomic state matches all keys simultaneously",
                    op.op_id
                ),
                evidence: serde_json::json!({ "args": op.args, "reply": reply }),
            });
            return None;
        }
        return Some((iv, observed_keys));
    }

    let is_read = is_pure_read_cmd(&cmd_upper, &op.args);
    let (iv, observed_keys) = compute_single_cmd_intervals(
        op.db,
        &cmd_upper,
        &op.args,
        reply,
        is_read,
        timeline,
        vindex,
        wall_range,
        write_window,
    );

    if iv.is_empty() {
        let invariant = if is_multi_key_torn_read(
            &cmd_upper, op.db, &op.args, reply, timeline, vindex, wall_range,
        ) {
            "MultiAtomic"
        } else {
            "Linearizable"
        };
        violations.push(LinearizabilityViolation {
            invariant,
            node_id: Some(node_id.to_owned()),
            op_id: Some(op.op_id),
            eu_id: None,
            message: format!(
                "{cmd_upper} op_id={} reply {reply:?} does not match any valid state (wall_range={wall_range:?})",
                op.op_id
            ),
            evidence: serde_json::json!({
                "cmd": cmd_upper,
                "args": op.args,
                "reply": reply,
                "wall_range_ms": [wall_range.0, wall_range.1],
            }),
        });
        return None;
    }

    Some((iv, observed_keys))
}

#[allow(clippy::too_many_arguments)]
fn compute_single_cmd_intervals(
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    is_read: bool,
    timeline: &NodeTimeline,
    vindex: &VersionIndex,
    wall_range: (i64, i64),
    write_window: (usize, usize),
) -> (Intervals, Vec<(DbId, Vec<u8>)>) {
    // `XREAD [COUNT n] BLOCK <ms> STREAMS ... $ ...` snapshots `$` at block time (`s_block >= w_lo`)
    // and delivers entries appended before wakeup (`s_wake >= s_block`), so a non-nil wakeup reply
    // must be validated against an atomic `(s_block, s_wake)` state pair rather than a single state.
    if is_read
        && cmd_upper == "XREAD"
        && !reply.is_nil()
        && !matches!(reply, RespValue::Error { .. })
        && xread_is_blocking_dollar(args)
    {
        return eval_xread_blocking_dollar_intervals(
            db,
            args,
            reply,
            timeline,
            vindex,
            wall_range,
            write_window,
        );
    }

    let matches_state = |st: &KvState| -> bool {
        if is_read {
            check_read_reply(st, db, cmd_upper.as_bytes(), args, reply, wall_range).is_match()
        } else {
            is_valid_noop_write_reply(st, db, cmd_upper.as_bytes(), args, reply, wall_range)
        }
    };

    let depends_on_functions = matches!(cmd_upper, "FCALL" | "FCALL_RO" | "FUNCTION");

    match extract_op_keys(cmd_upper.as_bytes(), args) {
        KeyAccess::ReadKeys(keys) | KeyAccess::WriteKeys(keys) if keys.len() == 1 => {
            let k = &keys[0];
            let iv = if depends_on_functions {
                eval_intervals_with_fn_changes(db, &keys, timeline, vindex, matches_state)
            } else {
                eval_single_key_intervals(db, k, timeline, vindex, matches_state)
            };
            (iv, vec![(db, k.clone())])
        }
        KeyAccess::ReadKeys(keys) | KeyAccess::WriteKeys(keys) if keys.len() > 1 => {
            let iv = if depends_on_functions {
                eval_intervals_with_fn_changes(db, &keys, timeline, vindex, matches_state)
            } else {
                eval_multi_key_intervals(db, &keys, timeline, vindex, matches_state)
            };
            let obs = keys.into_iter().map(|k| (db, k)).collect();
            (iv, obs)
        }
        KeyAccess::AllKeysInDb | KeyAccess::AllDbs => {
            let mut raw = Vec::new();
            let lo = write_window.0.min(vindex.max_idx);
            let hi = write_window.1.min(vindex.max_idx);
            if lo <= hi {
                for s in lo..=hi {
                    if matches_state(&timeline.states[s]) {
                        raw.push((s, s));
                    }
                }
            }
            // Fallback full scan if narrow write window had no match (e.g. concurrent writes)
            // so caller distinguishes stale-read vs impossible-value cleanly.
            if raw.is_empty() && (lo > 0 || hi < vindex.max_idx) {
                for s in 0..=vindex.max_idx {
                    if matches_state(&timeline.states[s]) {
                        raw.push((s, s));
                    }
                }
            }
            let obs = extract_db_read_observed_keys(db, cmd_upper, reply);
            (coalesce_intervals(raw), obs)
        }
        KeyAccess::Keyless | KeyAccess::ReadKeys(_) | KeyAccess::WriteKeys(_) => {
            if depends_on_functions {
                let iv = eval_intervals_with_fn_changes(db, &[], timeline, vindex, matches_state);
                (iv, Vec::new())
            } else if matches_state(&timeline.states[0]) {
                (vec![(0, vindex.max_idx)], Vec::new())
            } else {
                (Vec::new(), Vec::new())
            }
        }
    }
}

fn eval_intervals_with_fn_changes<F>(
    db: DbId,
    keys: &[Vec<u8>],
    timeline: &NodeTimeline,
    vindex: &VersionIndex,
    mut pred: F,
) -> Intervals
where
    F: FnMut(&KvState) -> bool,
{
    let mut starts: BTreeSet<usize> = BTreeSet::new();
    starts.insert(0);
    for &fs in &vindex.function_change_starts {
        starts.insert(fs);
    }
    for k in keys {
        if let Some(spans) = vindex.spans_for(db, k) {
            for sp in spans {
                starts.insert(sp.start_idx);
            }
        }
    }
    let bp: Vec<usize> = starts.into_iter().collect();
    let mut raw = Vec::new();
    for (i, &a) in bp.iter().enumerate() {
        let b = bp
            .get(i + 1)
            .map_or(vindex.max_idx, |&next| next.saturating_sub(1));
        if a <= b && pred(&timeline.states[a]) {
            raw.push((a, b));
        }
    }
    coalesce_intervals(raw)
}

/// Returns `true` if `lib` was absent from `timeline.states[s].functions()` for at least one
/// state `s` in the active boot whose lifetime overlaps `[invoke_us, complete_us]`.
fn function_lib_plausibly_absent_during(
    timeline: &NodeTimeline,
    lib: &str,
    invoke_us: u64,
    complete_us: u64,
) -> bool {
    let Some(boot) = timeline.boots.iter().rev().find(|b| b.t_us <= complete_us) else {
        return true;
    };
    let Some(&boot_start_idx) = timeline.boot_start_state_idx.get(&boot.boot_id) else {
        return true;
    };
    let boot_end_idx = timeline
        .boots
        .iter()
        .find(|b| b.boot_id > boot.boot_id)
        .and_then(|next_b| timeline.boot_start_state_idx.get(&next_b.boot_id).copied())
        .map(|next_idx| next_idx.saturating_sub(1))
        .unwrap_or_else(|| timeline.states.len().saturating_sub(1));

    let mut state_start_t: BTreeMap<usize, u64> = BTreeMap::new();
    state_start_t.insert(boot_start_idx, boot.t_us);
    for eu in &timeline.units {
        if eu.id.boot_id == boot.boot_id {
            state_start_t.insert(eu.timeline_idx, eu.t_us);
        }
    }
    for rs in &timeline.repl_syncs {
        if rs.boot_id == boot.boot_id && rs.full_sync {
            if let Some(&s_idx) = timeline.full_sync_state_indices.get(&(rs.boot_id, rs.seq)) {
                state_start_t.insert(s_idx, rs.t_us);
            }
        }
    }

    let mut cur_t = boot.t_us;
    let mut times: Vec<(usize, u64)> = Vec::new();
    for s in boot_start_idx..=boot_end_idx {
        if let Some(&t) = state_start_t.get(&s) {
            cur_t = cur_t.max(t);
        }
        times.push((s, cur_t));
    }
    for i in 0..times.len() {
        let (s, start_t) = times[i];
        let end_t = times.get(i + 1).map_or(u64::MAX, |&(_, nt)| nt);
        if start_t <= complete_us
            && end_t >= invoke_us
            && !timeline.states[s].functions().contains_key(lib)
        {
            return true;
        }
    }
    false
}

fn eval_single_key_intervals<F>(
    db: DbId,
    key: &[u8],
    timeline: &NodeTimeline,
    vindex: &VersionIndex,
    mut pred: F,
) -> Intervals
where
    F: FnMut(&KvState) -> bool,
{
    let mut raw = Vec::new();
    match vindex.spans_for(db, key) {
        Some(spans) => {
            for sp in spans {
                if pred(&timeline.states[sp.start_idx]) {
                    raw.push((sp.start_idx, sp.end_idx));
                }
            }
        }
        None => {
            if pred(&timeline.states[0]) {
                raw.push((0, vindex.max_idx));
            }
        }
    }
    coalesce_intervals(raw)
}

fn eval_multi_key_intervals<F>(
    db: DbId,
    keys: &[Vec<u8>],
    timeline: &NodeTimeline,
    vindex: &VersionIndex,
    mut pred: F,
) -> Intervals
where
    F: FnMut(&KvState) -> bool,
{
    // Joint refinement of all span start points across `keys`: every key is constant on each
    // sub-interval `[bp[i] ..= next_bp - 1]`.
    let mut starts: BTreeSet<usize> = BTreeSet::new();
    starts.insert(0);
    for k in keys {
        if let Some(spans) = vindex.spans_for(db, k) {
            for sp in spans {
                starts.insert(sp.start_idx);
            }
        }
    }
    let bp: Vec<usize> = starts.into_iter().collect();
    let mut raw = Vec::new();
    for (i, &a) in bp.iter().enumerate() {
        let b = bp
            .get(i + 1)
            .map_or(vindex.max_idx, |&next| next.saturating_sub(1));
        if a <= b && pred(&timeline.states[a]) {
            raw.push((a, b));
        }
    }
    coalesce_intervals(raw)
}

#[allow(clippy::too_many_arguments)]
fn eval_xread_blocking_dollar_intervals(
    db: DbId,
    args: &[ByteStr],
    reply: &RespValue,
    timeline: &NodeTimeline,
    vindex: &VersionIndex,
    wall_range: (i64, i64),
    write_window: (usize, usize),
) -> (Intervals, Vec<(DbId, Vec<u8>)>) {
    let keys = extract_xread_keys("XREAD", args);
    if keys.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let w_lo = write_window.0.min(vindex.max_idx);
    let mut starts: BTreeSet<usize> = BTreeSet::new();
    starts.insert(0);
    starts.insert(w_lo);
    for k in &keys {
        if let Some(spans) = vindex.spans_for(db, k) {
            for sp in spans {
                starts.insert(sp.start_idx);
            }
        }
    }
    let bp: Vec<usize> = starts.into_iter().collect();
    let mut raw = Vec::new();
    for (wi, &a) in bp.iter().enumerate() {
        let b = bp
            .get(wi + 1)
            .map_or(vindex.max_idx, |&next| next.saturating_sub(1));
        if a > b || b < w_lo {
            continue;
        }
        let wake_state = &timeline.states[a];
        if !xread_reply_entries_present(wake_state, db, args, reply, wall_range) {
            continue;
        }
        for bi in (0..=wi).rev() {
            let block_a = bp[bi];
            let block_b = bp
                .get(bi + 1)
                .map_or(vindex.max_idx, |&next| next.saturating_sub(1));
            if block_b < w_lo {
                break;
            }
            if check_xread_blocking_dollar_reply(
                &timeline.states[block_a],
                wake_state,
                db,
                args,
                reply,
                wall_range,
            )
            .is_match()
            {
                raw.push((a.max(w_lo), b));
                break;
            }
        }
    }
    let obs = keys.into_iter().map(|k| (db, k)).collect();
    (coalesce_intervals(raw), obs)
}

fn is_multi_key_torn_read(
    cmd_upper: &str,
    db: DbId,
    args: &[ByteStr],
    reply: &RespValue,
    timeline: &NodeTimeline,
    vindex: &VersionIndex,
    wall_range: (i64, i64),
) -> bool {
    if cmd_upper == "EXISTS" && args.len() > 1 {
        let Some(got) = reply.as_int() else {
            return false;
        };
        if got < 0 || got > args.len() as i64 {
            return false;
        }
        let mut ever_alive = 0i64;
        let mut ever_dead = 0i64;
        for arg in args {
            let one = [arg.clone()];
            let alive_iv = eval_single_key_intervals(db, arg.as_bytes(), timeline, vindex, |st| {
                check_read_reply(
                    st,
                    db,
                    b"EXISTS",
                    &one,
                    &RespValue::Int { val: 1 },
                    wall_range,
                )
                .is_match()
            });
            let dead_iv = eval_single_key_intervals(db, arg.as_bytes(), timeline, vindex, |st| {
                check_read_reply(
                    st,
                    db,
                    b"EXISTS",
                    &one,
                    &RespValue::Int { val: 0 },
                    wall_range,
                )
                .is_match()
            });
            if !alive_iv.is_empty() {
                ever_alive += 1;
            }
            if !dead_iv.is_empty() {
                ever_dead += 1;
            }
        }
        return got <= ever_alive && (args.len() as i64 - got) <= ever_dead;
    }
    false
}

fn extract_db_read_observed_keys(
    db: DbId,
    cmd_upper: &str,
    reply: &RespValue,
) -> Vec<(DbId, Vec<u8>)> {
    match cmd_upper {
        "RANDOMKEY" => reply
            .as_bulk()
            .map(|b| vec![(db, b.as_bytes().to_vec())])
            .unwrap_or_default(),
        "KEYS" => {
            let RespValue::Array { elements } = reply else {
                return Vec::new();
            };
            elements
                .iter()
                .filter_map(|e| e.as_bulk().map(|b| (db, b.as_bytes().to_vec())))
                .collect()
        }
        "SCAN" => {
            let RespValue::Array { elements } = reply else {
                return Vec::new();
            };
            let Some(RespValue::Array { elements: keys }) = elements.get(1) else {
                return Vec::new();
            };
            keys.iter()
                .filter_map(|e| e.as_bulk().map(|b| (db, b.as_bytes().to_vec())))
                .collect()
        }
        _ => Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_mutating_multi_reply(
    op: &ClientHistoryRecord,
    subs: &[SubOpRecord],
    reply: &RespValue,
    eu: &ExecutionUnit,
    timeline: &NodeTimeline,
    wall_range: (i64, i64),
    custom_models: &[&dyn CustomCommandModel],
    violations: &mut Vec<LinearizabilityViolation>,
) -> Vec<(DbId, Vec<u8>)> {
    let RespValue::Array { elements } = reply else {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(op.target_node.clone()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "executed MULTI op_id={} expected Array reply, got {reply:?}",
                op.op_id
            ),
            evidence: serde_json::json!({ "reply": reply }),
        });
        return Vec::new();
    };
    if elements.len() != subs.len() {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(op.target_node.clone()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "executed MULTI op_id={} reply len {} != sub_ops len {}",
                op.op_id,
                elements.len(),
                subs.len()
            ),
            evidence: serde_json::json!({
                "reply_len": elements.len(),
                "sub_ops_len": subs.len(),
            }),
        });
        return Vec::new();
    }

    let mut cur_state = timeline.states[eu.timeline_idx - 1].clone();
    let mut cur_db = op.db;
    let mut trace_pos = 0usize;
    let mut observed_pre_keys: Vec<(DbId, Vec<u8>)> = Vec::new();
    let mut mutated_keys: BTreeSet<(DbId, Vec<u8>)> = BTreeSet::new();
    let mut mutated_dbs: BTreeSet<DbId> = BTreeSet::new();
    let mut mutated_all_dbs = false;

    for (sub_idx, (sub, sub_reply)) in subs.iter().zip(elements.iter()).enumerate() {
        let sub_cmd = cmd_to_upper(sub.cmd.as_bytes()).unwrap_or_default();

        if sub_cmd == "SELECT" {
            if !matches!(sub_reply, RespValue::Error { .. }) {
                if let Some(d) = sub
                    .args
                    .first()
                    .and_then(|a| parse_valkey_i64(a.as_bytes()))
                    .and_then(|v| u32::try_from(v).ok())
                {
                    cur_db = d;
                }
            }
            continue;
        }
        if is_control_or_admin_cmd(&sub_cmd) || is_script_cmd(&sub_cmd) {
            continue;
        }

        // Consume any leading `cause=internal` lazy-expire deletions whose key is already expired
        // at `wall_range` so subsequent write checks see the exact post-expiry pre-state.
        while trace_pos < eu.records.len() && eu.records[trace_pos].cause == MutateCause::Internal {
            let rec = &eu.records[trace_pos];
            let _ =
                apply_propagated_argv(&mut cur_state, rec.db, &rec.argv, eu.wall_ms, custom_models);
            trace_pos += 1;
        }

        // Dynamic ACL revocation between MULTI queueing and EXEC (`src/multi.c:377-395`)
        // rejects individual queued read/write sub-commands with `-NOPERM` without executing or
        // propagating them (`AclConfigDurability` independently verifies zero-mutation leakage).
        if matches!(
            sub_reply,
            RespValue::Error { code, .. } if code.eq_ignore_ascii_case("NOPERM")
        ) {
            continue;
        }

        if is_pure_read_cmd(&sub_cmd, &sub.args) {
            if !mutated_all_dbs && !mutated_dbs.contains(&cur_db) {
                match extract_op_keys(sub.cmd.as_bytes(), &sub.args) {
                    KeyAccess::ReadKeys(ks) | KeyAccess::WriteKeys(ks) => {
                        for k in ks {
                            let dk = (cur_db, k);
                            if !mutated_keys.contains(&dk) {
                                observed_pre_keys.push(dk);
                            }
                        }
                    }
                    KeyAccess::AllKeysInDb | KeyAccess::AllDbs | KeyAccess::Keyless => {}
                }
            }
            if let ReplyMatch::Mismatch(msg) = check_read_reply(
                &cur_state,
                cur_db,
                sub.cmd.as_bytes(),
                &sub.args,
                sub_reply,
                wall_range,
            ) {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "MULTI op_id={} sub_op[{sub_idx}] ({sub_cmd}) read reply mismatch: {msg}",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_reply": sub_reply,
                    }),
                });
            }
            continue;
        }

        // Semantic error inside MULTI never propagates a mutation.
        if matches!(sub_reply, RespValue::Error { .. }) {
            if !is_valid_noop_write_reply(
                &cur_state,
                cur_db,
                sub.cmd.as_bytes(),
                &sub.args,
                sub_reply,
                wall_range,
            ) {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "MULTI op_id={} sub_op[{sub_idx}] ({sub_cmd}) error reply {sub_reply:?} invalid for state",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_reply": sub_reply,
                    }),
                });
            }
            continue;
        }

        let has_matching_trace = trace_pos < eu.records.len()
            && sub_matches_trace_record(&sub_cmd, &sub.args, &eu.records[trace_pos]);

        if !has_matching_trace
            && is_valid_noop_write_reply(
                &cur_state,
                cur_db,
                sub.cmd.as_bytes(),
                &sub.args,
                sub_reply,
                wall_range,
            )
        {
            continue;
        }

        if trace_pos >= eu.records.len() {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(op.target_node.clone()),
                op_id: Some(op.op_id),
                eu_id: Some(eu.id.clone()),
                message: format!(
                    "MULTI op_id={} sub_op[{sub_idx}] ({sub_cmd}) mutated reply {sub_reply:?} has no remaining trace record",
                    op.op_id
                ),
                evidence: serde_json::json!({
                    "sub_idx": sub_idx,
                    "sub_cmd": sub_cmd,
                    "sub_reply": sub_reply,
                }),
            });
            continue;
        }

        let prev_state = cur_state.clone();
        let rec = &eu.records[trace_pos];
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
                    mutated_all_dbs = true;
                }
                KeyAccess::Keyless => {}
            }
        }
        let _ = apply_propagated_argv(&mut cur_state, rec.db, &rec.argv, eu.wall_ms, custom_models);
        trace_pos += 1;

        // Consume multi-record propagations for a single client sub-op (e.g. XREADGROUP -> XCLAIM + XGROUP SETID,
        // or SET + PEXPIREAT).
        if sub_cmd == "XREADGROUP" {
            while trace_pos < eu.records.len() {
                let next_cmd = eu.records[trace_pos]
                    .argv
                    .first()
                    .and_then(|a| cmd_to_upper(a.as_bytes()))
                    .unwrap_or_default();
                if matches!(next_cmd.as_str(), "XCLAIM" | "XGROUP") {
                    let r = &eu.records[trace_pos];
                    let _ = apply_propagated_argv(
                        &mut cur_state,
                        r.db,
                        &r.argv,
                        eu.wall_ms,
                        custom_models,
                    );
                    trace_pos += 1;
                } else {
                    break;
                }
            }
        } else if sub_can_emit_trailing_pexpireat(&sub_cmd, &sub.args, &rec.argv)
            && trace_pos < eu.records.len()
        {
            let next_rec = &eu.records[trace_pos];
            let next_cmd = next_rec
                .argv
                .first()
                .and_then(|a| cmd_to_upper(a.as_bytes()))
                .unwrap_or_default();
            if next_cmd == "PEXPIREAT" && next_rec.argv.get(1) == sub.args.first() {
                let _ = apply_propagated_argv(
                    &mut cur_state,
                    next_rec.db,
                    &next_rec.argv,
                    eu.wall_ms,
                    custom_models,
                );
                trace_pos += 1;
            }
        }

        if let ReplyMatch::Mismatch(msg) = check_write_reply(
            &prev_state,
            &cur_state,
            cur_db,
            sub.cmd.as_bytes(),
            &sub.args,
            sub_reply,
            wall_range,
        ) {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(op.target_node.clone()),
                op_id: Some(op.op_id),
                eu_id: Some(eu.id.clone()),
                message: format!(
                    "MULTI op_id={} sub_op[{sub_idx}] ({sub_cmd}) write reply mismatch: {msg}",
                    op.op_id
                ),
                evidence: serde_json::json!({
                    "sub_idx": sub_idx,
                    "sub_cmd": sub_cmd,
                    "sub_reply": sub_reply,
                }),
            });
        }
    }
    observed_pre_keys
}

fn sub_can_emit_trailing_pexpireat(
    sub_cmd: &str,
    sub_args: &[ByteStr],
    rec_argv: &[ByteStr],
) -> bool {
    let rec_has_inline_ttl = rec_argv.iter().skip(3).any(|a| {
        let b = a.as_bytes();
        b.eq_ignore_ascii_case(b"EX")
            || b.eq_ignore_ascii_case(b"PX")
            || b.eq_ignore_ascii_case(b"EXAT")
            || b.eq_ignore_ascii_case(b"PXAT")
    });
    if rec_has_inline_ttl {
        return false;
    }
    match sub_cmd {
        "SETEX" | "PSETEX" => true,
        "SET" => sub_args.iter().skip(2).any(|a| {
            let b = a.as_bytes();
            b.eq_ignore_ascii_case(b"EX")
                || b.eq_ignore_ascii_case(b"PX")
                || b.eq_ignore_ascii_case(b"EXAT")
                || b.eq_ignore_ascii_case(b"PXAT")
        }),
        "GETEX" => sub_args.iter().skip(1).any(|a| {
            let b = a.as_bytes();
            b.eq_ignore_ascii_case(b"EX")
                || b.eq_ignore_ascii_case(b"PX")
                || b.eq_ignore_ascii_case(b"EXAT")
                || b.eq_ignore_ascii_case(b"PXAT")
        }),
        _ => false,
    }
}

fn sub_matches_trace_record(
    sub_cmd: &str,
    sub_args: &[ByteStr],
    rec: &crate::durability::MutateSubOp,
) -> bool {
    let rec_cmd = rec
        .argv
        .first()
        .and_then(|a| cmd_to_upper(a.as_bytes()))
        .unwrap_or_default();
    let cmd_compat = match sub_cmd {
        "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" => {
            matches!(rec_cmd.as_str(), "PEXPIREAT" | "DEL" | "UNLINK")
        }
        "SET" | "SETEX" | "PSETEX" | "GETSET" => rec_cmd == "SET",
        "GETDEL" => matches!(rec_cmd.as_str(), "DEL" | "UNLINK"),
        "GETEX" => matches!(rec_cmd.as_str(), "PEXPIREAT" | "PERSIST" | "DEL" | "UNLINK"),
        "INCR" | "DECR" | "INCRBY" | "DECRBY" => {
            matches!(
                rec_cmd.as_str(),
                "INCR" | "DECR" | "INCRBY" | "DECRBY" | "SET"
            )
        }
        "HSETNX" => matches!(rec_cmd.as_str(), "HSETNX" | "HSET"),
        "HSETEX" => matches!(rec_cmd.as_str(), "HSETEX" | "HDEL"),
        "HGETEX" => matches!(
            rec_cmd.as_str(),
            "HGETEX" | "HDEL" | "HPEXPIREAT" | "HPERSIST"
        ),
        "HGETDEL" => matches!(rec_cmd.as_str(), "HGETDEL" | "HDEL"),
        "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" => {
            matches!(rec_cmd.as_str(), "HPEXPIREAT" | "HDEL")
        }
        "HINCRBY" | "HINCRBYFLOAT" => {
            matches!(
                rec_cmd.as_str(),
                "HINCRBY" | "HINCRBYFLOAT" | "HSET" | "HSETEX"
            )
        }
        "BLPOP" => rec_cmd == "LPOP",
        "BRPOP" => rec_cmd == "RPOP",
        "BLMOVE" => rec_cmd == "LMOVE",
        "BZPOPMIN" => rec_cmd == "ZPOPMIN",
        "BZPOPMAX" => rec_cmd == "ZPOPMAX",
        "BZMPOP" => matches!(rec_cmd.as_str(), "ZPOPMIN" | "ZPOPMAX"),
        "GEOADD" => matches!(rec_cmd.as_str(), "ZADD" | "GEOADD"),
        "RESTORE" => matches!(rec_cmd.as_str(), "RESTORE" | "DEL" | "UNLINK"),
        "SPOP" => rec_cmd == "SREM",
        "XREADGROUP" => matches!(rec_cmd.as_str(), "XCLAIM" | "XGROUP" | "XREADGROUP"),
        _ => rec_cmd == sub_cmd,
    };
    if !cmd_compat {
        return false;
    }
    if matches!(
        sub_cmd,
        "BLPOP" | "BRPOP" | "BZPOPMIN" | "BZPOPMAX" | "BZMPOP"
    ) {
        let Some(rec_key) = rec.argv.get(1) else {
            return false;
        };
        return match extract_op_keys(sub_cmd.as_bytes(), sub_args) {
            KeyAccess::WriteKeys(keys) => keys.iter().any(|k| k.as_slice() == rec_key.as_bytes()),
            _ => false,
        };
    }
    match (sub_args.first(), rec.argv.get(1)) {
        (Some(a), Some(b)) if !matches!(sub_cmd, "XREADGROUP" | "MSETEX" | "SWAPDB") => a == b,
        _ => true,
    }
}

fn check_time_bounds(
    op: &ClientHistoryRecord,
    eu: &ExecutionUnit,
    comp_us: u64,
    node_id: &str,
    violations: &mut Vec<LinearizabilityViolation>,
) {
    if eu.t_us < op.invoke_us || eu.t_us > comp_us {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(node_id.to_owned()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "op_id={} execution timestamp {}us outside client window [{}us, {}us]",
                op.op_id, eu.t_us, op.invoke_us, comp_us
            ),
            evidence: serde_json::json!({
                "invoke_us": op.invoke_us,
                "eu_t_us": eu.t_us,
                "complete_us": comp_us,
            }),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn check_internal_sub_op_corroboration(
    node_id: &str,
    maxmemory: u64,
    is_cluster: bool,
    cluster_configs: &[crate::durability::ClusterConfigRecord],
    node_units: &[ExecutionUnit],
    all_nodes: &BTreeMap<String, NodeTimeline>,
    client_ops: &[ClientHistoryRecord],
    eu: &ExecutionUnit,
    sub: &crate::durability::MutateSubOp,
    prev_state: &KvState,
    wall_hi: i64,
    emptied_hash_keys: &BTreeSet<(DbId, Vec<u8>)>,
    violations: &mut Vec<LinearizabilityViolation>,
) -> bool {
    let cmd = sub
        .argv
        .first()
        .and_then(|a| cmd_to_upper(a.as_bytes()))
        .unwrap_or_default();

    let cluster_slot_cleanup_ok = |key: &[u8]| -> bool {
        if !is_cluster {
            return false;
        }
        let slot = crate::kv_model::key_hash_slot(key);
        let slot_in =
            |ranges: &[(u16, u16)]| ranges.iter().any(|&(lo, hi)| slot >= lo && slot <= hi);
        // Corroborate `delKeysInSlot()` / `delKeysNotOwnedByMyself()` / aborted slot-import
        // cleanup: slot is not owned in the closest preceding or following ClusterConfig of this
        // boot, OR this node ever received `cause=slot_import` mutations for `slot` in this boot,
        // OR a peer node imported or took higher-epoch primary ownership of `slot` (covers source
        // `delKeysInSlot()` firing right before `beforeSleep()` logs the source's `cluster_config`).
        let prev_cc = cluster_configs
            .iter()
            .rfind(|cc| cc.boot_id == eu.id.boot_id && cc.t_us <= eu.t_us);
        let next_cc = cluster_configs
            .iter()
            .find(|cc| cc.boot_id == eu.id.boot_id && cc.t_us >= eu.t_us);
        let unowned_around = prev_cc.is_some_and(|cc| !slot_in(&cc.owned_slots))
            || next_cc.is_some_and(|cc| !slot_in(&cc.owned_slots));
        if unowned_around {
            return true;
        }
        let self_imported = node_units.iter().any(|u| {
            u.id.boot_id == eu.id.boot_id
                && u.cause == MutateCause::SlotImport
                && u.touched_keys
                    .iter()
                    .any(|(d, k)| *d == 0 && crate::kv_model::key_hash_slot(k) == slot)
        });
        if self_imported {
            return true;
        }
        let prev_epoch = prev_cc.map(|cc| cc.config_epoch).unwrap_or(0);
        all_nodes.iter().any(|(peer_id, peer_tl)| {
            if peer_id == node_id {
                return false;
            }
            let peer_higher_owner = peer_tl.cluster_configs.iter().any(|pcc| {
                pcc.role == dst_schema::NodeRole::Primary
                    && pcc.config_epoch > prev_epoch
                    && slot_in(&pcc.owned_slots)
            });
            if peer_higher_owner {
                return true;
            }
            peer_tl.units.iter().any(|pu| {
                pu.cause == MutateCause::SlotImport
                    && pu
                        .touched_keys
                        .iter()
                        .any(|(d, k)| *d == 0 && crate::kv_model::key_hash_slot(k) == slot)
            })
        })
    };

    match cmd.as_str() {
        "DEL" | "UNLINK" => {
            if maxmemory > 0 {
                return false;
            }
            for k in sub.argv.iter().skip(1) {
                let entry = prev_state.get(sub.db, k.as_bytes());
                let key_expired_ok =
                    entry.is_some_and(|e| e.expire_at_ms.is_some_and(|exp| exp <= wall_hi));
                let all_hash_fields_expired_ok = entry.is_some_and(|e| match &e.value {
                    KvValue::Hash(h) => {
                        !h.is_empty()
                            && h.fields()
                                .values()
                                .all(|fe| fe.expire_at_ms.is_some_and(|exp| exp <= wall_hi))
                    }
                    _ => false,
                });
                let emptied_by_prior_hdel =
                    emptied_hash_keys.contains(&(sub.db, k.as_bytes().to_vec()));
                let expired_ok =
                    key_expired_ok || all_hash_fields_expired_ok || emptied_by_prior_hdel;
                if !expired_ok && !cluster_slot_cleanup_ok(k.as_bytes()) {
                    violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(node_id.to_owned()),
                        op_id: None,
                        eu_id: Some(eu.id.clone()),
                        message: format!(
                            "uncorroborated cause=internal {cmd} on key {:?} (maxmemory=0, expire_at_ms={:?}, wall_hi={wall_hi})",
                            k,
                            entry.and_then(|e| e.expire_at_ms)
                        ),
                        evidence: serde_json::json!({
                            "eu_id": eu.id,
                            "seq": sub.seq,
                            "cmd": cmd,
                            "key": k,
                            "wall_hi": wall_hi,
                            "maxmemory": maxmemory,
                        }),
                    });
                }
            }
            false
        }
        "CLUSTER" if is_cluster => {
            let subcmd = sub
                .argv
                .get(1)
                .and_then(|a| cmd_to_upper(a.as_bytes()))
                .unwrap_or_default();
            if !matches!(subcmd.as_str(), "SYNCSLOTS" | "FLUSHSLOT") {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal CLUSTER {subcmd} at seq={}",
                        sub.seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "seq": sub.seq,
                        "cmd": cmd,
                        "subcmd": subcmd,
                    }),
                });
            }
            false
        }
        "HDEL" => {
            // Hash-field expiration (`propagateFieldsDeletion` at src/db.c:2126, called from both
            // `dbReclaimExpiredFields` and `hsetexCommand` KEEPTTL overwrite). Maxmemory eviction
            // never emits `HDEL`, so every targeted field must be plausibly expired at `wall_hi`.
            let Some(key_arg) = sub.argv.get(1) else {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal HDEL missing key at seq={}",
                        sub.seq
                    ),
                    evidence: serde_json::json!({ "eu_id": eu.id, "seq": sub.seq }),
                });
                return false;
            };
            let Some(KvEntry {
                value: KvValue::Hash(h),
                ..
            }) = prev_state.get(sub.db, key_arg.as_bytes())
            else {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal HDEL on missing/non-hash key {:?} at seq={}",
                        key_arg, sub.seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "seq": sub.seq,
                        "key": key_arg,
                    }),
                });
                return false;
            };
            if sub.argv.len() < 3 {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal HDEL with no fields at seq={}",
                        sub.seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "seq": sub.seq,
                        "key": key_arg,
                    }),
                });
                return false;
            }
            let mut all_ok = true;
            for field in &sub.argv[2..] {
                let field_exp = h.get(field.as_bytes()).and_then(|fe| fe.expire_at_ms);
                let field_expired_ok = field_exp.is_some_and(|exp| exp <= wall_hi);
                if !field_expired_ok {
                    all_ok = false;
                    violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(node_id.to_owned()),
                        op_id: None,
                        eu_id: Some(eu.id.clone()),
                        message: format!(
                            "uncorroborated cause=internal HDEL on key {:?} field {:?} (field_expire_at_ms={field_exp:?}, wall_hi={wall_hi})",
                            key_arg, field
                        ),
                        evidence: serde_json::json!({
                            "eu_id": eu.id,
                            "seq": sub.seq,
                            "cmd": cmd,
                            "key": key_arg,
                            "field": field,
                            "field_expire_at_ms": field_exp,
                            "wall_hi": wall_hi,
                        }),
                    });
                }
            }
            all_ok
        }
        "PFCOUNT" => {
            // Single-key `PFCOUNT` (`src/hyperloglog.c:1805`, `CMD_READONLY | CMD_MAY_REPLICATE`)
            // warms the 8-byte cached cardinality header in an existing valid `HYLL` String key and
            // propagates `PFCOUNT <key>`. Because `PFCOUNT` carries `CMD_READONLY`, `src/dst_trace.c`
            // tags its standalone (and `EVAL_RO`/`FCALL_RO`) propagation as `cause: "internal"`.
            if sub.argv.len() != 2 {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal PFCOUNT with arity {} (expected 2) at seq={}",
                        sub.argv.len(),
                        sub.seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "seq": sub.seq,
                        "argc": sub.argv.len(),
                    }),
                });
                return false;
            }
            let key_arg = &sub.argv[1];
            let valid_hll = matches!(
                prev_state.get(sub.db, key_arg.as_bytes()),
                Some(KvEntry {
                    value: KvValue::String(bytes),
                    ..
                }) if crate::kv_model::hll::decode_registers(bytes).is_some()
            );
            if !valid_hll {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal PFCOUNT on missing/non-HLL key {:?} at seq={}",
                        key_arg, sub.seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "seq": sub.seq,
                        "db": sub.db,
                        "key": key_arg,
                    }),
                });
                return false;
            }
            let corroborated_by_client = client_ops.iter().any(|op| {
                if op.target_node != node_id || op.outcome == ClientOutcome::Failed {
                    return false;
                }
                if op.invoke_us > eu.t_us {
                    return false;
                }
                if op.outcome != ClientOutcome::Unknown
                    && op.complete_us.is_some_and(|c| eu.t_us > c)
                {
                    return false;
                }
                let Some(op_cmd) = cmd_to_upper(op.cmd.as_bytes()) else {
                    return false;
                };
                if op_cmd == "PFCOUNT" {
                    return op.db == sub.db
                        && op.args.len() == 1
                        && op.args[0].as_bytes() == key_arg.as_bytes();
                }
                if is_script_cmd(&op_cmd) {
                    return op.db == sub.db;
                }
                if op_cmd == "MULTI" {
                    let mut cur_db = op.db;
                    if let Some(subs) = op.sub_ops.as_deref() {
                        for sc in subs {
                            let Some(sc_cmd) = cmd_to_upper(sc.cmd.as_bytes()) else {
                                continue;
                            };
                            if sc_cmd == "SELECT" {
                                if let Some(d) = sc
                                    .args
                                    .first()
                                    .and_then(|a| parse_valkey_i64(a.as_bytes()))
                                    .and_then(|v| u32::try_from(v).ok())
                                {
                                    cur_db = d;
                                }
                            } else if sc_cmd == "PFCOUNT"
                                && cur_db == sub.db
                                && sc.args.len() == 1
                                && sc.args[0].as_bytes() == key_arg.as_bytes()
                            {
                                return true;
                            }
                        }
                    }
                }
                false
            });
            if !corroborated_by_client {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal PFCOUNT on key {:?} at seq={} (no overlapping PFCOUNT/script client op)",
                        key_arg, sub.seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "seq": sub.seq,
                        "db": sub.db,
                        "key": key_arg,
                        "t_us": eu.t_us,
                    }),
                });
            }
            false
        }
        _ => {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(node_id.to_owned()),
                op_id: None,
                eu_id: Some(eu.id.clone()),
                message: format!(
                    "uncorroborated cause=internal mutation `{cmd}` at seq={}",
                    sub.seq
                ),
                evidence: serde_json::json!({ "eu_id": eu.id, "seq": sub.seq, "cmd": cmd }),
            });
            false
        }
    }
}

fn classify_custom_op(
    op: &ClientHistoryRecord,
    cmd_upper: &str,
    custom_models: &[&dyn CustomCommandModel],
) -> Option<CustomOpBehavior> {
    for model in custom_models {
        if model
            .command_names()
            .iter()
            .any(|name| name.eq_ignore_ascii_case(cmd_upper))
        {
            return Some(model.classify_client_op(op));
        }
    }
    None
}

fn cmd_to_upper(cmd: &[u8]) -> Option<String> {
    if cmd.is_empty() || cmd.len() > 64 {
        return None;
    }
    Some(std::str::from_utf8(cmd).ok()?.to_ascii_uppercase())
}

fn is_control_or_admin_cmd(cmd_upper: &str) -> bool {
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
            | "CLUSTER"
            | "REPLICAOF"
            | "SLAVEOF"
            | "READONLY"
            | "READWRITE"
            | "ASKING"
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

fn is_script_cmd(cmd_upper: &str) -> bool {
    matches!(
        cmd_upper,
        "EVAL" | "EVALSHA" | "EVAL_RO" | "EVALSHA_RO" | "FCALL" | "FCALL_RO"
    )
}

fn is_pure_read_cmd(cmd_upper: &str, args: &[ByteStr]) -> bool {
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
        // Multi-key `PFCOUNT` never propagates; single-key `PFCOUNT` may propagate a cache-update
        // EU (`src/hyperloglog.c:1805`) and is handled via `is_potentially_noop_write_reply`.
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

fn is_potentially_noop_write_reply(cmd_upper: &str, args: &[ByteStr], reply: &RespValue) -> bool {
    match cmd_upper {
        "SET" => {
            let has_cond = args.get(2..).is_some_and(|rest| {
                rest.iter().any(|a| {
                    a.as_str().is_some_and(|s| {
                        s.eq_ignore_ascii_case("NX") || s.eq_ignore_ascii_case("XX")
                    })
                })
            });
            let has_get = args.get(2..).is_some_and(|rest| {
                rest.iter()
                    .any(|a| a.as_str().is_some_and(|s| s.eq_ignore_ascii_case("GET")))
            });
            has_cond && (reply.is_nil() || (has_get && reply.as_bulk().is_some()))
        }
        "RENAME" => args.len() == 2 && args[0] == args[1],
        "DEL" | "UNLINK" | "RENAMENX" | "COPY" | "MOVE" | "SETNX" | "MSETNX" | "MSETEX"
        | "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" | "LPUSHX" | "RPUSHX"
        | "LREM" | "LINSERT" | "HSET" | "HSETNX" | "HDEL" | "SADD" | "SREM" | "SMOVE"
        | "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" | "ZADD" | "ZREM" | "ZREMRANGEBYRANK"
        | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" | "XDEL" | "XTRIM" | "XACK" | "BITOP"
        | "GEOADD" | "GEOSEARCHSTORE" | "PFADD" | "SORT" => {
            reply.as_int() == Some(0) || reply.is_nil()
        }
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
        "BLPOP" | "BRPOP" | "BLMOVE" | "BZPOPMIN" | "BZPOPMAX" | "BZMPOP" => reply.is_nil(),
        "ZPOPMIN" | "ZPOPMAX" | "XCLAIM" => {
            matches!(reply, RespValue::Array { elements } if elements.is_empty())
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{ClockModel, SHADOW_EPOCH_MS};
    use crate::durability::reconstruct_nodes;
    use dst_schema::{
        BootMode, BootstrapSpec, ClientNodeEndpoint, FaultSchedule, InitialRole, LifecycleEvent,
        MutateRecord, NodeRole, NodeRoleHint, NodeTracePayload, NodeTraceRecord, PreExecErrorRules,
        PreloadHashTagMode, PreloadSpec, QuiesceEnvelope, RedirectMode, RedirectPolicy,
        ServerNodeSpec, SimDiskEndpointSpec, TopologyMode, TopologySpec, TraceAofState,
        WorkloadSpec, WorkloadTiming,
    };
    use std::path::PathBuf;

    fn mk_run(maxmemory: Option<&str>) -> LoadedRun {
        let mut valkey_config = BTreeMap::new();
        valkey_config.insert("appendonly".into(), vec!["no".into()]);
        if let Some(mm) = maxmemory {
            valkey_config.insert("maxmemory".into(), vec![mm.to_owned()]);
        }
        let workload = WorkloadSpec {
            schema_version: 1,
            seed: 1,
            suite: "unit".into(),
            timing: WorkloadTiming {
                start_ms: 0,
                fault_start_ms: 100,
                fault_stop_ms: 500,
                stop_time_ms: 1000,
                drain_lead_ms: 100,
                op_timeout_ms: 500,
                no_quiesce: false,
            },
            nodes: vec![ClientNodeEndpoint {
                node_id: "n1".into(),
                ip: "11.0.0.1".into(),
                port: 6379,
                tls_port: None,
                role_hint: NodeRoleHint::Primary,
            }],
            bootstrap: BootstrapSpec {
                ready_timeout_ms: 5000,
                wait_repl_connected: false,
                wait_cluster_ok: false,
                init_commands: vec![],
            },
            preload: PreloadSpec {
                enabled: false,
                target_node: "n1".into(),
                db: 0,
                key_prefix: "p:".into(),
                key_count: 0,
                hash_tag_mode: PreloadHashTagMode::None,
                value_bytes: 16,
                trigger_bgrewriteaof_min_bytes: None,
                stop_on_oom: false,
            },
            redirect_policy: RedirectPolicy {
                mode: RedirectMode::None,
                max_hops: 0,
                update_slot_table_on_moved: false,
                send_readonly_on_replica: false,
            },
            preexec_error_rules: PreExecErrorRules::default_v1(),
            keyspaces: vec![],
            value_generators: BTreeMap::new(),
            command_templates: vec![],
            worker_pools: vec![],
            observer_pools: vec![],
            tls: None,
            tls_fault_pools: vec![],
            explicit_worker_ops: None,
        };
        let schedule = FaultSchedule {
            schema_version: 1,
            seed: 1,
            scenario: "unit".into(),
            topology: TopologySpec {
                mode: TopologyMode::Standalone,
                switch_latency_us: 1000,
                simdisk: SimDiskEndpointSpec {
                    ip: "11.0.0.100".into(),
                    data_port: 19001,
                    ctrl_port: 19002,
                },
                client_ip: "11.0.0.200".into(),
                nodes: vec![ServerNodeSpec {
                    node_id: "n1".into(),
                    ip: "11.0.0.1".into(),
                    port: 6379,
                    cluster_bus_port: None,
                    bandwidth_mbps: 1000,
                    initial_role: InitialRole::Primary,
                    initial_primary_node: None,
                    initial_slots: None,
                    simdisk_enabled: false,
                    auto_restart_ms: None,
                    valkey_config,
                }],
            },
            quiesce: QuiesceEnvelope {
                fault_start_ms: 100,
                fault_stop_ms: 500,
                settle_ms: 100,
                quiesce_lead_ms: 100,
                liveness_bound_ms: 500,
                liveness_sustain_ms: 100,
                stop_time_ms: 1000,
                no_quiesce: false,
            },
            expected_violations: vec![],
            sometimes_assertions: vec![],
            atoms: vec![],
        };
        LoadedRun {
            run_dir: PathBuf::from("/tmp/lin-unit"),
            workload,
            schedule,
            client_ops: vec![],
            node_traces: BTreeMap::new(),
            simdisk_events: vec![],
            side_effects: vec![],
            node_samples: BTreeMap::new(),
            supervisor_events: BTreeMap::new(),
            simfaults_traces: BTreeMap::new(),
            director_trace: vec![],
            snapshots: BTreeMap::new(),
            server_stderr_paths: BTreeMap::new(),
            history_issues: vec![],
        }
    }

    fn mk_boot(t_us: u64) -> NodeTraceRecord {
        NodeTraceRecord {
            node_id: "n1".into(),
            boot_id: 1,
            seq: 1,
            t_us,
            wall_ms: SHADOW_EPOCH_MS + (t_us / 1000) as i64,
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                schema_version: Some(1),
                mode: BootMode::Empty,
                run_id: "run1".into(),
                role: NodeRole::Primary,
                aof_state: TraceAofState::Off,
                replid: "repl-1".into(),
                repl_offset: 0,
                replid2: "0".repeat(40),
                second_replid_offset: -1,
                aof_base_file: None,
                aof_incr_files: vec![],
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_trace_mutate(
        seq: u64,
        t_us: u64,
        tx_index: u32,
        cause: MutateCause,
        conn_id: Option<&str>,
        wire_seq: Option<u64>,
        argv: &[&str],
    ) -> NodeTraceRecord {
        NodeTraceRecord {
            node_id: "n1".into(),
            boot_id: 1,
            seq,
            t_us,
            wall_ms: SHADOW_EPOCH_MS + (t_us / 1000) as i64,
            payload: NodeTracePayload::Mutate(MutateRecord {
                conn_id: conn_id.map(str::to_owned),
                wire_seq,
                tx_index,
                cause,
                db: 0,
                slot: 0,
                argv: argv.iter().map(|&s| ByteStr::from(s)).collect(),
                aof: None,
                repl: None,
                migration_job: None,
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_op(
        op_id: u64,
        conn_id: &str,
        wire_seq: u64,
        cmd: &str,
        args: &[&str],
        outcome: ClientOutcome,
        reply: Option<RespValue>,
        invoke_us: u64,
        complete_us: Option<u64>,
    ) -> ClientHistoryRecord {
        ClientHistoryRecord {
            op_id,
            attempt: 1,
            worker_id: 0,
            pipe_id: None,
            target_node: "n1".into(),
            conn_id: conn_id.to_owned(),
            wire_seq: Some(wire_seq),
            slot: None,
            db: 0,
            cmd: ByteStr::from(cmd),
            args: args.iter().map(|&s| ByteStr::from(s)).collect(),
            sub_ops: None,
            outcome,
            error: None,
            reply,
            invoke_us,
            complete_us,
            disconnect_us: None,
        }
    }

    fn ok_status() -> RespValue {
        RespValue::Status {
            val: ByteStr::from("OK"),
        }
    }

    fn bulk(s: &str) -> RespValue {
        RespValue::Bulk {
            val: ByteStr::from(s),
        }
    }

    fn run_solver(run: &LoadedRun) -> LinearizabilitySolution {
        let clock = ClockModel::empty();
        let dur = reconstruct_nodes(run, &clock, &[]);
        solve_linearizability(run, &clock, &dur.nodes, &[])
    }

    #[test]
    fn exact_wire_match_aba_cycle_and_stale_read_detection() {
        let mut run = mk_run(None);
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "k", "v1"],
                ),
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["SET", "k", "v2"],
                ),
                mk_trace_mutate(
                    4,
                    300,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    &["SET", "k", "v1"],
                ),
            ],
        );
        run.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "SET",
                &["k", "v1"],
                ClientOutcome::Ok,
                Some(ok_status()),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c1",
                2,
                "SET",
                &["k", "v2"],
                ClientOutcome::Ok,
                Some(ok_status()),
                190,
                Some(210),
            ),
            mk_op(
                3,
                "c1",
                3,
                "SET",
                &["k", "v1"],
                ClientOutcome::Ok,
                Some(ok_status()),
                290,
                Some(310),
            ),
            // ABA read: started after SET v2 completed (210), saw v1 -> cleanly linearizes at state 3!
            mk_op(
                4,
                "c2",
                1,
                "GET",
                &["k"],
                ClientOutcome::Ok,
                Some(bulk("v1")),
                220,
                Some(320),
            ),
        ];
        let sol = run_solver(&run);
        assert!(sol.violations.is_empty(), "{:?}", sol.violations);
        assert_eq!(sol.lin_point_by_attempt.get(&(4, 1)), Some(&3));
        assert_eq!(
            sol.read_source_eu_by_op.get(&4),
            Some(&ExecutionUnitId {
                node_id: "n1".into(),
                boot_id: 1,
                eu_idx: 2,
            })
        );

        // Now add a stale read returning "v2" strictly AFTER SET k v1 completed (310 < 350).
        run.client_ops.push(mk_op(
            5,
            "c2",
            2,
            "GET",
            &["k"],
            ClientOutcome::Ok,
            Some(bulk("v2")),
            350,
            Some(360),
        ));
        let sol2 = run_solver(&run);
        assert!(
            sol2.violations
                .iter()
                .any(|v| v.invariant == "Linearizable" && v.op_id == Some(5)),
            "expected stale read violation on op 5, got {:?}",
            sol2.violations
        );
    }

    #[test]
    fn failed_op_executed_and_acked_write_missing_fail() {
        // Case 1: Failed op present in node_trace.
        let mut run = mk_run(None);
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "k", "v1"],
                ),
            ],
        );
        run.client_ops = vec![mk_op(
            1,
            "c1",
            1,
            "SET",
            &["k", "v1"],
            ClientOutcome::Failed,
            None,
            90,
            Some(110),
        )];
        let sol = run_solver(&run);
        assert!(sol
            .violations
            .iter()
            .any(|v| v.invariant == "Linearizable" && v.op_id == Some(1)));

        // Case 2: Ok write missing from node_trace.
        let mut run2 = mk_run(None);
        run2.node_traces.insert("n1".into(), vec![mk_boot(0)]);
        run2.client_ops = vec![mk_op(
            7,
            "c1",
            1,
            "SET",
            &["k", "v1"],
            ClientOutcome::Ok,
            Some(ok_status()),
            90,
            Some(110),
        )];
        let sol2 = run_solver(&run2);
        assert!(sol2
            .violations
            .iter()
            .any(|v| v.invariant == "Linearizable" && v.op_id == Some(7)));
    }

    #[test]
    fn blind_spot5_phantom_client_del_under_maxmemory_vs_valid_internal_del() {
        // Phantom cause=client DEL under maxmemory > 0 MUST fail Linearizable (Blind Spot #5)!
        let mut run = mk_run(Some("1048576"));
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "k", "v1"],
                ),
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c_phantom"),
                    Some(99),
                    &["DEL", "k"],
                ),
            ],
        );
        run.client_ops = vec![mk_op(
            1,
            "c1",
            1,
            "SET",
            &["k", "v1"],
            ClientOutcome::Ok,
            Some(ok_status()),
            90,
            Some(110),
        )];
        let sol = run_solver(&run);
        assert!(
            sol.violations.iter().any(|v| {
                v.invariant == "Linearizable"
                    && v.eu_id
                        == Some(ExecutionUnitId {
                            node_id: "n1".into(),
                            boot_id: 1,
                            eu_idx: 1,
                        })
            }),
            "phantom cause=client DEL must fail even with maxmemory > 0: {:?}",
            sol.violations
        );

        // Valid cause=internal maxmemory eviction passes!
        let mut run_evict = mk_run(Some("1048576"));
        run_evict.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "k", "v1"],
                ),
                mk_trace_mutate(3, 200, 0, MutateCause::Internal, None, None, &["DEL", "k"]),
            ],
        );
        run_evict.client_ops = vec![mk_op(
            1,
            "c1",
            1,
            "SET",
            &["k", "v1"],
            ClientOutcome::Ok,
            Some(ok_status()),
            90,
            Some(110),
        )];
        let sol_evict = run_solver(&run_evict);
        assert!(
            sol_evict.violations.is_empty(),
            "{:?}",
            sol_evict.violations
        );

        // Valid cause=internal TTL expiry passes even when maxmemory == 0!
        let exp_ms = (SHADOW_EPOCH_MS + 150).to_string();
        let mut run_ttl = mk_run(None);
        run_ttl.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100_000,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "k", "v1", "PXAT", &exp_ms],
                ),
                mk_trace_mutate(
                    3,
                    200_000,
                    0,
                    MutateCause::Internal,
                    None,
                    None,
                    &["DEL", "k"],
                ),
            ],
        );
        run_ttl.client_ops = vec![mk_op(
            1,
            "c1",
            1,
            "SET",
            &["k", "v1", "PXAT", &exp_ms],
            ClientOutcome::Ok,
            Some(ok_status()),
            90_000,
            Some(110_000),
        )];
        let sol_ttl = run_solver(&run_ttl);
        assert!(sol_ttl.violations.is_empty(), "{:?}", sol_ttl.violations);

        // Uncorroborated cause=internal DEL on persistent key with maxmemory == 0 MUST fail!
        let mut run_bad_int = mk_run(None);
        run_bad_int.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "k", "v1"],
                ),
                mk_trace_mutate(3, 200, 0, MutateCause::Internal, None, None, &["DEL", "k"]),
            ],
        );
        run_bad_int.client_ops = vec![mk_op(
            1,
            "c1",
            1,
            "SET",
            &["k", "v1"],
            ClientOutcome::Ok,
            Some(ok_status()),
            90,
            Some(110),
        )];
        let sol_bad_int = run_solver(&run_bad_int);
        assert!(
            sol_bad_int
                .violations
                .iter()
                .any(|v| v.invariant == "Linearizable"),
            "uncorroborated internal DEL must fail"
        );
    }

    #[test]
    fn torn_mget_emits_multi_atomic() {
        // Atomic MULTI updates both k1 and k2 from ("a", "a") to ("b", "b") in one EU.
        // An MGET returning ["b", "a"] matches k1="b" at state 2 and k2="a" at state 1,
        // but NO single state has both -> must emit MultiAtomic!
        let mut run = mk_run(None);
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["MSET", "k1", "a", "k2", "a"],
                ),
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["MSET", "k1", "b", "k2", "b"],
                ),
            ],
        );
        run.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "MSET",
                &["k1", "a", "k2", "a"],
                ClientOutcome::Ok,
                Some(ok_status()),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c1",
                2,
                "MSET",
                &["k1", "b", "k2", "b"],
                ClientOutcome::Ok,
                Some(ok_status()),
                190,
                Some(210),
            ),
            mk_op(
                3,
                "c2",
                1,
                "MGET",
                &["k1", "k2"],
                ClientOutcome::Ok,
                Some(RespValue::Array {
                    elements: vec![bulk("b"), bulk("a")],
                }),
                150,
                Some(250),
            ),
        ];
        let sol = run_solver(&run);
        assert!(
            sol.violations
                .iter()
                .any(|v| v.invariant == "MultiAtomic" && v.op_id == Some(3)),
            "expected MultiAtomic violation for torn MGET, got {:?}",
            sol.violations
        );
    }

    #[test]
    fn mixed_multi_set_and_get_verifies_both_replies() {
        let mut run = mk_run(None);
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "k2", "v2"],
                ),
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(4),
                    &["SET", "k1", "v1"],
                ),
            ],
        );
        let mut multi_op = mk_op(
            2,
            "c1",
            4,
            "MULTI",
            &[],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![ok_status(), bulk("v2")],
            }),
            190,
            Some(210),
        );
        multi_op.sub_ops = Some(vec![
            SubOpRecord {
                wire_seq: 2,
                cmd: ByteStr::from("SET"),
                args: vec![ByteStr::from("k1"), ByteStr::from("v1")],
                slot: None,
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
            SubOpRecord {
                wire_seq: 3,
                cmd: ByteStr::from("GET"),
                args: vec![ByteStr::from("k2")],
                slot: None,
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
        ]);
        run.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "SET",
                &["k2", "v2"],
                ClientOutcome::Ok,
                Some(ok_status()),
                90,
                Some(110),
            ),
            multi_op.clone(),
        ];
        let sol = run_solver(&run);
        assert!(sol.violations.is_empty(), "{:?}", sol.violations);

        // Corrupt the GET k2 sub-op reply inside MULTI -> MUST fail Linearizable!
        let mut bad_multi = multi_op;
        bad_multi.reply = Some(RespValue::Array {
            elements: vec![ok_status(), bulk("STALE")],
        });
        run.client_ops[1] = bad_multi;
        let sol2 = run_solver(&run);
        assert!(
            sol2.violations
                .iter()
                .any(|v| v.invariant == "Linearizable" && v.op_id == Some(2)),
            "corrupted GET inside mixed MULTI must fail: {:?}",
            sol2.violations
        );
    }

    #[test]
    fn blind_spot1_out_of_bounds_numeric_pttl_fails_linearizable() {
        // Key expires at SHADOW_EPOCH_MS + 1000ms; PTTL at t=100ms is ~900ms.
        // Returning PTTL=999999999 MUST fail Linearizable!
        let exp_ms = (SHADOW_EPOCH_MS + 1_000).to_string();
        let mut run = mk_run(None);
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    50_000,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "tk", "val", "PXAT", &exp_ms],
                ),
            ],
        );
        run.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "SET",
                &["tk", "val", "PXAT", &exp_ms],
                ClientOutcome::Ok,
                Some(ok_status()),
                40_000,
                Some(60_000),
            ),
            mk_op(
                2,
                "c2",
                1,
                "PTTL",
                &["tk"],
                ClientOutcome::Ok,
                Some(RespValue::Int { val: 900 }),
                95_000,
                Some(105_000),
            ),
        ];
        let sol_ok = run_solver(&run);
        assert!(sol_ok.violations.is_empty(), "{:?}", sol_ok.violations);

        // Now corrupt PTTL to bogus 999_999_999.
        run.client_ops[1].reply = Some(RespValue::Int { val: 999_999_999 });
        let sol_bad = run_solver(&run);
        assert!(
            sol_bad
                .violations
                .iter()
                .any(|v| v.invariant == "Linearizable" && v.op_id == Some(2)),
            "out-of-bounds PTTL must fail Linearizable: {:?}",
            sol_bad.violations
        );
    }

    #[test]
    fn future_read_monotonic_read_and_semantic_wrongtype_checks() {
        // 1. Future read (backward upper-bound sweep): read completes BEFORE SET invokes yet sees SET's value!
        let mut run = mk_run(None);
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "k", "future"],
                ),
            ],
        );
        run.client_ops = vec![
            mk_op(
                1,
                "c2",
                1,
                "GET",
                &["k"],
                ClientOutcome::Ok,
                Some(bulk("future")),
                10,
                Some(50),
            ),
            mk_op(
                2,
                "c1",
                1,
                "SET",
                &["k", "future"],
                ClientOutcome::Ok,
                Some(ok_status()),
                190,
                Some(210),
            ),
        ];
        let sol = run_solver(&run);
        assert!(
            sol.violations
                .iter()
                .any(|v| v.invariant == "Linearizable" && v.op_id == Some(1)),
            "future read must fail backward sweep: {:?}",
            sol.violations
        );

        // 2. Semantic -WRONGTYPE (Finding #12): valid on string key for LPUSH, invalid for GET!
        let mut run2 = mk_run(None);
        run2.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "s", "hello"],
                ),
            ],
        );
        let wt = RespValue::Error {
            code: "WRONGTYPE".into(),
            val: ByteStr::from("WRONGTYPE Operation against a key holding the wrong kind of value"),
        };
        run2.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "SET",
                &["s", "hello"],
                ClientOutcome::Ok,
                Some(ok_status()),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c2",
                1,
                "LPUSH",
                &["s", "x"],
                ClientOutcome::Ok,
                Some(wt.clone()),
                120,
                Some(130),
            ),
        ];
        let sol_wt_ok = run_solver(&run2);
        assert!(
            sol_wt_ok.violations.is_empty(),
            "{:?}",
            sol_wt_ok.violations
        );

        // Bogus -WRONGTYPE on GET of a string key MUST fail Linearizable!
        run2.client_ops.push(mk_op(
            3,
            "c2",
            2,
            "GET",
            &["s"],
            ClientOutcome::Ok,
            Some(wt),
            140,
            Some(150),
        ));
        let sol_wt_bad = run_solver(&run2);
        assert!(
            sol_wt_bad
                .violations
                .iter()
                .any(|v| v.invariant == "Linearizable" && v.op_id == Some(3)),
            "bogus -WRONGTYPE on string GET must fail: {:?}",
            sol_wt_bad.violations
        );
    }

    #[test]
    fn mixed_internal_and_client_multi_eu_and_read_only_torn_multi() {
        // 1. MULTI containing lazy-expire cause=internal DEL + cause=client INCR in one EU.
        let exp_ms = (SHADOW_EPOCH_MS + 100).to_string();
        let mut run = mk_run(None);
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    50_000,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "cnt", "99", "PXAT", &exp_ms],
                ),
                // tx_index=0 internal lazy expire DEL, tx_index=1 client INCR.
                mk_trace_mutate(
                    3,
                    200_000,
                    0,
                    MutateCause::Internal,
                    None,
                    None,
                    &["DEL", "cnt"],
                ),
                mk_trace_mutate(
                    4,
                    200_000,
                    1,
                    MutateCause::Client,
                    Some("c1"),
                    Some(4),
                    &["INCR", "cnt"],
                ),
            ],
        );
        let mut multi_op = mk_op(
            2,
            "c1",
            4,
            "MULTI",
            &[],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![RespValue::Int { val: 1 }],
            }),
            190_000,
            Some(210_000),
        );
        multi_op.sub_ops = Some(vec![SubOpRecord {
            wire_seq: 3,
            cmd: ByteStr::from("INCR"),
            args: vec![ByteStr::from("cnt")],
            slot: None,
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        }]);
        run.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "SET",
                &["cnt", "99", "PXAT", &exp_ms],
                ClientOutcome::Ok,
                Some(ok_status()),
                40_000,
                Some(60_000),
            ),
            multi_op,
        ];
        let sol = run_solver(&run);
        assert!(sol.violations.is_empty(), "{:?}", sol.violations);

        // 2. Torn read-only MULTI { GET k1; GET k2 } emits MultiAtomic.
        let mut run2 = mk_run(None);
        run2.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["MSET", "k1", "1", "k2", "1"],
                ),
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["MSET", "k1", "2", "k2", "2"],
                ),
            ],
        );
        let mut ro_multi = mk_op(
            3,
            "c2",
            4,
            "MULTI",
            &[],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![bulk("2"), bulk("1")],
            }),
            150,
            Some(250),
        );
        ro_multi.sub_ops = Some(vec![
            SubOpRecord {
                wire_seq: 2,
                cmd: ByteStr::from("GET"),
                args: vec![ByteStr::from("k1")],
                slot: None,
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
            SubOpRecord {
                wire_seq: 3,
                cmd: ByteStr::from("GET"),
                args: vec![ByteStr::from("k2")],
                slot: None,
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
        ]);
        run2.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "MSET",
                &["k1", "1", "k2", "1"],
                ClientOutcome::Ok,
                Some(ok_status()),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c1",
                2,
                "MSET",
                &["k1", "2", "k2", "2"],
                ClientOutcome::Ok,
                Some(ok_status()),
                190,
                Some(210),
            ),
            ro_multi,
        ];
        let sol2 = run_solver(&run2);
        assert!(
            sol2.violations
                .iter()
                .any(|v| v.invariant == "MultiAtomic" && v.op_id == Some(3)),
            "torn read-only MULTI must emit MultiAtomic: {:?}",
            sol2.violations
        );
    }

    #[test]
    fn sabotage_drop_durable_bytes_trips_linearizable_while_everysec_drop_passes() {
        use crate::loader::DiscoveredSnapshot;
        use dst_schema::{
            AofAnchor, CrashPolicy, DurableFileEntry, SimDiskEventRecord, SimDiskOp, SimDiskPhase,
        };
        use tempfile::TempDir;

        let manifest = "file appendonly.aof.1.incr.aof seq 1 type i\n";
        let cmd_set = b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$2\r\nv1\r\n";
        let m_sz = manifest.len() as u64;
        let c_sz = cmd_set.len() as u64;

        let snap = TempDir::new().unwrap();
        let aof_dir = snap.path().join("appendonlydir");
        std::fs::create_dir_all(&aof_dir).unwrap();
        std::fs::write(aof_dir.join("appendonly.aof.manifest"), manifest).unwrap();
        // Post-crash file is empty (0 bytes) so k is lost across crash_1!
        std::fs::write(aof_dir.join("appendonly.aof.1.incr.aof"), b"").unwrap();

        let mk_disk =
            |seq, t_us, op, ino, dir_ino, path: Option<&str>, st, dur| SimDiskEventRecord {
                seq,
                node_id: "n1".into(),
                t_us,
                submit_us: t_us,
                phase: SimDiskPhase::Complete,
                op,
                inode: ino,
                dir_inode: dir_ino,
                path: path.map(str::to_owned),
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: st,
                durable_size: dur,
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: None,
            };

        // Build base 2-boot run: Boot 1 writes SET k v1 (Ok), Crash 1 loses k, Boot 2 runs GET k -> Nil.
        let build_case = |appendfsync: &str, do_fsync: bool, policy: CrashPolicy| -> LoadedRun {
            let mut run = mk_run(None);
            run.schedule.topology.nodes[0]
                .valkey_config
                .insert("appendonly".into(), vec!["yes".into()]);
            run.schedule.topology.nodes[0]
                .valkey_config
                .insert("appendfsync".into(), vec![appendfsync.to_owned()]);
            run.snapshots.insert(
                ("n1".into(), "crash_1".into()),
                DiscoveredSnapshot {
                    node_id: "n1".into(),
                    snap_id: "crash_1".into(),
                    crash_id: Some(1),
                    dir: snap.path().to_path_buf(),
                },
            );
            run.node_traces.insert(
                "n1".into(),
                vec![
                    NodeTraceRecord {
                        node_id: "n1".into(),
                        boot_id: 1,
                        seq: 1,
                        t_us: 50,
                        wall_ms: SHADOW_EPOCH_MS,
                        payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                            schema_version: Some(1),
                            mode: BootMode::Empty,
                            run_id: "r1".into(),
                            role: NodeRole::Primary,
                            aof_state: TraceAofState::On,
                            replid: "repl-1".into(),
                            repl_offset: 0,
                            replid2: "0".repeat(40),
                            second_replid_offset: -1,
                            aof_base_file: None,
                            aof_incr_files: vec!["appendonlydir/appendonly.aof.1.incr.aof".into()],
                        }),
                    },
                    NodeTraceRecord {
                        node_id: "n1".into(),
                        boot_id: 1,
                        seq: 2,
                        t_us: 100,
                        wall_ms: SHADOW_EPOCH_MS,
                        payload: NodeTracePayload::Mutate(MutateRecord {
                            conn_id: Some("c1".into()),
                            wire_seq: Some(1),
                            tx_index: 0,
                            cause: MutateCause::Client,
                            db: 0,
                            slot: 0,
                            argv: vec![
                                ByteStr::from("SET"),
                                ByteStr::from("k"),
                                ByteStr::from("v1"),
                            ],
                            aof: Some(AofAnchor {
                                file: "appendonlydir/appendonly.aof.1.incr.aof".into(),
                                end_off: c_sz,
                            }),
                            repl: None,
                            migration_job: None,
                        }),
                    },
                    NodeTraceRecord {
                        node_id: "n1".into(),
                        boot_id: 2,
                        seq: 1,
                        t_us: 400,
                        wall_ms: SHADOW_EPOCH_MS + 1,
                        payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                            schema_version: Some(1),
                            mode: BootMode::Aof,
                            run_id: "r2".into(),
                            role: NodeRole::Primary,
                            aof_state: TraceAofState::On,
                            replid: "repl-2".into(),
                            repl_offset: 0,
                            replid2: "0".repeat(40),
                            second_replid_offset: -1,
                            aof_base_file: None,
                            aof_incr_files: vec!["appendonlydir/appendonly.aof.1.incr.aof".into()],
                        }),
                    },
                ],
            );
            let mut evs = vec![
                mk_disk(
                    1,
                    10,
                    SimDiskOp::Mkdir,
                    Some(2),
                    Some(1),
                    Some("appendonlydir"),
                    None,
                    None,
                ),
                mk_disk(
                    2,
                    15,
                    SimDiskOp::Open,
                    Some(4),
                    Some(2),
                    Some("appendonlydir/appendonly.aof.1.incr.aof"),
                    Some(0),
                    Some(0),
                ),
                mk_disk(
                    3,
                    20,
                    SimDiskOp::Open,
                    Some(5),
                    Some(2),
                    Some("appendonlydir/appendonly.aof.manifest"),
                    Some(0),
                    Some(0),
                ),
                mk_disk(
                    4,
                    25,
                    SimDiskOp::Write,
                    Some(5),
                    Some(2),
                    Some("appendonlydir/appendonly.aof.manifest"),
                    Some(m_sz),
                    Some(0),
                ),
                mk_disk(
                    5,
                    30,
                    SimDiskOp::Fsync,
                    Some(5),
                    Some(2),
                    Some("appendonlydir/appendonly.aof.manifest"),
                    Some(m_sz),
                    Some(m_sz),
                ),
                mk_disk(
                    6,
                    35,
                    SimDiskOp::FsyncDir,
                    Some(2),
                    Some(1),
                    Some("appendonlydir"),
                    None,
                    None,
                ),
                mk_disk(
                    7,
                    40,
                    SimDiskOp::FsyncDir,
                    Some(1),
                    Some(1),
                    Some(""),
                    None,
                    None,
                ),
                mk_disk(
                    8,
                    105,
                    SimDiskOp::Write,
                    Some(4),
                    Some(2),
                    Some("appendonlydir/appendonly.aof.1.incr.aof"),
                    Some(c_sz),
                    Some(0),
                ),
            ];
            if do_fsync {
                evs.push(mk_disk(
                    9,
                    108,
                    SimDiskOp::Fdatasync,
                    Some(4),
                    Some(2),
                    Some("appendonlydir/appendonly.aof.1.incr.aof"),
                    Some(c_sz),
                    Some(c_sz),
                ));
            }
            evs.push(SimDiskEventRecord {
                seq: 10,
                node_id: "n1".into(),
                t_us: 300,
                submit_us: 300,
                phase: SimDiskPhase::Crash,
                op: SimDiskOp::Crash,
                inode: None,
                dir_inode: None,
                path: None,
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: None,
                durable_size: None,
                errno: 0,
                crash_id: Some(1),
                crash_policy: Some(policy),
                durable_files: Some(vec![
                    DurableFileEntry {
                        path: "appendonlydir/appendonly.aof.1.incr.aof".into(),
                        inode: 4,
                        size: 0,
                        sha256: "0".repeat(64),
                    },
                    DurableFileEntry {
                        path: "appendonlydir/appendonly.aof.manifest".into(),
                        inode: 5,
                        size: m_sz,
                        sha256: "0".repeat(64),
                    },
                ]),
            });
            run.simdisk_events = evs;
            run.client_ops = vec![
                mk_op(
                    1,
                    "c1",
                    1,
                    "SET",
                    &["k", "v1"],
                    ClientOutcome::Ok,
                    Some(ok_status()),
                    90,
                    Some(110),
                ),
                mk_op(
                    2,
                    "c2",
                    1,
                    "GET",
                    &["k"],
                    ClientOutcome::Ok,
                    Some(RespValue::Nil),
                    450,
                    Some(460),
                ),
            ];
            run
        };

        // 1. appendfsync always + SabotageDropDurableBytes MUST trip Linearizable on post-crash GET!
        let run_sab = build_case(
            "always",
            true,
            CrashPolicy::SabotageDropDurableBytes { max_bytes: 64 },
        );
        let sol_sab = run_solver(&run_sab);
        assert!(
            sol_sab
                .violations
                .iter()
                .any(|v| v.invariant == "Linearizable" && v.op_id == Some(2)),
            "SabotageDropDurableBytes dropping durable write must trip Linearizable: {:?}",
            sol_sab.violations
        );

        // 2. Stock Valkey appendfsync everysec (un-fsynced) + CrashPolicy::Drop MUST pass with 0 FPs!
        let run_everysec = build_case("everysec", false, CrashPolicy::Drop);
        let sol_everysec = run_solver(&run_everysec);
        assert!(
            sol_everysec.violations.is_empty(),
            "legitimate un-fsynced everysec drop must not false-positive: {:?}",
            sol_everysec.violations
        );
    }

    #[test]
    fn cause_internal_pfcount_corroboration_positive_and_negative_cases() {
        // 1. Valid cause=internal single-key PFCOUNT on an existing HYLL key corroborated by an
        // overlapping PFCOUNT client op MUST pass with 0 violations.
        let mut run_ok = mk_run(None);
        run_ok.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["PFADD", "hll:1", "a", "b"],
                ),
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Internal,
                    None,
                    None,
                    &["PFCOUNT", "hll:1"],
                ),
            ],
        );
        run_ok.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "PFADD",
                &["hll:1", "a", "b"],
                ClientOutcome::Ok,
                Some(RespValue::Int { val: 1 }),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c2",
                1,
                "PFCOUNT",
                &["hll:1"],
                ClientOutcome::Ok,
                Some(RespValue::Int { val: 2 }),
                190,
                Some(210),
            ),
        ];
        let sol_ok = run_solver(&run_ok);
        assert!(
            sol_ok.violations.is_empty(),
            "corroborated cause=internal PFCOUNT must pass: {:?}",
            sol_ok.violations
        );

        // 2. Phantom cause=internal PFCOUNT with NO overlapping client PFCOUNT op MUST fail.
        let mut run_phantom = run_ok.clone();
        run_phantom.client_ops.pop();
        let sol_phantom = run_solver(&run_phantom);
        assert!(
            sol_phantom.violations.iter().any(|v| v
                .message
                .contains("no overlapping PFCOUNT/script client op")),
            "phantom cause=internal PFCOUNT must fail: {:?}",
            sol_phantom.violations
        );

        // 3. cause=internal PFCOUNT on a non-HLL String key MUST fail even with a client op.
        let mut run_non_hll = mk_run(None);
        run_non_hll.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "plain:1", "not-an-hll"],
                ),
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Internal,
                    None,
                    None,
                    &["PFCOUNT", "plain:1"],
                ),
            ],
        );
        run_non_hll.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "SET",
                &["plain:1", "not-an-hll"],
                ClientOutcome::Ok,
                Some(ok_status()),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c2",
                1,
                "PFCOUNT",
                &["plain:1"],
                ClientOutcome::Unknown,
                None,
                190,
                None,
            ),
        ];
        let sol_non_hll = run_solver(&run_non_hll);
        assert!(
            sol_non_hll
                .violations
                .iter()
                .any(|v| v.message.contains("missing/non-HLL key")),
            "cause=internal PFCOUNT on non-HLL key must fail: {:?}",
            sol_non_hll.violations
        );

        // 4. Multi-key cause=internal PFCOUNT (arity 3) MUST fail.
        let mut run_multi = run_ok.clone();
        run_multi.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["PFADD", "hll:1", "a", "b"],
                ),
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Internal,
                    None,
                    None,
                    &["PFCOUNT", "hll:1", "hll:2"],
                ),
            ],
        );
        let sol_multi = run_solver(&run_multi);
        assert!(
            sol_multi
                .violations
                .iter()
                .any(|v| v.message.contains("arity 3")),
            "multi-key cause=internal PFCOUNT must fail: {:?}",
            sol_multi.violations
        );
    }
}
