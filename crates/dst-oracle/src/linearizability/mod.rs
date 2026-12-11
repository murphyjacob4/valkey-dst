// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! 3-log wire-coordinate matcher (`(node_id, conn_id, wire_seq) -> ExecutionUnit`) and
//! $O(N \log N)$ per-key interval linearizability + multi-key atomicity solver.

mod batch_verify;
mod command_matching;
mod internal_corroboration;

#[cfg(test)]
mod tests;

pub(crate) use command_matching::{
    getex_allows_rec_cmd, hgetex_allows_rec_cmd, hsetex_allows_rec_cmd,
    is_definitely_noop_write_reply, set_allows_del,
};

use batch_verify::{
    is_operational_inline_error, verify_aborted_dynamic_eval_with_eu,
    verify_aborted_dynamic_eval_without_eu, verify_mutating_batch_reply, BatchFaultCtx, BatchKind,
};
use command_matching::{
    is_control_or_admin_cmd, is_createconsumer_only_eu, is_potentially_noop_write_reply,
};
use internal_corroboration::check_internal_sub_op_corroboration;

use crate::clock::ClockModel;
use crate::durability::{is_aof_wait_rewrite_eu, ExecutionUnit, NodeTimeline};
use crate::kv_model::command_meta::cmd_to_upper;
use crate::kv_model::script::{
    check_function_write_reply, check_mutating_script_reply, check_script_cmd_reply,
    identify_catalog_script, is_dynamic_script, is_mutating_function_subcmd, parse_dynamic_script,
    CatalogScript, DynamicSubCmd,
};
use crate::kv_model::stream::{
    check_xread_blocking_dollar_reply, extract_xread_keys, parse_xread, xread_is_blocking_dollar,
    xread_reply_entries_present,
};
use crate::kv_model::{
    apply_propagated_argv, check_read_reply, check_semantic_error, check_write_reply,
    extract_op_keys, is_plausibly_expired, is_pure_read_cmd, is_script_cmd,
    is_valid_noop_write_reply, parse_copy_dst, parse_valkey_i64, CustomCommandModel,
    CustomOpBehavior, DbId, ExecutionUnitId, KeyAccess, KvEntry, KvState, ReplyMatch,
};
use crate::loader::LoadedRun;
use dst_schema::{ByteStr, ClientHistoryRecord, ClientOutcome, MutateCause, RespValue};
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
            return parse_copy_dst(sub.db, &sub.argv[1..])
                .is_some_and(|(dst_db, dst)| dst_db == key_id.0 && dst == key_id.1);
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
    // Valkey #4961: a blocking `XREADGROUP BLOCK ... STREAMS <key> >` on a brand-new consumer
    // propagates `XGROUP CREATECONSUMER` immediately before blocking (EU #1), may re-probe and
    // create the consumer again after `SWAPDB` wakes blocked stream clients on the swapped DB,
    // and if later unblocked by `XADD`, re-executes at the same `wire_seq` and propagates
    // `XCLAIM`/`SETID` (final EU). Allow `CREATECONSUMER`-only preamble EU(s) before the final
    // EU on the same `(node_id, conn_id, wire_seq)`; Phase A verifies that every such EU belongs
    // to an `XREADGROUP` op and checks time bounds on all of them.
    let mut trace_by_wire: BTreeMap<(String, String, u64), (usize, ExecutionUnitId)> =
        BTreeMap::new();
    let mut preamble_by_wire: BTreeMap<(String, String, u64), Vec<(usize, ExecutionUnitId)>> =
        BTreeMap::new();
    for (node_id, timeline) in nodes {
        for (u_idx, eu) in timeline.units.iter().enumerate() {
            if let (Some(cid), Some(wseq)) = (&eu.conn_id, eu.wire_seq) {
                let key = (node_id.clone(), cid.clone(), wseq);
                if let Some((prev_u_idx, existing_id)) = trace_by_wire.get(&key).cloned() {
                    if is_createconsumer_only_eu(&timeline.units[prev_u_idx]) {
                        preamble_by_wire
                            .entry(key.clone())
                            .or_default()
                            .push((prev_u_idx, existing_id));
                        trace_by_wire.insert(key, (u_idx, eu.id.clone()));
                        continue;
                    }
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
                } else {
                    trace_by_wire.insert(key, (u_idx, eu.id.clone()));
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
        let fault_ctx = BatchFaultCtx::for_node(run, node_id, timeline);

        for &op in ops {
            let wire_match = op.wire_seq.and_then(|wseq| {
                trace_by_wire
                    .get(&(op.target_node.clone(), op.conn_id.clone(), wseq))
                    .cloned()
            });
            let preamble_match = op.wire_seq.and_then(|wseq| {
                preamble_by_wire
                    .get(&(op.target_node.clone(), op.conn_id.clone(), wseq))
                    .cloned()
            });

            if op.outcome == ClientOutcome::Failed {
                if let Some(preambles) = preamble_match {
                    for (_, pre_eu_id) in preambles {
                        matched_units.insert(pre_eu_id);
                    }
                }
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
                if let Some(preambles) = preamble_match {
                    if cmd_upper == "XREADGROUP" {
                        for (pre_u_idx, pre_eu_id) in preambles {
                            matched_units.insert(pre_eu_id);
                            let pre_eu = &timeline.units[pre_u_idx];
                            if pre_eu.t_us < op.invoke_us {
                                sol.violations.push(LinearizabilityViolation {
                                    invariant: "Linearizable",
                                    node_id: Some(node_id.clone()),
                                    op_id: Some(op.op_id),
                                    eu_id: Some(pre_eu.id.clone()),
                                    message: format!(
                                        "unknown op_id={} preamble EU executed at t_us={} before invoke_us={}",
                                        op.op_id, pre_eu.t_us, op.invoke_us
                                    ),
                                    evidence: serde_json::json!({
                                        "invoke_us": op.invoke_us,
                                        "eu_t_us": pre_eu.t_us,
                                    }),
                                });
                            }
                            if let Some(comp_us) = op.complete_us {
                                if pre_eu.t_us > comp_us {
                                    sol.violations.push(LinearizabilityViolation {
                                        invariant: "Linearizable",
                                        node_id: Some(node_id.clone()),
                                        op_id: Some(op.op_id),
                                        eu_id: Some(pre_eu.id.clone()),
                                        message: format!(
                                            "unknown op_id={} preamble EU executed at t_us={} after complete_us={}",
                                            op.op_id, pre_eu.t_us, comp_us
                                        ),
                                        evidence: serde_json::json!({
                                            "complete_us": comp_us,
                                            "eu_t_us": pre_eu.t_us,
                                        }),
                                    });
                                }
                            }
                        }
                    } else if let Some((_, ref eu_id)) = wire_match {
                        let first_pre = preambles.first().map(|(_, id)| id);
                        sol.violations.push(LinearizabilityViolation {
                            invariant: "Linearizable",
                            node_id: Some(node_id.clone()),
                            op_id: Some(op.op_id),
                            eu_id: Some(eu_id.clone()),
                            message: format!(
                                "duplicate node_trace wire coordinates ({node_id}, {}, {:?}) on non-XREADGROUP op ({cmd_upper})",
                                op.conn_id, op.wire_seq
                            ),
                            evidence: serde_json::json!({
                                "conn_id": op.conn_id,
                                "wire_seq": op.wire_seq,
                                "first_eu": first_pre,
                                "second_eu": eu_id,
                            }),
                        });
                    }
                }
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
                            eu_id: Some(eu_id.clone()),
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
                    if let Some(comp_us) = op.complete_us {
                        if eu.t_us > comp_us {
                            sol.violations.push(LinearizabilityViolation {
                                invariant: "Linearizable",
                                node_id: Some(node_id.clone()),
                                op_id: Some(op.op_id),
                                eu_id: Some(eu_id.clone()),
                                message: format!(
                                    "unknown op_id={} executed at t_us={} after complete_us={}",
                                    op.op_id, eu.t_us, comp_us
                                ),
                                evidence: serde_json::json!({
                                    "complete_us": comp_us,
                                    "eu_t_us": eu.t_us,
                                }),
                            });
                        }
                    }
                    if let (Some(plan), Some(RespValue::Error { code, val })) =
                        (parse_dynamic_script(&cmd_upper, &op.args), &op.reply)
                    {
                        let comp_us = op.complete_us.unwrap_or(eu.t_us);
                        let wall_range =
                            clock.wall_clock_range_ms(node_id, op.invoke_us, comp_us.max(eu.t_us));
                        verify_aborted_dynamic_eval_with_eu(
                            op,
                            &plan,
                            code,
                            val,
                            eu,
                            timeline,
                            wall_range,
                            fault_ctx,
                            custom_models,
                            &mut sol.violations,
                        );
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
                } else if let (Some(plan), Some(comp_us), Some(RespValue::Error { code, val })) = (
                    parse_dynamic_script(&cmd_upper, &op.args),
                    op.complete_us,
                    &op.reply,
                ) {
                    let wall_range = clock.wall_clock_range_ms(node_id, op.invoke_us, comp_us);
                    verify_aborted_dynamic_eval_without_eu(
                        node_id,
                        op,
                        &plan,
                        code,
                        val,
                        comp_us,
                        timeline,
                        wall_range,
                        fault_ctx,
                        &mut sol.violations,
                    );
                }
                continue;
            }

            // ClientOutcome::Ok.
            let comp_us = op.complete_us.unwrap_or(op.invoke_us);
            let cmd_upper = cmd_to_upper(op.cmd.as_bytes()).unwrap_or_default();
            if let Some(preambles) = preamble_match {
                if cmd_upper == "XREADGROUP" {
                    for (pre_u_idx, pre_eu_id) in preambles {
                        matched_units.insert(pre_eu_id);
                        check_time_bounds(
                            op,
                            &timeline.units[pre_u_idx],
                            comp_us,
                            node_id,
                            &mut sol.violations,
                        );
                    }
                } else if let Some((_, ref eu_id)) = wire_match {
                    let first_pre = preambles.first().map(|(_, id)| id);
                    sol.violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(node_id.clone()),
                        op_id: Some(op.op_id),
                        eu_id: Some(eu_id.clone()),
                        message: format!(
                            "duplicate node_trace wire coordinates ({node_id}, {}, {:?}) on non-XREADGROUP op ({cmd_upper})",
                            op.conn_id, op.wire_seq
                        ),
                        evidence: serde_json::json!({
                            "conn_id": op.conn_id,
                            "wire_seq": op.wire_seq,
                            "first_eu": first_pre,
                            "second_eu": eu_id,
                        }),
                    });
                }
            }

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
                            if matches!(cmd_upper.as_str(), "EVAL_RO" | "EVALSHA_RO" | "FCALL_RO") {
                                sol.violations.push(LinearizabilityViolation {
                                    invariant: "Linearizable",
                                    node_id: Some(node_id.clone()),
                                    op_id: Some(op.op_id),
                                    eu_id: Some(eu_id.clone()),
                                    message: format!(
                                        "{cmd_upper} op_id={}: read-only script command unexpectedly emitted client mutation EU",
                                        op.op_id
                                    ),
                                    evidence: serde_json::json!({
                                        "cmd": cmd_upper,
                                        "args": op.args,
                                        "reply": reply,
                                    }),
                                });
                                Vec::new()
                            } else if let Some(plan) = parse_dynamic_script(&cmd_upper, &op.args) {
                                verify_mutating_batch_reply(
                                    BatchKind::DynamicEval(plan.mode),
                                    op,
                                    &plan.commands,
                                    reply,
                                    eu,
                                    timeline,
                                    wall_range,
                                    fault_ctx,
                                    custom_models,
                                    &mut sol.violations,
                                )
                            } else {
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
                            }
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
                            || is_dynamic_script(&cmd_upper, &op.args)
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
                            let cmds: Vec<DynamicSubCmd> = subs
                                .iter()
                                .map(|s| DynamicSubCmd {
                                    cmd: s.cmd.clone(),
                                    args: s.args.clone(),
                                })
                                .collect();
                            verify_mutating_batch_reply(
                                BatchKind::Multi,
                                op,
                                &cmds,
                                reply,
                                eu,
                                timeline,
                                wall_range,
                                fault_ctx,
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
                        let blocked_xreadgroup_post_create_err = cmd_upper == "XREADGROUP"
                            && is_createconsumer_only_eu(eu)
                            && parse_xread("XREADGROUP", &op.args)
                                .is_ok_and(|p| p.block_ms.is_some())
                            && matches!(
                                reply,
                                RespValue::Error { code, .. }
                                    if code.eq_ignore_ascii_case("UNBLOCKED")
                                        || (code.eq_ignore_ascii_case("NOGROUP")
                                            && timeline
                                                .units
                                                .iter()
                                                .filter(|u| {
                                                    u.id.boot_id == eu.id.boot_id
                                                        && u.timeline_idx >= eu.timeline_idx
                                                        && u.t_us <= comp_us
                                                })
                                                .any(|u| {
                                                    check_semantic_error(
                                                        &timeline.states[u.timeline_idx],
                                                        op.db,
                                                        &cmd_upper,
                                                        &op.args,
                                                        code,
                                                        wall_range,
                                                    )
                                                    .is_match()
                                                }))
                            );
                        if !blocked_xreadgroup_post_create_err {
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
        let fault_ctx = BatchFaultCtx::for_node(run, node_id, timeline);
        solve_node_phase_b(
            node_id, timeline, &vindex, clock, fault_ctx, &pinned, &unpinned, &mut sol,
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

#[allow(clippy::too_many_arguments)]
fn solve_node_phase_b(
    node_id: &str,
    timeline: &NodeTimeline,
    vindex: &VersionIndex,
    clock: &ClockModel,
    fault_ctx: BatchFaultCtx,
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
            fault_ctx,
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
        if cmd0.eq_ignore_ascii_case("XREADGROUP") {
            // Valkey rewrites `XREADGROUP GROUP <group> <consumer> ... STREAMS <key>... <id>...`
            // into propagated `XCLAIM <key> <group> ...` and/or `XGROUP SETID|CREATECONSUMER
            // <key> <group> ...` records in AOF/replication traces (`src/t_stream.c`).
            let group = declared
                .windows(2)
                .find(|w| w[0].eq_ignore_ascii_case("GROUP"))
                .map(|w| w[1].as_str());
            let streams_idx = declared
                .iter()
                .position(|a| a.eq_ignore_ascii_case("STREAMS"));
            if let (Some(group), Some(s_idx)) = (group, streams_idx) {
                let tail = &declared[s_idx + 1..];
                if tail.len() >= 2 && tail.len().is_multiple_of(2) {
                    let keys = &tail[..tail.len() / 2];
                    return !eu.records.is_empty()
                        && eu.records.iter().all(|sub| {
                            let c = sub.argv.first().and_then(ByteStr::as_str);
                            match c {
                                Some(s) if s.eq_ignore_ascii_case("XCLAIM") => {
                                    let k = sub.argv.get(1).and_then(ByteStr::as_str);
                                    let g = sub.argv.get(2).and_then(ByteStr::as_str);
                                    k.is_some_and(|k| keys.iter().any(|dk| dk == k))
                                        && g == Some(group)
                                }
                                Some(s) if s.eq_ignore_ascii_case("XGROUP") => {
                                    let subcmd = sub.argv.get(1).and_then(ByteStr::as_str);
                                    let k = sub.argv.get(2).and_then(ByteStr::as_str);
                                    let g = sub.argv.get(3).and_then(ByteStr::as_str);
                                    subcmd.is_some_and(|sc| {
                                        sc.eq_ignore_ascii_case("SETID")
                                            || sc.eq_ignore_ascii_case("CREATECONSUMER")
                                    }) && k.is_some_and(|k| keys.iter().any(|dk| dk == k))
                                        && g == Some(group)
                                }
                                _ => false,
                            }
                        });
                }
            }
        }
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
    fault_ctx: BatchFaultCtx,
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
        let cmds: Vec<DynamicSubCmd> = subs
            .iter()
            .map(|s| DynamicSubCmd {
                cmd: s.cmd.clone(),
                args: s.args.clone(),
            })
            .collect();
        return compute_unpinned_batch_intervals(
            BatchKind::Multi,
            node_id,
            op,
            &cmds,
            reply,
            timeline,
            vindex,
            wall_range,
            write_window,
            fault_ctx,
            violations,
        );
    }

    // Read-only / all-noop dynamic `--dst_dyn:{pcall|call|ro}` Lua script.
    if is_script_cmd(&cmd_upper) {
        if let Some(plan) = parse_dynamic_script(&cmd_upper, &op.args) {
            return compute_unpinned_batch_intervals(
                BatchKind::DynamicEval(plan.mode),
                node_id,
                op,
                &plan.commands,
                reply,
                timeline,
                vindex,
                wall_range,
                write_window,
                fault_ctx,
                violations,
            );
        }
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
fn compute_unpinned_batch_intervals(
    kind: BatchKind,
    node_id: &str,
    op: &ClientHistoryRecord,
    subs: &[DynamicSubCmd],
    reply: &RespValue,
    timeline: &NodeTimeline,
    vindex: &VersionIndex,
    wall_range: (i64, i64),
    write_window: (usize, usize),
    fault_ctx: BatchFaultCtx,
    violations: &mut Vec<LinearizabilityViolation>,
) -> Option<UnpinnedIntervals> {
    let label = kind.label();
    let RespValue::Array { elements } = reply else {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(node_id.to_owned()),
            op_id: Some(op.op_id),
            eu_id: None,
            message: format!(
                "{label} op_id={} expected Array reply, got {reply:?}",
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
                "{label} op_id={} reply length {} != sub_ops length {}",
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

    for (sub_idx, (sub, sub_reply)) in subs.iter().zip(elements.iter()).enumerate() {
        let sub_cmd = cmd_to_upper(sub.cmd.as_bytes()).unwrap_or_default();

        if let RespValue::Error { code, val } = sub_reply {
            if !kind.allows_inline_errors() {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(op.op_id),
                    eu_id: None,
                    message: format!(
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) returned inline error {sub_reply:?} in call mode",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_reply": sub_reply,
                    }),
                });
                return None;
            }
            if is_operational_inline_error(code, &val.to_lossy_string(), fault_ctx, kind.is_eval())
            {
                continue;
            }
        }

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

        if matches!(sub_cmd.as_str(), "PING" | "ECHO") {
            if let ReplyMatch::Mismatch(msg) = check_read_reply(
                &timeline.states[0],
                cur_db,
                sub.cmd.as_bytes(),
                &sub.args,
                sub_reply,
                wall_range,
            ) {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(op.op_id),
                    eu_id: None,
                    message: format!(
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) reply mismatch: {msg}",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_reply": sub_reply,
                    }),
                });
                return None;
            }
            continue;
        }

        if matches!(sub_cmd.as_str(), "PUBLISH" | "SPUBLISH") {
            if matches!(sub_reply, RespValue::Error { .. }) {
                continue;
            }
            if sub_reply.as_int().is_none_or(|n| n < 0) {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(op.op_id),
                    eu_id: None,
                    message: format!(
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) expected non-negative Int reply, got {sub_reply:?}",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_reply": sub_reply,
                    }),
                });
                return None;
            }
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(node_id.to_owned()),
                op_id: Some(op.op_id),
                eu_id: None,
                message: format!(
                    "acked {label} op_id={} (sub-op {sub_cmd}) missing from node_trace",
                    op.op_id
                ),
                evidence: serde_json::json!({
                    "sub_idx": sub_idx,
                    "sub_cmd": sub_cmd,
                    "sub_reply": sub_reply,
                }),
            });
            return None;
        }

        if is_control_or_admin_cmd(&sub_cmd) || is_script_cmd(&sub_cmd) {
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
                    "acked mutating {label} op_id={} (sub-op {sub_cmd}) missing from node_trace",
                    op.op_id
                ),
                evidence: serde_json::json!({
                    "sub_idx": sub_idx,
                    "sub_cmd": sub_cmd,
                    "sub_reply": sub_reply,
                }),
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
                    "read-only {label} op_id={} sub-op[{sub_idx}] ({sub_cmd}) reply never matched any state",
                    op.op_id
                ),
                evidence: serde_json::json!({
                    "sub_idx": sub_idx,
                    "sub_cmd": sub_cmd,
                    "sub_reply": sub_reply,
                }),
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
                "torn read-only {label} op_id={}: each sub-op matched individually, but no single atomic state satisfies all sub-ops",
                op.op_id
            ),
            evidence: serde_json::json!({ "op_id": op.op_id, "kind": label }),
        });
        return None;
    }
    Some((iv, observed_keys))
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
