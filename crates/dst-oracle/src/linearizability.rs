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
    identify_catalog_script, is_dynamic_script, is_mutating_function_subcmd, parse_dynamic_script,
    parse_lua_error_sub_idx, CatalogScript, DynamicScriptMode, DynamicScriptPlan, DynamicSubCmd,
};
use crate::kv_model::sort::sort_is_pure_read;
use crate::kv_model::stream::{
    check_xread_blocking_dollar_reply, extract_xread_keys, extract_xread_reply_streams,
    parse_xread, xread_is_blocking_dollar, xread_reply_entries_present,
};
use crate::kv_model::{
    apply_propagated_argv, check_read_reply, check_semantic_error, check_write_reply,
    extract_op_keys, is_plausibly_expired, is_valid_noop_write_reply, parse_valkey_i64,
    CustomCommandModel, CustomOpBehavior, DbId, ExecutionUnitId, KeyAccess, KvEntry, KvState,
    KvValue, ReplyMatch,
};
use crate::loader::LoadedRun;
use dst_schema::{
    ByteStr, ClientHistoryRecord, ClientOutcome, MutateCause, RespValue, TopologyMode,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BatchKind {
    Multi,
    DynamicEval(DynamicScriptMode),
}

impl BatchKind {
    fn label(self) -> &'static str {
        match self {
            Self::Multi => "MULTI",
            Self::DynamicEval(DynamicScriptMode::Pcall) => "EVAL(--dst_dyn:pcall)",
            Self::DynamicEval(DynamicScriptMode::Call) => "EVAL(--dst_dyn:call)",
            Self::DynamicEval(DynamicScriptMode::Ro) => "EVAL_RO(--dst_dyn:ro)",
        }
    }

    fn allows_inline_errors(self) -> bool {
        !matches!(self, Self::DynamicEval(DynamicScriptMode::Call))
    }

    fn is_eval(self) -> bool {
        matches!(self, Self::DynamicEval(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BatchFaultCtx {
    is_cluster: bool,
    maxmemory: u64,
    has_min_replicas: bool,
    has_disk_errors: bool,
}

impl BatchFaultCtx {
    fn for_node(run: &LoadedRun, node_id: &str, timeline: &NodeTimeline) -> Self {
        let is_cluster = run.schedule.topology.mode == TopologyMode::Cluster;
        let has_min_replicas = run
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
            })
            || run.schedule.atoms.iter().any(|atom| {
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
            });
        let has_disk_errors = !timeline.disk_errors.is_empty();
        Self {
            is_cluster,
            maxmemory: timeline.maxmemory,
            has_min_replicas,
            has_disk_errors,
        }
    }
}

fn is_operational_inline_error(
    code: &str,
    msg: &str,
    fault_ctx: BatchFaultCtx,
    is_eval: bool,
) -> bool {
    if code.eq_ignore_ascii_case("NOPERM")
        || code.eq_ignore_ascii_case("READONLY")
        || code.eq_ignore_ascii_case("CROSSSLOT")
        || code.eq_ignore_ascii_case("CLUSTERDOWN")
        || code.eq_ignore_ascii_case("MOVED")
        || code.eq_ignore_ascii_case("ASK")
        || code.eq_ignore_ascii_case("TRYAGAIN")
        || code.eq_ignore_ascii_case("LOADING")
        || code.eq_ignore_ascii_case("BUSY")
        || code.eq_ignore_ascii_case("MASTERDOWN")
        || code.eq_ignore_ascii_case("NOSCRIPT")
    {
        return true;
    }
    if code.eq_ignore_ascii_case("NOREPLICAS") && fault_ctx.has_min_replicas {
        return true;
    }
    if code.eq_ignore_ascii_case("OOM") && fault_ctx.maxmemory > 0 {
        return true;
    }
    if code.eq_ignore_ascii_case("MISCONF") && fault_ctx.has_disk_errors {
        return true;
    }
    is_eval
        && code.eq_ignore_ascii_case("ERR")
        && (msg.contains("not allowed from")
            || msg.contains("Write commands are not allowed")
            || msg.contains("Script attempted")
            || msg.contains("unknown command")
            || msg.contains("Unknown command"))
}

#[allow(clippy::too_many_arguments)]
fn is_valid_script_abort_error(
    state: &KvState,
    db: DbId,
    sub_cmd: &str,
    sub_args: &[ByteStr],
    code: &str,
    msg: &str,
    wall_range: (i64, i64),
    fault_ctx: BatchFaultCtx,
) -> bool {
    if is_operational_inline_error(code, msg, fault_ctx, true) {
        return true;
    }
    match sub_cmd {
        "PUBLISH" | "SPUBLISH" => {
            sub_args.len() != 2 || (fault_ctx.is_cluster && msg.contains("too large"))
        }
        "PING" => sub_args.len() > 1,
        "ECHO" => sub_args.len() != 1,
        _ => check_semantic_error(state, db, sub_cmd, sub_args, code, wall_range).is_match(),
    }
}

fn is_unconditional_writer(cmd_upper: &str, args: &[ByteStr], is_cluster: bool) -> bool {
    match cmd_upper {
        "SET" => {
            let has_cond_or_abs_ttl = args.get(2..).is_some_and(|rest| {
                rest.iter().any(|a| {
                    a.as_str().is_some_and(|s| {
                        s.eq_ignore_ascii_case("NX")
                            || s.eq_ignore_ascii_case("XX")
                            || s.eq_ignore_ascii_case("EXAT")
                            || s.eq_ignore_ascii_case("PXAT")
                    })
                })
            });
            !has_cond_or_abs_ttl
        }
        "SETEX" | "PSETEX" | "MSET" | "GETSET" | "INCR" | "DECR" | "INCRBY" | "DECRBY"
        | "INCRBYFLOAT" | "LPUSH" | "RPUSH" | "HINCRBY" | "HINCRBYFLOAT" => true,
        "XADD" => !args.get(1..).is_some_and(|rest| {
            rest.iter()
                .any(|a| a.as_bytes().eq_ignore_ascii_case(b"NOMKSTREAM"))
        }),
        "PUBLISH" | "SPUBLISH" => !is_cluster,
        _ => false,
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
            if !fault_ctx.is_cluster {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(op.op_id),
                    eu_id: None,
                    message: format!(
                        "acked {label} op_id={} (sub-op {sub_cmd}) missing from non-cluster node_trace",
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

fn record_mutated_keys(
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

fn internal_rec_touches_sub(
    rec: &crate::durability::MutateSubOp,
    cur_db: DbId,
    sub_cmd: &str,
    sub_args: &[ByteStr],
) -> bool {
    // `DBSIZE` never triggers lazy expiration (`src/db.c`).
    if sub_cmd == "DBSIZE" {
        return false;
    }
    let rec_cmd = rec
        .argv
        .first()
        .and_then(|a| cmd_to_upper(a.as_bytes()))
        .unwrap_or_default();
    // `HLEN` may lazily expire the hash key (`DEL`/`UNLINK`) via `lookupKeyRead`,
    // but does not lazily reclaim individual hash fields (`HDEL`).
    if sub_cmd == "HLEN" && rec_cmd == "HDEL" {
        return false;
    }
    let Some(rec_key) = rec.argv.get(1).map(ByteStr::as_bytes) else {
        return false;
    };
    if sub_cmd == "MOVE" {
        let dst_db = sub_args
            .get(1)
            .and_then(|a| parse_valkey_i64(a.as_bytes()))
            .and_then(|v| u32::try_from(v).ok());
        return sub_args.first().map(ByteStr::as_bytes) == Some(rec_key)
            && (rec.db == cur_db || dst_db == Some(rec.db));
    }
    if sub_cmd == "COPY" {
        let dst_db = sub_args
            .windows(2)
            .find_map(|w| {
                w[0].as_str()
                    .filter(|s| s.eq_ignore_ascii_case("DB"))
                    .and_then(|_| parse_valkey_i64(w[1].as_bytes()))
                    .and_then(|v| u32::try_from(v).ok())
            })
            .unwrap_or(cur_db);
        let src_hit = rec.db == cur_db && sub_args.first().map(ByteStr::as_bytes) == Some(rec_key);
        let dst_hit = rec.db == dst_db && sub_args.get(1).map(ByteStr::as_bytes) == Some(rec_key);
        return src_hit || dst_hit;
    }
    match extract_op_keys(sub_cmd.as_bytes(), sub_args) {
        KeyAccess::ReadKeys(ks) | KeyAccess::WriteKeys(ks) => {
            rec.db == cur_db && ks.iter().any(|k| k.as_slice() == rec_key)
        }
        KeyAccess::AllKeysInDb => rec.db == cur_db,
        KeyAccess::AllDbs => true,
        KeyAccess::Keyless => false,
    }
}

fn is_createconsumer_only_eu(eu: &ExecutionUnit) -> bool {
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

fn record_is_xgroup_createconsumer(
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

/// Extracts member names from `GEOADD key [NX|XX] [CH] lon lat member [...]`.
pub(crate) fn extract_geoadd_members(args: &[ByteStr]) -> BTreeSet<&[u8]> {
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
    for chunk in args[i..].chunks(3) {
        if chunk.len() == 3 {
            members.insert(chunk[2].as_bytes());
        }
    }
    members
}

/// Extracts member names from `ZADD key [NX|XX] [GT|LT] [CH] [INCR] score member [...]`.
pub(crate) fn extract_zadd_members(args: &[ByteStr]) -> BTreeSet<&[u8]> {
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
    for chunk in args[i..].chunks(2) {
        if chunk.len() == 2 {
            members.insert(chunk[1].as_bytes());
        }
    }
    members
}

/// Extracts target hash field names from Hash / Hash-field-expiration command arguments (`args[0]` is key).
pub(crate) fn extract_hash_fields<'a>(cmd_upper: &str, args: &'a [ByteStr]) -> BTreeSet<&'a [u8]> {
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
            if let Some(pos) =
                args.iter().enumerate().skip(1).find_map(|(idx, a)| {
                    a.as_bytes().eq_ignore_ascii_case(b"FIELDS").then_some(idx)
                })
            {
                for pair in args.get(pos + 2..).unwrap_or(&[]).chunks(2) {
                    if !pair.is_empty() {
                        fields.insert(pair[0].as_bytes());
                    }
                }
            }
        }
        "HGETEX" | "HGETDEL" | "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" | "HPERSIST" => {
            if let Some(pos) =
                args.iter().enumerate().skip(1).find_map(|(idx, a)| {
                    a.as_bytes().eq_ignore_ascii_case(b"FIELDS").then_some(idx)
                })
            {
                for f in args.get(pos + 2..).unwrap_or(&[]) {
                    fields.insert(f.as_bytes());
                }
            }
        }
        _ => {}
    }
    fields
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

/// Returns the slice immediately following the `FIELDS` keyword (`[numfields, f1, v1, ...]`)
/// in `HSETEX` args (`args[0]` is key).
fn hsetex_fields_tail(args: &[ByteStr]) -> Option<&[ByteStr]> {
    let idx = args
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, a)| a.as_bytes().eq_ignore_ascii_case(b"FIELDS"))
        .map(|(i, _)| i)?;
    args.get(idx + 1..)
}

/// Extracts the effective absolute millisecond expiry from `HSETEX` pre-`FIELDS` options
/// (`EXAT <sec>` -> `sec * 1000`, `PXAT <ms>` -> `ms`), taking the last expiry option if repeated.
fn hsetex_abs_expire_ms(args: &[ByteStr]) -> Option<i64> {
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
fn consume_xreadgroup_records(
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

fn xclaim_requested_ids(sub_args: &[ByteStr]) -> BTreeSet<&[u8]> {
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
fn consume_xclaim_records(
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
fn consume_xautoclaim_records(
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
fn consume_spop_extra_records(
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

#[allow(clippy::too_many_arguments)]
fn verify_mutating_batch_reply(
    kind: BatchKind,
    op: &ClientHistoryRecord,
    subs: &[DynamicSubCmd],
    reply: &RespValue,
    eu: &ExecutionUnit,
    timeline: &NodeTimeline,
    wall_range: (i64, i64),
    fault_ctx: BatchFaultCtx,
    custom_models: &[&dyn CustomCommandModel],
    violations: &mut Vec<LinearizabilityViolation>,
) -> Vec<(DbId, Vec<u8>)> {
    let label = kind.label();
    let RespValue::Array { elements } = reply else {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(op.target_node.clone()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "executed {label} op_id={} expected Array reply, got {reply:?}",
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
                "executed {label} op_id={} reply len {} != sub_ops len {}",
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
    let mut had_opaque_sub_cmd = false;

    for (sub_idx, (sub, sub_reply)) in subs.iter().zip(elements.iter()).enumerate() {
        let sub_cmd = cmd_to_upper(sub.cmd.as_bytes()).unwrap_or_default();

        if let RespValue::Error { code, val } = sub_reply {
            if !kind.allows_inline_errors() {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu.id.clone()),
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
                continue;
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
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) reply mismatch: {msg}",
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

        if matches!(sub_cmd.as_str(), "PUBLISH" | "SPUBLISH") {
            if matches!(sub_reply, RespValue::Error { .. }) {
                continue;
            }
            if sub_reply.as_int().is_none_or(|n| n < 0) {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu.id.clone()),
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
                continue;
            }
            if !fault_ctx.is_cluster {
                while trace_pos < eu.records.len()
                    && eu.records[trace_pos].cause == MutateCause::Internal
                {
                    let rec = &eu.records[trace_pos];
                    let _ = apply_propagated_argv(
                        &mut cur_state,
                        rec.db,
                        &rec.argv,
                        eu.wall_ms,
                        custom_models,
                    );
                    trace_pos += 1;
                }
                if trace_pos < eu.records.len()
                    && sub_matches_trace_record(cur_db, &sub_cmd, &sub.args, &eu.records[trace_pos])
                {
                    trace_pos += 1;
                } else {
                    violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(op.target_node.clone()),
                        op_id: Some(op.op_id),
                        eu_id: Some(eu.id.clone()),
                        message: format!(
                            "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) missing propagated trace record on non-cluster node",
                            op.op_id
                        ),
                        evidence: serde_json::json!({
                            "sub_idx": sub_idx,
                            "sub_cmd": sub_cmd,
                            "sub_args": sub.args,
                            "trace_pos": trace_pos,
                        }),
                    });
                }
            }
            continue;
        }

        if is_script_cmd(&sub_cmd) {
            had_opaque_sub_cmd = true;
            continue;
        }
        if is_control_or_admin_cmd(&sub_cmd) {
            continue;
        }

        // Consume any leading `cause=internal` lazy-expire records that specifically touch this
        // sub-command's key(s) so read and no-op checks see exact post-expiry state without
        // prematurely expiring keys for `DBSIZE`/`HLEN` or unrelated later sub-commands.
        while trace_pos < eu.records.len()
            && eu.records[trace_pos].cause == MutateCause::Internal
            && internal_rec_touches_sub(&eu.records[trace_pos], cur_db, &sub_cmd, &sub.args)
        {
            let rec = &eu.records[trace_pos];
            let _ =
                apply_propagated_argv(&mut cur_state, rec.db, &rec.argv, eu.wall_ms, custom_models);
            trace_pos += 1;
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
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) read reply mismatch: {msg}",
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

        // Semantic error inside MULTI/pcall never propagates a mutation.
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
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) error reply {sub_reply:?} invalid for state",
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

        // Guaranteed no-op write replies NEVER propagate a trace record; validate them directly
        // against `cur_state` without touching `trace_pos` so they cannot steal a later sub-op's
        // record on the same key.
        if is_definitely_noop_write_reply(&sub_cmd, &sub.args, sub_reply) {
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
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) no-op reply {sub_reply:?} invalid for state",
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

        // Peek past any remaining `cause=internal` records (e.g. `maxmemory` evictions or
        // `HSETEX KEEPTTL` expired-field `HDEL`s preceding a mutating sub-op).
        let mut next_non_internal = trace_pos;
        while next_non_internal < eu.records.len()
            && eu.records[next_non_internal].cause == MutateCause::Internal
        {
            next_non_internal += 1;
        }

        let has_matching_trace = next_non_internal < eu.records.len()
            && sub_matches_trace_record(
                cur_db,
                &sub_cmd,
                &sub.args,
                &eu.records[next_non_internal],
            )
            && !(sub_cmd == "XAUTOCLAIM"
                && xautoclaim_reply_is_empty(sub_reply)
                && !sub
                    .args
                    .first()
                    .zip(sub.args.get(1))
                    .zip(sub.args.get(2))
                    .is_some_and(|((k, g), c)| {
                        record_is_xgroup_createconsumer(
                            &eu.records[next_non_internal],
                            cur_db,
                            k.as_bytes(),
                            g.as_bytes(),
                            c.as_bytes(),
                        )
                    }));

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

        // Commit any leading `cause=internal` records that ran immediately before this write
        // (such as `maxmemory` evictions or `HSETEX KEEPTTL` expired-field `HDEL`s).
        while trace_pos < next_non_internal {
            let rec = &eu.records[trace_pos];
            record_mutated_keys(
                rec,
                &mut mutated_keys,
                &mut mutated_dbs,
                &mut mutated_all_dbs,
            );
            let _ =
                apply_propagated_argv(&mut cur_state, rec.db, &rec.argv, eu.wall_ms, custom_models);
            trace_pos += 1;
        }

        if trace_pos >= eu.records.len() {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(op.target_node.clone()),
                op_id: Some(op.op_id),
                eu_id: Some(eu.id.clone()),
                message: format!(
                    "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) mutated reply {sub_reply:?} has no remaining trace record",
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
        if sub_cmd == "XREADGROUP" {
            let consumed = consume_xreadgroup_records(
                cur_db,
                &sub.args,
                sub_reply,
                &eu.records,
                &mut trace_pos,
                &mut cur_state,
                eu.wall_ms,
                custom_models,
                &mut mutated_keys,
                &mut mutated_dbs,
                &mut mutated_all_dbs,
            );
            if consumed == 0 {
                // Fallback: consume single matching record if reply shape was unexpected.
                let rec = &eu.records[trace_pos];
                record_mutated_keys(
                    rec,
                    &mut mutated_keys,
                    &mut mutated_dbs,
                    &mut mutated_all_dbs,
                );
                let _ = apply_propagated_argv(
                    &mut cur_state,
                    rec.db,
                    &rec.argv,
                    eu.wall_ms,
                    custom_models,
                );
                trace_pos += 1;
            }
        } else {
            let rec = &eu.records[trace_pos];
            record_mutated_keys(
                rec,
                &mut mutated_keys,
                &mut mutated_dbs,
                &mut mutated_all_dbs,
            );
            let _ =
                apply_propagated_argv(&mut cur_state, rec.db, &rec.argv, eu.wall_ms, custom_models);
            trace_pos += 1;

            if sub_cmd == "XCLAIM" {
                consume_xclaim_records(
                    cur_db,
                    &sub.args,
                    sub_reply,
                    &eu.records,
                    &mut trace_pos,
                    &mut cur_state,
                    eu.wall_ms,
                    custom_models,
                    &mut mutated_keys,
                    &mut mutated_dbs,
                    &mut mutated_all_dbs,
                );
            } else if sub_cmd == "XAUTOCLAIM" {
                consume_xautoclaim_records(
                    cur_db,
                    &sub.args,
                    sub_reply,
                    &eu.records,
                    &mut trace_pos,
                    &mut cur_state,
                    eu.wall_ms,
                    custom_models,
                    &mut mutated_keys,
                    &mut mutated_dbs,
                    &mut mutated_all_dbs,
                );
            } else if sub_cmd == "SPOP" {
                consume_spop_extra_records(
                    cur_db,
                    &sub.args,
                    sub_reply,
                    &rec.argv,
                    &eu.records,
                    &mut trace_pos,
                    &mut cur_state,
                    eu.wall_ms,
                    custom_models,
                    &mut mutated_keys,
                    &mut mutated_dbs,
                    &mut mutated_all_dbs,
                );
            } else if sub_can_emit_trailing_pexpireat(&sub_cmd, &sub.args, &rec.argv)
                && trace_pos < eu.records.len()
            {
                let next_rec = &eu.records[trace_pos];
                let next_cmd = next_rec
                    .argv
                    .first()
                    .and_then(|a| cmd_to_upper(a.as_bytes()))
                    .unwrap_or_default();
                if next_rec.db == cur_db
                    && next_cmd == "PEXPIREAT"
                    && next_rec.argv.get(1) == sub.args.first()
                {
                    record_mutated_keys(
                        next_rec,
                        &mut mutated_keys,
                        &mut mutated_dbs,
                        &mut mutated_all_dbs,
                    );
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
                    "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) write reply mismatch: {msg}",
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

    // Consume any trailing `cause=internal` records (e.g. final read lazy-expire or `PFCOUNT`).
    while trace_pos < eu.records.len() && eu.records[trace_pos].cause == MutateCause::Internal {
        trace_pos += 1;
    }
    if !had_opaque_sub_cmd && trace_pos < eu.records.len() {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(op.target_node.clone()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "{label} op_id={} left {} unconsumed non-internal trace record(s) starting at index {trace_pos}",
                op.op_id,
                eu.records.len() - trace_pos
            ),
            evidence: serde_json::json!({
                "trace_pos": trace_pos,
                "total_records": eu.records.len(),
                "first_unconsumed_argv": eu.records[trace_pos].argv,
            }),
        });
    }

    observed_pre_keys
}

fn skip_internal_records(records: &[crate::durability::MutateSubOp], mut pos: usize) -> usize {
    while pos < records.len() && records[pos].cause == MutateCause::Internal {
        pos += 1;
    }
    pos
}

/// Computes candidate post-consumption trace indices for a single mutating sub-command inside an
/// aborted `server.call` script (where individual sub-replies are not returned to the client).
fn aborted_sub_match_end_positions(
    cur_db: DbId,
    sub_cmd: &str,
    sub_args: &[ByteStr],
    records: &[crate::durability::MutateSubOp],
    start: usize,
) -> Vec<usize> {
    if start >= records.len()
        || !sub_matches_trace_record(cur_db, sub_cmd, sub_args, &records[start])
    {
        return Vec::new();
    }
    let mut ends = Vec::new();
    match sub_cmd {
        "XREADGROUP" => {
            let Ok(parsed) = parse_xread("XREADGROUP", sub_args) else {
                ends.push(start + 1);
                return ends;
            };
            let Some((group, consumer)) = parsed.group_consumer else {
                ends.push(start + 1);
                return ends;
            };
            let stream_set: BTreeSet<&[u8]> = parsed.streams.iter().map(|(k, _)| *k).collect();
            let mut p = start;
            while p < records.len() {
                let r = &records[p];
                if r.db != cur_db || r.cause == MutateCause::Internal {
                    break;
                }
                let rcmd = r
                    .argv
                    .first()
                    .and_then(|a| cmd_to_upper(a.as_bytes()))
                    .unwrap_or_default();
                let ok = match rcmd.as_str() {
                    "XCLAIM" => {
                        !parsed.noack
                            && r.argv
                                .get(1)
                                .map(ByteStr::as_bytes)
                                .is_some_and(|k| stream_set.contains(k))
                            && r.argv.get(2).map(ByteStr::as_bytes) == Some(group)
                            && r.argv.get(3).map(ByteStr::as_bytes) == Some(consumer)
                    }
                    "XGROUP" => {
                        let sub_op = r.argv.get(1).and_then(ByteStr::as_str).unwrap_or("");
                        let k_ok = r
                            .argv
                            .get(2)
                            .map(ByteStr::as_bytes)
                            .is_some_and(|k| stream_set.contains(k));
                        let g_ok = r.argv.get(3).map(ByteStr::as_bytes) == Some(group);
                        k_ok && g_ok
                            && (sub_op.eq_ignore_ascii_case("SETID")
                                || (sub_op.eq_ignore_ascii_case("CREATECONSUMER")
                                    && r.argv.get(4).map(ByteStr::as_bytes) == Some(consumer)))
                    }
                    "XREADGROUP" if p == start => true,
                    _ => false,
                };
                if !ok {
                    break;
                }
                p += 1;
                ends.push(p);
                if rcmd == "XREADGROUP" {
                    break;
                }
            }
        }
        "XCLAIM" => {
            let req_ids = xclaim_requested_ids(sub_args);
            let mut p = start;
            let first_cmd = records[start]
                .argv
                .first()
                .and_then(|a| cmd_to_upper(a.as_bytes()))
                .unwrap_or_default();
            let (key_b, grp_b, cons_b) = (
                sub_args.first().map(ByteStr::as_bytes),
                sub_args.get(1).map(ByteStr::as_bytes),
                sub_args.get(2).map(ByteStr::as_bytes),
            );
            if first_cmd != "XCLAIM" {
                ends.push(start + 1);
                let first_is_setid = first_cmd == "XGROUP"
                    && records[start]
                        .argv
                        .get(1)
                        .and_then(ByteStr::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("SETID"));
                if first_is_setid {
                    if let (Some(k), Some(g), Some(c), Some(next_r)) =
                        (key_b, grp_b, cons_b, records.get(start + 1))
                    {
                        if record_is_xgroup_createconsumer(next_r, cur_db, k, g, c) {
                            ends.push(start + 2);
                        }
                    }
                }
            } else {
                let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
                while p < records.len() {
                    let r = &records[p];
                    if r.db != cur_db || r.cause == MutateCause::Internal {
                        break;
                    }
                    let rcmd = r
                        .argv
                        .first()
                        .and_then(|a| cmd_to_upper(a.as_bytes()))
                        .unwrap_or_default();
                    if rcmd != "XCLAIM"
                        || r.argv.get(1) != sub_args.first()
                        || r.argv.get(2) != sub_args.get(1)
                    {
                        break;
                    }
                    let Some(id_b) = r.argv.get(5).map(ByteStr::as_bytes) else {
                        break;
                    };
                    if !req_ids.contains(id_b) || !seen.insert(id_b) {
                        break;
                    }
                    p += 1;
                    ends.push(p);
                }
                if let (Some(k), Some(g), Some(c), Some(next_r)) =
                    (key_b, grp_b, cons_b, records.get(p))
                {
                    if record_is_xgroup_createconsumer(next_r, cur_db, k, g, c) {
                        ends.push(p + 1);
                    }
                }
            }
        }
        "XAUTOCLAIM" => {
            let mut p = start;
            let first_cmd = records[start]
                .argv
                .first()
                .and_then(|a| cmd_to_upper(a.as_bytes()))
                .unwrap_or_default();
            if first_cmd != "XCLAIM" {
                ends.push(start + 1);
            } else {
                while p < records.len() {
                    let r = &records[p];
                    if r.db != cur_db || r.cause == MutateCause::Internal {
                        break;
                    }
                    let rcmd = r
                        .argv
                        .first()
                        .and_then(|a| cmd_to_upper(a.as_bytes()))
                        .unwrap_or_default();
                    // Dangling PEL deletions propagate with the old owner consumer (`t_stream.c:3618`).
                    if rcmd != "XCLAIM"
                        || r.argv.get(1) != sub_args.first()
                        || r.argv.get(2) != sub_args.get(1)
                    {
                        break;
                    }
                    p += 1;
                    ends.push(p);
                }
                if let (Some(k), Some(g), Some(c), Some(next_r)) = (
                    sub_args.first().map(ByteStr::as_bytes),
                    sub_args.get(1).map(ByteStr::as_bytes),
                    sub_args.get(2).map(ByteStr::as_bytes),
                    records.get(p),
                ) {
                    if record_is_xgroup_createconsumer(next_r, cur_db, k, g, c) {
                        ends.push(p + 1);
                    }
                }
            }
        }
        "SPOP" => {
            let first_cmd = records[start]
                .argv
                .first()
                .and_then(|a| cmd_to_upper(a.as_bytes()))
                .unwrap_or_default();
            if first_cmd != "SREM" {
                ends.push(start + 1);
            } else {
                let mut p = start;
                while p < records.len() {
                    let r = &records[p];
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
                    p += 1;
                    ends.push(p);
                }
            }
        }
        _ => {
            ends.push(start + 1);
            if sub_can_emit_trailing_pexpireat(sub_cmd, sub_args, &records[start].argv)
                && start + 1 < records.len()
            {
                let next_rec = &records[start + 1];
                let next_cmd = next_rec
                    .argv
                    .first()
                    .and_then(|a| cmd_to_upper(a.as_bytes()))
                    .unwrap_or_default();
                if next_rec.db == cur_db
                    && next_cmd == "PEXPIREAT"
                    && next_rec.argv.get(1) == sub_args.first()
                {
                    ends.push(start + 2);
                }
            }
        }
    }
    ends
}

#[allow(clippy::too_many_arguments)]
fn verify_aborted_dynamic_eval_with_eu(
    op: &ClientHistoryRecord,
    plan: &DynamicScriptPlan,
    code: &str,
    val: &ByteStr,
    eu: &ExecutionUnit,
    timeline: &NodeTimeline,
    wall_range: (i64, i64),
    fault_ctx: BatchFaultCtx,
    custom_models: &[&dyn CustomCommandModel],
    violations: &mut Vec<LinearizabilityViolation>,
) {
    let err_msg = val.to_lossy_string();
    // Operational script-level errors (e.g. OOM/BUSY/NOREPLICAS) can abort even pcall scripts mid-flight.
    if plan.mode != DynamicScriptMode::Call
        && !is_operational_inline_error(code, &err_msg, fault_ctx, true)
    {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(op.target_node.clone()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "dynamic EVAL op_id={} ({:?}) emitted EU yet returned non-operational script error -{code} {err_msg}",
                op.op_id, plan.mode
            ),
            evidence: serde_json::json!({
                "mode": format!("{:?}", plan.mode),
                "code": code,
                "error": err_msg,
            }),
        });
        return;
    }

    let err_hint_idx = parse_lua_error_sub_idx(&err_msg);
    if let Some(hint) = err_hint_idx {
        if hint >= plan.commands.len() {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(op.target_node.clone()),
                op_id: Some(op.op_id),
                eu_id: Some(eu.id.clone()),
                message: format!(
                    "aborted dynamic EVAL op_id={} error line references sub_op[{hint}] >= len {}",
                    op.op_id,
                    plan.commands.len()
                ),
                evidence: serde_json::json!({ "hint_idx": hint, "error": err_msg }),
            });
            return;
        }
    }

    // Precompute every intermediate KvState across `eu.records[0..=N]` once (zero clones in DFS).
    let mut prefix_states: Vec<KvState> = Vec::with_capacity(eu.records.len() + 1);
    let mut cur = timeline.states[eu.timeline_idx - 1].clone();
    prefix_states.push(cur.clone());
    for rec in &eu.records {
        let _ = apply_propagated_argv(&mut cur, rec.db, &rec.argv, eu.wall_ms, custom_models);
        prefix_states.push(cur.clone());
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        cmd_idx: usize,
        trace_pos: usize,
        cur_db: DbId,
        plan: &DynamicScriptPlan,
        eu: &ExecutionUnit,
        prefix_states: &[KvState],
        err_hint_idx: Option<usize>,
        code: &str,
        err_msg: &str,
        wall_range: (i64, i64),
        fault_ctx: BatchFaultCtx,
        memo: &mut BTreeMap<(usize, usize, DbId), bool>,
    ) -> bool {
        if let Some(&cached) = memo.get(&(cmd_idx, trace_pos, cur_db)) {
            return cached;
        }
        if cmd_idx >= plan.commands.len() {
            memo.insert((cmd_idx, trace_pos, cur_db), false);
            return false;
        }

        let sub = &plan.commands[cmd_idx];
        let sub_cmd = cmd_to_upper(sub.cmd.as_bytes()).unwrap_or_default();

        // Option 1: script aborted on `plan.commands[cmd_idx]`, after emitting all non-internal EU records.
        let tail_pos = skip_internal_records(&eu.records, trace_pos);
        if tail_pos == eu.records.len() && err_hint_idx.is_none_or(|h| h == cmd_idx) {
            let err_ok = is_valid_script_abort_error(
                &prefix_states[trace_pos],
                cur_db,
                &sub_cmd,
                &sub.args,
                code,
                err_msg,
                wall_range,
                fault_ctx,
            ) || (tail_pos != trace_pos
                && is_valid_script_abort_error(
                    &prefix_states[tail_pos],
                    cur_db,
                    &sub_cmd,
                    &sub.args,
                    code,
                    err_msg,
                    wall_range,
                    fault_ctx,
                ));
            if err_ok {
                memo.insert((cmd_idx, trace_pos, cur_db), true);
                return true;
            }
        }

        // Option 2: `plan.commands[cmd_idx]` succeeded as part of the committed prefix `0..k`.
        if err_hint_idx.is_some_and(|h| cmd_idx >= h) {
            memo.insert((cmd_idx, trace_pos, cur_db), false);
            return false;
        }

        let mut ok = false;
        let next_non_int = skip_internal_records(&eu.records, trace_pos);
        if sub_cmd == "SELECT" {
            let next_db = sub
                .args
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(cur_db);
            ok = dfs(
                cmd_idx + 1,
                trace_pos,
                next_db,
                plan,
                eu,
                prefix_states,
                err_hint_idx,
                code,
                err_msg,
                wall_range,
                fault_ctx,
                memo,
            );
        } else if matches!(sub_cmd.as_str(), "PUBLISH" | "SPUBLISH") {
            if fault_ctx.is_cluster {
                ok = dfs(
                    cmd_idx + 1,
                    trace_pos,
                    cur_db,
                    plan,
                    eu,
                    prefix_states,
                    err_hint_idx,
                    code,
                    err_msg,
                    wall_range,
                    fault_ctx,
                    memo,
                );
            } else if next_non_int < eu.records.len()
                && sub_matches_trace_record(cur_db, &sub_cmd, &sub.args, &eu.records[next_non_int])
            {
                ok = dfs(
                    cmd_idx + 1,
                    next_non_int + 1,
                    cur_db,
                    plan,
                    eu,
                    prefix_states,
                    err_hint_idx,
                    code,
                    err_msg,
                    wall_range,
                    fault_ctx,
                    memo,
                );
            }
        } else if is_control_or_admin_cmd(&sub_cmd) || is_pure_read_cmd(&sub_cmd, &sub.args) {
            // Reads/control cmds emit 0 non-internal records (may emit leading lazy-expire internals).
            let mut int_end = trace_pos;
            while int_end < eu.records.len()
                && eu.records[int_end].cause == MutateCause::Internal
                && internal_rec_touches_sub(&eu.records[int_end], cur_db, &sub_cmd, &sub.args)
            {
                int_end += 1;
            }
            for p in trace_pos..=int_end {
                if dfs(
                    cmd_idx + 1,
                    p,
                    cur_db,
                    plan,
                    eu,
                    prefix_states,
                    err_hint_idx,
                    code,
                    err_msg,
                    wall_range,
                    fault_ctx,
                    memo,
                ) {
                    ok = true;
                    break;
                }
            }
        } else {
            // Mutating sub-op: try matching 1..=k trace records at `next_non_int`.
            for end_pos in aborted_sub_match_end_positions(
                cur_db,
                &sub_cmd,
                &sub.args,
                &eu.records,
                next_non_int,
            ) {
                if dfs(
                    cmd_idx + 1,
                    end_pos,
                    cur_db,
                    plan,
                    eu,
                    prefix_states,
                    err_hint_idx,
                    code,
                    err_msg,
                    wall_range,
                    fault_ctx,
                    memo,
                ) {
                    ok = true;
                    break;
                }
            }
            // Or succeeded as a no-op (only when not an unconditional writer).
            if !ok && !is_unconditional_writer(&sub_cmd, &sub.args, fault_ctx.is_cluster) {
                ok = dfs(
                    cmd_idx + 1,
                    trace_pos,
                    cur_db,
                    plan,
                    eu,
                    prefix_states,
                    err_hint_idx,
                    code,
                    err_msg,
                    wall_range,
                    fault_ctx,
                    memo,
                );
            }
        }

        memo.insert((cmd_idx, trace_pos, cur_db), ok);
        ok
    }

    let mut memo = BTreeMap::new();
    let matched = dfs(
        0,
        0,
        op.db,
        plan,
        eu,
        &prefix_states,
        err_hint_idx,
        code,
        &err_msg,
        wall_range,
        fault_ctx,
        &mut memo,
    );

    if !matched {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(op.target_node.clone()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "aborted dynamic EVAL op_id={} error -{code} {err_msg} inconsistent with committed EU records ({} records)",
                op.op_id,
                eu.records.len()
            ),
            evidence: serde_json::json!({
                "code": code,
                "error": err_msg,
                "hint_idx": err_hint_idx,
                "eu_record_count": eu.records.len(),
            }),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_aborted_dynamic_eval_without_eu(
    node_id: &str,
    op: &ClientHistoryRecord,
    plan: &DynamicScriptPlan,
    code: &str,
    val: &ByteStr,
    comp_us: u64,
    timeline: &NodeTimeline,
    wall_range: (i64, i64),
    fault_ctx: BatchFaultCtx,
    violations: &mut Vec<LinearizabilityViolation>,
) {
    let err_msg = val.to_lossy_string();
    if is_operational_inline_error(code, &err_msg, fault_ctx, true) {
        return;
    }

    let err_hint_idx = parse_lua_error_sub_idx(&err_msg);
    if let Some(hint) = err_hint_idx {
        if hint >= plan.commands.len() {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(node_id.to_owned()),
                op_id: Some(op.op_id),
                eu_id: None,
                message: format!(
                    "aborted dynamic EVAL op_id={} (no EU) error line references sub_op[{hint}] >= len {}",
                    op.op_id,
                    plan.commands.len()
                ),
                evidence: serde_json::json!({ "hint_idx": hint, "error": err_msg }),
            });
            return;
        }
    }

    // Determine which sub-command indices `k` are reachable with zero propagated mutations.
    let mut candidates: Vec<(usize, DbId)> = Vec::new();
    let mut cur_db = op.db;
    for (idx, sub) in plan.commands.iter().enumerate() {
        let sub_cmd = cmd_to_upper(sub.cmd.as_bytes()).unwrap_or_default();
        if err_hint_idx.is_none_or(|h| h == idx) {
            candidates.push((idx, cur_db));
        }
        if err_hint_idx == Some(idx) {
            break;
        }
        if sub_cmd == "SELECT" {
            if let Some(d) = sub
                .args
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|v| u32::try_from(v).ok())
            {
                cur_db = d;
            }
        } else if is_unconditional_writer(&sub_cmd, &sub.args, fault_ctx.is_cluster) {
            // Cannot execute past an unconditional writer without emitting an EU.
            break;
        }
    }

    if candidates.is_empty() {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(node_id.to_owned()),
            op_id: Some(op.op_id),
            eu_id: None,
            message: format!(
                "aborted dynamic EVAL op_id={} failed at sub_op {:?} after unconditional writer, yet emitted no EU",
                op.op_id, err_hint_idx
            ),
            evidence: serde_json::json!({
                "code": code,
                "error": err_msg,
                "hint_idx": err_hint_idx,
            }),
        });
        return;
    }

    // Collect every timeline state index in boots active during `[op.invoke_us, comp_us]`.
    let mut candidate_state_indices: Vec<usize> = Vec::new();
    for boot in &timeline.boots {
        if boot.t_us > comp_us {
            continue;
        }
        if boot.end_t_us.is_some_and(|end| end < op.invoke_us) {
            continue;
        }
        let Some(&boot_start_idx) = timeline.boot_start_state_idx.get(&boot.boot_id) else {
            continue;
        };
        let next_boot_start = timeline
            .boots
            .iter()
            .find(|b| b.boot_id > boot.boot_id)
            .and_then(|b| timeline.boot_start_state_idx.get(&b.boot_id).copied())
            .unwrap_or(timeline.states.len());
        let boot_units: Vec<&ExecutionUnit> = timeline
            .units
            .iter()
            .filter(|u| u.id.boot_id == boot.boot_id)
            .collect();

        // Initial boot state is live in `[boot.t_us, first_unit.t_us]`.
        let first_end = boot_units
            .first()
            .map_or(boot.end_t_us.unwrap_or(u64::MAX), |u| u.t_us);
        if boot.t_us <= comp_us && first_end >= op.invoke_us {
            candidate_state_indices.push(boot_start_idx);
        }
        for (i, u) in boot_units.iter().enumerate() {
            if u.timeline_idx >= next_boot_start {
                continue;
            }
            let st_start = u.t_us;
            let st_end = boot_units
                .get(i + 1)
                .map_or(boot.end_t_us.unwrap_or(u64::MAX), |nu| nu.t_us);
            if st_start <= comp_us && st_end >= op.invoke_us {
                candidate_state_indices.push(u.timeline_idx);
            }
        }
    }
    if candidate_state_indices.is_empty() && !timeline.states.is_empty() {
        candidate_state_indices.push(0);
    }

    let valid = candidates.iter().any(|&(idx, db)| {
        let sub = &plan.commands[idx];
        let sub_cmd = cmd_to_upper(sub.cmd.as_bytes()).unwrap_or_default();
        candidate_state_indices.iter().any(|&s_idx| {
            is_valid_script_abort_error(
                &timeline.states[s_idx],
                db,
                &sub_cmd,
                &sub.args,
                code,
                &err_msg,
                wall_range,
                fault_ctx,
            )
        })
    });

    if !valid {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(node_id.to_owned()),
            op_id: Some(op.op_id),
            eu_id: None,
            message: format!(
                "aborted dynamic EVAL op_id={} (no EU) returned error -{code} {err_msg} invalid across [{}, {}]us",
                op.op_id, op.invoke_us, comp_us
            ),
            evidence: serde_json::json!({
                "code": code,
                "error": err_msg,
                "hint_idx": err_hint_idx,
                "invoke_us": op.invoke_us,
                "complete_us": comp_us,
            }),
        });
    }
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

fn has_set_ttl_option(args: &[ByteStr]) -> bool {
    args.iter().any(|a| {
        let b = a.as_bytes();
        b.eq_ignore_ascii_case(b"EX")
            || b.eq_ignore_ascii_case(b"PX")
            || b.eq_ignore_ascii_case(b"EXAT")
            || b.eq_ignore_ascii_case(b"PXAT")
    })
}

fn sub_matches_trace_record(
    cur_db: DbId,
    sub_cmd: &str,
    sub_args: &[ByteStr],
    rec: &crate::durability::MutateSubOp,
) -> bool {
    if rec.db != cur_db {
        return false;
    }
    let rec_cmd = rec
        .argv
        .first()
        .and_then(|a| cmd_to_upper(a.as_bytes()))
        .unwrap_or_default();
    let cmd_compat = match sub_cmd {
        "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" => {
            matches!(rec_cmd.as_str(), "PEXPIREAT" | "DEL" | "UNLINK")
        }
        "SET" => {
            rec_cmd == "SET"
                || (matches!(rec_cmd.as_str(), "DEL" | "UNLINK") && set_allows_del(sub_args))
        }
        "SETEX" | "PSETEX" | "GETSET" => rec_cmd == "SET",
        "GETDEL" => matches!(rec_cmd.as_str(), "DEL" | "UNLINK"),
        "GETEX" => getex_allows_rec_cmd(sub_args, &rec_cmd),
        "INCR" | "DECR" | "INCRBY" | "DECRBY" => {
            matches!(
                rec_cmd.as_str(),
                "INCR" | "DECR" | "INCRBY" | "DECRBY" | "SET"
            )
        }
        "INCRBYFLOAT" => matches!(rec_cmd.as_str(), "SET" | "INCRBYFLOAT"),
        "HMSET" => matches!(rec_cmd.as_str(), "HMSET" | "HSET"),
        "HSETNX" => matches!(rec_cmd.as_str(), "HSETNX" | "HSET"),
        "HSETEX" => hsetex_allows_rec_cmd(sub_args, &rec_cmd, rec.argv.get(1..).unwrap_or(&[])),
        "HGETEX" => hgetex_allows_rec_cmd(sub_args, &rec_cmd),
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
        "LMPOP" | "BLMPOP" => matches!(rec_cmd.as_str(), "LPOP" | "RPOP"),
        "BLMOVE" => rec_cmd == "LMOVE",
        "BRPOPLPUSH" => rec_cmd == "RPOPLPUSH",
        "BZPOPMIN" => rec_cmd == "ZPOPMIN",
        "BZPOPMAX" => rec_cmd == "ZPOPMAX",
        "ZMPOP" | "BZMPOP" => matches!(rec_cmd.as_str(), "ZPOPMIN" | "ZPOPMAX"),
        "GEOADD" => matches!(rec_cmd.as_str(), "ZADD" | "GEOADD"),
        "RESTORE" => matches!(rec_cmd.as_str(), "RESTORE" | "DEL" | "UNLINK"),
        "SPOP" => matches!(rec_cmd.as_str(), "SREM" | "DEL" | "UNLINK"),
        "MSETEX" => matches!(rec_cmd.as_str(), "MSETEX" | "MSET" | "DEL" | "UNLINK"),
        "XCLAIM" => matches!(rec_cmd.as_str(), "XCLAIM" | "XGROUP"),
        "XAUTOCLAIM" => matches!(rec_cmd.as_str(), "XCLAIM" | "XGROUP" | "XAUTOCLAIM"),
        "XREADGROUP" => matches!(rec_cmd.as_str(), "XCLAIM" | "XGROUP" | "XREADGROUP"),
        _ => rec_cmd == sub_cmd,
    };
    if !cmd_compat {
        return false;
    }

    match sub_cmd {
        "SET" => {
            if rec.argv.get(1) != sub_args.first() {
                return false;
            }
            if rec_cmd == "SET" {
                if rec.argv.get(2) != sub_args.get(1) {
                    return false;
                }
                let sub_ttl = has_set_ttl_option(sub_args.get(2..).unwrap_or(&[]));
                let rec_ttl = has_set_ttl_option(rec.argv.get(3..).unwrap_or(&[]));
                // Plain `SET k v` without TTL never propagates a TTL option.
                if !sub_ttl && rec_ttl {
                    return false;
                }
            }
            true
        }
        "HSETEX" => {
            if rec.argv.get(1) != sub_args.first() {
                return false;
            }
            if rec_cmd == "HSETEX" {
                let Some(sub_tail) = hsetex_fields_tail(sub_args) else {
                    return false;
                };
                let Some(rec_tail) = hsetex_fields_tail(&rec.argv[1..]) else {
                    return false;
                };
                if sub_tail != rec_tail {
                    return false;
                }
                if let Some(sub_abs_ms) = hsetex_abs_expire_ms(sub_args) {
                    if hsetex_abs_expire_ms(&rec.argv[1..]) != Some(sub_abs_ms) {
                        return false;
                    }
                }
                return true;
            }
            if rec_cmd == "HSET" {
                let Some(sub_tail) = hsetex_fields_tail(sub_args) else {
                    return false;
                };
                // `sub_tail` is `[count, f1, v1, ...]`, whereas `HSET` has `[key, f1, v1, ...]`.
                return sub_tail.get(1..) == rec.argv.get(2..);
            }
            let sub_fields = extract_hash_fields("HSETEX", sub_args);
            let rec_fields = extract_hash_fields(&rec_cmd, &rec.argv[1..]);
            !rec_fields.is_empty() && rec_fields.is_subset(&sub_fields)
        }
        "HGETEX" | "HGETDEL" | "HDEL" | "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT"
        | "HPERSIST" | "HINCRBY" | "HINCRBYFLOAT" | "HSETNX" | "HMSET" | "HSET" => {
            if rec.argv.get(1) != sub_args.first() {
                return false;
            }
            let sub_fields = extract_hash_fields(sub_cmd, sub_args);
            let rec_fields = extract_hash_fields(&rec_cmd, &rec.argv[1..]);
            !rec_fields.is_empty() && rec_fields.is_subset(&sub_fields)
        }
        "GEOADD" => {
            if rec.argv.get(1) != sub_args.first() {
                return false;
            }
            let sub_members = extract_geoadd_members(sub_args);
            let rec_members = if rec_cmd == "ZADD" {
                extract_zadd_members(&rec.argv[1..])
            } else {
                extract_geoadd_members(&rec.argv[1..])
            };
            !rec_members.is_empty() && rec_members.is_subset(&sub_members)
        }
        "BLPOP" | "BRPOP" | "LMPOP" | "BLMPOP" | "BZPOPMIN" | "BZPOPMAX" | "ZMPOP" | "BZMPOP" => {
            let Some(rec_key) = rec.argv.get(1) else {
                return false;
            };
            match extract_op_keys(sub_cmd.as_bytes(), sub_args) {
                KeyAccess::WriteKeys(keys) => {
                    keys.iter().any(|k| k.as_slice() == rec_key.as_bytes())
                }
                _ => false,
            }
        }
        "BLMOVE" | "BRPOPLPUSH" => {
            rec.argv.get(1) == sub_args.first() && rec.argv.get(2) == sub_args.get(1)
        }
        "XREADGROUP" => {
            let Ok(parsed) = parse_xread("XREADGROUP", sub_args) else {
                return false;
            };
            let Some((group, consumer)) = parsed.group_consumer else {
                return false;
            };
            match rec_cmd.as_str() {
                "XCLAIM" => {
                    !parsed.noack
                        && rec
                            .argv
                            .get(1)
                            .map(ByteStr::as_bytes)
                            .is_some_and(|k| parsed.streams.iter().any(|(sk, _)| *sk == k))
                        && rec.argv.get(2).map(ByteStr::as_bytes) == Some(group)
                        && rec.argv.get(3).map(ByteStr::as_bytes) == Some(consumer)
                }
                "XGROUP" => {
                    let sub_op = rec.argv.get(1).and_then(ByteStr::as_str).unwrap_or("");
                    let k_ok = rec
                        .argv
                        .get(2)
                        .map(ByteStr::as_bytes)
                        .is_some_and(|k| parsed.streams.iter().any(|(sk, _)| *sk == k));
                    let g_ok = rec.argv.get(3).map(ByteStr::as_bytes) == Some(group);
                    k_ok && g_ok
                        && (sub_op.eq_ignore_ascii_case("SETID")
                            || (sub_op.eq_ignore_ascii_case("CREATECONSUMER")
                                && rec.argv.get(4).map(ByteStr::as_bytes) == Some(consumer)))
                }
                "XREADGROUP" => true,
                _ => false,
            }
        }
        "XCLAIM" => match rec_cmd.as_str() {
            "XCLAIM" => {
                rec.argv.get(1) == sub_args.first()
                    && rec.argv.get(2) == sub_args.get(1)
                    && (rec.argv.get(3) == sub_args.get(2)
                        || rec.argv.get(5).is_some_and(|id| {
                            xclaim_requested_ids(sub_args).contains(id.as_bytes())
                        }))
            }
            "XGROUP" => {
                let sub_op = rec.argv.get(1).and_then(ByteStr::as_str).unwrap_or("");
                rec.argv.get(2) == sub_args.first()
                    && rec.argv.get(3) == sub_args.get(1)
                    && (sub_op.eq_ignore_ascii_case("SETID")
                        || (sub_op.eq_ignore_ascii_case("CREATECONSUMER")
                            && rec.argv.get(4) == sub_args.get(2)))
            }
            _ => false,
        },
        "XAUTOCLAIM" => match rec_cmd.as_str() {
            // Dangling PEL deletions propagate `XCLAIM` carrying the previous consumer (`t_stream.c:3618`).
            "XCLAIM" | "XAUTOCLAIM" => {
                rec.argv.get(1) == sub_args.first() && rec.argv.get(2) == sub_args.get(1)
            }
            "XGROUP" => {
                rec.argv
                    .get(1)
                    .and_then(ByteStr::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("CREATECONSUMER"))
                    && rec.argv.get(2) == sub_args.first()
                    && rec.argv.get(3) == sub_args.get(1)
                    && rec.argv.get(4) == sub_args.get(2)
            }
            _ => false,
        },
        "XGROUP" => {
            rec.argv
                .get(1)
                .and_then(ByteStr::as_str)
                .zip(sub_args.first().and_then(ByteStr::as_str))
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                && rec.argv.get(2) == sub_args.get(1)
                && (sub_args.get(2).is_none() || rec.argv.get(3) == sub_args.get(2))
        }
        "BITOP" => {
            rec.argv
                .get(1)
                .and_then(ByteStr::as_str)
                .zip(sub_args.first().and_then(ByteStr::as_str))
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                && rec.argv.get(2..) == sub_args.get(1..)
        }
        "MSETEX" => match rec_cmd.as_str() {
            "MSETEX" => {
                let prefix_len = sub_args
                    .first()
                    .and_then(|a| crate::kv_model::parse_valkey_i64(a.as_bytes()))
                    .filter(|&n| n >= 1)
                    .and_then(|n| (n as usize).checked_mul(2)?.checked_add(1));
                match prefix_len {
                    Some(plen) if sub_args.len() >= plen && rec.argv.len() > plen => {
                        rec.argv.get(1..1 + plen) == sub_args.get(..plen)
                    }
                    _ => rec.argv.get(1) == sub_args.first() && rec.argv.get(2) == sub_args.get(1),
                }
            }
            "MSET" => rec.argv.get(1) == sub_args.get(1),
            "DEL" | "UNLINK" => rec.argv.get(1) == sub_args.get(1),
            _ => false,
        },
        // Non-rewritten commands propagate verbatim arguments; comparing exact args prevents
        // same-key misattribution when a no-op precedes a mutating command on the same key.
        "PUBLISH" | "SPUBLISH" | "SETBIT" | "BITFIELD" | "ZADD" | "ZREM" | "SADD" | "SREM"
        | "DEL" | "UNLINK" | "LSET" | "LTRIM" | "COPY" | "MOVE" | "RENAME" | "RENAMENX"
        | "PFMERGE" | "GEOSEARCHSTORE" | "SORT" | "XDEL" | "XACK" | "ZREMRANGEBYRANK"
        | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" | "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE"
        | "ZUNIONSTORE" | "ZINTERSTORE" | "ZDIFFSTORE" => rec.argv.get(1..) == Some(sub_args),
        "SWAPDB" => rec.argv.get(1..) == Some(sub_args),
        _ => match (sub_args.first(), rec.argv.get(1)) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        },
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
                    if let Some(plan) = parse_dynamic_script(&op_cmd, &op.args) {
                        let mut cur_db = op.db;
                        for sc in &plan.commands {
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
                        return false;
                    }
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

fn xautoclaim_reply_is_empty(reply: &RespValue) -> bool {
    matches!(
        reply,
        RespValue::Array { elements }
            if elements.len() == 3
                && matches!(&elements[1], RespValue::Array { elements: e } if e.is_empty())
                && matches!(&elements[2], RespValue::Array { elements: e } if e.is_empty())
    )
}

fn is_potentially_noop_write_reply(cmd_upper: &str, args: &[ByteStr], reply: &RespValue) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{ClockModel, SHADOW_EPOCH_MS};
    use crate::durability::reconstruct_nodes;
    use dst_schema::{
        BootMode, BootstrapSpec, ClientNodeEndpoint, FaultSchedule, InitialRole, LifecycleEvent,
        MutateRecord, NodeRole, NodeRoleHint, NodeTracePayload, NodeTraceRecord, PreExecErrorRules,
        PreloadHashTagMode, PreloadSpec, QuiesceEnvelope, RedirectMode, RedirectPolicy,
        ServerNodeSpec, SimDiskEndpointSpec, SubOpRecord, TopologyMode, TopologySpec,
        TraceAofState, WorkloadSpec, WorkloadTiming,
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

    #[test]
    fn multi_hardening_publish_noop_same_key_incrbyfloat_and_extra_record() {
        // 1. MULTI mixing PUBLISH (PROPAGATE_REPL), SET NX -> Nil (noop), SET on SAME key,
        //    INCRBYFLOAT (rewritten to SET KEEPTTL), and GET must pass with 0 violations.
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
                    &["SET", "k", "10"],
                ),
                // MULTI EU (wire_seq=2): sub_index 0..=2.
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["PUBLISH", "ch:1", "hello"],
                ),
                mk_trace_mutate(
                    4,
                    200,
                    1,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["SET", "k", "20"],
                ),
                mk_trace_mutate(
                    5,
                    200,
                    2,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["SET", "k", "22.5", "KEEPTTL"],
                ),
            ],
        );
        let mut multi_op = mk_op(
            2,
            "c1",
            2,
            "MULTI",
            &[],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![
                    RespValue::Int { val: 0 },
                    RespValue::Nil,
                    ok_status(),
                    bulk("22.5"),
                    bulk("22.5"),
                ],
            }),
            190,
            Some(210),
        );
        multi_op.sub_ops = Some(vec![
            SubOpRecord {
                cmd: ByteStr::from("PUBLISH"),
                args: vec![ByteStr::from("ch:1"), ByteStr::from("hello")],
                slot: None,
                wire_seq: 2,
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
            SubOpRecord {
                cmd: ByteStr::from("SET"),
                args: vec![ByteStr::from("k"), ByteStr::from("99"), ByteStr::from("NX")],
                slot: None,
                wire_seq: 3,
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
            SubOpRecord {
                cmd: ByteStr::from("SET"),
                args: vec![ByteStr::from("k"), ByteStr::from("20")],
                slot: None,
                wire_seq: 4,
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
            SubOpRecord {
                cmd: ByteStr::from("INCRBYFLOAT"),
                args: vec![ByteStr::from("k"), ByteStr::from("2.5")],
                slot: None,
                wire_seq: 5,
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
            SubOpRecord {
                cmd: ByteStr::from("GET"),
                args: vec![ByteStr::from("k")],
                slot: None,
                wire_seq: 6,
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
                &["k", "10"],
                ClientOutcome::Ok,
                Some(ok_status()),
                90,
                Some(110),
            ),
            multi_op,
        ];
        let sol = run_solver(&run);
        assert!(
            sol.violations.is_empty(),
            "hardened MULTI with PUBLISH + SET NX noop + SET + INCRBYFLOAT must pass: {:?}",
            sol.violations
        );

        // 2. Extra unconsumed non-internal trace record at end of MULTI EU MUST fail.
        let mut run_extra = run.clone();
        run_extra
            .node_traces
            .get_mut("n1")
            .unwrap()
            .push(mk_trace_mutate(
                6,
                200,
                3,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["SET", "phantom", "1"],
            ));
        let sol_extra = run_solver(&run_extra);
        assert!(
            sol_extra
                .violations
                .iter()
                .any(|v| v.message.contains("unconsumed non-internal trace record")),
            "extra unconsumed trace record must fail: {:?}",
            sol_extra.violations
        );
    }

    #[test]
    fn dynamic_eval_pcall_call_abort_and_torn_ro_verification() {
        let mut run = mk_run(None);
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                // Atomic 2-key write via dynamic EVAL pcall: SET a 1, SET b 1, HGET a f (-> WRONGTYPE), GET a.
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "a", "1"],
                ),
                mk_trace_mutate(
                    3,
                    100,
                    1,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["SET", "b", "1"],
                ),
                // Aborted dynamic EVAL call: SET c 99 (commits), then INCR a_str -> ERR (aborts at @user_script:4).
                mk_trace_mutate(
                    4,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["SET", "c", "99"],
                ),
            ],
        );

        let pcall_script = "--dst_dyn:pcall\nlocal out = {}\nout[1] = server.pcall('SET', KEYS[1], ARGV[1])\nout[2] = server.pcall('SET', KEYS[2], ARGV[2])\nout[3] = server.pcall('HGET', KEYS[1], ARGV[3])\nout[4] = server.pcall('GET', KEYS[1])\nreturn out";
        let call_abort_script = "--dst_dyn:call\nlocal out = {}\nout[1] = server.call('SET', KEYS[1], ARGV[1])\nout[2] = server.call('HGET', KEYS[2], ARGV[2])\nreturn out";
        let ro_script = "--dst_dyn:ro\nlocal out = {}\nout[1] = server.pcall('GET', KEYS[1])\nout[2] = server.pcall('GET', KEYS[2])\nreturn out";

        run.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "EVAL",
                &[pcall_script, "2", "a", "b", "1", "1", "f"],
                ClientOutcome::Ok,
                Some(RespValue::Array {
                    elements: vec![
                        ok_status(),
                        ok_status(),
                        RespValue::Error {
                            code: "WRONGTYPE".into(),
                            val: ByteStr::from(
                                "Operation against a key holding the wrong kind of value",
                            ),
                        },
                        bulk("1"),
                    ],
                }),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c1",
                2,
                "EVAL",
                &[call_abort_script, "2", "c", "a", "99", "f"],
                ClientOutcome::Unknown,
                Some(RespValue::Error {
                    code: "WRONGTYPE".into(),
                    val: ByteStr::from(
                        "Operation against a key holding the wrong kind of value script: on @user_script:4.",
                    ),
                }),
                190,
                Some(210),
            ),
            // Valid atomic EVAL_RO reading (a=1, b=1).
            mk_op(
                3,
                "c2",
                1,
                "EVAL_RO",
                &[ro_script, "2", "a", "b"],
                ClientOutcome::Ok,
                Some(RespValue::Array {
                    elements: vec![bulk("1"), bulk("1")],
                }),
                120,
                Some(150),
            ),
        ];

        let sol = run_solver(&run);
        assert!(
            sol.violations.is_empty(),
            "valid dynamic EVAL pcall, call mid-script abort, and atomic EVAL_RO must pass: {:?}",
            sol.violations
        );

        // Negative control 1: Torn dynamic EVAL_RO seeing (a=Nil, b=1) MUST fail MultiAtomic.
        let mut run_torn = run.clone();
        run_torn.client_ops[2].reply = Some(RespValue::Array {
            elements: vec![RespValue::Nil, bulk("1")],
        });
        let sol_torn = run_solver(&run_torn);
        assert!(
            sol_torn
                .violations
                .iter()
                .any(|v| v.invariant == "MultiAtomic"),
            "torn dynamic EVAL_RO must fail MultiAtomic: {:?}",
            sol_torn.violations
        );

        // Negative control 2: Bogus call abort claiming WRONGTYPE on SET (line 3) MUST fail.
        let mut run_bad_abort = run.clone();
        run_bad_abort.client_ops[1].reply = Some(RespValue::Error {
            code: "WRONGTYPE".into(),
            val: ByteStr::from("bogus error script: on @user_script:3."),
        });
        let sol_bad_abort = run_solver(&run_bad_abort);
        assert!(
            !sol_bad_abort.violations.is_empty(),
            "bogus mid-script call abort must fail"
        );
    }

    #[test]
    fn sweep_regressions_noreplicas_hsetex_past_exat_and_geoadd_ch_noop() {
        // 1. `-NOREPLICAS` inside unpinned `EVAL(--dst_dyn:pcall)` passes when
        //    `min-replicas-to-write > 0` is configured, and FAILS when not configured.
        let mut run_nr = mk_run(None);
        run_nr.node_traces.insert("n1".into(), vec![mk_boot(0)]);
        let xadd_script = "--dst_dyn:pcall\nlocal out = {}\nout[1] = server.pcall('SET', KEYS[1], ARGV[1])\nreturn out";
        run_nr.client_ops = vec![mk_op(
            1,
            "c1",
            1,
            "EVAL",
            &[xadd_script, "1", "k:1", "v1"],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![RespValue::Error {
                    code: "NOREPLICAS".into(),
                    val: ByteStr::from("NOREPLICAS Not enough good replicas to write."),
                }],
            }),
            100,
            Some(120),
        )];
        let sol_no_cfg = run_solver(&run_nr);
        assert!(
            !sol_no_cfg.violations.is_empty(),
            "unconfigured NOREPLICAS inside pcall must fail"
        );
        run_nr.schedule.topology.nodes[0]
            .valkey_config
            .insert("min-replicas-to-write".into(), vec!["1".into()]);
        let sol_with_cfg = run_solver(&run_nr);
        assert!(
            sol_with_cfg.violations.is_empty(),
            "NOREPLICAS inside pcall with min-replicas-to-write=1 must pass: {:?}",
            sol_with_cfg.violations
        );

        // 2. MULTI with `HSETEX h:0 EXAT <past> FIELDS 1 f6 v -> 1` (0 trace records!) followed
        //    by `HSETEX h:0 KEEPTTL FIELDS 2 f1 v f6 v -> 1` (emits HSETEX KEEPTTL) must NOT steal.
        let mut run_hsetex = mk_run(None);
        run_hsetex.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &[
                        "HSETEX", "h:0", "KEEPTTL", "FIELDS", "2", "f1", "v1", "f6", "v2",
                    ],
                ),
            ],
        );
        let mut m_op = mk_op(
            1,
            "c1",
            2,
            "MULTI",
            &[],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![RespValue::Int { val: 1 }, RespValue::Int { val: 1 }],
            }),
            190,
            Some(210),
        );
        m_op.sub_ops = Some(vec![
            SubOpRecord {
                cmd: ByteStr::from("HSETEX"),
                args: vec![
                    ByteStr::from("h:0"),
                    ByteStr::from("EXAT"),
                    ByteStr::from("1000"),
                    ByteStr::from("FIELDS"),
                    ByteStr::from("1"),
                    ByteStr::from("f6"),
                    ByteStr::from("v0"),
                ],
                slot: None,
                wire_seq: 0,
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
            SubOpRecord {
                cmd: ByteStr::from("HSETEX"),
                args: vec![
                    ByteStr::from("h:0"),
                    ByteStr::from("KEEPTTL"),
                    ByteStr::from("FIELDS"),
                    ByteStr::from("2"),
                    ByteStr::from("f1"),
                    ByteStr::from("v1"),
                    ByteStr::from("f6"),
                    ByteStr::from("v2"),
                ],
                slot: None,
                wire_seq: 1,
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
        ]);
        run_hsetex.client_ops = vec![m_op];
        let sol_hsetex = run_solver(&run_hsetex);
        assert!(
            sol_hsetex.violations.is_empty(),
            "HSETEX past EXAT noop before HSETEX KEEPTTL must pass: {:?}",
            sol_hsetex.violations
        );

        // 3. Dynamic EVAL pcall with `GEOADD geo:0 XX CH ... m7 -> 0` (guaranteed noop!)
        //    followed by `GEOADD geo:0 ... m1 -> 1` (emits ZADD geo:0 score m1) must NOT steal.
        let mut run_geo = mk_run(None);
        run_geo.node_traces.insert(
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
                    &["ZADD", "geo:0", "3479099956230698", "m1"],
                ),
            ],
        );
        let geo_script = "--dst_dyn:pcall\nlocal out = {}\nout[1] = server.pcall('GEOADD', KEYS[1], ARGV[1], ARGV[2], ARGV[3], ARGV[4], ARGV[5])\nout[2] = server.pcall('GEOADD', KEYS[2], ARGV[6], ARGV[7], ARGV[8])\nreturn out";
        run_geo.client_ops = vec![mk_op(
            1,
            "c1",
            1,
            "EVAL",
            &[
                geo_script,
                "2",
                "geo:0",
                "geo:0",
                "XX",
                "CH",
                "-0.1276",
                "0.0",
                "m7",
                "-122.4194",
                "37.7749",
                "m1",
            ],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![RespValue::Int { val: 0 }, RespValue::Int { val: 1 }],
            }),
            190,
            Some(210),
        )];
        let sol_geo = run_solver(&run_geo);
        assert!(
            sol_geo.violations.is_empty(),
            "GEOADD XX CH -> 0 noop before GEOADD on same key must pass: {:?}",
            sol_geo.violations
        );
    }

    #[test]
    fn l2_hgetex_getex_hsetex_set_ttl_option_rewrite_matching() {
        let bs = |xs: &[&str]| -> Vec<ByteStr> { xs.iter().map(|&s| ByteStr::from(s)).collect() };

        // HGETEX option-specific propagation rules (Valkey src/t_hash.c:2042-2185).
        assert!(hgetex_allows_rec_cmd(
            &bs(&["h:0", "PERSIST", "FIELDS", "1", "f1"]),
            "HPERSIST"
        ));
        assert!(!hgetex_allows_rec_cmd(
            &bs(&["h:0", "PERSIST", "FIELDS", "1", "f1"]),
            "HDEL"
        ));
        assert!(!hgetex_allows_rec_cmd(
            &bs(&["h:0", "PERSIST", "FIELDS", "1", "f1"]),
            "HPEXPIREAT"
        ));
        assert!(hgetex_allows_rec_cmd(
            &bs(&["h:0", "EX", "60", "FIELDS", "1", "f1"]),
            "HPEXPIREAT"
        ));
        assert!(!hgetex_allows_rec_cmd(
            &bs(&["h:0", "EX", "60", "FIELDS", "1", "f1"]),
            "HDEL"
        ));
        assert!(hgetex_allows_rec_cmd(
            &bs(&["h:0", "EXAT", "1", "FIELDS", "1", "f1"]),
            "HDEL"
        ));
        assert!(hgetex_allows_rec_cmd(
            &bs(&["h:0", "PXAT", "1", "FIELDS", "1", "f1"]),
            "HPEXPIREAT"
        ));
        assert!(!hgetex_allows_rec_cmd(
            &bs(&["h:0", "FIELDS", "1", "f1"]),
            "HDEL"
        ));

        // GETEX option-specific propagation rules (Valkey src/t_string.c:380-433).
        assert!(getex_allows_rec_cmd(&bs(&["k:0", "PERSIST"]), "PERSIST"));
        assert!(!getex_allows_rec_cmd(&bs(&["k:0", "PERSIST"]), "DEL"));
        assert!(!getex_allows_rec_cmd(&bs(&["k:0", "PERSIST"]), "PEXPIREAT"));
        assert!(getex_allows_rec_cmd(
            &bs(&["k:0", "PX", "500"]),
            "PEXPIREAT"
        ));
        assert!(!getex_allows_rec_cmd(&bs(&["k:0", "PX", "500"]), "DEL"));
        assert!(getex_allows_rec_cmd(&bs(&["k:0", "EXAT", "1"]), "DEL"));
        assert!(getex_allows_rec_cmd(
            &bs(&["k:0", "EXAT", "1"]),
            "PEXPIREAT"
        ));
        assert!(!getex_allows_rec_cmd(&bs(&["k:0"]), "DEL"));

        // HSETEX option-specific propagation rules (Valkey src/t_hash.c:1870-1976).
        let rec_pxat = bs(&["h:0", "PXAT", "9999999", "FIELDS", "1", "f1", "v1"]);
        let rec_keep = bs(&["h:0", "KEEPTTL", "FIELDS", "1", "f1", "v1"]);
        let rec_plain = bs(&["h:0", "FIELDS", "1", "f1", "v1"]);
        let rec_hdel = bs(&["h:0", "f1"]);
        assert!(!hsetex_allows_rec_cmd(
            &bs(&["h:0", "KEEPTTL", "FIELDS", "1", "f1", "v1"]),
            "HDEL",
            &rec_hdel
        ));
        assert!(hsetex_allows_rec_cmd(
            &bs(&["h:0", "KEEPTTL", "FIELDS", "1", "f1", "v1"]),
            "HSETEX",
            &rec_keep
        ));
        assert!(!hsetex_allows_rec_cmd(
            &bs(&["h:0", "EX", "60", "FIELDS", "1", "f1", "v1"]),
            "HDEL",
            &rec_hdel
        ));
        assert!(hsetex_allows_rec_cmd(
            &bs(&["h:0", "EX", "60", "FIELDS", "1", "f1", "v1"]),
            "HSETEX",
            &rec_pxat
        ));
        assert!(hsetex_allows_rec_cmd(
            &bs(&["h:0", "EXAT", "1", "FIELDS", "1", "f1", "v1"]),
            "HDEL",
            &rec_hdel
        ));
        assert!(!hsetex_allows_rec_cmd(
            &bs(&["h:0", "FIELDS", "1", "f1", "v1"]),
            "HDEL",
            &rec_hdel
        ));
        assert!(hsetex_allows_rec_cmd(
            &bs(&["h:0", "FIELDS", "1", "f1", "v1"]),
            "HSETEX",
            &rec_plain
        ));

        // SET option-specific DEL rule.
        assert!(!set_allows_del(&bs(&["k:0", "v"])));
        assert!(!set_allows_del(&bs(&["k:0", "v", "EX", "10"])));
        assert!(set_allows_del(&bs(&["k:0", "v", "EXAT", "1"])));
        assert!(set_allows_del(&bs(&["k:0", "v", "PXAT", "1"])));

        // End-to-end seed_17 regression: dynamic EVAL pcall where `HGETEX h:0 PERSIST FIELDS 2 f1 f0`
        // is a non-mutating read (`f1` has no TTL) followed by `HDEL h:0 f1 f1` emitting `HDEL h:0 f1`.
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
                    &["HSET", "h:0", "f1", "v1"],
                ),
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["HDEL", "h:0", "f1"],
                ),
            ],
        );
        let script = "--dst_dyn:pcall\nlocal out = {}\nout[1] = server.pcall('HGETEX', KEYS[1], ARGV[1], ARGV[2], ARGV[3], ARGV[4], ARGV[5])\nout[2] = server.pcall('HDEL', KEYS[2], ARGV[6], ARGV[7])\nreturn out";
        run.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "HSET",
                &["h:0", "f1", "v1"],
                ClientOutcome::Ok,
                Some(RespValue::Int { val: 1 }),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c1",
                2,
                "EVAL",
                &[
                    script, "2", "h:0", "h:0", "PERSIST", "FIELDS", "2", "f1", "f0", "f1", "f1",
                ],
                ClientOutcome::Ok,
                Some(RespValue::Array {
                    elements: vec![
                        RespValue::Array {
                            elements: vec![
                                RespValue::Bulk {
                                    val: ByteStr::from("v1"),
                                },
                                RespValue::Nil,
                            ],
                        },
                        RespValue::Int { val: 1 },
                    ],
                }),
                190,
                Some(210),
            ),
        ];
        let sol = run_solver(&run);
        assert!(
            sol.violations.is_empty(),
            "HGETEX PERSIST noop before HDEL on same hash key must not steal HDEL trace record: {:?}",
            sol.violations
        );

        // End-to-end seed_3032/3178 regression: MULTI containing an already-expired `HSETEX`
        // (`EXAT <past>`, `changes == 0`, 0 trace records, returns `1`) followed by a live
        // `HSETEX` on the same key and field (`PX 5000`, emits `HSETEX ... PXAT ...`).
        // The already-expired sub-op must NOT steal the live sub-op's trace record!
        let mut run_hsetex = mk_run(None);
        let past_exat_s = ((SHADOW_EPOCH_MS - 1_000) / 1_000).to_string();
        let future_pxat_ms = (SHADOW_EPOCH_MS + 5_200).to_string();
        run_hsetex.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    200_000,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    &[
                        "HSETEX",
                        "h:0",
                        "PXAT",
                        &future_pxat_ms,
                        "FIELDS",
                        "1",
                        "f0",
                        "live_v",
                    ],
                ),
            ],
        );
        run_hsetex.client_ops = vec![ClientHistoryRecord {
            op_id: 1,
            attempt: 1,
            worker_id: 1,
            pipe_id: None,
            target_node: "n1".into(),
            conn_id: "c1".into(),
            wire_seq: Some(3),
            slot: None,
            db: 0,
            cmd: ByteStr::from("MULTI"),
            args: vec![],
            sub_ops: Some(vec![
                SubOpRecord {
                    wire_seq: 1,
                    cmd: ByteStr::from("HSETEX"),
                    args: bs(&["h:0", "EXAT", &past_exat_s, "FIELDS", "1", "f0", "dead_v"]),
                    slot: None,
                    queue_reply: Some(RespValue::Status {
                        val: ByteStr::from("QUEUED"),
                    }),
                },
                SubOpRecord {
                    wire_seq: 2,
                    cmd: ByteStr::from("HSETEX"),
                    args: bs(&["h:0", "PX", "5000", "FIELDS", "1", "f0", "live_v"]),
                    slot: None,
                    queue_reply: Some(RespValue::Status {
                        val: ByteStr::from("QUEUED"),
                    }),
                },
            ]),
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(RespValue::Array {
                elements: vec![RespValue::Int { val: 1 }, RespValue::Int { val: 1 }],
            }),
            invoke_us: 190_000,
            complete_us: Some(210_000),
            disconnect_us: None,
        }];
        let sol_hsetex = run_solver(&run_hsetex);
        assert!(
            sol_hsetex.violations.is_empty(),
            "already-expired HSETEX (changes==0) must not steal subsequent live HSETEX trace record: {:?}",
            sol_hsetex.violations
        );
    }

    #[test]
    fn bootstrap_xreadgroup_matches_propagated_xclaim_and_xgroup_setid_only() {
        let mut run = mk_run(None);
        run.workload
            .bootstrap
            .init_commands
            .push(dst_schema::InitCmdSpec {
                target: dst_schema::EndpointSelector::Node {
                    node_id: "n1".into(),
                },
                argv: vec![
                    "XREADGROUP",
                    "GROUP",
                    "g0",
                    "c0",
                    "COUNT",
                    "2",
                    "STREAMS",
                    "st:0",
                    ">",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
                reapply_on_run_id_change: false,
            });
        let mut xgroup_rec = mk_trace_mutate(
            3,
            100,
            0,
            MutateCause::Client,
            Some("boot1"),
            Some(7),
            &["XGROUP", "SETID", "st:0", "g0", "1-0", "ENTRIESREAD", "1"],
        );
        if let NodeTracePayload::Mutate(m) = &mut xgroup_rec.payload {
            m.tx_index = 1;
        }
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    2,
                    100,
                    0,
                    MutateCause::Client,
                    Some("boot1"),
                    Some(7),
                    &[
                        "XCLAIM",
                        "st:0",
                        "g0",
                        "c0",
                        "0",
                        "1-0",
                        "TIME",
                        "100",
                        "RETRYCOUNT",
                        "1",
                        "FORCE",
                        "JUSTID",
                    ],
                ),
                xgroup_rec,
            ],
        );
        let sol_ok = run_solver(&run);
        assert!(
            sol_ok.violations.is_empty(),
            "declared bootstrap XREADGROUP should match propagated XCLAIM + XGROUP SETID: {:?}",
            sol_ok.violations
        );

        // An undeclared stream key on boot1 must still be flagged as unmatched cause=client.
        let mut run_bad = run.clone();
        run_bad
            .node_traces
            .get_mut("n1")
            .unwrap()
            .push(mk_trace_mutate(
                4,
                110,
                0,
                MutateCause::Client,
                Some("boot1"),
                Some(8),
                &[
                    "XCLAIM",
                    "st:other",
                    "g0",
                    "c0",
                    "0",
                    "1-0",
                    "TIME",
                    "110",
                    "RETRYCOUNT",
                    "1",
                    "FORCE",
                    "JUSTID",
                ],
            ));
        let sol_bad = run_solver(&run_bad);
        assert!(
            sol_bad
                .violations
                .iter()
                .any(|v| v.invariant == "Linearizable"
                    && v.message.contains("unmatched cause=client")),
            "undeclared stream key must still trigger unmatched cause=client: {:?}",
            sol_bad.violations
        );
    }

    #[test]
    fn pr4961_stream_createconsumer_propagation_order_multi_and_blocking_wakeup() {
        let mut run = mk_run(None);
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                // Setup: create stream `s1` with 1 entry and group `g1`.
                mk_trace_mutate(
                    1,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["XADD", "s1", "1-0", "f", "v"],
                ),
                mk_trace_mutate(
                    2,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["XGROUP", "CREATE", "s1", "g1", "0"],
                ),
                // MULTI (wire_seq=3) covering all new Valkey #4961 propagation shapes:
                // 0. XREADGROUP NOACK delivering 1-0 on new consumer `c_noack`:
                //    `XGROUP SETID` FIRST, then `XGROUP CREATECONSUMER`!
                mk_trace_mutate(
                    3,
                    300,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    &["XGROUP", "SETID", "s1", "g1", "1-0", "ENTRIESREAD", "1"],
                ),
                mk_trace_mutate(
                    4,
                    300,
                    1,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_noack"],
                ),
                // 1. Non-NOACK XREADGROUP `>` returning Nil on new consumer `c_nil`:
                //    `XGROUP CREATECONSUMER`.
                mk_trace_mutate(
                    5,
                    300,
                    2,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_nil"],
                ),
                // 2. Non-NOACK XREADGROUP `0-0` history read on new consumer `c_hist`:
                //    `XGROUP CREATECONSUMER`.
                mk_trace_mutate(
                    6,
                    300,
                    3,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_hist"],
                ),
                // 3. Empty XCLAIM on new consumer `c_claim` -> `XGROUP CREATECONSUMER`.
                mk_trace_mutate(
                    7,
                    300,
                    4,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_claim"],
                ),
                // 4. Empty XCLAIM with LASTID on new consumer `c_claim2` -> `SETID` then `CREATECONSUMER`.
                mk_trace_mutate(
                    8,
                    300,
                    5,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    &["XGROUP", "SETID", "s1", "g1", "1-0", "ENTRIESREAD", "1"],
                ),
                mk_trace_mutate(
                    9,
                    300,
                    6,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_claim2"],
                ),
                // 5. Standalone non-NOACK empty XREADGROUP -> Nil on new consumer `c_solo`.
                mk_trace_mutate(
                    10,
                    400,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(4),
                    &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_solo"],
                ),
                // 6. Blocking XREADGROUP BLOCK 500 on new consumer `c_blk` (c2, wire_seq=1):
                //    EU #1 at block-entry emits `XGROUP CREATECONSUMER`, then c1 runs XADD 2-0,
                //    then EU #2 at unblock re-execution emits `XCLAIM` + `XGROUP SETID` at the
                //    SAME `(c2, wire_seq=1)`!
                mk_trace_mutate(
                    11,
                    510,
                    0,
                    MutateCause::Client,
                    Some("c2"),
                    Some(1),
                    &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_blk"],
                ),
                mk_trace_mutate(
                    12,
                    550,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(5),
                    &["XADD", "s1", "2-0", "k", "w"],
                ),
                mk_trace_mutate(
                    13,
                    560,
                    0,
                    MutateCause::Client,
                    Some("c2"),
                    Some(1),
                    &[
                        "XCLAIM",
                        "s1",
                        "g1",
                        "c_blk",
                        "0",
                        "2-0",
                        "TIME",
                        "1700000000560",
                        "RETRYCOUNT",
                        "1",
                        "FORCE",
                        "JUSTID",
                        "LASTID",
                        "2-0",
                    ],
                ),
                mk_trace_mutate(
                    14,
                    560,
                    1,
                    MutateCause::Client,
                    Some("c2"),
                    Some(1),
                    &["XGROUP", "SETID", "s1", "g1", "2-0", "ENTRIESREAD", "2"],
                ),
            ],
        );

        let mk_sub = |cmd: &str, args: &[&str]| dst_schema::SubOpRecord {
            wire_seq: 0,
            cmd: ByteStr::from(cmd),
            args: args.iter().map(|&s| ByteStr::from(s)).collect(),
            slot: None,
            queue_reply: None,
        };
        let entry_arr = |id: &str, f: &str, v: &str| RespValue::Array {
            elements: vec![
                RespValue::Bulk {
                    val: ByteStr::from(id),
                },
                RespValue::Array {
                    elements: vec![
                        RespValue::Bulk {
                            val: ByteStr::from(f),
                        },
                        RespValue::Bulk {
                            val: ByteStr::from(v),
                        },
                    ],
                },
            ],
        };
        let xread_stream_reply = |key: &str, entries: Vec<RespValue>| RespValue::Array {
            elements: vec![RespValue::Array {
                elements: vec![
                    RespValue::Bulk {
                        val: ByteStr::from(key),
                    },
                    RespValue::Array { elements: entries },
                ],
            }],
        };

        let mut multi_op = mk_op(
            3,
            "c1",
            3,
            "MULTI",
            &[],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![
                    xread_stream_reply("s1", vec![entry_arr("1-0", "f", "v")]),
                    RespValue::Nil,
                    xread_stream_reply("s1", vec![]),
                    RespValue::Array { elements: vec![] },
                    RespValue::Array { elements: vec![] },
                ],
            }),
            290,
            Some(310),
        );
        multi_op.sub_ops = Some(vec![
            mk_sub(
                "XREADGROUP",
                &["GROUP", "g1", "c_noack", "NOACK", "STREAMS", "s1", ">"],
            ),
            mk_sub(
                "XREADGROUP",
                &["GROUP", "g1", "c_nil", "STREAMS", "s1", ">"],
            ),
            mk_sub(
                "XREADGROUP",
                &["GROUP", "g1", "c_hist", "STREAMS", "s1", "0-0"],
            ),
            mk_sub("XCLAIM", &["s1", "g1", "c_claim", "0", "9-0"]),
            mk_sub(
                "XCLAIM",
                &["s1", "g1", "c_claim2", "0", "9-0", "LASTID", "1-0"],
            ),
        ]);

        run.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "XADD",
                &["s1", "1-0", "f", "v"],
                ClientOutcome::Ok,
                Some(RespValue::Bulk {
                    val: ByteStr::from("1-0"),
                }),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c1",
                2,
                "XGROUP",
                &["CREATE", "s1", "g1", "0"],
                ClientOutcome::Ok,
                Some(ok_status()),
                190,
                Some(210),
            ),
            multi_op,
            mk_op(
                4,
                "c1",
                4,
                "XREADGROUP",
                &["GROUP", "g1", "c_solo", "STREAMS", "s1", ">"],
                ClientOutcome::Ok,
                Some(RespValue::Nil),
                390,
                Some(410),
            ),
            mk_op(
                5,
                "c2",
                1,
                "XREADGROUP",
                &["GROUP", "g1", "c_blk", "BLOCK", "500", "STREAMS", "s1", ">"],
                ClientOutcome::Ok,
                Some(xread_stream_reply("s1", vec![entry_arr("2-0", "k", "w")])),
                500,
                Some(570),
            ),
            mk_op(
                6,
                "c1",
                5,
                "XADD",
                &["s1", "2-0", "k", "w"],
                ClientOutcome::Ok,
                Some(RespValue::Bulk {
                    val: ByteStr::from("2-0"),
                }),
                540,
                Some(555),
            ),
        ];

        let sol = run_solver(&run);
        assert!(
            sol.violations.is_empty(),
            "Valkey #4961 propagation orders (SETID->CREATECONSUMER, empty XREADGROUP/XCLAIM, and blocking preamble+wakeup) must pass: {:?}",
            sol.violations
        );
    }

    #[test]
    fn blocking_xreadgroup_swapdb_double_createconsumer_preamble_passes() {
        // Regression for Stage B replication_dynamic_tx_lua seeds 121 & 124:
        // A blocking `XREADGROUP GROUP g1 c_blk COUNT 1 BLOCK 300 STREAMS s1 >` creates `c_blk`
        // before blocking on DB 0, then `SWAPDB 0 1` wakes blocked stream clients to re-probe on
        // the swapped DB 0 (emitting a second `XGROUP CREATECONSUMER` EU with the same wire_seq),
        // and then times out returning Nil.
        let mut run = mk_run(None);
        let mut db1_xadd = mk_trace_mutate(
            3,
            250,
            0,
            MutateCause::Client,
            Some("c1"),
            Some(3),
            &["XADD", "s1", "1-0", "f", "v"],
        );
        if let NodeTracePayload::Mutate(m) = &mut db1_xadd.payload {
            m.db = 1;
        }
        let mut db1_xgroup = mk_trace_mutate(
            4,
            260,
            0,
            MutateCause::Client,
            Some("c1"),
            Some(4),
            &["XGROUP", "CREATE", "s1", "g1", "$"],
        );
        if let NodeTracePayload::Mutate(m) = &mut db1_xgroup.payload {
            m.db = 1;
        }
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(0),
                mk_trace_mutate(
                    1,
                    100,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["XADD", "s1", "1-0", "f", "v"],
                ),
                mk_trace_mutate(
                    2,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["XGROUP", "CREATE", "s1", "g1", "$"],
                ),
                db1_xadd,
                db1_xgroup,
                // First CREATECONSUMER on DB 0 before blocking.
                mk_trace_mutate(
                    5,
                    350,
                    0,
                    MutateCause::Client,
                    Some("c2"),
                    Some(1),
                    &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_blk"],
                ),
                // SWAPDB wakes blocked stream client c2 on the swapped DB 0.
                mk_trace_mutate(
                    6,
                    400,
                    0,
                    MutateCause::Client,
                    Some("c3"),
                    Some(1),
                    &["SWAPDB", "0", "1"],
                ),
                // Second CREATECONSUMER on the swapped DB 0 under the exact same (c2, wire_seq=1).
                mk_trace_mutate(
                    7,
                    410,
                    0,
                    MutateCause::Client,
                    Some("c2"),
                    Some(1),
                    &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_blk"],
                ),
            ],
        );

        let mut op3 = mk_op(
            3,
            "c1",
            3,
            "XADD",
            &["s1", "1-0", "f", "v"],
            ClientOutcome::Ok,
            Some(RespValue::Bulk {
                val: ByteStr::from("1-0"),
            }),
            245,
            Some(255),
        );
        op3.db = 1;
        let mut op4 = mk_op(
            4,
            "c1",
            4,
            "XGROUP",
            &["CREATE", "s1", "g1", "$"],
            ClientOutcome::Ok,
            Some(ok_status()),
            258,
            Some(265),
        );
        op4.db = 1;

        run.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "XADD",
                &["s1", "1-0", "f", "v"],
                ClientOutcome::Ok,
                Some(RespValue::Bulk {
                    val: ByteStr::from("1-0"),
                }),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c1",
                2,
                "XGROUP",
                &["CREATE", "s1", "g1", "$"],
                ClientOutcome::Ok,
                Some(ok_status()),
                190,
                Some(210),
            ),
            op3,
            op4,
            mk_op(
                5,
                "c2",
                1,
                "XREADGROUP",
                &[
                    "GROUP", "g1", "c_blk", "COUNT", "1", "BLOCK", "300", "STREAMS", "s1", ">",
                ],
                ClientOutcome::Ok,
                Some(RespValue::Nil),
                340,
                Some(660),
            ),
            mk_op(
                6,
                "c3",
                1,
                "SWAPDB",
                &["0", "1"],
                ClientOutcome::Ok,
                Some(ok_status()),
                395,
                Some(405),
            ),
        ];

        let sol = run_solver(&run);
        assert!(
            sol.violations.is_empty(),
            "double CREATECONSUMER from blocking XREADGROUP woken by SWAPDB must pass: {:?}",
            sol.violations
        );

        // Negative control: if a non-XREADGROUP op carries duplicate CREATECONSUMER wire coords,
        // it must STILL fail.
        let mut bad_run = run;
        bad_run.client_ops[4].cmd = ByteStr::from("SET");
        bad_run.client_ops[4].args = vec![ByteStr::from("k"), ByteStr::from("v")];
        let bad_sol = run_solver(&bad_run);
        assert!(
            bad_sol
                .violations
                .iter()
                .any(|v| v.message.contains("non-XREADGROUP")),
            "duplicate wire coords on non-XREADGROUP op must still fail: {:?}",
            bad_sol.violations
        );
    }

    #[test]
    fn xautoclaim_dangling_pel_cross_consumer_with_createconsumer_linearizes() {
        // Exercises Valkey t_stream.c:3618 + #4961:
        // c1 reads 1000-0 into PEL -> XDEL removes 1000-0 -> new consumer c2 calls XAUTOCLAIM.
        // Valkey propagates:
        //   1. XCLAIM st:0 g0 c1 0 1000-0 ... (carries OLD consumer c1!)
        //   2. XGROUP CREATECONSUMER st:0 g0 c2 (since arraylen == 0 && consumer_created!)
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
                    &["XADD", "st:0", "1000-0", "f", "v1"],
                ),
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["XGROUP", "CREATE", "st:0", "g0", "0"],
                ),
                mk_trace_mutate(
                    4,
                    300,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    &[
                        "XCLAIM",
                        "st:0",
                        "g0",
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
                ),
                mk_trace_mutate(
                    5,
                    400,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(4),
                    &["XDEL", "st:0", "1000-0"],
                ),
                mk_trace_mutate(
                    6,
                    500,
                    0,
                    MutateCause::Client,
                    Some("c2"),
                    Some(1),
                    &[
                        "XCLAIM",
                        "st:0",
                        "g0",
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
                ),
                mk_trace_mutate(
                    7,
                    500,
                    1,
                    MutateCause::Client,
                    Some("c2"),
                    Some(1),
                    &["XGROUP", "CREATECONSUMER", "st:0", "g0", "c2"],
                ),
            ],
        );
        run.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "XADD",
                &["st:0", "1000-0", "f", "v1"],
                ClientOutcome::Ok,
                Some(bulk("1000-0")),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c1",
                2,
                "XGROUP",
                &["CREATE", "st:0", "g0", "0"],
                ClientOutcome::Ok,
                Some(ok_status()),
                190,
                Some(210),
            ),
            mk_op(
                3,
                "c1",
                3,
                "XREADGROUP",
                &["GROUP", "g0", "c1", "STREAMS", "st:0", ">"],
                ClientOutcome::Ok,
                Some(RespValue::Array {
                    elements: vec![RespValue::Array {
                        elements: vec![
                            bulk("st:0"),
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
                }),
                290,
                Some(310),
            ),
            mk_op(
                4,
                "c1",
                4,
                "XDEL",
                &["st:0", "1000-0"],
                ClientOutcome::Ok,
                Some(RespValue::Int { val: 1 }),
                390,
                Some(410),
            ),
            mk_op(
                5,
                "c2",
                1,
                "XAUTOCLAIM",
                &["st:0", "g0", "c2", "0", "0-0", "COUNT", "2"],
                ClientOutcome::Ok,
                Some(RespValue::Array {
                    elements: vec![
                        bulk("0-0"),
                        RespValue::Array { elements: vec![] },
                        RespValue::Array {
                            elements: vec![bulk("1000-0")],
                        },
                    ],
                }),
                490,
                Some(510),
            ),
        ];
        let sol = run_solver(&run);
        assert!(
            sol.violations.is_empty(),
            "cross-consumer dangling PEL XAUTOCLAIM + #4961 CREATECONSUMER must linearize: {:?}",
            sol.violations
        );

        // Regression for Stage A (seed_1 / seed_10 op=264):
        // 1. Standalone no-op XAUTOCLAIM returning `["0-0", [], []]` for an existing consumer
        //    propagates 0 trace records and must NOT trigger "acked write missing from node_trace".
        // 2. Inside MULTI, a no-op XAUTOCLAIM followed by XREADGROUP on the same (key, group)
        //    must NOT steal XREADGROUP's propagated `XCLAIM` trace record.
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
                    &["XADD", "st:0", "1000-0", "f", "v1"],
                ),
                mk_trace_mutate(
                    3,
                    200,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    &["XGROUP", "CREATE", "st:0", "g1", "0"],
                ),
                mk_trace_mutate(
                    4,
                    250,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    &["XGROUP", "CREATECONSUMER", "st:0", "g1", "c1"],
                ),
                // MULTI op 5 emits ONLY XREADGROUP's XCLAIM (XAUTOCLAIM before it was a no-op).
                mk_trace_mutate(
                    5,
                    400,
                    0,
                    MutateCause::Client,
                    Some("c1"),
                    Some(5),
                    &[
                        "XCLAIM",
                        "st:0",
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
                ),
            ],
        );
        let empty_ac_reply = RespValue::Array {
            elements: vec![
                bulk("0-0"),
                RespValue::Array { elements: vec![] },
                RespValue::Array { elements: vec![] },
            ],
        };
        let xrg_reply = RespValue::Array {
            elements: vec![RespValue::Array {
                elements: vec![
                    bulk("st:0"),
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
        run2.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "XADD",
                &["st:0", "1000-0", "f", "v1"],
                ClientOutcome::Ok,
                Some(bulk("1000-0")),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c1",
                2,
                "XGROUP",
                &["CREATE", "st:0", "g1", "0"],
                ClientOutcome::Ok,
                Some(ok_status()),
                190,
                Some(210),
            ),
            mk_op(
                3,
                "c1",
                3,
                "XGROUP",
                &["CREATECONSUMER", "st:0", "g1", "c1"],
                ClientOutcome::Ok,
                Some(RespValue::Int { val: 1 }),
                240,
                Some(260),
            ),
            // Standalone no-op XAUTOCLAIM (0 trace records).
            mk_op(
                4,
                "c1",
                4,
                "XAUTOCLAIM",
                &["st:0", "g1", "c1", "0", "0-0", "COUNT", "2"],
                ClientOutcome::Ok,
                Some(empty_ac_reply.clone()),
                290,
                Some(310),
            ),
            // MULTI: no-op XAUTOCLAIM followed by mutating XREADGROUP.
            {
                let mut multi_op = mk_op(
                    5,
                    "c1",
                    5,
                    "MULTI",
                    &[],
                    ClientOutcome::Ok,
                    Some(RespValue::Array {
                        elements: vec![empty_ac_reply, xrg_reply],
                    }),
                    390,
                    Some(410),
                );
                multi_op.sub_ops = Some(vec![
                    SubOpRecord {
                        wire_seq: 6,
                        cmd: ByteStr::from("XAUTOCLAIM"),
                        args: ["st:0", "g1", "c1", "0", "0-0", "COUNT", "2"]
                            .into_iter()
                            .map(ByteStr::from)
                            .collect(),
                        slot: None,
                        queue_reply: Some(RespValue::Status {
                            val: ByteStr::from("QUEUED"),
                        }),
                    },
                    SubOpRecord {
                        wire_seq: 7,
                        cmd: ByteStr::from("XREADGROUP"),
                        args: ["GROUP", "g1", "c1", "COUNT", "2", "STREAMS", "st:0", ">"]
                            .into_iter()
                            .map(ByteStr::from)
                            .collect(),
                        slot: None,
                        queue_reply: Some(RespValue::Status {
                            val: ByteStr::from("QUEUED"),
                        }),
                    },
                ]);
                multi_op
            },
        ];
        let sol2 = run_solver(&run2);
        assert!(
            sol2.violations.is_empty(),
            "no-op XAUTOCLAIM standalone and inside MULTI before XREADGROUP must pass: {:?}",
            sol2.violations
        );
    }
}
