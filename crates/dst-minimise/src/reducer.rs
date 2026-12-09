// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Clean-room BSD-3-Clause hierarchical 4-phase parallel `ddmin` test-case reducer
//! with canonical SHA-256 memoization and schema pre-flight filtering.

use crate::ops_shrink::{count_script_steps, shrink_explicit_ops};
use crate::signature::{extract_signature, matches_signature};
use crate::{
    CandidateEvaluator, EvalOutcome, FailureSignature, MinimiseConfig, MinimiseResult,
    MinimiseSummary,
};
use dst_schema::{
    AtomTrigger, ClientDirectiveSpec, ClientHistoryRecord, FaultAction, FaultAtom, FaultNodeRef,
    FaultSchedule, ObserverPoolSpec, WorkloadSpec,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// Minimum horizon step granularity in milliseconds for Phase B binary search.
const HORIZON_BINARY_SEARCH_GRANULARITY_MS: u64 = 50;

/// Computes the canonical SHA-256 digest of a serialized `(WorkloadSpec, FaultSchedule)` pair.
pub fn candidate_hash(
    workload: &WorkloadSpec,
    schedule: &FaultSchedule,
) -> Result<[u8; 32], String> {
    let w_bytes = serde_json::to_vec(workload).map_err(|e| format!("serialize workload: {e}"))?;
    let s_bytes = serde_json::to_vec(schedule).map_err(|e| format!("serialize schedule: {e}"))?;
    let mut hasher = Sha256::new();
    hasher.update((w_bytes.len() as u64).to_le_bytes());
    hasher.update(&w_bytes);
    hasher.update((s_bytes.len() as u64).to_le_bytes());
    hasher.update(&s_bytes);
    Ok(hasher.finalize().into())
}

/// Partitions `0..len` into `n.clamp(1, len)` contiguous non-empty half-open index ranges.
pub(crate) fn partition_ranges(len: usize, n: usize) -> Vec<(usize, usize)> {
    if len == 0 {
        return Vec::new();
    }
    let k = n.clamp(1, len);
    let base = len / k;
    let rem = len % k;
    let mut out = Vec::with_capacity(k);
    let mut start = 0usize;
    for i in 0..k {
        let size = base + usize::from(i < rem);
        out.push((start, start + size));
        start += size;
    }
    out
}

/// Returns all parent atom IDs referenced by `atom` via `AtomChain` or `SameAsAtom`.
fn referenced_atom_ids(atom: &FaultAtom) -> Vec<u32> {
    let mut refs = Vec::new();
    match &atom.trigger {
        AtomTrigger::AtomChain { ref_id, .. } => refs.push(*ref_id),
        AtomTrigger::DiskEvent {
            node: FaultNodeRef::SameAsAtom { ref_id },
            ..
        }
        | AtomTrigger::InfoEdge {
            node: FaultNodeRef::SameAsAtom { ref_id },
            ..
        }
        | AtomTrigger::NodeLifecycle {
            node: FaultNodeRef::SameAsAtom { ref_id },
            ..
        } => refs.push(*ref_id),
        AtomTrigger::Time { .. }
        | AtomTrigger::DiskEvent { .. }
        | AtomTrigger::InfoEdge { .. }
        | AtomTrigger::NodeLifecycle { .. } => {}
    }
    if let Some(FaultNodeRef::SameAsAtom { ref_id }) = atom.action.target_node_ref() {
        refs.push(*ref_id);
    }
    refs
}

/// Returns a mutable reference to the target node selector of a single-node [`FaultAction`].
fn target_node_ref_mut(action: &mut FaultAction) -> Option<&mut FaultNodeRef> {
    match action {
        FaultAction::Crash { target, .. }
        | FaultAction::Restart { target }
        | FaultAction::DiskStall { target, .. }
        | FaultAction::DiskDelay { target, .. }
        | FaultAction::DiskErrno { target, .. }
        | FaultAction::ProcessPause { target, .. }
        | FaultAction::ClockJump { target, .. }
        | FaultAction::ClockSkew { target, .. }
        | FaultAction::SocketIoFault { target, .. }
        | FaultAction::ValkeyAdmin { target, .. } => Some(target),
        FaultAction::NetworkPartition { .. } | FaultAction::ClientDirective { .. } => None,
    }
}

/// Remaps `FaultNodeRef::SameAsAtom { ref_id }` through `id_map`.
fn remap_node_ref(nref: &mut FaultNodeRef, id_map: &BTreeMap<u32, u32>) {
    if let FaultNodeRef::SameAsAtom { ref_id } = nref {
        if let Some(&new_id) = id_map.get(ref_id) {
            *ref_id = new_id;
        }
    }
}

/// Removes `remove_ids` from `atoms`, transitively removing any atom that depends on a removed
/// atom via `AtomTrigger::AtomChain { ref_id }` or `FaultNodeRef::SameAsAtom { ref_id }`, and
/// densely renumbers surviving atoms `1..=M` while remapping all surviving `ref_id` references.
pub fn remove_atoms_with_closure(
    atoms: &[FaultAtom],
    remove_ids: &BTreeSet<u32>,
) -> Vec<FaultAtom> {
    let mut dropped: BTreeSet<u32> = remove_ids.clone();
    loop {
        let mut changed = false;
        for atom in atoms {
            if dropped.contains(&atom.id) {
                continue;
            }
            if referenced_atom_ids(atom)
                .iter()
                .any(|rid| dropped.contains(rid))
            {
                dropped.insert(atom.id);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut id_map: BTreeMap<u32, u32> = BTreeMap::new();
    let mut next_id = 1u32;
    for atom in atoms {
        if !dropped.contains(&atom.id) {
            id_map.insert(atom.id, next_id);
            next_id = next_id.saturating_add(1);
        }
    }

    let mut out = Vec::with_capacity(id_map.len());
    for atom in atoms {
        let Some(&new_id) = id_map.get(&atom.id) else {
            continue;
        };
        let mut cloned = atom.clone();
        cloned.id = new_id;
        match &mut cloned.trigger {
            AtomTrigger::AtomChain { ref_id, .. } => {
                if let Some(&mapped) = id_map.get(ref_id) {
                    *ref_id = mapped;
                }
            }
            AtomTrigger::DiskEvent { node, .. }
            | AtomTrigger::InfoEdge { node, .. }
            | AtomTrigger::NodeLifecycle { node, .. } => remap_node_ref(node, &id_map),
            AtomTrigger::Time { .. } => {}
        }
        if let Some(target) = target_node_ref_mut(&mut cloned.action) {
            remap_node_ref(target, &id_map);
        }
        out.push(cloned);
    }

    out
}

/// Shared evaluation, SHA-256 memoization, schema pre-flight filter, and parallel wave state.
pub(crate) struct EvalSession<'a, E: CandidateEvaluator> {
    eval: &'a E,
    sig: &'a FailureSignature,
    cfg: &'a MinimiseConfig,
    search_budget: usize,
    cache: Mutex<BTreeMap<[u8; 32], bool>>,
    evals_run: usize,
    cache_hits: usize,
    best_latest_fired_ms: Option<u64>,
    best_client_ops: Vec<ClientHistoryRecord>,
}

impl<'a, E: CandidateEvaluator> EvalSession<'a, E> {
    fn new(eval: &'a E, sig: &'a FailureSignature, cfg: &'a MinimiseConfig) -> Self {
        // Reserve one evaluation for Phase D determinism confirmation when enabled and feasible.
        let search_budget = if cfg.confirm_determinism && cfg.max_evals >= 2 {
            cfg.max_evals - 1
        } else {
            cfg.max_evals
        };
        Self {
            eval,
            sig,
            cfg,
            search_budget,
            cache: Mutex::new(BTreeMap::new()),
            evals_run: 0,
            cache_hits: 0,
            best_latest_fired_ms: None,
            best_client_ops: Vec::new(),
        }
    }

    fn record_baseline(
        &mut self,
        workload: &WorkloadSpec,
        schedule: &FaultSchedule,
        outcome: EvalOutcome,
    ) -> Result<(), String> {
        let hash = candidate_hash(workload, schedule)?;
        {
            let mut guard = self
                .cache
                .lock()
                .map_err(|_| "minimise cache mutex poisoned".to_owned())?;
            guard.insert(hash, true);
        }
        self.evals_run = 1;
        self.best_latest_fired_ms = outcome.latest_fired_atom_ms;
        self.best_client_ops = outcome.client_ops;
        Ok(())
    }

    pub(crate) fn has_budget(&self) -> bool {
        self.evals_run < self.search_budget
    }

    fn remaining_budget(&self) -> usize {
        self.search_budget.saturating_sub(self.evals_run)
    }

    /// Evaluates a single candidate with schema pre-flight filtering and SHA-256 caching.
    pub(crate) fn evaluate_single(
        &mut self,
        workload: &WorkloadSpec,
        schedule: &FaultSchedule,
    ) -> Result<bool, String> {
        let candidates = [(workload.clone(), schedule.clone())];
        Ok(self.evaluate_wave(&candidates)?.is_some())
    }

    /// Evaluates an ordered wave of candidate pairs in parallel batches of `cfg.jobs.max(1)`.
    ///
    /// - Candidates failing `dst_schema::validate_pair` are skipped without invoking `eval`.
    /// - Cached results are served directly from `Mutex<BTreeMap<[u8; 32], bool>>`.
    /// - Strictly respects `cfg.max_evals`.
    /// - Deterministically returns the lowest candidate index matching `self.sig`.
    pub(crate) fn evaluate_wave(
        &mut self,
        candidates: &[(WorkloadSpec, FaultSchedule)],
    ) -> Result<Option<usize>, String> {
        if candidates.is_empty() {
            return Ok(None);
        }

        let mut pending: Vec<(usize, [u8; 32])> = Vec::new();
        let mut seen_in_wave: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut first_cached_hit: Option<usize> = None;

        {
            let guard = self
                .cache
                .lock()
                .map_err(|_| "minimise cache mutex poisoned".to_owned())?;
            for (idx, (w, s)) in candidates.iter().enumerate() {
                if dst_schema::validate_pair(w, s).is_err() {
                    continue;
                }
                let hash = candidate_hash(w, s)?;
                if let Some(&matched) = guard.get(&hash) {
                    self.cache_hits += 1;
                    if matched {
                        first_cached_hit = Some(idx);
                        break;
                    }
                    continue;
                }
                if !seen_in_wave.insert(hash) {
                    self.cache_hits += 1;
                    continue;
                }
                pending.push((idx, hash));
            }
        }

        let jobs = self.cfg.jobs.max(1);
        let mut cursor = 0usize;
        while cursor < pending.len() && self.has_budget() {
            let batch_len = jobs
                .min(pending.len() - cursor)
                .min(self.remaining_budget());
            if batch_len == 0 {
                break;
            }
            let batch = &pending[cursor..cursor + batch_len];
            cursor += batch_len;

            let batch_results: Vec<(usize, [u8; 32], Result<EvalOutcome, String>)> =
                if batch.len() == 1 {
                    let (orig_idx, hash) = batch[0];
                    let (w, s) = &candidates[orig_idx];
                    vec![(orig_idx, hash, self.eval.evaluate(w, s))]
                } else {
                    let evaluator = self.eval;
                    std::thread::scope(|scope| {
                        let mut handles = Vec::with_capacity(batch.len());
                        for &(orig_idx, hash) in batch {
                            let (w, s) = &candidates[orig_idx];
                            handles.push((
                                orig_idx,
                                hash,
                                scope.spawn(move || evaluator.evaluate(w, s)),
                            ));
                        }
                        let mut out = Vec::with_capacity(handles.len());
                        for (orig_idx, hash, handle) in handles {
                            let res = match handle.join() {
                                Ok(r) => r,
                                Err(_) => Err("evaluator worker thread panicked".to_owned()),
                            };
                            out.push((orig_idx, hash, res));
                        }
                        out
                    })
                };

            let mut winner: Option<(usize, EvalOutcome)> = None;
            {
                let mut guard = self
                    .cache
                    .lock()
                    .map_err(|_| "minimise cache mutex poisoned".to_owned())?;
                for (orig_idx, hash, res) in batch_results {
                    self.evals_run += 1;
                    match res {
                        Ok(outcome) => {
                            let matched = matches_signature(self.sig, &outcome);
                            guard.insert(hash, matched);
                            if matched && winner.is_none() {
                                winner = Some((orig_idx, outcome));
                            }
                        }
                        Err(_) => {
                            guard.insert(hash, false);
                        }
                    }
                }
            }

            if let Some((win_idx, outcome)) = winner {
                self.best_latest_fired_ms = outcome.latest_fired_atom_ms;
                self.best_client_ops = outcome.client_ops;
                return Ok(Some(win_idx));
            }
        }

        Ok(first_cached_hit)
    }
}

/// Generic contiguous chunk-complement `ddmin` over `items`, retaining at least `min_len` elements.
pub(crate) fn ddmin_vec<T, E, F>(
    mut items: Vec<T>,
    min_len: usize,
    session: &mut EvalSession<'_, E>,
    mut build_candidate: F,
) -> Result<Vec<T>, String>
where
    T: Clone,
    E: CandidateEvaluator,
    F: FnMut(&[T]) -> (WorkloadSpec, FaultSchedule),
{
    if items.len() <= min_len || !session.has_budget() {
        return Ok(items);
    }

    // Fast path: test removing all items when empty is permitted.
    if min_len == 0 {
        let (w, s) = build_candidate(&[]);
        if session.evaluate_single(&w, &s)? {
            return Ok(Vec::new());
        }
    }

    let mut n = 2usize;
    while items.len() > min_len && session.has_budget() {
        let len = items.len();
        if len == 1 {
            if min_len == 0 {
                let (w, s) = build_candidate(&[]);
                if session.evaluate_single(&w, &s)? {
                    items.clear();
                }
            }
            break;
        }

        let k = n.min(len);
        let ranges = partition_ranges(len, k);
        let mut candidate_vecs: Vec<Vec<T>> = Vec::with_capacity(ranges.len());
        let mut candidate_pairs: Vec<(WorkloadSpec, FaultSchedule)> =
            Vec::with_capacity(ranges.len());

        for (start, end) in ranges {
            let mut complement = Vec::with_capacity(len - (end - start));
            complement.extend_from_slice(&items[..start]);
            complement.extend_from_slice(&items[end..]);
            if complement.len() < min_len {
                continue;
            }
            let pair = build_candidate(&complement);
            candidate_vecs.push(complement);
            candidate_pairs.push(pair);
        }

        if candidate_pairs.is_empty() {
            break;
        }

        if let Some(win_idx) = session.evaluate_wave(&candidate_pairs)? {
            items = candidate_vecs.swap_remove(win_idx);
            n = k.saturating_sub(1).max(2);
        } else {
            if k >= len {
                break;
            }
            n = k.saturating_mul(2).min(len);
        }
    }

    Ok(items)
}

/// Phase A: Fault-Atom DAG `ddmin` with transitive dependency closure and dense ID renumbering.
fn phase_a_shrink_atoms<E: CandidateEvaluator>(
    session: &mut EvalSession<'_, E>,
    best_workload: &WorkloadSpec,
    best_schedule: &mut FaultSchedule,
    phase_log: &mut Vec<String>,
) -> Result<(), String> {
    let start_atoms = best_schedule.atoms.len();
    if start_atoms == 0 || !session.has_budget() {
        phase_log.push(format!("phase_a: skipped ({start_atoms} atoms)"));
        return Ok(());
    }

    // Fast path: check if the bug reproduces with zero fault atoms.
    {
        let mut empty_sched = best_schedule.clone();
        empty_sched.atoms.clear();
        if session.evaluate_single(best_workload, &empty_sched)? {
            *best_schedule = empty_sched;
            phase_log.push(format!(
                "phase_a: atoms {start_atoms} -> 0 (empty schedule)"
            ));
            return Ok(());
        }
    }

    let mut n = 2usize;
    while !best_schedule.atoms.is_empty() && session.has_budget() {
        let len = best_schedule.atoms.len();
        if len == 1 {
            let mut empty_sched = best_schedule.clone();
            empty_sched.atoms.clear();
            if session.evaluate_single(best_workload, &empty_sched)? {
                *best_schedule = empty_sched;
            }
            break;
        }

        let k = n.min(len);
        let ranges = partition_ranges(len, k);
        let mut candidates: Vec<(WorkloadSpec, FaultSchedule)> = Vec::with_capacity(ranges.len());

        for (start, end) in ranges {
            let remove_ids: BTreeSet<u32> = best_schedule.atoms[start..end]
                .iter()
                .map(|a| a.id)
                .collect();
            let mut cand_sched = best_schedule.clone();
            cand_sched.atoms = remove_atoms_with_closure(&best_schedule.atoms, &remove_ids);
            candidates.push((best_workload.clone(), cand_sched));
        }

        if let Some(win_idx) = session.evaluate_wave(&candidates)? {
            *best_schedule = candidates[win_idx].1.clone();
            n = k.saturating_sub(1).max(2);
        } else {
            if k >= len {
                break;
            }
            n = k.saturating_mul(2).min(len);
        }
    }

    phase_log.push(format!(
        "phase_a: atoms {start_atoms} -> {}",
        best_schedule.atoms.len()
    ));
    Ok(())
}

/// Constructs a horizon-shrunk `(WorkloadSpec, FaultSchedule)` candidate at `new_fault_stop_ms`,
/// preserving `stop_time_ms = fault_stop_ms + tail`, syncing `workload.timing`, and clamping
/// surviving atoms' `window.until_ms` when required by the quiesce envelope.
fn build_horizon_candidate(
    workload: &WorkloadSpec,
    schedule: &FaultSchedule,
    tail_ms: u64,
    new_fault_stop_ms: u64,
) -> (WorkloadSpec, FaultSchedule) {
    let mut w = workload.clone();
    let mut s = schedule.clone();
    let new_stop_time_ms = new_fault_stop_ms.saturating_add(tail_ms);

    s.quiesce.fault_stop_ms = new_fault_stop_ms;
    s.quiesce.stop_time_ms = new_stop_time_ms;
    w.timing.fault_stop_ms = new_fault_stop_ms;
    w.timing.stop_time_ms = new_stop_time_ms;

    if !s.quiesce.no_quiesce {
        let settle_deadline = new_fault_stop_ms.saturating_sub(s.quiesce.settle_ms);
        let non_settle_deadline = new_fault_stop_ms
            .saturating_sub(s.quiesce.quiesce_lead_ms)
            .saturating_sub(100);
        for atom in &mut s.atoms {
            let limit = if atom.action.is_settle_sensitive() {
                settle_deadline
            } else {
                non_settle_deadline
            };
            let max_until = limit.saturating_sub(atom.window.delay_ms);
            if atom.window.until_ms > max_until {
                atom.window.until_ms = max_until;
            }
        }
    }

    (w, s)
}

/// Phase B1: binary-searches `quiesce.fault_stop_ms` downward while keeping `validate_pair` green.
fn phase_b_shrink_horizon<E: CandidateEvaluator>(
    session: &mut EvalSession<'_, E>,
    best_workload: &mut WorkloadSpec,
    best_schedule: &mut FaultSchedule,
    phase_log: &mut Vec<String>,
) -> Result<(), String> {
    if !session.has_budget() {
        return Ok(());
    }

    let q = best_schedule.quiesce;
    let orig_fault_stop = q.fault_stop_ms;
    let orig_stop_time = q.stop_time_ms;
    let tail_ms = orig_stop_time.saturating_sub(orig_fault_stop);

    let base_floor = q
        .fault_start_ms
        .saturating_add(q.settle_ms)
        .saturating_add(q.quiesce_lead_ms)
        .saturating_add(200);
    let fired_floor = session
        .best_latest_fired_ms
        .map(|t| t.saturating_add(q.settle_ms).saturating_add(200))
        .unwrap_or(0);
    let mut lo = base_floor.max(fired_floor);

    // Respect workload drain window: stop_time_ms - drain_lead_ms > start_ms.
    let min_stop_for_drain = best_workload
        .timing
        .start_ms
        .saturating_add(best_workload.timing.drain_lead_ms)
        .saturating_add(1);
    lo = lo.max(min_stop_for_drain.saturating_sub(tail_ms));

    // Respect surviving atoms' minimum required firing windows under quiesce.
    if !q.no_quiesce {
        for atom in &best_schedule.atoms {
            let min_until = match atom.trigger {
                AtomTrigger::Time { at_ms } => at_ms.max(atom.window.after_ms),
                _ => atom.window.after_ms,
            };
            let min_latest_fire = min_until.saturating_add(atom.window.delay_ms);
            let req_fault_stop = if atom.action.is_settle_sensitive() {
                min_latest_fire.saturating_add(q.settle_ms)
            } else {
                min_latest_fire
                    .saturating_add(q.quiesce_lead_ms)
                    .saturating_add(100)
            };
            lo = lo.max(req_fault_stop);
        }
    }

    let mut hi = orig_fault_stop;
    if lo >= hi {
        phase_log.push(format!(
            "phase_b_horizon: unchanged (fault_stop_ms={orig_fault_stop}, floor={lo})"
        ));
        return Ok(());
    }

    // Try the computed floor directly first; if it reproduces, finish in 1 eval.
    let (floor_w, floor_s) = build_horizon_candidate(best_workload, best_schedule, tail_ms, lo);
    if session.evaluate_single(&floor_w, &floor_s)? {
        *best_workload = floor_w;
        *best_schedule = floor_s;
        phase_log.push(format!(
            "phase_b_horizon: fault_stop_ms {orig_fault_stop} -> {} (stop_time_ms {} -> {})",
            best_schedule.quiesce.fault_stop_ms, orig_stop_time, best_schedule.quiesce.stop_time_ms
        ));
        return Ok(());
    }

    while hi.saturating_sub(lo) > HORIZON_BINARY_SEARCH_GRANULARITY_MS && session.has_budget() {
        let mid = lo + (hi - lo) / 2;
        if mid <= lo || mid >= hi {
            break;
        }
        let (cand_w, cand_s) = build_horizon_candidate(best_workload, best_schedule, tail_ms, mid);
        if session.evaluate_single(&cand_w, &cand_s)? {
            *best_workload = cand_w;
            *best_schedule = cand_s;
            hi = mid;
        } else {
            lo = mid;
        }
    }

    phase_log.push(format!(
        "phase_b_horizon: fault_stop_ms {orig_fault_stop} -> {} (stop_time_ms {} -> {})",
        best_schedule.quiesce.fault_stop_ms, orig_stop_time, best_schedule.quiesce.stop_time_ms
    ));
    Ok(())
}

/// Shrinks a numeric parameter toward `min_val` by testing `min_val` first, then repeatedly
/// halving on match.
fn shrink_u64_param<E, F>(
    mut cur: u64,
    min_val: u64,
    session: &mut EvalSession<'_, E>,
    mut try_val: F,
) -> Result<u64, String>
where
    E: CandidateEvaluator,
    F: FnMut(&mut EvalSession<'_, E>, u64) -> Result<bool, String>,
{
    if cur <= min_val || !session.has_budget() {
        return Ok(cur);
    }
    if try_val(session, min_val)? {
        return Ok(min_val);
    }
    while cur > min_val && session.has_budget() {
        let next = (cur / 2).max(min_val);
        if next == cur {
            break;
        }
        if try_val(session, next)? {
            cur = next;
        } else {
            break;
        }
    }
    Ok(cur)
}

/// Phase B2: halves numeric fault parameters on surviving atoms, followed by a quick
/// 1-minimal atom sweep.
fn phase_b_shrink_params<E: CandidateEvaluator>(
    session: &mut EvalSession<'_, E>,
    best_workload: &WorkloadSpec,
    best_schedule: &mut FaultSchedule,
    phase_log: &mut Vec<String>,
) -> Result<(), String> {
    let mut param_shrinks = 0usize;

    for idx in 0..best_schedule.atoms.len() {
        if !session.has_budget() {
            break;
        }

        // 1. window.delay_ms -> 0.
        let cur_delay = best_schedule.atoms[idx].window.delay_ms;
        if cur_delay > 0 {
            let new_delay = shrink_u64_param(cur_delay, 0, session, |sess, val| {
                let mut s = best_schedule.clone();
                s.atoms[idx].window.delay_ms = val;
                let matched = sess.evaluate_single(best_workload, &s)?;
                if matched {
                    *best_schedule = s;
                }
                Ok(matched)
            })?;
            if new_delay < cur_delay {
                param_shrinks += 1;
            }
        }

        // 2. Action-specific numeric parameters.
        match best_schedule.atoms[idx].action.clone() {
            FaultAction::DiskStall {
                release_ms,
                permanent: false,
                ..
            } => {
                let new_val = shrink_u64_param(release_ms, 1, session, |sess, val| {
                    let mut s = best_schedule.clone();
                    if let FaultAction::DiskStall { release_ms: r, .. } = &mut s.atoms[idx].action {
                        *r = val;
                    }
                    let matched = sess.evaluate_single(best_workload, &s)?;
                    if matched {
                        *best_schedule = s;
                    }
                    Ok(matched)
                })?;
                if new_val < release_ms {
                    param_shrinks += 1;
                }
            }
            FaultAction::DiskDelay {
                min_us,
                max_us,
                duration_ms,
                ..
            } => {
                let new_min = shrink_u64_param(min_us, 0, session, |sess, val| {
                    let mut s = best_schedule.clone();
                    if let FaultAction::DiskDelay { min_us: m, .. } = &mut s.atoms[idx].action {
                        *m = val;
                    }
                    let matched = sess.evaluate_single(best_workload, &s)?;
                    if matched {
                        *best_schedule = s;
                    }
                    Ok(matched)
                })?;
                if new_min < min_us {
                    param_shrinks += 1;
                }

                let new_max = shrink_u64_param(max_us, new_min, session, |sess, val| {
                    let mut s = best_schedule.clone();
                    if let FaultAction::DiskDelay { max_us: m, .. } = &mut s.atoms[idx].action {
                        *m = val;
                    }
                    let matched = sess.evaluate_single(best_workload, &s)?;
                    if matched {
                        *best_schedule = s;
                    }
                    Ok(matched)
                })?;
                if new_max < max_us {
                    param_shrinks += 1;
                }

                let new_dur = shrink_u64_param(duration_ms, 1, session, |sess, val| {
                    let mut s = best_schedule.clone();
                    if let FaultAction::DiskDelay { duration_ms: d, .. } = &mut s.atoms[idx].action
                    {
                        *d = val;
                    }
                    let matched = sess.evaluate_single(best_workload, &s)?;
                    if matched {
                        *best_schedule = s;
                    }
                    Ok(matched)
                })?;
                if new_dur < duration_ms {
                    param_shrinks += 1;
                }
            }
            FaultAction::DiskErrno {
                count,
                skip_hits,
                short_write_bytes,
                ..
            } => {
                let new_count = shrink_u64_param(u64::from(count), 1, session, |sess, val| {
                    let mut s = best_schedule.clone();
                    if let FaultAction::DiskErrno { count: c, .. } = &mut s.atoms[idx].action {
                        *c = val as u32;
                    }
                    let matched = sess.evaluate_single(best_workload, &s)?;
                    if matched {
                        *best_schedule = s;
                    }
                    Ok(matched)
                })?;
                if new_count < u64::from(count) {
                    param_shrinks += 1;
                }
                if skip_hits > 0 {
                    let new_skip =
                        shrink_u64_param(u64::from(skip_hits), 0, session, |sess, val| {
                            let mut s = best_schedule.clone();
                            if let FaultAction::DiskErrno { skip_hits: sk, .. } =
                                &mut s.atoms[idx].action
                            {
                                *sk = val as u32;
                            }
                            let matched = sess.evaluate_single(best_workload, &s)?;
                            if matched {
                                *best_schedule = s;
                            }
                            Ok(matched)
                        })?;
                    if new_skip < u64::from(skip_hits) {
                        param_shrinks += 1;
                    }
                }
                if let Some(sw) = short_write_bytes {
                    let new_sw = shrink_u64_param(u64::from(sw), 1, session, |sess, val| {
                        let mut s = best_schedule.clone();
                        if let FaultAction::DiskErrno {
                            short_write_bytes: b,
                            ..
                        } = &mut s.atoms[idx].action
                        {
                            *b = Some(val as u32);
                        }
                        let matched = sess.evaluate_single(best_workload, &s)?;
                        if matched {
                            *best_schedule = s;
                        }
                        Ok(matched)
                    })?;
                    if new_sw < u64::from(sw) {
                        param_shrinks += 1;
                    }
                }
            }
            FaultAction::ProcessPause { duration_ms, .. } => {
                let new_dur = shrink_u64_param(duration_ms, 1, session, |sess, val| {
                    let mut s = best_schedule.clone();
                    if let FaultAction::ProcessPause { duration_ms: d, .. } =
                        &mut s.atoms[idx].action
                    {
                        *d = val;
                    }
                    let matched = sess.evaluate_single(best_workload, &s)?;
                    if matched {
                        *best_schedule = s;
                    }
                    Ok(matched)
                })?;
                if new_dur < duration_ms {
                    param_shrinks += 1;
                }
            }
            FaultAction::ClockSkew { duration_ms, .. } => {
                let new_dur = shrink_u64_param(duration_ms, 1, session, |sess, val| {
                    let mut s = best_schedule.clone();
                    if let FaultAction::ClockSkew { duration_ms: d, .. } = &mut s.atoms[idx].action
                    {
                        *d = val;
                    }
                    let matched = sess.evaluate_single(best_workload, &s)?;
                    if matched {
                        *best_schedule = s;
                    }
                    Ok(matched)
                })?;
                if new_dur < duration_ms {
                    param_shrinks += 1;
                }
            }
            FaultAction::SocketIoFault { duration_ms, .. } => {
                let new_dur = shrink_u64_param(duration_ms, 1, session, |sess, val| {
                    let mut s = best_schedule.clone();
                    if let FaultAction::SocketIoFault { duration_ms: d, .. } =
                        &mut s.atoms[idx].action
                    {
                        *d = val;
                    }
                    let matched = sess.evaluate_single(best_workload, &s)?;
                    if matched {
                        *best_schedule = s;
                    }
                    Ok(matched)
                })?;
                if new_dur < duration_ms {
                    param_shrinks += 1;
                }
            }
            FaultAction::NetworkPartition { duration_ms, .. } => {
                let new_dur = shrink_u64_param(duration_ms, 1, session, |sess, val| {
                    let mut s = best_schedule.clone();
                    if let FaultAction::NetworkPartition { duration_ms: d, .. } =
                        &mut s.atoms[idx].action
                    {
                        *d = val;
                    }
                    let matched = sess.evaluate_single(best_workload, &s)?;
                    if matched {
                        *best_schedule = s;
                    }
                    Ok(matched)
                })?;
                if new_dur < duration_ms {
                    param_shrinks += 1;
                }
            }
            FaultAction::Crash {
                restart_after_ms: Some(ms),
                ..
            } => {
                let new_ms = shrink_u64_param(ms, 1, session, |sess, val| {
                    let mut s = best_schedule.clone();
                    if let FaultAction::Crash {
                        restart_after_ms: r,
                        ..
                    } = &mut s.atoms[idx].action
                    {
                        *r = Some(val);
                    }
                    let matched = sess.evaluate_single(best_workload, &s)?;
                    if matched {
                        *best_schedule = s;
                    }
                    Ok(matched)
                })?;
                if new_ms < ms {
                    param_shrinks += 1;
                }
            }
            FaultAction::ValkeyAdmin {
                undo_after_ms: Some(ms),
                ..
            } => {
                let new_ms = shrink_u64_param(ms, 1, session, |sess, val| {
                    let mut s = best_schedule.clone();
                    if let FaultAction::ValkeyAdmin {
                        undo_after_ms: u, ..
                    } = &mut s.atoms[idx].action
                    {
                        *u = Some(val);
                    }
                    let matched = sess.evaluate_single(best_workload, &s)?;
                    if matched {
                        *best_schedule = s;
                    }
                    Ok(matched)
                })?;
                if new_ms < ms {
                    param_shrinks += 1;
                }
            }
            FaultAction::ClientDirective { directive } => match directive {
                ClientDirectiveSpec::LoadBurst { duration_ms, .. } => {
                    let new_dur = shrink_u64_param(duration_ms, 1, session, |sess, val| {
                        let mut s = best_schedule.clone();
                        if let FaultAction::ClientDirective {
                            directive: ClientDirectiveSpec::LoadBurst { duration_ms: d, .. },
                        } = &mut s.atoms[idx].action
                        {
                            *d = val;
                        }
                        let matched = sess.evaluate_single(best_workload, &s)?;
                        if matched {
                            *best_schedule = s;
                        }
                        Ok(matched)
                    })?;
                    if new_dur < duration_ms {
                        param_shrinks += 1;
                    }
                }
                ClientDirectiveSpec::ForcePipeline { depth, count, .. } => {
                    let new_depth = shrink_u64_param(u64::from(depth), 2, session, |sess, val| {
                        let mut s = best_schedule.clone();
                        if let FaultAction::ClientDirective {
                            directive: ClientDirectiveSpec::ForcePipeline { depth: d, .. },
                        } = &mut s.atoms[idx].action
                        {
                            *d = val as u8;
                        }
                        let matched = sess.evaluate_single(best_workload, &s)?;
                        if matched {
                            *best_schedule = s;
                        }
                        Ok(matched)
                    })?;
                    if new_depth < u64::from(depth) {
                        param_shrinks += 1;
                    }
                    let new_count = shrink_u64_param(u64::from(count), 1, session, |sess, val| {
                        let mut s = best_schedule.clone();
                        if let FaultAction::ClientDirective {
                            directive: ClientDirectiveSpec::ForcePipeline { count: c, .. },
                        } = &mut s.atoms[idx].action
                        {
                            *c = val as u32;
                        }
                        let matched = sess.evaluate_single(best_workload, &s)?;
                        if matched {
                            *best_schedule = s;
                        }
                        Ok(matched)
                    })?;
                    if new_count < u64::from(count) {
                        param_shrinks += 1;
                    }
                }
                ClientDirectiveSpec::AbruptDisconnect { count, .. } => {
                    let new_count = shrink_u64_param(u64::from(count), 1, session, |sess, val| {
                        let mut s = best_schedule.clone();
                        if let FaultAction::ClientDirective {
                            directive: ClientDirectiveSpec::AbruptDisconnect { count: c, .. },
                        } = &mut s.atoms[idx].action
                        {
                            *c = val as u32;
                        }
                        let matched = sess.evaluate_single(best_workload, &s)?;
                        if matched {
                            *best_schedule = s;
                        }
                        Ok(matched)
                    })?;
                    if new_count < u64::from(count) {
                        param_shrinks += 1;
                    }
                }
            },
            FaultAction::Crash {
                restart_after_ms: None,
                ..
            }
            | FaultAction::Restart { .. }
            | FaultAction::DiskStall {
                permanent: true, ..
            }
            | FaultAction::ClockJump { .. }
            | FaultAction::ValkeyAdmin {
                undo_after_ms: None,
                ..
            } => {}
        }
    }

    // Follow parameter shrinking with one quick 1-minimal atom sweep.
    let atoms_before_sweep = best_schedule.atoms.len();
    while !best_schedule.atoms.is_empty() && session.has_budget() {
        let mut candidates: Vec<(WorkloadSpec, FaultSchedule)> =
            Vec::with_capacity(best_schedule.atoms.len());
        for atom in &best_schedule.atoms {
            let mut remove_ids = BTreeSet::new();
            remove_ids.insert(atom.id);
            let mut s = best_schedule.clone();
            s.atoms = remove_atoms_with_closure(&best_schedule.atoms, &remove_ids);
            candidates.push((best_workload.clone(), s));
        }
        if let Some(win_idx) = session.evaluate_wave(&candidates)? {
            *best_schedule = candidates[win_idx].1.clone();
        } else {
            break;
        }
    }

    phase_log.push(format!(
        "phase_b_params: shrunk {param_shrinks} params; sweep atoms {atoms_before_sweep} -> {}",
        best_schedule.atoms.len()
    ));
    Ok(())
}

/// Phase C1: shrinks `observer_pools`, `worker_pools`, `worker_pool.count`, and `preload`.
fn phase_c1_shrink_workers<E: CandidateEvaluator>(
    session: &mut EvalSession<'_, E>,
    sig: &FailureSignature,
    best_workload: &mut WorkloadSpec,
    best_schedule: &FaultSchedule,
    phase_log: &mut Vec<String>,
) -> Result<(), String> {
    if !session.has_budget() {
        return Ok(());
    }

    let init_obs = best_workload.observer_pools.len();
    let init_pools = best_workload.worker_pools.len();
    let init_workers: u32 = best_workload.worker_pools.iter().map(|p| p.count).sum();
    let init_preload = if best_workload.preload.enabled {
        best_workload.preload.key_count
    } else {
        0
    };

    // 1. Observer pools (retaining InfoSampler if InfoEdge triggers exist or RecoveryLiveness).
    let must_keep_info_sampler = sig.invariant == "RecoveryLiveness"
        || best_schedule
            .atoms
            .iter()
            .any(|a| matches!(a.trigger, AtomTrigger::InfoEdge { .. }));

    let mut required_indices: BTreeSet<usize> = BTreeSet::new();
    let mut droppable_indices: Vec<usize> = Vec::new();
    for (i, obs) in best_workload.observer_pools.iter().enumerate() {
        if must_keep_info_sampler && matches!(obs, ObserverPoolSpec::InfoSampler { .. }) {
            required_indices.insert(i);
        } else {
            droppable_indices.push(i);
        }
    }

    if !droppable_indices.is_empty() && session.has_budget() {
        let orig_observers = best_workload.observer_pools.clone();
        let base_w = best_workload.clone();
        let kept_droppable = ddmin_vec(droppable_indices, 0, session, |cand_keep| {
            let keep_set: BTreeSet<usize> = cand_keep.iter().copied().collect();
            let mut w = base_w.clone();
            w.observer_pools = orig_observers
                .iter()
                .enumerate()
                .filter(|(i, _)| required_indices.contains(i) || keep_set.contains(i))
                .map(|(_, obs)| obs.clone())
                .collect();
            (w, best_schedule.clone())
        })?;
        let keep_set: BTreeSet<usize> = kept_droppable.into_iter().collect();
        best_workload.observer_pools = orig_observers
            .into_iter()
            .enumerate()
            .filter(|(i, _)| required_indices.contains(i) || keep_set.contains(i))
            .map(|(_, obs)| obs)
            .collect();
    }

    // 2. Drop unused worker pools when > 1.
    if best_workload.worker_pools.len() > 1 && session.has_budget() {
        let base_w = best_workload.clone();
        let pools = ddmin_vec(best_workload.worker_pools.clone(), 1, session, |cand| {
            let mut w = base_w.clone();
            w.worker_pools = cand.to_vec();
            (w, best_schedule.clone())
        })?;
        best_workload.worker_pools = pools;
    }

    // 3. Halve worker_pool.count down to 1.
    for p_idx in 0..best_workload.worker_pools.len() {
        if !session.has_budget() {
            break;
        }
        let cur_count = best_workload.worker_pools[p_idx].count;
        if cur_count > 1 {
            let _ = shrink_u64_param(u64::from(cur_count), 1, session, |sess, val| {
                let mut w = best_workload.clone();
                w.worker_pools[p_idx].count = val as u32;
                let matched = sess.evaluate_single(&w, best_schedule)?;
                if matched {
                    *best_workload = w;
                }
                Ok(matched)
            })?;
        }
    }

    // 4. Disable or halve preload.key_count.
    if best_workload.preload.enabled && session.has_budget() {
        let mut disabled_w = best_workload.clone();
        disabled_w.preload.enabled = false;
        disabled_w.preload.key_count = 0;
        if session.evaluate_single(&disabled_w, best_schedule)? {
            *best_workload = disabled_w;
        } else if best_workload.preload.key_count > 1 {
            let cur_keys = best_workload.preload.key_count;
            let _ = shrink_u64_param(u64::from(cur_keys), 1, session, |sess, val| {
                let mut w = best_workload.clone();
                w.preload.key_count = val as u32;
                let matched = sess.evaluate_single(&w, best_schedule)?;
                if matched {
                    *best_workload = w;
                }
                Ok(matched)
            })?;
        }
    }

    let final_workers: u32 = best_workload.worker_pools.iter().map(|p| p.count).sum();
    let final_preload = if best_workload.preload.enabled {
        best_workload.preload.key_count
    } else {
        0
    };
    phase_log.push(format!(
        "phase_c1: observers {init_obs} -> {}, pools {init_pools} -> {}, workers {init_workers} -> {final_workers}, preload {init_preload} -> {final_preload}",
        best_workload.observer_pools.len(),
        best_workload.worker_pools.len(),
    ));
    Ok(())
}

/// Runs the hierarchical 4-phase parallel `ddmin` test-case reducer on `(workload, schedule)`.
pub fn minimise<E: CandidateEvaluator>(
    workload: &WorkloadSpec,
    schedule: &FaultSchedule,
    eval: &E,
    cfg: &MinimiseConfig,
) -> Result<MinimiseResult, String> {
    dst_schema::validate_pair(workload, schedule)
        .map_err(|e| format!("baseline pair failed schema validation: {e}"))?;

    let initial_atoms = schedule.atoms.len();
    let initial_stop_time_ms = schedule.quiesce.stop_time_ms;
    let mut initial_steps = workload
        .explicit_worker_ops
        .as_deref()
        .map(count_script_steps);

    let baseline_outcome = eval
        .evaluate(workload, schedule)
        .map_err(|e| format!("baseline evaluation failed: {e}"))?;
    let sig = extract_signature(&baseline_outcome)
        .ok_or_else(|| "baseline evaluation produced no violations to minimise".to_owned())?;

    let mut session = EvalSession::new(eval, &sig, cfg);
    session.record_baseline(workload, schedule, baseline_outcome)?;

    let mut best_workload = workload.clone();
    let mut best_schedule = schedule.clone();
    let mut phase_log = Vec::new();
    phase_log.push(format!(
        "baseline: invariant={} subkind={:?} crash_locus={:?} disk_errno={} atoms={} stop_time_ms={}",
        sig.invariant,
        sig.subkind,
        sig.crash_locus,
        sig.baseline_had_disk_errno,
        initial_atoms,
        initial_stop_time_ms
    ));

    // Phase A: Fault-Atom DAG ddmin.
    phase_a_shrink_atoms(
        &mut session,
        &best_workload,
        &mut best_schedule,
        &mut phase_log,
    )?;

    // Phase B: Horizon binary search + fault parameter halving + 1-minimal sweep.
    if cfg.shrink_horizon {
        phase_b_shrink_horizon(
            &mut session,
            &mut best_workload,
            &mut best_schedule,
            &mut phase_log,
        )?;
    }
    if cfg.shrink_params {
        phase_b_shrink_params(
            &mut session,
            &best_workload,
            &mut best_schedule,
            &mut phase_log,
        )?;
    }

    // Phase C1: Worker pool, observer & preload shrinking.
    if cfg.shrink_workers {
        phase_c1_shrink_workers(
            &mut session,
            &sig,
            &mut best_workload,
            &best_schedule,
            &mut phase_log,
        )?;
    }

    // Phase C2: Bracket-preserving ExplicitWorkerScript shrinking.
    let mut final_steps = best_workload
        .explicit_worker_ops
        .as_deref()
        .map(count_script_steps);
    if cfg.shrink_ops {
        let client_ops_snapshot = session.best_client_ops.clone();
        if let Some((c2_init, c2_final)) = shrink_explicit_ops(
            &mut session,
            &mut best_workload,
            &best_schedule,
            &client_ops_snapshot,
            &mut phase_log,
        )? {
            if initial_steps.is_none() {
                initial_steps = Some(c2_init);
            }
            final_steps = Some(c2_final);
        }
    }

    // Phase D: Final confirmation (bypassing cache).
    let deterministic_confirmed = if cfg.confirm_determinism {
        if session.evals_run < cfg.max_evals {
            session.evals_run += 1;
            let confirmed = match eval.evaluate(&best_workload, &best_schedule) {
                Ok(outcome) => matches_signature(&sig, &outcome),
                Err(_) => false,
            };
            phase_log.push(format!("phase_d: deterministic_confirmed={confirmed}"));
            confirmed
        } else {
            phase_log.push("phase_d: skipped (max_evals budget exhausted)".to_owned());
            false
        }
    } else {
        false
    };

    let evals_run = session.evals_run;
    let cache_hits = session.cache_hits;
    drop(session);

    let summary = MinimiseSummary {
        signature: sig,
        evals_run,
        cache_hits,
        initial_atoms,
        final_atoms: best_schedule.atoms.len(),
        initial_stop_time_ms,
        final_stop_time_ms: best_schedule.quiesce.stop_time_ms,
        initial_steps,
        final_steps,
        deterministic_confirmed,
        phase_log,
    };

    Ok(MinimiseResult {
        summary,
        workload: best_workload,
        schedule: best_schedule,
    })
}
