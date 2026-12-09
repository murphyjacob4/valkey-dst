// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Replication lineage DAG (`(replid, repl_offset)`) and per-node durable-offset queries.
//!
//! Series 1 provides single-node primary segments, `RoleChange` (`shiftReplicationId`)
//! parent linking, and exact local `WAITAOF` durability queries. Series 2 extends this
//! directly with multi-node replica `ReplSync` / `cause=repl` streams without breaking
//! any public signatures.

use crate::durability::NodeTimeline;
use crate::kv_model::ExecutionUnitId;
use dst_schema::{CrashPolicy, MutateCause, NodeRole, NodeSampleRecord};
use std::collections::{BTreeMap, BTreeSet};

const ZERO_REPLID: &str = "0000000000000000000000000000000000000000";

/// Single replicated `ExecutionUnit` byte span `(prev_off, end_off]` within a replication segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplUnit {
    pub eu_id: ExecutionUnitId,
    pub prev_off: i64,
    pub end_off: i64,
    pub t_us: u64,
    pub durable_us: Option<u64>,
}

/// Contiguous primary replication epoch identified by a 40-char `replid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplSegment {
    pub replid: String,
    pub parent: Option<(String, i64)>,
    pub start_offset: i64,
    pub end_offset: i64,
    pub origin_node: String,
    pub origin_boot: u32,
    pub units: Vec<ReplUnit>,
}

#[derive(Debug, Clone)]
struct NodeReplEpoch {
    boot_id: u32,
    start_t_us: u64,
    end_t_us: Option<u64>,
    replid: String,
    parent: Option<(String, i64)>,
    base_offset: i64,
    /// Earliest timestamp at which `base_offset` itself is durable on disk (`Some(boot.t_us)` on
    /// disk boot, `None` when inherited in-memory from a `RoleChange` whose parent epoch must be
    /// checked recursively).
    base_durable_us: Option<u64>,
    inherited_from_same_boot: bool,
    units: Vec<ReplUnit>,
}

/// Global `(replid, repl_offset)` lineage DAG constructed from per-node [`NodeTimeline`]s.
#[derive(Debug, Clone, Default)]
pub struct ReplicationLineageDag {
    pub segments: BTreeMap<String, ReplSegment>,
    pub primary_nodes: BTreeSet<String>,
    pub final_primary_replid: Option<String>,
    node_boot_min_t_us: BTreeMap<String, u64>,
    node_epochs: BTreeMap<String, Vec<NodeReplEpoch>>,
    eu_offsets: BTreeMap<ExecutionUnitId, (String, i64)>,
    primary_units_by_coord: BTreeMap<(String, i64), Vec<ExecutionUnitId>>,
    max_sample_offset_by_replid: BTreeMap<String, i64>,
}

impl ReplicationLineageDag {
    /// Builds the replication lineage DAG from all reconstructed per-node timelines.
    pub fn build(nodes: &BTreeMap<String, NodeTimeline>) -> Self {
        Self::build_with_samples(nodes, &BTreeMap::new())
    }

    /// Builds the replication lineage DAG from per-node timelines and optional `INFO` samples
    /// (used to bound non-mutating replication stream offsets such as primary `PING` heartbeats).
    pub fn build_with_samples(
        nodes: &BTreeMap<String, NodeTimeline>,
        node_samples: &BTreeMap<String, Vec<NodeSampleRecord>>,
    ) -> Self {
        let mut dag = Self::default();
        let mut latest_primary_key: Option<(u64, u32, i64, String)> = None;

        for samples in node_samples.values() {
            for sample in samples {
                if !sample.reachable {
                    continue;
                }
                let role = sample.fields.get("role").map(String::as_str);
                if !matches!(role, Some("master" | "primary")) {
                    continue;
                }
                let Some(rid) = sample.fields.get("master_replid") else {
                    continue;
                };
                if rid.is_empty() || rid == ZERO_REPLID {
                    continue;
                }
                if let Some(off) = sample
                    .fields
                    .get("master_repl_offset")
                    .and_then(|s| s.parse::<i64>().ok())
                {
                    let entry = dag
                        .max_sample_offset_by_replid
                        .entry(rid.clone())
                        .or_insert(off);
                    *entry = (*entry).max(off);
                }
            }
        }

        for (node_id, timeline) in nodes {
            if let Some(first_boot) = timeline.boots.first() {
                dag.node_boot_min_t_us
                    .insert(node_id.clone(), first_boot.t_us);
            }

            let mut epochs: Vec<NodeReplEpoch> = Vec::new();

            for boot in &timeline.boots {
                let boot_parent = parse_parent(&boot.replid2, boot.second_replid_offset);
                let mut cur_replid = boot.replid.clone();
                let mut cur_offset = boot.repl_offset;
                let mut cur_is_primary = boot.role == NodeRole::Primary;

                if boot.role == NodeRole::Primary && !boot.replid.is_empty() {
                    dag.primary_nodes.insert(node_id.clone());
                    register_or_update_segment(
                        &mut dag.segments,
                        &boot.replid,
                        boot_parent.clone(),
                        boot.repl_offset,
                        node_id,
                        boot.boot_id,
                    );
                    let key = (
                        boot.t_us,
                        boot.boot_id,
                        boot.repl_offset,
                        boot.replid.clone(),
                    );
                    if latest_primary_key.as_ref().is_none_or(|prev| key > *prev) {
                        latest_primary_key = Some(key);
                    }
                }

                if !cur_replid.is_empty() {
                    epochs.push(NodeReplEpoch {
                        boot_id: boot.boot_id,
                        start_t_us: boot.t_us,
                        end_t_us: boot.end_t_us,
                        replid: cur_replid.clone(),
                        parent: boot_parent,
                        base_offset: cur_offset,
                        base_durable_us: Some(boot.t_us),
                        inherited_from_same_boot: false,
                        units: Vec::new(),
                    });
                }

                // Merge RoleChange, ReplSync, and ExecutionUnits in seq order within this boot.
                #[derive(Clone, Copy)]
                enum BootEventRef {
                    RoleChange(usize),
                    ReplSync(usize),
                    Eu(usize),
                }

                let mut events: Vec<(u64, u8, BootEventRef)> = Vec::new();
                for (i, rc) in timeline.role_changes.iter().enumerate() {
                    if rc.boot_id == boot.boot_id {
                        events.push((rc.seq, 0, BootEventRef::RoleChange(i)));
                    }
                }
                for (i, eu) in timeline.units.iter().enumerate() {
                    if eu.id.boot_id == boot.boot_id {
                        events.push((eu.first_seq, 1, BootEventRef::Eu(i)));
                    }
                }
                for (i, rs) in timeline.repl_syncs.iter().enumerate() {
                    if rs.boot_id == boot.boot_id {
                        events.push((rs.seq, 2, BootEventRef::ReplSync(i)));
                    }
                }
                events.sort_by_key(|(seq, ord, _)| (*seq, *ord));

                for (_, _, ev) in events {
                    match ev {
                        BootEventRef::RoleChange(idx) => {
                            let rc = &timeline.role_changes[idx];
                            cur_is_primary = rc.role == NodeRole::Primary;
                            let parent = parse_parent(&rc.replid2, rc.second_replid_offset);
                            if rc.role == NodeRole::Primary && !rc.replid.is_empty() {
                                dag.primary_nodes.insert(node_id.clone());
                                register_or_update_segment(
                                    &mut dag.segments,
                                    &rc.replid,
                                    parent.clone(),
                                    rc.repl_offset,
                                    node_id,
                                    boot.boot_id,
                                );
                                let key =
                                    (rc.t_us, boot.boot_id, rc.repl_offset, rc.replid.clone());
                                if latest_primary_key.as_ref().is_none_or(|prev| key > *prev) {
                                    latest_primary_key = Some(key);
                                }
                            } else if rc.role == NodeRole::Replica && !rc.replid.is_empty() {
                                // When a primary demotes itself (`REPLICAOF <host> <port>`),
                                // `rc.repl_offset` captures any non-mutating control frames
                                // (`PING` 14B, `REPLCONF GETACK *` 37B) emitted after the last
                                // mutating EU on its own primary segment.
                                if let Some(seg) = dag.segments.get_mut(&rc.replid) {
                                    if seg.origin_node == *node_id
                                        && seg.origin_boot == boot.boot_id
                                    {
                                        seg.end_offset = seg.end_offset.max(rc.repl_offset);
                                    }
                                }
                            }
                            if !rc.replid.is_empty() {
                                if let Some(prev_ep) = epochs.last_mut() {
                                    if prev_ep.boot_id == boot.boot_id
                                        && prev_ep.end_t_us.is_none_or(|e| rc.t_us < e)
                                    {
                                        prev_ep.end_t_us = Some(rc.t_us);
                                    }
                                }
                                cur_replid = rc.replid.clone();
                                cur_offset = rc.repl_offset;
                                epochs.push(NodeReplEpoch {
                                    boot_id: boot.boot_id,
                                    start_t_us: rc.t_us,
                                    end_t_us: boot.end_t_us,
                                    replid: rc.replid.clone(),
                                    parent,
                                    base_offset: rc.repl_offset,
                                    base_durable_us: if rc.repl_offset == 0 {
                                        Some(rc.t_us)
                                    } else {
                                        None
                                    },
                                    inherited_from_same_boot: true,
                                    units: Vec::new(),
                                });
                            }
                        }
                        BootEventRef::ReplSync(idx) => {
                            let rs = &timeline.repl_syncs[idx];
                            cur_is_primary = false;
                            if !rs.primary_replid.is_empty() {
                                if !rs.full_sync
                                    && rs.primary_replid == cur_replid
                                    && epochs.last().is_some_and(|e| {
                                        e.boot_id == boot.boot_id && e.replid == cur_replid
                                    })
                                {
                                    // `+CONTINUE` resuming the same `(boot_id, replid)` epoch:
                                    // keep appending subsequent `cause=repl` units onto the
                                    // existing epoch so its durable prefix remains contiguous.
                                    cur_offset = cur_offset.max(rs.primary_initial_offset);
                                } else {
                                    let prev_replid = cur_replid.clone();
                                    if let Some(prev_ep) = epochs.last_mut() {
                                        if prev_ep.boot_id == boot.boot_id
                                            && prev_ep.end_t_us.is_none_or(|e| rs.t_us < e)
                                        {
                                            prev_ep.end_t_us = Some(rs.t_us);
                                        }
                                    }
                                    cur_replid = rs.primary_replid.clone();
                                    cur_offset = rs.primary_initial_offset;
                                    let parent = if !rs.full_sync && !prev_replid.is_empty() {
                                        Some((prev_replid, rs.primary_initial_offset))
                                    } else {
                                        None
                                    };
                                    epochs.push(NodeReplEpoch {
                                        boot_id: boot.boot_id,
                                        start_t_us: rs.t_us,
                                        end_t_us: boot.end_t_us,
                                        replid: rs.primary_replid.clone(),
                                        parent,
                                        base_offset: rs.primary_initial_offset,
                                        base_durable_us: if rs.full_sync {
                                            if rs.primary_initial_offset <= 0 {
                                                Some(rs.t_us)
                                            } else {
                                                rs.durable_us
                                            }
                                        } else {
                                            None
                                        },
                                        inherited_from_same_boot: !rs.full_sync,
                                        units: Vec::new(),
                                    });
                                }
                            }
                        }
                        BootEventRef::Eu(idx) => {
                            let eu = &timeline.units[idx];
                            let Some(repl) = &eu.repl else {
                                continue;
                            };
                            if repl.replid.is_empty() {
                                continue;
                            }

                            // Valkey's `createReplicationBacklog()` / `freeReplicationBacklog()`
                            // (`src/replication.c:1616,6109`) call `changeReplicationId()` +
                            // `clearReplicationId2()` in-place on an active primary without
                            // emitting `RoleChange` or discarding its in-memory dataset, preserving
                            // `primary_repl_offset`. Link monotone same-boot primary replid
                            // transitions so ancestor queries remain exact across backlog creation.
                            let same_boot_primary_continuation = repl.replid != cur_replid
                                && eu.cause != MutateCause::Repl
                                && cur_is_primary
                                && !cur_replid.is_empty()
                                && cur_replid != ZERO_REPLID
                                && repl.end_off >= cur_offset;
                            let inferred_parent = if same_boot_primary_continuation {
                                Some((cur_replid.clone(), cur_offset))
                            } else {
                                None
                            };
                            let prev_off = if repl.replid == cur_replid {
                                cur_offset
                            } else if same_boot_primary_continuation {
                                let p = cur_offset;
                                cur_replid = repl.replid.clone();
                                p
                            } else {
                                cur_replid = repl.replid.clone();
                                0
                            };
                            // `PUBLISH` / `SPUBLISH` propagate strictly to replicas (`PROPAGATE_REPL`)
                            // and write 0 bytes to AOF (`src/pubsub.c:680,774`), so they never block
                            // AOF durability of surrounding data mutations in the replication stream.
                            let effective_durable_us = if crate::durability::is_pubsub_only_eu(eu) {
                                Some(eu.t_us)
                            } else {
                                eu.durable_us
                            };
                            let unit = ReplUnit {
                                eu_id: eu.id.clone(),
                                prev_off,
                                end_off: repl.end_off,
                                t_us: eu.t_us,
                                durable_us: effective_durable_us,
                            };
                            cur_offset = repl.end_off;

                            dag.eu_offsets
                                .insert(eu.id.clone(), (repl.replid.clone(), repl.end_off));

                            // Only primary-originated EUs may create or extend primary segments;
                            // replica `cause == Repl` EUs must never forge primary lineage entries.
                            if eu.cause != MutateCause::Repl {
                                dag.primary_units_by_coord
                                    .entry((repl.replid.clone(), repl.end_off))
                                    .or_default()
                                    .push(eu.id.clone());
                                let seg =
                                    dag.segments.entry(repl.replid.clone()).or_insert_with(|| {
                                        ReplSegment {
                                            replid: repl.replid.clone(),
                                            parent: inferred_parent.clone(),
                                            start_offset: prev_off,
                                            end_offset: repl.end_off,
                                            origin_node: node_id.clone(),
                                            origin_boot: boot.boot_id,
                                            units: Vec::new(),
                                        }
                                    });
                                if seg.parent.is_none() && inferred_parent.is_some() {
                                    seg.parent = inferred_parent.clone();
                                }
                                seg.units.push(unit.clone());
                                seg.end_offset = seg.end_offset.max(repl.end_off);
                                let key =
                                    (eu.t_us, boot.boot_id, seg.end_offset, repl.replid.clone());
                                if latest_primary_key.as_ref().is_none_or(|prev| key > *prev) {
                                    latest_primary_key = Some(key);
                                }
                            }

                            let need_new_epoch = epochs.last().is_none_or(|ep| {
                                ep.boot_id != boot.boot_id || ep.replid != repl.replid
                            });
                            if need_new_epoch {
                                if same_boot_primary_continuation {
                                    if let Some(prev_ep) = epochs.last_mut() {
                                        if prev_ep.boot_id == boot.boot_id
                                            && prev_ep.end_t_us.is_none_or(|e| eu.t_us < e)
                                        {
                                            prev_ep.end_t_us = Some(eu.t_us);
                                        }
                                    }
                                }
                                epochs.push(NodeReplEpoch {
                                    boot_id: boot.boot_id,
                                    start_t_us: eu.t_us,
                                    end_t_us: boot.end_t_us,
                                    replid: repl.replid.clone(),
                                    parent: inferred_parent,
                                    base_offset: prev_off,
                                    base_durable_us: if prev_off == 0 {
                                        Some(boot.t_us)
                                    } else {
                                        None
                                    },
                                    inherited_from_same_boot: prev_off > 0,
                                    units: Vec::new(),
                                });
                            }
                            if let Some(ep) = epochs.last_mut() {
                                ep.units.push(unit);
                            }
                        }
                    }
                }
            }

            dag.node_epochs.insert(node_id.clone(), epochs);
        }

        dag.final_primary_replid = latest_primary_key.map(|(_, _, _, replid)| replid);
        dag
    }

    /// Returns `true` iff `(r1, o1)` lies on the ancestor chain of `(r2, o2)` at or before any
    /// branch point (`(r1, o1) <=_dag (r2, o2)`).
    pub fn is_ancestor(&self, r1: &str, o1: i64, r2: &str, o2: i64) -> bool {
        let mut cur_r = r2;
        let mut cur_o = o2;
        let mut visited: BTreeSet<&str> = BTreeSet::new();

        loop {
            if cur_r == r1 {
                return o1 <= cur_o;
            }
            if !visited.insert(cur_r) {
                return false;
            }
            let Some(seg) = self.segments.get(cur_r) else {
                return false;
            };
            let Some((parent_r, parent_off)) = &seg.parent else {
                return false;
            };
            cur_r = parent_r.as_str();
            cur_o = (*parent_off).min(cur_o);
        }
    }

    /// Returns `true` iff `(replid, offset)` is an ancestor of the final primary segment's head.
    pub fn is_ancestor_of_final_primary(&self, replid: &str, offset: i64) -> bool {
        let Some(final_r) = &self.final_primary_replid else {
            return false;
        };
        let Some(seg) = self.segments.get(final_r) else {
            return false;
        };
        self.is_ancestor(replid, offset, final_r, seg.end_offset)
    }

    /// Returns the highest primary mutating EU `end_off <= offset` on `replid` (or along its
    /// ancestor chain), `Some(0)` if `replid` is a known primary segment with no mutating EU
    /// `<= offset`, or `None` if `replid` is unknown.
    ///
    /// Non-mutating replication stream frames (`PING` = 14B from `replicationCron`,
    /// `REPLCONF GETACK *` = 37B from `WAIT`/`WAITAOF`) advance `master_repl_offset` without
    /// producing a `DST_TRACE_MUTATE` unit. Resolving an inherited same-boot `base_offset` to
    /// the highest primary mutating EU `<= base_offset` preserves exact per-write durability
    /// checks without falsely requiring a mutating EU at a non-mutating control frame offset.
    pub fn max_primary_mut_offset_le(&self, replid: &str, offset: i64) -> Option<i64> {
        if offset <= 0 {
            return Some(0);
        }
        let mut cur_r = replid;
        let mut cur_o = offset;
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut best: i64 = 0;
        let mut saw_known = false;
        loop {
            if !visited.insert(cur_r) {
                break;
            }
            let Some(seg) = self.segments.get(cur_r) else {
                // Quiet primary replids observed only via INFO samples (no mutations, e.g. PING
                // heartbeats only) are valid primary lineages with max mutating offset 0.
                if self.max_sample_offset_by_replid.contains_key(cur_r) {
                    saw_known = true;
                }
                break;
            };
            saw_known = true;
            if let Some(u_max) = seg
                .units
                .iter()
                .filter(|u| u.end_off <= cur_o)
                .map(|u| u.end_off)
                .max()
            {
                best = best.max(u_max);
            }
            let Some((parent_r, parent_off)) = &seg.parent else {
                break;
            };
            cur_r = parent_r.as_str();
            cur_o = (*parent_off).min(cur_o);
        }
        saw_known.then_some(best)
    }

    /// Returns `true` iff `(replid, offset)` has been durably persisted on `node_id` by `at_us`.
    ///
    /// When `offset == 0`, returns `true` once `node_id` has booted (`boot.t_us <= at_us`).
    pub fn is_offset_durable_on(
        &self,
        node_id: &str,
        replid: &str,
        offset: i64,
        at_us: u64,
    ) -> bool {
        let Some(&min_boot_t) = self.node_boot_min_t_us.get(node_id) else {
            return false;
        };
        if at_us < min_boot_t {
            return false;
        }
        if offset <= 0 {
            return true;
        }

        let Some(epochs) = self.node_epochs.get(node_id) else {
            return false;
        };
        let mut visited: BTreeSet<(usize, String, i64)> = BTreeSet::new();
        self.check_epochs_durable(epochs, replid, offset, at_us, &mut visited)
    }

    fn check_epochs_durable(
        &self,
        epochs: &[NodeReplEpoch],
        replid: &str,
        offset: i64,
        at_us: u64,
        visited: &mut BTreeSet<(usize, String, i64)>,
    ) -> bool {
        if offset <= 0 {
            return true;
        }
        for (ep_idx, ep) in epochs.iter().enumerate() {
            if ep.start_t_us > at_us {
                continue;
            }
            if ep.replid != replid {
                // Also support checking via a child epoch on the same node whose ancestor is `(replid, offset)`.
                let ep_max_at = ep
                    .units
                    .iter()
                    .filter(|u| u.t_us <= at_us)
                    .map(|u| u.end_off)
                    .max()
                    .unwrap_or(ep.base_offset)
                    .max(ep.base_offset);
                if self.is_ancestor(replid, offset, &ep.replid, ep_max_at)
                    && ep.base_offset >= offset
                    && ep.base_durable_us.is_some_and(|d| d <= at_us)
                {
                    return true;
                }
                continue;
            }

            if !visited.insert((ep_idx, ep.replid.clone(), offset)) {
                continue;
            }

            // Check whether `ep` reached `offset` by `at_us` and every unit needed up to `offset`
            // became durable by `at_us`.
            let reached_via_base = ep.base_offset >= offset;
            let reached_via_unit = ep
                .units
                .iter()
                .any(|u| u.t_us <= at_us && u.end_off >= offset);
            if !reached_via_base && !reached_via_unit {
                continue;
            }

            let base_ok = if ep.base_offset <= 0 {
                true
            } else if let Some(bd) = ep.base_durable_us {
                bd <= at_us
            } else if ep.inherited_from_same_boot {
                if let Some((parent_r, parent_off)) = &ep.parent {
                    let needed = ep.base_offset.min(*parent_off);
                    let effective_needed = self
                        .max_primary_mut_offset_le(parent_r, needed)
                        .unwrap_or(needed);
                    self.check_epochs_durable(epochs, parent_r, effective_needed, at_us, visited)
                } else {
                    false
                }
            } else {
                false
            };

            if !base_ok {
                continue;
            }

            let units_ok = ep
                .units
                .iter()
                .filter(|u| u.prev_off < offset)
                .all(|u| u.t_us <= at_us && u.durable_us.is_some_and(|d| d <= at_us));

            if units_ok {
                return true;
            }
        }
        false
    }

    /// Counts all nodes other than `primary_node` that have `(replid, offset)` durable at `at_us`.
    pub fn count_replicas_durable_at(
        &self,
        primary_node: &str,
        replid: &str,
        offset: i64,
        at_us: u64,
    ) -> usize {
        self.node_boot_min_t_us
            .keys()
            .filter(|nid| nid.as_str() != primary_node)
            .filter(|nid| self.is_offset_durable_on(nid, replid, offset, at_us))
            .count()
    }

    /// Returns the highest contiguous durable `(replid, offset)` prefix on `node_id` at `at_us`.
    pub fn durable_repl_offset_at(&self, node_id: &str, at_us: u64) -> Option<(String, i64)> {
        let epochs = self.node_epochs.get(node_id)?;
        let active = epochs
            .iter()
            .rev()
            .find(|ep| ep.start_t_us <= at_us && ep.end_t_us.is_none_or(|e| at_us <= e))
            .or_else(|| epochs.iter().rev().find(|ep| ep.start_t_us <= at_us))?;

        let mut best_off = if active.base_offset <= 0 {
            0
        } else if active.base_durable_us.is_some_and(|d| d <= at_us) {
            active.base_offset
        } else if active.inherited_from_same_boot {
            if let Some((parent_r, parent_off)) = &active.parent {
                let needed = active.base_offset.min(*parent_off);
                let effective_needed = self
                    .max_primary_mut_offset_le(parent_r, needed)
                    .unwrap_or(needed);
                let mut visited = BTreeSet::new();
                if self.check_epochs_durable(
                    epochs,
                    parent_r,
                    effective_needed,
                    at_us,
                    &mut visited,
                ) {
                    active.base_offset
                } else {
                    return None;
                }
            } else {
                return None;
            }
        } else {
            return None;
        };

        for u in &active.units {
            if u.t_us > at_us {
                break;
            }
            if u.durable_us.is_some_and(|d| d <= at_us) {
                best_off = best_off.max(u.end_off);
            } else {
                break;
            }
        }

        Some((active.replid.clone(), best_off))
    }

    /// Returns `(replid, repl_end_off)` recorded for `eu_id`, if it carried a replication anchor.
    pub fn primary_offset_for_eu(&self, eu_id: &ExecutionUnitId) -> Option<(String, i64)> {
        self.eu_offsets.get(eu_id).cloned()
    }

    /// Returns `true` iff `replid` was established by a primary `Boot`, `RoleChange`, write,
    /// or reachable primary `INFO replication` sample (e.g. Q1 `createReplicationBacklog()`
    /// replid change on a quiet primary that only emitted non-mutating `PING` heartbeats).
    pub fn is_valid_primary_replid(&self, replid: &str) -> bool {
        !replid.is_empty()
            && replid != ZERO_REPLID
            && (self.segments.contains_key(replid)
                || self.max_sample_offset_by_replid.contains_key(replid))
    }

    /// Returns the highest known primary replication offset for `replid`, incorporating both
    /// primary trace records and reachable primary `INFO replication` samples (`PING` bytes).
    pub fn max_known_primary_offset(&self, replid: &str) -> Option<i64> {
        let seg_off = self.segments.get(replid).map(|s| s.end_offset);
        let sample_off = self.max_sample_offset_by_replid.get(replid).copied();
        match (seg_off, sample_off) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Resolves all primary `ExecutionUnitId`s whose propagated replication anchor ended at
    /// `(replid, end_off)` along `replid`'s ancestor chain.
    pub fn primary_eus_at_offset(&self, replid: &str, end_off: i64) -> Vec<ExecutionUnitId> {
        let mut cur_r = replid;
        let mut max_allowed = end_off;
        let mut visited: BTreeSet<&str> = BTreeSet::new();

        loop {
            if !visited.insert(cur_r) {
                return Vec::new();
            }
            if end_off <= max_allowed {
                if let Some(eus) = self
                    .primary_units_by_coord
                    .get(&(cur_r.to_owned(), end_off))
                {
                    if !eus.is_empty() {
                        return eus.clone();
                    }
                }
            }
            let Some(seg) = self.segments.get(cur_r) else {
                return Vec::new();
            };
            let Some((parent_r, parent_off)) = &seg.parent else {
                return Vec::new();
            };
            cur_r = parent_r.as_str();
            max_allowed = (*parent_off).min(max_allowed);
        }
    }

    /// Returns `true` iff `node_id` has reached `(replid, offset)` in memory by `at_us`
    /// (via `Boot`, `RoleChange`, `ReplSync`, or applied `ExecutionUnit`).
    pub fn is_offset_in_memory_on(
        &self,
        node_id: &str,
        replid: &str,
        offset: i64,
        at_us: u64,
    ) -> bool {
        let Some(&min_boot_t) = self.node_boot_min_t_us.get(node_id) else {
            return false;
        };
        if at_us < min_boot_t {
            return false;
        }
        if offset <= 0 {
            return true;
        }
        let Some(epochs) = self.node_epochs.get(node_id) else {
            return false;
        };
        for ep in epochs {
            if ep.start_t_us > at_us {
                continue;
            }
            let max_off = ep
                .units
                .iter()
                .filter(|u| u.t_us <= at_us)
                .map(|u| u.end_off)
                .max()
                .unwrap_or(ep.base_offset)
                .max(ep.base_offset);
            if self.is_ancestor(replid, offset, &ep.replid, max_off) {
                return true;
            }
        }
        false
    }

    /// Returns `true` iff `tl` is currently alive in its active boot at `at_us` AND an active
    /// (un-ended) epoch of that boot holds `(replid, offset)` in memory at `at_us`.
    ///
    /// Unlike [`Self::is_offset_in_memory_on`], this never matches dead pre-crash boots or
    /// superseded pre-`FULLRESYNC` epochs — used by `ReplicationReadMonotonicity` so an earlier
    /// crashed boot of a lagging replica cannot falsely bind a later partial `WAIT` satisfied by a
    /// different replica.
    pub fn is_offset_in_memory_in_active_boot_on(
        &self,
        tl: &NodeTimeline,
        replid: &str,
        offset: i64,
        at_us: u64,
    ) -> bool {
        let Some(active_boot) = tl.boots.iter().rev().find(|b| b.t_us <= at_us) else {
            return false;
        };
        if active_boot.end_t_us.is_some_and(|end| end < at_us) {
            return false;
        }
        if offset <= 0 {
            return true;
        }
        let Some(epochs) = self.node_epochs.get(&tl.node_id) else {
            return false;
        };
        for ep in epochs {
            if ep.boot_id != active_boot.boot_id
                || ep.start_t_us > at_us
                || ep.end_t_us.is_some_and(|end| end < at_us)
            {
                continue;
            }
            let max_off = ep
                .units
                .iter()
                .filter(|u| u.t_us <= at_us)
                .map(|u| u.end_off)
                .max()
                .unwrap_or(ep.base_offset)
                .max(ep.base_offset);
            if self.is_ancestor(replid, offset, &ep.replid, max_off) {
                return true;
            }
        }
        false
    }

    /// Counts all nodes other than `primary_node` that have reached `(replid, offset)` in
    /// memory by `at_us`.
    pub fn count_replicas_in_memory_at(
        &self,
        primary_node: &str,
        replid: &str,
        offset: i64,
        at_us: u64,
    ) -> usize {
        self.node_boot_min_t_us
            .keys()
            .filter(|nid| nid.as_str() != primary_node)
            .filter(|nid| self.is_offset_in_memory_on(nid, replid, offset, at_us))
            .count()
    }

    /// Returns `true` iff every subsequent durable snapshot on `tl` (from `since_us` until any
    /// later `FULLRESYNC` onto a non-ancestor primary lineage) preserved `(replid, offset)`.
    pub fn replica_preserved_offset_in_snapshots(
        &self,
        tl: &NodeTimeline,
        replid: &str,
        offset: i64,
        since_us: u64,
    ) -> bool {
        if offset <= 0 {
            return true;
        }
        let divergent_resync_t = tl
            .repl_syncs
            .iter()
            .filter(|rs| rs.full_sync && rs.t_us > since_us)
            .find(|rs| {
                !self.is_ancestor(
                    replid,
                    offset,
                    &rs.primary_replid,
                    rs.primary_initial_offset,
                )
            })
            .map(|rs| rs.t_us);

        for snap in &tl.snapshots {
            if snap.t_us < since_us {
                continue;
            }
            if divergent_resync_t.is_some_and(|dt| snap.t_us >= dt) {
                break;
            }
            let via_eu = snap.surviving_eus.iter().any(|eu_id| {
                tl.unit(eu_id).is_some_and(|u| {
                    u.repl
                        .as_ref()
                        .is_some_and(|r| self.is_ancestor(replid, offset, &r.replid, r.end_off))
                })
            });
            let via_full_sync = snap.covered_full_syncs.iter().any(|&(bid, rs_seq)| {
                tl.repl_syncs.iter().any(|rs| {
                    rs.boot_id == bid
                        && rs.seq == rs_seq
                        && self.is_ancestor(
                            replid,
                            offset,
                            &rs.primary_replid,
                            rs.primary_initial_offset,
                        )
                })
            });
            let via_boot_base = !snap.has_manifest_error
                && !matches!(
                    snap.crash_policy,
                    Some(CrashPolicy::SabotageDropDurableBytes { .. })
                )
                && !snap.durable_files.is_empty()
                && tl.boots.iter().any(|b| {
                    b.t_us <= since_us
                        && b.repl_offset > 0
                        && self.is_ancestor(replid, offset, &b.replid, b.repl_offset)
                });
            if !via_eu && !via_full_sync && !via_boot_base {
                return false;
            }
        }
        true
    }

    /// Returns `(durable_at_ack, durable_and_surviving_snapshots)` across all replica nodes
    /// (`nid != primary_node`) for `(replid, offset)` at `at_us`.
    pub fn count_replicas_durable_and_surviving(
        &self,
        nodes: &BTreeMap<String, NodeTimeline>,
        primary_node: &str,
        replid: &str,
        offset: i64,
        at_us: u64,
    ) -> (usize, usize) {
        let mut durable_count = 0usize;
        let mut surviving_count = 0usize;
        for (nid, tl) in nodes {
            if nid.as_str() == primary_node {
                continue;
            }
            if self.is_offset_durable_on(nid, replid, offset, at_us) {
                durable_count += 1;
                if self.replica_preserved_offset_in_snapshots(tl, replid, offset, at_us) {
                    surviving_count += 1;
                }
            }
        }
        (durable_count, surviving_count)
    }
}

fn parse_parent(replid2: &str, second_replid_offset: i64) -> Option<(String, i64)> {
    if replid2.is_empty() || replid2 == ZERO_REPLID || second_replid_offset <= 0 {
        None
    } else {
        Some((replid2.to_owned(), second_replid_offset - 1))
    }
}

fn register_or_update_segment(
    segments: &mut BTreeMap<String, ReplSegment>,
    replid: &str,
    parent: Option<(String, i64)>,
    offset: i64,
    node_id: &str,
    boot_id: u32,
) {
    let seg = segments
        .entry(replid.to_owned())
        .or_insert_with(|| ReplSegment {
            replid: replid.to_owned(),
            parent: parent.clone(),
            start_offset: offset,
            end_offset: offset,
            origin_node: node_id.to_owned(),
            origin_boot: boot_id,
            units: Vec::new(),
        });
    if seg.parent.is_none() && parent.is_some() {
        seg.parent = parent;
    }
    seg.start_offset = seg.start_offset.min(offset);
    seg.end_offset = seg.end_offset.max(offset);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::durability::{BootRecord, ExecutionUnit, NodeTimeline, RoleChangeRecord};
    use crate::kv_model::KvState;
    use dst_schema::{BootMode, ReplAnchor, TraceAofState};

    #[allow(clippy::too_many_arguments)]
    fn mk_unit(
        node_id: &str,
        boot_id: u32,
        eu_idx: usize,
        seq: u64,
        t_us: u64,
        replid: &str,
        end_off: i64,
        durable_us: Option<u64>,
    ) -> ExecutionUnit {
        ExecutionUnit {
            id: ExecutionUnitId {
                node_id: node_id.to_owned(),
                boot_id,
                eu_idx,
            },
            timeline_idx: eu_idx + 1,
            first_seq: seq,
            last_seq: seq,
            t_us,
            wall_ms: 1_000_000 + (t_us / 1000) as i64,
            cause: MutateCause::Client,
            conn_id: Some("c1".into()),
            wire_seq: Some(seq),
            aof: None,
            repl: Some(ReplAnchor {
                replid: replid.to_owned(),
                end_off,
            }),
            aof_inode: None,
            records: vec![],
            touched_keys: vec![],
            touched_all_in_db: vec![],
            touched_all_dbs: false,
            durable_us,
            appendonly_on: true,
            appendfsync_mode: "always".into(),
        }
    }

    fn mk_timeline(
        node_id: &str,
        boots: Vec<BootRecord>,
        role_changes: Vec<RoleChangeRecord>,
        units: Vec<ExecutionUnit>,
    ) -> NodeTimeline {
        let eu_by_id = units
            .iter()
            .enumerate()
            .map(|(i, u)| (u.id.clone(), i))
            .collect();
        NodeTimeline {
            node_id: node_id.to_owned(),
            dbnum: 16,
            appendonly: true,
            aof_dirname: "appendonlydir".into(),
            rdb_filename: "dump.rdb".into(),
            maxmemory: 0,
            boots,
            role_changes,
            repl_syncs: vec![],
            cluster_configs: vec![],
            eventloop_states: vec![],
            units,
            eu_by_id,
            states: vec![KvState::empty()],
            boot_start_state_idx: BTreeMap::from([(1, 0)]),
            full_sync_state_indices: BTreeMap::new(),
            snapshots: vec![],
            disk_errors: vec![],
        }
    }

    #[test]
    fn single_node_primary_offsets_and_durability_boundaries() {
        let boot = BootRecord {
            boot_id: 1,
            t_us: 100,
            wall_ms: 1_000_000,
            mode: BootMode::Empty,
            run_id: "run1".into(),
            role: NodeRole::Primary,
            aof_state: TraceAofState::On,
            replid: "repl-A".into(),
            repl_offset: 0,
            replid2: ZERO_REPLID.into(),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![],
            crash_before: None,
            end_t_us: None,
            start_state: KvState::empty(),
        };
        let u0 = mk_unit("n1", 1, 0, 2, 200, "repl-A", 40, Some(250));
        let u1 = mk_unit("n1", 1, 1, 3, 300, "repl-A", 90, Some(350));
        let u2 = mk_unit("n1", 1, 2, 4, 400, "repl-A", 140, None);

        let mut nodes = BTreeMap::new();
        nodes.insert(
            "n1".to_owned(),
            mk_timeline(
                "n1",
                vec![boot],
                vec![],
                vec![u0.clone(), u1.clone(), u2.clone()],
            ),
        );

        let dag = ReplicationLineageDag::build(&nodes);
        assert!(dag.primary_nodes.contains("n1"));
        assert_eq!(dag.final_primary_replid.as_deref(), Some("repl-A"));
        assert_eq!(dag.segments["repl-A"].start_offset, 0);
        assert_eq!(dag.segments["repl-A"].end_offset, 140);

        // Offset 0 becomes durable as soon as the node boots (t=100).
        assert!(!dag.is_offset_durable_on("n1", "repl-A", 0, 99));
        assert!(dag.is_offset_durable_on("n1", "repl-A", 0, 100));

        // Exact boundary checks around u0 (250) and u1 (350).
        assert!(!dag.is_offset_durable_on("n1", "repl-A", 40, 249));
        assert!(dag.is_offset_durable_on("n1", "repl-A", 40, 250));
        assert!(!dag.is_offset_durable_on("n1", "repl-A", 90, 349));
        assert!(dag.is_offset_durable_on("n1", "repl-A", 90, 350));
        assert!(!dag.is_offset_durable_on("n1", "repl-A", 140, 1000));

        assert_eq!(dag.count_replicas_durable_at("n1", "repl-A", 90, 350), 0);
        assert_eq!(
            dag.durable_repl_offset_at("n1", 249),
            Some(("repl-A".into(), 0))
        );
        assert_eq!(
            dag.durable_repl_offset_at("n1", 250),
            Some(("repl-A".into(), 40))
        );
        assert_eq!(
            dag.durable_repl_offset_at("n1", 500),
            Some(("repl-A".into(), 90))
        );
        assert_eq!(
            dag.primary_offset_for_eu(&u1.id),
            Some(("repl-A".into(), 90))
        );
    }

    #[test]
    fn is_ancestor_across_shift_replication_id_role_change() {
        let boot = BootRecord {
            boot_id: 1,
            t_us: 10,
            wall_ms: 1_000_000,
            mode: BootMode::Empty,
            run_id: "run1".into(),
            role: NodeRole::Primary,
            aof_state: TraceAofState::On,
            replid: "repl-1".into(),
            repl_offset: 0,
            replid2: ZERO_REPLID.into(),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![],
            crash_before: None,
            end_t_us: None,
            start_state: KvState::empty(),
        };
        let u0 = mk_unit("n1", 1, 0, 2, 100, "repl-1", 100, Some(120));
        let rc = RoleChangeRecord {
            boot_id: 1,
            seq: 3,
            t_us: 200,
            wall_ms: 1_000_200,
            role: NodeRole::Primary,
            replid: "repl-2".into(),
            repl_offset: 100,
            replid2: "repl-1".into(),
            // shiftReplicationId sets second_replid_offset = primary_repl_offset + 1 = 101.
            second_replid_offset: 101,
            primary_host: None,
            primary_port: None,
        };
        let u1 = mk_unit("n1", 1, 1, 4, 300, "repl-2", 180, Some(330));

        let mut nodes = BTreeMap::new();
        nodes.insert(
            "n1".to_owned(),
            mk_timeline("n1", vec![boot], vec![rc], vec![u0, u1]),
        );

        let dag = ReplicationLineageDag::build(&nodes);
        assert_eq!(dag.final_primary_replid.as_deref(), Some("repl-2"));
        assert_eq!(dag.segments["repl-2"].parent, Some(("repl-1".into(), 100)));

        assert!(dag.is_ancestor("repl-1", 100, "repl-2", 180));
        assert!(dag.is_ancestor("repl-1", 50, "repl-2", 180));
        assert!(!dag.is_ancestor("repl-1", 101, "repl-2", 180));
        assert!(!dag.is_ancestor("repl-1", 90, "repl-2", 80));
        assert!(dag.is_ancestor_of_final_primary("repl-1", 100));
        assert!(!dag.is_ancestor_of_final_primary("repl-1", 101));
        assert!(dag.is_ancestor_of_final_primary("repl-2", 180));
        assert!(!dag.is_ancestor_of_final_primary("repl-2", 181));

        // Durability across RoleChange checks both parent segment up to 100 and child up to 180.
        assert!(!dag.is_offset_durable_on("n1", "repl-2", 180, 329));
        assert!(dag.is_offset_durable_on("n1", "repl-2", 180, 330));
    }

    #[test]
    fn multi_hop_failover_replica_fullsync_durability_and_snapshot_survival() {
        use crate::durability::{DurableSnapshot, ReplSyncRecord};

        let mk_boot = |role: NodeRole, t_us: u64, replid: &str| BootRecord {
            boot_id: 1,
            t_us,
            wall_ms: 1_000_000,
            mode: BootMode::Empty,
            run_id: format!("run-{replid}"),
            role,
            aof_state: TraceAofState::On,
            replid: replid.into(),
            repl_offset: 0,
            replid2: ZERO_REPLID.into(),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![],
            crash_before: None,
            end_t_us: None,
            start_state: KvState::empty(),
        };

        // Hop 1: n1 starts on repl-1, writes up to 100 (durable at 120).
        let n1_u0 = mk_unit("n1", 1, 0, 2, 100, "repl-1", 100, Some(120));
        let n1_tl = mk_timeline(
            "n1",
            vec![mk_boot(NodeRole::Primary, 10, "repl-1")],
            vec![],
            vec![n1_u0.clone()],
        );

        // Hop 2: n2 does FULLRESYNC to (repl-1, 100) at t=150 (base durable at t=180),
        // then gets promoted to repl-2 (parent repl-1 @ 100) at t=200 and writes up to 200 (durable at 240).
        let mut n2_u1 = mk_unit("n2", 1, 0, 4, 220, "repl-2", 200, Some(240));
        n2_u1.cause = MutateCause::Client;
        let mut n2_tl = mk_timeline(
            "n2",
            vec![mk_boot(NodeRole::Replica, 15, "init-n2")],
            vec![RoleChangeRecord {
                boot_id: 1,
                seq: 3,
                t_us: 200,
                wall_ms: 1_000_200,
                role: NodeRole::Primary,
                replid: "repl-2".into(),
                repl_offset: 100,
                replid2: "repl-1".into(),
                second_replid_offset: 101,
                primary_host: None,
                primary_port: None,
            }],
            vec![n2_u1.clone()],
        );
        n2_tl.repl_syncs.push(ReplSyncRecord {
            boot_id: 1,
            seq: 2,
            t_us: 150,
            wall_ms: 1_000_150,
            primary_replid: "repl-1".into(),
            primary_initial_offset: 100,
            full_sync: true,
            durable_us: Some(180),
        });

        // Hop 3: n3 syncs to (repl-1, 100) at t=160 (durable at 175), +CONTINUEs onto repl-2 at t=210,
        // receives cause=repl u_repl up to 200 at t=230 (durable at 260), then promotes to repl-3 at t=300.
        let mut n3_repl_u = mk_unit("n3", 1, 0, 4, 230, "repl-2", 200, Some(260));
        n3_repl_u.cause = MutateCause::Repl;
        let mut n3_u2 = mk_unit("n3", 1, 1, 6, 320, "repl-3", 280, Some(350));
        n3_u2.cause = MutateCause::Client;
        let mut n3_tl = mk_timeline(
            "n3",
            vec![mk_boot(NodeRole::Replica, 20, "init-n3")],
            vec![RoleChangeRecord {
                boot_id: 1,
                seq: 5,
                t_us: 300,
                wall_ms: 1_000_300,
                role: NodeRole::Primary,
                replid: "repl-3".into(),
                repl_offset: 200,
                replid2: "repl-2".into(),
                second_replid_offset: 201,
                primary_host: None,
                primary_port: None,
            }],
            vec![n3_repl_u.clone(), n3_u2.clone()],
        );
        n3_tl.repl_syncs.push(ReplSyncRecord {
            boot_id: 1,
            seq: 2,
            t_us: 160,
            wall_ms: 1_000_160,
            primary_replid: "repl-1".into(),
            primary_initial_offset: 100,
            full_sync: true,
            durable_us: Some(175),
        });
        n3_tl.repl_syncs.push(ReplSyncRecord {
            boot_id: 1,
            seq: 3,
            t_us: 210,
            wall_ms: 1_000_210,
            primary_replid: "repl-2".into(),
            primary_initial_offset: 100,
            full_sync: false,
            durable_us: None,
        });
        // Add a replica snapshot on n3 preserving n3_repl_u.
        n3_tl.snapshots.push(DurableSnapshot {
            node_id: "n3".into(),
            snap_id: "crash_1".into(),
            crash_id: Some(1),
            crash_policy: Some(CrashPolicy::Drop),
            t_us: 280,
            snap_dir: None,
            appendonly: true,
            aof_dirname: "appendonlydir".into(),
            rdb_filename: "dump.rdb".into(),
            dbnum: 16,
            predicted_state: KvState::empty(),
            surviving_eus: BTreeSet::from([n3_repl_u.id.clone()]),
            covered_full_syncs: BTreeSet::from([(1, 2)]),
            durable_files: BTreeMap::new(),
            has_manifest_error: false,
            allow_torn_final_incr: false,
        });

        let mut nodes = BTreeMap::new();
        nodes.insert("n1".into(), n1_tl);
        nodes.insert("n2".into(), n2_tl);
        nodes.insert("n3".into(), n3_tl);

        let dag = ReplicationLineageDag::build(&nodes);

        // 3-hop ancestry chain: repl-1@100 <= repl-2@200 <= repl-3@280.
        assert_eq!(dag.final_primary_replid.as_deref(), Some("repl-3"));
        assert!(dag.is_ancestor("repl-1", 100, "repl-3", 280));
        assert!(!dag.is_ancestor("repl-1", 101, "repl-3", 280));
        assert!(dag.is_ancestor("repl-2", 200, "repl-3", 280));
        assert!(!dag.is_ancestor("repl-2", 201, "repl-3", 280));
        assert!(dag.is_ancestor_of_final_primary("repl-1", 100));
        assert!(dag.is_ancestor_of_final_primary("repl-2", 200));

        // Exact FULLRESYNC durability boundaries on n2 (durable_us=180) and n3 (durable_us=175).
        assert!(!dag.is_offset_durable_on("n2", "repl-1", 100, 179));
        assert!(dag.is_offset_durable_on("n2", "repl-1", 100, 180));
        assert!(!dag.is_offset_durable_on("n3", "repl-1", 100, 174));
        assert!(dag.is_offset_durable_on("n3", "repl-1", 100, 175));
        assert_eq!(dag.count_replicas_durable_at("n1", "repl-1", 100, 174), 0);
        assert_eq!(dag.count_replicas_durable_at("n1", "repl-1", 100, 175), 1);
        assert_eq!(dag.count_replicas_durable_at("n1", "repl-1", 100, 180), 2);

        // Exact in-memory vs durable boundaries for WAIT/WAITAOF on n3 for (repl-2, 200).
        assert!(!dag.is_offset_in_memory_on("n3", "repl-2", 200, 229));
        assert!(dag.is_offset_in_memory_on("n3", "repl-2", 200, 230));
        assert_eq!(dag.count_replicas_in_memory_at("n2", "repl-2", 200, 229), 0);
        assert_eq!(dag.count_replicas_in_memory_at("n2", "repl-2", 200, 230), 1);
        assert_eq!(
            dag.count_replicas_durable_and_surviving(&nodes, "n2", "repl-2", 200, 259),
            (0, 0)
        );
        assert_eq!(
            dag.count_replicas_durable_and_surviving(&nodes, "n2", "repl-2", 200, 260),
            (1, 1)
        );

        // Primary EU provenance lookup traverses ancestor segments and excludes replica EUs.
        assert_eq!(dag.primary_eus_at_offset("repl-2", 200), vec![n2_u1.id]);
        assert_eq!(dag.primary_eus_at_offset("repl-3", 100), vec![n1_u0.id]);
        assert!(!dag.is_valid_primary_replid("init-n2"));
        assert!(!dag.is_valid_primary_replid("phantom-replid"));

        // Dropping n3_repl_u from n3's snapshot causes surviving_replicas to drop from 1 to 0.
        nodes.get_mut("n3").unwrap().snapshots[0]
            .surviving_eus
            .clear();
        assert_eq!(
            dag.count_replicas_durable_and_surviving(&nodes, "n2", "repl-2", 200, 260),
            (1, 0)
        );
    }

    #[test]
    fn same_boot_primary_backlog_creation_links_monotone_parent_only() {
        use crate::durability::ReplSyncRecord;
        let mk_boot_rec = |boot_id: u32, t_us: u64, role: NodeRole, replid: &str| BootRecord {
            boot_id,
            t_us,
            wall_ms: 1_000_000 + (t_us / 1000) as i64,
            mode: BootMode::Empty,
            run_id: format!("run-{boot_id}-{replid}"),
            role,
            aof_state: TraceAofState::On,
            replid: replid.to_owned(),
            repl_offset: 0,
            replid2: ZERO_REPLID.to_owned(),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![],
            crash_before: None,
            end_t_us: None,
            start_state: KvState::empty(),
        };

        // Primary n1 accepts writes on repl-pre (offsets 68, 113), then
        // `createReplicationBacklog()` calls `changeReplicationId()` + `clearReplicationId2()`
        // in-place (seed_173), switching to repl-post at offset 113..291.
        let u_pre1 = mk_unit("n1", 1, 1, 1, 100, "repl-pre", 68, Some(110));
        let u_pre2 = mk_unit("n1", 1, 2, 2, 120, "repl-pre", 113, Some(130));
        let u_post = mk_unit("n1", 1, 3, 3, 200, "repl-post", 291, Some(210));
        let mut n1_tl = mk_timeline(
            "n1",
            vec![mk_boot_rec(1, 50, NodeRole::Primary, "repl-pre")],
            vec![],
            vec![u_pre1, u_pre2, u_post],
        );

        // Replica n2 FULLRESYNCs repl-post@113 durably at 180us.
        let mut n2_tl = mk_timeline(
            "n2",
            vec![mk_boot_rec(1, 50, NodeRole::Replica, "init-n2")],
            vec![],
            vec![],
        );
        n2_tl.repl_syncs.push(ReplSyncRecord {
            boot_id: 1,
            seq: 2,
            t_us: 160,
            wall_ms: 1_000_160,
            primary_replid: "repl-post".into(),
            primary_initial_offset: 113,
            full_sync: true,
            durable_us: Some(180),
        });

        // A regressed offset (50 < 291) on a new replid MUST NOT be linked as a descendant.
        let u_regressed = mk_unit("n1", 1, 4, 4, 250, "repl-regressed", 50, Some(260));
        n1_tl
            .eu_by_id
            .insert(u_regressed.id.clone(), n1_tl.units.len());
        n1_tl.units.push(u_regressed);

        // A new boot_id (boot 2) switching replid MUST NOT be linked across boots.
        n1_tl
            .boots
            .push(mk_boot_rec(2, 300, NodeRole::Primary, "repl-boot2"));
        let u_boot2 = mk_unit("n1", 2, 1, 1, 320, "repl-boot2", 400, Some(330));
        n1_tl.eu_by_id.insert(u_boot2.id.clone(), n1_tl.units.len());
        n1_tl.units.push(u_boot2);

        let mut nodes = BTreeMap::new();
        nodes.insert("n1".into(), n1_tl);
        nodes.insert("n2".into(), n2_tl);

        let dag = ReplicationLineageDag::build(&nodes);

        assert!(dag.is_ancestor("repl-pre", 68, "repl-post", 113));
        assert!(dag.is_ancestor("repl-pre", 113, "repl-post", 113));
        assert!(!dag.is_ancestor("repl-pre", 114, "repl-post", 291));
        assert_eq!(dag.count_replicas_durable_at("n1", "repl-pre", 68, 179), 0);
        assert_eq!(dag.count_replicas_durable_at("n1", "repl-pre", 68, 180), 1);

        // Neither regression nor cross-boot restart may inherit repl-post or repl-pre.
        assert!(!dag.is_ancestor("repl-post", 113, "repl-regressed", 50));
        assert!(!dag.is_ancestor("repl-pre", 68, "repl-boot2", 400));
    }

    #[test]
    fn non_mutating_control_frame_demotion_and_inherited_durability_bounds() {
        let mk_boot_rec = |boot_id: u32, t_us: u64, role: NodeRole, replid: &str| BootRecord {
            boot_id,
            t_us,
            wall_ms: 1_000_000 + (t_us / 1000) as i64,
            mode: BootMode::Empty,
            run_id: format!("run-{boot_id}-{replid}"),
            role,
            aof_state: TraceAofState::On,
            replid: replid.to_owned(),
            repl_offset: 0,
            replid2: ZERO_REPLID.to_owned(),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![],
            crash_before: None,
            end_t_us: None,
            start_state: KvState::empty(),
        };

        let mk_rc = |boot_id: u32,
                     seq: u64,
                     t_us: u64,
                     role: NodeRole,
                     replid: &str,
                     repl_offset: i64,
                     replid2: &str,
                     second_replid_offset: i64| RoleChangeRecord {
            boot_id,
            seq,
            t_us,
            wall_ms: 1_000_000 + (t_us / 1000) as i64,
            role,
            replid: replid.to_owned(),
            repl_offset,
            replid2: replid2.to_owned(),
            second_replid_offset,
            primary_host: None,
            primary_port: None,
        };

        // Primary n1 mutates at offset 100 (durable at 120us), then sends a 37-byte non-mutating
        // `REPLCONF GETACK *` frame advancing its offset to 137 before demoting to Replica.
        let n1_u1 = mk_unit("n1", 1, 1, 2, 100, "repl-1", 100, Some(120));
        let n1_demote = mk_rc(1, 3, 140, NodeRole::Replica, "repl-1", 137, "", -1);
        let n1_tl = mk_timeline(
            "n1",
            vec![mk_boot_rec(1, 50, NodeRole::Primary, "repl-1")],
            vec![n1_demote],
            vec![n1_u1],
        );

        // Replica n2 applies the write at 100 (durable at 125us), receives the 37-byte GETACK
        // advancing its offset to 137, promotes to repl-2 at 137 (replid2=repl-1, off2=138), and
        // writes at offset 200 (durable at 210us). Also inject a spurious Replica demotion from n2
        // on repl-1 at offset 9999 to verify non-origin nodes cannot extend repl-1's end_offset.
        let mut n2_u1 = mk_unit("n2", 1, 1, 2, 110, "repl-1", 100, Some(125));
        n2_u1.cause = MutateCause::Repl;
        let n2_forged_demote = mk_rc(1, 3, 130, NodeRole::Replica, "repl-1", 9999, "", -1);
        let n2_promote = mk_rc(1, 4, 150, NodeRole::Primary, "repl-2", 137, "repl-1", 138);
        let n2_u2 = mk_unit("n2", 1, 2, 5, 200, "repl-2", 200, Some(210));
        let n2_tl = mk_timeline(
            "n2",
            vec![mk_boot_rec(1, 50, NodeRole::Replica, "init-n2")],
            vec![n2_forged_demote, n2_promote],
            vec![n2_u1, n2_u2],
        );

        let mut nodes = BTreeMap::new();
        nodes.insert("n1".into(), n1_tl.clone());
        nodes.insert("n2".into(), n2_tl.clone());

        let dag = ReplicationLineageDag::build(&nodes);

        // Origin primary demotion extends repl-1 to 137, but non-origin n2 demotion (9999) is ignored.
        assert_eq!(dag.max_known_primary_offset("repl-1"), Some(137));
        assert_eq!(dag.max_primary_mut_offset_le("repl-1", 137), Some(100));
        assert_eq!(dag.max_primary_mut_offset_le("unknown", 137), None);

        // Inherited durability across the +37B control-frame boundary succeeds once all mutating
        // writes <= 137 (i.e. offset 100) AND the new write at 200 are durable.
        assert!(!dag.is_offset_durable_on("n2", "repl-2", 200, 209));
        assert!(dag.is_offset_durable_on("n2", "repl-2", 200, 210));
        assert_eq!(
            dag.durable_repl_offset_at("n2", 210),
            Some(("repl-2".into(), 200))
        );

        // Adversarial negative: if primary n1 actually had another mutating write at offset 120
        // (<= 137) that n2 never applied/fsynced, inherited durability MUST return false!
        let mut nodes_missing = BTreeMap::new();
        let mut n1_extra = n1_tl;
        let u_extra = mk_unit("n1", 1, 2, 4, 130, "repl-1", 120, Some(135));
        n1_extra
            .eu_by_id
            .insert(u_extra.id.clone(), n1_extra.units.len());
        n1_extra.units.push(u_extra);
        nodes_missing.insert("n1".into(), n1_extra);
        nodes_missing.insert("n2".into(), n2_tl);

        let dag_missing = ReplicationLineageDag::build(&nodes_missing);
        assert_eq!(
            dag_missing.max_primary_mut_offset_le("repl-1", 137),
            Some(120)
        );
        assert!(!dag_missing.is_offset_durable_on("n2", "repl-2", 200, 210));
        assert_eq!(dag_missing.durable_repl_offset_at("n2", 210), None);
    }

    #[test]
    fn primary_info_sample_registers_quiet_q1_backlog_replid_but_ignores_replicas() {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "n3".into(),
            mk_timeline(
                "n3",
                vec![BootRecord {
                    boot_id: 1,
                    t_us: 50,
                    wall_ms: 1_000_050,
                    mode: BootMode::Empty,
                    run_id: "run-1-n3".into(),
                    role: NodeRole::Primary,
                    aof_state: TraceAofState::On,
                    replid: "boot-replid".into(),
                    repl_offset: 0,
                    replid2: ZERO_REPLID.into(),
                    second_replid_offset: -1,
                    aof_base_file: None,
                    aof_incr_files: vec![],
                    crash_before: None,
                    end_t_us: None,
                    start_state: KvState::empty(),
                }],
                vec![],
                vec![],
            ),
        );
        let mk_sample = |node_id: &str, role: &str, replid: &str, off: &str| NodeSampleRecord {
            seq: 1,
            node_id: node_id.to_owned(),
            invoke_us: 100,
            t_us: 101,
            reachable: true,
            error: None,
            fields: BTreeMap::from([
                ("role".to_owned(), role.to_owned()),
                ("master_replid".to_owned(), replid.to_owned()),
                ("master_repl_offset".to_owned(), off.to_owned()),
            ]),
        };
        let mut samples = BTreeMap::new();
        samples.insert(
            "n3".into(),
            vec![mk_sample("n3", "master", "q1-backlog-replid", "70")],
        );
        samples.insert(
            "n6".into(),
            vec![mk_sample("n6", "slave", "replica-only-replid", "999")],
        );

        let dag = ReplicationLineageDag::build_with_samples(&nodes, &samples);
        assert!(dag.is_valid_primary_replid("q1-backlog-replid"));
        assert_eq!(dag.max_known_primary_offset("q1-backlog-replid"), Some(70));
        assert!(!dag.is_valid_primary_replid("replica-only-replid"));
        assert_eq!(dag.max_known_primary_offset("replica-only-replid"), None);
    }
}
