// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Strict safe-cluster invariants automatically enabled whenever `TopologyMode::Cluster`:
//!
//! 1. [`NoPartitionedRebootWrites`] (`Safety`): a node that reboots while isolated from a
//!    majority of cluster primaries must not declare `cluster_state:ok` or execute acknowledged
//!    client writes before re-establishing cluster-bus quorum.
//! 2. [`NoSplitBrainWrites`] (`Safety`): two distinct nodes must never both execute acknowledged
//!    client writes to the same hash slot concurrently, while in disconnected cluster-bus
//!    components, or with a stale lower `config_epoch` after a higher-epoch writer.
//! 3. [`CrossFailoverDurability`] (`Safety`): acknowledged client writes must survive failover,
//!    partition-heal resync, and slot migration onto the final post-quiesce slot primary (both at
//!    the replication-lineage level and the final DB 0 value level).
//! 4. [`ClusterReadMonotonicity`] (`Safety`): enforces global real-time read-your-writes and
//!    cross-node monotonic reads across failovers, partitions, and slot handovers.
//! 5. [`ClusterReplicaConvergence`] (`Liveness`): after quiesce, every live replica must follow
//!    a live primary and converge to identical DB 0 state.
//! 6. [`ClusterGossipConvergence`] (`Liveness`): after quiesce, all live nodes must agree on
//!    cluster membership (`known_node_ids`), `cluster_current_epoch`, and healthy cluster state
//!    (`cluster_state:ok`, `16384` slots ok, `0` failed slots/nodes).
//!
//! Stock gossip Cluster v1 is expected to fail several of these checks (for example, partitioned
//! reboot writes, split-brain/lost failover writes, and stale reads across failovers); consensus-
//! backed Cluster v2 designs should satisfy all of them.

use crate::durability::{ExecutionUnit, NodeTimeline};
use crate::kv_model::{
    check_read_reply, extract_op_keys, key_hash_slot, ExecutionUnitId, KeyAccess, KvState, KvValue,
    SlotId,
};
use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use crate::snapshot_verifier::ObservedNodesConf;
use dst_schema::{
    ByteStr, ClientOutcome, DirectorEventKind, FaultAction, InitialRole, LinkDirection,
    MutateCause, NodeRole, PartitionEndpoint, PortFilter, SimFaultsEventKind, TopologyMode,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const CLUSTER_SLOTS: usize = 16_384;
pub(crate) const TTL_EXPIRY_MARGIN_MS: i64 = 5_000;

/// Computes Cluster safety reachability counters for `TopologyMode::Cluster` runs.
pub fn cluster_safety_reachability_counters(ctx: &CheckContext<'_>) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    if ctx.schedule.topology.mode != TopologyMode::Cluster {
        return out;
    }
    let intervals = build_peer_partition_intervals(ctx);
    let bus_intervals: Vec<&PeerPartitionInterval> =
        intervals.iter().filter(|i| i.blocks_bus).collect();
    out.insert(
        "cluster_peer_partition_intervals".to_owned(),
        bus_intervals.len() as u64,
    );

    let mut partitioned_reboots = 0u64;
    for (node_id, tl) in ctx.nodes {
        for boot in &tl.boots {
            if boot.boot_id <= 1 {
                continue;
            }
            let primaries = primaries_at(ctx, boot.t_us);
            if primaries.len() >= 2 {
                let quorum = primaries.len() / 2 + 1;
                if reachable_primary_count(node_id, &primaries, &bus_intervals, boot.t_us) < quorum
                {
                    partitioned_reboots += 1;
                }
            }
        }
    }
    out.insert(
        "cluster_partitioned_reboots".to_owned(),
        partitioned_reboots,
    );

    let promotions: u64 = ctx
        .nodes
        .values()
        .flat_map(|tl| tl.role_changes.iter())
        .filter(|rc| rc.role == NodeRole::Primary)
        .count() as u64;
    out.insert("cluster_failover_promotions".to_owned(), promotions);

    out
}

fn has_cluster_replicas(ctx: &CheckContext<'_>) -> bool {
    ctx.schedule
        .topology
        .nodes
        .iter()
        .any(|n| n.initial_role == InitialRole::Replica)
}

fn node_role_at(ctx: &CheckContext<'_>, node_id: &str, t_us: u64) -> NodeRole {
    let fallback = ctx
        .schedule
        .topology
        .nodes
        .iter()
        .find(|n| n.node_id == node_id)
        .map(|n| match n.initial_role {
            InitialRole::Primary => NodeRole::Primary,
            InitialRole::Replica => NodeRole::Replica,
        })
        .unwrap_or(NodeRole::Primary);
    ctx.nodes
        .get(node_id)
        .and_then(|tl| tl.cluster_configs.iter().rfind(|cc| cc.t_us <= t_us))
        .map(|cc| cc.role)
        .unwrap_or(fallback)
}

pub(crate) fn boot_id_at(tl: &NodeTimeline, t_us: u64) -> u32 {
    tl.boots
        .iter()
        .rfind(|b| b.t_us <= t_us)
        .map(|b| b.boot_id)
        .unwrap_or(1)
}

fn collect_evict_times_by_db0_key(ctx: &CheckContext<'_>) -> BTreeMap<Vec<u8>, Vec<u64>> {
    let mut out: BTreeMap<Vec<u8>, Vec<u64>> = BTreeMap::new();
    for tl in ctx.nodes.values() {
        if tl.maxmemory == 0 {
            continue;
        }
        for eu in &tl.units {
            for sub in &eu.records {
                if sub.cause != MutateCause::Internal || sub.db != 0 {
                    continue;
                }
                let is_del = sub.argv.first().and_then(ByteStr::as_str).is_some_and(|c| {
                    c.eq_ignore_ascii_case("DEL") || c.eq_ignore_ascii_case("UNLINK")
                });
                if is_del {
                    for k in sub.argv.iter().skip(1) {
                        out.entry(k.as_bytes().to_vec()).or_default().push(eu.t_us);
                    }
                }
            }
        }
    }
    for v in out.values_mut() {
        v.sort_unstable();
    }
    out
}

type InternalHashMutation = (u64, Option<KvValue>);
type InternalHashMutationsByKey = BTreeMap<Vec<u8>, Vec<InternalHashMutation>>;

fn collect_internal_hash_mutations_by_db0_key(
    ctx: &CheckContext<'_>,
) -> InternalHashMutationsByKey {
    let mut out: InternalHashMutationsByKey = BTreeMap::new();
    for tl in ctx.nodes.values() {
        for eu in &tl.units {
            let mut state_after_cached: Option<Option<&KvState>> = None;
            for sub in &eu.records {
                if sub.cause != MutateCause::Internal || sub.db != 0 {
                    continue;
                }
                let is_hdel = sub
                    .argv
                    .first()
                    .and_then(ByteStr::as_str)
                    .is_some_and(|c| c.eq_ignore_ascii_case("HDEL"));
                if is_hdel && sub.argv.len() >= 2 {
                    let key = sub.argv[1].as_bytes();
                    let state_after =
                        *state_after_cached.get_or_insert_with(|| tl.state_after(&eu.id));
                    let val_after = state_after
                        .and_then(|s| s.get(0, key))
                        .map(|e| e.value.clone());
                    out.entry(key.to_vec())
                        .or_default()
                        .push((eu.t_us, val_after));
                }
            }
        }
    }
    for v in out.values_mut() {
        v.sort_by_key(|(t, _)| *t);
    }
    out
}

fn collect_db0_flush_times(ctx: &CheckContext<'_>) -> Vec<u64> {
    let mut times: Vec<u64> = ctx
        .nodes
        .values()
        .flat_map(|tl| tl.units.iter())
        .filter(|eu| eu.touched_all_dbs || eu.touched_all_in_db.contains(&0))
        .map(|eu| eu.t_us)
        .collect();
    times.sort_unstable();
    times
}

pub(crate) fn any_time_in_range(sorted_times: &[u64], lo: u64, hi: u64) -> bool {
    if lo > hi {
        return false;
    }
    let idx = sorted_times.partition_point(|&t| t < lo);
    sorted_times.get(idx).is_some_and(|&t| t <= hi)
}

// ---------------------------------------------------------------------------
// Shared Cluster v2 helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct PeerPartitionInterval {
    src: String,
    dst: String,
    start_us: u64,
    end_us: u64,
    blocks_bus: bool,
}

impl PeerPartitionInterval {
    fn blocks_pair_at(&self, a: &str, b: &str, t_us: u64) -> bool {
        if !self.blocks_bus || t_us < self.start_us || t_us >= self.end_us {
            return false;
        }
        // Even a one-way cluster-bus drop prevents bidirectional gossip/consensus handshakes.
        (self.src == a && self.dst == b) || (self.src == b && self.dst == a)
    }
}

fn build_peer_partition_intervals(ctx: &CheckContext<'_>) -> Vec<PeerPartitionInterval> {
    let topology_nodes: BTreeSet<&str> = ctx
        .schedule
        .topology
        .nodes
        .iter()
        .map(|n| n.node_id.as_str())
        .collect();
    let bus_ports: BTreeMap<&str, u16> = ctx
        .schedule
        .topology
        .nodes
        .iter()
        .filter_map(|n| n.cluster_bus_port.map(|p| (n.node_id.as_str(), p)))
        .collect();

    let port_blocks_bus = |src: &str, dst: &str, port: Option<u16>| -> bool {
        match port {
            None | Some(0) => true,
            Some(p) => {
                bus_ports.get(dst).copied() == Some(p) || bus_ports.get(src).copied() == Some(p)
            }
        }
    };

    struct PartitionApplyRec {
        start_us: u64,
        src: String,
        dst: String,
        port: Option<u16>,
        end_ms: Option<u64>,
        owner_node: String,
    }
    struct PartitionHealRec {
        t_us: u64,
        src: String,
        dst: String,
        port: Option<u16>,
        owner_node: String,
    }

    // 1. Primary ground truth: `simfaults_trace.jsonl` PartitionApply / PartitionHeal events.
    let mut applies: Vec<PartitionApplyRec> = Vec::new();
    let mut heals: Vec<PartitionHealRec> = Vec::new();
    for (owner_node, recs) in &ctx.run.simfaults_traces {
        for rec in recs {
            let (Some(src), Some(dst)) = (rec.src.as_deref(), rec.dst.as_deref()) else {
                continue;
            };
            if !topology_nodes.contains(src) || !topology_nodes.contains(dst) {
                continue;
            }
            match rec.event {
                SimFaultsEventKind::PartitionApply => {
                    applies.push(PartitionApplyRec {
                        start_us: rec.t_us,
                        src: src.to_owned(),
                        dst: dst.to_owned(),
                        port: rec.port,
                        end_ms: rec.end_ms,
                        owner_node: owner_node.clone(),
                    });
                }
                SimFaultsEventKind::PartitionHeal => {
                    heals.push(PartitionHealRec {
                        t_us: rec.t_us,
                        src: src.to_owned(),
                        dst: dst.to_owned(),
                        port: rec.port,
                        owner_node: owner_node.clone(),
                    });
                }
                _ => {}
            }
        }
    }

    if !applies.is_empty() {
        applies.sort_by_key(|a| a.start_us);
        heals.sort_by_key(|h| h.t_us);

        let mut intervals = Vec::new();
        for a in applies {
            // Prefer exact matching PartitionHeal on the same owner node (or either endpoint).
            let heal_us = heals
                .iter()
                .find(|h| {
                    h.t_us >= a.start_us
                        && h.owner_node == a.owner_node
                        && h.port == a.port
                        && ((h.src == a.src && h.dst == a.dst)
                            || (h.src == a.dst && h.dst == a.src))
                })
                .or_else(|| {
                    heals.iter().find(|h| {
                        h.t_us >= a.start_us
                            && h.port == a.port
                            && ((h.src == a.src && h.dst == a.dst)
                                || (h.src == a.dst && h.dst == a.src))
                    })
                })
                .map(|h| h.t_us);

            let scheduled_end_us = a
                .end_ms
                .map(|ms| ms.saturating_mul(1_000))
                .unwrap_or(u64::MAX);
            let end_us = heal_us.map_or(scheduled_end_us, |h| h.min(scheduled_end_us));
            let blocks_bus = port_blocks_bus(&a.src, &a.dst, a.port);
            intervals.push(PeerPartitionInterval {
                src: a.src,
                dst: a.dst,
                start_us: a.start_us,
                end_us: end_us.max(a.start_us),
                blocks_bus,
            });
        }
        return intervals;
    }

    // 2. Fallback when `simfaults_trace.jsonl` has no partition records (e.g. synthetic runs
    //    populating `director_trace.jsonl` + `schedule.atoms`): derive from `AtomFired`/`AtomEnded`.
    let atom_by_id: BTreeMap<u32, &dst_schema::FaultAtom> =
        ctx.schedule.atoms.iter().map(|a| (a.id, a)).collect();
    let mut fired_at: BTreeMap<u32, u64> = BTreeMap::new();
    let mut ended_at: BTreeMap<u32, u64> = BTreeMap::new();
    for rec in &ctx.run.director_trace {
        let Some(atom_id) = rec.atom_id else {
            continue;
        };
        match rec.event {
            DirectorEventKind::AtomFired => {
                fired_at.entry(atom_id).or_insert(rec.t_us);
            }
            DirectorEventKind::AtomEnded => {
                ended_at.entry(atom_id).or_insert(rec.t_us);
            }
            _ => {}
        }
    }

    let mut intervals = Vec::new();
    for (atom_id, start_us) in fired_at {
        let Some(atom) = atom_by_id.get(&atom_id) else {
            continue;
        };
        let FaultAction::NetworkPartition { links, duration_ms } = &atom.action else {
            continue;
        };
        let end_us = ended_at
            .get(&atom_id)
            .copied()
            .unwrap_or_else(|| start_us.saturating_add(duration_ms.saturating_mul(1_000)));
        for link in links {
            let (
                PartitionEndpoint::Node { node_id: src },
                PartitionEndpoint::Node { node_id: dst },
            ) = (&link.src, &link.dst)
            else {
                continue;
            };
            let blocks_bus = match link.port_filter {
                PortFilter::All | PortFilter::ClusterBusPort => true,
                PortFilter::DataPort => false,
                PortFilter::ExactPort { port } => port_blocks_bus(src, dst, Some(port)),
            };
            // Symmetric & OutboundOnly both block bidirectional cluster-bus quorum between src/dst.
            let _ = matches!(
                link.direction,
                LinkDirection::Symmetric | LinkDirection::OutboundOnly
            );
            intervals.push(PeerPartitionInterval {
                src: src.clone(),
                dst: dst.clone(),
                start_us,
                end_us: end_us.max(start_us),
                blocks_bus,
            });
        }
    }
    intervals
}

fn primaries_at(ctx: &CheckContext<'_>, t_us: u64) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for spec in &ctx.schedule.topology.nodes {
        let fallback_role = match spec.initial_role {
            InitialRole::Primary => NodeRole::Primary,
            InitialRole::Replica => NodeRole::Replica,
        };
        let role = ctx
            .nodes
            .get(&spec.node_id)
            .and_then(|tl| tl.cluster_configs.iter().rfind(|cc| cc.t_us <= t_us))
            .map(|cc| cc.role)
            .unwrap_or(fallback_role);
        if role == NodeRole::Primary {
            out.insert(spec.node_id.clone());
        }
    }
    out
}

fn is_bus_partitioned_at(
    a: &str,
    b: &str,
    bus_intervals: &[&PeerPartitionInterval],
    t_us: u64,
) -> bool {
    if a == b {
        return false;
    }
    bus_intervals.iter().any(|i| i.blocks_pair_at(a, b, t_us))
}

fn reachable_primary_count(
    node_id: &str,
    primaries: &BTreeSet<String>,
    bus_intervals: &[&PeerPartitionInterval],
    t_us: u64,
) -> usize {
    primaries
        .iter()
        .filter(|p| !is_bus_partitioned_at(node_id, p, bus_intervals, t_us))
        .count()
}

fn are_bus_disconnected_at(
    all_nodes: &[String],
    bus_intervals: &[&PeerPartitionInterval],
    a: &str,
    b: &str,
    t_us: u64,
) -> bool {
    if a == b {
        return false;
    }
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut queue: VecDeque<&str> = VecDeque::new();
    visited.insert(a);
    queue.push_back(a);
    while let Some(cur) = queue.pop_front() {
        for next in all_nodes {
            let n = next.as_str();
            if visited.contains(n) {
                continue;
            }
            if !is_bus_partitioned_at(cur, n, bus_intervals, t_us) {
                if n == b {
                    return false;
                }
                visited.insert(n);
                queue.push_back(n);
            }
        }
    }
    true
}

fn are_continuously_disconnected(
    all_nodes: &[String],
    bus_intervals: &[&PeerPartitionInterval],
    a: &str,
    b: &str,
    t_start: u64,
    t_end: u64,
) -> bool {
    if !are_bus_disconnected_at(all_nodes, bus_intervals, a, b, t_start) {
        return false;
    }
    if t_end > t_start && !are_bus_disconnected_at(all_nodes, bus_intervals, a, b, t_end) {
        return false;
    }
    let mut change_points: BTreeSet<u64> = BTreeSet::new();
    for iv in bus_intervals {
        if iv.end_us > t_start && iv.end_us < t_end {
            change_points.insert(iv.end_us);
        }
    }
    for t in change_points {
        if !are_bus_disconnected_at(all_nodes, bus_intervals, a, b, t) {
            return false;
        }
    }
    true
}

fn is_kv_mutation_eu(eu: &ExecutionUnit) -> bool {
    !crate::durability::is_readonly_pfcount_eu(eu)
        && (!eu.touched_keys.is_empty() || !eu.touched_all_in_db.is_empty() || eu.touched_all_dbs)
}

fn find_outcome_nodes_conf<'a>(
    ctx: &'a CheckContext<'_>,
    node_id: &str,
    snap_id: &str,
) -> Option<&'a ObservedNodesConf> {
    ctx.snapshot_outcomes
        .iter()
        .find(|o| o.node_id == node_id && o.snap_id == snap_id)
        .and_then(|o| o.nodes_conf.as_ref())
}

#[derive(Clone, Debug)]
struct FinalNodeView {
    node_id: String,
    myself_id: String,
    role: NodeRole,
    primary_id: Option<String>,
    owned_slots: Vec<(u16, u16)>,
}

fn collect_final_node_views(ctx: &CheckContext<'_>) -> BTreeMap<String, FinalNodeView> {
    let mut views = BTreeMap::new();
    for (node_id, timeline) in ctx.nodes {
        let obs_final = find_outcome_nodes_conf(ctx, node_id, "final");
        let latest_cc = timeline.cluster_configs.last();
        let view = match (obs_final, latest_cc) {
            (Some(nc), Some(cc)) => {
                if cc.config_epoch > nc.config_epoch || cc.current_epoch > nc.current_epoch {
                    Some(FinalNodeView {
                        node_id: node_id.clone(),
                        myself_id: cc.myself_id.clone(),
                        role: cc.role,
                        primary_id: cc.primary_id.clone(),
                        owned_slots: cc.owned_slots.clone(),
                    })
                } else {
                    Some(FinalNodeView {
                        node_id: node_id.clone(),
                        myself_id: nc.myself_id.clone(),
                        role: nc.role,
                        primary_id: nc.primary_id.clone(),
                        owned_slots: nc.owned_slots.clone(),
                    })
                }
            }
            (Some(nc), None) => Some(FinalNodeView {
                node_id: node_id.clone(),
                myself_id: nc.myself_id.clone(),
                role: nc.role,
                primary_id: nc.primary_id.clone(),
                owned_slots: nc.owned_slots.clone(),
            }),
            (None, Some(cc)) => Some(FinalNodeView {
                node_id: node_id.clone(),
                myself_id: cc.myself_id.clone(),
                role: cc.role,
                primary_id: cc.primary_id.clone(),
                owned_slots: cc.owned_slots.clone(),
            }),
            (None, None) => None,
        };
        if let Some(v) = view {
            views.insert(node_id.clone(), v);
        }
    }
    views
}

pub(crate) fn permanently_down_nodes(ctx: &CheckContext<'_>) -> BTreeSet<String> {
    let atom_by_id: BTreeMap<u32, &dst_schema::FaultAtom> =
        ctx.schedule.atoms.iter().map(|a| (a.id, a)).collect();
    let mut down: BTreeSet<String> = BTreeSet::new();
    for rec in &ctx.run.director_trace {
        if rec.event != DirectorEventKind::AtomFired {
            continue;
        }
        let (Some(atom_id), Some(target)) = (rec.atom_id, rec.resolved_target.as_deref()) else {
            continue;
        };
        let Some(atom) = atom_by_id.get(&atom_id) else {
            continue;
        };
        match &atom.action {
            FaultAction::Crash {
                restart_after_ms: None,
                ..
            } => {
                down.insert(target.to_owned());
            }
            FaultAction::Restart { .. } => {
                down.remove(target);
            }
            _ => {}
        }
    }
    down
}

pub(crate) fn max_run_wall_ms(ctx: &CheckContext<'_>) -> i64 {
    let mut max_ms = 0i64;
    for tl in ctx.nodes.values() {
        for b in &tl.boots {
            max_ms = max_ms.max(b.wall_ms);
        }
        for eu in &tl.units {
            max_ms = max_ms.max(eu.wall_ms);
        }
        for cc in &tl.cluster_configs {
            max_ms = max_ms.max(cc.wall_ms);
        }
    }
    max_ms
}

fn config_epoch_at_eu(tl: &NodeTimeline, eu: &ExecutionUnit) -> u64 {
    tl.cluster_configs
        .iter()
        .rfind(|cc| cc.boot_id == eu.id.boot_id && cc.t_us <= eu.t_us)
        .or_else(|| {
            tl.cluster_configs
                .iter()
                .find(|cc| cc.boot_id == eu.id.boot_id)
        })
        .or_else(|| tl.cluster_configs.iter().rfind(|cc| cc.t_us <= eu.t_us))
        .map(|cc| cc.config_epoch)
        .unwrap_or(0)
}

pub(crate) fn is_expiring_entry(expire_at_ms: Option<i64>, max_wall_ms: i64) -> bool {
    expire_at_ms.is_some_and(|exp| exp <= max_wall_ms.saturating_add(TTL_EXPIRY_MARGIN_MS))
}

fn collect_evicted_db0_keys(ctx: &CheckContext<'_>) -> BTreeSet<Vec<u8>> {
    let mut evicted = BTreeSet::new();
    for tl in ctx.nodes.values() {
        if tl.maxmemory == 0 {
            continue;
        }
        for eu in &tl.units {
            for sub in &eu.records {
                if sub.cause != MutateCause::Internal || sub.db != 0 {
                    continue;
                }
                let is_del = sub.argv.first().and_then(ByteStr::as_str).is_some_and(|c| {
                    c.eq_ignore_ascii_case("DEL") || c.eq_ignore_ascii_case("UNLINK")
                });
                if is_del {
                    for k in sub.argv.iter().skip(1) {
                        evicted.insert(k.as_bytes().to_vec());
                    }
                }
            }
        }
    }
    evicted
}

fn latest_db0_flush_t_us(ctx: &CheckContext<'_>) -> Option<u64> {
    ctx.nodes
        .values()
        .flat_map(|tl| tl.units.iter())
        .filter(|eu| eu.touched_all_dbs || eu.touched_all_in_db.contains(&0))
        .map(|eu| eu.t_us)
        .max()
}

pub(crate) fn final_live_state(tl: &NodeTimeline) -> Option<&KvState> {
    tl.states.last().or_else(|| {
        tl.snapshots
            .iter()
            .find(|s| s.snap_id == "final")
            .map(|s| &s.predicted_state)
    })
}

fn find_isolation_end_us(
    node_id: &str,
    boot_t_us: u64,
    primaries: &BTreeSet<String>,
    bus_intervals: &[&PeerPartitionInterval],
) -> u64 {
    let quorum = primaries.len() / 2 + 1;
    let mut candidate_ends: BTreeSet<u64> = BTreeSet::new();
    for iv in bus_intervals {
        if iv.end_us > boot_t_us
            && iv.start_us <= boot_t_us
            && (iv.src == node_id || iv.dst == node_id)
        {
            candidate_ends.insert(iv.end_us);
        }
    }
    for t in candidate_ends {
        if reachable_primary_count(node_id, primaries, bus_intervals, t) >= quorum {
            return t;
        }
    }
    u64::MAX
}

// ---------------------------------------------------------------------------
// 1. NoPartitionedRebootWrites
// ---------------------------------------------------------------------------

/// Verifies that a node rebooting while isolated from a majority of cluster primaries never
/// declares `cluster_state:ok` or accepts acknowledged client mutations before healing to quorum.
pub struct NoPartitionedRebootWrites;

impl Invariant for NoPartitionedRebootWrites {
    fn name(&self) -> &'static str {
        "NoPartitionedRebootWrites"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        ctx.schedule.topology.mode == TopologyMode::Cluster
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        let intervals = build_peer_partition_intervals(ctx);
        let bus_intervals: Vec<&PeerPartitionInterval> =
            intervals.iter().filter(|i| i.blocks_bus).collect();
        if bus_intervals.is_empty() {
            return;
        }

        // Index acknowledged client KV EUs by `(node_id, boot_id)`.
        let mut acked_by_boot: BTreeMap<(String, u32), Vec<(u64, &ExecutionUnit)>> =
            BTreeMap::new();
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
            let Some(eu) = ctx.unit(&eu_id) else {
                continue;
            };
            if eu.cause != MutateCause::Client || !is_kv_mutation_eu(eu) {
                continue;
            }
            acked_by_boot
                .entry((eu_id.node_id.clone(), eu_id.boot_id))
                .or_default()
                .push((op.op_id, eu));
        }

        for (node_id, tl) in ctx.nodes {
            for boot in &tl.boots {
                if boot.boot_id <= 1 {
                    continue;
                }
                let primaries = primaries_at(ctx, boot.t_us);
                if primaries.len() < 2 {
                    continue;
                }
                let quorum = primaries.len() / 2 + 1;
                let reachable_at_boot =
                    reachable_primary_count(node_id, &primaries, &bus_intervals, boot.t_us);
                if reachable_at_boot >= quorum {
                    continue;
                }

                let isolation_end_us =
                    find_isolation_end_us(node_id, boot.t_us, &primaries, &bus_intervals);
                let window_end_us = boot
                    .end_t_us
                    .map_or(isolation_end_us, |e| e.min(isolation_end_us));

                // Check 1A: `cluster_state == "ok"` reported while continuously isolated since reboot.
                if let Some(samples) = ctx.node_samples.get(node_id) {
                    let ok_samples: Vec<&dst_schema::NodeSampleRecord> = samples
                        .iter()
                        .filter(|s| {
                            s.reachable
                                && s.invoke_us >= boot.t_us
                                && s.t_us < window_end_us
                                && s.fields.get("cluster_state").map(String::as_str) == Some("ok")
                        })
                        .collect();
                    if let (Some(first), Some(last)) = (ok_samples.first(), ok_samples.last()) {
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "node `{node_id}` boot {} reported cluster_state=ok ({} sample(s), first at {}us) while continuously isolated from primary quorum ({reachable_at_boot}/{}) from boot {}us until {}us",
                                boot.boot_id,
                                ok_samples.len(),
                                first.t_us,
                                primaries.len(),
                                boot.t_us,
                                window_end_us
                            ),
                            node_id: Some(node_id.clone()),
                            op_id: None,
                            eu_id: None,
                            evidence: serde_json::json!({
                                "kind": "cluster_state_ok_while_isolated",
                                "boot_id": boot.boot_id,
                                "boot_t_us": boot.t_us,
                                "isolation_end_us": isolation_end_us,
                                "window_end_us": window_end_us,
                                "reachable_primaries_at_boot": reachable_at_boot,
                                "total_primaries": primaries.len(),
                                "quorum": quorum,
                                "ok_sample_count": ok_samples.len(),
                                "first_ok_sample_t_us": first.t_us,
                                "last_ok_sample_t_us": last.t_us,
                            }),
                        });
                    }
                }

                // Check 1B: acknowledged client KV writes while continuously isolated since reboot.
                if let Some(ops) = acked_by_boot.get(&(node_id.clone(), boot.boot_id)) {
                    let mut isolated_writes: Vec<(u64, &ExecutionUnit)> = ops
                        .iter()
                        .copied()
                        .filter(|(_, eu)| eu.t_us >= boot.t_us && eu.t_us < window_end_us)
                        .collect();
                    isolated_writes.sort_by_key(|(op_id, eu)| (eu.t_us, *op_id));
                    if let Some(&(first_op_id, first_eu)) = isolated_writes.first() {
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "node `{node_id}` boot {} accepted {} acknowledged client write(s) (first op_id={first_op_id} at {}us) while continuously isolated from primary quorum ({reachable_at_boot}/{}) from boot {}us until {}us",
                                boot.boot_id,
                                isolated_writes.len(),
                                first_eu.t_us,
                                primaries.len(),
                                boot.t_us,
                                window_end_us
                            ),
                            node_id: Some(node_id.clone()),
                            op_id: Some(first_op_id),
                            eu_id: Some(first_eu.id.clone()),
                            evidence: serde_json::json!({
                                "kind": "acked_write_while_isolated",
                                "boot_id": boot.boot_id,
                                "boot_t_us": boot.t_us,
                                "isolation_end_us": isolation_end_us,
                                "window_end_us": window_end_us,
                                "reachable_primaries_at_boot": reachable_at_boot,
                                "total_primaries": primaries.len(),
                                "quorum": quorum,
                                "acked_write_count": isolated_writes.len(),
                                "first_op_id": first_op_id,
                                "first_eu_t_us": first_eu.t_us,
                            }),
                        });
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. NoSplitBrainWrites
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct SlotWrite {
    node_id: String,
    op_id: u64,
    eu_id: ExecutionUnitId,
    invoke_us: u64,
    eu_t_us: u64,
    complete_us: u64,
    config_epoch: u64,
}

/// Verifies that no two distinct nodes ever accept acknowledged client writes to the same hash
/// slot concurrently, across disconnected cluster-bus components, or with a stale lower epoch.
pub struct NoSplitBrainWrites;

impl Invariant for NoSplitBrainWrites {
    fn name(&self) -> &'static str {
        "NoSplitBrainWrites"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        ctx.schedule.topology.mode == TopologyMode::Cluster
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        let intervals = build_peer_partition_intervals(ctx);
        let bus_intervals: Vec<&PeerPartitionInterval> =
            intervals.iter().filter(|i| i.blocks_bus).collect();
        let all_nodes: Vec<String> = ctx
            .schedule
            .topology
            .nodes
            .iter()
            .map(|n| n.node_id.clone())
            .collect();

        let mut writes_by_slot: BTreeMap<SlotId, Vec<SlotWrite>> = BTreeMap::new();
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
            let Some(tl) = ctx.nodes.get(&eu_id.node_id) else {
                continue;
            };
            let Some(eu) = tl.unit(&eu_id) else {
                continue;
            };
            if eu.cause != MutateCause::Client
                || eu.touched_keys.is_empty()
                || crate::durability::is_readonly_pfcount_eu(eu)
            {
                continue;
            }
            let config_epoch = config_epoch_at_eu(tl, eu);
            let complete_us = op.complete_us.unwrap_or(eu.t_us).max(op.invoke_us);
            let mut slots_seen: BTreeSet<SlotId> = BTreeSet::new();
            for (db, key) in &eu.touched_keys {
                if *db != 0 {
                    continue;
                }
                let slot = key_hash_slot(key);
                if slots_seen.insert(slot) {
                    writes_by_slot.entry(slot).or_default().push(SlotWrite {
                        node_id: eu_id.node_id.clone(),
                        op_id: op.op_id,
                        eu_id: eu_id.clone(),
                        invoke_us: op.invoke_us,
                        eu_t_us: eu.t_us,
                        complete_us,
                        config_epoch,
                    });
                }
            }
        }

        // Deduplicate by `(&'static str reason, node_a, node_b)` while recording total affected
        // slots and the first concrete witness pair.
        struct PairEvidence {
            first_slot: SlotId,
            slots: BTreeSet<SlotId>,
            w1: SlotWrite,
            w2: SlotWrite,
        }
        let mut findings: BTreeMap<(&'static str, String, String), PairEvidence> = BTreeMap::new();

        for (slot, mut writes) in writes_by_slot {
            // Fast path: if only 1 node ever wrote to this slot, no split-brain is possible.
            let first_node = match writes.first() {
                Some(w) => w.node_id.as_str(),
                None => continue,
            };
            if writes.iter().all(|w| w.node_id == first_node) {
                continue;
            }

            writes.sort_by_key(|w| (w.eu_t_us, w.op_id));

            // Keep the latest write seen per node as we sweep forward, plus check all cross-node
            // pairs against the latest write from each other node (O(W * N_nodes)).
            let mut latest_by_node: BTreeMap<String, SlotWrite> = BTreeMap::new();
            let mut highest_epoch_by_node: BTreeMap<String, SlotWrite> = BTreeMap::new();

            for cur in &writes {
                for (prev_node, prev) in &latest_by_node {
                    if *prev_node == cur.node_id {
                        continue;
                    }
                    let (na, nb) = if prev.node_id <= cur.node_id {
                        (prev.node_id.clone(), cur.node_id.clone())
                    } else {
                        (cur.node_id.clone(), prev.node_id.clone())
                    };

                    // Condition 1: overlapping real-time execution windows.
                    if prev.invoke_us < cur.complete_us && cur.invoke_us < prev.complete_us {
                        let key = ("concurrent_overlap", na.clone(), nb.clone());
                        findings
                            .entry(key)
                            .and_modify(|e| {
                                e.slots.insert(slot);
                            })
                            .or_insert_with(|| {
                                let mut slots = BTreeSet::new();
                                slots.insert(slot);
                                PairEvidence {
                                    first_slot: slot,
                                    slots,
                                    w1: prev.clone(),
                                    w2: cur.clone(),
                                }
                            });
                    }

                    // Condition 2: continuously disconnected cluster-bus components across both writes.
                    if !bus_intervals.is_empty()
                        && are_continuously_disconnected(
                            &all_nodes,
                            &bus_intervals,
                            &prev.node_id,
                            &cur.node_id,
                            prev.eu_t_us,
                            cur.eu_t_us,
                        )
                    {
                        let key = ("disconnected_partition", na.clone(), nb.clone());
                        findings
                            .entry(key)
                            .and_modify(|e| {
                                e.slots.insert(slot);
                            })
                            .or_insert_with(|| {
                                let mut slots = BTreeSet::new();
                                slots.insert(slot);
                                PairEvidence {
                                    first_slot: slot,
                                    slots,
                                    w1: prev.clone(),
                                    w2: cur.clone(),
                                }
                            });
                    }
                }

                // Condition 3: strictly stale config_epoch writing AFTER a higher-epoch node wrote.
                for (other_node, hi) in &highest_epoch_by_node {
                    if *other_node == cur.node_id {
                        continue;
                    }
                    if hi.config_epoch > 0
                        && cur.config_epoch < hi.config_epoch
                        && cur.eu_t_us > hi.eu_t_us
                    {
                        let (na, nb) = if hi.node_id <= cur.node_id {
                            (hi.node_id.clone(), cur.node_id.clone())
                        } else {
                            (cur.node_id.clone(), hi.node_id.clone())
                        };
                        let key = ("stale_epoch_after_handover", na, nb);
                        findings
                            .entry(key)
                            .and_modify(|e| {
                                e.slots.insert(slot);
                            })
                            .or_insert_with(|| {
                                let mut slots = BTreeSet::new();
                                slots.insert(slot);
                                PairEvidence {
                                    first_slot: slot,
                                    slots,
                                    w1: hi.clone(),
                                    w2: cur.clone(),
                                }
                            });
                    }
                }

                latest_by_node.insert(cur.node_id.clone(), cur.clone());
                let replace_hi = highest_epoch_by_node
                    .get(&cur.node_id)
                    .is_none_or(|old| cur.config_epoch >= old.config_epoch);
                if replace_hi {
                    highest_epoch_by_node.insert(cur.node_id.clone(), cur.clone());
                }
            }
        }

        for ((reason, node_a, node_b), ev) in findings {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!(
                    "split-brain acknowledged writes ({reason}) across {} slot(s) between `{}` (op_id={}, epoch={}, t={}us) and `{}` (op_id={}, epoch={}, t={}us) on slot {}",
                    ev.slots.len(),
                    ev.w1.node_id,
                    ev.w1.op_id,
                    ev.w1.config_epoch,
                    ev.w1.eu_t_us,
                    ev.w2.node_id,
                    ev.w2.op_id,
                    ev.w2.config_epoch,
                    ev.w2.eu_t_us,
                    ev.first_slot
                ),
                node_id: Some(ev.w2.node_id.clone()),
                op_id: Some(ev.w2.op_id),
                eu_id: Some(ev.w2.eu_id.clone()),
                evidence: serde_json::json!({
                    "reason": reason,
                    "node_a": node_a,
                    "node_b": node_b,
                    "affected_slot_count": ev.slots.len(),
                    "first_slot": ev.first_slot,
                    "write_1": {
                        "node_id": ev.w1.node_id,
                        "op_id": ev.w1.op_id,
                        "eu_id": ev.w1.eu_id,
                        "invoke_us": ev.w1.invoke_us,
                        "eu_t_us": ev.w1.eu_t_us,
                        "complete_us": ev.w1.complete_us,
                        "config_epoch": ev.w1.config_epoch,
                    },
                    "write_2": {
                        "node_id": ev.w2.node_id,
                        "op_id": ev.w2.op_id,
                        "eu_id": ev.w2.eu_id,
                        "invoke_us": ev.w2.invoke_us,
                        "eu_t_us": ev.w2.eu_t_us,
                        "complete_us": ev.w2.complete_us,
                        "config_epoch": ev.w2.config_epoch,
                    },
                }),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// 3. CrossFailoverDurability
// ---------------------------------------------------------------------------

/// Verifies that acknowledged client writes survive failover, partition-heal resync, and slot
/// migration onto the final post-quiesce slot owner.
pub struct CrossFailoverDurability;

impl Invariant for CrossFailoverDurability {
    fn name(&self) -> &'static str {
        "CrossFailoverDurability"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        ctx.schedule.topology.mode == TopologyMode::Cluster
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        // Part A: Lineage-level failover write loss (works even if no_quiesce or key overwritten).
        // If `peer_id != eu.node_id` promoted to Primary shifting off `eu.repl.replid` at an
        // offset strictly below `eu.repl.end_off`, then `eu` was indisputably dropped on failover.
        let mut promotions_by_parent_replid: BTreeMap<String, Vec<(String, u64, i64)>> =
            BTreeMap::new();
        for (peer_id, tl) in ctx.nodes {
            for rc in &tl.role_changes {
                if rc.role == NodeRole::Primary
                    && !rc.replid2.is_empty()
                    && rc.replid2 != "0000000000000000000000000000000000000000"
                    && rc.second_replid_offset > 0
                {
                    promotions_by_parent_replid
                        .entry(rc.replid2.clone())
                        .or_default()
                        .push((peer_id.clone(), rc.t_us, rc.second_replid_offset - 1));
                }
            }
        }

        // Deduplicate lineage violations per `(src_node, promoted_node, replid)` while counting
        // all dropped acknowledged writes.
        struct LineageLoss {
            first_op_id: u64,
            first_eu_id: ExecutionUnitId,
            first_eu_off: i64,
            max_lost_off: i64,
            promoted_off: i64,
            promoted_t_us: u64,
            lost_count: usize,
        }
        let mut lineage_losses: BTreeMap<(String, String, String), LineageLoss> = BTreeMap::new();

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
            let Some(eu) = ctx.unit(&eu_id) else {
                continue;
            };
            if eu.cause != MutateCause::Client || !is_kv_mutation_eu(eu) {
                continue;
            }
            let Some(repl) = &eu.repl else {
                continue;
            };
            if repl.end_off <= 0 {
                continue;
            }
            let Some(promos) = promotions_by_parent_replid.get(&repl.replid) else {
                continue;
            };
            for (peer_id, promo_t_us, promo_off) in promos {
                if *peer_id == eu_id.node_id {
                    continue;
                }
                if *promo_off < repl.end_off {
                    let key = (eu_id.node_id.clone(), peer_id.clone(), repl.replid.clone());
                    lineage_losses
                        .entry(key)
                        .and_modify(|e| {
                            e.lost_count += 1;
                            e.max_lost_off = e.max_lost_off.max(repl.end_off);
                        })
                        .or_insert_with(|| LineageLoss {
                            first_op_id: op.op_id,
                            first_eu_id: eu_id.clone(),
                            first_eu_off: repl.end_off,
                            max_lost_off: repl.end_off,
                            promoted_off: *promo_off,
                            promoted_t_us: *promo_t_us,
                            lost_count: 1,
                        });
                }
            }
        }

        for ((src_node, promoted_node, replid), loss) in lineage_losses {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!(
                    "failover to `{promoted_node}` at {}us (offset {}) dropped {} acknowledged client write(s) from `{src_node}` on replid `{replid}` (first op_id={} at offset {}, max lost offset {})",
                    loss.promoted_t_us,
                    loss.promoted_off,
                    loss.lost_count,
                    loss.first_op_id,
                    loss.first_eu_off,
                    loss.max_lost_off
                ),
                node_id: Some(promoted_node.clone()),
                op_id: Some(loss.first_op_id),
                eu_id: Some(loss.first_eu_id.clone()),
                evidence: serde_json::json!({
                    "kind": "lineage_failover_loss",
                    "source_node": src_node,
                    "promoted_node": promoted_node,
                    "parent_replid": replid,
                    "promoted_offset": loss.promoted_off,
                    "promoted_t_us": loss.promoted_t_us,
                    "first_lost_op_id": loss.first_op_id,
                    "first_lost_offset": loss.first_eu_off,
                    "max_lost_offset": loss.max_lost_off,
                    "lost_acked_write_count": loss.lost_count,
                }),
            });
        }

        // Part B: Value-level post-quiesce survival on the final primary owning each slot.
        if ctx.schedule.quiesce.no_quiesce {
            return;
        }

        let final_views = collect_final_node_views(ctx);
        let mut slot_owner_lists: Vec<Vec<String>> = vec![Vec::new(); CLUSTER_SLOTS];
        for view in final_views.values() {
            if view.role != NodeRole::Primary {
                continue;
            }
            for &(lo, hi) in &view.owned_slots {
                let end = hi.min((CLUSTER_SLOTS - 1) as u16);
                for slot in lo..=end {
                    slot_owner_lists[slot as usize].push(view.node_id.clone());
                }
            }
        }
        let final_slot_owner: Vec<Option<String>> = slot_owner_lists
            .into_iter()
            .map(|mut owners| {
                if owners.len() == 1 {
                    owners.pop()
                } else {
                    None
                }
            })
            .collect();

        let max_wall_ms = max_run_wall_ms(ctx);
        let evicted_keys = collect_evicted_db0_keys(ctx);
        let latest_flush = latest_db0_flush_t_us(ctx);

        // Index all executed `cause=client` EUs touching each DB 0 key, plus the set of EUs
        // matched to `ClientOutcome::Ok` client ops.
        let mut ok_eu_ids: BTreeSet<ExecutionUnitId> = BTreeSet::new();
        for op in ctx.client_ops {
            if op.outcome != ClientOutcome::Ok {
                continue;
            }
            if let Some(eu_id) = ctx
                .matched_eu_for_attempt(op.op_id, op.attempt)
                .or_else(|| ctx.matched_eu(op.op_id))
            {
                ok_eu_ids.insert(eu_id);
            }
        }

        struct KeyClientEu {
            t_us: u64,
            eu_id: ExecutionUnitId,
            val_after: Option<KvValue>,
        }
        let mut client_eus_by_key: BTreeMap<Vec<u8>, Vec<KeyClientEu>> = BTreeMap::new();
        for tl in ctx.nodes.values() {
            for eu in &tl.units {
                if eu.cause != MutateCause::Client {
                    continue;
                }
                let state_after = tl.state_after(&eu.id);
                for (db, key) in &eu.touched_keys {
                    if *db != 0 {
                        continue;
                    }
                    let val_after = state_after
                        .and_then(|s| s.get(0, key))
                        .map(|e| e.value.clone());
                    client_eus_by_key
                        .entry(key.clone())
                        .or_default()
                        .push(KeyClientEu {
                            t_us: eu.t_us,
                            eu_id: eu.id.clone(),
                            val_after,
                        });
                }
            }
        }

        let has_replicas = has_cluster_replicas(ctx);
        let mut reported_keys: BTreeSet<(String, Vec<u8>)> = BTreeSet::new();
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
            let Some(src_tl) = ctx.nodes.get(&eu_id.node_id) else {
                continue;
            };
            let Some(eu) = src_tl.unit(&eu_id) else {
                continue;
            };
            if eu.cause != MutateCause::Client
                || eu.touched_keys.is_empty()
                || crate::durability::is_readonly_pfcount_eu(eu)
            {
                continue;
            }
            let comp_us = op.complete_us.unwrap_or(eu.t_us);
            let is_locally_durable = (eu.appendonly_on && eu.appendfsync_mode == "always")
                || eu.durable_us.is_some_and(|d| d <= comp_us);
            let src_rebooted_after = src_tl.boots.iter().any(|b| b.boot_id > eu_id.boot_id);
            if latest_flush.is_some_and(|ft| ft >= eu.t_us) {
                continue;
            }
            let Some(state_after) = src_tl.state_after(&eu_id) else {
                continue;
            };
            let state_before = eu
                .timeline_idx
                .checked_sub(1)
                .and_then(|idx| src_tl.states.get(idx));

            for (db, key) in &eu.touched_keys {
                if *db != 0 {
                    continue;
                }
                if evicted_keys.contains(key) {
                    continue;
                }
                let slot = key_hash_slot(key);
                let Some(owner_id) = final_slot_owner[slot as usize].as_ref() else {
                    continue;
                };
                // In a 0-replica shard (no peer to quorum-replicate to), losing an unfsynced
                // non-always write across a single-node crash on the same owner is expected.
                if !has_replicas
                    && owner_id == &eu_id.node_id
                    && !is_locally_durable
                    && src_rebooted_after
                {
                    continue;
                }
                let Some(owner_tl) = ctx.nodes.get(owner_id) else {
                    continue;
                };
                let Some(owner_final) = final_live_state(owner_tl) else {
                    continue;
                };

                let expected_entry = state_after.get(0, key);
                if let Some(exp) = expected_entry {
                    if super::replication_safety::is_expiring_kv_entry(exp, max_wall_ms) {
                        continue;
                    }
                } else {
                    // For a delete (`expected_entry == None`), only flag resurrection if the key
                    // actually existed immediately before `eu`.
                    if state_before.and_then(|s| s.get(0, key)).is_none() {
                        continue;
                    }
                }

                let final_entry = owner_final.get(0, key);
                let expected_val = expected_entry.map(|e| &e.value);
                let final_val = final_entry.map(|e| &e.value);
                let values_match = match (expected_val, final_val) {
                    (None, None) => true,
                    (Some(ev), Some(fv)) => {
                        super::replication_safety::kv_values_converged_at(ev, fv, max_wall_ms)
                    }
                    _ => false,
                };
                if values_match {
                    continue;
                }

                // Allow if a later `ClientOutcome::Ok` write superseded `eu` (that op is checked
                // itself), OR another executed client EU at/after `op.invoke_us` produced `final_val`.
                let superseded_or_explained = client_eus_by_key.get(key).is_some_and(|list| {
                    list.iter().any(|kce| {
                        if kce.eu_id == eu_id {
                            return false;
                        }
                        let later_ok = kce.t_us > eu.t_us && ok_eu_ids.contains(&kce.eu_id);
                        let explains_final =
                            kce.t_us >= op.invoke_us && kce.val_after.as_ref() == final_val;
                        later_ok || explains_final
                    })
                });
                if superseded_or_explained {
                    continue;
                }

                if !reported_keys.insert((owner_id.clone(), key.clone())) {
                    continue;
                }

                let reason = match (expected_val, final_val) {
                    (Some(_), None) => "missing_on_final_owner",
                    (Some(_), Some(_)) => "stale_value_on_final_owner",
                    (None, Some(_)) => "deleted_key_resurrected",
                    (None, None) => unreachable!(),
                };
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "acknowledged write op_id={} on `{}` to key `{}` (slot {slot}) failed cross-failover durability ({reason}) on final primary `{owner_id}`",
                        op.op_id,
                        eu_id.node_id,
                        ByteStr::from(key.as_slice()).to_lossy_string()
                    ),
                    node_id: Some(owner_id.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu_id.clone()),
                    evidence: serde_json::json!({
                        "kind": reason,
                        "source_node": eu_id.node_id,
                        "final_owner": owner_id,
                        "slot": slot,
                        "key": ByteStr::from(key.as_slice()),
                        "expected_type": expected_val.map(KvValue::type_name),
                        "observed_type": final_val.map(KvValue::type_name),
                    }),
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 4. ClusterReadMonotonicity
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ClientKeyWrite {
    node_id: String,
    eu_id: ExecutionUnitId,
    eu_t_us: u64,
    op_id: Option<u64>,
    invoke_us: u64,
    complete_us: Option<u64>,
    op_end_us: u64,
    val_after: Option<KvValue>,
    expire_at_ms: Option<i64>,
    is_locally_durable: bool,
}

#[derive(Clone, Debug)]
struct KeyReadOp {
    op_id: u64,
    node_id: String,
    boot_id: u32,
    invoke_us: u64,
    complete_us: u64,
    wall_hi: i64,
    feasible_entries: Vec<(Option<KvValue>, Option<i64>)>,
}

/// Verifies global real-time read-your-writes and cross-node monotonic reads across failovers,
/// partitions, and slot handovers.
pub struct ClusterReadMonotonicity;

impl Invariant for ClusterReadMonotonicity {
    fn name(&self) -> &'static str {
        "ClusterReadMonotonicity"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        ctx.schedule.topology.mode == TopologyMode::Cluster
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        let has_replicas = has_cluster_replicas(ctx);
        let flush_times = collect_db0_flush_times(ctx);
        let evict_times_by_key = collect_evict_times_by_db0_key(ctx);
        let internal_hash_muts_by_key = collect_internal_hash_mutations_by_db0_key(ctx);

        // Map matched EUs back to their client op metadata so every write knows its real-time
        // invocation/completion envelope `[invoke_us, op_end_us]`.
        struct MatchedOpInfo {
            op_id: u64,
            invoke_us: u64,
            complete_us: Option<u64>,
            op_end_us: u64,
        }
        let mut op_by_eu: BTreeMap<ExecutionUnitId, MatchedOpInfo> = BTreeMap::new();
        for op in ctx.client_ops {
            let Some(eu_id) = ctx
                .matched_eu_for_attempt(op.op_id, op.attempt)
                .or_else(|| ctx.matched_eu(op.op_id))
            else {
                continue;
            };
            let complete_us =
                (op.outcome == ClientOutcome::Ok).then(|| op.complete_us.unwrap_or(op.invoke_us));
            let op_end_us = op.complete_us.or(op.disconnect_us).unwrap_or(u64::MAX);
            // Prefer an `Ok` attempt if multiple attempts mapped to the same EU.
            let replace = op_by_eu
                .get(&eu_id)
                .is_none_or(|prev| prev.complete_us.is_none() && complete_us.is_some());
            if replace {
                op_by_eu.insert(
                    eu_id,
                    MatchedOpInfo {
                        op_id: op.op_id,
                        invoke_us: op.invoke_us,
                        complete_us,
                        op_end_us,
                    },
                );
            }
        }

        // Index all executed `cause=client` writes touching DB 0 keys.
        let mut writes_by_key: BTreeMap<Vec<u8>, Vec<ClientKeyWrite>> = BTreeMap::new();
        for (node_id, tl) in ctx.nodes {
            for eu in &tl.units {
                if eu.cause != MutateCause::Client
                    || eu.touched_keys.is_empty()
                    || crate::durability::is_readonly_pfcount_eu(eu)
                {
                    continue;
                }
                let state_after = tl.state_after(&eu.id);
                let matched = op_by_eu.get(&eu.id);
                let invoke_us = matched.map_or(eu.t_us, |m| m.invoke_us.min(eu.t_us));
                let complete_us = matched.and_then(|m| m.complete_us);
                let op_end_us = matched.map_or(eu.t_us, |m| m.op_end_us.max(eu.t_us));
                let comp_ref = complete_us.unwrap_or(eu.t_us);
                let is_locally_durable = (eu.appendonly_on && eu.appendfsync_mode == "always")
                    || eu.durable_us.is_some_and(|d| d <= comp_ref);

                let mut seen_keys: BTreeSet<&[u8]> = BTreeSet::new();
                for (db, key) in &eu.touched_keys {
                    if *db != 0 || !seen_keys.insert(key.as_slice()) {
                        continue;
                    }
                    let entry = state_after.and_then(|s| s.get(0, key));
                    writes_by_key
                        .entry(key.clone())
                        .or_default()
                        .push(ClientKeyWrite {
                            node_id: node_id.clone(),
                            eu_id: eu.id.clone(),
                            eu_t_us: eu.t_us,
                            op_id: matched.and_then(|m| m.complete_us.map(|_| m.op_id)),
                            invoke_us,
                            complete_us,
                            op_end_us,
                            val_after: entry.map(|e| e.value.clone()),
                            expire_at_ms: entry.and_then(|e| e.expire_at_ms),
                            is_locally_durable,
                        });
                }
            }
        }
        for list in writes_by_key.values_mut() {
            list.sort_by_key(|w| (w.eu_t_us, w.invoke_us, w.op_id.unwrap_or(u64::MAX)));
        }

        // Index all completed pure DB 0 reads with their exact feasible reply-matching entries.
        let allow_eventual_replica_reads = ctx.workload.redirect_policy.send_readonly_on_replica;
        let mut reads_by_key: BTreeMap<Vec<u8>, Vec<KeyReadOp>> = BTreeMap::new();
        for op in ctx.client_ops {
            if op.outcome != ClientOutcome::Ok || op.db != 0 {
                continue;
            }
            let Some(reply) = &op.reply else {
                continue;
            };
            if ctx
                .matched_eu_for_attempt(op.op_id, op.attempt)
                .or_else(|| ctx.matched_eu(op.op_id))
                .is_some()
            {
                continue;
            }
            let KeyAccess::ReadKeys(keys) = extract_op_keys(op.cmd.as_bytes(), &op.args) else {
                continue;
            };
            if keys.is_empty() {
                continue;
            }
            if allow_eventual_replica_reads
                && node_role_at(ctx, &op.target_node, op.invoke_us) == NodeRole::Replica
            {
                continue;
            }
            let Some(tl) = ctx.nodes.get(&op.target_node) else {
                continue;
            };
            let complete_us = op.complete_us.unwrap_or(op.invoke_us).max(op.invoke_us);
            let bounds = ctx
                .lin
                .feasible_bounds_by_attempt
                .get(&(op.op_id, op.attempt))
                .copied()
                .or_else(|| {
                    ctx.lin
                        .lin_point_by_attempt
                        .get(&(op.op_id, op.attempt))
                        .map(|&idx| (idx, idx))
                });
            let Some((lo_raw, hi_raw)) = bounds else {
                continue;
            };
            let max_idx = tl.states.len().saturating_sub(1);
            let lo_idx = lo_raw.min(max_idx);
            let hi_idx = hi_raw.min(max_idx);
            if lo_idx > hi_idx {
                continue;
            }

            let wall_range =
                ctx.clock
                    .wall_clock_range_ms(&op.target_node, op.invoke_us, complete_us);

            // Collect candidate state indices in `lo_idx..=hi_idx` (every index if window <= 128,
            // else endpoints + solved lin_point + every state where any read key changed).
            let mut candidate_indices: Vec<usize> = Vec::new();
            if hi_idx - lo_idx <= 128 {
                candidate_indices.extend(lo_idx..=hi_idx);
            } else {
                let mut idx_set: BTreeSet<usize> = BTreeSet::new();
                idx_set.insert(lo_idx);
                idx_set.insert(hi_idx);
                if let Some(&lin_idx) = ctx.lin.lin_point_by_attempt.get(&(op.op_id, op.attempt)) {
                    if lin_idx >= lo_idx && lin_idx <= hi_idx {
                        idx_set.insert(lin_idx);
                    }
                }
                let key_set: BTreeSet<&[u8]> = keys.iter().map(Vec::as_slice).collect();
                let is_fcall = op.cmd.as_bytes().eq_ignore_ascii_case(b"FCALL")
                    || op.cmd.as_bytes().eq_ignore_ascii_case(b"FCALL_RO");
                for eu in &tl.units {
                    if eu.timeline_idx < lo_idx || eu.timeline_idx > hi_idx {
                        continue;
                    }
                    let touches_fn = is_fcall
                        && eu.records.iter().any(|r| {
                            r.argv
                                .first()
                                .is_some_and(|c| c.as_bytes().eq_ignore_ascii_case(b"FUNCTION"))
                        });
                    let touches = touches_fn
                        || eu.touched_all_dbs
                        || eu.touched_all_in_db.contains(&0)
                        || eu
                            .touched_keys
                            .iter()
                            .any(|(d, k)| *d == 0 && key_set.contains(k.as_slice()));
                    if touches {
                        idx_set.insert(eu.timeline_idx);
                        if eu.timeline_idx > lo_idx {
                            idx_set.insert(eu.timeline_idx - 1);
                        }
                    }
                }
                for &b_idx in tl.boot_start_state_idx.values() {
                    if b_idx >= lo_idx && b_idx <= hi_idx {
                        idx_set.insert(b_idx);
                    }
                }
                for &fs_idx in tl.full_sync_state_indices.values() {
                    if fs_idx >= lo_idx && fs_idx <= hi_idx {
                        idx_set.insert(fs_idx);
                    }
                }
                candidate_indices.extend(idx_set);
            }

            let matching_states: Vec<usize> = candidate_indices
                .into_iter()
                .filter(|&s_idx| {
                    check_read_reply(
                        &tl.states[s_idx],
                        0,
                        op.cmd.as_bytes(),
                        &op.args,
                        reply,
                        wall_range,
                    )
                    .is_match()
                })
                .collect();
            if matching_states.is_empty() {
                continue;
            }

            let boot_id = boot_id_at(tl, op.invoke_us);
            let mut seen_keys: BTreeSet<&[u8]> = BTreeSet::new();
            for key in &keys {
                if !seen_keys.insert(key.as_slice()) {
                    continue;
                }
                let mut feasible_entries: Vec<(Option<KvValue>, Option<i64>)> = Vec::new();
                for &s_idx in &matching_states {
                    let entry = tl.states[s_idx].get(0, key);
                    let pair = (
                        entry.map(|e| e.value.clone()),
                        entry.and_then(|e| e.expire_at_ms),
                    );
                    if !feasible_entries.contains(&pair) {
                        feasible_entries.push(pair);
                    }
                }
                reads_by_key
                    .entry(key.clone())
                    .or_default()
                    .push(KeyReadOp {
                        op_id: op.op_id,
                        node_id: op.target_node.clone(),
                        boot_id,
                        invoke_us: op.invoke_us,
                        complete_us,
                        wall_hi: wall_range.1,
                        feasible_entries,
                    });
            }
        }
        for list in reads_by_key.values_mut() {
            list.sort_by_key(|r| (r.invoke_us, r.complete_us, r.op_id));
        }

        // Part A: Real-time Read-Your-Writes across failovers, partitions, and slot handovers.
        // Deduplicate per `(write_node, read_node)` pair while recording total stale read count
        // and the first concrete witness `(write_op, read_op, key)`.
        struct StaleReadWitness {
            kind: &'static str,
            first_key: Vec<u8>,
            first_slot: SlotId,
            first_read_op_id: u64,
            first_read_invoke_us: u64,
            first_read_complete_us: u64,
            first_observed_type: Option<&'static str>,
            ref_op_id: u64,
            ref_eu_id: Option<ExecutionUnitId>,
            ref_complete_us: u64,
            ref_expected_type: Option<&'static str>,
            stale_count: usize,
            keys_affected: BTreeSet<Vec<u8>>,
        }
        let mut ryw_findings: BTreeMap<(String, String), StaleReadWitness> = BTreeMap::new();
        let mut mono_findings: BTreeMap<(String, String), StaleReadWitness> = BTreeMap::new();

        for (key, reads) in &reads_by_key {
            let slot = key_hash_slot(key);
            let writes = writes_by_key.get(key).map(Vec::as_slice).unwrap_or(&[]);
            let evicts = evict_times_by_key
                .get(key)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let internal_hash_muts = internal_hash_muts_by_key
                .get(key)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            // Part A: compare each read `r` against the latest acknowledged write `w` with
            // `w.complete_us < r.invoke_us`.
            if !writes.is_empty() {
                for r in reads {
                    let latest_w = writes
                        .iter()
                        .filter(|w| w.complete_us.is_some_and(|wc| wc < r.invoke_us))
                        .max_by_key(|w| (w.complete_us.unwrap_or(0), w.eu_t_us));
                    let Some(w) = latest_w else {
                        continue;
                    };
                    let w_comp = w.complete_us.expect("filtered Some");
                    if !has_replicas
                        && r.node_id == w.node_id
                        && !w.is_locally_durable
                        && r.boot_id > w.eu_id.boot_id
                    {
                        continue;
                    }

                    let mut allowed: Vec<Option<KvValue>> = vec![w.val_after.clone()];
                    let wall_limit = r.wall_hi.saturating_add(1);
                    let maybe_expired = w.expire_at_ms.is_some_and(|exp| exp <= wall_limit)
                        || super::replication_safety::is_all_fields_expired_hash(
                            &w.val_after,
                            wall_limit,
                        );
                    let maybe_flushed = any_time_in_range(&flush_times, w.invoke_us, r.complete_us);
                    let maybe_evicted = any_time_in_range(evicts, w.eu_t_us, r.complete_us);
                    if (maybe_expired || maybe_flushed || maybe_evicted) && !allowed.contains(&None)
                    {
                        allowed.push(None);
                    }
                    let hm_start = internal_hash_muts.partition_point(|(t, _)| *t < w.eu_t_us);
                    for (t_us, val_after) in &internal_hash_muts[hm_start..] {
                        if *t_us > r.complete_us {
                            break;
                        }
                        if !allowed.contains(val_after) {
                            allowed.push(val_after.clone());
                        }
                    }
                    for u2 in writes {
                        if u2.eu_id == w.eu_id {
                            continue;
                        }
                        let can_linearize_with_or_after_w = u2.invoke_us <= r.complete_us
                            && u2.eu_t_us <= r.complete_us
                            && (u2.eu_t_us >= w.invoke_us || u2.op_end_us >= w.invoke_us);
                        if can_linearize_with_or_after_w {
                            if !allowed.contains(&u2.val_after) {
                                allowed.push(u2.val_after.clone());
                            }
                            if (u2.expire_at_ms.is_some_and(|e| e <= wall_limit)
                                || super::replication_safety::is_all_fields_expired_hash(
                                    &u2.val_after,
                                    wall_limit,
                                ))
                                && !allowed.contains(&None)
                            {
                                allowed.push(None);
                            }
                        }
                    }

                    let ok = r
                        .feasible_entries
                        .iter()
                        .any(|(val, _)| allowed.contains(val));
                    if !ok {
                        let kind = if r.node_id != w.node_id {
                            "cross_node_stale_read_after_write"
                        } else {
                            "stale_read_after_write"
                        };
                        let pair = (w.node_id.clone(), r.node_id.clone());
                        ryw_findings
                            .entry(pair)
                            .and_modify(|e| {
                                e.stale_count += 1;
                                e.keys_affected.insert(key.clone());
                            })
                            .or_insert_with(|| {
                                let mut keys_affected = BTreeSet::new();
                                keys_affected.insert(key.clone());
                                StaleReadWitness {
                                    kind,
                                    first_key: key.clone(),
                                    first_slot: slot,
                                    first_read_op_id: r.op_id,
                                    first_read_invoke_us: r.invoke_us,
                                    first_read_complete_us: r.complete_us,
                                    first_observed_type: r
                                        .feasible_entries
                                        .first()
                                        .and_then(|(v, _)| v.as_ref().map(KvValue::type_name)),
                                    ref_op_id: w.op_id.unwrap_or(0),
                                    ref_eu_id: Some(w.eu_id.clone()),
                                    ref_complete_us: w_comp,
                                    ref_expected_type: w.val_after.as_ref().map(KvValue::type_name),
                                    stale_count: 1,
                                    keys_affected,
                                }
                            });
                    }
                }
            }

            // Part B: Cross-node monotonic reads (`r1` on `n1` completed strictly before `r2` on
            // `n2 != n1` started -> `r2` cannot roll back to a value strictly older than `r1`).
            for (idx2, r2) in reads.iter().enumerate() {
                // Check against the latest completed read `r1` on each distinct node `n1 != r2.node_id`.
                let mut latest_by_other_node: BTreeMap<&str, &KeyReadOp> = BTreeMap::new();
                for r1 in &reads[..idx2] {
                    if r1.node_id == r2.node_id || r1.complete_us >= r2.invoke_us {
                        continue;
                    }
                    let replace = latest_by_other_node
                        .get(r1.node_id.as_str())
                        .is_none_or(|prev| r1.complete_us >= prev.complete_us);
                    if replace {
                        latest_by_other_node.insert(r1.node_id.as_str(), r1);
                    }
                }

                for r1 in latest_by_other_node.into_values() {
                    let mut allowed: Vec<Option<KvValue>> = Vec::new();
                    let wall_limit = r2.wall_hi.saturating_add(1);
                    let mut r1_maybe_expired = false;
                    for (val, exp) in &r1.feasible_entries {
                        if !allowed.contains(val) {
                            allowed.push(val.clone());
                        }
                        if exp.is_some_and(|e| e <= wall_limit)
                            || super::replication_safety::is_all_fields_expired_hash(
                                val, wall_limit,
                            )
                        {
                            r1_maybe_expired = true;
                        }
                    }
                    let maybe_flushed =
                        any_time_in_range(&flush_times, r1.invoke_us, r2.complete_us);
                    let maybe_evicted = any_time_in_range(evicts, r1.invoke_us, r2.complete_us);
                    if (r1_maybe_expired || maybe_flushed || maybe_evicted)
                        && !allowed.contains(&None)
                    {
                        allowed.push(None);
                    }
                    let hm_start = internal_hash_muts.partition_point(|(t, _)| *t < r1.invoke_us);
                    for (t_us, val_after) in &internal_hash_muts[hm_start..] {
                        if *t_us > r2.complete_us {
                            break;
                        }
                        if !allowed.contains(val_after) {
                            allowed.push(val_after.clone());
                        }
                    }
                    for u2 in writes {
                        let can_linearize_after_r1 = u2.invoke_us <= r2.complete_us
                            && u2.eu_t_us <= r2.complete_us
                            && (u2.eu_t_us >= r1.invoke_us || u2.op_end_us >= r1.invoke_us);
                        if can_linearize_after_r1 {
                            if !allowed.contains(&u2.val_after) {
                                allowed.push(u2.val_after.clone());
                            }
                            if (u2.expire_at_ms.is_some_and(|e| e <= wall_limit)
                                || super::replication_safety::is_all_fields_expired_hash(
                                    &u2.val_after,
                                    wall_limit,
                                ))
                                && !allowed.contains(&None)
                            {
                                allowed.push(None);
                            }
                        }
                    }

                    let ok = r2
                        .feasible_entries
                        .iter()
                        .any(|(val, _)| allowed.contains(val));
                    if !ok {
                        let pair = (r1.node_id.clone(), r2.node_id.clone());
                        mono_findings
                            .entry(pair)
                            .and_modify(|e| {
                                e.stale_count += 1;
                                e.keys_affected.insert(key.clone());
                            })
                            .or_insert_with(|| {
                                let mut keys_affected = BTreeSet::new();
                                keys_affected.insert(key.clone());
                                StaleReadWitness {
                                    kind: "cross_node_non_monotonic_read",
                                    first_key: key.clone(),
                                    first_slot: slot,
                                    first_read_op_id: r2.op_id,
                                    first_read_invoke_us: r2.invoke_us,
                                    first_read_complete_us: r2.complete_us,
                                    first_observed_type: r2
                                        .feasible_entries
                                        .first()
                                        .and_then(|(v, _)| v.as_ref().map(KvValue::type_name)),
                                    ref_op_id: r1.op_id,
                                    ref_eu_id: None,
                                    ref_complete_us: r1.complete_us,
                                    ref_expected_type: r1
                                        .feasible_entries
                                        .first()
                                        .and_then(|(v, _)| v.as_ref().map(KvValue::type_name)),
                                    stale_count: 1,
                                    keys_affected,
                                }
                            });
                    }
                }
            }
        }

        for ((src_node, read_node), w) in ryw_findings {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!(
                    "read-your-writes violation ({}): {} stale read(s) across {} key(s) on `{read_node}` (first read op_id={} invoked at {}us missed acked write op_id={} on `{src_node}` completed at {}us for key `{}` in slot {})",
                    w.kind,
                    w.stale_count,
                    w.keys_affected.len(),
                    w.first_read_op_id,
                    w.first_read_invoke_us,
                    w.ref_op_id,
                    w.ref_complete_us,
                    ByteStr::from(w.first_key.as_slice()).to_lossy_string(),
                    w.first_slot
                ),
                node_id: Some(read_node.clone()),
                op_id: Some(w.first_read_op_id),
                eu_id: w.ref_eu_id.clone(),
                evidence: serde_json::json!({
                    "kind": w.kind,
                    "write_node": src_node,
                    "read_node": read_node,
                    "stale_read_count": w.stale_count,
                    "affected_key_count": w.keys_affected.len(),
                    "first_key": ByteStr::from(w.first_key.as_slice()),
                    "first_slot": w.first_slot,
                    "write_op_id": w.ref_op_id,
                    "write_complete_us": w.ref_complete_us,
                    "read_op_id": w.first_read_op_id,
                    "read_invoke_us": w.first_read_invoke_us,
                    "read_complete_us": w.first_read_complete_us,
                    "expected_type": w.ref_expected_type,
                    "observed_type": w.first_observed_type,
                }),
            });
        }

        for ((r1_node, r2_node), w) in mono_findings {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!(
                    "cross-node monotonic-read violation: {} regressed read(s) across {} key(s) on `{r2_node}` (first read op_id={} invoked at {}us rolled back behind earlier read op_id={} on `{r1_node}` completed at {}us for key `{}` in slot {})",
                    w.stale_count,
                    w.keys_affected.len(),
                    w.first_read_op_id,
                    w.first_read_invoke_us,
                    w.ref_op_id,
                    w.ref_complete_us,
                    ByteStr::from(w.first_key.as_slice()).to_lossy_string(),
                    w.first_slot
                ),
                node_id: Some(r2_node.clone()),
                op_id: Some(w.first_read_op_id),
                eu_id: None,
                evidence: serde_json::json!({
                    "kind": w.kind,
                    "earlier_read_node": r1_node,
                    "later_read_node": r2_node,
                    "regressed_read_count": w.stale_count,
                    "affected_key_count": w.keys_affected.len(),
                    "first_key": ByteStr::from(w.first_key.as_slice()),
                    "first_slot": w.first_slot,
                    "earlier_read_op_id": w.ref_op_id,
                    "earlier_read_complete_us": w.ref_complete_us,
                    "later_read_op_id": w.first_read_op_id,
                    "later_read_invoke_us": w.first_read_invoke_us,
                    "later_read_complete_us": w.first_read_complete_us,
                    "earlier_observed_type": w.ref_expected_type,
                    "later_observed_type": w.first_observed_type,
                }),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// 5. ClusterReplicaConvergence
// ---------------------------------------------------------------------------

/// Verifies that after quiesce every live replica follows a live primary and converges to
/// identical DB 0 key/value state.
pub struct ClusterReplicaConvergence;

impl Invariant for ClusterReplicaConvergence {
    fn name(&self) -> &'static str {
        "ClusterReplicaConvergence"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Liveness
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        ctx.schedule.topology.mode == TopologyMode::Cluster
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        if ctx.schedule.quiesce.no_quiesce {
            return;
        }
        let down = permanently_down_nodes(ctx);
        let final_views = collect_final_node_views(ctx);
        if final_views.is_empty() {
            return;
        }
        let max_wall_ms = max_run_wall_ms(ctx);

        let mut primary_by_myself_id: BTreeMap<String, String> = BTreeMap::new();
        for (nid, view) in &final_views {
            if !down.contains(nid) && view.role == NodeRole::Primary {
                primary_by_myself_id.insert(view.myself_id.clone(), nid.clone());
            }
        }

        // Catch stale old primaries stuck as empty 0-slot primaries instead of demoting to
        // replicas after failover (e.g. valkey#5419 under `cluster-allow-replica-migration no`).
        // Legitimate slot-migration shard emptying leaves `live_primary_count <= initial_primary_count`,
        // whereas an un-demoted failover primary leaves extra live primaries with 0 owned slots.
        let initial_primary_count = ctx
            .schedule
            .topology
            .nodes
            .iter()
            .filter(|n| n.initial_role == InitialRole::Primary)
            .count();
        let live_primary_count = primary_by_myself_id.len();
        if initial_primary_count > 0 && live_primary_count > initial_primary_count {
            for (nid, view) in &final_views {
                if !down.contains(nid)
                    && view.role == NodeRole::Primary
                    && view.owned_slots.is_empty()
                {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "live primary `{nid}` is stuck as an empty 0-slot primary after quiesce (live_primaries={live_primary_count} > initial_primaries={initial_primary_count})"
                        ),
                        node_id: Some(nid.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "stuck_empty_primary",
                            "live_primary_count": live_primary_count,
                            "initial_primary_count": initial_primary_count,
                        }),
                    });
                }
            }
        }

        for (replica_id, view) in &final_views {
            if down.contains(replica_id) || view.role != NodeRole::Replica {
                continue;
            }
            let Some(primary_cid) = view.primary_id.as_deref() else {
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!("live replica `{replica_id}` has no primary_id after quiesce"),
                    node_id: Some(replica_id.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({ "kind": "replica_missing_primary_id" }),
                });
                continue;
            };
            let Some(primary_nid) = primary_by_myself_id.get(primary_cid) else {
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "live replica `{replica_id}` still targets non-primary or dead cluster_id `{primary_cid}` after quiesce"
                    ),
                    node_id: Some(replica_id.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "replica_dangling_primary",
                        "primary_cluster_id": primary_cid,
                    }),
                });
                continue;
            };

            let (Some(p_tl), Some(r_tl)) = (ctx.nodes.get(primary_nid), ctx.nodes.get(replica_id))
            else {
                continue;
            };
            let (Some(p_state), Some(r_state)) = (final_live_state(p_tl), final_live_state(r_tl))
            else {
                continue;
            };

            let p_entries = p_state.db(0).map(|d| d.entries());
            let r_entries = r_state.db(0).map(|d| d.entries());

            let mut missing_on_replica: Vec<String> = Vec::new();
            let mut extra_on_replica: Vec<String> = Vec::new();
            let mut value_mismatches: Vec<String> = Vec::new();
            let mut missing_count = 0usize;
            let mut extra_count = 0usize;
            let mut mismatch_count = 0usize;

            if let Some(pm) = p_entries {
                for (k, pe) in pm {
                    if super::replication_safety::is_expiring_kv_entry(pe, max_wall_ms) {
                        continue;
                    }
                    match r_entries.and_then(|rm| rm.get(k)) {
                        None => {
                            missing_count += 1;
                            if missing_on_replica.len() < 8 {
                                missing_on_replica
                                    .push(ByteStr::from(k.as_slice()).to_lossy_string());
                            }
                        }
                        Some(re)
                            if !super::replication_safety::kv_values_converged_at(
                                &pe.value,
                                &re.value,
                                max_wall_ms,
                            ) =>
                        {
                            mismatch_count += 1;
                            if value_mismatches.len() < 8 {
                                value_mismatches
                                    .push(ByteStr::from(k.as_slice()).to_lossy_string());
                            }
                        }
                        Some(_) => {}
                    }
                }
            }
            if let Some(rm) = r_entries {
                for (k, re) in rm {
                    if super::replication_safety::is_expiring_kv_entry(re, max_wall_ms) {
                        continue;
                    }
                    if p_entries.and_then(|pm| pm.get(k)).is_none() {
                        extra_count += 1;
                        if extra_on_replica.len() < 8 {
                            extra_on_replica.push(ByteStr::from(k.as_slice()).to_lossy_string());
                        }
                    }
                }
            }

            // Compare loaded Valkey Function libraries (`FUNCTION LOAD`/`DELETE`/`FLUSH`).
            let mut func_missing_count = 0usize;
            let mut func_extra_count = 0usize;
            let mut func_mismatch_count = 0usize;
            let mut sample_func_diffs: Vec<String> = Vec::new();
            for (name, p_code) in p_state.functions() {
                match r_state.functions().get(name) {
                    None => {
                        func_missing_count += 1;
                        if sample_func_diffs.len() < 8 {
                            sample_func_diffs.push(format!("missing:{name}"));
                        }
                    }
                    Some(r_code) if r_code != p_code => {
                        func_mismatch_count += 1;
                        if sample_func_diffs.len() < 8 {
                            sample_func_diffs.push(format!("code_mismatch:{name}"));
                        }
                    }
                    Some(_) => {}
                }
            }
            for name in r_state.functions().keys() {
                if !p_state.functions().contains_key(name) {
                    func_extra_count += 1;
                    if sample_func_diffs.len() < 8 {
                        sample_func_diffs.push(format!("extra:{name}"));
                    }
                }
            }

            if missing_count > 0
                || extra_count > 0
                || mismatch_count > 0
                || func_missing_count > 0
                || func_extra_count > 0
                || func_mismatch_count > 0
            {
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "replica `{replica_id}` diverged from primary `{primary_nid}` after quiesce (missing={missing_count}, extra={extra_count}, value_mismatch={mismatch_count}, func_missing={func_missing_count}, func_extra={func_extra_count}, func_mismatch={func_mismatch_count})"
                    ),
                    node_id: Some(replica_id.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "replica_state_divergence",
                        "primary_node": primary_nid,
                        "replica_node": replica_id,
                        "missing_count": missing_count,
                        "extra_count": extra_count,
                        "mismatch_count": mismatch_count,
                        "function_missing_count": func_missing_count,
                        "function_extra_count": func_extra_count,
                        "function_mismatch_count": func_mismatch_count,
                        "sample_missing": missing_on_replica,
                        "sample_extra": extra_on_replica,
                        "sample_mismatches": value_mismatches,
                        "sample_function_diffs": sample_func_diffs,
                    }),
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. ClusterGossipConvergence
// ---------------------------------------------------------------------------

/// Verifies post-quiesce agreement across all live nodes on membership (`known_node_ids`),
/// `cluster_current_epoch`, and healthy `CLUSTER INFO` state (`cluster_state:ok`, `16384` slots ok,
/// `0` failed slots/nodes).
pub struct ClusterGossipConvergence;

impl Invariant for ClusterGossipConvergence {
    fn name(&self) -> &'static str {
        "ClusterGossipConvergence"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Liveness
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        ctx.schedule.topology.mode == TopologyMode::Cluster
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        if ctx.schedule.quiesce.no_quiesce {
            return;
        }
        let down = permanently_down_nodes(ctx);
        let live_nodes: Vec<String> = ctx
            .schedule
            .topology
            .nodes
            .iter()
            .map(|n| n.node_id.clone())
            .filter(|nid| !down.contains(nid))
            .collect();
        if live_nodes.is_empty() {
            return;
        }

        // Check 5A: Agreement on `known_node_ids` across final `nodes.conf` snapshots.
        let mut final_ncs: BTreeMap<String, &ObservedNodesConf> = BTreeMap::new();
        for nid in &live_nodes {
            if let Some(nc) = find_outcome_nodes_conf(ctx, nid, "final") {
                final_ncs.insert(nid.clone(), nc);
            }
        }
        if final_ncs.len() >= 2 {
            let expected_ids: BTreeSet<String> =
                final_ncs.values().map(|nc| nc.myself_id.clone()).collect();
            let reference_known = &final_ncs.values().next().unwrap().known_node_ids;
            for (nid, nc) in &final_ncs {
                let missing_live: Vec<String> = expected_ids
                    .difference(&nc.known_node_ids)
                    .cloned()
                    .collect();
                if !missing_live.is_empty() || nc.known_node_ids != *reference_known {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "live node `{nid}` final nodes.conf known_node_ids ({} node(s)) did not converge with cluster membership (missing_live={})",
                            nc.known_node_ids.len(),
                            missing_live.len()
                        ),
                        node_id: Some(nid.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "known_nodes_divergence",
                            "known_count": nc.known_node_ids.len(),
                            "expected_live_count": expected_ids.len(),
                            "missing_live_ids": missing_live,
                        }),
                    });
                }
            }
        }

        // Check 5B: Final `CLUSTER INFO` sample health & `cluster_current_epoch` agreement.
        let mut current_epochs: BTreeMap<String, String> = BTreeMap::new();
        for nid in &live_nodes {
            let Some(samples) = ctx.node_samples.get(nid) else {
                continue;
            };
            let Some(last) = samples.last() else {
                continue;
            };
            if !last.reachable {
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "live node `{nid}` was unreachable on its final sample at {}us (error={:?})",
                        last.t_us, last.error
                    ),
                    node_id: Some(nid.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "node_unreachable_at_end",
                        "t_us": last.t_us,
                        "error": last.error,
                    }),
                });
                continue;
            }
            if let Some(state) = last.fields.get("cluster_state") {
                if state != "ok" {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "live node `{nid}` final CLUSTER INFO reported cluster_state=`{state}` (expected `ok`)"
                        ),
                        node_id: Some(nid.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "cluster_state_not_ok",
                            "t_us": last.t_us,
                            "cluster_state": state,
                            "cluster_slots_ok": last.fields.get("cluster_slots_ok"),
                            "cluster_slots_fail": last.fields.get("cluster_slots_fail"),
                            "cluster_nodes_fail": last.fields.get("cluster_nodes_fail"),
                        }),
                    });
                }
            }
            if let Some(slots_ok) = last.fields.get("cluster_slots_ok") {
                if slots_ok != "16384" {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "live node `{nid}` final CLUSTER INFO reported cluster_slots_ok=`{slots_ok}` (expected `16384`)"
                        ),
                        node_id: Some(nid.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "cluster_slots_ok_incomplete",
                            "t_us": last.t_us,
                            "cluster_slots_ok": slots_ok,
                        }),
                    });
                }
            }
            if let Some(slots_fail) = last.fields.get("cluster_slots_fail") {
                if slots_fail != "0" {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "live node `{nid}` final CLUSTER INFO reported cluster_slots_fail=`{slots_fail}` (expected `0`)"
                        ),
                        node_id: Some(nid.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "cluster_slots_fail_nonzero",
                            "t_us": last.t_us,
                            "cluster_slots_fail": slots_fail,
                        }),
                    });
                }
            }
            if let Some(nodes_fail) = last.fields.get("cluster_nodes_fail") {
                if nodes_fail != "0" {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "live node `{nid}` final CLUSTER INFO reported cluster_nodes_fail=`{nodes_fail}` (expected `0`)"
                        ),
                        node_id: Some(nid.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "cluster_nodes_fail_nonzero",
                            "t_us": last.t_us,
                            "cluster_nodes_fail": nodes_fail,
                        }),
                    });
                }
            }
            if let Some(ep) = last.fields.get("cluster_current_epoch") {
                current_epochs.insert(nid.clone(), ep.clone());
            }
        }

        if current_epochs.len() >= 2 {
            let distinct: BTreeSet<&str> = current_epochs.values().map(String::as_str).collect();
            if distinct.len() > 1 {
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "live nodes disagreed on final cluster_current_epoch after quiesce: {:?}",
                        current_epochs
                    ),
                    node_id: None,
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "current_epoch_divergence",
                        "epochs_by_node": current_epochs,
                    }),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_partition_interval_blocks_both_directions() {
        let iv = PeerPartitionInterval {
            src: "n1".to_owned(),
            dst: "n2".to_owned(),
            start_us: 100,
            end_us: 500,
            blocks_bus: true,
        };
        assert!(!iv.blocks_pair_at("n1", "n2", 99));
        assert!(iv.blocks_pair_at("n1", "n2", 100));
        assert!(iv.blocks_pair_at("n2", "n1", 499));
        assert!(!iv.blocks_pair_at("n1", "n2", 500));
        assert!(!iv.blocks_pair_at("n1", "n3", 250));
    }

    #[test]
    fn connected_components_detects_full_isolation_vs_indirect_path() {
        let nodes = vec!["n1".to_owned(), "n2".to_owned(), "n3".to_owned()];
        let iv12 = PeerPartitionInterval {
            src: "n1".to_owned(),
            dst: "n2".to_owned(),
            start_us: 100,
            end_us: 1_000,
            blocks_bus: true,
        };
        let iv13 = PeerPartitionInterval {
            src: "n1".to_owned(),
            dst: "n3".to_owned(),
            start_us: 100,
            end_us: 1_000,
            blocks_bus: true,
        };
        // Only n1<->n2 blocked: n1 can still reach n2 via n3.
        assert!(!are_bus_disconnected_at(&nodes, &[&iv12], "n1", "n2", 500));
        // Both n1<->n2 and n1<->n3 blocked: n1 is disconnected from {n2, n3}.
        assert!(are_bus_disconnected_at(
            &nodes,
            &[&iv12, &iv13],
            "n1",
            "n2",
            500
        ));
        assert!(!are_bus_disconnected_at(
            &nodes,
            &[&iv12, &iv13],
            "n2",
            "n3",
            500
        ));
    }
}
