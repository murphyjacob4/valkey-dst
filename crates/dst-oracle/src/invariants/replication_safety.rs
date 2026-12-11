// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Safe-replication invariants automatically enabled whenever `TopologyMode::Replication`:
//!
//! 1. [`ReplicationReadMonotonicity`] (`Safety`):
//!    - **Part A (Primary Read-Your-Writes & Cross-Failover Monotonicity):** Across all reads
//!      executed on nodes continuously acting as `Primary` (including across planned
//!      `FAILOVER TO <replica>` switches and multi-DB `0..dbnum` workloads), any acknowledged
//!      primary write completing before a primary read invokes must be reflected (modulo expiry,
//!      eviction, `FLUSH*`, `SWAPDB`, concurrent/subsequent overwrite, or non-durable primary
//!      crash loss), and primary reads must never roll back behind an earlier completed primary
//!      read.
//!    - **Part B (`WAIT`/`WAITAOF`-Synchronized Replica RYW & Per-Replica Monotonic Reads):**
//!      Allows normal asynchronous replica lag for un-`WAIT`ed primary writes, while enforcing
//!      that replica reads after a covering `WAIT`/`WAITAOF` barrier reflect the synced write
//!      and that sequential reads on the same replica never roll back unless that replica
//!      legitimately truncated onto a new primary lineage (or rebooted losing un-fsynced state).
//! 2. [`ReplicationReplicaConvergence`] (`Liveness`):
//!    - After quiesce, verifies that there is a single live primary, every live replica has a
//!      healthy replication link (`up`) following a live primary (directly or via chained
//!      upstream replicas `P -> R1 -> R2`), and every live replica converges with the primary
//!      across all databases (`0..dbnum`), all 6 data types (including stream consumers),
//!      non-expiring TTLs, and Valkey Quirk Q9 clock-skewed `XCLAIM` delivery timestamps.

use crate::durability::{is_aof_wait_rewrite_eu, ExecutionUnit, NodeTimeline};
use crate::kv_model::{
    check_read_reply, extract_op_keys, DbId, ExecutionUnitId, HashModel, KeyAccess, KvEntry,
    KvState, KvValue, StreamModel,
};
use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use dst_schema::{
    ByteStr, ClientHistoryRecord, ClientOutcome, DirectorEventKind, FaultAction, InitialRole,
    MutateCause, NodeRole, RespValue, ServerNodeSpec, TopologyMode,
};
use std::collections::{BTreeMap, BTreeSet};

const ZERO_REPLID: &str = "0000000000000000000000000000000000000000";
const TTL_EXPIRY_MARGIN_MS: i64 = 5_000;

// ---------------------------------------------------------------------------
// Shared semantic comparison & replication-topology helpers
// ---------------------------------------------------------------------------

pub(crate) fn boot_id_at(tl: &NodeTimeline, t_us: u64) -> u32 {
    tl.boots
        .iter()
        .rfind(|b| b.t_us <= t_us)
        .map(|b| b.boot_id)
        .unwrap_or(1)
}

fn any_time_in_range(sorted_times: &[u64], lo: u64, hi: u64) -> bool {
    if lo > hi {
        return false;
    }
    let idx = sorted_times.partition_point(|&t| t < lo);
    sorted_times.get(idx).is_some_and(|&t| t <= hi)
}

fn permanently_down_nodes(ctx: &CheckContext<'_>) -> BTreeSet<String> {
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

fn max_run_wall_ms(ctx: &CheckContext<'_>) -> i64 {
    let mut max_ms = 0i64;
    for tl in ctx.nodes.values() {
        for b in &tl.boots {
            max_ms = max_ms.max(b.wall_ms);
        }
        for eu in &tl.units {
            max_ms = max_ms.max(eu.wall_ms);
        }
    }
    max_ms
}

fn is_expiring_entry(expire_at_ms: Option<i64>, max_wall_ms: i64) -> bool {
    expire_at_ms.is_some_and(|exp| exp <= max_wall_ms.saturating_add(TTL_EXPIRY_MARGIN_MS))
}

fn final_live_state(tl: &NodeTimeline) -> Option<&KvState> {
    tl.states.last().or_else(|| {
        tl.snapshots
            .iter()
            .find(|s| s.snap_id == "final")
            .map(|s| &s.predicted_state)
    })
}

pub(crate) fn is_expiring_kv_entry(entry: &KvEntry, max_wall_ms: i64) -> bool {
    if is_expiring_entry(entry.expire_at_ms, max_wall_ms) {
        return true;
    }
    match &entry.value {
        KvValue::Hash(h) => {
            !h.is_empty()
                && h.fields()
                    .values()
                    .all(|fe| is_expiring_entry(fe.expire_at_ms, max_wall_ms))
        }
        _ => false,
    }
}

pub(crate) fn is_all_fields_expired_hash(val: &Option<KvValue>, max_wall_ms: i64) -> bool {
    match val {
        Some(KvValue::Hash(h)) => {
            !h.is_empty()
                && h.fields()
                    .values()
                    .all(|fe| fe.expire_at_ms.is_some_and(|e| e <= max_wall_ms))
        }
        _ => false,
    }
}

pub(crate) fn hashes_converged_at(a: &HashModel, b: &HashModel, max_wall_ms: i64) -> bool {
    for (f, fa) in a.fields() {
        if is_expiring_entry(fa.expire_at_ms, max_wall_ms) {
            continue;
        }
        match b.get(f) {
            Some(fb) if fb == fa => {}
            _ => return false,
        }
    }
    for (f, fb) in b.fields() {
        if is_expiring_entry(fb.expire_at_ms, max_wall_ms) {
            continue;
        }
        match a.get(f) {
            Some(fa) if fa == fb => {}
            _ => return false,
        }
    }
    true
}

pub(crate) fn kv_values_converged(a: &KvValue, b: &KvValue) -> bool {
    match (a, b) {
        (KvValue::String(sa), KvValue::String(sb)) => {
            crate::kv_model::hll::hll_bytes_equivalent(sa, sb)
        }
        (KvValue::Stream(sa), KvValue::Stream(sb)) => streams_converged(sa, sb),
        _ => a == b,
    }
}

pub(crate) fn kv_values_converged_at(a: &KvValue, b: &KvValue, max_wall_ms: i64) -> bool {
    match (a, b) {
        (KvValue::String(sa), KvValue::String(sb)) => {
            crate::kv_model::hll::hll_bytes_equivalent(sa, sb)
        }
        (KvValue::Stream(sa), KvValue::Stream(sb)) => streams_converged(sa, sb),
        (KvValue::Hash(ha), KvValue::Hash(hb)) => hashes_converged_at(ha, hb, max_wall_ms),
        _ => a == b,
    }
}

fn kv_opt_values_match(a: &Option<KvValue>, b: &Option<KvValue>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(va), Some(vb)) => kv_values_converged(va, vb),
        _ => false,
    }
}

fn streams_converged(a: &StreamModel, b: &StreamModel) -> bool {
    if a.entries != b.entries
        || a.last_generated_id != b.last_generated_id
        || a.max_deleted_entry_id != b.max_deleted_entry_id
        || a.entries_added != b.entries_added
        || a.groups.len() != b.groups.len()
    {
        return false;
    }
    for (gname, ag) in &a.groups {
        let Some(bg) = b.groups.get(gname) else {
            return false;
        };
        if ag.last_delivered_id != bg.last_delivered_id {
            return false;
        }
        if let (Some(ar), Some(br)) = (ag.entries_read, bg.entries_read) {
            if ar != br {
                return false;
            }
        }
        if ag.pel.len() != bg.pel.len() {
            return false;
        }
        // Valkey Quirk Q9 (`src/t_stream.c:3352`): a clock-skewed replica clamps replicated
        // `XCLAIM ... TIME <ms>` to its own wall clock, so `delivery_time_ms` may differ across
        // nodes while pending IDs, consumer ownership, and delivery counts must match identically.
        for (id, ap) in &ag.pel {
            let Some(bp) = bg.pel.get(id) else {
                return false;
            };
            if ap.consumer != bp.consumer || ap.delivery_count != bp.delivery_count {
                return false;
            }
        }
        // Since Valkey #4961, empty `XREADGROUP`/`XCLAIM`/`XAUTOCLAIM` propagate
        // `XGROUP CREATECONSUMER`, so primary and replica consumer maps (including 0-PEL
        // consumers) must converge identically.
        if ag.consumers != bg.consumers {
            return false;
        }
    }
    true
}

fn is_nonempty_replid(replid: &str) -> bool {
    !replid.is_empty() && replid != ZERO_REPLID
}

fn parse_parent(replid2: &str, second_replid_offset: i64) -> Option<(String, i64)> {
    if !is_nonempty_replid(replid2) || second_replid_offset <= 0 {
        None
    } else {
        Some((replid2.to_owned(), second_replid_offset - 1))
    }
}

fn parse_sample_role(role: &str) -> Option<NodeRole> {
    if role.eq_ignore_ascii_case("master") || role.eq_ignore_ascii_case("primary") {
        Some(NodeRole::Primary)
    } else if role.eq_ignore_ascii_case("slave") || role.eq_ignore_ascii_case("replica") {
        Some(NodeRole::Replica)
    } else {
        None
    }
}

fn repl_role_at(ctx: &CheckContext<'_>, node_id: &str, t_us: u64) -> NodeRole {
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
    let Some(tl) = ctx.nodes.get(node_id) else {
        return fallback;
    };
    let mut best: Option<(u64, u8, u64, NodeRole)> = None;
    for b in &tl.boots {
        if b.t_us <= t_us {
            let cand = (b.t_us, 0u8, 0u64, b.role);
            if best.is_none_or(|prev| (cand.0, cand.1, cand.2) >= (prev.0, prev.1, prev.2)) {
                best = Some(cand);
            }
        }
    }
    for rc in &tl.role_changes {
        if rc.t_us <= t_us {
            let cand = (rc.t_us, 1u8, rc.seq, rc.role);
            if best.is_none_or(|prev| (cand.0, cand.1, cand.2) >= (prev.0, prev.1, prev.2)) {
                best = Some(cand);
            }
        }
    }
    best.map_or(fallback, |(_, _, _, role)| role)
}

/// Returns `Some(role)` iff `node_id` continuously held `role` throughout `[start_us, end_us]`
/// with no intervening `Boot` or `RoleChange` transitioning to a different role.
fn continuous_role_during(
    ctx: &CheckContext<'_>,
    node_id: &str,
    start_us: u64,
    end_us: u64,
) -> Option<NodeRole> {
    let start_role = repl_role_at(ctx, node_id, start_us);
    let Some(tl) = ctx.nodes.get(node_id) else {
        return Some(start_role);
    };
    let changed = tl
        .boots
        .iter()
        .any(|b| b.t_us > start_us && b.t_us <= end_us && b.role != start_role)
        || tl
            .role_changes
            .iter()
            .any(|rc| rc.t_us > start_us && rc.t_us <= end_us && rc.role != start_role);
    if changed {
        None
    } else {
        Some(start_role)
    }
}

fn is_eu_locally_durable(eu: &ExecutionUnit, at_us: u64) -> bool {
    (eu.appendonly_on && eu.appendfsync_mode == "always" && !is_aof_wait_rewrite_eu(eu))
        || eu.durable_us.is_some_and(|d| d <= at_us)
}

fn parse_replicaof_config(spec: &ServerNodeSpec) -> Option<Option<(String, u16)>> {
    let vals = spec
        .valkey_config
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("replicaof") || k.eq_ignore_ascii_case("slaveof"))
        .map(|(_, v)| v)?;
    if vals.is_empty() {
        return None;
    }
    // Support either `["11.0.0.2 6379"]` (standard dst-gen/shadow_yaml format) or `["11.0.0.2", "6379"]`.
    let tokens: Vec<&str> =
        if vals.len() >= 2 && !vals[vals.len() - 1].contains(char::is_whitespace) {
            vec![vals[vals.len() - 2].trim(), vals[vals.len() - 1].trim()]
        } else {
            vals.last()?.split_whitespace().collect()
        };
    if tokens.len() < 2 {
        return None;
    }
    if tokens[0].eq_ignore_ascii_case("no") && tokens[1].eq_ignore_ascii_case("one") {
        return Some(None);
    }
    let port = tokens[1].parse::<u16>().ok()?;
    Some(Some((tokens[0].to_owned(), port)))
}

#[derive(Clone, Debug)]
struct UpstreamTarget {
    host: String,
    port: u16,
    node_id: Option<String>,
}

#[derive(Clone, Debug)]
struct FinalReplView {
    role: NodeRole,
    upstream: Option<UpstreamTarget>,
    link_status: Option<String>,
    final_sample_unreachable: bool,
    final_sample_error: Option<String>,
    final_sample_t_us: Option<u64>,
}

fn build_addr_to_node_map(ctx: &CheckContext<'_>) -> BTreeMap<(String, u16), String> {
    let mut map = BTreeMap::new();
    for n in &ctx.workload.nodes {
        map.insert((n.ip.clone(), n.port), n.node_id.clone());
        if let Some(tp) = n.tls_port {
            if tp > 0 {
                map.insert((n.ip.clone(), tp), n.node_id.clone());
            }
        }
    }
    for n in &ctx.schedule.topology.nodes {
        map.insert((n.ip.clone(), n.port), n.node_id.clone());
        if let Some(tp) = n
            .valkey_config
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case("tls-port") && !v.is_empty())
            .and_then(|(_, v)| v.last())
            .and_then(|s| s.trim().parse::<u16>().ok())
        {
            if tp > 0 {
                map.insert((n.ip.clone(), tp), n.node_id.clone());
            }
        }
    }
    map
}

fn configured_upstream_for_node(
    ctx: &CheckContext<'_>,
    spec: &ServerNodeSpec,
    addr_map: &BTreeMap<(String, u16), String>,
) -> Option<UpstreamTarget> {
    // `valkey_config["replicaof"]` overrides `initial_primary_node` (used for chained `P -> R1 -> R2`).
    if let Some(parsed) = parse_replicaof_config(spec) {
        return parsed.map(|(host, port)| {
            let node_id = addr_map.get(&(host.clone(), port)).cloned();
            UpstreamTarget {
                host,
                port,
                node_id,
            }
        });
    }
    let pid = spec.initial_primary_node.as_deref()?;
    let (host, port) = ctx
        .schedule
        .topology
        .nodes
        .iter()
        .find(|n| n.node_id == pid)
        .map(|n| (n.ip.clone(), n.port))
        .unwrap_or_else(|| (String::new(), 0));
    Some(UpstreamTarget {
        host,
        port,
        node_id: Some(pid.to_owned()),
    })
}

fn collect_final_repl_views(
    ctx: &CheckContext<'_>,
    down: &BTreeSet<String>,
    addr_map: &BTreeMap<(String, u16), String>,
) -> BTreeMap<String, FinalReplView> {
    let mut views = BTreeMap::new();
    for spec in &ctx.schedule.topology.nodes {
        let nid = &spec.node_id;
        if down.contains(nid) {
            continue;
        }
        let fallback_role = match spec.initial_role {
            InitialRole::Primary => NodeRole::Primary,
            InitialRole::Replica => NodeRole::Replica,
        };
        let configured_up = configured_upstream_for_node(ctx, spec, addr_map);

        // Latest lifecycle event (Boot or RoleChange) from NodeTimeline.
        struct LatestLifecycleRole {
            t_us: u64,
            kind_ord: u8,
            seq: u64,
            role: NodeRole,
            host_port: Option<(String, u16)>,
        }
        let mut latest_lc: Option<LatestLifecycleRole> = None;
        let mut latest_rc_replica_up: Option<(u64, u64, (String, u16))> = None;
        if let Some(tl) = ctx.nodes.get(nid) {
            for b in &tl.boots {
                let key = (b.t_us, 0u8, 0u64);
                if latest_lc
                    .as_ref()
                    .is_none_or(|p| key >= (p.t_us, p.kind_ord, p.seq))
                {
                    latest_lc = Some(LatestLifecycleRole {
                        t_us: b.t_us,
                        kind_ord: 0,
                        seq: 0,
                        role: b.role,
                        host_port: None,
                    });
                }
            }
            for rc in &tl.role_changes {
                let hp = rc.primary_host.clone().zip(rc.primary_port);
                if rc.role == NodeRole::Replica {
                    if let Some(pair) = hp.clone() {
                        if latest_rc_replica_up
                            .as_ref()
                            .is_none_or(|p| (rc.t_us, rc.seq) >= (p.0, p.1))
                        {
                            latest_rc_replica_up = Some((rc.t_us, rc.seq, pair));
                        }
                    }
                }
                let key = (rc.t_us, 1u8, rc.seq);
                if latest_lc
                    .as_ref()
                    .is_none_or(|p| key >= (p.t_us, p.kind_ord, p.seq))
                {
                    latest_lc = Some(LatestLifecycleRole {
                        t_us: rc.t_us,
                        kind_ord: 1,
                        seq: rc.seq,
                        role: rc.role,
                        host_port: hp,
                    });
                }
            }
        }

        let samples = ctx.node_samples.get(nid).map(Vec::as_slice).unwrap_or(&[]);
        let last_sample = samples.last();
        let final_sample_unreachable = last_sample.is_some_and(|s| !s.reachable);
        let final_sample_error = last_sample.and_then(|s| s.error.clone());
        let final_sample_t_us = last_sample.map(|s| s.t_us);

        let latest_role_sample = samples.iter().rev().find_map(|s| {
            if !s.reachable {
                return None;
            }
            let role = s.fields.get("role").and_then(|r| parse_sample_role(r))?;
            let host = s
                .fields
                .get("master_host")
                .or_else(|| s.fields.get("primary_host"))
                .filter(|h| !h.is_empty())
                .cloned();
            let port = s
                .fields
                .get("master_port")
                .or_else(|| s.fields.get("primary_port"))
                .and_then(|p| p.parse::<u16>().ok());
            let link_status = s
                .fields
                .get("master_link_status")
                .or_else(|| s.fields.get("primary_link_status"))
                .or_else(|| s.fields.get("repl_link_status"))
                .cloned();
            Some((s.t_us, role, host.zip(port), link_status))
        });

        let to_target = |(host, port): (String, u16)| UpstreamTarget {
            node_id: addr_map.get(&(host.clone(), port)).cloned(),
            host,
            port,
        };

        let (role, upstream, link_status) = match (latest_role_sample, latest_lc) {
            (Some((s_t, s_role, s_hp, s_link)), Some(lc)) => {
                if s_t >= lc.t_us {
                    let up = if s_role == NodeRole::Replica {
                        s_hp.map(to_target)
                            .or_else(|| latest_rc_replica_up.map(|(_, _, hp)| to_target(hp)))
                            .or(configured_up)
                    } else {
                        None
                    };
                    let link = if s_role == NodeRole::Replica {
                        s_link
                    } else {
                        None
                    };
                    (s_role, up, link)
                } else {
                    let up = if lc.role == NodeRole::Replica {
                        lc.host_port
                            .map(to_target)
                            .or_else(|| latest_rc_replica_up.map(|(_, _, hp)| to_target(hp)))
                            .or(configured_up)
                    } else {
                        None
                    };
                    (lc.role, up, None)
                }
            }
            (Some((_, s_role, s_hp, s_link)), None) => {
                let up = if s_role == NodeRole::Replica {
                    s_hp.map(to_target).or(configured_up)
                } else {
                    None
                };
                let link = if s_role == NodeRole::Replica {
                    s_link
                } else {
                    None
                };
                (s_role, up, link)
            }
            (None, Some(lc)) => {
                let up = if lc.role == NodeRole::Replica {
                    lc.host_port
                        .map(to_target)
                        .or_else(|| latest_rc_replica_up.map(|(_, _, hp)| to_target(hp)))
                        .or(configured_up)
                } else {
                    None
                };
                (lc.role, up, None)
            }
            (None, None) => {
                let up = if fallback_role == NodeRole::Replica {
                    configured_up
                } else {
                    None
                };
                (fallback_role, up, None)
            }
        };

        views.insert(
            nid.clone(),
            FinalReplView {
                role,
                upstream,
                link_status,
                final_sample_unreachable,
                final_sample_error,
                final_sample_t_us,
            },
        );
    }
    views
}

fn max_run_wall_ms_with_clock(ctx: &CheckContext<'_>) -> i64 {
    let mut max_ms = max_run_wall_ms(ctx);
    let stop_us = ctx.schedule.quiesce.stop_time_ms.saturating_mul(1_000);
    for spec in &ctx.schedule.topology.nodes {
        let (_, hi) = ctx.clock.wall_clock_range_ms(&spec.node_id, 0, stop_us);
        max_ms = max_ms.max(hi);
    }
    max_ms
}

// ---------------------------------------------------------------------------
// 1. ReplicationReplicaConvergence
// ---------------------------------------------------------------------------

/// Verifies that after quiesce in `TopologyMode::Replication`, every live replica follows a live
/// primary (directly or via chained upstream replicas `P -> R1 -> R2`) with a healthy replication
/// link and converges across all databases (`0..dbnum`) and all 6 data types.
pub struct ReplicationReplicaConvergence;

impl Invariant for ReplicationReplicaConvergence {
    fn name(&self) -> &'static str {
        "ReplicationReplicaConvergence"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Liveness
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        ctx.schedule.topology.mode == TopologyMode::Replication
            && ctx.schedule.topology.nodes.len() >= 2
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        if ctx.schedule.quiesce.no_quiesce {
            return;
        }
        let down = permanently_down_nodes(ctx);
        let addr_map = build_addr_to_node_map(ctx);
        let final_views = collect_final_repl_views(ctx, &down, &addr_map);
        if final_views.len() < 2 {
            return;
        }

        let live_primaries: Vec<String> = final_views
            .iter()
            .filter(|(_, v)| v.role == NodeRole::Primary)
            .map(|(nid, _)| nid.clone())
            .collect();
        if live_primaries.len() > 1 {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!(
                    "multiple live primaries after quiesce in Replication topology: {:?}",
                    live_primaries
                ),
                node_id: None,
                op_id: None,
                eu_id: None,
                evidence: serde_json::json!({
                    "kind": "multiple_live_primaries",
                    "live_primaries": live_primaries,
                }),
            });
        }

        let max_wall_ms = max_run_wall_ms_with_clock(ctx);

        for (replica_id, view) in &final_views {
            if view.role != NodeRole::Replica {
                continue;
            }
            if view.final_sample_unreachable {
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "live replica `{replica_id}` was unreachable on its final sample at {:?}us (error={:?})",
                        view.final_sample_t_us, view.final_sample_error
                    ),
                    node_id: Some(replica_id.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "replica_unreachable_at_end",
                        "t_us": view.final_sample_t_us,
                        "error": view.final_sample_error,
                    }),
                });
                continue;
            }

            if let Some(status) = view.link_status.as_deref() {
                if !status.eq_ignore_ascii_case("up") {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "live replica `{replica_id}` final replication link status is `{status}` (expected `up`)"
                        ),
                        node_id: Some(replica_id.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "replica_link_down",
                            "link_status": status,
                            "upstream_host": view.upstream.as_ref().map(|u| &u.host),
                            "upstream_port": view.upstream.as_ref().map(|u| u.port),
                        }),
                    });
                }
            }

            // Walk upstream chain `replica -> ... -> live primary` (supporting chained `P -> R1 -> R2`).
            let mut chain: Vec<String> = vec![replica_id.clone()];
            let mut visited: BTreeSet<&str> = BTreeSet::new();
            visited.insert(replica_id.as_str());
            let mut cur_id = replica_id.as_str();
            let mut root_primary: Option<String> = None;

            loop {
                let cur_view = &final_views[cur_id];
                let Some(up) = &cur_view.upstream else {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "live replica `{replica_id}` has no upstream primary target at hop `{cur_id}` after quiesce"
                        ),
                        node_id: Some(replica_id.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "replica_missing_upstream",
                            "hop_node": cur_id,
                            "upstream_chain": chain,
                        }),
                    });
                    break;
                };
                let Some(up_nid) = up.node_id.as_deref() else {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "live replica `{replica_id}` targets unknown upstream `{}:{}` at hop `{cur_id}` after quiesce",
                            up.host, up.port
                        ),
                        node_id: Some(replica_id.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "replica_dangling_upstream",
                            "hop_node": cur_id,
                            "upstream_host": up.host,
                            "upstream_port": up.port,
                            "upstream_chain": chain,
                        }),
                    });
                    break;
                };
                if down.contains(up_nid) || !final_views.contains_key(up_nid) {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "live replica `{replica_id}` still targets dead upstream `{up_nid}` at hop `{cur_id}` after quiesce"
                        ),
                        node_id: Some(replica_id.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "replica_dangling_upstream",
                            "hop_node": cur_id,
                            "upstream_node": up_nid,
                            "upstream_chain": chain,
                        }),
                    });
                    break;
                }
                if !visited.insert(up_nid) {
                    chain.push(up_nid.to_owned());
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "live replica `{replica_id}` has an upstream replication cycle after quiesce: {:?}",
                            chain
                        ),
                        node_id: Some(replica_id.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "replica_upstream_cycle",
                            "upstream_chain": chain,
                        }),
                    });
                    break;
                }
                chain.push(up_nid.to_owned());
                if final_views[up_nid].role == NodeRole::Primary {
                    root_primary = Some(up_nid.to_owned());
                    break;
                }
                cur_id = up_nid;
            }

            let Some(primary_nid) = root_primary else {
                continue;
            };
            let (Some(p_tl), Some(r_tl)) = (ctx.nodes.get(&primary_nid), ctx.nodes.get(replica_id))
            else {
                continue;
            };
            let (Some(p_state), Some(r_state)) = (final_live_state(p_tl), final_live_state(r_tl))
            else {
                continue;
            };

            let db_count = p_state.dbs().len().max(r_state.dbs().len());
            let mut divergent_dbs: BTreeSet<DbId> = BTreeSet::new();
            let mut missing_on_replica: Vec<String> = Vec::new();
            let mut extra_on_replica: Vec<String> = Vec::new();
            let mut value_mismatches: Vec<String> = Vec::new();
            let mut expiry_mismatches: Vec<String> = Vec::new();
            let mut missing_count = 0usize;
            let mut extra_count = 0usize;
            let mut mismatch_count = 0usize;
            let mut expiry_mismatch_count = 0usize;

            for db_idx in 0..db_count {
                let db = db_idx as DbId;
                let p_entries = p_state.db(db).map(|d| d.entries());
                let r_entries = r_state.db(db).map(|d| d.entries());

                if let Some(pm) = p_entries {
                    for (k, pe) in pm {
                        if is_expiring_kv_entry(pe, max_wall_ms) {
                            continue;
                        }
                        match r_entries.and_then(|rm| rm.get(k)) {
                            None => {
                                missing_count += 1;
                                divergent_dbs.insert(db);
                                if missing_on_replica.len() < 8 {
                                    missing_on_replica.push(format!(
                                        "db{db}:{}",
                                        ByteStr::from(k.as_slice()).to_lossy_string()
                                    ));
                                }
                            }
                            Some(re)
                                if !kv_values_converged_at(&pe.value, &re.value, max_wall_ms) =>
                            {
                                mismatch_count += 1;
                                divergent_dbs.insert(db);
                                if value_mismatches.len() < 8 {
                                    value_mismatches.push(format!(
                                        "db{db}:{}",
                                        ByteStr::from(k.as_slice()).to_lossy_string()
                                    ));
                                }
                            }
                            Some(re) if pe.expire_at_ms != re.expire_at_ms => {
                                expiry_mismatch_count += 1;
                                divergent_dbs.insert(db);
                                if expiry_mismatches.len() < 8 {
                                    expiry_mismatches.push(format!(
                                        "db{db}:{}",
                                        ByteStr::from(k.as_slice()).to_lossy_string()
                                    ));
                                }
                            }
                            Some(_) => {}
                        }
                    }
                }
                if let Some(rm) = r_entries {
                    for (k, re) in rm {
                        if is_expiring_kv_entry(re, max_wall_ms) {
                            continue;
                        }
                        if p_entries.and_then(|pm| pm.get(k)).is_none() {
                            extra_count += 1;
                            divergent_dbs.insert(db);
                            if extra_on_replica.len() < 8 {
                                extra_on_replica.push(format!(
                                    "db{db}:{}",
                                    ByteStr::from(k.as_slice()).to_lossy_string()
                                ));
                            }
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
                || expiry_mismatch_count > 0
                || func_missing_count > 0
                || func_extra_count > 0
                || func_mismatch_count > 0
            {
                let dbs_vec: Vec<DbId> = divergent_dbs.into_iter().collect();
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "replica `{replica_id}` diverged from primary `{primary_nid}` across DB(s) {:?} after quiesce (missing={missing_count}, extra={extra_count}, value_mismatch={mismatch_count}, expiry_mismatch={expiry_mismatch_count}, func_missing={func_missing_count}, func_extra={func_extra_count}, func_mismatch={func_mismatch_count})",
                        dbs_vec
                    ),
                    node_id: Some(replica_id.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "replica_state_divergence",
                        "primary_node": primary_nid,
                        "replica_node": replica_id,
                        "upstream_chain": chain,
                        "divergent_dbs": dbs_vec,
                        "missing_count": missing_count,
                        "extra_count": extra_count,
                        "mismatch_count": mismatch_count,
                        "expiry_mismatch_count": expiry_mismatch_count,
                        "function_missing_count": func_missing_count,
                        "function_extra_count": func_extra_count,
                        "function_mismatch_count": func_mismatch_count,
                        "sample_missing": missing_on_replica,
                        "sample_extra": extra_on_replica,
                        "sample_mismatches": value_mismatches,
                        "sample_expiry_mismatches": expiry_mismatches,
                        "sample_function_diffs": sample_func_diffs,
                    }),
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. ReplicationReadMonotonicity
// ---------------------------------------------------------------------------

struct ReplMatchedOpInfo {
    op_id: u64,
    invoke_us: u64,
    complete_us: Option<u64>,
    op_end_us: u64,
}

#[derive(Clone, Debug)]
struct ReplKeyWrite {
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
    repl_coord: Option<(String, i64)>,
    is_primary_write: bool,
}

#[derive(Clone, Debug)]
struct ReplKeyReadOp {
    op_id: u64,
    node_id: String,
    boot_id: u32,
    role: NodeRole,
    invoke_us: u64,
    complete_us: u64,
    wall_hi: i64,
    min_match_idx: usize,
    max_match_idx: usize,
    lin_idx: Option<usize>,
    matched_full_sync_indices: Vec<usize>,
    feasible_entries: Vec<(Option<KvValue>, Option<i64>)>,
}

#[derive(Clone, Debug)]
struct WaitBarrier {
    primary_node: String,
    write_eu_id: ExecutionUnitId,
    wait_op_id: u64,
    wait_invoke_us: u64,
    wait_comp_us: u64,
    replid: Option<String>,
    offset: Option<i64>,
    got_replicas: usize,
    is_waitaof: bool,
}

struct ReplicaTruncationInfo {
    /// Per `boot_id`, sorted timestamps of legitimate divergent `FULLRESYNC` cuts (onto a
    /// non-ancestor primary lineage, excluding illegal same-replid regressions).
    divergent_cuts_by_boot: BTreeMap<u32, Vec<u64>>,
    /// Per `boot_id`, sorted `(state_idx, min_swap_t_us)` pairs for legitimate divergent
    /// `FULLRESYNC` resets. Used alongside timestamps so dual-channel reads served after RDB
    /// swap (`swapMainDbWithTempDb`) but before `DST_TRACE_REPL_SYNC` lands on the main PSYNC
    /// channel are classified into the post-sync sub-epoch (including ABA states where an
    /// earlier pre-sync state also matches so `lin_idx` — not `min_match_idx` — crosses the
    /// cut), while `min_swap_t_us` prevents pre-sync rollbacks that precede the divergent
    /// primary lineage from being falsely excused.
    divergent_cut_state_indices_by_boot: BTreeMap<u32, Vec<(usize, u64)>>,
    /// Per `(boot_id, repl_sync.seq)`, earliest causal timestamp (`min_swap_t_us`) at which a
    /// `FULLRESYNC` RDB swap could have occurred (max of prior local replication events in that
    /// boot and the earliest primary lineage origin, clamped to `rs.t_us`).
    full_sync_min_swap_t_us: BTreeMap<(u32, u64), u64>,
    /// State indices in `tl.states` corresponding to forward (non-regressing) `FULLRESYNC` resets.
    forward_full_sync_indices: BTreeSet<usize>,
}

struct StaleReplReadWitness {
    kind: &'static str,
    first_db: DbId,
    first_key: Vec<u8>,
    first_read_op_id: u64,
    first_read_invoke_us: u64,
    first_read_complete_us: u64,
    first_observed_type: Option<&'static str>,
    ref_op_id: u64,
    ref_eu_id: Option<ExecutionUnitId>,
    ref_complete_us: u64,
    ref_expected_type: Option<&'static str>,
    wait_op_id: Option<u64>,
    stale_count: usize,
    keys_affected: BTreeSet<(DbId, Vec<u8>)>,
}

/// Verifies primary-side read-your-writes & cross-failover monotonic reads, `WAIT`/`WAITAOF`-
/// synchronized replica read-your-writes, and per-replica monotonic reads for
/// `TopologyMode::Replication`.
pub struct ReplicationReadMonotonicity;

impl Invariant for ReplicationReadMonotonicity {
    fn name(&self) -> &'static str {
        "ReplicationReadMonotonicity"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        ctx.schedule.topology.mode == TopologyMode::Replication
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        let (flush_times_by_db, global_flush_times, swapdb_eus) =
            collect_flush_and_swapdb_events(ctx);
        let internal_muts_by_key = collect_internal_mutations(ctx);

        // Map matched EUs back to their client op metadata.
        let mut op_by_eu: BTreeMap<ExecutionUnitId, ReplMatchedOpInfo> = BTreeMap::new();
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
            let replace = op_by_eu
                .get(&eu_id)
                .is_none_or(|prev| prev.complete_us.is_none() && complete_us.is_some());
            if replace {
                op_by_eu.insert(
                    eu_id,
                    ReplMatchedOpInfo {
                        op_id: op.op_id,
                        invoke_us: op.invoke_us,
                        complete_us,
                        op_end_us,
                    },
                );
            }
        }

        // Index all executed `cause=client` writes across all DBs (`0..dbnum`).
        let mut writes_by_key: BTreeMap<(DbId, Vec<u8>), Vec<ReplKeyWrite>> = BTreeMap::new();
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
                let is_locally_durable = is_eu_locally_durable(eu, comp_ref);
                let repl_coord = eu.repl.as_ref().map(|r| (r.replid.clone(), r.end_off));
                let is_primary_write = repl_role_at(ctx, node_id, eu.t_us) == NodeRole::Primary;

                let mut seen_keys: BTreeSet<(DbId, &[u8])> = BTreeSet::new();
                for (db, key) in &eu.touched_keys {
                    if !seen_keys.insert((*db, key.as_slice())) {
                        continue;
                    }
                    let entry = state_after.and_then(|s| s.get(*db, key));
                    writes_by_key
                        .entry((*db, key.clone()))
                        .or_default()
                        .push(ReplKeyWrite {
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
                            repl_coord: repl_coord.clone(),
                            is_primary_write,
                        });
                }
            }
        }
        for list in writes_by_key.values_mut() {
            list.sort_by_key(|w| (w.eu_t_us, w.invoke_us, w.op_id.unwrap_or(u64::MAX)));
        }

        // Collect acknowledged `WAIT` / `WAITAOF` barriers per connection (matching WaitDurability).
        let wait_barriers = collect_wait_barriers(ctx);

        // Precompute per-node replica truncation cuts (for Part B1/B2).
        let truncation_by_node: BTreeMap<String, ReplicaTruncationInfo> = ctx
            .nodes
            .iter()
            .map(|(nid, tl)| (nid.clone(), collect_replica_truncation_info(ctx, tl)))
            .collect();

        // Index all completed pure reads across all DBs, split into continuous-Primary and
        // continuous-Replica reads.
        let mut primary_reads_by_key: BTreeMap<(DbId, Vec<u8>), Vec<ReplKeyReadOp>> =
            BTreeMap::new();
        let mut replica_reads_by_key: BTreeMap<(DbId, Vec<u8>), Vec<ReplKeyReadOp>> =
            BTreeMap::new();

        for op in ctx.client_ops {
            if op.outcome != ClientOutcome::Ok {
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
            let complete_us = op.complete_us.unwrap_or(op.invoke_us).max(op.invoke_us);
            let Some(role) =
                continuous_role_during(ctx, &op.target_node, op.invoke_us, complete_us)
            else {
                // Skip reads straddling a role-change boundary (cannot tell whether they
                // linearized before or after promotion/demotion).
                continue;
            };
            let Some(tl) = ctx.nodes.get(&op.target_node) else {
                continue;
            };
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

            let candidate_indices =
                collect_read_candidate_indices(ctx, tl, op, &keys, lo_idx, hi_idx);
            let matching_states: Vec<usize> = candidate_indices
                .into_iter()
                .filter(|&s_idx| {
                    check_read_reply(
                        &tl.states[s_idx],
                        op.db,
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

            let min_match_idx = matching_states[0];
            let max_match_idx = *matching_states.last().expect("non-empty");
            let lin_idx = ctx
                .lin
                .lin_point_by_attempt
                .get(&(op.op_id, op.attempt))
                .copied()
                .map(|idx| idx.min(max_idx))
                .filter(|idx| matching_states.binary_search(idx).is_ok());
            let mut matched_full_sync_indices: Vec<usize> = tl
                .full_sync_state_indices
                .values()
                .copied()
                .filter(|s_idx| matching_states.binary_search(s_idx).is_ok())
                .collect();
            matched_full_sync_indices.sort_unstable();
            matched_full_sync_indices.dedup();
            let boot_id = boot_id_at(tl, op.invoke_us);
            let target_map = match role {
                NodeRole::Primary => &mut primary_reads_by_key,
                NodeRole::Replica => &mut replica_reads_by_key,
            };

            let mut seen_keys: BTreeSet<&[u8]> = BTreeSet::new();
            for key in &keys {
                if !seen_keys.insert(key.as_slice()) {
                    continue;
                }
                let mut feasible_entries: Vec<(Option<KvValue>, Option<i64>)> = Vec::new();
                for &s_idx in &matching_states {
                    let entry = tl.states[s_idx].get(op.db, key);
                    let pair = (
                        entry.map(|e| e.value.clone()),
                        entry.and_then(|e| e.expire_at_ms),
                    );
                    if !feasible_entries.contains(&pair) {
                        feasible_entries.push(pair);
                    }
                }
                target_map
                    .entry((op.db, key.clone()))
                    .or_default()
                    .push(ReplKeyReadOp {
                        op_id: op.op_id,
                        node_id: op.target_node.clone(),
                        boot_id,
                        role,
                        invoke_us: op.invoke_us,
                        complete_us,
                        wall_hi: wall_range.1,
                        min_match_idx,
                        max_match_idx,
                        lin_idx,
                        matched_full_sync_indices: matched_full_sync_indices.clone(),
                        feasible_entries,
                    });
            }
        }
        for list in primary_reads_by_key.values_mut() {
            list.sort_by_key(|r| (r.invoke_us, r.complete_us, r.op_id));
        }
        for list in replica_reads_by_key.values_mut() {
            list.sort_by_key(|r| (r.invoke_us, r.complete_us, r.op_id));
        }

        let mut primary_ryw_findings: BTreeMap<(String, String), StaleReplReadWitness> =
            BTreeMap::new();
        let mut primary_mono_findings: BTreeMap<(String, String), StaleReplReadWitness> =
            BTreeMap::new();
        let mut wait_ryw_findings: BTreeMap<(String, String), StaleReplReadWitness> =
            BTreeMap::new();
        let mut replica_mono_findings: BTreeMap<String, StaleReplReadWitness> = BTreeMap::new();

        // -------------------------------------------------------------------
        // Part A: Primary-side Read-Your-Writes & Cross-Failover Monotonicity
        // -------------------------------------------------------------------
        for ((db, key), reads) in &primary_reads_by_key {
            let writes = writes_by_key
                .get(&(*db, key.clone()))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let internal_muts = internal_muts_by_key
                .get(&(*db, key.clone()))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let db_flushes = flush_times_by_db.get(db).map(Vec::as_slice).unwrap_or(&[]);

            // Part A1: Primary RYW (same-node & cross-failover).
            if !writes.is_empty() {
                for r in reads {
                    let latest_w = writes
                        .iter()
                        .filter(|w| {
                            w.is_primary_write && w.complete_us.is_some_and(|wc| wc < r.invoke_us)
                        })
                        .max_by_key(|w| (w.complete_us.unwrap_or(0), w.eu_t_us));
                    let Some(w) = latest_w else {
                        continue;
                    };
                    let w_comp = w.complete_us.expect("filtered Some");
                    if write_may_be_lost_by_primary_crash(ctx, w, r.complete_us)
                        || (r.node_id != w.node_id
                            && reading_primary_lost_key_on_crash(ctx, r, w.eu_t_us, *db, key))
                    {
                        continue;
                    }

                    let allowed = build_allowed_values_for_ref(
                        ctx,
                        *db,
                        key,
                        &[(w.val_after.clone(), w.expire_at_ms)],
                        &w.node_id,
                        w.invoke_us,
                        w.eu_t_us,
                        r,
                        writes,
                        Some(&w.eu_id),
                        db_flushes,
                        &global_flush_times,
                        internal_muts,
                        &swapdb_eus,
                    );
                    let ok = r
                        .feasible_entries
                        .iter()
                        .any(|(val, _)| allowed.iter().any(|a| kv_opt_values_match(val, a)));
                    if !ok {
                        let kind = if r.node_id != w.node_id {
                            "cross_failover_stale_read_after_write"
                        } else {
                            "primary_stale_read_after_write"
                        };
                        record_finding(
                            &mut primary_ryw_findings,
                            (w.node_id.clone(), r.node_id.clone()),
                            kind,
                            *db,
                            key,
                            r,
                            w.op_id.unwrap_or(0),
                            Some(w.eu_id.clone()),
                            w_comp,
                            w.val_after.as_ref().map(KvValue::type_name),
                            None,
                        );
                    }
                }
            }

            // Part A2: Primary-to-Primary Monotonic Reads (same-node & cross-failover).
            for (idx2, r2) in reads.iter().enumerate() {
                let mut latest_by_node: BTreeMap<&str, &ReplKeyReadOp> = BTreeMap::new();
                for r1 in &reads[..idx2] {
                    if r1.complete_us >= r2.invoke_us {
                        continue;
                    }
                    let replace = latest_by_node
                        .get(r1.node_id.as_str())
                        .is_none_or(|prev| r1.complete_us >= prev.complete_us);
                    if replace {
                        latest_by_node.insert(r1.node_id.as_str(), r1);
                    }
                }

                for r1 in latest_by_node.into_values() {
                    if read_may_be_lost_by_primary_crash(ctx, r1, *db, key, r2.complete_us)
                        || (r2.node_id != r1.node_id
                            && reading_primary_lost_key_on_crash(ctx, r2, r1.invoke_us, *db, key))
                    {
                        continue;
                    }
                    let allowed = build_allowed_values_for_ref(
                        ctx,
                        *db,
                        key,
                        &r1.feasible_entries,
                        &r1.node_id,
                        r1.invoke_us,
                        r1.invoke_us,
                        r2,
                        writes,
                        None,
                        db_flushes,
                        &global_flush_times,
                        internal_muts,
                        &swapdb_eus,
                    );
                    let ok = r2
                        .feasible_entries
                        .iter()
                        .any(|(val, _)| allowed.iter().any(|a| kv_opt_values_match(val, a)));
                    if !ok {
                        let kind = if r1.node_id != r2.node_id {
                            "cross_failover_non_monotonic_read"
                        } else {
                            "primary_non_monotonic_read"
                        };
                        record_finding(
                            &mut primary_mono_findings,
                            (r1.node_id.clone(), r2.node_id.clone()),
                            kind,
                            *db,
                            key,
                            r2,
                            r1.op_id,
                            None,
                            r1.complete_us,
                            r1.feasible_entries
                                .first()
                                .and_then(|(v, _)| v.as_ref().map(KvValue::type_name)),
                            None,
                        );
                    }
                }
            }
        }

        // -------------------------------------------------------------------
        // Part B: WAIT/WAITAOF-Synced Replica RYW & Per-Replica Monotonic Reads
        // -------------------------------------------------------------------
        let total_other_nodes = ctx.schedule.topology.nodes.len().saturating_sub(1);

        for ((db, key), reads) in &replica_reads_by_key {
            let writes = writes_by_key
                .get(&(*db, key.clone()))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let internal_muts = internal_muts_by_key
                .get(&(*db, key.clone()))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let db_flushes = flush_times_by_db.get(db).map(Vec::as_slice).unwrap_or(&[]);

            // Part B1: `WAIT`/`WAITAOF`-synchronized replica RYW.
            if !wait_barriers.is_empty() && !writes.is_empty() {
                for r in reads {
                    let Some(r_tl) = ctx.nodes.get(&r.node_id) else {
                        continue;
                    };
                    let trunc = truncation_by_node.get(&r.node_id);
                    // Find the latest acknowledged primary write covered by a valid WAIT/WAITAOF
                    // barrier on `r.node_id` completing strictly before `r.invoke_us`.
                    let mut best_synced: Option<(&ReplKeyWrite, &WaitBarrier)> = None;
                    for b in &wait_barriers {
                        if b.primary_node == r.node_id || b.wait_comp_us >= r.invoke_us {
                            continue;
                        }
                        if !barrier_covers_replica(ctx, b, r_tl, total_other_nodes) {
                            continue;
                        }
                        if replica_truncated_after_barrier(ctx, r_tl, trunc, b, r) {
                            continue;
                        }
                        for w in writes {
                            if !w.is_primary_write {
                                continue;
                            }
                            let Some(w_comp) = w.complete_us else {
                                continue;
                            };
                            if w_comp > b.wait_comp_us {
                                continue;
                            }
                            let covered = if w.eu_id == b.write_eu_id {
                                true
                            } else if let (Some((w_rid, w_off)), Some(b_rid), Some(b_off)) =
                                (&w.repl_coord, b.replid.as_deref(), b.offset)
                            {
                                ctx.lineage.is_ancestor(w_rid, *w_off, b_rid, b_off)
                            } else {
                                false
                            };
                            if !covered {
                                continue;
                            }
                            let better = best_synced.is_none_or(|(prev_w, prev_b)| {
                                (w_comp, w.eu_t_us, b.wait_comp_us)
                                    > (
                                        prev_w.complete_us.unwrap_or(0),
                                        prev_w.eu_t_us,
                                        prev_b.wait_comp_us,
                                    )
                            });
                            if better {
                                best_synced = Some((w, b));
                            }
                        }
                    }

                    let Some((w, b)) = best_synced else {
                        continue;
                    };
                    let w_comp = w.complete_us.expect("filtered Some");
                    let allowed = build_allowed_values_for_ref(
                        ctx,
                        *db,
                        key,
                        &[(w.val_after.clone(), w.expire_at_ms)],
                        &w.node_id,
                        w.invoke_us,
                        w.eu_t_us,
                        r,
                        writes,
                        Some(&w.eu_id),
                        db_flushes,
                        &global_flush_times,
                        internal_muts,
                        &swapdb_eus,
                    );
                    let ok = r
                        .feasible_entries
                        .iter()
                        .any(|(val, _)| allowed.iter().any(|a| kv_opt_values_match(val, a)));
                    if !ok {
                        let kind = if b.is_waitaof {
                            "waitaof_synced_stale_replica_read"
                        } else {
                            "wait_synced_stale_replica_read"
                        };
                        record_finding(
                            &mut wait_ryw_findings,
                            (w.node_id.clone(), r.node_id.clone()),
                            kind,
                            *db,
                            key,
                            r,
                            w.op_id.unwrap_or(0),
                            Some(w.eu_id.clone()),
                            w_comp,
                            w.val_after.as_ref().map(KvValue::type_name),
                            Some(b.wait_op_id),
                        );
                    }
                }
            }

            // Part B2: Per-replica monotonic reads (same replica, same boot & non-divergent epoch).
            // Group reads by `node_id` so lagging reads on replica A are never compared against B.
            let mut by_replica: BTreeMap<&str, Vec<&ReplKeyReadOp>> = BTreeMap::new();
            for r in reads {
                by_replica.entry(r.node_id.as_str()).or_default().push(r);
            }
            for (r_nid, r_reads) in by_replica {
                if r_reads.len() < 2 {
                    continue;
                }
                let Some(r_tl) = ctx.nodes.get(r_nid) else {
                    continue;
                };
                let trunc = truncation_by_node.get(r_nid);

                // Partition reads by `(boot_id, divergent_sub_epoch)`, skipping reads that straddle
                // a legitimate divergent `FULLRESYNC` cut.
                let mut partitioned: BTreeMap<(u32, usize), Vec<(&ReplKeyReadOp, usize)>> =
                    BTreeMap::new();
                for r in r_reads {
                    let cuts = trunc
                        .and_then(|t| t.divergent_cuts_by_boot.get(&r.boot_id))
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let idx_cuts = trunc
                        .and_then(|t| t.divergent_cut_state_indices_by_boot.get(&r.boot_id))
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let ep_inv = cuts.partition_point(|&t| t <= r.invoke_us);
                    let ep_comp = cuts.partition_point(|&t| t <= r.complete_us);
                    if ep_inv != ep_comp {
                        continue;
                    }
                    let idx_ep_for = |target_idx: usize| -> usize {
                        idx_cuts
                            .iter()
                            .take_while(|&&(s, min_swap_t)| {
                                s <= target_idx && r.complete_us >= min_swap_t
                            })
                            .count()
                    };
                    let idx_ep_lo = idx_ep_for(r.min_match_idx);
                    let idx_ep_lin = r.lin_idx.map_or(0, idx_ep_for);
                    let ep = ep_inv.max(idx_ep_lo).max(idx_ep_lin);
                    let eff_min_idx = if ep > ep_inv && ep > 0 {
                        idx_cuts
                            .get(ep - 1)
                            .map_or(r.min_match_idx, |&(s, _)| r.min_match_idx.max(s))
                    } else {
                        r.min_match_idx
                    };
                    partitioned
                        .entry((r.boot_id, ep))
                        .or_default()
                        .push((r, eff_min_idx));
                }

                for (_, ep_reads) in partitioned {
                    if ep_reads.len() < 2 {
                        continue;
                    }
                    for (idx2, &(r2, _)) in ep_reads.iter().enumerate() {
                        let latest_r1 = ep_reads[..idx2]
                            .iter()
                            .copied()
                            .filter(|(r1, _)| r1.complete_us < r2.invoke_us)
                            .max_by_key(|(r1, eff_min)| (r1.complete_us, *eff_min));
                        let Some((r1, r1_eff_min_idx)) = latest_r1 else {
                            continue;
                        };
                        let allowed = build_replica_local_allowed_values(
                            r_tl,
                            trunc,
                            *db,
                            key,
                            r1,
                            r1_eff_min_idx,
                            r2,
                        );
                        let ok = r2
                            .feasible_entries
                            .iter()
                            .any(|(val, _)| allowed.iter().any(|a| kv_opt_values_match(val, a)));
                        if !ok {
                            record_finding(
                                &mut replica_mono_findings,
                                r2.node_id.clone(),
                                "replica_non_monotonic_read",
                                *db,
                                key,
                                r2,
                                r1.op_id,
                                None,
                                r1.complete_us,
                                r1.feasible_entries
                                    .first()
                                    .and_then(|(v, _)| v.as_ref().map(KvValue::type_name)),
                                None,
                            );
                        }
                    }
                }
            }
        }

        // Emit structured violations in deterministic BTreeMap order.
        for ((src_node, read_node), w) in primary_ryw_findings {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!(
                    "replication read-your-writes violation ({}): {} stale primary read(s) across {} key(s) on `{read_node}` (first read op_id={} invoked at {}us missed acked write op_id={} on `{src_node}` completed at {}us for db={} key `{}`)",
                    w.kind,
                    w.stale_count,
                    w.keys_affected.len(),
                    w.first_read_op_id,
                    w.first_read_invoke_us,
                    w.ref_op_id,
                    w.ref_complete_us,
                    w.first_db,
                    ByteStr::from(w.first_key.as_slice()).to_lossy_string(),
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
                    "first_db": w.first_db,
                    "first_key": ByteStr::from(w.first_key.as_slice()),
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

        for ((r1_node, r2_node), w) in primary_mono_findings {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!(
                    "replication monotonic-read violation ({}): {} regressed primary read(s) across {} key(s) on `{r2_node}` (first read op_id={} invoked at {}us rolled back behind earlier read op_id={} on `{r1_node}` completed at {}us for db={} key `{}`)",
                    w.kind,
                    w.stale_count,
                    w.keys_affected.len(),
                    w.first_read_op_id,
                    w.first_read_invoke_us,
                    w.ref_op_id,
                    w.ref_complete_us,
                    w.first_db,
                    ByteStr::from(w.first_key.as_slice()).to_lossy_string(),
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
                    "first_db": w.first_db,
                    "first_key": ByteStr::from(w.first_key.as_slice()),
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

        for ((src_node, read_node), w) in wait_ryw_findings {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!(
                    "replication WAIT/WAITAOF replica RYW violation ({}): {} stale synced replica read(s) across {} key(s) on `{read_node}` (first read op_id={} invoked at {}us missed synced write op_id={} on `{src_node}` covered by wait op_id={:?} for db={} key `{}`)",
                    w.kind,
                    w.stale_count,
                    w.keys_affected.len(),
                    w.first_read_op_id,
                    w.first_read_invoke_us,
                    w.ref_op_id,
                    w.wait_op_id,
                    w.first_db,
                    ByteStr::from(w.first_key.as_slice()).to_lossy_string(),
                ),
                node_id: Some(read_node.clone()),
                op_id: Some(w.first_read_op_id),
                eu_id: w.ref_eu_id.clone(),
                evidence: serde_json::json!({
                    "kind": w.kind,
                    "write_node": src_node,
                    "read_node": read_node,
                    "wait_op_id": w.wait_op_id,
                    "stale_read_count": w.stale_count,
                    "affected_key_count": w.keys_affected.len(),
                    "first_db": w.first_db,
                    "first_key": ByteStr::from(w.first_key.as_slice()),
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

        for (r_node, w) in replica_mono_findings {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!(
                    "per-replica monotonic-read violation: {} regressed read(s) across {} key(s) on replica `{r_node}` (first read op_id={} invoked at {}us rolled back behind earlier read op_id={} completed at {}us for db={} key `{}`)",
                    w.stale_count,
                    w.keys_affected.len(),
                    w.first_read_op_id,
                    w.first_read_invoke_us,
                    w.ref_op_id,
                    w.ref_complete_us,
                    w.first_db,
                    ByteStr::from(w.first_key.as_slice()).to_lossy_string(),
                ),
                node_id: Some(r_node.clone()),
                op_id: Some(w.first_read_op_id),
                eu_id: None,
                evidence: serde_json::json!({
                    "kind": w.kind,
                    "replica_node": r_node,
                    "regressed_read_count": w.stale_count,
                    "affected_key_count": w.keys_affected.len(),
                    "first_db": w.first_db,
                    "first_key": ByteStr::from(w.first_key.as_slice()),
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
// Internal helpers for ReplicationReadMonotonicity
// ---------------------------------------------------------------------------

#[allow(clippy::type_complexity)]
fn collect_flush_and_swapdb_events<'a>(
    ctx: &'a CheckContext<'a>,
) -> (
    BTreeMap<DbId, Vec<u64>>,
    Vec<u64>,
    Vec<(&'a str, &'a ExecutionUnit)>,
) {
    let mut by_db: BTreeMap<DbId, Vec<u64>> = BTreeMap::new();
    let mut global: Vec<u64> = Vec::new();
    let mut swapdbs: Vec<(&'a str, &'a ExecutionUnit)> = Vec::new();

    for (nid, tl) in ctx.nodes {
        for eu in &tl.units {
            let mut has_swapdb = false;
            let mut has_flushall = false;
            for sub in &eu.records {
                let Some(cmd) = sub.argv.first().and_then(ByteStr::as_str) else {
                    continue;
                };
                if cmd.eq_ignore_ascii_case("FLUSHDB") {
                    by_db.entry(sub.db).or_default().push(eu.t_us);
                } else if cmd.eq_ignore_ascii_case("FLUSHALL") {
                    has_flushall = true;
                } else if cmd.eq_ignore_ascii_case("SWAPDB") {
                    has_swapdb = true;
                }
            }
            if has_flushall {
                global.push(eu.t_us);
            }
            if has_swapdb {
                swapdbs.push((nid.as_str(), eu));
            }
        }
    }
    for v in by_db.values_mut() {
        v.sort_unstable();
    }
    global.sort_unstable();
    (by_db, global, swapdbs)
}

type InternalMutation = (u64, Option<KvValue>);
type InternalMutationsByKey = BTreeMap<(DbId, Vec<u8>), Vec<InternalMutation>>;

fn collect_internal_mutations(ctx: &CheckContext<'_>) -> InternalMutationsByKey {
    let mut out: InternalMutationsByKey = BTreeMap::new();
    for tl in ctx.nodes.values() {
        for eu in &tl.units {
            let mut state_after_cached: Option<Option<&crate::kv_model::KvState>> = None;
            for sub in &eu.records {
                if sub.cause != MutateCause::Internal {
                    continue;
                }
                let Some(cmd) = sub.argv.first().and_then(ByteStr::as_str) else {
                    continue;
                };
                if cmd.eq_ignore_ascii_case("DEL") || cmd.eq_ignore_ascii_case("UNLINK") {
                    for k in sub.argv.iter().skip(1) {
                        out.entry((sub.db, k.as_bytes().to_vec()))
                            .or_default()
                            .push((eu.t_us, None));
                    }
                } else if cmd.eq_ignore_ascii_case("HDEL") && sub.argv.len() >= 2 {
                    let key = sub.argv[1].as_bytes();
                    let state_after =
                        *state_after_cached.get_or_insert_with(|| tl.state_after(&eu.id));
                    let val_after = state_after
                        .and_then(|s| s.get(sub.db, key))
                        .map(|e| e.value.clone());
                    out.entry((sub.db, key.to_vec()))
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

fn collect_wait_barriers(ctx: &CheckContext<'_>) -> Vec<WaitBarrier> {
    let mut by_conn: BTreeMap<(&str, &str), Vec<&ClientHistoryRecord>> = BTreeMap::new();
    for op in ctx.client_ops {
        by_conn
            .entry((op.target_node.as_str(), op.conn_id.as_str()))
            .or_default()
            .push(op);
    }

    let mut barriers = Vec::new();
    for ((node_id, _conn_id), mut ops) in by_conn {
        ops.sort_by_key(|op| {
            (
                op.wire_seq.unwrap_or(u64::MAX),
                op.invoke_us,
                op.op_id,
                op.attempt,
            )
        });
        let mut last_write_eu: Option<ExecutionUnitId> = None;
        let mut last_aof_write_eu: Option<ExecutionUnitId> = None;

        for op in ops {
            if let Some(eu_id) = ctx
                .matched_eu_for_attempt(op.op_id, op.attempt)
                .or_else(|| ctx.matched_eu(op.op_id))
            {
                if eu_id.node_id == node_id {
                    let is_pubsub_only = ctx
                        .nodes
                        .get(node_id)
                        .and_then(|tl| tl.unit(&eu_id))
                        .is_some_and(crate::durability::is_pubsub_only_eu);
                    if !is_pubsub_only {
                        last_aof_write_eu = Some(eu_id.clone());
                    }
                    last_write_eu = Some(eu_id);
                }
                continue;
            }
            if op.outcome != ClientOutcome::Ok {
                continue;
            }
            let Some(reply) = &op.reply else {
                continue;
            };
            let cmd_upper = op.cmd.to_lossy_string().to_ascii_uppercase();
            let comp_us = op.complete_us.unwrap_or(op.invoke_us);

            let (is_waitaof, got_replicas) = if cmd_upper == "WAITAOF" {
                let Some((_, got_r)) = parse_waitaof_reply(reply) else {
                    continue;
                };
                (true, got_r)
            } else if cmd_upper == "WAIT" {
                let Some(got_r) = reply.as_int() else {
                    continue;
                };
                (false, got_r)
            } else {
                continue;
            };

            if got_replicas <= 0 {
                continue;
            }
            let Some(eu_id) = (if is_waitaof {
                last_aof_write_eu.clone()
            } else {
                last_write_eu.clone()
            }) else {
                continue;
            };
            let (replid, offset) = match ctx.lineage.primary_offset_for_eu(&eu_id) {
                Some((r, o)) => (Some(r), Some(o)),
                None => (None, None),
            };
            barriers.push(WaitBarrier {
                primary_node: node_id.to_owned(),
                write_eu_id: eu_id,
                wait_op_id: op.op_id,
                wait_invoke_us: op.invoke_us,
                wait_comp_us: comp_us,
                replid,
                offset,
                got_replicas: got_replicas as usize,
                is_waitaof,
            });
        }
    }
    barriers.sort_by_key(|b| (b.wait_comp_us, b.wait_op_id));
    barriers
}

fn parse_waitaof_reply(reply: &RespValue) -> Option<(i64, i64)> {
    let RespValue::Array { elements } = reply else {
        return None;
    };
    if elements.len() != 2 {
        return None;
    }
    Some((elements[0].as_int()?, elements[1].as_int()?))
}

fn barrier_covers_replica(
    ctx: &CheckContext<'_>,
    b: &WaitBarrier,
    r_tl: &NodeTimeline,
    total_other_nodes: usize,
) -> bool {
    if total_other_nodes > 0 && b.got_replicas >= total_other_nodes {
        return true;
    }
    let (Some(rid), Some(off)) = (b.replid.as_deref(), b.offset) else {
        return false;
    };
    if b.is_waitaof {
        ctx.lineage
            .is_offset_durable_on(&r_tl.node_id, rid, off, b.wait_comp_us)
    } else {
        // Check ONLY `r_tl`'s active boot/epoch at `wait_comp_us` (or durable on-disk offset) so a
        // dead pre-crash boot of a lagging replica cannot falsely claim coverage of a partial
        // `WAIT` satisfied by another replica.
        ctx.lineage
            .is_offset_in_memory_in_active_boot_on(r_tl, rid, off, b.wait_comp_us)
            || ctx
                .lineage
                .is_offset_durable_on(&r_tl.node_id, rid, off, b.wait_comp_us)
    }
}

fn node_dual_channel_enabled(ctx: &CheckContext<'_>, node_id: &str) -> bool {
    ctx.schedule
        .topology
        .nodes
        .iter()
        .find(|n| n.node_id == node_id)
        .and_then(|n| {
            n.valkey_config
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("dual-channel-replication-enabled"))
                .and_then(|(_, vals)| vals.last())
        })
        .is_some_and(|val| {
            matches!(
                val.trim().to_ascii_lowercase().as_str(),
                "yes" | "true" | "1"
            )
        })
}

fn replica_truncated_after_barrier(
    ctx: &CheckContext<'_>,
    r_tl: &NodeTimeline,
    trunc: Option<&ReplicaTruncationInfo>,
    b: &WaitBarrier,
    r: &ReplKeyReadOp,
) -> bool {
    let read_complete_us = r.complete_us;
    let dual_channel = node_dual_channel_enabled(ctx, &r.node_id);
    // 1. Check whether `r_tl` ran a legitimate divergent FULLRESYNC onto a non-ancestor primary
    //    lineage after `wait_invoke_us` that took effect by read `r`:
    //    - Standard path: `DST_TRACE_REPL_SYNC` landed at `<= read_complete_us` (including
    //      mid-WAIT or while an in-flight/pipelined read straddled the FULLRESYNC).
    //    - Dual-channel post-swap window: under `dual-channel-replication-enabled yes`, the RDB
    //      channel swaps/loads the new DB (`swapMainDbWithTempDb` / `rdbLoad`) before
    //      `DST_TRACE_REPL_SYNC` lands on the main PSYNC channel. No post-sync replication
    //      commands have been streamed yet during that window, so a post-swap read must match
    //      `r_tl.states[s_idx]` itself in the same boot at `read_complete_us >= min_swap_t_us`.
    //    Illegal same-replid offset regressions are explicitly NOT treated as legitimate
    //    truncations.
    if let (Some(rid), Some(off)) = (b.replid.as_deref(), b.offset) {
        let had_divergent_resync = r_tl.repl_syncs.iter().any(|rs| {
            let same_replid_regression =
                rs.primary_replid == rid && rs.primary_initial_offset < off;
            if !rs.full_sync
                || rs.t_us <= b.wait_invoke_us
                || same_replid_regression
                || ctx
                    .lineage
                    .is_ancestor(rid, off, &rs.primary_replid, rs.primary_initial_offset)
            {
                return false;
            }
            if rs.t_us <= read_complete_us {
                return true;
            }
            if !dual_channel || rs.boot_id != r.boot_id {
                return false;
            }
            let Some(&s_idx) = r_tl.full_sync_state_indices.get(&(rs.boot_id, rs.seq)) else {
                return false;
            };
            if r.matched_full_sync_indices.binary_search(&s_idx).is_err() {
                return false;
            }
            let min_swap_t_us = trunc
                .and_then(|t| {
                    t.full_sync_min_swap_t_us
                        .get(&(rs.boot_id, rs.seq))
                        .copied()
                })
                .unwrap_or(rs.t_us);
            read_complete_us >= min_swap_t_us
        });
        if had_divergent_resync {
            return true;
        }
    }

    // 2. For in-memory `WAIT` (when the replica did NOT also have the offset durable on disk),
    //    a replica crash/reboot in `(wait_invoke_us, read_complete_us]` (including a mid-WAIT
    //    crash right after acking `WAIT`) can legitimately drop un-fsynced in-memory writes before
    //    the replica finishes resyncing.
    let durable_on_replica = match (b.replid.as_deref(), b.offset) {
        (Some(rid), Some(off)) => {
            b.is_waitaof
                || ctx
                    .lineage
                    .is_offset_durable_on(&r_tl.node_id, rid, off, b.wait_comp_us)
        }
        _ => b.is_waitaof,
    };
    if !durable_on_replica {
        let replica_rebooted = r_tl
            .boots
            .iter()
            .any(|boot| boot.t_us > b.wait_invoke_us && boot.t_us <= read_complete_us);
        if replica_rebooted {
            return true;
        }
    }

    false
}

fn earliest_primary_lineage_origin_us(
    ctx: &CheckContext<'_>,
    replid: &str,
    initial_offset: i64,
    sync_t_us: u64,
) -> u64 {
    // 1. Exact primary EU producing `(replid, initial_offset)` at `<= sync_t_us`.
    let mut eu_origin: Option<u64> = None;
    for prim_id in ctx.lineage.primary_eus_at_offset(replid, initial_offset) {
        if let Some(eu) = ctx
            .nodes
            .get(&prim_id.node_id)
            .and_then(|ptl| ptl.unit(&prim_id))
        {
            if eu.t_us <= sync_t_us {
                eu_origin = Some(eu_origin.map_or(eu.t_us, |prev| prev.min(eu.t_us)));
            }
        }
    }
    if let Some(t) = eu_origin {
        return t;
    }

    // 2. Earliest `Boot` or `RoleChange` advertising `replid` at `<= sync_t_us`.
    let mut lc_origin: Option<u64> = None;
    for ptl in ctx.nodes.values() {
        for b in &ptl.boots {
            if b.replid == replid && b.t_us <= sync_t_us {
                lc_origin = Some(lc_origin.map_or(b.t_us, |prev| prev.min(b.t_us)));
            }
        }
        for rc in &ptl.role_changes {
            if rc.replid == replid && rc.t_us <= sync_t_us {
                lc_origin = Some(lc_origin.map_or(rc.t_us, |prev| prev.min(rc.t_us)));
            }
        }
    }
    if let Some(t) = lc_origin {
        return t;
    }

    // 3. Quiet primary `changeReplicationId()` during `BGSAVE for SYNC` (backlog creation after
    //    reboot before any post-sync write): bound by the earliest boot that ever emitted a
    //    non-replicated EU on `replid`.
    let mut boot_origin: Option<u64> = None;
    for ptl in ctx.nodes.values() {
        let mut replid_boots: BTreeSet<u32> = BTreeSet::new();
        for eu in &ptl.units {
            if eu.cause != MutateCause::Repl && eu.repl.as_ref().is_some_and(|r| r.replid == replid)
            {
                replid_boots.insert(eu.id.boot_id);
            }
        }
        for b in &ptl.boots {
            if replid_boots.contains(&b.boot_id) && b.t_us <= sync_t_us {
                boot_origin = Some(boot_origin.map_or(b.t_us, |prev| prev.min(b.t_us)));
            }
        }
    }
    boot_origin.unwrap_or(0)
}

fn collect_replica_truncation_info(
    ctx: &CheckContext<'_>,
    tl: &NodeTimeline,
) -> ReplicaTruncationInfo {
    #[derive(Clone, Copy)]
    enum Ev {
        RoleChange(usize),
        ReplSync(usize),
        Eu(usize),
    }

    let mut divergent_cuts_by_boot: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    let mut divergent_cut_state_indices_by_boot: BTreeMap<u32, Vec<(usize, u64)>> = BTreeMap::new();
    let mut full_sync_min_swap_t_us: BTreeMap<(u32, u64), u64> = BTreeMap::new();
    let mut forward_full_sync_indices: BTreeSet<usize> = BTreeSet::new();

    for boot in &tl.boots {
        let mut cur_state: Option<(String, i64)> = if is_nonempty_replid(&boot.replid) {
            Some((boot.replid.clone(), boot.repl_offset))
        } else {
            None
        };
        let mut cur_parent = parse_parent(&boot.replid2, boot.second_replid_offset);
        let mut local_prev_t_us: u64 = boot.t_us;

        let mut events: Vec<(u64, u8, Ev)> = Vec::new();
        for (i, rc) in tl.role_changes.iter().enumerate() {
            if rc.boot_id == boot.boot_id {
                events.push((rc.seq, 0, Ev::RoleChange(i)));
            }
        }
        for (i, eu) in tl.units.iter().enumerate() {
            if eu.id.boot_id == boot.boot_id {
                events.push((eu.first_seq, 1, Ev::Eu(i)));
            }
        }
        for (i, rs) in tl.repl_syncs.iter().enumerate() {
            if rs.boot_id == boot.boot_id {
                events.push((rs.seq, 2, Ev::ReplSync(i)));
            }
        }
        events.sort_by_key(|&(seq, ord, _)| (seq, ord));

        for (_, _, ev) in events {
            match ev {
                Ev::RoleChange(idx) => {
                    let rc = &tl.role_changes[idx];
                    local_prev_t_us = local_prev_t_us.max(rc.t_us);
                    if is_nonempty_replid(&rc.replid) {
                        cur_state = Some((rc.replid.clone(), rc.repl_offset));
                        cur_parent = parse_parent(&rc.replid2, rc.second_replid_offset);
                    }
                }
                Ev::ReplSync(idx) => {
                    let rs = &tl.repl_syncs[idx];
                    if !is_nonempty_replid(&rs.primary_replid) {
                        local_prev_t_us = local_prev_t_us.max(rs.t_us);
                        continue;
                    }
                    if rs.full_sync {
                        let fs_state_and_min_swap = tl
                            .full_sync_state_indices
                            .get(&(boot.boot_id, rs.seq))
                            .copied()
                            .map(|s_idx| {
                                let primary_origin = earliest_primary_lineage_origin_us(
                                    ctx,
                                    &rs.primary_replid,
                                    rs.primary_initial_offset,
                                    rs.t_us,
                                );
                                let min_swap_t_us =
                                    local_prev_t_us.max(primary_origin).min(rs.t_us);
                                full_sync_min_swap_t_us
                                    .insert((boot.boot_id, rs.seq), min_swap_t_us);
                                (s_idx, min_swap_t_us)
                            });
                        let (is_forward, is_legit_trunc) = match &cur_state {
                            Some((cur_r, cur_off)) if *cur_off > 0 => {
                                let anc = ctx.lineage.is_ancestor(
                                    cur_r,
                                    *cur_off,
                                    &rs.primary_replid,
                                    rs.primary_initial_offset,
                                ) || cur_parent.as_ref().is_some_and(|(pr, po)| {
                                    *po == *cur_off
                                        && ctx.lineage.is_ancestor(
                                            pr,
                                            *po,
                                            &rs.primary_replid,
                                            rs.primary_initial_offset,
                                        )
                                });
                                let same_replid_regression = cur_r == &rs.primary_replid
                                    && rs.primary_initial_offset < *cur_off;
                                (anc, !anc && !same_replid_regression)
                            }
                            _ => (true, false),
                        };
                        if is_forward {
                            if let Some((s_idx, _)) = fs_state_and_min_swap {
                                forward_full_sync_indices.insert(s_idx);
                            }
                        } else if is_legit_trunc {
                            divergent_cuts_by_boot
                                .entry(boot.boot_id)
                                .or_default()
                                .push(rs.t_us);
                            if let Some((s_idx, min_swap_t_us)) = fs_state_and_min_swap {
                                divergent_cut_state_indices_by_boot
                                    .entry(boot.boot_id)
                                    .or_default()
                                    .push((s_idx, min_swap_t_us));
                            }
                        }
                        cur_state = Some((rs.primary_replid.clone(), rs.primary_initial_offset));
                        cur_parent = None;
                    } else {
                        let next_off = match &cur_state {
                            Some((cur_r, cur_off)) if cur_r == &rs.primary_replid => {
                                (*cur_off).max(rs.primary_initial_offset)
                            }
                            _ => rs.primary_initial_offset,
                        };
                        cur_state = Some((rs.primary_replid.clone(), next_off));
                    }
                    local_prev_t_us = local_prev_t_us.max(rs.t_us);
                }
                Ev::Eu(idx) => {
                    let eu = &tl.units[idx];
                    if eu.cause == MutateCause::Repl {
                        local_prev_t_us = local_prev_t_us.max(eu.t_us);
                    }
                    if let Some(repl) = &eu.repl {
                        if is_nonempty_replid(&repl.replid) {
                            let next_off = match &cur_state {
                                Some((cur_r, cur_off)) if cur_r == &repl.replid => {
                                    (*cur_off).max(repl.end_off)
                                }
                                _ => repl.end_off,
                            };
                            cur_state = Some((repl.replid.clone(), next_off));
                        }
                    }
                }
            }
        }
    }

    for cuts in divergent_cuts_by_boot.values_mut() {
        cuts.sort_unstable();
        cuts.dedup();
    }
    for idx_cuts in divergent_cut_state_indices_by_boot.values_mut() {
        idx_cuts.sort_unstable();
        idx_cuts.dedup_by_key(|(s, _)| *s);
    }

    ReplicaTruncationInfo {
        divergent_cuts_by_boot,
        divergent_cut_state_indices_by_boot,
        full_sync_min_swap_t_us,
        forward_full_sync_indices,
    }
}

fn write_may_be_lost_by_primary_crash(
    ctx: &CheckContext<'_>,
    w: &ReplKeyWrite,
    before_us: u64,
) -> bool {
    if w.is_locally_durable {
        return false;
    }
    ctx.nodes.get(&w.node_id).is_some_and(|tl| {
        tl.boots
            .iter()
            .any(|b| b.boot_id > w.eu_id.boot_id && b.t_us <= before_us)
    })
}

fn read_may_be_lost_by_primary_crash(
    ctx: &CheckContext<'_>,
    r1: &ReplKeyReadOp,
    db: DbId,
    key: &[u8],
    before_us: u64,
) -> bool {
    let Some(tl) = ctx.nodes.get(&r1.node_id) else {
        return false;
    };
    let reboot_t = tl
        .boots
        .iter()
        .find(|b| b.boot_id > r1.boot_id && b.t_us <= before_us)
        .map(|b| b.t_us);
    let Some(reboot_t) = reboot_t else {
        return false;
    };
    // Only exempt if `r1.node_id` had at least one non-locally-durable EU touching `(db, key)`
    // (or DB-wide) in `r1.boot_id` prior to reboot.
    tl.units.iter().any(|eu| {
        eu.id.boot_id == r1.boot_id
            && eu.t_us <= reboot_t
            && !is_eu_locally_durable(eu, reboot_t)
            && (eu.touched_all_dbs
                || eu.touched_all_in_db.contains(&db)
                || eu
                    .touched_keys
                    .iter()
                    .any(|(d, k)| *d == db && k.as_slice() == key))
    })
}

/// Returns `true` iff a promoted reading primary `r.node_id` crashed and rebooted strictly after
/// `ref_us` (by `r.complete_us`, into a boot `<= r.boot_id`) while holding non-locally-durable
/// state for `(db, key)` (either an unpersisted EU touching `(db, key)` or an unpersisted
/// non-empty `FULLRESYNC`) prior to that reboot.
fn reading_primary_lost_key_on_crash(
    ctx: &CheckContext<'_>,
    r: &ReplKeyReadOp,
    ref_us: u64,
    db: DbId,
    key: &[u8],
) -> bool {
    let Some(r_tl) = ctx.nodes.get(&r.node_id) else {
        return false;
    };
    for b in &r_tl.boots {
        if b.boot_id <= 1 || b.boot_id > r.boot_id || b.t_us <= ref_us || b.t_us > r.complete_us {
            continue;
        }
        let had_undurable_eu = r_tl.units.iter().any(|eu| {
            eu.id.boot_id < b.boot_id
                && eu.t_us <= b.t_us
                && !is_eu_locally_durable(eu, b.t_us)
                && (eu.touched_all_dbs
                    || eu.touched_all_in_db.contains(&db)
                    || eu
                        .touched_keys
                        .iter()
                        .any(|(d, k)| *d == db && k.as_slice() == key))
        });
        let had_undurable_full_sync = r_tl.repl_syncs.iter().any(|rs| {
            rs.boot_id < b.boot_id
                && rs.full_sync
                && rs.primary_initial_offset > 0
                && rs.t_us <= b.t_us
                && rs.durable_us.is_none_or(|d| d > b.t_us)
        });
        if had_undurable_eu || had_undurable_full_sync {
            return true;
        }
    }
    false
}

fn collect_read_candidate_indices(
    ctx: &CheckContext<'_>,
    tl: &NodeTimeline,
    op: &ClientHistoryRecord,
    keys: &[Vec<u8>],
    lo_idx: usize,
    hi_idx: usize,
) -> Vec<usize> {
    if hi_idx - lo_idx <= 128 {
        return (lo_idx..=hi_idx).collect();
    }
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
            || eu.touched_all_in_db.contains(&op.db)
            || eu
                .touched_keys
                .iter()
                .any(|(d, k)| *d == op.db && key_set.contains(k.as_slice()));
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
    idx_set.into_iter().collect()
}

fn push_unique_opt_val(allowed: &mut Vec<Option<KvValue>>, val: Option<KvValue>) {
    if !allowed.iter().any(|a| kv_opt_values_match(a, &val)) {
        allowed.push(val);
    }
}

#[allow(clippy::too_many_arguments)]
fn build_allowed_values_for_ref(
    ctx: &CheckContext<'_>,
    db: DbId,
    key: &[u8],
    ref_entries: &[(Option<KvValue>, Option<i64>)],
    ref_node_id: &str,
    ref_invoke_us: u64,
    ref_t_us: u64,
    read: &ReplKeyReadOp,
    writes: &[ReplKeyWrite],
    skip_eu_id: Option<&ExecutionUnitId>,
    db_flushes: &[u64],
    global_flushes: &[u64],
    internal_mutations: &[InternalMutation],
    swapdb_eus: &[(&str, &ExecutionUnit)],
) -> Vec<Option<KvValue>> {
    let mut allowed: Vec<Option<KvValue>> = Vec::new();
    let max_wall_hi = read.wall_hi.max(
        ctx.clock
            .wall_clock_range_ms(ref_node_id, ref_invoke_us, read.complete_us)
            .1,
    );
    let wall_limit = max_wall_hi.saturating_add(1);
    let mut maybe_expired = false;
    for (val, exp) in ref_entries {
        push_unique_opt_val(&mut allowed, val.clone());
        if exp.is_some_and(|e| e <= wall_limit) || is_all_fields_expired_hash(val, wall_limit) {
            maybe_expired = true;
        }
    }
    let maybe_flushed = any_time_in_range(db_flushes, ref_invoke_us, read.complete_us)
        || any_time_in_range(global_flushes, ref_invoke_us, read.complete_us);
    if maybe_expired || maybe_flushed {
        push_unique_opt_val(&mut allowed, None);
    }
    let start = internal_mutations.partition_point(|(t, _)| *t < ref_t_us);
    for (t_us, val_after) in &internal_mutations[start..] {
        if *t_us > read.complete_us {
            break;
        }
        push_unique_opt_val(&mut allowed, val_after.clone());
    }

    for &(s_nid, s_eu) in swapdb_eus {
        if s_eu.t_us >= ref_invoke_us && s_eu.t_us <= read.complete_us {
            let entry = ctx
                .nodes
                .get(s_nid)
                .and_then(|tl| tl.state_after(&s_eu.id))
                .and_then(|st| st.get(db, key));
            let val = entry.map(|e| e.value.clone());
            push_unique_opt_val(&mut allowed, val.clone());
            if entry
                .and_then(|e| e.expire_at_ms)
                .is_some_and(|e| e <= wall_limit)
                || is_all_fields_expired_hash(&val, wall_limit)
            {
                push_unique_opt_val(&mut allowed, None);
            }
        }
    }

    for u2 in writes {
        if skip_eu_id.is_some_and(|id| id == &u2.eu_id) {
            continue;
        }
        let can_linearize_with_or_after = u2.invoke_us <= read.complete_us
            && u2.eu_t_us <= read.complete_us
            && (u2.eu_t_us >= ref_invoke_us || u2.op_end_us >= ref_invoke_us);
        if can_linearize_with_or_after {
            push_unique_opt_val(&mut allowed, u2.val_after.clone());
            if u2.expire_at_ms.is_some_and(|e| e <= wall_limit)
                || is_all_fields_expired_hash(&u2.val_after, wall_limit)
            {
                push_unique_opt_val(&mut allowed, None);
            }
        }
    }

    allowed
}

/// Computes the exact set of allowed values on the *same* replica timeline `r_tl` when moving
/// forward from completed read `r1` to later read `r2` within the same `(boot_id, non-divergent epoch)`.
fn build_replica_local_allowed_values(
    r_tl: &NodeTimeline,
    trunc: Option<&ReplicaTruncationInfo>,
    db: DbId,
    key: &[u8],
    r1: &ReplKeyReadOp,
    r1_min_match_idx: usize,
    r2: &ReplKeyReadOp,
) -> Vec<Option<KvValue>> {
    let mut allowed: Vec<Option<KvValue>> = Vec::new();
    let wall_limit = r2.wall_hi.saturating_add(1);
    let mut maybe_expired = false;
    for (val, exp) in &r1.feasible_entries {
        push_unique_opt_val(&mut allowed, val.clone());
        if exp.is_some_and(|e| e <= wall_limit) || is_all_fields_expired_hash(val, wall_limit) {
            maybe_expired = true;
        }
    }
    if maybe_expired {
        push_unique_opt_val(&mut allowed, None);
    }

    // Any EU applied on this replica strictly after `r1_min_match_idx` and up to `r2.max_match_idx`
    // (including lagging `cause=repl` writes, internal `DEL`, `FLUSH*`, and `SWAPDB`) produces a
    // valid forward transition on `r_tl`.
    if r2.max_match_idx > r1_min_match_idx {
        for eu in &r_tl.units {
            if eu.timeline_idx <= r1_min_match_idx || eu.timeline_idx > r2.max_match_idx {
                continue;
            }
            let touches = eu.touched_all_dbs
                || eu.touched_all_in_db.contains(&db)
                || eu
                    .touched_keys
                    .iter()
                    .any(|(d, k)| *d == db && k.as_slice() == key);
            if touches {
                let entry = r_tl
                    .states
                    .get(eu.timeline_idx)
                    .and_then(|st| st.get(db, key));
                let val = entry.map(|e| e.value.clone());
                push_unique_opt_val(&mut allowed, val.clone());
                if entry
                    .and_then(|e| e.expire_at_ms)
                    .is_some_and(|e| e <= wall_limit)
                    || is_all_fields_expired_hash(&val, wall_limit)
                {
                    push_unique_opt_val(&mut allowed, None);
                }
            }
        }
        // Forward (non-regressing) FULLRESYNC state resets in `(r1_min_match_idx, r2.max_match_idx]`
        // are also valid forward transitions.
        if let Some(t) = trunc {
            for &fs_idx in &t.forward_full_sync_indices {
                if fs_idx > r1_min_match_idx && fs_idx <= r2.max_match_idx {
                    let entry = r_tl.states.get(fs_idx).and_then(|st| st.get(db, key));
                    let val = entry.map(|e| e.value.clone());
                    push_unique_opt_val(&mut allowed, val.clone());
                    if entry
                        .and_then(|e| e.expire_at_ms)
                        .is_some_and(|e| e <= wall_limit)
                        || is_all_fields_expired_hash(&val, wall_limit)
                    {
                        push_unique_opt_val(&mut allowed, None);
                    }
                }
            }
        }
    }

    allowed
}

#[allow(clippy::too_many_arguments)]
fn record_finding<K: Ord>(
    map: &mut BTreeMap<K, StaleReplReadWitness>,
    map_key: K,
    kind: &'static str,
    db: DbId,
    key: &[u8],
    read: &ReplKeyReadOp,
    ref_op_id: u64,
    ref_eu_id: Option<ExecutionUnitId>,
    ref_complete_us: u64,
    ref_expected_type: Option<&'static str>,
    wait_op_id: Option<u64>,
) {
    let _ = read.role;
    map.entry(map_key)
        .and_modify(|e| {
            e.stale_count += 1;
            e.keys_affected.insert((db, key.to_vec()));
        })
        .or_insert_with(|| {
            let mut keys_affected = BTreeSet::new();
            keys_affected.insert((db, key.to_vec()));
            StaleReplReadWitness {
                kind,
                first_db: db,
                first_key: key.to_vec(),
                first_read_op_id: read.op_id,
                first_read_invoke_us: read.invoke_us,
                first_read_complete_us: read.complete_us,
                first_observed_type: read
                    .feasible_entries
                    .first()
                    .and_then(|(v, _)| v.as_ref().map(KvValue::type_name)),
                ref_op_id,
                ref_eu_id,
                ref_complete_us,
                ref_expected_type,
                wait_op_id,
                stale_count: 1,
                keys_affected,
            }
        });
}
