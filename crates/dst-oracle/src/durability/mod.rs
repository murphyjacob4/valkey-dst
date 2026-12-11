// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Durability-horizon reconstructor and per-node execution timeline.
//!
//! Replays `simdisk_history.jsonl` strictly on `SimDiskPhase::Complete && errno == 0`,
//! groups `node_trace.jsonl` into atomic [`ExecutionUnit`]s, resolves snapshot origins
//! (`SnapshotFork`, `RdbSave`, `ForklessComplete`, and empty-boot `base.rdb`), reconstructs
//! exact durable state across `crash_<k>` and `final` snapshots, and computes per-EU
//! crash-safe durability timestamps (`durable_us`).

mod disk_replay;
mod snapshot_reconstruct;
mod timeline;
mod trace_parse;

#[cfg(test)]
mod tests;

use crate::clock::ClockModel;
use crate::kv_model::{CustomCommandModel, DbId, ExecutionUnitId, KvState, DEFAULT_DBNUM};
use crate::loader::LoadedRun;
use disk_replay::{
    find_crashed_unlogged_replica_sync_rdbs, normalize_rel_path, replay_simdisk_for_node,
    DiskReplayState,
};
use dst_schema::{
    AofAnchor, BootMode, ByteStr, CrashPolicy, MutateCause, NodeRole, ReplAnchor, ServerNodeSpec,
    SimDiskEventRecord, SimDiskOp, TraceAofState,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use timeline::build_node_timeline;
use trace_parse::{
    collect_dynamic_config_changes, extract_node_config, parse_node_trace, ParsedNodeTrace,
};

/// Persistence integrity violation detected during disk-replay or snapshot reconstruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PersistenceIssue {
    pub node_id: String,
    pub snap_id: Option<String>,
    pub code: &'static str,
    pub message: String,
    pub evidence: serde_json::Value,
}

/// Individual propagated mutation record inside an atomic [`ExecutionUnit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutateSubOp {
    pub seq: u64,
    pub tx_index: u32,
    pub cause: MutateCause,
    pub db: DbId,
    pub argv: Vec<ByteStr>,
    pub aof: Option<AofAnchor>,
    pub repl: Option<ReplAnchor>,
}

/// Atomic state-transition unit (single command or `MULTI..EXEC` transaction) on a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionUnit {
    pub id: ExecutionUnitId,
    /// 1-based index into [`NodeTimeline::states`]: `states[timeline_idx - 1]` is the state
    /// immediately before this EU, and `states[timeline_idx]` is the state immediately after.
    pub timeline_idx: usize,
    pub first_seq: u64,
    pub last_seq: u64,
    pub t_us: u64,
    pub wall_ms: i64,
    pub cause: MutateCause,
    pub conn_id: Option<String>,
    pub wire_seq: Option<u64>,
    pub aof: Option<AofAnchor>,
    pub repl: Option<ReplAnchor>,
    pub aof_inode: Option<u64>,
    pub records: Vec<MutateSubOp>,
    pub touched_keys: Vec<(DbId, Vec<u8>)>,
    pub touched_all_in_db: Vec<DbId>,
    pub touched_all_dbs: bool,
    pub durable_us: Option<u64>,
    pub appendonly_on: bool,
    pub appendfsync_mode: String,
}

/// Returns `true` when `eu` was appended to Valkey's temporary incremental AOF
/// (`temp-appendonly.aof.incr`) while `CONFIG SET appendonly yes` is asynchronously
/// performing its initial background rewrite (`AOF_WAIT_REWRITE`, `src/aof.c:794-797`).
/// Such writes only become crash-durable once the rewrite commits `appendonly.aof.manifest`.
pub fn is_aof_wait_rewrite_eu(eu: &ExecutionUnit) -> bool {
    eu.aof
        .as_ref()
        .is_some_and(|a| normalize_rel_path(&a.file).ends_with("temp-appendonly.aof.incr"))
}

/// Returns `true` iff every sub-op in `eu` is a read-only `PFCOUNT` cache-warming propagation
/// (`src/hyperloglog.c:1805`), which updates only the 8-byte cached cardinality header without
/// modifying any HLL registers.
pub fn is_readonly_pfcount_eu(eu: &ExecutionUnit) -> bool {
    !eu.records.is_empty()
        && eu.records.iter().all(|r| {
            r.argv
                .first()
                .is_some_and(|a| a.as_bytes().eq_ignore_ascii_case(b"PFCOUNT"))
        })
}

/// Returns `true` iff every sub-op in `eu` is a Pub/Sub propagation (`PUBLISH` or `SPUBLISH`),
/// which propagates strictly with `PROPAGATE_REPL` and never writes to AOF (`src/pubsub.c:680,774`).
pub fn is_pubsub_only_eu(eu: &ExecutionUnit) -> bool {
    !eu.records.is_empty()
        && eu.records.iter().all(|r| {
            r.argv.first().is_some_and(|a| {
                a.as_bytes().eq_ignore_ascii_case(b"PUBLISH")
                    || a.as_bytes().eq_ignore_ascii_case(b"SPUBLISH")
            })
        })
}

/// Lifecycle boot incarnation metadata and reconstructed starting `KvState`.
#[derive(Debug, Clone)]
pub struct BootRecord {
    pub boot_id: u32,
    pub t_us: u64,
    pub wall_ms: i64,
    pub mode: BootMode,
    pub run_id: String,
    pub role: NodeRole,
    pub aof_state: TraceAofState,
    pub replid: String,
    pub repl_offset: i64,
    pub replid2: String,
    pub second_replid_offset: i64,
    pub aof_base_file: Option<String>,
    pub aof_incr_files: Vec<String>,
    pub crash_before: Option<u32>,
    pub end_t_us: Option<u64>,
    pub start_state: KvState,
}

/// Recorded `RoleChange` lifecycle event on a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleChangeRecord {
    pub boot_id: u32,
    pub seq: u64,
    pub t_us: u64,
    pub wall_ms: i64,
    pub role: NodeRole,
    pub replid: String,
    pub repl_offset: i64,
    pub replid2: String,
    pub second_replid_offset: i64,
    pub primary_host: Option<String>,
    pub primary_port: Option<u16>,
}

/// Recorded `ReplSync` lifecycle event on a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplSyncRecord {
    pub boot_id: u32,
    pub seq: u64,
    pub t_us: u64,
    pub wall_ms: i64,
    pub primary_replid: String,
    pub primary_initial_offset: i64,
    pub full_sync: bool,
    /// Earliest simulated microsecond at which a `full_sync == true` snapshot became crash-safe
    /// on disk (`restartAOFWithSyncRdb` manifest dir-fsync, post-sync `BGREWRITEAOF` base commit,
    /// or `dump.rdb` dir-fsync). `None` for partial resyncs (`+CONTINUE`) or unpersisted full syncs.
    pub durable_us: Option<u64>,
}

/// Recorded `eventloop_state` lifecycle sample from `node_trace.jsonl`
/// (`DST_TRACE_EVENTLOOP_STATE`, emitted at boot and periodically in `serverCron`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLoopStateSample {
    pub boot_id: u32,
    pub seq: u64,
    pub t_us: u64,
    pub wall_ms: i64,
    pub ae_registered_fds: u32,
    pub ae_high_priority_fds: u32,
    pub ae_maxfd: i32,
    pub ae_poll_wakeups: u64,
    pub clients_count: u32,
    pub clients_to_close: u32,
    pub clients_pending_read: u32,
    pub clients_pending_write: u32,
    pub blocked_clients: u32,
    pub tls_pending_list_len: u32,
}

/// Reconstructed durable state at a crash (`crash_<k>`) or end-of-run (`final`) snapshot.
#[derive(Debug, Clone)]
pub struct DurableSnapshot {
    pub node_id: String,
    pub snap_id: String,
    pub crash_id: Option<u32>,
    pub crash_policy: Option<CrashPolicy>,
    pub t_us: u64,
    pub snap_dir: Option<PathBuf>,
    pub appendonly: bool,
    pub aof_dirname: String,
    pub rdb_filename: String,
    pub dbnum: u32,
    pub predicted_state: KvState,
    pub surviving_eus: BTreeSet<ExecutionUnitId>,
    /// `(boot_id, repl_sync.seq)` of every `ReplSync { full_sync: true }` whose snapshot cut
    /// survived inside this durable snapshot (directly or inherited across subsequent snapshots/reboots).
    pub covered_full_syncs: BTreeSet<(u32, u64)>,
    pub durable_files: BTreeMap<String, (u64, u64)>,
    pub has_manifest_error: bool,
    pub allow_torn_final_incr: bool,
}

/// Complete reconstructed execution, state, and durability timeline for one node.
#[derive(Debug, Clone)]
pub struct NodeTimeline {
    pub node_id: String,
    pub dbnum: u32,
    pub appendonly: bool,
    pub aof_dirname: String,
    pub rdb_filename: String,
    pub maxmemory: u64,
    pub boots: Vec<BootRecord>,
    pub role_changes: Vec<RoleChangeRecord>,
    pub repl_syncs: Vec<ReplSyncRecord>,
    pub eventloop_states: Vec<EventLoopStateSample>,
    pub units: Vec<ExecutionUnit>,
    pub eu_by_id: BTreeMap<ExecutionUnitId, usize>,
    pub states: Vec<KvState>,
    pub boot_start_state_idx: BTreeMap<u32, usize>,
    /// Maps `(boot_id, repl_sync.seq)` -> state index in `states` for `ReplSync { full_sync: true }` resets.
    pub full_sync_state_indices: BTreeMap<(u32, u64), usize>,
    pub snapshots: Vec<DurableSnapshot>,
    pub disk_errors: Vec<(u32, u64, SimDiskOp, i32)>,
}

impl NodeTimeline {
    /// Looks up an [`ExecutionUnit`] by its stable [`ExecutionUnitId`].
    pub fn unit(&self, eu_id: &ExecutionUnitId) -> Option<&ExecutionUnit> {
        self.eu_by_id
            .get(eu_id)
            .and_then(|&idx| self.units.get(idx))
    }

    /// Returns the reconstructed [`KvState`] immediately after `eu_id`.
    pub fn state_after(&self, eu_id: &ExecutionUnitId) -> Option<&KvState> {
        let eu = self.unit(eu_id)?;
        self.states.get(eu.timeline_idx)
    }

    /// Returns the reconstructed [`KvState`] immediately before `eu_id`.
    pub fn state_before(&self, eu_id: &ExecutionUnitId) -> Option<&KvState> {
        let eu = self.unit(eu_id)?;
        self.states.get(eu.timeline_idx.checked_sub(1)?)
    }

    /// Returns the [`DurableSnapshot`] for `crash_id`, if reconstructed.
    pub fn crash_snapshot(&self, crash_id: u32) -> Option<&DurableSnapshot> {
        self.snapshots.iter().find(|s| s.crash_id == Some(crash_id))
    }
}

/// Output of [`reconstruct_nodes`]: per-node timelines plus all persistence integrity issues.
#[derive(Debug, Clone, Default)]
pub struct DurabilityResult {
    pub nodes: BTreeMap<String, NodeTimeline>,
    pub integrity_issues: Vec<PersistenceIssue>,
}

#[derive(Debug, Clone)]
struct NodeConfig {
    dbnum: u32,
    appendonly: bool,
    appendonly_explicit: bool,
    aof_dirname: String,
    aof_filename: String,
    rdb_filename: String,
    maxmemory: u64,
    initial_appendfsync: String,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            dbnum: DEFAULT_DBNUM,
            appendonly: false,
            appendonly_explicit: false,
            aof_dirname: "appendonlydir".to_owned(),
            aof_filename: "appendonly.aof".to_owned(),
            rdb_filename: "dump.rdb".to_owned(),
            maxmemory: 0,
            initial_appendfsync: "everysec".to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
struct CrashedReplicaSyncRdb {
    boot_id: u32,
    inode: u64,
    next_boot_replid: String,
    next_boot_repl_offset: i64,
    rename_t_us: u64,
}

#[derive(Debug, Clone)]
struct SnapshotOrigin {
    boot_id: u32,
    cut_seq: u64,
    size_at_close: Option<u64>,
    /// Optional resolved primary state for a disk-backed replica `FULLRESYNC` RDB
    /// (`temp-<unixtime>.<pid>.rdb -> dump.rdb`) that became durable before SIGKILL preempted
    /// `DST_TRACE_REPL_SYNC(full_sync=true)` inside `rdbLoad()`.
    override_state: Option<KvState>,
    /// Wall-clock `(prev_trace_wall_ms, fork_wall_ms)` window bracketing `commandTimeSnapshot()`
    /// for primary `ForkPurpose::Aof` rewrites (`src/aof.c:2929`, Valkey #5809). `BGREWRITEAOF`
    /// freezes `server.cmd_time_snapshot` at command entry before `persistAofManifest()` I/O and
    /// `valkeyFork()`, so primary pure-RESP `.base.aof` rewrites omit volatile hash fields with
    /// `expiry <= commandTimeSnapshot()` where `lo <= commandTimeSnapshot() <= hi`. Replicas
    /// preserve expired volatile hash fields during RESP AOF rewrites (`!iAmPrimary()`), so this
    /// window is `None` for replica cuts.
    aof_rewrite_wall_window: Option<(i64, i64)>,
}

#[derive(Debug, Clone)]
struct RawLifecycleSnapshot {
    t_us: u64,
    cut_seq: u64,
    candidate_paths: Vec<String>,
    before_t_us: bool,
    aof_rewrite_wall_window: Option<(i64, i64)>,
}

struct PreparedNode {
    cfg: NodeConfig,
    fsync_changes: Vec<(u64, u64, String)>,
    aof_changes: Vec<(u64, u64, bool)>,
    raw_boots: Vec<RawBoot>,
    role_changes: Vec<RoleChangeRecord>,
    repl_syncs: Vec<ReplSyncRecord>,
    eventloop_states: Vec<EventLoopStateSample>,
    disk: DiskReplayState,
}

#[derive(Debug, Clone)]
struct RawEu {
    eu_idx: usize,
    first_seq: u64,
    last_seq: u64,
    t_us: u64,
    wall_ms: i64,
    cause: MutateCause,
    conn_id: Option<String>,
    wire_seq: Option<u64>,
    aof: Option<AofAnchor>,
    repl: Option<ReplAnchor>,
    records: Vec<MutateSubOp>,
}

#[derive(Debug, Clone)]
struct RawBoot {
    boot_id: u32,
    t_us: u64,
    wall_ms: i64,
    mode: BootMode,
    run_id: String,
    role: NodeRole,
    aof_state: TraceAofState,
    replid: String,
    repl_offset: i64,
    replid2: String,
    second_replid_offset: i64,
    aof_base_file: Option<String>,
    aof_incr_files: Vec<String>,
    eus: Vec<RawEu>,
    snapshots: Vec<RawLifecycleSnapshot>,
}

/// Reconstructs per-node durability timelines, predicted crash/final states, and per-EU
/// crash-safe durability timestamps across every node in `run`.
pub fn reconstruct_nodes(
    run: &LoadedRun,
    _clock: &ClockModel,
    custom_models: &[&dyn CustomCommandModel],
) -> DurabilityResult {
    let mut result = DurabilityResult::default();

    let mut node_specs: BTreeMap<String, &ServerNodeSpec> = BTreeMap::new();
    let mut node_ids: BTreeSet<String> = BTreeSet::new();
    for spec in &run.schedule.topology.nodes {
        node_specs.insert(spec.node_id.clone(), spec);
        node_ids.insert(spec.node_id.clone());
    }
    for nid in run.node_traces.keys() {
        node_ids.insert(nid.clone());
    }
    for ev in &run.simdisk_events {
        node_ids.insert(ev.node_id.clone());
    }
    for (nid, _) in run.snapshots.keys() {
        node_ids.insert(nid.clone());
    }

    let mut simdisk_by_node: BTreeMap<String, Vec<&SimDiskEventRecord>> = BTreeMap::new();
    for ev in &run.simdisk_events {
        simdisk_by_node
            .entry(ev.node_id.clone())
            .or_default()
            .push(ev);
    }
    for evs in simdisk_by_node.values_mut() {
        evs.sort_by_key(|ev| ev.seq);
    }

    let mut prepared: BTreeMap<String, PreparedNode> = BTreeMap::new();
    let mut disk_issues: Vec<PersistenceIssue> = Vec::new();
    let mut node_timeline_issues: BTreeMap<String, Vec<PersistenceIssue>> = BTreeMap::new();

    for node_id in node_ids {
        let mut cfg = extract_node_config(node_specs.get(&node_id).copied());
        let (fsync_changes, aof_changes, dyn_maxmemory) =
            collect_dynamic_config_changes(run, &node_id);
        if dyn_maxmemory > cfg.maxmemory {
            cfg.maxmemory = dyn_maxmemory;
        }

        let trace_recs = run
            .node_traces
            .get(&node_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let ParsedNodeTrace {
            boots: raw_boots,
            role_changes,
            repl_syncs,
            eventloop_states,
        } = parse_node_trace(trace_recs, &cfg);

        if !cfg.appendonly_explicit
            && raw_boots.iter().any(|b| {
                b.aof_state != TraceAofState::Off
                    || b.aof_base_file.is_some()
                    || !b.aof_incr_files.is_empty()
            })
        {
            cfg.appendonly = true;
        }

        let disk_evs = simdisk_by_node
            .get(&node_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let disk = replay_simdisk_for_node(&node_id, &cfg, disk_evs, &mut disk_issues);

        let mut tl_issues = Vec::new();
        let empty_syncs = BTreeMap::new();
        let empty_crashed_rdbs = BTreeMap::new();
        let timeline = build_node_timeline(
            run,
            &node_id,
            &cfg,
            &fsync_changes,
            &aof_changes,
            &raw_boots,
            &role_changes,
            &repl_syncs,
            &eventloop_states,
            &empty_syncs,
            &empty_crashed_rdbs,
            &disk,
            custom_models,
            &mut tl_issues,
        );

        result.nodes.insert(node_id.clone(), timeline);
        node_timeline_issues.insert(node_id.clone(), tl_issues);
        prepared.insert(
            node_id,
            PreparedNode {
                cfg,
                fsync_changes,
                aof_changes,
                raw_boots,
                role_changes,
                repl_syncs,
                eventloop_states,
                disk,
            },
        );
    }

    // Multi-node convergence pass: seed replica `ReplSync { full_sync: true }` states (and any
    // disk-backed replica FULLRESYNC RDBs renamed before a mid-`rdbLoad` SIGKILL preempted
    // `DST_TRACE_REPL_SYNC`) from the originating primary's reconstructed `KvState` at
    // `(primary_replid, primary_initial_offset)`.
    let crashed_syncs_by_node: BTreeMap<String, Vec<CrashedReplicaSyncRdb>> = prepared
        .iter()
        .map(|(nid, p)| {
            (
                nid.clone(),
                find_crashed_unlogged_replica_sync_rdbs(
                    &p.cfg,
                    &p.raw_boots,
                    &p.repl_syncs,
                    &p.disk,
                ),
            )
        })
        .collect();
    let any_full_sync = prepared
        .values()
        .any(|p| p.repl_syncs.iter().any(|rs| rs.full_sync))
        || crashed_syncs_by_node.values().any(|v| !v.is_empty());
    if any_full_sync && prepared.len() >= 2 {
        #[allow(clippy::type_complexity)]
        let mut resolved_by_node: BTreeMap<
            String,
            (BTreeMap<(u32, u64), KvState>, BTreeMap<(u32, u64), KvState>),
        > = BTreeMap::new();
        let max_rounds = prepared.len().max(2);
        for _ in 0..max_rounds {
            let mut changed_any = false;
            let node_keys: Vec<String> = prepared.keys().cloned().collect();
            for node_id in node_keys {
                let p = &prepared[&node_id];
                let crashed_syncs = &crashed_syncs_by_node[&node_id];
                if !p.repl_syncs.iter().any(|rs| rs.full_sync) && crashed_syncs.is_empty() {
                    continue;
                }
                let mut next_resolved: BTreeMap<(u32, u64), KvState> = BTreeMap::new();
                for rs in &p.repl_syncs {
                    if !rs.full_sync || rs.primary_replid.is_empty() {
                        continue;
                    }
                    if let Some(st) = resolve_full_sync_state(
                        &result.nodes,
                        &prepared,
                        &node_id,
                        &rs.primary_replid,
                        rs.primary_initial_offset,
                        rs.t_us,
                        true,
                    ) {
                        next_resolved.insert((rs.boot_id, rs.seq), st);
                    }
                }
                let mut next_crashed_rdbs: BTreeMap<(u32, u64), KvState> = BTreeMap::new();
                for cs in crashed_syncs {
                    if let Some(st) = resolve_full_sync_state(
                        &result.nodes,
                        &prepared,
                        &node_id,
                        &cs.next_boot_replid,
                        cs.next_boot_repl_offset,
                        cs.rename_t_us,
                        false,
                    ) {
                        next_crashed_rdbs.insert((cs.boot_id, cs.inode), st);
                    }
                }
                let next_pair = (next_resolved, next_crashed_rdbs);
                let prev = resolved_by_node.get(&node_id);
                if (!next_pair.0.is_empty() || !next_pair.1.is_empty()) && prev != Some(&next_pair)
                {
                    let mut tl_issues = Vec::new();
                    let timeline = build_node_timeline(
                        run,
                        &node_id,
                        &p.cfg,
                        &p.fsync_changes,
                        &p.aof_changes,
                        &p.raw_boots,
                        &p.role_changes,
                        &p.repl_syncs,
                        &p.eventloop_states,
                        &next_pair.0,
                        &next_pair.1,
                        &p.disk,
                        custom_models,
                        &mut tl_issues,
                    );
                    result.nodes.insert(node_id.clone(), timeline);
                    node_timeline_issues.insert(node_id.clone(), tl_issues);
                    resolved_by_node.insert(node_id, next_pair);
                    changed_any = true;
                }
            }
            if !changed_any {
                break;
            }
        }
    }

    result.integrity_issues.extend(disk_issues);
    for (_, issues) in node_timeline_issues {
        result.integrity_issues.extend(issues);
    }

    result
}

/// Resolves the originating primary's exact [`KvState`] at `(primary_replid, primary_initial_offset)`
/// for a replica `ReplSync { full_sync: true }` event at `sync_t_us`.
#[allow(clippy::too_many_arguments)]
fn resolve_full_sync_state<T>(
    nodes: &BTreeMap<String, NodeTimeline>,
    _prepared: &BTreeMap<String, T>,
    sync_node_id: &str,
    primary_replid: &str,
    primary_initial_offset: i64,
    sync_t_us: u64,
    allow_fallback_latest_primary: bool,
) -> Option<KvState> {
    // Pass A: Highest `r.end_off <= primary_initial_offset` across ALL peer nodes (preferring
    // non-Repl originating primary EUs on equal offset so a lagging lower-ID replica never shadows
    // the primary or a further-ahead peer), or pre-state of the first EU on `primary_replid`
    // (handles `syncCommand()` `changeReplicationId()` right before `FULLRESYNC` fork).
    let mut best_le: Option<(i64, u8, u64, &NodeTimeline, usize)> = None;
    let mut best_first_gt: Option<(u8, u64, &NodeTimeline, usize)> = None;
    for (nid, tl) in nodes {
        if nid == sync_node_id {
            continue;
        }
        let mut last_le: Option<(i64, u8, u64, usize)> = None;
        let mut first_gt: Option<(u8, u64, usize)> = None;
        for eu in &tl.units {
            let Some(ref r) = eu.repl else {
                continue;
            };
            if r.replid != primary_replid {
                continue;
            }
            let primary_prio = u8::from(eu.cause != MutateCause::Repl);
            if r.end_off <= primary_initial_offset {
                let cand = (r.end_off, primary_prio, eu.t_us, eu.timeline_idx);
                if last_le.is_none_or(|prev| (cand.0, cand.1, cand.2) >= (prev.0, prev.1, prev.2)) {
                    last_le = Some(cand);
                }
            } else if first_gt.is_none() {
                first_gt = Some((primary_prio, eu.t_us, eu.timeline_idx));
            }
        }
        if let Some((off, prio, t_us, s_idx)) = last_le {
            let replace = best_le
                .as_ref()
                .is_none_or(|prev| (off, prio, t_us) > (prev.0, prev.1, prev.2));
            if replace {
                best_le = Some((off, prio, t_us, tl, s_idx));
            }
        }
        if let Some((prio, t_us, s_idx)) = first_gt {
            let replace = best_first_gt.as_ref().is_none_or(|prev| {
                (prio, std::cmp::Reverse(t_us)) > (prev.0, std::cmp::Reverse(prev.1))
            });
            if replace {
                best_first_gt = Some((prio, t_us, tl, s_idx));
            }
        }
    }
    if let Some((_, _, _, tl, s_idx)) = best_le {
        return tl.states.get(s_idx).cloned();
    }
    if let Some((_, _, tl, s_idx)) = best_first_gt {
        if s_idx > 0 {
            return tl.states.get(s_idx - 1).cloned();
        }
    }

    // Pass B: `RoleChange` or `Boot` that introduced `primary_replid` with zero subsequent EUs
    // carrying `primary_replid`.
    for (nid, tl) in nodes {
        if nid == sync_node_id {
            continue;
        }
        for rc in &tl.role_changes {
            if rc.replid == primary_replid && rc.t_us <= sync_t_us {
                if let Some(st) = timeline_state_at_boot_seq(tl, rc.boot_id, rc.seq) {
                    return Some(st);
                }
            }
        }
        for b in &tl.boots {
            if b.replid == primary_replid && b.t_us <= sync_t_us {
                if let Some(&s_idx) = tl.boot_start_state_idx.get(&b.boot_id) {
                    return tl.states.get(s_idx).cloned();
                }
            }
        }
    }

    // Pass C: Primary ran `changeReplicationId()` on a boot that received zero subsequent writes;
    // match the latest primary boot state at `<= sync_t_us`. Only permitted when corroborated by a
    // logged `ReplSync(full_sync=true)` event (never for an unlogged mid-`rdbLoad` crash).
    if !allow_fallback_latest_primary {
        return None;
    }
    let mut best_primary: Option<(u64, KvState)> = None;
    for (nid, tl) in nodes {
        if nid == sync_node_id {
            continue;
        }
        for b in &tl.boots {
            if b.role != NodeRole::Primary || b.t_us > sync_t_us {
                continue;
            }
            let last_s_idx = tl
                .units
                .iter()
                .filter(|u| u.id.boot_id == b.boot_id && u.t_us <= sync_t_us)
                .map(|u| u.timeline_idx)
                .max()
                .or_else(|| tl.boot_start_state_idx.get(&b.boot_id).copied());
            if let Some(s_idx) = last_s_idx {
                if let Some(st) = tl.states.get(s_idx) {
                    if best_primary.as_ref().is_none_or(|(t, _)| b.t_us >= *t) {
                        best_primary = Some((b.t_us, st.clone()));
                    }
                }
            }
        }
    }
    best_primary.map(|(_, st)| st)
}

fn timeline_state_at_boot_seq(tl: &NodeTimeline, boot_id: u32, seq: u64) -> Option<KvState> {
    let mut best_seq = 0u64;
    let mut best_idx = *tl.boot_start_state_idx.get(&boot_id)?;
    for (&(bid, rs_seq), &s_idx) in &tl.full_sync_state_indices {
        if bid == boot_id && rs_seq <= seq && rs_seq >= best_seq {
            best_seq = rs_seq;
            best_idx = s_idx;
        }
    }
    for eu in &tl.units {
        if eu.id.boot_id == boot_id && eu.last_seq <= seq && eu.last_seq >= best_seq {
            best_seq = eu.last_seq;
            best_idx = eu.timeline_idx;
        }
    }
    tl.states.get(best_idx).cloned()
}
