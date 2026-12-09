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

use crate::clock::ClockModel;
use crate::kv_model::{
    apply_propagated_argv, extract_op_keys, key_hash_slot, parse_valkey_i64, CustomCommandModel,
    DbId, ExecutionUnitId, KeyAccess, KvState, KvValue, SlotId, DEFAULT_DBNUM,
};
use crate::loader::LoadedRun;
use crate::snapshot_verifier::{parse_aof_manifest, scan_aof_bytes};
use dst_schema::{
    AofAnchor, BootMode, ByteStr, ClientOutcome, CrashPolicy, DirectorEventKind, FaultAction,
    ForkPurpose, ForklessTarget, LifecycleEvent, MutateCause, NodeRole, NodeTracePayload,
    NodeTraceRecord, ReplAnchor, ServerNodeSpec, SimDiskEventRecord, SimDiskOp, SimDiskPhase,
    TraceAofState,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

const ROOT_INODE: u64 = 1;

type PathTimeline = BTreeMap<String, Vec<(u64, u32, Option<u64>)>>;
type InodePathLog = BTreeMap<u64, Vec<(u64, u32, String)>>;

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
    pub slot: i32,
    pub argv: Vec<ByteStr>,
    pub aof: Option<AofAnchor>,
    pub repl: Option<ReplAnchor>,
    pub migration_job: Option<String>,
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

/// Recorded `cluster_config` lifecycle event from `node_trace.jsonl` (`nodes.conf` save or boot load).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterConfigRecord {
    pub boot_id: u32,
    pub seq: u64,
    pub t_us: u64,
    pub wall_ms: i64,
    pub current_epoch: u64,
    pub config_epoch: u64,
    pub myself_id: String,
    pub role: NodeRole,
    pub primary_id: Option<String>,
    pub owned_slots: Vec<(u16, u16)>,
    pub importing_slots: Vec<(u16, String)>,
    pub exporting_slots: Vec<(u16, String)>,
    pub use_bio: bool,
    pub do_fsync: bool,
    /// Earliest simulated microsecond at which `nodes.conf` for this save became crash-durable
    /// on `simdisk` (file `fsync` + parent dir `fsync_dir`), if any.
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
    pub cluster_configs: Vec<ClusterConfigRecord>,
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
    dual_channel_replication: bool,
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
            dual_channel_replication: false,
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
struct ReplayInode {
    is_dir: bool,
    first_seen_t_us: u64,
    staged_size: u64,
    durable_size: u64,
    /// Genuine (non-synthetic) `(durable_size, t_us, crash_epoch)` fsync/fdatasync milestones.
    fsync_milestones: Vec<(u64, u64, u32)>,
    write_ranges: Vec<(u64, u64)>,
    had_write_error: bool,
    last_fsynced_size: Option<u64>,
}

#[derive(Debug, Clone)]
struct ReplayDir {
    staged_entries: BTreeMap<String, u64>,
    durable_entries: BTreeMap<String, u64>,
    entry_durable_since_us: BTreeMap<(String, u64), u64>,
}

#[derive(Debug, Clone)]
struct DirPubSnapshot {
    t_us: u64,
    crash_epoch: u32,
    root_durable_entries: BTreeMap<String, u64>,
    aof_dir_inode: Option<u64>,
    aof_dir_durable_entries: BTreeMap<String, u64>,
    manifest_fsync_t: Option<u64>,
}

#[derive(Debug, Clone)]
struct SimDiskCheckpoint {
    snap_id: String,
    crash_id: Option<u32>,
    crash_policy: Option<CrashPolicy>,
    t_us: u64,
    crash_epoch_before: u32,
    durable_dirs: BTreeMap<u64, BTreeMap<String, u64>>,
    durable_files: BTreeMap<String, (u64, u64)>,
    durable_file_sha256: BTreeMap<String, String>,
    inode_had_write_error: BTreeMap<u64, bool>,
    inode_fsynced_ever: BTreeSet<u64>,
}

#[derive(Debug, Clone)]
struct DiskReplayState {
    has_events: bool,
    inodes: BTreeMap<u64, ReplayInode>,
    /// Canonical relative path -> `[(t_us, crash_epoch, Option<staged_ino>)]`.
    path_timeline: PathTimeline,
    /// Every path an inode was created at or renamed to: `[(t_us, crash_epoch, path)]`.
    inode_paths: InodePathLog,
    pub_snapshots: Vec<DirPubSnapshot>,
    checkpoints: Vec<SimDiskCheckpoint>,
    raw_errors: Vec<(u64, SimDiskOp, i32)>,
}

#[derive(Debug, Clone)]
struct RawLifecycleSnapshot {
    seq: u64,
    t_us: u64,
    wall_ms: i64,
    cut_seq: u64,
    repl_offset: Option<i64>,
    candidate_paths: Vec<String>,
    before_t_us: bool,
    aof_rewrite_wall_window: Option<(i64, i64)>,
    is_replica_aof_fork: bool,
}

struct PreparedNode {
    cfg: NodeConfig,
    fsync_changes: Vec<(u64, u64, String)>,
    aof_changes: Vec<(u64, u64, bool)>,
    raw_boots: Vec<RawBoot>,
    role_changes: Vec<RoleChangeRecord>,
    repl_syncs: Vec<ReplSyncRecord>,
    cluster_configs: Vec<ClusterConfigRecord>,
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
            cluster_configs,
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
            &cluster_configs,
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
                cluster_configs,
                eventloop_states,
                disk,
            },
        );
    }

    // Under dual-channel replication (`dual-channel-replication-enabled yes`), a replica's RDB
    // channel can finish `rdbLoad` + `swapMainDbWithTempDb` + `replicaSetupAfterRdbLoad` (updating
    // `server.replid`/`server.primary_repl_offset` and forking `BGREWRITEAOF`) before the main
    // channel's `PSYNC` fails (e.g. `PSYNC_TRY_LATER` after primary client eviction or TCP reset),
    // aborting dual-channel sync without calling `establishPrimaryConnection()` /
    // `DST_TRACE_REPL_SYNC(true)`. Reconstruct those unlogged DB swaps from direct on-replica
    // evidence (`SnapshotFork { purpose: Aof }` and/or `INFO replication` `node_samples`) when
    // corroborated by an actual peer RDB sync at the same `(replid, repl_offset)`.
    if prepared.len() >= 2 {
        synthesize_unlogged_dual_channel_swaps(run, &result.nodes, &mut prepared);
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
                        &p.cluster_configs,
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

struct PeerRdbSyncEvent {
    node_id: String,
    t_us: u64,
    repl_offset: i64,
    replid: Option<String>,
}

fn is_valid_replid(s: &str) -> bool {
    !s.is_empty() && !s.bytes().all(|b| b == b'0')
}

fn collect_peer_rdb_sync_events(
    run: &LoadedRun,
    nodes: &BTreeMap<String, NodeTimeline>,
) -> Vec<PeerRdbSyncEvent> {
    let mut out = Vec::new();
    for (peer_id, recs) in &run.node_traces {
        let tl = nodes.get(peer_id);
        for rec in recs {
            let repl_offset = match &rec.payload {
                NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose: ForkPurpose::Rdb,
                    repl_offset,
                    ..
                }) => *repl_offset,
                NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
                    target: ForklessTarget::Socket,
                    repl_offset,
                    ok: true,
                    ..
                }) => *repl_offset,
                _ => continue,
            };
            if repl_offset < 0 {
                continue;
            }
            let replid = tl.and_then(|peer_tl| {
                // 1. Prefer the latest EU in the same boot at `end_off <= repl_offset`.
                let best_le = peer_tl
                    .units
                    .iter()
                    .filter(|eu| eu.id.boot_id == rec.boot_id)
                    .filter_map(|eu| {
                        let r = eu.repl.as_ref()?;
                        if !is_valid_replid(&r.replid) || r.end_off > repl_offset {
                            return None;
                        }
                        let before_cut = u8::from(eu.last_seq <= rec.seq);
                        Some((r.end_off, before_cut, eu.last_seq, r.replid.clone()))
                    })
                    .max_by_key(|(off, before_cut, seq, _)| (*off, *before_cut, *seq))
                    .map(|(_, _, _, rid)| rid);
                if best_le.is_some() {
                    return best_le;
                }
                // 2. Next, first EU in the same boot with `end_off > repl_offset` (handles
                //    `syncCommand()` `changeReplicationId()` right before the fork).
                let first_gt = peer_tl
                    .units
                    .iter()
                    .filter(|eu| eu.id.boot_id == rec.boot_id)
                    .filter_map(|eu| {
                        let r = eu.repl.as_ref()?;
                        if !is_valid_replid(&r.replid) || r.end_off <= repl_offset {
                            return None;
                        }
                        Some((eu.last_seq, r.replid.clone()))
                    })
                    .min_by_key(|(seq, _)| *seq)
                    .map(|(_, rid)| rid);
                if first_gt.is_some() {
                    return first_gt;
                }
                // 3. Fallback to latest RoleChange / ReplSync / Boot in the same boot.
                let mut best_meta: Option<(u64, String)> = None;
                for b in &peer_tl.boots {
                    if b.boot_id == rec.boot_id && is_valid_replid(&b.replid) {
                        best_meta = Some((1, b.replid.clone()));
                    }
                }
                for rc in &peer_tl.role_changes {
                    if rc.boot_id == rec.boot_id
                        && rc.seq <= rec.seq
                        && is_valid_replid(&rc.replid)
                        && best_meta.as_ref().is_none_or(|(s, _)| rc.seq >= *s)
                    {
                        best_meta = Some((rc.seq, rc.replid.clone()));
                    }
                }
                for rs in &peer_tl.repl_syncs {
                    if rs.boot_id == rec.boot_id
                        && rs.seq <= rec.seq
                        && is_valid_replid(&rs.primary_replid)
                        && best_meta.as_ref().is_none_or(|(s, _)| rs.seq >= *s)
                    {
                        best_meta = Some((rs.seq, rs.primary_replid.clone()));
                    }
                }
                best_meta.map(|(_, rid)| rid)
            });
            out.push(PeerRdbSyncEvent {
                node_id: peer_id.clone(),
                t_us: rec.t_us,
                repl_offset,
                replid,
            });
        }
    }
    out
}

/// Reconstructs unlogged dual-channel replica DB swaps (`replicaLoadPrimaryRDBFromSocket` +
/// `replicaSetupAfterRdbLoad`) where the main PSYNC channel subsequently failed before
/// `establishPrimaryConnection()` could emit `DST_TRACE_REPL_SYNC(true)`.
fn synthesize_unlogged_dual_channel_swaps(
    run: &LoadedRun,
    nodes: &BTreeMap<String, NodeTimeline>,
    prepared: &mut BTreeMap<String, PreparedNode>,
) {
    let peer_rdb_syncs = collect_peer_rdb_sync_events(run, nodes);
    if peer_rdb_syncs.is_empty() {
        return;
    }

    let node_keys: Vec<String> = prepared.keys().cloned().collect();
    for node_id in node_keys {
        if !prepared[&node_id].cfg.dual_channel_replication {
            continue;
        }
        let samples = run
            .node_samples
            .get(&node_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut added: Vec<ReplSyncRecord> = Vec::new();
        {
            let p = &prepared[&node_id];
            let mut used_rs_seqs_by_boot: BTreeMap<u32, BTreeSet<u64>> = BTreeMap::new();
            for rs in &p.repl_syncs {
                used_rs_seqs_by_boot
                    .entry(rs.boot_id)
                    .or_default()
                    .insert(rs.seq);
            }

            for (b_idx, rb) in p.raw_boots.iter().enumerate() {
                let boot_end = p.raw_boots.get(b_idx + 1).map_or(u64::MAX, |nb| nb.t_us);
                let used_rs_seqs = used_rs_seqs_by_boot.entry(rb.boot_id).or_default();

                let already_accounted = |replid: &str,
                                         off: i64,
                                         at_t_us: u64,
                                         added_so_far: &[ReplSyncRecord]|
                 -> bool {
                    if rb.replid == replid && rb.repl_offset == off {
                        return true;
                    }
                    if p.role_changes.iter().any(|rc| {
                        rc.boot_id == rb.boot_id
                            && rc.t_us <= at_t_us
                            && rc.replid == replid
                            && rc.repl_offset == off
                    }) {
                        return true;
                    }
                    if p.repl_syncs.iter().chain(added_so_far.iter()).any(|rs| {
                        rs.boot_id == rb.boot_id
                            && rs.primary_replid == replid
                            && rs.primary_initial_offset == off
                    }) {
                        return true;
                    }
                    rb.eus.iter().any(|eu| {
                        eu.t_us <= at_t_us
                            && eu
                                .repl
                                .as_ref()
                                .is_some_and(|r| r.replid == replid && r.end_off == off)
                    })
                };

                let has_peer_rdb_sync = |off: i64, at_t_us: u64| -> bool {
                    peer_rdb_syncs.iter().any(|ev| {
                        ev.node_id != node_id && ev.repl_offset == off && ev.t_us <= at_t_us
                    })
                };

                // Pass 1: Direct replica `SnapshotFork { purpose: Aof }` emitted inside
                // `replicaSetupAfterRdbLoad -> restartAOFAfterSYNC` carrying the swapped primary
                // offset without a matching logged `ReplSync`.
                for snap in &rb.snapshots {
                    if !snap.is_replica_aof_fork {
                        continue;
                    }
                    let Some(off) = snap.repl_offset.filter(|&o| o >= 0) else {
                        continue;
                    };
                    if used_rs_seqs.contains(&snap.seq) || !has_peer_rdb_sync(off, snap.t_us) {
                        continue;
                    }
                    // Skip if this fork belongs to an immediately following logged `ReplSync` at
                    // the same offset (normal non-aborted dual-channel sync).
                    let followed_by_matching_logged_rs = p
                        .repl_syncs
                        .iter()
                        .filter(|rs| {
                            rs.boot_id == rb.boot_id
                                && rs.full_sync
                                && rs.seq > snap.cut_seq
                                && rs.t_us >= snap.t_us
                        })
                        .min_by_key(|rs| rs.seq)
                        .is_some_and(|rs| {
                            let has_later_aof_fork = rb.snapshots.iter().any(|other| {
                                other.is_replica_aof_fork
                                    && other.cut_seq > snap.cut_seq
                                    && other.cut_seq < rs.seq
                            });
                            let has_intervening_eu = rb
                                .eus
                                .iter()
                                .any(|eu| eu.first_seq > snap.cut_seq && eu.first_seq < rs.seq);
                            let has_intervening_role = p.role_changes.iter().any(|rc| {
                                rc.boot_id == rb.boot_id && rc.seq > snap.cut_seq && rc.seq < rs.seq
                            });
                            let has_intervening_sync = p.repl_syncs.iter().any(|other| {
                                other.boot_id == rb.boot_id
                                    && other.seq > snap.cut_seq
                                    && other.seq < rs.seq
                            });
                            !has_later_aof_fork
                                && !has_intervening_eu
                                && !has_intervening_role
                                && !has_intervening_sync
                                && rs.primary_initial_offset == off
                        });
                    if followed_by_matching_logged_rs {
                        continue;
                    }

                    // Determine the replica's current offset right before `snap.cut_seq`.
                    let mut cur_seq = 1u64;
                    let mut cur_off = rb.repl_offset;
                    for rc in &p.role_changes {
                        if rc.boot_id == rb.boot_id && rc.seq <= snap.cut_seq && rc.seq >= cur_seq {
                            cur_seq = rc.seq;
                            cur_off = rc.repl_offset;
                        }
                    }
                    for rs in p.repl_syncs.iter().chain(added.iter()) {
                        if rs.boot_id == rb.boot_id && rs.seq <= snap.cut_seq && rs.seq >= cur_seq {
                            cur_seq = rs.seq;
                            cur_off = rs.primary_initial_offset;
                        }
                    }
                    for eu in &rb.eus {
                        if eu.last_seq <= snap.cut_seq && eu.last_seq >= cur_seq {
                            if let Some(ref r) = eu.repl {
                                cur_seq = eu.last_seq;
                                cur_off = r.end_off;
                            }
                        }
                    }

                    // Upper time bound before the next replication transition on this boot.
                    let next_event_t = p
                        .repl_syncs
                        .iter()
                        .filter(|rs| rs.boot_id == rb.boot_id && rs.t_us > snap.t_us)
                        .map(|rs| rs.t_us)
                        .chain(
                            p.role_changes
                                .iter()
                                .filter(|rc| rc.boot_id == rb.boot_id && rc.t_us > snap.t_us)
                                .map(|rc| rc.t_us),
                        )
                        .chain(
                            rb.eus
                                .iter()
                                .filter(|eu| eu.t_us > snap.t_us)
                                .map(|eu| eu.t_us),
                        )
                        .chain(
                            rb.snapshots
                                .iter()
                                .filter(|other| other.is_replica_aof_fork && other.t_us > snap.t_us)
                                .map(|other| other.t_us),
                        )
                        .min()
                        .unwrap_or(boot_end)
                        .min(boot_end);

                    // Prefer exact `master_replid` from an on-node `INFO replication` sample in
                    // `[snap.t_us, next_event_t)`, then fall back to the latest corroborating peer
                    // RDB sync when `off != cur_off` (so routine AOF rewrites at `cur_off` without
                    // a replid jump are never misclassified).
                    let sample_replid = samples
                        .iter()
                        .filter(|s| s.reachable && s.t_us >= snap.t_us && s.t_us < next_event_t)
                        .filter(|s| s.fields.get("role").map(String::as_str) == Some("slave"))
                        .filter(|s| {
                            s.fields.get("master_link_status").map(String::as_str) == Some("down")
                        })
                        .filter(|s| {
                            s.fields
                                .get("master_repl_offset")
                                .and_then(|v| v.parse::<i64>().ok())
                                == Some(off)
                        })
                        .find_map(|s| {
                            let rid = s.fields.get("master_replid")?;
                            if !is_valid_replid(rid)
                                || already_accounted(rid, off, snap.t_us, &added)
                            {
                                return None;
                            }
                            resolve_full_sync_state(
                                nodes, prepared, &node_id, rid, off, snap.t_us, false,
                            )
                            .map(|_| rid.clone())
                        });

                    let chosen_replid = sample_replid.or_else(|| {
                        if cur_off == off {
                            return None;
                        }
                        peer_rdb_syncs
                            .iter()
                            .filter(|ev| {
                                ev.node_id != node_id
                                    && ev.repl_offset == off
                                    && ev.t_us <= snap.t_us
                            })
                            .max_by_key(|ev| ev.t_us)
                            .and_then(|ev| {
                                let rid = ev.replid.as_deref()?;
                                if !is_valid_replid(rid)
                                    || already_accounted(rid, off, snap.t_us, &added)
                                {
                                    return None;
                                }
                                resolve_full_sync_state(
                                    nodes, prepared, &node_id, rid, off, snap.t_us, false,
                                )
                                .map(|_| rid.to_owned())
                            })
                    });

                    if let Some(primary_replid) = chosen_replid {
                        used_rs_seqs.insert(snap.seq);
                        added.push(ReplSyncRecord {
                            boot_id: rb.boot_id,
                            seq: snap.seq,
                            t_us: snap.t_us,
                            wall_ms: snap.wall_ms,
                            primary_replid,
                            primary_initial_offset: off,
                            full_sync: true,
                            durable_us: None,
                        });
                    }
                }

                // Pass 2: Direct on-replica `INFO replication` (`node_samples`) showing
                // `role=slave`, `master_link_status=down`, and an unlogged `(master_replid,
                // master_repl_offset)` (covers AOF-off replicas where no `SnapshotFork(Aof)` runs).
                for s in samples {
                    if !s.reachable || s.t_us < rb.t_us || s.t_us >= boot_end {
                        continue;
                    }
                    if s.fields.get("role").map(String::as_str) != Some("slave")
                        || s.fields.get("master_link_status").map(String::as_str) != Some("down")
                    {
                        continue;
                    }
                    let Some(rid) = s.fields.get("master_replid").filter(|r| is_valid_replid(r))
                    else {
                        continue;
                    };
                    let Some(off) = s
                        .fields
                        .get("master_repl_offset")
                        .and_then(|v| v.parse::<i64>().ok())
                        .filter(|&o| o >= 0)
                    else {
                        continue;
                    };
                    if already_accounted(rid, off, s.t_us, &added)
                        || !has_peer_rdb_sync(off, s.t_us)
                        || resolve_full_sync_state(
                            nodes, prepared, &node_id, rid, off, s.t_us, false,
                        )
                        .is_none()
                    {
                        continue;
                    }

                    let prev_seq = std::iter::once(1u64)
                        .chain(
                            p.role_changes
                                .iter()
                                .filter(|rc| rc.boot_id == rb.boot_id && rc.t_us <= s.t_us)
                                .map(|rc| rc.seq),
                        )
                        .chain(
                            p.repl_syncs
                                .iter()
                                .chain(added.iter())
                                .filter(|rs| rs.boot_id == rb.boot_id && rs.t_us <= s.t_us)
                                .map(|rs| rs.seq),
                        )
                        .chain(
                            rb.eus
                                .iter()
                                .filter(|eu| eu.t_us <= s.t_us)
                                .map(|eu| eu.last_seq),
                        )
                        .max()
                        .unwrap_or(1);
                    let next_seq = p
                        .role_changes
                        .iter()
                        .filter(|rc| rc.boot_id == rb.boot_id && rc.t_us > s.t_us)
                        .map(|rc| rc.seq)
                        .chain(
                            p.repl_syncs
                                .iter()
                                .chain(added.iter())
                                .filter(|rs| rs.boot_id == rb.boot_id && rs.t_us > s.t_us)
                                .map(|rs| rs.seq),
                        )
                        .chain(
                            rb.eus
                                .iter()
                                .filter(|eu| eu.t_us > s.t_us)
                                .map(|eu| eu.first_seq),
                        )
                        .min()
                        .unwrap_or(u64::MAX);

                    let cand_seq = if prev_seq.saturating_add(1) < next_seq
                        && !used_rs_seqs.contains(&(prev_seq + 1))
                    {
                        Some(prev_seq + 1)
                    } else if prev_seq > 1 && !used_rs_seqs.contains(&prev_seq) {
                        Some(prev_seq)
                    } else {
                        None
                    };
                    let Some(seq) = cand_seq else {
                        continue;
                    };

                    let wall_ms = rb.wall_ms + (s.t_us.saturating_sub(rb.t_us) / 1_000) as i64;
                    used_rs_seqs.insert(seq);
                    added.push(ReplSyncRecord {
                        boot_id: rb.boot_id,
                        seq,
                        t_us: s.t_us,
                        wall_ms,
                        primary_replid: rid.clone(),
                        primary_initial_offset: off,
                        full_sync: true,
                        durable_us: None,
                    });
                }
            }
        }

        if !added.is_empty() {
            let p = prepared.get_mut(&node_id).unwrap();
            p.repl_syncs.extend(added);
            p.repl_syncs.sort_by_key(|rs| (rs.boot_id, rs.seq, rs.t_us));
        }
    }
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

fn extract_node_config(spec: Option<&ServerNodeSpec>) -> NodeConfig {
    let mut cfg = NodeConfig::default();
    let Some(spec) = spec else {
        return cfg;
    };
    for (k, vals) in &spec.valkey_config {
        let Some(val) = vals.last() else {
            continue;
        };
        let key_lower = k.to_ascii_lowercase();
        match key_lower.as_str() {
            "databases" => {
                if let Ok(n) = val.trim().parse::<u32>() {
                    if n >= 1 {
                        cfg.dbnum = n;
                    }
                }
            }
            "appendonly" => {
                cfg.appendonly_explicit = true;
                cfg.appendonly = matches!(
                    val.trim().to_ascii_lowercase().as_str(),
                    "yes" | "true" | "1"
                );
            }
            "appenddirname" => {
                let norm = normalize_rel_path(val.trim());
                if !norm.is_empty() {
                    cfg.aof_dirname = norm;
                }
            }
            "appendfilename" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    cfg.aof_filename = trimmed.to_owned();
                }
            }
            "dbfilename" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    cfg.rdb_filename = trimmed.to_owned();
                }
            }
            "maxmemory" => {
                if let Some(bytes) = parse_valkey_memory_bytes(val.trim()) {
                    cfg.maxmemory = bytes;
                }
            }
            "appendfsync" => {
                let mode = val.trim().to_ascii_lowercase();
                if !mode.is_empty() {
                    cfg.initial_appendfsync = mode;
                }
            }
            "dual-channel-replication-enabled" => {
                cfg.dual_channel_replication = matches!(
                    val.trim().to_ascii_lowercase().as_str(),
                    "yes" | "true" | "1"
                );
            }
            _ => {}
        }
    }
    cfg
}

fn parse_valkey_memory_bytes(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let (num_str, mult): (&str, u64) = if let Some(p) = s.strip_suffix("gb") {
        (p, 1_000_000_000)
    } else if let Some(p) = s.strip_suffix('g') {
        (p, 1024 * 1024 * 1024)
    } else if let Some(p) = s.strip_suffix("mb") {
        (p, 1_000_000)
    } else if let Some(p) = s.strip_suffix('m') {
        (p, 1024 * 1024)
    } else if let Some(p) = s.strip_suffix("kb") {
        (p, 1_000)
    } else if let Some(p) = s.strip_suffix('k') {
        (p, 1024)
    } else if let Some(p) = s.strip_suffix('b') {
        (p, 1)
    } else {
        (s.as_str(), 1)
    };
    let n = num_str.trim().parse::<u64>().ok()?;
    Some(n.saturating_mul(mult))
}

/// `(effective_t_us, reply_t_us, value)` for dynamic `CONFIG SET` transitions.
/// `reply_t_us` anchors the change to the boot incarnation that actually acknowledged it,
/// even if `AtomFired` was logged while a previous incarnation was crashing or rebooting.
type DynamicConfigChanges = (Vec<(u64, u64, String)>, Vec<(u64, u64, bool)>, u64);

fn collect_dynamic_config_changes(run: &LoadedRun, node_id: &str) -> DynamicConfigChanges {
    let mut fsync_changes: Vec<(u64, u64, String)> = Vec::new();
    let mut aof_changes: Vec<(u64, u64, bool)> = Vec::new();
    let mut max_mem: u64 = 0;

    for op in &run.client_ops {
        if op.target_node != node_id || op.outcome != ClientOutcome::Ok {
            continue;
        }
        if !op.cmd.as_bytes().eq_ignore_ascii_case(b"CONFIG") {
            continue;
        }
        if op.args.len() < 3
            || !op.args[0]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("SET"))
        {
            continue;
        }
        let reply_t = op.complete_us.unwrap_or(op.invoke_us);
        let pairs = &op.args[1..];
        let mut i = 0;
        while i + 1 < pairs.len() {
            if let (Some(k), Some(v)) = (pairs[i].as_str(), pairs[i + 1].as_str()) {
                if k.eq_ignore_ascii_case("appendfsync") {
                    let mode = v.trim().to_ascii_lowercase();
                    let eff_t = if mode == "always" {
                        reply_t
                    } else {
                        op.invoke_us
                    };
                    fsync_changes.push((eff_t, reply_t, mode));
                } else if k.eq_ignore_ascii_case("appendonly") {
                    let on = matches!(v.trim().to_ascii_lowercase().as_str(), "yes" | "1" | "true");
                    let eff_t = if on { reply_t } else { op.invoke_us };
                    aof_changes.push((eff_t, reply_t, on));
                } else if k.eq_ignore_ascii_case("maxmemory") {
                    if let Some(b) = parse_valkey_memory_bytes(v) {
                        max_mem = max_mem.max(b);
                    }
                }
            }
            i += 2;
        }
    }

    // Also inspect director_trace ValkeyAdmin actions targeting `node_id`.
    // Respect `is_undo` (selecting `quiesce_undo` vs `pipeline`) and require `ok=true`
    // from `AdminReply` so failed commands are ignored and undo restores the prior setting.
    let atom_by_id: BTreeMap<u32, &FaultAction> = run
        .schedule
        .atoms
        .iter()
        .map(|a| (a.id, &a.action))
        .collect();
    let mut fired_t_by_atom: BTreeMap<u32, u64> = BTreeMap::new();
    let mut ended_t_by_atom: BTreeMap<u32, u64> = BTreeMap::new();
    let mut quiesce_start_t: Option<u64> = None;
    let mut seen_admin_reply: BTreeSet<u32> = BTreeSet::new();
    for ev in &run.director_trace {
        match ev.event {
            DirectorEventKind::AtomFired => {
                if let Some(atom_id) = ev.atom_id {
                    fired_t_by_atom.entry(atom_id).or_insert(ev.t_us);
                }
            }
            DirectorEventKind::AtomEnded => {
                if let Some(atom_id) = ev.atom_id {
                    ended_t_by_atom.entry(atom_id).or_insert(ev.t_us);
                }
            }
            DirectorEventKind::QuiesceStart => {
                quiesce_start_t = Some(ev.t_us);
            }
            DirectorEventKind::AdminReply => {
                if let Some(atom_id) = ev.atom_id {
                    seen_admin_reply.insert(atom_id);
                }
            }
            _ => {}
        }
    }

    let apply_admin_pipeline = |cmds: &[Vec<String>],
                                start_t: u64,
                                reply_t: u64,
                                fsync_changes: &mut Vec<(u64, u64, String)>,
                                aof_changes: &mut Vec<(u64, u64, bool)>,
                                max_mem: &mut u64| {
        for cmd in cmds {
            if cmd.len() >= 4
                && cmd[0].eq_ignore_ascii_case("CONFIG")
                && cmd[1].eq_ignore_ascii_case("SET")
            {
                let mut i = 2;
                while i + 1 < cmd.len() {
                    if cmd[i].eq_ignore_ascii_case("appendfsync") {
                        let mode = cmd[i + 1].trim().to_ascii_lowercase();
                        // Weaker durability (`everysec`/`no`) takes effect conservatively at send
                        // time; stronger durability (`always`) takes effect conservatively at reply
                        // receipt time once Valkey has acknowledged the change.
                        let eff_t = if mode == "always" { reply_t } else { start_t };
                        fsync_changes.push((eff_t, reply_t, mode));
                    } else if cmd[i].eq_ignore_ascii_case("appendonly") {
                        let on = matches!(
                            cmd[i + 1].trim().to_ascii_lowercase().as_str(),
                            "yes" | "1" | "true"
                        );
                        let eff_t = if on { reply_t } else { start_t };
                        aof_changes.push((eff_t, reply_t, on));
                    } else if cmd[i].eq_ignore_ascii_case("maxmemory") {
                        if let Some(b) = parse_valkey_memory_bytes(&cmd[i + 1]) {
                            *max_mem = (*max_mem).max(b);
                        }
                    }
                    i += 2;
                }
            }
        }
    };

    for ev in &run.director_trace {
        if ev.resolved_target.as_deref() != Some(node_id) {
            continue;
        }
        let Some(atom_id) = ev.atom_id else {
            continue;
        };
        let Some(FaultAction::ValkeyAdmin {
            pipeline,
            quiesce_undo,
            ..
        }) = atom_by_id.get(&atom_id)
        else {
            continue;
        };
        match ev.event {
            DirectorEventKind::AdminReply => {
                let detail = ev.detail.as_deref().unwrap_or("");
                let is_ok = !detail.contains("ok=false");
                if !is_ok {
                    continue;
                }
                let is_undo = detail.contains("is_undo=true");
                if is_undo {
                    if let Some(undo_cmds) = quiesce_undo {
                        // Prefer `AtomEnded` when the undo ran via `undo_after_ms`; fall back to
                        // `QuiesceStart` when the undo ran at quiesce time without `AtomEnded`.
                        let start_t = ended_t_by_atom
                            .get(&atom_id)
                            .copied()
                            .or(quiesce_start_t)
                            .unwrap_or(ev.t_us)
                            .min(ev.t_us);
                        apply_admin_pipeline(
                            undo_cmds,
                            start_t,
                            ev.t_us,
                            &mut fsync_changes,
                            &mut aof_changes,
                            &mut max_mem,
                        );
                    }
                } else {
                    let start_t = fired_t_by_atom
                        .get(&atom_id)
                        .copied()
                        .unwrap_or(ev.t_us)
                        .min(ev.t_us);
                    apply_admin_pipeline(
                        pipeline,
                        start_t,
                        ev.t_us,
                        &mut fsync_changes,
                        &mut aof_changes,
                        &mut max_mem,
                    );
                }
            }
            DirectorEventKind::AtomFired if !seen_admin_reply.contains(&atom_id) => {
                // Synthetic director trace without AdminReply records: only apply weakening
                // transitions conservatively (never assume `always` without confirmation).
                for cmd in pipeline {
                    if cmd.len() >= 4
                        && cmd[0].eq_ignore_ascii_case("CONFIG")
                        && cmd[1].eq_ignore_ascii_case("SET")
                    {
                        let mut i = 2;
                        while i + 1 < cmd.len() {
                            if cmd[i].eq_ignore_ascii_case("appendfsync") {
                                let mode = cmd[i + 1].trim().to_ascii_lowercase();
                                if mode != "always" {
                                    fsync_changes.push((ev.t_us, ev.t_us, mode));
                                }
                            } else if cmd[i].eq_ignore_ascii_case("appendonly") {
                                let on = matches!(
                                    cmd[i + 1].trim().to_ascii_lowercase().as_str(),
                                    "yes" | "1" | "true"
                                );
                                if !on {
                                    aof_changes.push((ev.t_us, ev.t_us, false));
                                }
                            } else if cmd[i].eq_ignore_ascii_case("maxmemory") {
                                if let Some(b) = parse_valkey_memory_bytes(&cmd[i + 1]) {
                                    max_mem = max_mem.max(b);
                                }
                            }
                            i += 2;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fsync_changes.sort_by_key(|(eff_t, reply_t, _)| (*reply_t, *eff_t));
    aof_changes.sort_by_key(|(eff_t, reply_t, _)| (*reply_t, *eff_t));
    (fsync_changes, aof_changes, max_mem)
}

fn effective_appendfsync_at(
    initial: &str,
    changes: &[(u64, u64, String)],
    boot_t_us: u64,
    boot_end_t_us: Option<u64>,
    eu_t_us: u64,
) -> String {
    let mut mode = initial;
    for (eff_t, reply_t, val) in changes {
        let in_boot = *reply_t >= boot_t_us && boot_end_t_us.is_none_or(|end_t| *reply_t <= end_t);
        if in_boot && *eff_t <= eu_t_us {
            mode = val.as_str();
        }
    }
    mode.to_owned()
}

fn effective_appendonly_at(
    initial: bool,
    changes: &[(u64, u64, bool)],
    boot_t_us: u64,
    boot_end_t_us: Option<u64>,
    eu_t_us: u64,
    has_aof_anchor: bool,
) -> bool {
    let mut on = initial;
    let mut toggled_in_boot = false;
    for (eff_t, reply_t, val) in changes {
        let in_boot = *reply_t >= boot_t_us && boot_end_t_us.is_none_or(|end_t| *reply_t <= end_t);
        if in_boot && *eff_t <= eu_t_us {
            on = *val;
            toggled_in_boot = true;
        }
    }
    // After `CONFIG SET appendonly yes` re-enables AOF, Valkey runs in `AOF_WAIT_REWRITE`
    // (emitting null AOF anchors) until the initial rewrite finishes and enters `AOF_ON`.
    if on && toggled_in_boot && !has_aof_anchor {
        false
    } else {
        on
    }
}

struct ParsedNodeTrace {
    boots: Vec<RawBoot>,
    role_changes: Vec<RoleChangeRecord>,
    repl_syncs: Vec<ReplSyncRecord>,
    cluster_configs: Vec<ClusterConfigRecord>,
    eventloop_states: Vec<EventLoopStateSample>,
}

fn parse_node_trace(records: &[NodeTraceRecord], cfg: &NodeConfig) -> ParsedNodeTrace {
    let mut sorted: Vec<&NodeTraceRecord> = records.iter().collect();
    sorted.sort_by_key(|r| (r.boot_id, r.seq));

    let mut by_boot: BTreeMap<u32, Vec<&NodeTraceRecord>> = BTreeMap::new();
    for rec in sorted {
        by_boot.entry(rec.boot_id).or_default().push(rec);
    }

    let mut boots = Vec::new();
    let mut role_changes = Vec::new();
    let mut repl_syncs = Vec::new();
    let mut cluster_configs = Vec::new();
    let mut eventloop_states = Vec::new();

    for (boot_id, recs) in by_boot {
        let mut raw_boot: Option<RawBoot> = None;
        let mut eus: Vec<RawEu> = Vec::new();
        let mut snapshots: Vec<RawLifecycleSnapshot> = Vec::new();
        let mut last_wall_ms: Option<i64> = None;
        let mut cur_role = NodeRole::Primary;

        for rec in &recs {
            match &rec.payload {
                NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                    mode,
                    run_id,
                    role,
                    aof_state,
                    replid,
                    repl_offset,
                    replid2,
                    second_replid_offset,
                    aof_base_file,
                    aof_incr_files,
                    ..
                }) => {
                    cur_role = *role;
                    raw_boot = Some(RawBoot {
                        boot_id,
                        t_us: rec.t_us,
                        wall_ms: rec.wall_ms,
                        mode: *mode,
                        run_id: run_id.clone(),
                        role: *role,
                        aof_state: *aof_state,
                        replid: replid.clone(),
                        repl_offset: *repl_offset,
                        replid2: replid2.clone(),
                        second_replid_offset: *second_replid_offset,
                        aof_base_file: aof_base_file.clone(),
                        aof_incr_files: aof_incr_files.clone(),
                        eus: Vec::new(),
                        snapshots: Vec::new(),
                    });
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose,
                    child_pid,
                    cut_seq,
                    repl_offset,
                    temp_file,
                    final_file: _,
                }) => {
                    // Forked BGSAVE / BGREWRITEAOF children always write a fresh temp file and
                    // rename that exact inode to `final_file`. Never add `final_file` (e.g.
                    // `dump.rdb`) as a fallback candidate: if the child fails `open(temp-*)` or
                    // crashes before `rename`, falling back to `final_file` would overwrite the
                    // pre-existing `dump.rdb` inode's `SnapshotOrigin` with this failed fork's
                    // `cut_seq`.
                    let mut cands = Vec::new();
                    if let Some(tf) = temp_file {
                        cands.push(normalize_rel_path(tf));
                    }
                    match purpose {
                        ForkPurpose::Aof => {
                            cands.push(format!("temp-rewriteaof-{child_pid}.aof"));
                            cands.push(format!("temp-rewriteaof-bg-{child_pid}.aof"));
                            cands.push(format!(
                                "{}/temp-rewriteaof-{child_pid}.aof",
                                cfg.aof_dirname
                            ));
                            cands.push(format!(
                                "{}/temp-rewriteaof-bg-{child_pid}.aof",
                                cfg.aof_dirname
                            ));
                        }
                        ForkPurpose::Rdb => {
                            cands.push(format!("temp-{child_pid}.rdb"));
                        }
                        ForkPurpose::SlotMigration | ForkPurpose::Module => {}
                    }
                    if !cands.is_empty() {
                        let prev_ms = last_wall_ms.unwrap_or(rec.wall_ms);
                        snapshots.push(RawLifecycleSnapshot {
                            seq: rec.seq,
                            t_us: rec.t_us,
                            wall_ms: rec.wall_ms,
                            cut_seq: *cut_seq,
                            repl_offset: Some(*repl_offset),
                            candidate_paths: cands,
                            before_t_us: false,
                            aof_rewrite_wall_window: (matches!(purpose, ForkPurpose::Aof)
                                && cur_role == NodeRole::Primary)
                                .then_some((prev_ms.min(rec.wall_ms), prev_ms.max(rec.wall_ms))),
                            is_replica_aof_fork: matches!(purpose, ForkPurpose::Aof)
                                && cur_role == NodeRole::Replica,
                        });
                    }
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::RdbSave {
                    cut_seq,
                    temp_file,
                    filename,
                    repl_offset,
                    ok: true,
                    ..
                }) => {
                    let mut cands = vec![normalize_rel_path(temp_file)];
                    let norm_fn = normalize_rel_path(filename);
                    if !norm_fn.is_empty() {
                        cands.push(norm_fn);
                    }
                    snapshots.push(RawLifecycleSnapshot {
                        seq: rec.seq,
                        t_us: rec.t_us,
                        wall_ms: rec.wall_ms,
                        cut_seq: *cut_seq,
                        repl_offset: Some(*repl_offset),
                        candidate_paths: cands,
                        before_t_us: true,
                        aof_rewrite_wall_window: None,
                        is_replica_aof_fork: false,
                    });
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
                    target: ForklessTarget::Disk,
                    cut_seq,
                    temp_file,
                    final_file,
                    repl_offset,
                    ok: true,
                }) => {
                    let mut cands = Vec::new();
                    if let Some(tf) = temp_file {
                        push_snapshot_path_candidates(&mut cands, tf, &rec.node_id);
                    }
                    if let Some(ff) = final_file {
                        push_snapshot_path_candidates(&mut cands, ff, &rec.node_id);
                    }
                    if !cands.is_empty() {
                        snapshots.push(RawLifecycleSnapshot {
                            seq: rec.seq,
                            t_us: rec.t_us,
                            wall_ms: rec.wall_ms,
                            cut_seq: *cut_seq,
                            repl_offset: Some(*repl_offset),
                            candidate_paths: cands,
                            before_t_us: true,
                            aof_rewrite_wall_window: None,
                            is_replica_aof_fork: false,
                        });
                    }
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                    role,
                    replid,
                    repl_offset,
                    replid2,
                    second_replid_offset,
                    primary_host,
                    primary_port,
                }) => {
                    cur_role = *role;
                    role_changes.push(RoleChangeRecord {
                        boot_id,
                        seq: rec.seq,
                        t_us: rec.t_us,
                        wall_ms: rec.wall_ms,
                        role: *role,
                        replid: replid.clone(),
                        repl_offset: *repl_offset,
                        replid2: replid2.clone(),
                        second_replid_offset: *second_replid_offset,
                        primary_host: primary_host.clone(),
                        primary_port: *primary_port,
                    });
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                    primary_replid,
                    primary_initial_offset,
                    full_sync,
                }) => {
                    repl_syncs.push(ReplSyncRecord {
                        boot_id,
                        seq: rec.seq,
                        t_us: rec.t_us,
                        wall_ms: rec.wall_ms,
                        primary_replid: primary_replid.clone(),
                        primary_initial_offset: *primary_initial_offset,
                        full_sync: *full_sync,
                        durable_us: None,
                    });
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::ClusterConfig {
                    current_epoch,
                    config_epoch,
                    myself_id,
                    role,
                    primary_id,
                    owned_slots,
                    importing_slots,
                    exporting_slots,
                    use_bio,
                    do_fsync,
                }) => {
                    cluster_configs.push(ClusterConfigRecord {
                        boot_id,
                        seq: rec.seq,
                        t_us: rec.t_us,
                        wall_ms: rec.wall_ms,
                        current_epoch: *current_epoch,
                        config_epoch: *config_epoch,
                        myself_id: myself_id.clone(),
                        role: *role,
                        primary_id: primary_id.clone(),
                        owned_slots: owned_slots.clone(),
                        importing_slots: importing_slots.clone(),
                        exporting_slots: exporting_slots.clone(),
                        use_bio: *use_bio,
                        do_fsync: *do_fsync,
                        durable_us: None,
                    });
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::EventLoopState {
                    ae_registered_fds,
                    ae_high_priority_fds,
                    ae_maxfd,
                    ae_poll_wakeups,
                    clients_count,
                    clients_to_close,
                    clients_pending_read,
                    clients_pending_write,
                    blocked_clients,
                    tls_pending_list_len,
                }) => {
                    eventloop_states.push(EventLoopStateSample {
                        boot_id,
                        seq: rec.seq,
                        t_us: rec.t_us,
                        wall_ms: rec.wall_ms,
                        ae_registered_fds: *ae_registered_fds,
                        ae_high_priority_fds: *ae_high_priority_fds,
                        ae_maxfd: *ae_maxfd,
                        ae_poll_wakeups: *ae_poll_wakeups,
                        clients_count: *clients_count,
                        clients_to_close: *clients_to_close,
                        clients_pending_read: *clients_pending_read,
                        clients_pending_write: *clients_pending_write,
                        blocked_clients: *blocked_clients,
                        tls_pending_list_len: *tls_pending_list_len,
                    });
                }
                NodeTracePayload::Lifecycle(_) => {}
                NodeTracePayload::Mutate(m) => {
                    let sub = MutateSubOp {
                        seq: rec.seq,
                        tx_index: m.tx_index,
                        cause: m.cause,
                        db: m.db.max(0) as DbId,
                        slot: m.slot,
                        argv: m.argv.clone(),
                        aof: m.aof.clone(),
                        repl: m.repl.clone(),
                        migration_job: m.migration_job.clone(),
                    };

                    let attach_to_prev = m.tx_index > 0
                        && eus.last().is_some_and(|prev| {
                            prev.records
                                .last()
                                .is_some_and(|last_sub| last_sub.tx_index + 1 == m.tx_index)
                        });

                    if attach_to_prev {
                        let prev = eus.last_mut().expect("checked non-empty");
                        prev.last_seq = rec.seq;
                        if m.cause == MutateCause::Client
                            || (prev.conn_id.is_none() && m.conn_id.is_some())
                        {
                            if m.cause == MutateCause::Client {
                                prev.cause = MutateCause::Client;
                            }
                            if m.conn_id.is_some() {
                                prev.conn_id = m.conn_id.clone();
                            }
                            if m.wire_seq.is_some() {
                                prev.wire_seq = m.wire_seq;
                            }
                        }
                        if m.aof.is_some() {
                            prev.aof = m.aof.clone();
                        }
                        if m.repl.is_some() {
                            prev.repl = m.repl.clone();
                        }
                        prev.records.push(sub);
                    } else {
                        let eu_idx = eus.len();
                        eus.push(RawEu {
                            eu_idx,
                            first_seq: rec.seq,
                            last_seq: rec.seq,
                            t_us: rec.t_us,
                            wall_ms: rec.wall_ms,
                            cause: m.cause,
                            conn_id: m.conn_id.clone(),
                            wire_seq: m.wire_seq,
                            aof: m.aof.clone(),
                            repl: m.repl.clone(),
                            records: vec![sub],
                        });
                    }
                }
            }
            last_wall_ms = Some(rec.wall_ms);
        }

        let mut boot = raw_boot.unwrap_or_else(|| {
            let first = recs[0];
            RawBoot {
                boot_id,
                t_us: first.t_us,
                wall_ms: first.wall_ms,
                mode: BootMode::Empty,
                run_id: String::new(),
                role: NodeRole::Primary,
                aof_state: if cfg.appendonly {
                    TraceAofState::On
                } else {
                    TraceAofState::Off
                },
                replid: String::new(),
                repl_offset: 0,
                replid2: String::new(),
                second_replid_offset: -1,
                aof_base_file: None,
                aof_incr_files: Vec::new(),
                eus: Vec::new(),
                snapshots: Vec::new(),
            }
        });
        boot.eus = eus;
        boot.snapshots = snapshots;
        boots.push(boot);
    }

    ParsedNodeTrace {
        boots,
        role_changes,
        repl_syncs,
        cluster_configs,
        eventloop_states,
    }
}

fn infer_resp_base_aof_hash_expiry_cutoff(
    st: &KvState,
    disk_path: &std::path::Path,
    lo: i64,
    hi: i64,
) -> i64 {
    if lo >= hi {
        return lo;
    }
    let mut in_window: BTreeMap<(DbId, Vec<u8>, Vec<u8>), i64> = BTreeMap::new();
    for (db_idx, table) in st.dbs().iter().enumerate() {
        for (key, entry) in table.entries() {
            if let crate::kv_model::KvValue::Hash(h) = &entry.value {
                for (field, fe) in h.fields() {
                    if let Some(exp) = fe.expire_at_ms {
                        if exp > lo && exp <= hi {
                            in_window.insert((db_idx as DbId, key.clone(), field.clone()), exp);
                        }
                    }
                }
            }
        }
    }
    if in_window.is_empty() {
        return lo;
    }
    let Ok(bytes) = fs::read(disk_path) else {
        return lo;
    };
    let mut cur_db: DbId = 0;
    let mut min_emitted: Option<i64> = None;
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos] == b'#' {
            let Some(rel) = bytes[pos..].iter().position(|&b| b == b'\n') else {
                break;
            };
            pos += rel + 1;
            continue;
        }
        if bytes[pos] != b'*' {
            break;
        }
        let Some(rel) = bytes[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let header = &bytes[pos + 1..pos + rel];
        let header = header.strip_suffix(b"\r").unwrap_or(header);
        let Some(argc) = std::str::from_utf8(header)
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
        else {
            break;
        };
        pos += rel + 1;
        let mut argv: Vec<&[u8]> = Vec::with_capacity(argc.min(16));
        let mut ok = true;
        for _ in 0..argc {
            if pos >= bytes.len() || bytes[pos] != b'$' {
                ok = false;
                break;
            }
            let Some(lrel) = bytes[pos..].iter().position(|&b| b == b'\n') else {
                ok = false;
                break;
            };
            let lhdr = &bytes[pos + 1..pos + lrel];
            let lhdr = lhdr.strip_suffix(b"\r").unwrap_or(lhdr);
            let Some(blen) = std::str::from_utf8(lhdr)
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
            else {
                ok = false;
                break;
            };
            pos += lrel + 1;
            if pos + blen + 2 > bytes.len() {
                ok = false;
                break;
            }
            argv.push(&bytes[pos..pos + blen]);
            pos += blen + 2;
        }
        if !ok {
            break;
        }
        if argv.len() >= 2 && argv[0].eq_ignore_ascii_case(b"SELECT") {
            if let Some(db) = std::str::from_utf8(argv[1])
                .ok()
                .and_then(|s| s.parse::<DbId>().ok())
            {
                cur_db = db;
            }
        } else if argv.len() >= 8
            && argv[0].eq_ignore_ascii_case(b"HSETEX")
            && argv[2].eq_ignore_ascii_case(b"PXAT")
            && argv[4].eq_ignore_ascii_case(b"FIELDS")
        {
            if let Some(&exp) = in_window.get(&(cur_db, argv[1].to_vec(), argv[6].to_vec())) {
                min_emitted = Some(min_emitted.map_or(exp, |prev| prev.min(exp)));
            }
        }
    }
    min_emitted.map_or(hi, |m| (m - 1).max(lo))
}

fn normalize_rel_path(raw: &str) -> String {
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

/// Pushes normalized relative path candidate(s) for a snapshot file reported by Valkey.
/// Since Valkey #5106 (`src/forkless.c`), forkless disk saves resolve `temp_file` and
/// `final_file` against `getcwd()` into absolute paths (`<dir>/temp-forkless-*.rdb`,
/// `<dir>/dump.rdb`). Strip `.../data/<node_id>/` when present so subdirectory saves after
/// `CONFIG SET dir` match their exact `simdisk_history.jsonl` relative path (e.g.
/// `altdir/temp-forkless-*.rdb`) instead of colliding with root-level basenames.
fn push_snapshot_path_candidates(cands: &mut Vec<String>, raw: &str, node_id: &str) {
    let norm = normalize_rel_path(raw);
    if !norm.is_empty() && !cands.iter().any(|c| c == &norm) {
        cands.push(norm.clone());
    }
    if raw.starts_with('/') {
        let marker = format!("data/{node_id}/");
        if let Some(pos) = norm.find(&marker) {
            let rel = &norm[pos + marker.len()..];
            if !rel.is_empty() && !cands.iter().any(|c| c == rel) {
                cands.push(rel.to_owned());
            }
            return;
        }
        let (_, leaf) = split_parent_leaf(&norm);
        if !leaf.is_empty() && !cands.iter().any(|c| c == leaf) {
            cands.push(leaf.to_owned());
        }
    }
}

fn split_parent_leaf(norm_path: &str) -> (&str, &str) {
    if norm_path.is_empty() {
        return ("", "");
    }
    match norm_path.rsplit_once('/') {
        Some((parent, leaf)) => (parent, leaf),
        None => ("", norm_path),
    }
}

fn detect_synthetic_unsynced_prefix_events(events: &[&SimDiskEventRecord]) -> Vec<bool> {
    let mut is_syn = vec![false; events.len()];
    for (idx, ev) in events.iter().enumerate() {
        if ev.phase == SimDiskPhase::Crash && ev.crash_policy == Some(CrashPolicy::UnsyncedPrefix) {
            let crash_t = ev.t_us;
            let mut j = idx;
            while j > 0 {
                j -= 1;
                let prev = events[j];
                let is_syn_op = matches!(
                    prev.op,
                    SimDiskOp::Unlink
                        | SimDiskOp::Rmdir
                        | SimDiskOp::Open
                        | SimDiskOp::Mkdir
                        | SimDiskOp::FsyncDir
                        | SimDiskOp::Truncate
                        | SimDiskOp::Fsync
                );
                if prev.phase == SimDiskPhase::Complete
                    && prev.errno == 0
                    && prev.submit_us == crash_t
                    && prev.t_us == crash_t
                    && is_syn_op
                {
                    is_syn[j] = true;
                } else {
                    break;
                }
            }
        }
    }
    is_syn
}

fn replay_simdisk_for_node(
    node_id: &str,
    cfg: &NodeConfig,
    events: &[&SimDiskEventRecord],
    issues: &mut Vec<PersistenceIssue>,
) -> DiskReplayState {
    let mut inodes: BTreeMap<u64, ReplayInode> = BTreeMap::new();
    let mut dirs: BTreeMap<u64, ReplayDir> = BTreeMap::new();
    inodes.insert(
        ROOT_INODE,
        ReplayInode {
            is_dir: true,
            first_seen_t_us: 0,
            staged_size: 0,
            durable_size: 0,
            fsync_milestones: Vec::new(),
            write_ranges: Vec::new(),
            had_write_error: false,
            last_fsynced_size: None,
        },
    );
    dirs.insert(
        ROOT_INODE,
        ReplayDir {
            staged_entries: BTreeMap::new(),
            durable_entries: BTreeMap::new(),
            entry_durable_since_us: BTreeMap::new(),
        },
    );

    let mut path_timeline: BTreeMap<String, Vec<(u64, u32, Option<u64>)>> = BTreeMap::new();
    let mut inode_paths: BTreeMap<u64, Vec<(u64, u32, String)>> = BTreeMap::new();
    let mut pub_snapshots: Vec<DirPubSnapshot> = Vec::new();
    let mut checkpoints: Vec<SimDiskCheckpoint> = Vec::new();
    let mut raw_errors: Vec<(u64, SimDiskOp, i32)> = Vec::new();

    if events.is_empty() {
        return DiskReplayState {
            has_events: false,
            inodes,
            path_timeline,
            inode_paths,
            pub_snapshots,
            checkpoints,
            raw_errors,
        };
    }

    let is_synthetic = detect_synthetic_unsynced_prefix_events(events);
    let mut crash_epoch: u32 = 0;

    for (idx, ev) in events.iter().enumerate() {
        match ev.phase {
            SimDiskPhase::Held => {
                // Strictly ignore Held records for state mutations (Finding #3).
                continue;
            }
            SimDiskPhase::Complete => {
                if ev.errno != 0 {
                    raw_errors.push((ev.t_us, ev.op, ev.errno));
                    if let Some(ino) = ev.inode {
                        if let Some(node) = inodes.get_mut(&ino) {
                            if matches!(ev.op, SimDiskOp::Write | SimDiskOp::Pwrite) {
                                node.had_write_error = true;
                            }
                            if matches!(ev.op, SimDiskOp::Fsync | SimDiskOp::Fdatasync) {
                                if let Some(st) = ev.staged_size {
                                    node.staged_size = st;
                                }
                            }
                        }
                        if ev.op == SimDiskOp::FsyncDir {
                            // If DiscardDirtyPages reverted staged_entries, no dir snapshot was
                            // provided; RetainDirty is the default.
                        }
                    }
                    continue;
                }

                let syn = is_synthetic[idx];
                apply_complete_disk_op(
                    ev,
                    syn,
                    crash_epoch,
                    cfg,
                    &mut inodes,
                    &mut dirs,
                    &mut path_timeline,
                    &mut inode_paths,
                    &mut pub_snapshots,
                );
            }
            SimDiskPhase::Crash | SimDiskPhase::FinalSnapshot => {
                let is_crash = ev.phase == SimDiskPhase::Crash;
                let snap_id = if is_crash {
                    format!("crash_{}", ev.crash_id.unwrap_or(crash_epoch + 1))
                } else {
                    "final".to_owned()
                };

                let mut replayed_durable = collect_durable_files(&inodes, &dirs);
                let is_sabotage = is_crash
                    && matches!(
                        ev.crash_policy,
                        Some(CrashPolicy::SabotageDropDurableBytes { .. })
                    );

                let mut durable_file_sha256: BTreeMap<String, String> = BTreeMap::new();
                if let Some(reported) = &ev.durable_files {
                    for f in reported {
                        durable_file_sha256.insert(normalize_rel_path(&f.path), f.sha256.clone());
                    }
                    let reported_map: BTreeMap<String, (u64, u64)> = reported
                        .iter()
                        .map(|f| (normalize_rel_path(&f.path), (f.inode, f.size)))
                        .collect();

                    if is_sabotage {
                        // Adopt sabotaged durable sizes without failing the cross-check so
                        // AckedDurable and Linearizable catch the lost data cleanly.
                        for &(ino, sz) in reported_map.values() {
                            if let Some(node) = inodes.get_mut(&ino) {
                                node.durable_size = sz;
                                node.staged_size = sz;
                            }
                        }
                        replayed_durable = reported_map;
                    } else if replayed_durable != reported_map {
                        issues.push(PersistenceIssue {
                            node_id: node_id.to_owned(),
                            snap_id: Some(snap_id.clone()),
                            code: "simdisk_durable_files_mismatch",
                            message: format!(
                                "replayed simdisk durable files diverged from simdisk_server inventory at {snap_id}"
                            ),
                            evidence: serde_json::json!({
                                "replayed": replayed_durable,
                                "reported": reported_map,
                                "crash_policy": ev.crash_policy,
                                "t_us": ev.t_us,
                            }),
                        });
                        // Keep reported map for downstream state comparison after flagging issue.
                        replayed_durable = reported_map;
                    }
                }

                let durable_dirs: BTreeMap<u64, BTreeMap<String, u64>> = dirs
                    .iter()
                    .map(|(&ino, d)| (ino, d.durable_entries.clone()))
                    .collect();
                let inode_had_write_error: BTreeMap<u64, bool> = inodes
                    .iter()
                    .map(|(&ino, n)| (ino, n.had_write_error))
                    .collect();
                let inode_fsynced_ever: BTreeSet<u64> = inodes
                    .iter()
                    .filter(|(_, n)| !n.fsync_milestones.is_empty())
                    .map(|(&ino, _)| ino)
                    .collect();

                checkpoints.push(SimDiskCheckpoint {
                    snap_id,
                    crash_id: if is_crash { ev.crash_id } else { None },
                    crash_policy: ev.crash_policy,
                    t_us: ev.t_us,
                    crash_epoch_before: crash_epoch,
                    durable_dirs,
                    durable_files: replayed_durable,
                    durable_file_sha256,
                    inode_had_write_error,
                    inode_fsynced_ever,
                });

                if is_crash {
                    crash_epoch += 1;
                    // Overlay reset matching simdisk/src/model.rs:1621-1645.
                    let reachable = durable_reachable_inodes(&dirs);
                    for (&ino, dir) in &mut dirs {
                        if ino == ROOT_INODE || reachable.contains(&ino) {
                            dir.staged_entries = dir.durable_entries.clone();
                        } else {
                            dir.staged_entries.clear();
                            dir.durable_entries.clear();
                        }
                    }
                    for (&ino, node) in &mut inodes {
                        if ino == ROOT_INODE || reachable.contains(&ino) {
                            node.staged_size = node.durable_size;
                        } else {
                            node.staged_size = 0;
                            node.durable_size = 0;
                        }
                    }
                    // Refresh path_timeline at crash boundary for every surviving durable path.
                    record_crash_path_resets(
                        ev.t_us,
                        crash_epoch,
                        &inodes,
                        &dirs,
                        &mut path_timeline,
                    );
                }
            }
        }
    }

    DiskReplayState {
        has_events: true,
        inodes,
        path_timeline,
        inode_paths,
        pub_snapshots,
        checkpoints,
        raw_errors,
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_complete_disk_op(
    ev: &SimDiskEventRecord,
    is_synthetic: bool,
    crash_epoch: u32,
    cfg: &NodeConfig,
    inodes: &mut BTreeMap<u64, ReplayInode>,
    dirs: &mut BTreeMap<u64, ReplayDir>,
    path_timeline: &mut PathTimeline,
    inode_paths: &mut InodePathLog,
    pub_snapshots: &mut Vec<DirPubSnapshot>,
) {
    match ev.op {
        SimDiskOp::Open => {
            let Some(ino) = ev.inode else {
                return;
            };
            let norm = ev
                .path
                .as_deref()
                .map(normalize_rel_path)
                .unwrap_or_default();
            let (parent_path, leaf) = split_parent_leaf(&norm);
            let is_dir = ev.staged_size.is_none()
                && ev.durable_size.is_none()
                && (ino == ROOT_INODE
                    || dirs.contains_key(&ino)
                    || inodes.get(&ino).is_some_and(|n| n.is_dir));

            let entry = inodes.entry(ino).or_insert_with(|| ReplayInode {
                is_dir,
                first_seen_t_us: ev.t_us,
                staged_size: ev.staged_size.unwrap_or(0),
                durable_size: ev.durable_size.unwrap_or(0),
                fsync_milestones: Vec::new(),
                write_ranges: Vec::new(),
                had_write_error: false,
                last_fsynced_size: None,
            });
            if let Some(st) = ev.staged_size {
                entry.staged_size = st;
            }
            if is_dir {
                entry.is_dir = true;
                dirs.entry(ino).or_insert_with(|| ReplayDir {
                    staged_entries: BTreeMap::new(),
                    durable_entries: BTreeMap::new(),
                    entry_durable_since_us: BTreeMap::new(),
                });
            }

            if !leaf.is_empty() && ino != ROOT_INODE {
                let parent_ino = ev
                    .dir_inode
                    .or_else(|| resolve_staged_dir_inode(dirs, parent_path))
                    .unwrap_or(ROOT_INODE);
                let pdir = dirs.entry(parent_ino).or_insert_with(|| ReplayDir {
                    staged_entries: BTreeMap::new(),
                    durable_entries: BTreeMap::new(),
                    entry_durable_since_us: BTreeMap::new(),
                });
                if pdir.staged_entries.get(leaf) != Some(&ino) {
                    pdir.staged_entries.insert(leaf.to_owned(), ino);
                    path_timeline.entry(norm.clone()).or_default().push((
                        ev.t_us,
                        crash_epoch,
                        Some(ino),
                    ));
                } else if !path_timeline.contains_key(&norm) {
                    path_timeline.entry(norm.clone()).or_default().push((
                        ev.t_us,
                        crash_epoch,
                        Some(ino),
                    ));
                }
                record_inode_path(inode_paths, ino, ev.t_us, crash_epoch, &norm);
            }
        }
        SimDiskOp::Mkdir => {
            let Some(ino) = ev.inode else {
                return;
            };
            let norm = ev
                .path
                .as_deref()
                .map(normalize_rel_path)
                .unwrap_or_default();
            let (parent_path, leaf) = split_parent_leaf(&norm);
            inodes.entry(ino).or_insert_with(|| ReplayInode {
                is_dir: true,
                first_seen_t_us: ev.t_us,
                staged_size: 0,
                durable_size: 0,
                fsync_milestones: Vec::new(),
                write_ranges: Vec::new(),
                had_write_error: false,
                last_fsynced_size: None,
            });
            if let Some(n) = inodes.get_mut(&ino) {
                n.is_dir = true;
            }
            dirs.entry(ino).or_insert_with(|| ReplayDir {
                staged_entries: BTreeMap::new(),
                durable_entries: BTreeMap::new(),
                entry_durable_since_us: BTreeMap::new(),
            });
            if !leaf.is_empty() {
                let parent_ino = ev
                    .dir_inode
                    .or_else(|| resolve_staged_dir_inode(dirs, parent_path))
                    .unwrap_or(ROOT_INODE);
                let pdir = dirs.entry(parent_ino).or_insert_with(|| ReplayDir {
                    staged_entries: BTreeMap::new(),
                    durable_entries: BTreeMap::new(),
                    entry_durable_since_us: BTreeMap::new(),
                });
                pdir.staged_entries.insert(leaf.to_owned(), ino);
                path_timeline.entry(norm.clone()).or_default().push((
                    ev.t_us,
                    crash_epoch,
                    Some(ino),
                ));
                record_inode_path(inode_paths, ino, ev.t_us, crash_epoch, &norm);
            }
        }
        SimDiskOp::Write | SimDiskOp::Pwrite => {
            let Some(ino) = ev.inode else {
                return;
            };
            let off = ev.write_off.unwrap_or(0);
            let len = ev.write_len.unwrap_or(0);
            let node = inodes.entry(ino).or_insert_with(|| ReplayInode {
                is_dir: false,
                first_seen_t_us: ev.t_us,
                staged_size: 0,
                durable_size: 0,
                fsync_milestones: Vec::new(),
                write_ranges: Vec::new(),
                had_write_error: false,
                last_fsynced_size: None,
            });
            node.staged_size = ev
                .staged_size
                .unwrap_or_else(|| node.staged_size.max(off.saturating_add(len)));
            node.write_ranges.push((off, len));
        }
        SimDiskOp::Truncate | SimDiskOp::Ftruncate => {
            let Some(ino) = ev.inode else {
                return;
            };
            let new_len = ev.staged_size.or(ev.write_len).unwrap_or(0);
            let node = inodes.entry(ino).or_insert_with(|| ReplayInode {
                is_dir: false,
                first_seen_t_us: ev.t_us,
                staged_size: new_len,
                durable_size: ev.durable_size.unwrap_or(0),
                fsync_milestones: Vec::new(),
                write_ranges: Vec::new(),
                had_write_error: false,
                last_fsynced_size: None,
            });
            node.staged_size = new_len;
        }
        SimDiskOp::Fsync | SimDiskOp::Fdatasync => {
            let Some(ino) = ev.inode else {
                return;
            };
            if dirs.contains_key(&ino) || inodes.get(&ino).is_some_and(|n| n.is_dir) {
                commit_dir_sync(
                    ino,
                    ev.t_us,
                    is_synthetic,
                    crash_epoch,
                    cfg,
                    inodes,
                    dirs,
                    pub_snapshots,
                );
                return;
            }
            let node = inodes.entry(ino).or_insert_with(|| ReplayInode {
                is_dir: false,
                first_seen_t_us: ev.t_us,
                staged_size: ev.staged_size.unwrap_or(0),
                durable_size: 0,
                fsync_milestones: Vec::new(),
                write_ranges: Vec::new(),
                had_write_error: false,
                last_fsynced_size: None,
            });
            let prev_dur = node.durable_size;
            let new_dur = ev.durable_size.unwrap_or(node.staged_size);
            node.durable_size = new_dur;
            if let Some(st) = ev.staged_size {
                node.staged_size = st;
            }
            if !is_synthetic {
                if new_dur < prev_dur {
                    node.fsync_milestones
                        .retain(|&(sz, _, ep)| ep != crash_epoch || sz <= new_dur);
                }
                node.fsync_milestones.push((new_dur, ev.t_us, crash_epoch));
                node.last_fsynced_size = Some(new_dur);
                maybe_record_pub_snapshot(ev.t_us, crash_epoch, cfg, inodes, dirs, pub_snapshots);
            }
        }
        SimDiskOp::FsyncDir => {
            // Finding #3: sync `event.inode.unwrap()` (the directory itself), NOT `dir_inode` (parent).
            let Some(synced_dir) = ev.inode else {
                return;
            };
            commit_dir_sync(
                synced_dir,
                ev.t_us,
                is_synthetic,
                crash_epoch,
                cfg,
                inodes,
                dirs,
                pub_snapshots,
            );
        }
        SimDiskOp::Rename => {
            let Some(moved_ino) = ev.inode else {
                return;
            };
            let old_norm = ev
                .old_path
                .as_deref()
                .map(normalize_rel_path)
                .unwrap_or_default();
            let new_norm = ev
                .path
                .as_deref()
                .map(normalize_rel_path)
                .unwrap_or_default();
            let (old_parent_path, old_leaf) = split_parent_leaf(&old_norm);
            let (new_parent_path, new_leaf) = split_parent_leaf(&new_norm);

            let dst_parent_ino = ev
                .dir_inode
                .or_else(|| resolve_staged_dir_inode(dirs, new_parent_path))
                .unwrap_or(ROOT_INODE);
            let src_parent_ino = resolve_staged_dir_inode(dirs, old_parent_path)
                .or_else(|| find_dir_holding_staged_entry(dirs, old_leaf, moved_ino))
                .unwrap_or(ROOT_INODE);

            let same_entry = src_parent_ino == dst_parent_ino && old_leaf == new_leaf;
            if !old_leaf.is_empty() && !same_entry {
                if let Some(sdir) = dirs.get_mut(&src_parent_ino) {
                    if sdir.staged_entries.get(old_leaf) == Some(&moved_ino) {
                        sdir.staged_entries.remove(old_leaf);
                    }
                }
                path_timeline.entry(old_norm.clone()).or_default().push((
                    ev.t_us,
                    crash_epoch,
                    None,
                ));
            }
            if !new_leaf.is_empty() {
                let ddir = dirs.entry(dst_parent_ino).or_insert_with(|| ReplayDir {
                    staged_entries: BTreeMap::new(),
                    durable_entries: BTreeMap::new(),
                    entry_durable_since_us: BTreeMap::new(),
                });
                ddir.staged_entries.insert(new_leaf.to_owned(), moved_ino);
                path_timeline.entry(new_norm.clone()).or_default().push((
                    ev.t_us,
                    crash_epoch,
                    Some(moved_ino),
                ));
                record_inode_path(inode_paths, moved_ino, ev.t_us, crash_epoch, &new_norm);
            }
            if let Some(node) = inodes.get_mut(&moved_ino) {
                if let Some(st) = ev.staged_size {
                    node.staged_size = st;
                }
            }
        }
        SimDiskOp::Unlink | SimDiskOp::Rmdir => {
            let norm = ev
                .path
                .as_deref()
                .map(normalize_rel_path)
                .unwrap_or_default();
            let (parent_path, leaf) = split_parent_leaf(&norm);
            if leaf.is_empty() {
                return;
            }
            let parent_ino = ev
                .dir_inode
                .or_else(|| resolve_staged_dir_inode(dirs, parent_path))
                .unwrap_or(ROOT_INODE);
            if let Some(pdir) = dirs.get_mut(&parent_ino) {
                pdir.staged_entries.remove(leaf);
            }
            path_timeline
                .entry(norm)
                .or_default()
                .push((ev.t_us, crash_epoch, None));
        }
        SimDiskOp::Read
        | SimDiskOp::Stat
        | SimDiskOp::Fstat
        | SimDiskOp::Readdir
        | SimDiskOp::Access
        | SimDiskOp::Crash
        | SimDiskOp::FinalSnapshot => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn commit_dir_sync(
    synced_dir: u64,
    t_us: u64,
    is_synthetic: bool,
    crash_epoch: u32,
    cfg: &NodeConfig,
    inodes: &BTreeMap<u64, ReplayInode>,
    dirs: &mut BTreeMap<u64, ReplayDir>,
    pub_snapshots: &mut Vec<DirPubSnapshot>,
) {
    let dir = dirs.entry(synced_dir).or_insert_with(|| ReplayDir {
        staged_entries: BTreeMap::new(),
        durable_entries: BTreeMap::new(),
        entry_durable_since_us: BTreeMap::new(),
    });
    dir.durable_entries = dir.staged_entries.clone();
    if !is_synthetic {
        let current = dir.durable_entries.clone();
        dir.entry_durable_since_us
            .retain(|(name, ino), _| current.get(name) == Some(ino));
        for (name, ino) in current {
            dir.entry_durable_since_us
                .entry((name, ino))
                .or_insert(t_us);
        }
        maybe_record_pub_snapshot(t_us, crash_epoch, cfg, inodes, dirs, pub_snapshots);
    }
}

fn maybe_record_pub_snapshot(
    t_us: u64,
    crash_epoch: u32,
    cfg: &NodeConfig,
    inodes: &BTreeMap<u64, ReplayInode>,
    dirs: &BTreeMap<u64, ReplayDir>,
    pub_snapshots: &mut Vec<DirPubSnapshot>,
) {
    let root_durable = dirs
        .get(&ROOT_INODE)
        .map(|d| d.durable_entries.clone())
        .unwrap_or_default();
    let aof_dir_inode = resolve_durable_dir_inode(dirs, &cfg.aof_dirname);
    let aof_dir_durable = aof_dir_inode
        .and_then(|ino| dirs.get(&ino))
        .map(|d| d.durable_entries.clone())
        .unwrap_or_default();
    let manifest_fsync_t = aof_dir_durable
        .get("appendonly.aof.manifest")
        .and_then(|m_ino| inodes.get(m_ino))
        .and_then(|m| m.fsync_milestones.first().map(|&(_, t, _)| t));

    pub_snapshots.push(DirPubSnapshot {
        t_us,
        crash_epoch,
        root_durable_entries: root_durable,
        aof_dir_inode,
        aof_dir_durable_entries: aof_dir_durable,
        manifest_fsync_t,
    });
}

fn resolve_staged_dir_inode(dirs: &BTreeMap<u64, ReplayDir>, dir_path: &str) -> Option<u64> {
    if dir_path.is_empty() {
        return Some(ROOT_INODE);
    }
    let mut cur = ROOT_INODE;
    for seg in dir_path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        cur = *dirs.get(&cur)?.staged_entries.get(seg)?;
    }
    Some(cur)
}

fn resolve_durable_dir_inode(dirs: &BTreeMap<u64, ReplayDir>, dir_path: &str) -> Option<u64> {
    if dir_path.is_empty() {
        return Some(ROOT_INODE);
    }
    let mut cur = ROOT_INODE;
    for seg in dir_path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        cur = *dirs.get(&cur)?.durable_entries.get(seg)?;
    }
    Some(cur)
}

fn resolve_durable_dir_from_map(
    durable_dirs: &BTreeMap<u64, BTreeMap<String, u64>>,
    dir_path: &str,
) -> Option<u64> {
    if dir_path.is_empty() {
        return Some(ROOT_INODE);
    }
    let mut cur = ROOT_INODE;
    for seg in dir_path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        cur = *durable_dirs.get(&cur)?.get(seg)?;
    }
    Some(cur)
}

fn find_dir_holding_staged_entry(
    dirs: &BTreeMap<u64, ReplayDir>,
    leaf: &str,
    ino: u64,
) -> Option<u64> {
    for (&dir_ino, dir) in dirs {
        if dir.staged_entries.get(leaf) == Some(&ino) {
            return Some(dir_ino);
        }
    }
    None
}

fn record_inode_path(
    inode_paths: &mut BTreeMap<u64, Vec<(u64, u32, String)>>,
    ino: u64,
    t_us: u64,
    crash_epoch: u32,
    norm: &str,
) {
    if norm.is_empty() {
        return;
    }
    let list = inode_paths.entry(ino).or_default();
    if list.last().is_none_or(|(_, _, prev)| prev != norm) {
        list.push((t_us, crash_epoch, norm.to_owned()));
    }
}

fn collect_durable_files(
    inodes: &BTreeMap<u64, ReplayInode>,
    dirs: &BTreeMap<u64, ReplayDir>,
) -> BTreeMap<String, (u64, u64)> {
    let mut out = BTreeMap::new();
    let mut visited = BTreeSet::new();
    collect_durable_files_rec(ROOT_INODE, "", inodes, dirs, &mut visited, &mut out);
    out
}

fn collect_durable_files_rec(
    dir_ino: u64,
    prefix: &str,
    inodes: &BTreeMap<u64, ReplayInode>,
    dirs: &BTreeMap<u64, ReplayDir>,
    visited: &mut BTreeSet<u64>,
    out: &mut BTreeMap<String, (u64, u64)>,
) {
    if !visited.insert(dir_ino) {
        return;
    }
    let Some(dir) = dirs.get(&dir_ino) else {
        return;
    };
    for (name, &child_ino) in &dir.durable_entries {
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let is_dir =
            dirs.contains_key(&child_ino) || inodes.get(&child_ino).is_some_and(|n| n.is_dir);
        if is_dir {
            collect_durable_files_rec(child_ino, &rel, inodes, dirs, visited, out);
        } else if let Some(file) = inodes.get(&child_ino) {
            out.insert(rel, (child_ino, file.durable_size));
        }
    }
}

fn durable_reachable_inodes(dirs: &BTreeMap<u64, ReplayDir>) -> BTreeSet<u64> {
    let mut reachable = BTreeSet::new();
    let mut stack = vec![ROOT_INODE];
    while let Some(ino) = stack.pop() {
        if !reachable.insert(ino) {
            continue;
        }
        if let Some(dir) = dirs.get(&ino) {
            for &child in dir.durable_entries.values() {
                if !reachable.contains(&child) {
                    stack.push(child);
                }
            }
        }
    }
    reachable
}

fn record_crash_path_resets(
    t_us: u64,
    new_epoch: u32,
    inodes: &BTreeMap<u64, ReplayInode>,
    dirs: &BTreeMap<u64, ReplayDir>,
    path_timeline: &mut PathTimeline,
) {
    let surviving = collect_durable_files(inodes, dirs);
    let known_paths: Vec<String> = path_timeline.keys().cloned().collect();
    for path in known_paths {
        let now_ino = surviving.get(&path).map(|&(ino, _)| ino);
        if let Some(list) = path_timeline.get_mut(&path) {
            let prev = list.last().and_then(|&(_, _, o)| o);
            if prev != now_ino {
                list.push((t_us, new_epoch, now_ino));
            }
        }
    }
    for (path, (ino, _)) in surviving {
        let list = path_timeline.entry(path).or_default();
        if list.last().and_then(|&(_, _, o)| o) != Some(ino) {
            list.push((t_us, new_epoch, Some(ino)));
        }
    }
}

fn resolve_staged_inode_at(
    disk: &DiskReplayState,
    raw_path: &str,
    aof_dirname: &str,
    t_us: u64,
    crash_epoch: u32,
) -> Option<u64> {
    let norm = normalize_rel_path(raw_path);
    if let Some(ino) = resolve_path_timeline(&disk.path_timeline, &norm, t_us, crash_epoch) {
        return Some(ino);
    }
    if !norm.contains('/') && !aof_dirname.is_empty() {
        let with_dir = format!("{aof_dirname}/{norm}");
        if let Some(ino) = resolve_path_timeline(&disk.path_timeline, &with_dir, t_us, crash_epoch)
        {
            return Some(ino);
        }
    }
    None
}

fn resolve_path_timeline(
    timeline: &PathTimeline,
    norm_path: &str,
    t_us: u64,
    crash_epoch: u32,
) -> Option<u64> {
    let entries = timeline.get(norm_path)?;
    // Prefer latest entry at or before t_us within crash_epoch (or earlier surviving epoch).
    let mut best: Option<u64> = None;
    for &(ev_t, ev_ep, ino_opt) in entries {
        if ev_ep > crash_epoch {
            break;
        }
        if ev_ep == crash_epoch && ev_t > t_us {
            break;
        }
        best = ino_opt;
    }
    if best.is_some() {
        return best;
    }
    // Fallback for slight timestamp skew: earliest Some(ino) in the same crash_epoch.
    for &(_, ev_ep, ino_opt) in entries {
        if ev_ep == crash_epoch {
            if let Some(ino) = ino_opt {
                return Some(ino);
            }
        }
    }
    None
}

fn resolve_snapshot_origin_inode(
    disk: &DiskReplayState,
    snap: &RawLifecycleSnapshot,
    crash_epoch: u32,
    already_claimed: &BTreeMap<u64, SnapshotOrigin>,
) -> Option<u64> {
    // Pass 1: search exact candidate paths in inode_paths within crash_epoch.
    let mut best: Option<(u64, u64)> = None; // (distance_us, ino)
    for (&ino, paths) in &disk.inode_paths {
        if disk.inodes.get(&ino).is_some_and(|n| n.is_dir) {
            continue;
        }
        for (ev_t, ev_ep, p) in paths {
            if *ev_ep != crash_epoch {
                continue;
            }
            if !snap.candidate_paths.iter().any(|c| c == p) {
                continue;
            }
            let valid_dir = if snap.before_t_us {
                *ev_t <= snap.t_us
            } else {
                // Fork child opens temp file shortly after fork (or at same tick).
                *ev_t >= snap.t_us || snap.t_us.saturating_sub(*ev_t) <= 5_000
            };
            if !valid_dir {
                continue;
            }
            let dist = ev_t.abs_diff(snap.t_us);
            let penalty = if already_claimed.contains_key(&ino) {
                1_000_000_000u64
            } else {
                0
            };
            let score = dist.saturating_add(penalty);
            if best.is_none_or(|(b_score, _)| score < b_score) {
                best = Some((score, ino));
            }
        }
    }
    if let Some((_, ino)) = best {
        return Some(ino);
    }

    // Pass 2: fallback via path_timeline on candidate paths.
    for cand in &snap.candidate_paths {
        if let Some(ino) = resolve_path_timeline(&disk.path_timeline, cand, snap.t_us, crash_epoch)
        {
            return Some(ino);
        }
    }
    None
}

/// Returns `true` iff `path` matches Valkey's replica disk-backed FULLRESYNC temp filename
/// (`src/replication.c:4915`: `snprintf(..., "temp-%d.%ld.rdb", unixtime, pid)`), distinguishing
/// it from local synchronous `SAVE` (`src/rdb.c:1816`: `"temp-%d.rdb"`) and forkless disk saves
/// (`src/forkless.c:767`: `"temp-forkless-%d-%lld.rdb"`).
fn is_replica_sync_temp_rdb(path: &str) -> bool {
    let Some(mid) = path
        .strip_prefix("temp-")
        .and_then(|s| s.strip_suffix(".rdb"))
    else {
        return false;
    };
    let Some((ts, pid)) = mid.split_once('.') else {
        return false;
    };
    !ts.is_empty()
        && !pid.is_empty()
        && ts.bytes().all(|b| b.is_ascii_digit())
        && pid.bytes().all(|b| b.is_ascii_digit())
}

/// Identifies durable `dump.rdb` inodes written via replica disk-backed `FULLRESYNC`
/// (`temp-<unixtime>.<pid>.rdb -> dump.rdb`, `src/replication.c:4915`) where SIGKILL killed the
/// replica inside `rdbLoad()` before `replicaAfterLoadPrimaryRDB()` could emit
/// `DST_TRACE_REPL_SYNC(full_sync=true)`, and the subsequent boot loaded that RDB with
/// `BootMode::Rdb` revealing the exact `(replid, repl_offset)` stored in the RDB's AUX fields.
///
/// Returns `(boot_id, inode, next_boot_replid, next_boot_repl_offset, rename_t_us)` tuples.
fn find_crashed_unlogged_replica_sync_rdbs(
    cfg: &NodeConfig,
    raw_boots: &[RawBoot],
    repl_syncs: &[ReplSyncRecord],
    disk: &DiskReplayState,
) -> Vec<CrashedReplicaSyncRdb> {
    if !disk.has_events || cfg.appendonly || raw_boots.len() < 2 {
        return Vec::new();
    }
    let norm_rdb = normalize_rel_path(&cfg.rdb_filename);
    let mut crash_checkpoints: Vec<&SimDiskCheckpoint> = disk
        .checkpoints
        .iter()
        .filter(|cp| cp.crash_id.is_some())
        .collect();
    crash_checkpoints.sort_by_key(|cp| (cp.t_us, cp.crash_id.unwrap_or(0)));

    let mut out = Vec::new();
    for (b_idx, rb) in raw_boots.iter().enumerate() {
        let Some(nb) = raw_boots.get(b_idx + 1) else {
            break;
        };
        if nb.mode != BootMode::Rdb || nb.replid.is_empty() {
            continue;
        }
        let crashes_before = crash_checkpoints
            .iter()
            .filter(|cp| cp.t_us <= rb.t_us)
            .count();
        let epoch = crashes_before as u32;
        let Some(cp) = crash_checkpoints
            .iter()
            .find(|cp| cp.crash_epoch_before == epoch && cp.t_us >= rb.t_us)
        else {
            continue;
        };
        let Some(&ino) = cp
            .durable_dirs
            .get(&ROOT_INODE)
            .and_then(|r| r.get(&cfg.rdb_filename))
        else {
            continue;
        };
        let Some(paths) = disk.inode_paths.get(&ino) else {
            continue;
        };
        let mut saw_repl_temp = false;
        let mut rename_t: Option<u64> = None;
        for (ev_t, ev_ep, p) in paths {
            if *ev_ep != epoch || *ev_t < rb.t_us || *ev_t > cp.t_us {
                continue;
            }
            if is_replica_sync_temp_rdb(p) {
                saw_repl_temp = true;
            }
            if saw_repl_temp && *p == norm_rdb {
                rename_t = Some(*ev_t);
            }
        }
        let Some(ren_t) = rename_t else {
            continue;
        };
        let already_logged = repl_syncs
            .iter()
            .any(|rs| rs.boot_id == rb.boot_id && rs.full_sync && rs.t_us >= ren_t);
        if !already_logged {
            out.push(CrashedReplicaSyncRdb {
                boot_id: rb.boot_id,
                inode: ino,
                next_boot_replid: nb.replid.clone(),
                next_boot_repl_offset: nb.repl_offset,
                rename_t_us: ren_t,
            });
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_node_timeline(
    run: &LoadedRun,
    node_id: &str,
    cfg: &NodeConfig,
    fsync_changes: &[(u64, u64, String)],
    aof_changes: &[(u64, u64, bool)],
    raw_boots: &[RawBoot],
    role_changes: &[RoleChangeRecord],
    repl_syncs: &[ReplSyncRecord],
    cluster_configs: &[ClusterConfigRecord],
    eventloop_states: &[EventLoopStateSample],
    full_sync_states: &BTreeMap<(u32, u64), KvState>,
    crashed_full_sync_rdb_states: &BTreeMap<(u32, u64), KvState>,
    disk: &DiskReplayState,
    custom_models: &[&dyn CustomCommandModel],
    issues: &mut Vec<PersistenceIssue>,
) -> NodeTimeline {
    // Partition checkpoints into ordered crashes and optional final snapshot.
    let mut crash_checkpoints: Vec<&SimDiskCheckpoint> = disk
        .checkpoints
        .iter()
        .filter(|cp| cp.crash_id.is_some())
        .collect();
    crash_checkpoints.sort_by_key(|cp| (cp.t_us, cp.crash_id.unwrap_or(0)));
    let final_checkpoint: Option<&SimDiskCheckpoint> =
        disk.checkpoints.iter().find(|cp| cp.crash_id.is_none());

    // Map each boot to its crash_epoch, crash_before, and end_t_us.
    let mut boot_crash_epoch: BTreeMap<u32, u32> = BTreeMap::new();
    let mut boot_crash_before: BTreeMap<u32, Option<u32>> = BTreeMap::new();
    let mut boot_end_t_us: BTreeMap<u32, Option<u64>> = BTreeMap::new();

    for (b_idx, rb) in raw_boots.iter().enumerate() {
        let crashes_before_count = crash_checkpoints
            .iter()
            .filter(|cp| cp.t_us <= rb.t_us)
            .count();
        let epoch = crashes_before_count as u32;
        let crash_before = if b_idx == 0 || crashes_before_count == 0 {
            None
        } else {
            crash_checkpoints
                .get(crashes_before_count - 1)
                .and_then(|cp| cp.crash_id)
        };
        let end_t = crash_checkpoints
            .iter()
            .find(|cp| cp.crash_epoch_before == epoch && cp.t_us >= rb.t_us)
            .map(|cp| cp.t_us);
        boot_crash_epoch.insert(rb.boot_id, epoch);
        boot_crash_before.insert(rb.boot_id, crash_before);
        boot_end_t_us.insert(rb.boot_id, end_t);
    }

    // Assign boot_id to each disk error based on boot time windows.
    let disk_errors: Vec<(u32, u64, SimDiskOp, i32)> = disk
        .raw_errors
        .iter()
        .map(|&(t_us, op, errno)| {
            let mut bid = raw_boots.first().map_or(1, |b| b.boot_id);
            for rb in raw_boots {
                if rb.t_us <= t_us {
                    bid = rb.boot_id;
                }
            }
            (bid, t_us, op, errno)
        })
        .collect();

    let mut boots: Vec<BootRecord> = Vec::new();
    let mut units: Vec<ExecutionUnit> = Vec::new();
    let mut eu_by_id: BTreeMap<ExecutionUnitId, usize> = BTreeMap::new();
    let mut states: Vec<KvState> = Vec::new();
    let mut boot_start_state_idx: BTreeMap<u32, usize> = BTreeMap::new();
    let mut full_sync_state_indices: BTreeMap<(u32, u64), usize> = BTreeMap::new();
    let mut node_repl_syncs: Vec<ReplSyncRecord> = repl_syncs.to_vec();
    let mut snapshots: Vec<DurableSnapshot> = Vec::new();

    // Per-boot surviving EUs / full-syncs loaded at boot start, and per-(boot_id, seq) state index.
    let mut boot_surviving_eus: BTreeMap<u32, BTreeSet<ExecutionUnitId>> = BTreeMap::new();
    let mut boot_covered_full_syncs: BTreeMap<u32, BTreeSet<(u32, u64)>> = BTreeMap::new();
    let mut boot_crash_surviving_eus: BTreeMap<u32, BTreeSet<ExecutionUnitId>> = BTreeMap::new();
    let mut boot_eu_ranges: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
    let mut snapshot_origins: BTreeMap<u64, SnapshotOrigin> = BTreeMap::new();
    let mut processed_crashes: BTreeSet<u32> = BTreeSet::new();
    let mut allowed_torn_files: BTreeSet<(u64, u64, String)> = BTreeSet::new();
    let mut last_crash_snapshot: Option<DurableSnapshot> = None;

    if raw_boots.is_empty() {
        states.push(KvState::new(cfg.dbnum));
        boot_start_state_idx.insert(1, 0);
    }

    for (b_idx, rb) in raw_boots.iter().enumerate() {
        let epoch = boot_crash_epoch[&rb.boot_id];
        let crash_before = boot_crash_before[&rb.boot_id];
        let end_t_us = boot_end_t_us[&rb.boot_id];

        // Determine boot starting state and surviving EUs / full-syncs from prior crash (or empty).
        let (mut start_state, start_eus, start_full_syncs) = if b_idx == 0 {
            (KvState::new(cfg.dbnum), BTreeSet::new(), BTreeSet::new())
        } else if let Some(cid) = crash_before {
            if let Some(snap) = snapshots.iter().find(|s| s.crash_id == Some(cid)) {
                (
                    snap.predicted_state.clone(),
                    snap.surviving_eus.clone(),
                    snap.covered_full_syncs.clone(),
                )
            } else if let Some(snap) = &last_crash_snapshot {
                (
                    snap.predicted_state.clone(),
                    snap.surviving_eus.clone(),
                    snap.covered_full_syncs.clone(),
                )
            } else {
                (KvState::new(cfg.dbnum), BTreeSet::new(), BTreeSet::new())
            }
        } else if !disk.has_events {
            // Pure synthetic multi-boot test without simdisk events.
            if rb.mode == BootMode::Empty {
                (KvState::new(cfg.dbnum), BTreeSet::new(), BTreeSet::new())
            } else {
                let carried = states
                    .last()
                    .cloned()
                    .unwrap_or_else(|| KvState::new(cfg.dbnum));
                let carried_eus: BTreeSet<ExecutionUnitId> =
                    units.iter().map(|u| u.id.clone()).collect();
                let carried_fs: BTreeSet<(u32, u64)> =
                    full_sync_state_indices.keys().copied().collect();
                (carried, carried_eus, carried_fs)
            }
        } else {
            (KvState::new(cfg.dbnum), BTreeSet::new(), BTreeSet::new())
        };

        // Finding #1: Valkey never purges expired keys during `BootMode::Aof` load
        // (`src/rdb.c:4154` guards skipping with `!(rdbflags & RDBFLAGS_AOF_PREAMBLE)` and
        // `src/expire.c:668-675` skips deletion while `server.loading`).
        // On `BootMode::Rdb` primary startup (`src/rdb.c:4152`), `rdbLoadRio` checks expiry
        // against load-start wall time (~`boot_spawn`), slightly earlier than `DST_TRACE_BOOT`
        // (`rb.wall_ms`). Keep any key that survived `rdbLoadRio` and is subsequently removed by
        // an internal expiry deletion in this boot before being recreated.
        if b_idx > 0 && rb.role == NodeRole::Primary && rb.mode == BootMode::Rdb {
            let keep_internal_deleted = collect_boot_pre_write_internal_deletes(&rb.eus);
            purge_rdb_load_expired(&mut start_state, rb.wall_ms, &keep_internal_deleted);
        }

        let start_idx = states.len();
        states.push(start_state.clone());
        boot_start_state_idx.insert(rb.boot_id, start_idx);
        boot_surviving_eus.insert(rb.boot_id, start_eus);
        boot_covered_full_syncs.insert(rb.boot_id, start_full_syncs);

        // Finding #5: register SnapshotOrigin for boot-created base AOF/RDB file if unseen.
        if disk.has_events {
            if let Some(base_path) = &rb.aof_base_file {
                if let Some(ino_b) =
                    resolve_staged_inode_at(disk, base_path, &cfg.aof_dirname, rb.t_us, epoch)
                {
                    snapshot_origins.entry(ino_b).or_insert_with(|| {
                        let sz = disk.inodes.get(&ino_b).and_then(|n| {
                            n.last_fsynced_size.or(if n.durable_size > 0 {
                                Some(n.durable_size)
                            } else {
                                None
                            })
                        });
                        SnapshotOrigin {
                            boot_id: rb.boot_id,
                            cut_seq: 0,
                            size_at_close: sz,
                            override_state: None,
                            aof_rewrite_wall_window: None,
                        }
                    });
                }
            }
        }

        boots.push(BootRecord {
            boot_id: rb.boot_id,
            t_us: rb.t_us,
            wall_ms: rb.wall_ms,
            mode: rb.mode,
            run_id: rb.run_id.clone(),
            role: rb.role,
            aof_state: rb.aof_state,
            replid: rb.replid.clone(),
            repl_offset: rb.repl_offset,
            replid2: rb.replid2.clone(),
            second_replid_offset: rb.second_replid_offset,
            aof_base_file: rb.aof_base_file.clone(),
            aof_incr_files: rb.aof_incr_files.clone(),
            crash_before,
            end_t_us,
            start_state: start_state.clone(),
        });

        // Replay this boot's ExecutionUnits sequentially onto `cur_state`, interleaving any
        // `ReplSync { full_sync: true }` full-state resets in `seq` order.
        let mut cur_state = start_state;
        let eu_start = units.len();

        let mut boot_full_syncs: Vec<&ReplSyncRecord> = repl_syncs
            .iter()
            .filter(|rs| rs.boot_id == rb.boot_id && rs.full_sync)
            .collect();
        boot_full_syncs.sort_by_key(|rs| rs.seq);
        let mut fs_cursor = 0usize;

        for raw_eu in &rb.eus {
            while fs_cursor < boot_full_syncs.len()
                && boot_full_syncs[fs_cursor].seq < raw_eu.first_seq
            {
                let rs = boot_full_syncs[fs_cursor];
                fs_cursor += 1;
                if let Some(primary_st) = full_sync_states.get(&(rb.boot_id, rs.seq)) {
                    cur_state = primary_st.clone();
                    let rs_idx = states.len();
                    states.push(cur_state.clone());
                    full_sync_state_indices.insert((rb.boot_id, rs.seq), rs_idx);
                }
            }

            let mut touched_set: BTreeSet<(DbId, Vec<u8>)> = BTreeSet::new();
            let mut touched_all_db_set: BTreeSet<DbId> = BTreeSet::new();
            let mut touched_all_dbs = false;

            for sub in &raw_eu.records {
                if let Some(cmd_raw) = sub.argv.first() {
                    if let Some(cmd_str) = cmd_raw.as_str() {
                        if cmd_str.eq_ignore_ascii_case("FLUSHDB") {
                            touched_all_db_set.insert(sub.db);
                        } else if cmd_str.eq_ignore_ascii_case("FLUSHALL")
                            || cmd_str.eq_ignore_ascii_case("SWAPDB")
                        {
                            touched_all_dbs = true;
                        } else if cmd_str.eq_ignore_ascii_case("COPY") {
                            if let Some((dst_db, dst_key)) = parse_copy_dst(sub.db, &sub.argv[1..])
                            {
                                touched_set.insert((dst_db, dst_key));
                            }
                        } else if cmd_str.eq_ignore_ascii_case("MOVE") {
                            if let Some((dst_db, key)) = parse_move_dst(&sub.argv[1..]) {
                                touched_set.insert((dst_db, key));
                            }
                        }
                    }
                }
                match apply_propagated_argv(
                    &mut cur_state,
                    sub.db,
                    &sub.argv,
                    raw_eu.wall_ms,
                    custom_models,
                ) {
                    Ok(keys) => {
                        for k in keys {
                            touched_set.insert((sub.db, k));
                        }
                    }
                    Err(err) => {
                        issues.push(PersistenceIssue {
                            node_id: node_id.to_owned(),
                            snap_id: None,
                            code: "kv_model_replay_error",
                            message: format!(
                                "failed to replay propagated argv at boot_id={} seq={}: {err}",
                                rb.boot_id, sub.seq
                            ),
                            evidence: serde_json::json!({
                                "boot_id": rb.boot_id,
                                "seq": sub.seq,
                                "db": sub.db,
                                "argv": sub.argv,
                            }),
                        });
                    }
                }
            }

            let timeline_idx = states.len();
            states.push(cur_state.clone());

            let aof_inode = if disk.has_events {
                raw_eu.aof.as_ref().and_then(|a| {
                    resolve_staged_inode_at(disk, &a.file, &cfg.aof_dirname, raw_eu.t_us, epoch)
                })
            } else {
                None
            };

            let boot_end = boot_end_t_us.get(&rb.boot_id).copied().flatten();
            let appendfsync_mode = effective_appendfsync_at(
                &cfg.initial_appendfsync,
                fsync_changes,
                rb.t_us,
                boot_end,
                raw_eu.t_us,
            );
            let appendonly_on = effective_appendonly_at(
                cfg.appendonly,
                aof_changes,
                rb.t_us,
                boot_end,
                raw_eu.t_us,
                raw_eu.aof.is_some(),
            );

            let id = ExecutionUnitId {
                node_id: node_id.to_owned(),
                boot_id: rb.boot_id,
                eu_idx: raw_eu.eu_idx,
            };
            let u_idx = units.len();
            eu_by_id.insert(id.clone(), u_idx);
            units.push(ExecutionUnit {
                id,
                timeline_idx,
                first_seq: raw_eu.first_seq,
                last_seq: raw_eu.last_seq,
                t_us: raw_eu.t_us,
                wall_ms: raw_eu.wall_ms,
                cause: raw_eu.cause,
                conn_id: raw_eu.conn_id.clone(),
                wire_seq: raw_eu.wire_seq,
                aof: raw_eu.aof.clone(),
                repl: raw_eu.repl.clone(),
                aof_inode,
                records: raw_eu.records.clone(),
                touched_keys: touched_set.into_iter().collect(),
                touched_all_in_db: touched_all_db_set.into_iter().collect(),
                touched_all_dbs,
                durable_us: None,
                appendonly_on,
                appendfsync_mode,
            });
        }

        while fs_cursor < boot_full_syncs.len() {
            let rs = boot_full_syncs[fs_cursor];
            fs_cursor += 1;
            if let Some(primary_st) = full_sync_states.get(&(rb.boot_id, rs.seq)) {
                cur_state = primary_st.clone();
                let rs_idx = states.len();
                states.push(cur_state.clone());
                full_sync_state_indices.insert((rb.boot_id, rs.seq), rs_idx);
            }
        }

        let eu_end = units.len();
        boot_eu_ranges.insert(rb.boot_id, (eu_start, eu_end));

        // Register all SnapshotFork / RdbSave / ForklessComplete / ReplSync(full_sync) origins.
        if disk.has_events {
            // Register disk-backed FULLRESYNC RDB inodes (including `dump.rdb` later renamed
            // into `appendonlydir/appendonly.aof.<N>.base.rdb` by `restartAOFWithSyncRdb`) BEFORE
            // the synchronous-SAVE fallback scan below.
            let norm_rdb_fs = normalize_rel_path(&cfg.rdb_filename);
            let boot_end_fs = boot_end_t_us.get(&rb.boot_id).copied().flatten();
            let mut prev_rs_t = rb.t_us;
            let mut disk_rdb_full_sync_seqs: BTreeSet<u64> = BTreeSet::new();
            for rs in &boot_full_syncs {
                let mut best_ino: Option<(u64, u64)> = None;
                for (&ino, paths) in &disk.inode_paths {
                    if disk.inodes.get(&ino).is_some_and(|n| n.is_dir) {
                        continue;
                    }
                    let mut saw_temp = false;
                    let mut rdb_rename_t: Option<u64> = None;
                    for (ev_t, ev_ep, p) in paths {
                        if *ev_ep != epoch {
                            continue;
                        }
                        if *ev_t < prev_rs_t || boot_end_fs.is_some_and(|e| *ev_t > e) {
                            continue;
                        }
                        if is_replica_sync_temp_rdb(p) && *ev_t <= rs.t_us {
                            saw_temp = true;
                        }
                        if saw_temp && *p == norm_rdb_fs && *ev_t <= rs.t_us {
                            rdb_rename_t = Some(*ev_t);
                        }
                    }
                    if let Some(ren_t) = rdb_rename_t {
                        if best_ino.is_none_or(|(best_t, _)| ren_t >= best_t) {
                            best_ino = Some((ren_t, ino));
                        }
                    }
                }
                if let Some((_, ino)) = best_ino {
                    disk_rdb_full_sync_seqs.insert(rs.seq);
                    let sz = disk.inodes.get(&ino).and_then(|n| {
                        n.fsync_milestones
                            .iter()
                            .filter(|&&(_, _, ep)| ep == epoch)
                            .map(|&(sz, _, _)| sz)
                            .next_back()
                            .or(n.last_fsynced_size)
                    });
                    snapshot_origins.insert(
                        ino,
                        SnapshotOrigin {
                            boot_id: rb.boot_id,
                            cut_seq: rs.seq,
                            size_at_close: sz,
                            override_state: None,
                            aof_rewrite_wall_window: None,
                        },
                    );
                }
                prev_rs_t = rs.t_us;
            }

            for snap in &rb.snapshots {
                if let Some(ino) =
                    resolve_snapshot_origin_inode(disk, snap, epoch, &snapshot_origins)
                {
                    let mut effective_cut_seq = snap.cut_seq;
                    // Under dual-channel replication with diskless RDB load, when the RDB channel
                    // finishes loading before the main PSYNC handshake completes
                    // (`dualChannelSyncHandleRdbLoadCompletion` -> `server.repl_state < TRANSFER`),
                    // `replicaAfterLoadPrimaryRDB` invokes `restartAOFAfterSYNC` (forking
                    // `BGREWRITEAOF` on the newly loaded DB!) ~1 RTT before
                    // `dualChannelSyncHandlePsync` -> `establishPrimaryConnection` emits
                    // `DST_TRACE_REPL_SYNC(full_sync=true)`. Attribute that post-load AOF base
                    // fork to the immediately following full-sync cut when no mutations, role
                    // changes, or other syncs intervened.
                    if cfg.dual_channel_replication && snap.is_replica_aof_fork {
                        if let Some(rs) = boot_full_syncs
                            .iter()
                            .find(|rs| rs.seq > snap.cut_seq && rs.t_us >= snap.t_us)
                        {
                            let disk_rdb_reused = disk_rdb_full_sync_seqs.contains(&rs.seq);
                            let has_later_aof_fork_before_rs = rb.snapshots.iter().any(|other| {
                                other.is_replica_aof_fork
                                    && other.cut_seq > snap.cut_seq
                                    && other.cut_seq < rs.seq
                            });
                            let has_intervening_eu = units[eu_start..eu_end]
                                .iter()
                                .any(|eu| eu.first_seq > snap.cut_seq && eu.first_seq < rs.seq);
                            let has_intervening_role = role_changes.iter().any(|rc| {
                                rc.boot_id == rb.boot_id && rc.seq > snap.cut_seq && rc.seq < rs.seq
                            });
                            let has_intervening_sync = repl_syncs.iter().any(|other| {
                                other.boot_id == rb.boot_id
                                    && other.seq > snap.cut_seq
                                    && other.seq < rs.seq
                            });
                            if !disk_rdb_reused
                                && !has_later_aof_fork_before_rs
                                && !has_intervening_eu
                                && !has_intervening_role
                                && !has_intervening_sync
                            {
                                effective_cut_seq = rs.seq;
                            }
                        }
                    }
                    let sz = disk.inodes.get(&ino).and_then(|n| {
                        n.fsync_milestones
                            .iter()
                            .filter(|&&(_, _, ep)| ep == epoch)
                            .map(|&(sz, _, _)| sz)
                            .next_back()
                            .or(n.last_fsynced_size)
                    });
                    snapshot_origins.insert(
                        ino,
                        SnapshotOrigin {
                            boot_id: rb.boot_id,
                            cut_seq: effective_cut_seq,
                            size_at_close: sz,
                            override_state: None,
                            aof_rewrite_wall_window: snap.aof_rewrite_wall_window,
                        },
                    );
                }
            }

            // Register disk-backed replica FULLRESYNC RDBs (`temp-<ts>.<pid>.rdb -> dump.rdb`)
            // that became durable before a mid-`rdbLoad` SIGKILL preempted `DST_TRACE_REPL_SYNC`.
            for (&(c_boot_id, ino), st) in crashed_full_sync_rdb_states {
                if c_boot_id != rb.boot_id || snapshot_origins.contains_key(&ino) {
                    continue;
                }
                let sz = disk.inodes.get(&ino).and_then(|n| {
                    n.fsync_milestones
                        .iter()
                        .filter(|&&(_, _, ep)| ep == epoch)
                        .map(|&(sz, _, _)| sz)
                        .next_back()
                        .or(n.last_fsynced_size)
                });
                snapshot_origins.insert(
                    ino,
                    SnapshotOrigin {
                        boot_id: rb.boot_id,
                        cut_seq: 0,
                        size_at_close: sz,
                        override_state: Some(st.clone()),
                        aof_rewrite_wall_window: None,
                    },
                );
            }

            // Recover synchronous `SAVE` RDB origins when SIGKILL arrives after `simdisk`
            // completes `rename(temp-<pid>.rdb, dump.rdb)` / `fsync_dir` but before `valkey-server`
            // receives the RPC reply and logs `DST_TRACE_RDB_SAVE`. Because synchronous `SAVE`
            // blocks the main thread from `open(temp-*.rdb)` through `rename`, no mutations execute
            // after `open_t_us`, so `cut_seq` is the highest trace `seq` emitted at `<= open_t_us`.
            // Exclude replica sync temp files (`temp-<unixtime>.<pid>.rdb`) which contain a
            // primary's FULLRESYNC snapshot rather than this node's pre-sync local state.
            let norm_rdb = normalize_rel_path(&cfg.rdb_filename);
            let boot_end = boot_end_t_us.get(&rb.boot_id).copied().flatten();
            for (&ino, paths) in &disk.inode_paths {
                if snapshot_origins.contains_key(&ino)
                    || disk.inodes.get(&ino).is_some_and(|n| n.is_dir)
                {
                    continue;
                }
                let mut open_temp_t: Option<u64> = None;
                let mut renamed_to_rdb = false;
                for (ev_t, ev_ep, p) in paths {
                    if *ev_ep != epoch {
                        continue;
                    }
                    if *ev_t < rb.t_us || boot_end.is_some_and(|e| *ev_t > e) {
                        continue;
                    }
                    if open_temp_t.is_none()
                        && p.starts_with("temp-")
                        && p.ends_with(".rdb")
                        && !is_replica_sync_temp_rdb(p)
                    {
                        open_temp_t = Some(*ev_t);
                    }
                    if open_temp_t.is_some() && *p == norm_rdb {
                        renamed_to_rdb = true;
                    }
                }
                if let (Some(open_t), true) = (open_temp_t, renamed_to_rdb) {
                    let cut_seq = units[eu_start..eu_end]
                        .iter()
                        .filter(|eu| eu.t_us <= open_t)
                        .map(|eu| eu.last_seq)
                        .max()
                        .unwrap_or(1);
                    let sz = disk.inodes.get(&ino).and_then(|n| {
                        n.fsync_milestones
                            .iter()
                            .filter(|&&(_, _, ep)| ep == epoch)
                            .map(|&(sz, _, _)| sz)
                            .next_back()
                            .or(n.last_fsynced_size)
                    });
                    snapshot_origins.insert(
                        ino,
                        SnapshotOrigin {
                            boot_id: rb.boot_id,
                            cut_seq,
                            size_at_close: sz,
                            override_state: None,
                            aof_rewrite_wall_window: None,
                        },
                    );
                }
            }

            // Compute exact per-EU `durable_us` for this boot's EUs within `epoch`.
            for eu in &mut units[eu_start..eu_end] {
                eu.durable_us = compute_eu_durable_us(eu, epoch, cfg, disk, &snapshot_origins);
            }

            // Compute exact `durable_us` for `ReplSync { full_sync: true }` cuts within `epoch`.
            for rs in &mut node_repl_syncs {
                if rs.boot_id == rb.boot_id && rs.full_sync {
                    rs.durable_us = compute_seq_snap_durable_us(
                        rb.boot_id,
                        rs.seq,
                        epoch,
                        cfg,
                        disk,
                        &snapshot_origins,
                    );
                }
            }
        } else {
            for rs in &mut node_repl_syncs {
                if rs.boot_id == rb.boot_id && rs.full_sync {
                    rs.durable_us = Some(rs.t_us);
                }
            }
        }

        // Reconstruct any Crash checkpoints that occurred at the end of this boot.
        let next_boot_t = raw_boots.get(b_idx + 1).map(|nb| nb.t_us);
        for cp in &crash_checkpoints {
            let cid = cp.crash_id.unwrap_or(0);
            if processed_crashes.contains(&cid) {
                continue;
            }
            let belongs_here = cp.crash_epoch_before == epoch
                || next_boot_t.is_some_and(|nt| cp.t_us <= nt)
                || next_boot_t.is_none();
            if belongs_here {
                processed_crashes.insert(cid);
                let dur_snap = reconstruct_checkpoint_snapshot(
                    run,
                    node_id,
                    cfg,
                    cp,
                    rb.boot_id,
                    &units,
                    &states,
                    &boot_start_state_idx,
                    &full_sync_state_indices,
                    &boot_surviving_eus,
                    &boot_covered_full_syncs,
                    &boot_crash_surviving_eus,
                    &boot_eu_ranges,
                    &snapshot_origins,
                    &mut allowed_torn_files,
                    custom_models,
                    issues,
                );
                boot_crash_surviving_eus.insert(rb.boot_id, dur_snap.surviving_eus.clone());
                last_crash_snapshot = Some(dur_snap.clone());
                snapshots.push(dur_snap);
            }
        }
    }

    let last_boot_id = raw_boots.last().map_or(1, |b| b.boot_id);

    // Reconstruct any remaining Crash checkpoints (e.g. if no Boot records existed).
    for cp in &crash_checkpoints {
        let cid = cp.crash_id.unwrap_or(0);
        if processed_crashes.insert(cid) {
            let dur_snap = reconstruct_checkpoint_snapshot(
                run,
                node_id,
                cfg,
                cp,
                last_boot_id,
                &units,
                &states,
                &boot_start_state_idx,
                &full_sync_state_indices,
                &boot_surviving_eus,
                &boot_covered_full_syncs,
                &boot_crash_surviving_eus,
                &boot_eu_ranges,
                &snapshot_origins,
                &mut allowed_torn_files,
                custom_models,
                issues,
            );
            snapshots.push(dur_snap);
        }
    }

    // Reconstruct final snapshot if present.
    if let Some(cp) = final_checkpoint {
        let dur_snap = reconstruct_checkpoint_snapshot(
            run,
            node_id,
            cfg,
            cp,
            last_boot_id,
            &units,
            &states,
            &boot_start_state_idx,
            &full_sync_state_indices,
            &boot_surviving_eus,
            &boot_covered_full_syncs,
            &boot_crash_surviving_eus,
            &boot_eu_ranges,
            &snapshot_origins,
            &mut allowed_torn_files,
            custom_models,
            issues,
        );
        snapshots.push(dur_snap);
    }

    let nodes_conf_name = run
        .schedule
        .topology
        .nodes
        .iter()
        .find(|n| n.node_id == node_id)
        .and_then(|n| {
            n.valkey_config
                .iter()
                .find(|(k, v)| k.eq_ignore_ascii_case("cluster-config-file") && !v.is_empty())
                .and_then(|(_, v)| v.last())
                .map(|s| normalize_rel_path(s))
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "nodes.conf".to_owned());
    let resolved_cluster_configs =
        resolve_cluster_config_durability(cluster_configs, &nodes_conf_name, disk);

    NodeTimeline {
        node_id: node_id.to_owned(),
        dbnum: cfg.dbnum,
        appendonly: cfg.appendonly,
        aof_dirname: cfg.aof_dirname.clone(),
        rdb_filename: cfg.rdb_filename.clone(),
        maxmemory: cfg.maxmemory,
        boots,
        role_changes: role_changes.to_vec(),
        repl_syncs: node_repl_syncs,
        cluster_configs: resolved_cluster_configs,
        eventloop_states: eventloop_states.to_vec(),
        units,
        eu_by_id,
        states,
        boot_start_state_idx,
        full_sync_state_indices,
        snapshots,
        disk_errors,
    }
}

fn resolve_cluster_config_durability(
    cluster_configs: &[ClusterConfigRecord],
    nodes_conf_name: &str,
    disk: &DiskReplayState,
) -> Vec<ClusterConfigRecord> {
    let mut out = cluster_configs.to_vec();
    if !disk.has_events || out.is_empty() {
        return out;
    }
    let path_hist = disk.path_timeline.get(nodes_conf_name);
    for idx in 0..out.len() {
        let boot_id = out[idx].boot_id;
        let t_us = out[idx].t_us;
        let use_bio = out[idx].use_bio;
        let do_fsync = out[idx].do_fsync;
        let crash_epoch = boot_id.saturating_sub(1);

        // Next cluster_config timestamp in the same boot bounds BIO saves.
        let next_t = out
            .get(idx + 1)
            .filter(|n| n.boot_id == boot_id)
            .map(|n| n.t_us);

        let staged_ino = path_hist.and_then(|entries| {
            if use_bio {
                entries
                    .iter()
                    .find(|(ev_t, ep, ino)| {
                        *ep == crash_epoch
                            && *ev_t >= t_us
                            && next_t.is_none_or(|nt| *ev_t <= nt)
                            && ino.is_some()
                    })
                    .and_then(|(_, _, ino)| *ino)
            } else {
                entries
                    .iter()
                    .rev()
                    .find(|(ev_t, ep, ino)| *ep == crash_epoch && *ev_t <= t_us && ino.is_some())
                    .and_then(|(_, _, ino)| *ino)
            }
        });

        let mut durable_us: Option<u64> = None;
        if let Some(ino) = staged_ino {
            let file_fsync_t = disk.inodes.get(&ino).and_then(|ri| {
                ri.fsync_milestones
                    .iter()
                    .find(|(sz, _, ep)| *ep == crash_epoch && *sz > 0)
                    .map(|(_, ft, _)| *ft)
            });
            let dir_pub_t = disk
                .pub_snapshots
                .iter()
                .find(|ps| {
                    ps.crash_epoch == crash_epoch
                        && ps.root_durable_entries.get(nodes_conf_name) == Some(&ino)
                })
                .map(|ps| ps.t_us);
            if let (Some(ft), Some(pt)) = (file_fsync_t, dir_pub_t) {
                durable_us = Some(ft.max(pt));
            }
        } else if !use_bio && !do_fsync && crash_epoch > 0 {
            // Boot-time observation of an already-durable `nodes.conf` loaded from disk.
            let prev_had_nodes_conf = disk.checkpoints.iter().any(|cp| {
                cp.crash_epoch_before + 1 == crash_epoch
                    && cp.durable_files.contains_key(nodes_conf_name)
            });
            if prev_had_nodes_conf {
                durable_us = Some(t_us);
            }
        }
        out[idx].durable_us = durable_us;
    }
    out
}

fn parse_copy_dst(src_db: DbId, args: &[ByteStr]) -> Option<(DbId, Vec<u8>)> {
    if args.len() < 2 {
        return None;
    }
    let dst = args[1].as_bytes().to_vec();
    let mut dst_db = src_db;
    let mut i = 2;
    while i < args.len() {
        if args[i]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("DB"))
        {
            if let Some(d) = args
                .get(i + 1)
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|v| u32::try_from(v).ok())
            {
                dst_db = d;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    Some((dst_db, dst))
}

fn parse_move_dst(args: &[ByteStr]) -> Option<(DbId, Vec<u8>)> {
    if args.len() < 2 || args.len() > 3 {
        return None;
    }
    if args
        .get(2)
        .is_some_and(|t| !t.as_bytes().eq_ignore_ascii_case(b"REPLACE"))
    {
        return None;
    }
    let dst_db = parse_valkey_i64(args[1].as_bytes()).and_then(|v| u32::try_from(v).ok())?;
    Some((dst_db, args[0].as_bytes().to_vec()))
}

#[allow(clippy::too_many_arguments)]
fn state_and_eus_at(
    boot_id: u32,
    cut_seq: u64,
    dbnum: u32,
    units: &[ExecutionUnit],
    states: &[KvState],
    boot_start_state_idx: &BTreeMap<u32, usize>,
    full_sync_state_indices: &BTreeMap<(u32, u64), usize>,
    boot_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    boot_covered_full_syncs: &BTreeMap<u32, BTreeSet<(u32, u64)>>,
    boot_eu_ranges: &BTreeMap<u32, (usize, usize)>,
) -> (KvState, BTreeSet<ExecutionUnitId>, BTreeSet<(u32, u64)>) {
    let mut surviving = boot_surviving_eus
        .get(&boot_id)
        .cloned()
        .unwrap_or_default();
    let mut covered_full_syncs = boot_covered_full_syncs
        .get(&boot_id)
        .cloned()
        .unwrap_or_default();
    let start_state_idx = boot_start_state_idx.get(&boot_id).copied().unwrap_or(0);
    let mut chosen_state_idx = start_state_idx;
    let mut chosen_seq = 0u64;

    for (&(bid, rs_seq), &s_idx) in full_sync_state_indices {
        if bid == boot_id && rs_seq <= cut_seq {
            covered_full_syncs.insert((bid, rs_seq));
            if rs_seq >= chosen_seq {
                chosen_seq = rs_seq;
                chosen_state_idx = s_idx;
            }
        }
    }

    if let Some(&(eu_start, eu_end)) = boot_eu_ranges.get(&boot_id) {
        for eu in &units[eu_start..eu_end] {
            if eu.last_seq <= cut_seq {
                if eu.last_seq >= chosen_seq {
                    chosen_seq = eu.last_seq;
                    chosen_state_idx = eu.timeline_idx;
                }
                surviving.insert(eu.id.clone());
            } else {
                break;
            }
        }
    }

    let state = states
        .get(chosen_state_idx)
        .cloned()
        .unwrap_or_else(|| KvState::new(dbnum));
    (state, surviving, covered_full_syncs)
}

fn compute_eu_durable_us(
    eu: &ExecutionUnit,
    boot_epoch: u32,
    cfg: &NodeConfig,
    disk: &DiskReplayState,
    snapshot_origins: &BTreeMap<u64, SnapshotOrigin>,
) -> Option<u64> {
    let t_incr = compute_t_incr_us(eu, boot_epoch, cfg, disk);
    let t_snap = compute_seq_snap_durable_us(
        eu.id.boot_id,
        eu.last_seq,
        boot_epoch,
        cfg,
        disk,
        snapshot_origins,
    );
    match (t_incr, t_snap) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn compute_t_incr_us(
    eu: &ExecutionUnit,
    boot_epoch: u32,
    cfg: &NodeConfig,
    disk: &DiskReplayState,
) -> Option<u64> {
    let aof = eu.aof.as_ref()?;
    let inode_i = eu.aof_inode?;
    let node = disk.inodes.get(&inode_i)?;

    // 1. Earliest genuine fsync/fdatasync milestone covering `aof.end_off` within `boot_epoch`.
    let t_data = node
        .fsync_milestones
        .iter()
        .filter(|&&(_, _, ep)| ep == boot_epoch)
        .find(|&&(sz, _, _)| sz >= aof.end_off)
        .map(|&(_, t, _)| t)?;

    // 2. Earliest continuous durable directory + manifest publication time <= end of `boot_epoch`
    //    (requiring the manifest to have been fsynced at/after `node.first_seen_t_us` so stale
    //    pre-existing manifests cannot prematurely bless a newer incr file).
    let mut t_manifest: Option<u64> = None;
    for pub_snap in &disk.pub_snapshots {
        if pub_snap.crash_epoch > boot_epoch {
            break;
        }
        let aof_dir_published = pub_snap.aof_dir_inode.is_some()
            && pub_snap
                .manifest_fsync_t
                .is_some_and(|mf| mf >= node.first_seen_t_us)
            && pub_snap
                .aof_dir_durable_entries
                .iter()
                .any(|(name, &child_ino)| {
                    child_ino == inode_i
                        && !name.starts_with("temp-")
                        && (name.ends_with(".incr.aof") || name == &cfg.aof_filename)
                });
        let legacy_published =
            pub_snap.root_durable_entries.get(&cfg.aof_filename) == Some(&inode_i);
        if aof_dir_published {
            let tm = pub_snap.t_us.max(pub_snap.manifest_fsync_t.unwrap_or(0));
            t_manifest = t_manifest.or(Some(tm));
            if pub_snap.crash_epoch == boot_epoch && pub_snap.t_us >= t_data {
                break;
            }
        } else if legacy_published {
            t_manifest = t_manifest.or(Some(pub_snap.t_us));
            if pub_snap.crash_epoch == boot_epoch && pub_snap.t_us >= t_data {
                break;
            }
        } else if pub_snap.t_us < eu.t_us {
            // File was unlinked before this EU executed; reset continuous publication tracker.
            t_manifest = None;
        }
    }

    let tm = t_manifest?;
    Some(t_data.max(tm))
}

fn compute_seq_snap_durable_us(
    boot_id: u32,
    min_seq: u64,
    boot_epoch: u32,
    cfg: &NodeConfig,
    disk: &DiskReplayState,
    snapshot_origins: &BTreeMap<u64, SnapshotOrigin>,
) -> Option<u64> {
    let mut best: Option<u64> = None;

    for (&inode_s, orig) in snapshot_origins {
        if orig.boot_id != boot_id || orig.cut_seq < min_seq {
            continue;
        }
        let Some(node) = disk.inodes.get(&inode_s) else {
            continue;
        };

        let mut t_pub: Option<(u64, bool)> = None;
        for pub_snap in &disk.pub_snapshots {
            if pub_snap.crash_epoch != boot_epoch {
                continue;
            }
            if !cfg.appendonly {
                if pub_snap.root_durable_entries.get(&cfg.rdb_filename) == Some(&inode_s) {
                    t_pub = Some((pub_snap.t_us, false));
                    break;
                }
            } else if pub_snap.aof_dir_inode.is_some()
                && pub_snap
                    .manifest_fsync_t
                    .is_some_and(|mf| mf >= node.first_seen_t_us)
            {
                if let Some((name, _)) =
                    pub_snap
                        .aof_dir_durable_entries
                        .iter()
                        .find(|(name, &child_ino)| {
                            child_ino == inode_s
                                && !name.starts_with("temp-")
                                && name.contains(".base.")
                        })
                {
                    let is_resp_base_aof = name.ends_with(".base.aof");
                    t_pub = Some((
                        pub_snap.t_us.max(pub_snap.manifest_fsync_t.unwrap_or(0)),
                        is_resp_base_aof,
                    ));
                    break;
                }
            }
        }

        let Some((tp, is_resp_base_aof)) = t_pub else {
            continue;
        };
        // A RESP-only AOF rewrite (`aof-use-rdb-preamble no`) of an empty DB legitimately writes
        // and fsyncs a 0-byte `.base.aof` file; RDB files (`.rdb` / `.base.rdb`) always carry a
        // non-empty header, so require `sz >= 1` for everything except an unwritten 0-byte `.base.aof`.
        let empty_resp_base_ok = is_resp_base_aof
            && orig.size_at_close == Some(0)
            && node.write_ranges.is_empty()
            && node.staged_size == 0
            && !node.had_write_error;
        let min_sz = if empty_resp_base_ok {
            0
        } else {
            orig.size_at_close.unwrap_or(1).max(1)
        };
        let Some(t_data) = node
            .fsync_milestones
            .iter()
            .filter(|&&(_, _, ep)| ep == boot_epoch)
            .find(|&&(sz, _, _)| sz >= min_sz)
            .map(|&(_, t, _)| t)
        else {
            continue;
        };

        let t_total = t_data.max(tp);
        best = Some(best.map_or(t_total, |prev| prev.min(t_total)));
    }

    best
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_checkpoint_snapshot(
    run: &LoadedRun,
    node_id: &str,
    cfg: &NodeConfig,
    cp: &SimDiskCheckpoint,
    cp_boot_id: u32,
    units: &[ExecutionUnit],
    states: &[KvState],
    boot_start_state_idx: &BTreeMap<u32, usize>,
    full_sync_state_indices: &BTreeMap<(u32, u64), usize>,
    boot_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    boot_covered_full_syncs: &BTreeMap<u32, BTreeSet<(u32, u64)>>,
    boot_crash_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    boot_eu_ranges: &BTreeMap<u32, (usize, usize)>,
    snapshot_origins: &BTreeMap<u64, SnapshotOrigin>,
    allowed_torn_files: &mut BTreeSet<(u64, u64, String)>,
    custom_models: &[&dyn CustomCommandModel],
    issues: &mut Vec<PersistenceIssue>,
) -> DurableSnapshot {
    let snap_dir = run
        .snapshots
        .get(&(node_id.to_owned(), cp.snap_id.clone()))
        .map(|s| s.dir.clone());
    let mut allow_torn_final_incr = matches!(
        cp.crash_policy,
        Some(CrashPolicy::UnsyncedPrefix | CrashPolicy::SabotageDropDurableBytes { .. })
    );

    // Finding #7: verify every materialized snapshot file's SHA-256 against `simdisk_history.jsonl`
    // (`DurableFileEntry.sha256`) so same-length byte corruption is always caught.
    if let Some(dir) = &snap_dir {
        verify_snapshot_file_sha256s(node_id, cp, dir, issues);
    }

    let mut predicted_state = KvState::new(cfg.dbnum);
    let mut surviving_eus: BTreeSet<ExecutionUnitId> = BTreeSet::new();
    let mut covered_full_syncs: BTreeSet<(u32, u64)> = BTreeSet::new();
    let mut has_manifest_error = false;

    let root_entries = cp.durable_dirs.get(&ROOT_INODE);

    if !cfg.appendonly {
        // Case A: RDB-only mode.
        if let Some(&inode_r) = root_entries.and_then(|r| r.get(&cfg.rdb_filename)) {
            let size = cp
                .durable_files
                .get(&cfg.rdb_filename)
                .map_or(0, |&(_, sz)| sz);
            match snapshot_origins.get(&inode_r) {
                None => {
                    issues.push(PersistenceIssue {
                        node_id: node_id.to_owned(),
                        snap_id: Some(cp.snap_id.clone()),
                        code: "unknown_rdb_origin",
                        message: format!(
                            "durable RDB file `{}` (inode {inode_r}) has no matching SnapshotOrigin",
                            cfg.rdb_filename
                        ),
                        evidence: serde_json::json!({
                            "file": cfg.rdb_filename,
                            "inode": inode_r,
                            "size": size,
                        }),
                    });
                }
                Some(origin) => {
                    let allow_unfsynced = matches!(
                        cp.crash_policy,
                        Some(
                            CrashPolicy::UnsyncedPrefix
                                | CrashPolicy::SabotageDropDurableBytes { .. }
                        )
                    );
                    if size == 0 || (!allow_unfsynced && !cp.inode_fsynced_ever.contains(&inode_r))
                    {
                        issues.push(PersistenceIssue {
                            node_id: node_id.to_owned(),
                            snap_id: Some(cp.snap_id.clone()),
                            code: "unfsynced_rdb_snapshot",
                            message: format!(
                                "durable RDB file `{}` (inode {inode_r}) was not cleanly fsynced (size={size})",
                                cfg.rdb_filename
                            ),
                            evidence: serde_json::json!({
                                "file": cfg.rdb_filename,
                                "inode": inode_r,
                                "size": size,
                                "origin_boot": origin.boot_id,
                                "origin_cut_seq": origin.cut_seq,
                            }),
                        });
                    } else if matches!(
                        cp.crash_policy,
                        Some(CrashPolicy::SabotageDropDurableBytes { .. })
                    ) && origin.size_at_close.is_some_and(|s| size < s)
                    {
                        // Sabotaged truncated RDB is corrupted; leave empty so verification/invariants flag it.
                    } else if let Some(ref st) = origin.override_state {
                        predicted_state = st.clone();
                        surviving_eus = BTreeSet::new();
                        covered_full_syncs = BTreeSet::new();
                    } else {
                        let (st, eus, fs_cov) = state_and_eus_at(
                            origin.boot_id,
                            origin.cut_seq,
                            cfg.dbnum,
                            units,
                            states,
                            boot_start_state_idx,
                            full_sync_state_indices,
                            boot_surviving_eus,
                            boot_covered_full_syncs,
                            boot_eu_ranges,
                        );
                        predicted_state = st;
                        surviving_eus = eus;
                        covered_full_syncs = fs_cov;
                    }
                }
            }
        }
    } else {
        // Case B: AOF-only or hybrid AOF+RDB mode.
        let aof_dir_ino = resolve_durable_dir_from_map(&cp.durable_dirs, &cfg.aof_dirname);
        let aof_dir_entries = aof_dir_ino.and_then(|ino| cp.durable_dirs.get(&ino));
        let manifest_ino = aof_dir_entries.and_then(|d| d.get("appendonly.aof.manifest").copied());

        if let (Some(aof_entries), Some(m_ino)) = (aof_dir_entries, manifest_ino) {
            let manifest_rel = format!("{}/appendonly.aof.manifest", cfg.aof_dirname);
            let manifest_expected_size = cp
                .durable_files
                .get(&manifest_rel)
                .map(|&(_, sz)| sz)
                .unwrap_or(0);

            if let Some(dir) = &snap_dir {
                let manifest_path = dir.join(&cfg.aof_dirname).join("appendonly.aof.manifest");
                match fs::read(&manifest_path) {
                    Err(err) => {
                        has_manifest_error = true;
                        issues.push(PersistenceIssue {
                            node_id: node_id.to_owned(),
                            snap_id: Some(cp.snap_id.clone()),
                            code: "missing_manifest_file",
                            message: format!(
                                "durable manifest `{manifest_rel}` missing on disk: {err}"
                            ),
                            evidence: serde_json::json!({ "path": manifest_rel, "inode": m_ino }),
                        });
                    }
                    Ok(raw_manifest) => {
                        if raw_manifest.len() as u64 != manifest_expected_size
                            && !matches!(
                                cp.crash_policy,
                                Some(CrashPolicy::SabotageDropDurableBytes { .. })
                            )
                        {
                            issues.push(PersistenceIssue {
                                node_id: node_id.to_owned(),
                                snap_id: Some(cp.snap_id.clone()),
                                code: "manifest_size_mismatch",
                                message: format!(
                                    "manifest `{manifest_rel}` disk size {} != simdisk durable size {manifest_expected_size}",
                                    raw_manifest.len()
                                ),
                                evidence: serde_json::json!({
                                    "disk_size": raw_manifest.len(),
                                    "simdisk_size": manifest_expected_size,
                                }),
                            });
                        }

                        let text = String::from_utf8_lossy(&raw_manifest);
                        match parse_aof_manifest(&text) {
                            Err(msg) => {
                                has_manifest_error = true;
                                issues.push(PersistenceIssue {
                                    node_id: node_id.to_owned(),
                                    snap_id: Some(cp.snap_id.clone()),
                                    code: "manifest_parse_error",
                                    message: format!("failed to parse `{manifest_rel}`: {msg}"),
                                    evidence: serde_json::json!({ "path": manifest_rel }),
                                });
                            }
                            Ok(entries) => {
                                let mut base_entries = Vec::new();
                                let mut incr_entries = Vec::new();
                                for entry in entries {
                                    match entry.file_type {
                                        'b' => base_entries.push(entry),
                                        'i' => incr_entries.push(entry),
                                        'h' => {}
                                        _ => {}
                                    }
                                }

                                if base_entries.len() > 1 {
                                    has_manifest_error = true;
                                    issues.push(PersistenceIssue {
                                        node_id: node_id.to_owned(),
                                        snap_id: Some(cp.snap_id.clone()),
                                        code: "multiple_base_entries",
                                        message: format!(
                                            "manifest declares {} base entries (at most 1 allowed)",
                                            base_entries.len()
                                        ),
                                        evidence: serde_json::json!({ "count": base_entries.len() }),
                                    });
                                }

                                let mut prev_seq: Option<u64> = None;
                                for entry in &incr_entries {
                                    if prev_seq.is_some_and(|p| entry.seq <= p) {
                                        has_manifest_error = true;
                                        issues.push(PersistenceIssue {
                                            node_id: node_id.to_owned(),
                                            snap_id: Some(cp.snap_id.clone()),
                                            code: "non_monotonic_manifest_seq",
                                            message: format!(
                                                "manifest incr seq {} not strictly greater than {:?}",
                                                entry.seq, prev_seq
                                            ),
                                            evidence: serde_json::json!({
                                                "file": entry.file,
                                                "seq": entry.seq,
                                                "prev_seq": prev_seq,
                                            }),
                                        });
                                    }
                                    prev_seq = Some(entry.seq);
                                }

                                // Check every base & incr file exists in BOTH durable dir entries AND disk.
                                for entry in base_entries.iter().chain(incr_entries.iter()) {
                                    let in_dur_dir = aof_entries.contains_key(&entry.file);
                                    let on_disk =
                                        dir.join(&cfg.aof_dirname).join(&entry.file).is_file();
                                    if !in_dur_dir || !on_disk {
                                        has_manifest_error = true;
                                        issues.push(PersistenceIssue {
                                            node_id: node_id.to_owned(),
                                            snap_id: Some(cp.snap_id.clone()),
                                            code: "dangling_manifest_entry",
                                            message: format!(
                                                "manifest references missing file `{}` (in_durable_dir={in_dur_dir}, on_disk={on_disk})",
                                                entry.file
                                            ),
                                            evidence: serde_json::json!({
                                                "file": entry.file,
                                                "type": entry.file_type.to_string(),
                                                "seq": entry.seq,
                                                "in_durable_dir": in_dur_dir,
                                                "on_disk": on_disk,
                                            }),
                                        });
                                    }
                                }

                                // Initialize from `type b` base snapshot if present and intact.
                                if let Some(base_entry) = base_entries.first() {
                                    if let Some(&inode_b) = aof_entries.get(&base_entry.file) {
                                        let base_rel =
                                            format!("{}/{}", cfg.aof_dirname, base_entry.file);
                                        let expected_sz = cp
                                            .durable_files
                                            .get(&base_rel)
                                            .map(|&(_, sz)| sz)
                                            .unwrap_or(0);
                                        let disk_path =
                                            dir.join(&cfg.aof_dirname).join(&base_entry.file);
                                        if let Ok(meta) = fs::metadata(&disk_path) {
                                            if meta.len() != expected_sz {
                                                issues.push(PersistenceIssue {
                                                    node_id: node_id.to_owned(),
                                                    snap_id: Some(cp.snap_id.clone()),
                                                    code: "base_size_mismatch",
                                                    message: format!(
                                                        "base file `{base_rel}` disk size {} != durable size {expected_sz}",
                                                        meta.len()
                                                    ),
                                                    evidence: serde_json::json!({
                                                        "file": base_rel,
                                                        "disk_size": meta.len(),
                                                        "durable_size": expected_sz,
                                                    }),
                                                });
                                            }
                                        }
                                        match snapshot_origins.get(&inode_b) {
                                            Some(origin) => {
                                                let (mut st, eus, fs_cov) = state_and_eus_at(
                                                    origin.boot_id,
                                                    origin.cut_seq,
                                                    cfg.dbnum,
                                                    units,
                                                    states,
                                                    boot_start_state_idx,
                                                    full_sync_state_indices,
                                                    boot_surviving_eus,
                                                    boot_covered_full_syncs,
                                                    boot_eu_ranges,
                                                );
                                                // Primary pure-RESP `.base.aof` rewrites filter volatile
                                                // hash fields with `expiry <= commandTimeSnapshot()`;
                                                // replicas preserve them (`#5809`), so
                                                // `aof_rewrite_wall_window` is `Some` only on primary cuts.
                                                if base_entry.file.ends_with(".base.aof") {
                                                    if let Some((lo, hi)) =
                                                        origin.aof_rewrite_wall_window
                                                    {
                                                        let cutoff =
                                                            infer_resp_base_aof_hash_expiry_cutoff(
                                                                &st, &disk_path, lo, hi,
                                                            );
                                                        st.purge_expired_hash_fields_at_or_before(
                                                            cutoff,
                                                        );
                                                    }
                                                }
                                                predicted_state = st;
                                                surviving_eus = eus;
                                                covered_full_syncs = fs_cov;
                                            }
                                            None => {
                                                has_manifest_error = true;
                                                issues.push(PersistenceIssue {
                                                    node_id: node_id.to_owned(),
                                                    snap_id: Some(cp.snap_id.clone()),
                                                    code: "unknown_base_origin",
                                                    message: format!(
                                                        "base AOF/RDB file `{base_rel}` (inode {inode_b}) has no SnapshotOrigin"
                                                    ),
                                                    evidence: serde_json::json!({
                                                        "file": base_rel,
                                                        "inode": inode_b,
                                                    }),
                                                });
                                            }
                                        }
                                    }
                                }

                                // Replay each `type i` incremental file in manifest order.
                                let incr_len = incr_entries.len();
                                for (j, incr_entry) in incr_entries.iter().enumerate() {
                                    let Some(&inode_j) = aof_entries.get(&incr_entry.file) else {
                                        continue;
                                    };
                                    let incr_rel =
                                        format!("{}/{}", cfg.aof_dirname, incr_entry.file);
                                    let expected_sz = cp
                                        .durable_files
                                        .get(&incr_rel)
                                        .map(|&(_, sz)| sz)
                                        .unwrap_or(0);
                                    let disk_path =
                                        dir.join(&cfg.aof_dirname).join(&incr_entry.file);
                                    let Ok(raw_j) = fs::read(&disk_path) else {
                                        continue;
                                    };
                                    if raw_j.len() as u64 != expected_sz {
                                        issues.push(PersistenceIssue {
                                            node_id: node_id.to_owned(),
                                            snap_id: Some(cp.snap_id.clone()),
                                            code: "aof_size_mismatch",
                                            message: format!(
                                                "incr AOF `{incr_rel}` disk size {} != durable size {expected_sz}",
                                                raw_j.len()
                                            ),
                                            evidence: serde_json::json!({
                                                "file": incr_rel,
                                                "disk_size": raw_j.len(),
                                                "durable_size": expected_sz,
                                            }),
                                        });
                                    }

                                    let scan = scan_aof_bytes(&raw_j);
                                    if let Some(err_msg) = &scan.syntax_error {
                                        issues.push(PersistenceIssue {
                                            node_id: node_id.to_owned(),
                                            snap_id: Some(cp.snap_id.clone()),
                                            code: "aof_syntax_error",
                                            message: format!(
                                                "syntax corruption in `{incr_rel}`: {err_msg}"
                                            ),
                                            evidence: serde_json::json!({
                                                "file": incr_rel,
                                                "valid_up_to": scan.valid_up_to,
                                            }),
                                        });
                                    }
                                    if j + 1 < incr_len && scan.has_torn_tail {
                                        issues.push(PersistenceIssue {
                                            node_id: node_id.to_owned(),
                                            snap_id: Some(cp.snap_id.clone()),
                                            code: "non_final_aof_truncated",
                                            message: format!(
                                                "non-final incr AOF `{incr_rel}` has torn tail at offset {}",
                                                scan.valid_up_to
                                            ),
                                            evidence: serde_json::json!({
                                                "file": incr_rel,
                                                "valid_up_to": scan.valid_up_to,
                                                "file_len": raw_j.len(),
                                            }),
                                        });
                                    }
                                    if j + 1 == incr_len && scan.has_torn_tail {
                                        let file_sig = cp
                                            .durable_file_sha256
                                            .get(&incr_rel)
                                            .map(|h| (inode_j, raw_j.len() as u64, h.clone()));
                                        let inherited_torn = file_sig
                                            .as_ref()
                                            .is_some_and(|sig| allowed_torn_files.contains(sig));
                                        let torn_allowed = matches!(
                                            cp.crash_policy,
                                            Some(
                                                CrashPolicy::UnsyncedPrefix
                                                    | CrashPolicy::SabotageDropDurableBytes { .. }
                                            )
                                        ) || cp
                                            .inode_had_write_error
                                            .get(&inode_j)
                                            .copied()
                                            .unwrap_or(false)
                                            || inherited_torn;
                                        if torn_allowed {
                                            allow_torn_final_incr = true;
                                            if let Some(sig) = file_sig {
                                                allowed_torn_files.insert(sig);
                                            }
                                        } else {
                                            issues.push(PersistenceIssue {
                                                node_id: node_id.to_owned(),
                                                snap_id: Some(cp.snap_id.clone()),
                                                code: "final_aof_truncated",
                                                message: format!(
                                                    "final incr AOF `{incr_rel}` has unexpected torn tail at offset {}/{} (policy={:?})",
                                                    scan.valid_up_to,
                                                    raw_j.len(),
                                                    cp.crash_policy
                                                ),
                                                evidence: serde_json::json!({
                                                    "file": incr_rel,
                                                    "valid_up_to": scan.valid_up_to,
                                                    "file_len": raw_j.len(),
                                                    "crash_policy": cp.crash_policy,
                                                }),
                                            });
                                        }
                                    }

                                    replay_incr_inode_eus(
                                        inode_j,
                                        scan.valid_up_to as u64,
                                        cp_boot_id,
                                        boot_crash_surviving_eus,
                                        units,
                                        &mut predicted_state,
                                        &mut surviving_eus,
                                        custom_models,
                                    );
                                }
                            }
                        }
                    }
                }
            } else {
                // Lightweight in-memory reconstruction when no materialized snap_dir exists.
                reconstruct_aof_dir_without_disk(
                    cfg,
                    cp,
                    cp_boot_id,
                    aof_entries,
                    units,
                    states,
                    boot_start_state_idx,
                    full_sync_state_indices,
                    boot_surviving_eus,
                    boot_covered_full_syncs,
                    boot_crash_surviving_eus,
                    boot_eu_ranges,
                    snapshot_origins,
                    custom_models,
                    &mut predicted_state,
                    &mut surviving_eus,
                    &mut covered_full_syncs,
                );
            }
        } else if let Some(&legacy_ino) = root_entries.and_then(|r| r.get(&cfg.aof_filename)) {
            // Legacy single-file AOF fallback.
            let expected_sz = cp
                .durable_files
                .get(&cfg.aof_filename)
                .map(|&(_, sz)| sz)
                .unwrap_or(0);
            let valid_up_to = if let Some(dir) = &snap_dir {
                let p = dir.join(&cfg.aof_filename);
                match fs::read(&p) {
                    Ok(raw) => {
                        let scan = scan_aof_bytes(&raw);
                        if let Some(err_msg) = &scan.syntax_error {
                            issues.push(PersistenceIssue {
                                node_id: node_id.to_owned(),
                                snap_id: Some(cp.snap_id.clone()),
                                code: "aof_syntax_error",
                                message: format!(
                                    "syntax corruption in legacy AOF `{}`: {err_msg}",
                                    cfg.aof_filename
                                ),
                                evidence: serde_json::json!({ "file": cfg.aof_filename }),
                            });
                        }
                        if scan.has_torn_tail
                            && !matches!(
                                cp.crash_policy,
                                Some(
                                    CrashPolicy::UnsyncedPrefix
                                        | CrashPolicy::SabotageDropDurableBytes { .. }
                                )
                            )
                            && !cp
                                .inode_had_write_error
                                .get(&legacy_ino)
                                .copied()
                                .unwrap_or(false)
                        {
                            issues.push(PersistenceIssue {
                                node_id: node_id.to_owned(),
                                snap_id: Some(cp.snap_id.clone()),
                                code: "final_aof_truncated",
                                message: format!(
                                    "legacy AOF `{}` has unexpected torn tail at offset {}",
                                    cfg.aof_filename, scan.valid_up_to
                                ),
                                evidence: serde_json::json!({ "file": cfg.aof_filename }),
                            });
                        }
                        scan.valid_up_to as u64
                    }
                    Err(_) => expected_sz,
                }
            } else {
                expected_sz
            };
            replay_incr_inode_eus(
                legacy_ino,
                valid_up_to,
                cp_boot_id,
                boot_crash_surviving_eus,
                units,
                &mut predicted_state,
                &mut surviving_eus,
                custom_models,
            );
        }
    }

    DurableSnapshot {
        node_id: node_id.to_owned(),
        snap_id: cp.snap_id.clone(),
        crash_id: cp.crash_id,
        crash_policy: cp.crash_policy,
        t_us: cp.t_us,
        snap_dir,
        appendonly: cfg.appendonly,
        aof_dirname: cfg.aof_dirname.clone(),
        rdb_filename: cfg.rdb_filename.clone(),
        dbnum: cfg.dbnum,
        predicted_state,
        surviving_eus,
        covered_full_syncs,
        durable_files: cp.durable_files.clone(),
        has_manifest_error,
        allow_torn_final_incr,
    }
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_aof_dir_without_disk(
    cfg: &NodeConfig,
    cp: &SimDiskCheckpoint,
    cp_boot_id: u32,
    aof_entries: &BTreeMap<String, u64>,
    units: &[ExecutionUnit],
    states: &[KvState],
    boot_start_state_idx: &BTreeMap<u32, usize>,
    full_sync_state_indices: &BTreeMap<(u32, u64), usize>,
    boot_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    boot_covered_full_syncs: &BTreeMap<u32, BTreeSet<(u32, u64)>>,
    boot_crash_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    boot_eu_ranges: &BTreeMap<u32, (usize, usize)>,
    snapshot_origins: &BTreeMap<u64, SnapshotOrigin>,
    custom_models: &[&dyn CustomCommandModel],
    predicted_state: &mut KvState,
    surviving_eus: &mut BTreeSet<ExecutionUnitId>,
    covered_full_syncs: &mut BTreeSet<(u32, u64)>,
) {
    let mut base_files: Vec<(u64, &String, u64)> = Vec::new();
    let mut incr_files: Vec<(u64, &String, u64)> = Vec::new();
    for (name, &ino) in aof_entries {
        if name.starts_with("temp-") {
            continue;
        }
        if name.contains(".base.") {
            base_files.push((extract_aof_seq(name), name, ino));
        } else if name.ends_with(".incr.aof") {
            incr_files.push((extract_aof_seq(name), name, ino));
        }
    }
    base_files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    incr_files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

    if let Some(&(_, _, inode_b)) = base_files.last() {
        if let Some(origin) = snapshot_origins.get(&inode_b) {
            let (st, eus, fs_cov) = state_and_eus_at(
                origin.boot_id,
                origin.cut_seq,
                cfg.dbnum,
                units,
                states,
                boot_start_state_idx,
                full_sync_state_indices,
                boot_surviving_eus,
                boot_covered_full_syncs,
                boot_eu_ranges,
            );
            *predicted_state = st;
            *surviving_eus = eus;
            *covered_full_syncs = fs_cov;
        }
    }

    for (_, name, inode_j) in incr_files {
        let rel = format!("{}/{}", cfg.aof_dirname, name);
        let sz = cp.durable_files.get(&rel).map_or(0, |&(_, s)| s);
        replay_incr_inode_eus(
            inode_j,
            sz,
            cp_boot_id,
            boot_crash_surviving_eus,
            units,
            predicted_state,
            surviving_eus,
            custom_models,
        );
    }
}

fn extract_aof_seq(name: &str) -> u64 {
    for part in name.split('.') {
        if let Ok(n) = part.parse::<u64>() {
            return n;
        }
    }
    0
}

struct PreWriteInternalDeletes {
    keys: BTreeSet<(DbId, Vec<u8>)>,
    hash_fields: BTreeSet<(DbId, Vec<u8>, Vec<u8>)>,
}

fn collect_boot_pre_write_internal_deletes(eus: &[RawEu]) -> PreWriteInternalDeletes {
    let mut keep_keys = BTreeSet::new();
    let mut keep_hash_fields = BTreeSet::new();
    // Whole keys touched by any non-internal mutation (including hash-field commands, which
    // call `lookupKeyWrite` -> `expireIfNeeded` on the parent key before executing, so a
    // pre-boot expired whole-key entry cannot survive past them).
    let mut touched_non_internal_keys: BTreeSet<(DbId, Vec<u8>)> = BTreeSet::new();
    // Whole keys mutated at key level (excluding hash-field-only commands and source keys
    // of read-only copy sources, which do not invalidate sibling pre-boot expired hash fields).
    let mut touched_non_internal_whole_keys: BTreeSet<(DbId, Vec<u8>)> = BTreeSet::new();
    let mut touched_non_internal_fields: BTreeSet<(DbId, Vec<u8>, Vec<u8>)> = BTreeSet::new();
    let mut flushed_dbs = BTreeSet::new();
    let mut flushed_slots: BTreeSet<(DbId, SlotId)> = BTreeSet::new();
    let mut flushed_all = false;
    for eu in eus {
        for sub in &eu.records {
            let Some(cmd) = sub.argv.first().and_then(ByteStr::as_str) else {
                continue;
            };
            if sub.cause == MutateCause::Internal {
                if (cmd.eq_ignore_ascii_case("DEL") || cmd.eq_ignore_ascii_case("UNLINK"))
                    && sub.argv.len() >= 2
                {
                    for k in &sub.argv[1..] {
                        let key = k.as_bytes().to_vec();
                        if !flushed_all
                            && !flushed_dbs.contains(&sub.db)
                            && !flushed_slots.contains(&(sub.db, key_hash_slot(&key)))
                            && !touched_non_internal_keys.contains(&(sub.db, key.clone()))
                        {
                            keep_keys.insert((sub.db, key));
                        }
                    }
                } else if cmd.eq_ignore_ascii_case("HDEL") && sub.argv.len() >= 3 {
                    let key = sub.argv[1].as_bytes().to_vec();
                    if !flushed_all
                        && !flushed_dbs.contains(&sub.db)
                        && !flushed_slots.contains(&(sub.db, key_hash_slot(&key)))
                        && !touched_non_internal_whole_keys.contains(&(sub.db, key.clone()))
                    {
                        for f in &sub.argv[2..] {
                            let fb = f.as_bytes().to_vec();
                            if !touched_non_internal_fields.contains(&(
                                sub.db,
                                key.clone(),
                                fb.clone(),
                            )) {
                                keep_hash_fields.insert((sub.db, key.clone(), fb));
                            }
                        }
                    }
                }
            } else if cmd.eq_ignore_ascii_case("FLUSHALL") || cmd.eq_ignore_ascii_case("SWAPDB") {
                flushed_all = true;
            } else if cmd.eq_ignore_ascii_case("FLUSHDB") {
                flushed_dbs.insert(sub.db);
            } else if cmd.eq_ignore_ascii_case("CLUSTER") {
                if sub
                    .argv
                    .get(1)
                    .and_then(ByteStr::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("FLUSHSLOT"))
                {
                    if let Some(slot_raw) =
                        sub.argv.get(2).and_then(|a| parse_valkey_i64(a.as_bytes()))
                    {
                        if (0..16384).contains(&slot_raw) {
                            flushed_slots.insert((sub.db, slot_raw as SlotId));
                        }
                    }
                }
            } else if sub.argv.len() >= 2 {
                let key = sub.argv[1].as_bytes().to_vec();
                let upper = cmd.to_ascii_uppercase();
                match upper.as_str() {
                    "HSET" | "HMSET" => {
                        touched_non_internal_keys.insert((sub.db, key.clone()));
                        for pair in sub.argv[2..].chunks_exact(2) {
                            touched_non_internal_fields.insert((
                                sub.db,
                                key.clone(),
                                pair[0].as_bytes().to_vec(),
                            ));
                        }
                    }
                    "HSETNX" | "HINCRBY" | "HINCRBYFLOAT" => {
                        touched_non_internal_keys.insert((sub.db, key.clone()));
                        if let Some(f) = sub.argv.get(2) {
                            touched_non_internal_fields.insert((
                                sub.db,
                                key.clone(),
                                f.as_bytes().to_vec(),
                            ));
                        }
                    }
                    "HDEL" => {
                        touched_non_internal_keys.insert((sub.db, key.clone()));
                        for f in &sub.argv[2..] {
                            touched_non_internal_fields.insert((
                                sub.db,
                                key.clone(),
                                f.as_bytes().to_vec(),
                            ));
                        }
                    }
                    "HSETEX" => {
                        touched_non_internal_keys.insert((sub.db, key.clone()));
                        if let Some(pos) = sub.argv[2..]
                            .iter()
                            .position(|a| a.as_bytes().eq_ignore_ascii_case(b"FIELDS"))
                        {
                            let fields_start = 2 + pos + 2;
                            if fields_start <= sub.argv.len() {
                                for pair in sub.argv[fields_start..].chunks_exact(2) {
                                    touched_non_internal_fields.insert((
                                        sub.db,
                                        key.clone(),
                                        pair[0].as_bytes().to_vec(),
                                    ));
                                }
                            }
                        }
                    }
                    "HGETDEL" | "HPERSIST" | "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT"
                    | "HPEXPIREAT" => {
                        touched_non_internal_keys.insert((sub.db, key.clone()));
                        if let Some(pos) = sub.argv[2..]
                            .iter()
                            .position(|a| a.as_bytes().eq_ignore_ascii_case(b"FIELDS"))
                        {
                            let fields_start = 2 + pos + 2;
                            if fields_start <= sub.argv.len() {
                                for f in &sub.argv[fields_start..] {
                                    touched_non_internal_fields.insert((
                                        sub.db,
                                        key.clone(),
                                        f.as_bytes().to_vec(),
                                    ));
                                }
                            }
                        }
                    }
                    "COPY" => {
                        touched_non_internal_keys.insert((sub.db, key));
                        if let Some((dst_db, dst_key)) = parse_copy_dst(sub.db, &sub.argv[1..]) {
                            touched_non_internal_keys.insert((dst_db, dst_key.clone()));
                            touched_non_internal_whole_keys.insert((dst_db, dst_key));
                        }
                    }
                    "MOVE" => {
                        touched_non_internal_keys.insert((sub.db, key.clone()));
                        touched_non_internal_whole_keys.insert((sub.db, key));
                        if let Some((dst_db, dst_key)) = parse_move_dst(&sub.argv[1..]) {
                            touched_non_internal_keys.insert((dst_db, dst_key.clone()));
                            touched_non_internal_whole_keys.insert((dst_db, dst_key));
                        }
                    }
                    "SORT" => {
                        touched_non_internal_keys.insert((sub.db, key));
                        if let Some(pos) = sub.argv[2..]
                            .iter()
                            .rposition(|a| a.as_bytes().eq_ignore_ascii_case(b"STORE"))
                        {
                            if let Some(dst) = sub.argv.get(2 + pos + 1) {
                                let dst_key = dst.as_bytes().to_vec();
                                touched_non_internal_keys.insert((sub.db, dst_key.clone()));
                                touched_non_internal_whole_keys.insert((sub.db, dst_key));
                            }
                        }
                    }
                    _ => match extract_op_keys(upper.as_bytes(), &sub.argv[1..]) {
                        KeyAccess::WriteKeys(keys) | KeyAccess::ReadKeys(keys) => {
                            for k in keys {
                                touched_non_internal_keys.insert((sub.db, k.clone()));
                                touched_non_internal_whole_keys.insert((sub.db, k));
                            }
                        }
                        KeyAccess::AllKeysInDb => {
                            flushed_dbs.insert(sub.db);
                        }
                        KeyAccess::AllDbs => {
                            flushed_all = true;
                        }
                        KeyAccess::Keyless => {
                            touched_non_internal_keys.insert((sub.db, key.clone()));
                            touched_non_internal_whole_keys.insert((sub.db, key));
                        }
                    },
                }
            }
        }
    }
    PreWriteInternalDeletes {
        keys: keep_keys,
        hash_fields: keep_hash_fields,
    }
}

fn purge_rdb_load_expired(state: &mut KvState, wall_ms: i64, keep: &PreWriteInternalDeletes) {
    let db_count = state.dbs().len() as DbId;
    for db in 0..db_count {
        let to_remove: Vec<Vec<u8>> = state
            .db(db)
            .map(|table| {
                table
                    .entries()
                    .iter()
                    .filter(|(k, e)| {
                        e.expire_at_ms.is_some_and(|exp| exp < wall_ms)
                            && !keep.keys.contains(&(db, (*k).clone()))
                    })
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        for k in to_remove {
            state.remove_entry(db, &k);
        }

        // Mirror `rdb.c:2449-2465, 2567-2583, 2604-2608`: on non-preamble primary RDB load,
        // Valkey skips expired hash fields (`itemexpiry < now`) and drops the hash key if all
        // fields were skipped (`RDB_LOAD_ERR_ALL_ITEMS_EXPIRED`).
        let hash_keys: Vec<Vec<u8>> = state
            .db(db)
            .map(|table| {
                table
                    .entries()
                    .iter()
                    .filter(|(_, e)| matches!(e.value, KvValue::Hash(_)))
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        for k in hash_keys {
            let emptied = if let Some(KvValue::Hash(h)) = state
                .db_mut(db)
                .and_then(|t| t.get_mut(&k))
                .map(|e| &mut e.value)
            {
                let expired_fields: Vec<Vec<u8>> = h
                    .fields()
                    .iter()
                    .filter(|(f, fe)| {
                        fe.expire_at_ms.is_some_and(|exp| exp < wall_ms)
                            && !keep.hash_fields.contains(&(db, k.clone(), (*f).clone()))
                    })
                    .map(|(f, _)| f.clone())
                    .collect();
                for f in expired_fields {
                    h.remove(&f);
                }
                h.is_empty()
            } else {
                false
            };
            if emptied {
                state.remove_entry(db, &k);
            }
        }
    }
}

fn compute_sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn verify_snapshot_file_sha256s(
    node_id: &str,
    cp: &SimDiskCheckpoint,
    snap_dir: &std::path::Path,
    issues: &mut Vec<PersistenceIssue>,
) {
    for (rel_path, expected_sha) in &cp.durable_file_sha256 {
        if expected_sha.len() != 64 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let disk_path = snap_dir.join(rel_path);
        let Ok(raw) = fs::read(&disk_path) else {
            continue;
        };
        let actual_sha = compute_sha256_hex(&raw);
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            issues.push(PersistenceIssue {
                node_id: node_id.to_owned(),
                snap_id: Some(cp.snap_id.clone()),
                code: "snapshot_file_sha256_mismatch",
                message: format!(
                    "materialized snapshot file `{rel_path}` SHA-256 `{actual_sha}` != simdisk `{expected_sha}`"
                ),
                evidence: serde_json::json!({
                    "file": rel_path,
                    "actual_sha256": actual_sha,
                    "expected_sha256": expected_sha,
                }),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn replay_incr_inode_eus(
    inode_j: u64,
    valid_up_to: u64,
    cp_boot_id: u32,
    boot_crash_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    units: &[ExecutionUnit],
    predicted_state: &mut KvState,
    surviving_eus: &mut BTreeSet<ExecutionUnitId>,
    custom_models: &[&dyn CustomCommandModel],
) {
    // Finding #2: never resurrect crash-discarded EUs from earlier boots when a rebooted
    // server reopens the same `.incr.aof` inode at its post-crash size and appends past the
    // discarded offsets.
    let mut matching: Vec<&ExecutionUnit> = units
        .iter()
        .filter(|eu| {
            eu.id.boot_id <= cp_boot_id
                && eu.aof_inode == Some(inode_j)
                && eu.aof.as_ref().is_some_and(|a| a.end_off <= valid_up_to)
                && (eu.id.boot_id..cp_boot_id).all(|b| {
                    boot_crash_surviving_eus
                        .get(&b)
                        .is_none_or(|surv| surv.contains(&eu.id))
                })
        })
        .collect();
    matching.sort_by_key(|eu| (eu.id.boot_id, eu.id.eu_idx));

    for eu in matching {
        if surviving_eus.contains(&eu.id) {
            continue;
        }
        for sub in &eu.records {
            let _ = apply_propagated_argv(
                predicted_state,
                sub.db,
                &sub.argv,
                eu.wall_ms,
                custom_models,
            );
        }
        surviving_eus.insert(eu.id.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kv_model::KvValue;
    use crate::loader::DiscoveredSnapshot;
    use dst_schema::{
        BootstrapSpec, ClientNodeEndpoint, DurableFileEntry, FaultSchedule, InitialRole,
        MutateRecord, NodeRoleHint, PreExecErrorRules, PreloadHashTagMode, PreloadSpec,
        QuiesceEnvelope, RedirectMode, RedirectPolicy, SimDiskEndpointSpec, TopologyMode,
        TopologySpec, WorkloadSpec, WorkloadTiming,
    };
    use tempfile::TempDir;

    fn resp_cmd(parts: &[&str]) -> Vec<u8> {
        let mut out = format!("*{}\r\n", parts.len()).into_bytes();
        for p in parts {
            out.extend_from_slice(format!("${}\r\n{}\r\n", p.len(), p).as_bytes());
        }
        out
    }

    fn base_loaded_run(appendonly: bool, extra_conf: &[(&str, &str)]) -> LoadedRun {
        let mut valkey_config: BTreeMap<String, Vec<String>> = BTreeMap::new();
        valkey_config.insert(
            "appendonly".into(),
            vec![if appendonly { "yes" } else { "no" }.into()],
        );
        valkey_config.insert("appendfsync".into(), vec!["always".into()]);
        for &(k, v) in extra_conf {
            valkey_config.insert(k.to_owned(), vec![v.to_owned()]);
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
                    simdisk_enabled: true,
                    auto_restart_ms: Some(100),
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
            run_dir: PathBuf::from("/tmp/synthetic-unit-run"),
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

    fn mk_boot(
        boot_id: u32,
        t_us: u64,
        mode: BootMode,
        aof_state: TraceAofState,
        base: Option<&str>,
        incrs: &[&str],
    ) -> NodeTraceRecord {
        NodeTraceRecord {
            node_id: "n1".into(),
            boot_id,
            seq: 1,
            t_us,
            wall_ms: 1_000_000 + (t_us / 1000) as i64,
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                schema_version: Some(1),
                mode,
                run_id: format!("run-{boot_id}"),
                role: NodeRole::Primary,
                aof_state,
                replid: "replid-1".into(),
                repl_offset: 0,
                replid2: "0".repeat(40),
                second_replid_offset: -1,
                aof_base_file: base.map(str::to_owned),
                aof_incr_files: incrs.iter().map(|s| (*s).to_owned()).collect(),
            }),
        }
    }

    fn mk_mutate(
        boot_id: u32,
        seq: u64,
        t_us: u64,
        wire_seq: u64,
        argv: &[&str],
        aof: Option<(&str, u64)>,
    ) -> NodeTraceRecord {
        NodeTraceRecord {
            node_id: "n1".into(),
            boot_id,
            seq,
            t_us,
            wall_ms: 1_000_000 + (t_us / 1000) as i64,
            payload: NodeTracePayload::Mutate(MutateRecord {
                conn_id: Some("c1".into()),
                wire_seq: Some(wire_seq),
                tx_index: 0,
                cause: MutateCause::Client,
                db: 0,
                slot: 0,
                argv: argv.iter().map(|&s| ByteStr::from(s)).collect(),
                aof: aof.map(|(f, off)| AofAnchor {
                    file: f.to_owned(),
                    end_off: off,
                }),
                repl: Some(ReplAnchor {
                    replid: "replid-1".into(),
                    end_off: (seq as i64) * 30,
                }),
                migration_job: None,
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_disk(
        seq: u64,
        submit_us: u64,
        t_us: u64,
        phase: SimDiskPhase,
        op: SimDiskOp,
        inode: Option<u64>,
        dir_inode: Option<u64>,
        path: Option<&str>,
        old_path: Option<&str>,
        write_off: Option<u64>,
        write_len: Option<u64>,
        staged_size: Option<u64>,
        durable_size: Option<u64>,
        errno: i32,
    ) -> SimDiskEventRecord {
        SimDiskEventRecord {
            seq,
            node_id: "n1".into(),
            t_us,
            submit_us,
            phase,
            op,
            inode,
            dir_inode,
            path: path.map(str::to_owned),
            old_path: old_path.map(str::to_owned),
            write_off,
            write_len,
            staged_size,
            durable_size,
            errno,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        }
    }

    fn mk_crash(
        seq: u64,
        t_us: u64,
        crash_id: u32,
        policy: CrashPolicy,
        files: &[(&str, u64, u64)],
    ) -> SimDiskEventRecord {
        SimDiskEventRecord {
            seq,
            node_id: "n1".into(),
            t_us,
            submit_us: t_us,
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
            crash_id: Some(crash_id),
            crash_policy: Some(policy),
            durable_files: Some(
                files
                    .iter()
                    .map(|&(p, ino, sz)| DurableFileEntry {
                        path: p.to_owned(),
                        inode: ino,
                        size: sz,
                        sha256: "0".repeat(64),
                    })
                    .collect(),
            ),
        }
    }

    fn mk_final(seq: u64, t_us: u64, files: &[(&str, u64, u64)]) -> SimDiskEventRecord {
        SimDiskEventRecord {
            seq,
            node_id: "n1".into(),
            t_us,
            submit_us: t_us,
            phase: SimDiskPhase::FinalSnapshot,
            op: SimDiskOp::FinalSnapshot,
            inode: None,
            dir_inode: None,
            path: None,
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: None,
            durable_size: None,
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: Some(
                files
                    .iter()
                    .map(|&(p, ino, sz)| DurableFileEntry {
                        path: p.to_owned(),
                        inode: ino,
                        size: sz,
                        sha256: "0".repeat(64),
                    })
                    .collect(),
            ),
        }
    }

    fn write_snap_file(root: &TempDir, rel: &str, bytes: &[u8]) {
        let p = root.path().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, bytes).unwrap();
    }

    fn fill_snap_sha256s(run: &mut LoadedRun) {
        for ev in &mut run.simdisk_events {
            let snap_id = match ev.phase {
                SimDiskPhase::Crash => format!("crash_{}", ev.crash_id.unwrap_or(1)),
                SimDiskPhase::FinalSnapshot => "final".to_owned(),
                _ => continue,
            };
            let Some(snap) = run.snapshots.get(&(ev.node_id.clone(), snap_id)) else {
                continue;
            };
            if let Some(files) = &mut ev.durable_files {
                for f in files {
                    if let Ok(raw) = fs::read(snap.dir.join(&f.path)) {
                        f.sha256 = compute_sha256_hex(&raw);
                    }
                }
            }
        }
    }

    #[test]
    fn hybrid_empty_boot_base_rdb_and_fsync_dir_inode_bug_fixes() {
        // Exercises Finding #5 (empty-boot base.rdb has no SnapshotFork) and Finding #3
        // (fsync_dir commits event.inode = 2, NOT dir_inode = 1, and ignores Held records).
        let snap_dir = TempDir::new().unwrap();
        let manifest = "file appendonly.aof.1.base.rdb seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\n";
        let cmd1 = resp_cmd(&["SET", "k1", "v1"]);
        let cmd2 = resp_cmd(&["SET", "k2", "v2"]);
        let mut incr_bytes = cmd1.clone();
        incr_bytes.extend_from_slice(&cmd2);

        write_snap_file(
            &snap_dir,
            "appendonlydir/appendonly.aof.manifest",
            manifest.as_bytes(),
        );
        write_snap_file(
            &snap_dir,
            "appendonlydir/appendonly.aof.1.base.rdb",
            b"REDIS0012\xff",
        );
        write_snap_file(&snap_dir, "appendonlydir/appendonly.aof.1.incr.aof", &cmd1);

        let mut run = base_loaded_run(true, &[]);
        run.snapshots.insert(
            ("n1".into(), "crash_1".into()),
            DiscoveredSnapshot {
                node_id: "n1".into(),
                snap_id: "crash_1".into(),
                crash_id: Some(1),
                dir: snap_dir.path().to_path_buf(),
            },
        );
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(
                    1,
                    100,
                    BootMode::Empty,
                    TraceAofState::On,
                    Some("appendonlydir/appendonly.aof.1.base.rdb"),
                    &["appendonlydir/appendonly.aof.1.incr.aof"],
                ),
                mk_mutate(
                    1,
                    2,
                    200,
                    1,
                    &["SET", "k1", "v1"],
                    Some(("appendonlydir/appendonly.aof.1.incr.aof", cmd1.len() as u64)),
                ),
                mk_mutate(
                    1,
                    3,
                    300,
                    2,
                    &["SET", "k2", "v2"],
                    Some((
                        "appendonlydir/appendonly.aof.1.incr.aof",
                        incr_bytes.len() as u64,
                    )),
                ),
            ],
        );

        let base_sz = 10u64;
        let m_sz = manifest.len() as u64;
        let c1_sz = cmd1.len() as u64;
        let c12_sz = incr_bytes.len() as u64;

        run.simdisk_events = vec![
            mk_disk(
                1,
                10,
                10,
                SimDiskPhase::Complete,
                SimDiskOp::Mkdir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                2,
                20,
                20,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(3),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.base.rdb"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                3,
                25,
                25,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(3),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.base.rdb"),
                None,
                Some(0),
                Some(base_sz),
                Some(base_sz),
                Some(0),
                0,
            ),
            mk_disk(
                4,
                30,
                30,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(3),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.base.rdb"),
                None,
                None,
                None,
                Some(base_sz),
                Some(base_sz),
                0,
            ),
            mk_disk(
                5,
                40,
                40,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                6,
                50,
                50,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                7,
                55,
                55,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                Some(0),
                Some(m_sz),
                Some(m_sz),
                Some(0),
                0,
            ),
            mk_disk(
                8,
                60,
                60,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(m_sz),
                Some(m_sz),
                0,
            ),
            // FsyncDir on appendonlydir (inode=2, parent dir_inode=1) and root (inode=1, dir_inode=1).
            mk_disk(
                9,
                70,
                70,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                10,
                80,
                80,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(1),
                Some(1),
                Some(""),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            // Write + fdatasync cmd1.
            mk_disk(
                11,
                210,
                210,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                Some(0),
                Some(c1_sz),
                Some(c1_sz),
                Some(0),
                0,
            ),
            mk_disk(
                12,
                220,
                220,
                SimDiskPhase::Held,
                SimDiskOp::Fdatasync,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(c1_sz),
                Some(0),
                0,
            ),
            mk_disk(
                13,
                220,
                240,
                SimDiskPhase::Complete,
                SimDiskOp::Fdatasync,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(c1_sz),
                Some(c1_sz),
                0,
            ),
            // Write cmd2, fdatasync Held when Drop crash fires (must NOT make cmd2 durable!).
            mk_disk(
                14,
                310,
                310,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                Some(c1_sz),
                Some(cmd2.len() as u64),
                Some(c12_sz),
                Some(c1_sz),
                0,
            ),
            mk_disk(
                15,
                320,
                320,
                SimDiskPhase::Held,
                SimDiskOp::Fdatasync,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(c12_sz),
                Some(c1_sz),
                0,
            ),
            mk_crash(
                16,
                350,
                1,
                CrashPolicy::Drop,
                &[
                    ("appendonlydir/appendonly.aof.1.base.rdb", 3, base_sz),
                    ("appendonlydir/appendonly.aof.1.incr.aof", 4, c1_sz),
                    ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
                ],
            ),
        ];

        fill_snap_sha256s(&mut run);
        let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res.integrity_issues.is_empty(),
            "{:?}",
            res.integrity_issues
        );
        let tl = &res.nodes["n1"];
        assert_eq!(tl.units.len(), 2);
        // cmd1 became durable at fdatasync Complete t=240 (NOT Held t=220!).
        assert_eq!(tl.units[0].durable_us, Some(240));
        // cmd2 was Held and Dropped on crash -> durable_us == None!
        assert_eq!(tl.units[1].durable_us, None);

        assert_eq!(tl.snapshots.len(), 1);
        let snap = &tl.snapshots[0];
        assert!(!snap.has_manifest_error);
        assert_eq!(
            snap.predicted_state.get(0, b"k1").map(|e| &e.value),
            Some(&KvValue::String(b"v1".to_vec()))
        );
        assert!(snap.predicted_state.get(0, b"k2").is_none());
        assert!(snap.surviving_eus.contains(&tl.units[0].id));
        assert!(!snap.surviving_eus.contains(&tl.units[1].id));
    }

    #[test]
    fn rdb_only_bgsave_and_sync_save_cut_points() {
        let mut run = base_loaded_run(false, &[]);
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(1, 10, BootMode::Empty, TraceAofState::Off, None, &[]),
                mk_mutate(1, 2, 100, 1, &["SET", "a", "1"], None),
                NodeTraceRecord {
                    node_id: "n1".into(),
                    boot_id: 1,
                    seq: 3,
                    t_us: 150,
                    wall_ms: 1_000_150,
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                        purpose: ForkPurpose::Rdb,
                        child_pid: 42,
                        cut_seq: 2,
                        repl_offset: 60,
                        temp_file: Some("temp-42.rdb".into()),
                        final_file: Some("dump.rdb".into()),
                    }),
                },
                mk_mutate(1, 4, 160, 2, &["SET", "b", "2"], None),
                NodeTraceRecord {
                    node_id: "n1".into(),
                    boot_id: 1,
                    seq: 5,
                    t_us: 400,
                    wall_ms: 1_000_400,
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::RdbSave {
                        cut_seq: 4,
                        temp_file: "temp-7.rdb".into(),
                        filename: "dump.rdb".into(),
                        req: 0,
                        rdbflags: 0,
                        repl_offset: 120,
                        ok: true,
                    }),
                },
            ],
        );

        run.simdisk_events = vec![
            // BGSAVE temp-42.rdb -> fsync -> rename dump.rdb -> fsync_dir root at t=220.
            mk_disk(
                1,
                155,
                155,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(2),
                Some(1),
                Some("temp-42.rdb"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                2,
                180,
                180,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(2),
                Some(1),
                Some("temp-42.rdb"),
                None,
                Some(0),
                Some(64),
                Some(64),
                Some(0),
                0,
            ),
            mk_disk(
                3,
                200,
                200,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(2),
                Some(1),
                Some("temp-42.rdb"),
                None,
                None,
                None,
                Some(64),
                Some(64),
                0,
            ),
            mk_disk(
                4,
                210,
                210,
                SimDiskPhase::Complete,
                SimDiskOp::Rename,
                Some(2),
                Some(1),
                Some("dump.rdb"),
                Some("temp-42.rdb"),
                None,
                None,
                Some(64),
                Some(64),
                0,
            ),
            mk_disk(
                5,
                220,
                220,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(1),
                Some(1),
                Some(""),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            // Sync SAVE temp-7.rdb -> fsync -> rename dump.rdb -> fsync_dir root at t=390 (before RdbSave trace at t=400).
            mk_disk(
                6,
                350,
                350,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(3),
                Some(1),
                Some("temp-7.rdb"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                7,
                360,
                360,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(3),
                Some(1),
                Some("temp-7.rdb"),
                None,
                Some(0),
                Some(96),
                Some(96),
                Some(0),
                0,
            ),
            mk_disk(
                8,
                370,
                370,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(3),
                Some(1),
                Some("temp-7.rdb"),
                None,
                None,
                None,
                Some(96),
                Some(96),
                0,
            ),
            mk_disk(
                9,
                380,
                380,
                SimDiskPhase::Complete,
                SimDiskOp::Rename,
                Some(3),
                Some(1),
                Some("dump.rdb"),
                Some("temp-7.rdb"),
                None,
                None,
                Some(96),
                Some(96),
                0,
            ),
            mk_disk(
                10,
                390,
                390,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(1),
                Some(1),
                Some(""),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_final(11, 500, &[("dump.rdb", 3, 96)]),
        ];

        let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res.integrity_issues.is_empty(),
            "{:?}",
            res.integrity_issues
        );
        let tl = &res.nodes["n1"];
        // EU 0 ("a") became durable via BGSAVE at t=220; EU 1 ("b") via sync SAVE at t=390!
        assert_eq!(tl.units[0].durable_us, Some(220));
        assert_eq!(tl.units[1].durable_us, Some(390));
        let fin = &tl.snapshots[0];
        assert_eq!(
            fin.predicted_state.get(0, b"a").map(|e| &e.value),
            Some(&KvValue::String(b"1".to_vec()))
        );
        assert_eq!(
            fin.predicted_state.get(0, b"b").map(|e| &e.value),
            Some(&KvValue::String(b"2".to_vec()))
        );
    }

    #[test]
    fn aof_wait_rewrite_gap_and_temp_incr_rename() {
        let snap_dir = TempDir::new().unwrap();
        let manifest = "file appendonly.aof.1.base.rdb seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\n";
        let cmd2 = resp_cmd(&["SET", "k_incr", "v2"]);
        write_snap_file(
            &snap_dir,
            "appendonlydir/appendonly.aof.manifest",
            manifest.as_bytes(),
        );
        write_snap_file(
            &snap_dir,
            "appendonlydir/appendonly.aof.1.base.rdb",
            b"REDIS0012\xff",
        );
        write_snap_file(&snap_dir, "appendonlydir/appendonly.aof.1.incr.aof", &cmd2);

        let mut run = base_loaded_run(true, &[]);
        run.snapshots.insert(
            ("n1".into(), "final".into()),
            DiscoveredSnapshot {
                node_id: "n1".into(),
                snap_id: "final".into(),
                crash_id: None,
                dir: snap_dir.path().to_path_buf(),
            },
        );
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(
                    1,
                    10,
                    BootMode::Empty,
                    TraceAofState::WaitRewrite,
                    None,
                    &[],
                ),
                // Executed during AOF_WAIT_REWRITE gap: aof is None!
                mk_mutate(1, 2, 100, 1, &["SET", "k_gap", "v1"], None),
                NodeTraceRecord {
                    node_id: "n1".into(),
                    boot_id: 1,
                    seq: 3,
                    t_us: 150,
                    wall_ms: 1_000_150,
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                        purpose: ForkPurpose::Aof,
                        child_pid: 99,
                        cut_seq: 2,
                        repl_offset: 60,
                        temp_file: Some("temp-rewriteaof-99.aof".into()),
                        final_file: None,
                    }),
                },
                // Executed while AOFRW child runs: writes to temp-appendonly.aof.incr!
                mk_mutate(
                    1,
                    4,
                    200,
                    2,
                    &["SET", "k_incr", "v2"],
                    Some(("appendonlydir/temp-appendonly.aof.incr", cmd2.len() as u64)),
                ),
            ],
        );

        let m_sz = manifest.len() as u64;
        let c2_sz = cmd2.len() as u64;
        run.simdisk_events = vec![
            mk_disk(
                1,
                20,
                20,
                SimDiskPhase::Complete,
                SimDiskOp::Mkdir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                2,
                25,
                25,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(1),
                Some(1),
                Some(""),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            // AOFRW child writes temp-rewriteaof-99.aof (ino=3).
            mk_disk(
                3,
                160,
                160,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(3),
                Some(1),
                Some("temp-rewriteaof-99.aof"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                4,
                170,
                170,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(3),
                Some(1),
                Some("temp-rewriteaof-99.aof"),
                None,
                Some(0),
                Some(10),
                Some(10),
                Some(0),
                0,
            ),
            mk_disk(
                5,
                180,
                180,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(3),
                Some(1),
                Some("temp-rewriteaof-99.aof"),
                None,
                None,
                None,
                Some(10),
                Some(10),
                0,
            ),
            // Parent opens temp-appendonly.aof.incr (ino=4), writes + fdatasyncs at t=230 (BEFORE manifest commit!).
            mk_disk(
                6,
                190,
                190,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(4),
                Some(2),
                Some("appendonlydir/temp-appendonly.aof.incr"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                7,
                210,
                210,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/temp-appendonly.aof.incr"),
                None,
                Some(0),
                Some(c2_sz),
                Some(c2_sz),
                Some(0),
                0,
            ),
            mk_disk(
                8,
                230,
                230,
                SimDiskPhase::Complete,
                SimDiskOp::Fdatasync,
                Some(4),
                Some(2),
                Some("appendonlydir/temp-appendonly.aof.incr"),
                None,
                None,
                None,
                Some(c2_sz),
                Some(c2_sz),
                0,
            ),
            // backgroundRewriteDoneHandler renames both files, writes+fsyncs manifest, fsyncs appendonlydir at t=300.
            mk_disk(
                9,
                260,
                260,
                SimDiskPhase::Complete,
                SimDiskOp::Rename,
                Some(3),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.base.rdb"),
                Some("temp-rewriteaof-99.aof"),
                None,
                None,
                Some(10),
                Some(10),
                0,
            ),
            mk_disk(
                10,
                270,
                270,
                SimDiskPhase::Complete,
                SimDiskOp::Rename,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                Some("appendonlydir/temp-appendonly.aof.incr"),
                None,
                None,
                Some(c2_sz),
                Some(c2_sz),
                0,
            ),
            mk_disk(
                11,
                280,
                280,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(5),
                Some(2),
                Some("appendonlydir/temp-appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                12,
                285,
                285,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(5),
                Some(2),
                Some("appendonlydir/temp-appendonly.aof.manifest"),
                None,
                Some(0),
                Some(m_sz),
                Some(m_sz),
                Some(0),
                0,
            ),
            mk_disk(
                13,
                290,
                290,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(5),
                Some(2),
                Some("appendonlydir/temp-appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(m_sz),
                Some(m_sz),
                0,
            ),
            mk_disk(
                14,
                295,
                295,
                SimDiskPhase::Complete,
                SimDiskOp::Rename,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                Some("appendonlydir/temp-appendonly.aof.manifest"),
                None,
                None,
                Some(m_sz),
                Some(m_sz),
                0,
            ),
            mk_disk(
                15,
                300,
                300,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_final(
                16,
                400,
                &[
                    ("appendonlydir/appendonly.aof.1.base.rdb", 3, 10),
                    ("appendonlydir/appendonly.aof.1.incr.aof", 4, c2_sz),
                    ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
                ],
            ),
        ];

        fill_snap_sha256s(&mut run);
        let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res.integrity_issues.is_empty(),
            "{:?}",
            res.integrity_issues
        );
        let tl = &res.nodes["n1"];
        // Both the aof:null gap write and temp-appendonly.aof.incr write become durable at manifest dir-fsync t=300!
        assert_eq!(tl.units[0].durable_us, Some(300));
        assert_eq!(tl.units[1].durable_us, Some(300));
        assert_eq!(tl.units[1].aof_inode, Some(4));

        let fin = &tl.snapshots[0];
        assert_eq!(
            fin.predicted_state.get(0, b"k_gap").map(|e| &e.value),
            Some(&KvValue::String(b"v1".to_vec()))
        );
        assert_eq!(
            fin.predicted_state.get(0, b"k_incr").map(|e| &e.value),
            Some(&KvValue::String(b"v2".to_vec()))
        );
    }

    #[test]
    fn crash_policies_land_unsynced_prefix_and_sabotage() {
        // 1. CrashPolicy::Land promotes pending op with submit_us < crash_t_us into durable_us.
        // 2. CrashPolicy::UnsyncedPrefix emits synthetic Complete with submit_us == crash_t_us:
        //    passes durable_files cross-check AND torn final AOF is allowed, WITHOUT setting durable_us!
        // 3. CrashPolicy::SabotageDropDurableBytes skips durable_files mismatch and adopts truncated state.
        let manifest = "file appendonly.aof.1.incr.aof seq 1 type i\n";
        let cmd1 = resp_cmd(&["SET", "k1", "v1"]);
        let cmd2 = resp_cmd(&["SET", "k2", "v2"]);
        let mut both = cmd1.clone();
        both.extend_from_slice(&cmd2);
        let torn_len = cmd1.len() + 7; // mid-command torn tail inside cmd2

        // Case A: UnsyncedPrefix with synthetic Truncate + Fsync at crash_t_us=500.
        let snap_unsynced = TempDir::new().unwrap();
        write_snap_file(
            &snap_unsynced,
            "appendonlydir/appendonly.aof.manifest",
            manifest.as_bytes(),
        );
        write_snap_file(
            &snap_unsynced,
            "appendonlydir/appendonly.aof.1.incr.aof",
            &both[..torn_len],
        );

        let mut run = base_loaded_run(true, &[]);
        run.snapshots.insert(
            ("n1".into(), "crash_1".into()),
            DiscoveredSnapshot {
                node_id: "n1".into(),
                snap_id: "crash_1".into(),
                crash_id: Some(1),
                dir: snap_unsynced.path().to_path_buf(),
            },
        );
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(
                    1,
                    50,
                    BootMode::Empty,
                    TraceAofState::On,
                    None,
                    &["appendonlydir/appendonly.aof.1.incr.aof"],
                ),
                mk_mutate(
                    1,
                    2,
                    100,
                    1,
                    &["SET", "k1", "v1"],
                    Some(("appendonlydir/appendonly.aof.1.incr.aof", cmd1.len() as u64)),
                ),
                mk_mutate(
                    1,
                    3,
                    200,
                    2,
                    &["SET", "k2", "v2"],
                    Some(("appendonlydir/appendonly.aof.1.incr.aof", both.len() as u64)),
                ),
            ],
        );
        let m_sz = manifest.len() as u64;
        run.simdisk_events = vec![
            mk_disk(
                1,
                10,
                10,
                SimDiskPhase::Complete,
                SimDiskOp::Mkdir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                2,
                15,
                15,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                3,
                20,
                20,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                4,
                25,
                25,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                Some(0),
                Some(m_sz),
                Some(m_sz),
                Some(0),
                0,
            ),
            mk_disk(
                5,
                30,
                30,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(m_sz),
                Some(m_sz),
                0,
            ),
            mk_disk(
                6,
                35,
                35,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                7,
                40,
                40,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(1),
                Some(1),
                Some(""),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            // Unsynced writes (no pre-crash fdatasync!).
            mk_disk(
                8,
                110,
                110,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                Some(0),
                Some(cmd1.len() as u64),
                Some(cmd1.len() as u64),
                Some(0),
                0,
            ),
            mk_disk(
                9,
                210,
                210,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                Some(cmd1.len() as u64),
                Some(cmd2.len() as u64),
                Some(both.len() as u64),
                Some(0),
                0,
            ),
            // Synthetic UnsyncedPrefix writeback records (submit_us == t_us == 500).
            mk_disk(
                10,
                500,
                500,
                SimDiskPhase::Complete,
                SimDiskOp::Truncate,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                Some(torn_len as u64),
                Some(torn_len as u64),
                Some(0),
                0,
            ),
            mk_disk(
                11,
                500,
                500,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(torn_len as u64),
                Some(torn_len as u64),
                0,
            ),
            mk_crash(
                12,
                500,
                1,
                CrashPolicy::UnsyncedPrefix,
                &[
                    (
                        "appendonlydir/appendonly.aof.1.incr.aof",
                        4,
                        torn_len as u64,
                    ),
                    ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
                ],
            ),
        ];

        fill_snap_sha256s(&mut run);
        let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res.integrity_issues.is_empty(),
            "{:?}",
            res.integrity_issues
        );
        let tl = &res.nodes["n1"];
        // Finding #7: synthetic crash writeback MUST NOT set pre-crash durable_us!
        assert_eq!(tl.units[0].durable_us, None);
        assert_eq!(tl.units[1].durable_us, None);
        // Yet cmd1 survived in crash_1 while torn cmd2 did not!
        assert!(tl.snapshots[0].predicted_state.get(0, b"k1").is_some());
        assert!(tl.snapshots[0].predicted_state.get(0, b"k2").is_none());

        // Case B: CrashPolicy::Land sets durable_us on landed fdatasync (submit_us=120 < crash=500).
        let snap_land = TempDir::new().unwrap();
        write_snap_file(
            &snap_land,
            "appendonlydir/appendonly.aof.manifest",
            manifest.as_bytes(),
        );
        write_snap_file(&snap_land, "appendonlydir/appendonly.aof.1.incr.aof", &cmd1);
        run.snapshots.insert(
            ("n1".into(), "crash_1".into()),
            DiscoveredSnapshot {
                node_id: "n1".into(),
                snap_id: "crash_1".into(),
                crash_id: Some(1),
                dir: snap_land.path().to_path_buf(),
            },
        );
        run.simdisk_events.truncate(8); // keep through cmd1 write
        run.simdisk_events.push(mk_disk(
            9,
            120,
            120,
            SimDiskPhase::Held,
            SimDiskOp::Fdatasync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(cmd1.len() as u64),
            Some(0),
            0,
        ));
        run.simdisk_events.push(mk_disk(
            10,
            120,
            500,
            SimDiskPhase::Complete,
            SimDiskOp::Fdatasync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(cmd1.len() as u64),
            Some(cmd1.len() as u64),
            0,
        ));
        run.simdisk_events.push(mk_crash(
            11,
            500,
            1,
            CrashPolicy::Land,
            &[
                (
                    "appendonlydir/appendonly.aof.1.incr.aof",
                    4,
                    cmd1.len() as u64,
                ),
                ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
            ],
        ));
        fill_snap_sha256s(&mut run);
        let res_land = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res_land.integrity_issues.is_empty(),
            "{:?}",
            res_land.integrity_issues
        );
        assert_eq!(res_land.nodes["n1"].units[0].durable_us, Some(500));

        // Case C: SabotageDropDurableBytes truncates durable bytes silently without failing cross-check.
        let snap_sab = TempDir::new().unwrap();
        write_snap_file(
            &snap_sab,
            "appendonlydir/appendonly.aof.manifest",
            manifest.as_bytes(),
        );
        write_snap_file(&snap_sab, "appendonlydir/appendonly.aof.1.incr.aof", b"");
        run.snapshots.insert(
            ("n1".into(), "crash_1".into()),
            DiscoveredSnapshot {
                node_id: "n1".into(),
                snap_id: "crash_1".into(),
                crash_id: Some(1),
                dir: snap_sab.path().to_path_buf(),
            },
        );
        run.simdisk_events.pop(); // replace CrashPolicy::Land with SabotageDropDurableBytes
        run.simdisk_events.push(mk_crash(
            11,
            500,
            1,
            CrashPolicy::SabotageDropDurableBytes { max_bytes: 64 },
            &[
                ("appendonlydir/appendonly.aof.1.incr.aof", 4, 0),
                ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
            ],
        ));
        fill_snap_sha256s(&mut run);
        let res_sab = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res_sab.integrity_issues.is_empty(),
            "sabotage should not emit simdisk_durable_files_mismatch: {:?}",
            res_sab.integrity_issues
        );
        assert!(res_sab.nodes["n1"].snapshots[0]
            .predicted_state
            .get(0, b"k1")
            .is_none());
        assert!(!res_sab.nodes["n1"].snapshots[0]
            .surviving_eus
            .contains(&res_sab.nodes["n1"].units[0].id));
    }

    #[test]
    fn stock_bug2_dangling_manifest_and_corrupt_final_aof_detected() {
        // Stock Bug 2: manifest references appendonly.aof.2.base.rdb which is missing from durable dir & disk.
        let snap_bug2 = TempDir::new().unwrap();
        let bad_manifest = "file appendonly.aof.2.base.rdb seq 2 type b\nfile appendonly.aof.2.incr.aof seq 2 type i\n";
        write_snap_file(
            &snap_bug2,
            "appendonlydir/appendonly.aof.manifest",
            bad_manifest.as_bytes(),
        );
        write_snap_file(&snap_bug2, "appendonlydir/appendonly.aof.2.incr.aof", b"");

        let mut run = base_loaded_run(true, &[]);
        run.snapshots.insert(
            ("n1".into(), "crash_1".into()),
            DiscoveredSnapshot {
                node_id: "n1".into(),
                snap_id: "crash_1".into(),
                crash_id: Some(1),
                dir: snap_bug2.path().to_path_buf(),
            },
        );
        run.node_traces.insert(
            "n1".into(),
            vec![mk_boot(
                1,
                10,
                BootMode::Empty,
                TraceAofState::On,
                None,
                &[],
            )],
        );
        let m_sz = bad_manifest.len() as u64;
        run.simdisk_events = vec![
            mk_disk(
                1,
                10,
                10,
                SimDiskPhase::Complete,
                SimDiskOp::Mkdir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                2,
                15,
                15,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.2.incr.aof"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                3,
                20,
                20,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                4,
                25,
                25,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                Some(0),
                Some(m_sz),
                Some(m_sz),
                Some(0),
                0,
            ),
            mk_disk(
                5,
                30,
                30,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(m_sz),
                Some(m_sz),
                0,
            ),
            mk_disk(
                6,
                35,
                35,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                7,
                40,
                40,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(1),
                Some(1),
                Some(""),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_crash(
                8,
                100,
                1,
                CrashPolicy::Drop,
                &[
                    ("appendonlydir/appendonly.aof.2.incr.aof", 4, 0),
                    ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
                ],
            ),
        ];

        let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res.integrity_issues
                .iter()
                .any(|i| i.code == "dangling_manifest_entry"),
            "expected dangling_manifest_entry, got {:?}",
            res.integrity_issues
        );
        assert!(res.nodes["n1"].snapshots[0].has_manifest_error);

        // Blind Spot #4: truncated final .incr.aof under CrashPolicy::Drop MUST emit final_aof_truncated!
        let snap_trunc = TempDir::new().unwrap();
        let ok_manifest = "file appendonly.aof.1.incr.aof seq 1 type i\n";
        let torn = b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$2\r\nv";
        write_snap_file(
            &snap_trunc,
            "appendonlydir/appendonly.aof.manifest",
            ok_manifest.as_bytes(),
        );
        write_snap_file(&snap_trunc, "appendonlydir/appendonly.aof.1.incr.aof", torn);

        let mut run2 = base_loaded_run(true, &[]);
        run2.snapshots.insert(
            ("n1".into(), "final".into()),
            DiscoveredSnapshot {
                node_id: "n1".into(),
                snap_id: "final".into(),
                crash_id: None,
                dir: snap_trunc.path().to_path_buf(),
            },
        );
        run2.node_traces.insert(
            "n1".into(),
            vec![mk_boot(
                1,
                10,
                BootMode::Empty,
                TraceAofState::On,
                None,
                &[],
            )],
        );
        let ok_m_sz = ok_manifest.len() as u64;
        let t_sz = torn.len() as u64;
        run2.simdisk_events = vec![
            mk_disk(
                1,
                10,
                10,
                SimDiskPhase::Complete,
                SimDiskOp::Mkdir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                2,
                15,
                15,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                3,
                18,
                18,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                Some(0),
                Some(t_sz),
                Some(t_sz),
                Some(0),
                0,
            ),
            mk_disk(
                4,
                19,
                19,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(t_sz),
                Some(t_sz),
                0,
            ),
            mk_disk(
                5,
                20,
                20,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                6,
                25,
                25,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                Some(0),
                Some(ok_m_sz),
                Some(ok_m_sz),
                Some(0),
                0,
            ),
            mk_disk(
                7,
                30,
                30,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(ok_m_sz),
                Some(ok_m_sz),
                0,
            ),
            mk_disk(
                8,
                35,
                35,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                9,
                40,
                40,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(1),
                Some(1),
                Some(""),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_final(
                10,
                100,
                &[
                    ("appendonlydir/appendonly.aof.1.incr.aof", 4, t_sz),
                    ("appendonlydir/appendonly.aof.manifest", 5, ok_m_sz),
                ],
            ),
        ];

        let res2 = reconstruct_nodes(&run2, &ClockModel::empty(), &[]);
        assert!(
            res2.integrity_issues
                .iter()
                .any(|i| i.code == "final_aof_truncated"),
            "expected final_aof_truncated, got {:?}",
            res2.integrity_issues
        );
    }

    #[test]
    fn multi_boot_ttl_purge_dynamic_appendfsync_and_disk_errors() {
        let snap1 = TempDir::new().unwrap();
        let manifest = "file appendonly.aof.1.incr.aof seq 1 type i\n";
        // k_live has no TTL; k_exp expires at wall_ms 1_000_200 (before Boot 2 wall_ms 1_000_500!).
        let cmd1 = resp_cmd(&["SET", "k_live", "v1"]);
        let cmd2 = resp_cmd(&["SET", "k_exp", "v2", "PXAT", "1000200"]);
        let mut aof1 = cmd1.clone();
        aof1.extend_from_slice(&cmd2);

        write_snap_file(
            &snap1,
            "appendonlydir/appendonly.aof.manifest",
            manifest.as_bytes(),
        );
        write_snap_file(&snap1, "appendonlydir/appendonly.aof.1.incr.aof", &aof1);

        let mut run = base_loaded_run(true, &[("appendfsync", "everysec")]);
        run.snapshots.insert(
            ("n1".into(), "crash_1".into()),
            DiscoveredSnapshot {
                node_id: "n1".into(),
                snap_id: "crash_1".into(),
                crash_id: Some(1),
                dir: snap1.path().to_path_buf(),
            },
        );
        // Dynamic CONFIG SET appendfsync always at t=150 in Boot 1.
        run.client_ops.push(dst_schema::ClientHistoryRecord {
            op_id: 100,
            attempt: 1,
            worker_id: 0,
            pipe_id: None,
            target_node: "n1".into(),
            conn_id: "cfg".into(),
            wire_seq: Some(1),
            slot: None,
            db: 0,
            cmd: ByteStr::from("CONFIG"),
            args: vec![
                ByteStr::from("SET"),
                ByteStr::from("appendfsync"),
                ByteStr::from("always"),
            ],
            sub_ops: None,
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(dst_schema::RespValue::Status {
                val: ByteStr::from("OK"),
            }),
            invoke_us: 140,
            complete_us: Some(150),
            disconnect_us: None,
        });

        let cmd3 = resp_cmd(&["SET", "k_boot2", "v3"]);
        let aof2_end = (aof1.len() + cmd3.len()) as u64;
        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(
                    1,
                    50,
                    BootMode::Empty,
                    TraceAofState::On,
                    None,
                    &["appendonlydir/appendonly.aof.1.incr.aof"],
                ),
                mk_mutate(
                    1,
                    2,
                    100,
                    1,
                    &["SET", "k_live", "v1"],
                    Some(("appendonlydir/appendonly.aof.1.incr.aof", cmd1.len() as u64)),
                ),
                mk_mutate(
                    1,
                    3,
                    200,
                    2,
                    &["SET", "k_exp", "v2", "PXAT", "1000200"],
                    Some(("appendonlydir/appendonly.aof.1.incr.aof", aof1.len() as u64)),
                ),
                // Boot 2 at t_us=500_000 (wall_ms = 1_000_500 > 1_000_200!).
                mk_boot(
                    2,
                    500_000,
                    BootMode::Aof,
                    TraceAofState::On,
                    None,
                    &["appendonlydir/appendonly.aof.1.incr.aof"],
                ),
                mk_mutate(
                    2,
                    2,
                    600_000,
                    1,
                    &["SET", "k_boot2", "v3"],
                    Some(("appendonlydir/appendonly.aof.1.incr.aof", aof2_end)),
                ),
            ],
        );

        let m_sz = manifest.len() as u64;
        let aof1_sz = aof1.len() as u64;
        run.simdisk_events = vec![
            mk_disk(
                1,
                10,
                10,
                SimDiskPhase::Complete,
                SimDiskOp::Mkdir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                2,
                15,
                15,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                3,
                20,
                20,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                4,
                25,
                25,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                Some(0),
                Some(m_sz),
                Some(m_sz),
                Some(0),
                0,
            ),
            mk_disk(
                5,
                30,
                30,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(m_sz),
                Some(m_sz),
                0,
            ),
            mk_disk(
                6,
                35,
                35,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                7,
                40,
                40,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(1),
                Some(1),
                Some(""),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                8,
                210,
                210,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                Some(0),
                Some(aof1_sz),
                Some(aof1_sz),
                Some(0),
                0,
            ),
            mk_disk(
                9,
                220,
                220,
                SimDiskPhase::Complete,
                SimDiskOp::Fdatasync,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(aof1_sz),
                Some(aof1_sz),
                0,
            ),
            // Injected EIO on fdatasync in Boot 1 recorded into disk_errors!
            mk_disk(
                10,
                250,
                250,
                SimDiskPhase::Complete,
                SimDiskOp::Fdatasync,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(aof1_sz),
                Some(aof1_sz),
                5,
            ),
            mk_crash(
                11,
                300,
                1,
                CrashPolicy::Drop,
                &[
                    ("appendonlydir/appendonly.aof.1.incr.aof", 4, aof1_sz),
                    ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
                ],
            ),
            // Boot 2 reopens surviving inode 4 and appends + fdatasyncs cmd3.
            mk_disk(
                12,
                510_000,
                510_000,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(aof1_sz),
                Some(aof1_sz),
                0,
            ),
            mk_disk(
                13,
                610_000,
                610_000,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                Some(aof1_sz),
                Some(cmd3.len() as u64),
                Some(aof2_end),
                Some(aof1_sz),
                0,
            ),
            mk_disk(
                14,
                620_000,
                620_000,
                SimDiskPhase::Complete,
                SimDiskOp::Fdatasync,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(aof2_end),
                Some(aof2_end),
                0,
            ),
        ];

        fill_snap_sha256s(&mut run);
        let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res.integrity_issues.is_empty(),
            "{:?}",
            res.integrity_issues
        );
        let tl = &res.nodes["n1"];
        assert_eq!(tl.boots.len(), 2);
        assert_eq!(tl.units[0].appendfsync_mode, "everysec");
        assert_eq!(tl.units[1].appendfsync_mode, "always");
        // Reboot resets to valkey.conf initial_appendfsync ("everysec").
        assert_eq!(tl.units[2].appendfsync_mode, "everysec");
        assert_eq!(tl.units[2].durable_us, Some(620_000));
        assert_eq!(tl.disk_errors, vec![(1, 250, SimDiskOp::Fdatasync, 5)]);

        // Finding #1: Valkey `BootMode::Aof` never purges expired keys during load, so `k_exp`
        // remains present at boot 2 startup with its original `expire_at_ms = Some(1_000_200)`
        // until active/lazy expiry emits `UNLINK`.
        assert!(tl.boots[1].start_state.get(0, b"k_live").is_some());
        assert_eq!(
            tl.boots[1]
                .start_state
                .get(0, b"k_exp")
                .and_then(|e| e.expire_at_ms),
            Some(1_000_200)
        );
        let b2_idx = tl.boot_start_state_idx[&2];
        assert!(tl.states[b2_idx].get(0, b"k_live").is_some());
        assert!(tl.states[b2_idx].get(0, b"k_exp").is_some());
        assert!(tl.states[tl.units[2].timeline_idx]
            .get(0, b"k_boot2")
            .is_some());
    }

    #[test]
    fn verifier_regressions_reopened_inode_quiesce_undo_and_sha256_corruption() {
        // Finding #2: Boot 1 writes k1 (fsynced) + k_lost (un-fsynced, discarded on crash_1).
        // Boot 2 reopens the SAME `.incr.aof` inode at k1's offset and appends k2 past k_lost's
        // old end_off. Final snapshot MUST contain k1 + k2 and MUST NOT resurrect k_lost!
        let snap1 = TempDir::new().unwrap();
        let snap_fin = TempDir::new().unwrap();
        let manifest = "file appendonly.aof.1.incr.aof seq 1 type i\n";
        let cmd_k1 = resp_cmd(&["SET", "k1", "v1"]);
        let cmd_lost = resp_cmd(&["SET", "k_lost", "discarded"]);
        let cmd_k2 = resp_cmd(&["SET", "k2", "v2_longer_payload_past_lost"]);
        let mut aof_fin = cmd_k1.clone();
        aof_fin.extend_from_slice(&cmd_k2);

        write_snap_file(
            &snap1,
            "appendonlydir/appendonly.aof.manifest",
            manifest.as_bytes(),
        );
        write_snap_file(&snap1, "appendonlydir/appendonly.aof.1.incr.aof", &cmd_k1);
        write_snap_file(
            &snap_fin,
            "appendonlydir/appendonly.aof.manifest",
            manifest.as_bytes(),
        );
        write_snap_file(
            &snap_fin,
            "appendonlydir/appendonly.aof.1.incr.aof",
            &aof_fin,
        );

        let mut run = base_loaded_run(true, &[("appendfsync", "always")]);
        // Finding #3: ValkeyAdmin atom changing appendfsync everysec -> quiesce_undo always.
        run.schedule.atoms.push(dst_schema::FaultAtom {
            id: 7,
            rng_seed: 1,
            trigger: dst_schema::AtomTrigger::Time { at_ms: 10 },
            window: dst_schema::AtomWindow {
                after_ms: 0,
                until_ms: 1000,
                delay_ms: 0,
            },
            action: FaultAction::ValkeyAdmin {
                target: dst_schema::FaultNodeRef::Node {
                    node_id: "n1".into(),
                },
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![vec![
                    "CONFIG".into(),
                    "SET".into(),
                    "appendfsync".into(),
                    "everysec".into(),
                ]],
                undo_after_ms: None,
                quiesce_undo: Some(vec![vec![
                    "CONFIG".into(),
                    "SET".into(),
                    "appendfsync".into(),
                    "always".into(),
                ]]),
            },
        });
        run.director_trace = vec![
            dst_schema::DirectorTraceRecord {
                seq: 1,
                t_us: 150,
                event: DirectorEventKind::AtomFired,
                atom_id: Some(7),
                action_kind: Some("valkey_admin".into()),
                resolved_target: Some("n1".into()),
                detail: None,
            },
            dst_schema::DirectorTraceRecord {
                seq: 2,
                t_us: 160,
                event: DirectorEventKind::AdminReply,
                atom_id: Some(7),
                action_kind: Some("valkey_admin".into()),
                resolved_target: Some("n1".into()),
                detail: Some("req_id=1 is_undo=false sent_any_bytes=true ok=true".into()),
            },
            dst_schema::DirectorTraceRecord {
                seq: 3,
                t_us: 550,
                event: DirectorEventKind::QuiesceStart,
                atom_id: None,
                action_kind: None,
                resolved_target: None,
                detail: None,
            },
            dst_schema::DirectorTraceRecord {
                seq: 4,
                t_us: 560,
                event: DirectorEventKind::AdminReply,
                atom_id: Some(7),
                action_kind: Some("valkey_admin".into()),
                resolved_target: Some("n1".into()),
                detail: Some("req_id=2 is_undo=true sent_any_bytes=true ok=true".into()),
            },
        ];
        run.snapshots.insert(
            ("n1".into(), "crash_1".into()),
            DiscoveredSnapshot {
                node_id: "n1".into(),
                snap_id: "crash_1".into(),
                crash_id: Some(1),
                dir: snap1.path().to_path_buf(),
            },
        );
        run.snapshots.insert(
            ("n1".into(), "final".into()),
            DiscoveredSnapshot {
                node_id: "n1".into(),
                snap_id: "final".into(),
                crash_id: None,
                dir: snap_fin.path().to_path_buf(),
            },
        );

        let k1_len = cmd_k1.len() as u64;
        let lost_end = (cmd_k1.len() + cmd_lost.len()) as u64;
        let fin_len = aof_fin.len() as u64;
        let m_sz = manifest.len() as u64;

        run.node_traces.insert(
            "n1".into(),
            vec![
                mk_boot(
                    1,
                    50,
                    BootMode::Empty,
                    TraceAofState::On,
                    None,
                    &["appendonlydir/appendonly.aof.1.incr.aof"],
                ),
                mk_mutate(
                    1,
                    2,
                    100,
                    1,
                    &["SET", "k1", "v1"],
                    Some(("appendonlydir/appendonly.aof.1.incr.aof", k1_len)),
                ),
                mk_mutate(
                    1,
                    3,
                    200,
                    2,
                    &["SET", "k_lost", "discarded"],
                    Some(("appendonlydir/appendonly.aof.1.incr.aof", lost_end)),
                ),
                mk_boot(
                    2,
                    500,
                    BootMode::Aof,
                    TraceAofState::On,
                    None,
                    &["appendonlydir/appendonly.aof.1.incr.aof"],
                ),
                mk_mutate(
                    2,
                    2,
                    600,
                    1,
                    &["SET", "k2", "v2_longer_payload_past_lost"],
                    Some(("appendonlydir/appendonly.aof.1.incr.aof", fin_len)),
                ),
            ],
        );
        run.simdisk_events = vec![
            mk_disk(
                1,
                10,
                10,
                SimDiskPhase::Complete,
                SimDiskOp::Mkdir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                2,
                15,
                15,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                3,
                20,
                20,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                4,
                25,
                25,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                Some(0),
                Some(m_sz),
                Some(m_sz),
                Some(0),
                0,
            ),
            mk_disk(
                5,
                30,
                30,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                None,
                None,
                None,
                Some(m_sz),
                Some(m_sz),
                0,
            ),
            mk_disk(
                6,
                35,
                35,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                7,
                40,
                40,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(1),
                Some(1),
                Some(""),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_disk(
                8,
                105,
                105,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                Some(0),
                Some(k1_len),
                Some(k1_len),
                Some(0),
                0,
            ),
            mk_disk(
                9,
                110,
                110,
                SimDiskPhase::Complete,
                SimDiskOp::Fdatasync,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(k1_len),
                Some(k1_len),
                0,
            ),
            mk_disk(
                10,
                205,
                205,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                Some(k1_len),
                Some(cmd_lost.len() as u64),
                Some(lost_end),
                Some(k1_len),
                0,
            ),
            mk_crash(
                11,
                300,
                1,
                CrashPolicy::Drop,
                &[
                    ("appendonlydir/appendonly.aof.1.incr.aof", 4, k1_len),
                    ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
                ],
            ),
            mk_disk(
                12,
                605,
                605,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                Some(k1_len),
                Some(cmd_k2.len() as u64),
                Some(fin_len),
                Some(k1_len),
                0,
            ),
            mk_disk(
                13,
                610,
                610,
                SimDiskPhase::Complete,
                SimDiskOp::Fdatasync,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                None,
                None,
                None,
                Some(fin_len),
                Some(fin_len),
                0,
            ),
            mk_final(
                14,
                700,
                &[
                    ("appendonlydir/appendonly.aof.1.incr.aof", 4, fin_len),
                    ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
                ],
            ),
        ];

        fill_snap_sha256s(&mut run);
        let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res.integrity_issues.is_empty(),
            "{:?}",
            res.integrity_issues
        );
        let tl = &res.nodes["n1"];
        // Finding #3: eu 0 (t=100) always, eu 1 (t=200) everysec, eu 2 (t=600, after is_undo=true) always!
        assert_eq!(tl.units[0].appendfsync_mode, "always");
        assert_eq!(tl.units[1].appendfsync_mode, "everysec");
        assert_eq!(tl.units[2].appendfsync_mode, "always");

        // Finding #2: final snapshot has k1 + k2, and MUST NOT resurrect discarded k_lost!
        let fin = tl.snapshots.last().unwrap();
        assert!(fin.predicted_state.get(0, b"k1").is_some());
        assert!(fin.predicted_state.get(0, b"k2").is_some());
        assert!(fin.predicted_state.get(0, b"k_lost").is_none());
        assert!(!fin.surviving_eus.contains(&tl.units[1].id));

        // Finding #7: flipping 1 byte of the materialized final AOF (same length!) MUST trip
        // `snapshot_file_sha256_mismatch`.
        let mut flipped = aof_fin.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        write_snap_file(
            &snap_fin,
            "appendonlydir/appendonly.aof.1.incr.aof",
            &flipped,
        );
        let res_corrupt = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res_corrupt
                .integrity_issues
                .iter()
                .any(|i| i.code == "snapshot_file_sha256_mismatch"),
            "expected snapshot_file_sha256_mismatch, got {:?}",
            res_corrupt.integrity_issues
        );
    }

    #[test]
    fn crashed_unlogged_replica_sync_rdb_resolves_primary_state_and_rejects_unknown_replid() {
        // 1. Filename classifier distinguishes `src/replication.c:4915` (`temp-<ts>.<pid>.rdb`)
        //    from local SAVE (`temp-<pid>.rdb`) and forkless (`temp-forkless-<pid>-<n>.rdb`).
        assert!(is_replica_sync_temp_rdb("temp-946684803.1001.rdb"));
        assert!(!is_replica_sync_temp_rdb("temp-1001.rdb"));
        assert!(!is_replica_sync_temp_rdb("temp-forkless-1001-1.rdb"));
        assert!(!is_replica_sync_temp_rdb("temp-abc.1001.rdb"));
        assert!(!is_replica_sync_temp_rdb("temp-.1001.rdb"));
        assert!(!is_replica_sync_temp_rdb("dump.rdb"));

        // 2. Two-node RDB-only run:
        //    - n1 writes `p_key = p_val` on replid `repl_p` at offset 40.
        //    - n2 had local pre-sync key `stale_key = stale_val` in boot 1, then receives a
        //      disk-backed FULLRESYNC (`temp-946684803.1001.rdb -> dump.rdb`), and is SIGKILLed
        //      inside `rdbLoad()` BEFORE `DST_TRACE_REPL_SYNC(full_sync=true)` can be logged.
        //    - n2 reboots in boot 2 with `BootMode::Rdb` and `(replid=repl_p, repl_offset=40)`.
        //    Predicted state of n2's `crash_1` AND boot 2 `start_state` MUST equal n1's state
        //    (`p_key` present, `stale_key` absent).
        let repl_p = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let repl_n2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let mut run = base_loaded_run(false, &[]);
        let mut n2_spec = run.schedule.topology.nodes[0].clone();
        n2_spec.node_id = "n2".into();
        n2_spec.ip = "11.0.0.2".into();
        n2_spec.initial_role = InitialRole::Replica;
        n2_spec.initial_primary_node = Some("n1".into());
        run.schedule.topology.nodes.push(n2_spec);
        run.workload.nodes.push(ClientNodeEndpoint {
            node_id: "n2".into(),
            ip: "11.0.0.2".into(),
            port: 6379,
            tls_port: None,
            role_hint: NodeRoleHint::Replica,
        });

        let mut n1_boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::Off, None, &[]);
        if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            role,
            replid,
            repl_offset,
            ..
        }) = &mut n1_boot.payload
        {
            *role = NodeRole::Primary;
            *replid = repl_p.into();
            *repl_offset = 0;
        }
        let mut n1_mut = mk_mutate(1, 2, 200, 1, &["SET", "p_key", "p_val"], None);
        if let NodeTracePayload::Mutate(m) = &mut n1_mut.payload {
            m.repl = Some(dst_schema::ReplAnchor {
                replid: repl_p.into(),
                end_off: 40,
            });
        }
        run.node_traces.insert("n1".into(), vec![n1_boot, n1_mut]);

        let mut n2_boot1 = mk_boot(1, 100, BootMode::Empty, TraceAofState::Off, None, &[]);
        n2_boot1.node_id = "n2".into();
        if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            role,
            replid,
            repl_offset,
            ..
        }) = &mut n2_boot1.payload
        {
            *role = NodeRole::Replica;
            *replid = repl_n2.into();
            *repl_offset = 0;
        }
        let mut n2_stale = mk_mutate(1, 2, 150, 1, &["SET", "stale_key", "stale_val"], None);
        n2_stale.node_id = "n2".into();

        let mut n2_boot2 = mk_boot(2, 500, BootMode::Rdb, TraceAofState::Off, None, &[]);
        n2_boot2.node_id = "n2".into();
        if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            role,
            replid,
            repl_offset,
            ..
        }) = &mut n2_boot2.payload
        {
            *role = NodeRole::Replica;
            *replid = repl_p.into();
            *repl_offset = 40;
        }
        run.node_traces
            .insert("n2".into(), vec![n2_boot1, n2_stale, n2_boot2]);

        let mk_n2_disk = |seq: u64,
                          t_us: u64,
                          op: SimDiskOp,
                          ino: Option<u64>,
                          path: Option<&str>,
                          old_path: Option<&str>,
                          staged: Option<u64>,
                          dur: Option<u64>| {
            let mut ev = mk_disk(
                seq,
                t_us,
                t_us,
                SimDiskPhase::Complete,
                op,
                ino,
                Some(1),
                path,
                old_path,
                None,
                None,
                staged,
                dur,
                0,
            );
            ev.node_id = "n2".into();
            ev
        };
        let mut c1 = mk_crash(
            6,
            350,
            1,
            CrashPolicy::UnsyncedPrefix,
            &[("dump.rdb", 3, 256)],
        );
        c1.node_id = "n2".into();
        let mut fin = mk_final(7, 700, &[("dump.rdb", 3, 256)]);
        fin.node_id = "n2".into();

        run.simdisk_events = vec![
            mk_n2_disk(
                1,
                250,
                SimDiskOp::Open,
                Some(3),
                Some("temp-946684803.1001.rdb"),
                None,
                Some(0),
                Some(0),
            ),
            mk_n2_disk(
                2,
                260,
                SimDiskOp::Write,
                Some(3),
                Some("temp-946684803.1001.rdb"),
                None,
                Some(256),
                Some(0),
            ),
            mk_n2_disk(
                3,
                270,
                SimDiskOp::Fsync,
                Some(3),
                Some("temp-946684803.1001.rdb"),
                None,
                Some(256),
                Some(256),
            ),
            mk_n2_disk(
                4,
                280,
                SimDiskOp::Rename,
                Some(3),
                Some("dump.rdb"),
                Some("temp-946684803.1001.rdb"),
                Some(256),
                Some(256),
            ),
            mk_n2_disk(
                5,
                290,
                SimDiskOp::FsyncDir,
                Some(1),
                Some("."),
                None,
                None,
                None,
            ),
            c1,
            fin,
        ];

        let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res.integrity_issues.is_empty(),
            "unexpected integrity issues: {:?}",
            res.integrity_issues
        );
        let n2_tl = &res.nodes["n2"];
        let crash1 = n2_tl
            .snapshots
            .iter()
            .find(|s| s.snap_id == "crash_1")
            .unwrap();
        assert!(crash1.predicted_state.get(0, b"p_key").is_some());
        assert!(crash1.predicted_state.get(0, b"stale_key").is_none());
        let boot2 = n2_tl.boots.iter().find(|b| b.boot_id == 2).unwrap();
        assert!(boot2.start_state.get(0, b"p_key").is_some());
        assert!(boot2.start_state.get(0, b"stale_key").is_none());

        // 3. Adversarial negative: if n2's boot 2 carries a fabricated unknown replid, the
        //    unlogged replica sync RDB MUST fail closed with `unknown_rdb_origin` (never fall back
        //    to Pass C or to the local synchronous-SAVE heuristic).
        let mut bad_run = run;
        if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot { replid, .. }) =
            &mut bad_run.node_traces.get_mut("n2").unwrap()[2].payload
        {
            *replid = "cccccccccccccccccccccccccccccccccccccccc".to_owned();
        }
        let bad_res = reconstruct_nodes(&bad_run, &ClockModel::empty(), &[]);
        assert!(
            bad_res
                .integrity_issues
                .iter()
                .any(|i| i.node_id == "n2" && i.code == "unknown_rdb_origin"),
            "expected unknown_rdb_origin for fabricated replid, got {:?}",
            bad_res.integrity_issues
        );
    }

    #[test]
    fn empty_resp_base_aof_certifies_seq_snap_durability_while_empty_rdb_and_unfsynced_do_not() {
        let cfg = NodeConfig {
            appendonly: true,
            ..Default::default()
        };
        let mut origins = BTreeMap::new();
        origins.insert(
            10u64,
            SnapshotOrigin {
                boot_id: 1,
                cut_seq: 13,
                size_at_close: Some(0),
                override_state: None,
                aof_rewrite_wall_window: None,
            },
        );

        let mk_disk = |base_name: &str, inode: ReplayInode| -> DiskReplayState {
            let mut inodes = BTreeMap::new();
            inodes.insert(10u64, inode);
            let mut aof_entries = BTreeMap::new();
            aof_entries.insert(base_name.to_owned(), 10u64);
            DiskReplayState {
                has_events: true,
                inodes,
                path_timeline: BTreeMap::new(),
                inode_paths: BTreeMap::new(),
                pub_snapshots: vec![DirPubSnapshot {
                    t_us: 2_478_000,
                    crash_epoch: 0,
                    root_durable_entries: BTreeMap::new(),
                    aof_dir_inode: Some(2),
                    aof_dir_durable_entries: aof_entries,
                    manifest_fsync_t: Some(2_466_000),
                }],
                checkpoints: Vec::new(),
                raw_errors: Vec::new(),
            }
        };

        // 1. Legitimately empty 0-byte RESP `.base.aof` with genuine fsync certifies durability.
        let valid_empty_resp = ReplayInode {
            is_dir: false,
            first_seen_t_us: 2_348_000,
            staged_size: 0,
            durable_size: 0,
            fsync_milestones: vec![(0, 2_362_000, 0)],
            write_ranges: Vec::new(),
            had_write_error: false,
            last_fsynced_size: Some(0),
        };
        let disk_ok = mk_disk("appendonly.aof.2.base.aof", valid_empty_resp.clone());
        assert_eq!(
            compute_seq_snap_durable_us(1, 13, 0, &cfg, &disk_ok, &origins),
            Some(2_478_000)
        );

        // 2. 0-byte `.base.rdb` must NEVER be certified as durable.
        let disk_rdb = mk_disk("appendonly.aof.2.base.rdb", valid_empty_resp.clone());
        assert_eq!(
            compute_seq_snap_durable_us(1, 13, 0, &cfg, &disk_rdb, &origins),
            None
        );

        // 3. Un-fsynced 0-byte `.base.aof` (no fsync milestone) must NOT be certified.
        let mut no_fsync = valid_empty_resp.clone();
        no_fsync.fsync_milestones.clear();
        let disk_no_fsync = mk_disk("appendonly.aof.2.base.aof", no_fsync);
        assert_eq!(
            compute_seq_snap_durable_us(1, 13, 0, &cfg, &disk_no_fsync, &origins),
            None
        );

        // 4. `.base.aof` with staged writes after a size-0 fsync must NOT be certified.
        let mut dirty = valid_empty_resp;
        dirty.staged_size = 64;
        dirty.write_ranges.push((0, 64));
        let disk_dirty = mk_disk("appendonly.aof.2.base.aof", dirty);
        assert_eq!(
            compute_seq_snap_durable_us(1, 13, 0, &cfg, &disk_dirty, &origins),
            None
        );
    }

    #[test]
    fn infer_resp_base_aof_hash_expiry_cutoff_preserves_emitted_in_window_and_monotonicity() {
        // Regression for wave4e replication_side_effects_completeness seed_470116:
        // `lo=3391`, `hi=3439`. `h:7 f4` expired at 3347 (<= lo -> purged), `h:6 f4` expired at
        // 3417 (in (lo, hi], emitted in `.base.aof` -> kept!), and `h:8 f1` expiring at 3425
        // (>= 3417 -> MUST NOT be purged even if omitted from `.base.aof`!).
        let mut st = KvState::new(16);
        let apply = |st: &mut KvState, db: DbId, argv: &[&str], ms: i64| {
            let bs: Vec<ByteStr> = argv.iter().map(|s| ByteStr::from(*s)).collect();
            let _ = apply_propagated_argv(st, db, &bs, ms, &[]);
        };
        apply(
            &mut st,
            1,
            &["HSETEX", "h:7", "PXAT", "3347", "FIELDS", "1", "f4", "v7"],
            1000,
        );
        apply(
            &mut st,
            1,
            &["HSETEX", "h:6", "PXAT", "3417", "FIELDS", "1", "f4", "v6"],
            1000,
        );
        apply(
            &mut st,
            1,
            &["HSETEX", "h:8", "PXAT", "3425", "FIELDS", "1", "f1", "v8"],
            1000,
        );

        let dir = tempfile::TempDir::new().unwrap();
        let base_path = dir.path().join("appendonly.aof.2.base.aof");
        fs::write(
            &base_path,
            b"*2\r\n$6\r\nSELECT\r\n$1\r\n1\r\n\
              *8\r\n$6\r\nHSETEX\r\n$3\r\nh:6\r\n$4\r\nPXAT\r\n$4\r\n3417\r\n$6\r\nFIELDS\r\n$1\r\n1\r\n$2\r\nf4\r\n$2\r\nv6\r\n",
        )
        .unwrap();

        let cutoff = infer_resp_base_aof_hash_expiry_cutoff(&st, &base_path, 3391, 3439);
        assert_eq!(cutoff, 3416);
        st.purge_expired_hash_fields_at_or_before(cutoff);
        assert!(st.get(1, b"h:7").is_none());
        assert!(st.get(1, b"h:6").is_some());
        assert!(
            st.get(1, b"h:8").is_some(),
            "field expiring after min emitted in-window field must NOT be purged"
        );
    }

    #[test]
    fn resp_base_aof_hash_expiry_window_only_set_on_primary_cuts() {
        // Valkey #5809: replica RESP `.base.aof` rewrites preserve expired volatile hash fields
        // (`!iAmPrimary()`), while primary RESP rewrites drop fields with
        // `expiry <= commandTimeSnapshot()`. Verify `parse_node_trace` tracks active role across
        // `Boot` and `RoleChange` and only populates `aof_rewrite_wall_window` on `Primary` cuts.
        let cfg = NodeConfig {
            appendonly: true,
            appendonly_explicit: true,
            ..NodeConfig::default()
        };
        let mk_aof_fork =
            |boot_id: u32, seq: u64, t_us: u64, wall_ms: i64, pid: u32| NodeTraceRecord {
                node_id: "n1".into(),
                boot_id,
                seq,
                t_us,
                wall_ms,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose: ForkPurpose::Aof,
                    child_pid: pid,
                    cut_seq: seq - 1,
                    repl_offset: 0,
                    temp_file: Some(format!("appendonlydir/temp-rewriteaof-bg-{pid}.aof")),
                    final_file: Some("appendonlydir/appendonly.aof.2.base.aof".into()),
                }),
            };
        let mk_role_change =
            |boot_id: u32, seq: u64, t_us: u64, wall_ms: i64, role: NodeRole| NodeTraceRecord {
                node_id: "n1".into(),
                boot_id,
                seq,
                t_us,
                wall_ms,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                    role,
                    replid: "0000000000000000000000000000000000000000".into(),
                    repl_offset: 0,
                    replid2: "0000000000000000000000000000000000000000".into(),
                    second_replid_offset: -1,
                    primary_host: None,
                    primary_port: None,
                }),
            };

        // Boot 1: starts Primary -> AOF fork gets window -> RoleChange(Replica) -> AOF fork gets None.
        let mut b1_boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::On, None, &[]);
        b1_boot.wall_ms = 1_000;
        let b1_fork_primary = mk_aof_fork(1, 2, 200, 1_200, 101);
        let b1_demote = mk_role_change(1, 3, 300, 1_300, NodeRole::Replica);
        let b1_fork_replica = mk_aof_fork(1, 4, 400, 1_500, 102);

        // Boot 2: starts Replica -> AOF fork gets None -> RoleChange(Primary) -> AOF fork gets window.
        let mut b2_boot = mk_boot(2, 500, BootMode::Aof, TraceAofState::On, None, &[]);
        b2_boot.wall_ms = 2_000;
        if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot { role, .. }) = &mut b2_boot.payload
        {
            *role = NodeRole::Replica;
        }
        let b2_fork_replica = mk_aof_fork(2, 2, 600, 2_200, 201);
        let b2_promote = mk_role_change(2, 3, 700, 2_300, NodeRole::Primary);
        let b2_fork_primary = mk_aof_fork(2, 4, 800, 2_600, 202);

        let parsed = parse_node_trace(
            &[
                b1_boot,
                b1_fork_primary,
                b1_demote,
                b1_fork_replica,
                b2_boot,
                b2_fork_replica,
                b2_promote,
                b2_fork_primary,
            ],
            &cfg,
        );
        assert_eq!(parsed.boots.len(), 2);
        assert_eq!(
            parsed.boots[0].snapshots[0].aof_rewrite_wall_window,
            Some((1_000, 1_200)),
            "primary boot AOF fork must record hash-expiry window"
        );
        assert_eq!(
            parsed.boots[0].snapshots[1].aof_rewrite_wall_window, None,
            "demoted replica AOF fork must NOT purge expired hash fields"
        );
        assert_eq!(
            parsed.boots[1].snapshots[0].aof_rewrite_wall_window, None,
            "replica boot AOF fork must NOT purge expired hash fields"
        );
        assert_eq!(
            parsed.boots[1].snapshots[1].aof_rewrite_wall_window,
            Some((2_300, 2_600)),
            "promoted primary AOF fork must record hash-expiry window"
        );
    }

    #[test]
    fn forkless_complete_absolute_paths_include_leaf_candidates_for_pr5106() {
        let cfg = NodeConfig::default();
        let boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::Off, None, &[]);
        let forkless = NodeTraceRecord {
            node_id: "n1".into(),
            boot_id: 1,
            seq: 2,
            t_us: 500,
            wall_ms: 1_500,
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
                target: ForklessTarget::Disk,
                ok: true,
                cut_seq: 1,
                repl_offset: 0,
                temp_file: Some("/dev/shm/valkey-dst-test/data/n1/temp-forkless-1001-1.rdb".into()),
                final_file: Some("/dev/shm/valkey-dst-test/data/n1/dump.rdb".into()),
            }),
        };
        let parsed = parse_node_trace(&[boot, forkless], &cfg);
        let cands = &parsed.boots[0].snapshots[0].candidate_paths;
        assert!(
            cands.iter().any(|c| c == "temp-forkless-1001-1.rdb"),
            "expected leaf temp_file candidate for #5106 absolute path: {cands:?}"
        );
        assert!(
            cands.iter().any(|c| c == "dump.rdb"),
            "expected leaf final_file candidate for #5106 absolute path: {cands:?}"
        );
    }

    #[test]
    fn dual_channel_pre_repl_sync_aof_fork_marks_full_sync_durable_and_ignores_save_temp_rdb() {
        // Regression for dual-channel replication with diskless load (Stage A seed=6):
        // When the RDB channel finishes loading before main-channel PSYNC completes, Valkey runs
        // `restartAOFAfterSYNC` (`SnapshotFork { purpose: Aof }`) ~1 RTT before
        // `establishPrimaryConnection` emits `ReplSync { full_sync: true }`.
        // Also verifies an earlier regular `SAVE` (`temp-1001.rdb -> dump.rdb`) is NOT misclassified
        // as a disk-based replica sync RDB (`temp-<unixtime>.<pid>.rdb`).
        let repl_p = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let repl_r = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let run_case = |dual_channel_enabled: bool| {
            let mut run = base_loaded_run(true, &[]);
            let mut n2_spec = run.schedule.topology.nodes[0].clone();
            n2_spec.node_id = "n2".into();
            n2_spec.ip = "11.0.0.2".into();
            n2_spec.initial_role = InitialRole::Replica;
            n2_spec.initial_primary_node = Some("n1".into());
            if dual_channel_enabled {
                n2_spec.valkey_config.insert(
                    "dual-channel-replication-enabled".into(),
                    vec!["yes".into()],
                );
            }
            run.schedule.topology.nodes.push(n2_spec);
            run.workload.nodes.push(ClientNodeEndpoint {
                node_id: "n2".into(),
                ip: "11.0.0.2".into(),
                port: 6379,
                tls_port: None,
                role_hint: NodeRoleHint::Replica,
            });

            let mut n1_boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::On, None, &[]);
            if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                role,
                replid,
                repl_offset,
                ..
            }) = &mut n1_boot.payload
            {
                *role = NodeRole::Primary;
                *replid = repl_p.into();
                *repl_offset = 0;
            }
            let mut n1_mut = mk_mutate(1, 2, 200, 1, &["SET", "k", "from_primary"], None);
            if let NodeTracePayload::Mutate(m) = &mut n1_mut.payload {
                m.repl = Some(dst_schema::ReplAnchor {
                    replid: repl_p.into(),
                    end_off: 40,
                });
            }
            run.node_traces.insert("n1".into(), vec![n1_boot, n1_mut]);

            let mut n2_boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::On, None, &[]);
            n2_boot.node_id = "n2".into();
            if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                role,
                replid,
                repl_offset,
                ..
            }) = &mut n2_boot.payload
            {
                *role = NodeRole::Replica;
                *replid = repl_r.into();
                *repl_offset = 0;
            }
            let n2_save = NodeTraceRecord {
                node_id: "n2".into(),
                boot_id: 1,
                seq: 2,
                t_us: 300,
                wall_ms: 1_300,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::RdbSave {
                    cut_seq: 1,
                    temp_file: "temp-1001.rdb".into(),
                    filename: "dump.rdb".into(),
                    req: 0,
                    rdbflags: 0,
                    repl_offset: 0,
                    ok: true,
                }),
            };
            let n2_aof_fork = NodeTraceRecord {
                node_id: "n2".into(),
                boot_id: 1,
                seq: 3,
                t_us: 400,
                wall_ms: 1_400,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose: ForkPurpose::Aof,
                    child_pid: 1013,
                    cut_seq: 2,
                    repl_offset: 0,
                    temp_file: Some("temp-rewriteaof-1013.aof".into()),
                    final_file: None,
                }),
            };
            let n2_sync = NodeTraceRecord {
                node_id: "n2".into(),
                boot_id: 1,
                seq: 4,
                t_us: 410,
                wall_ms: 1_410,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                    primary_replid: repl_p.into(),
                    primary_initial_offset: 40,
                    full_sync: true,
                }),
            };
            run.node_traces
                .insert("n2".into(), vec![n2_boot, n2_save, n2_aof_fork, n2_sync]);

            let mk_n2_disk = |seq: u64,
                              t_us: u64,
                              op: SimDiskOp,
                              ino: Option<u64>,
                              parent: Option<u64>,
                              path: Option<&str>,
                              old_path: Option<&str>,
                              staged: Option<u64>,
                              dur: Option<u64>| {
                let mut ev = mk_disk(
                    seq,
                    t_us,
                    t_us,
                    SimDiskPhase::Complete,
                    op,
                    ino,
                    parent,
                    path,
                    old_path,
                    None,
                    None,
                    staged,
                    dur,
                    0,
                );
                ev.node_id = "n2".into();
                ev
            };
            let mut fin = mk_final(
                20,
                600,
                &[
                    ("dump.rdb", 3, 128),
                    ("appendonlydir/appendonly.aof.2.base.rdb", 11, 256),
                    ("appendonlydir/appendonly.aof.manifest", 12, 64),
                ],
            );
            fin.node_id = "n2".into();

            run.simdisk_events = vec![
                // AOF dir created at boot, then durable via root FsyncDir after SAVE
                mk_n2_disk(
                    1,
                    200,
                    SimDiskOp::Mkdir,
                    Some(10),
                    Some(1),
                    Some("appendonlydir"),
                    None,
                    None,
                    None,
                ),
                // Earlier regular SAVE: temp-1001.rdb -> dump.rdb
                mk_n2_disk(
                    2,
                    250,
                    SimDiskOp::Open,
                    Some(3),
                    Some(1),
                    Some("temp-1001.rdb"),
                    None,
                    Some(0),
                    Some(0),
                ),
                mk_n2_disk(
                    3,
                    260,
                    SimDiskOp::Write,
                    Some(3),
                    Some(1),
                    Some("temp-1001.rdb"),
                    None,
                    Some(128),
                    Some(0),
                ),
                mk_n2_disk(
                    4,
                    270,
                    SimDiskOp::Fsync,
                    Some(3),
                    Some(1),
                    Some("temp-1001.rdb"),
                    None,
                    Some(128),
                    Some(128),
                ),
                mk_n2_disk(
                    5,
                    280,
                    SimDiskOp::Rename,
                    Some(3),
                    Some(1),
                    Some("dump.rdb"),
                    Some("temp-1001.rdb"),
                    Some(128),
                    Some(128),
                ),
                mk_n2_disk(
                    6,
                    290,
                    SimDiskOp::FsyncDir,
                    Some(1),
                    None,
                    Some("."),
                    None,
                    None,
                    None,
                ),
                // Post-load dual-channel AOFRW base (inode 11) + manifest (inode 12)
                mk_n2_disk(
                    7,
                    405,
                    SimDiskOp::Open,
                    Some(11),
                    Some(1),
                    Some("temp-rewriteaof-1013.aof"),
                    None,
                    Some(0),
                    Some(0),
                ),
                mk_n2_disk(
                    8,
                    420,
                    SimDiskOp::Write,
                    Some(11),
                    Some(1),
                    Some("temp-rewriteaof-1013.aof"),
                    None,
                    Some(256),
                    Some(0),
                ),
                mk_n2_disk(
                    9,
                    430,
                    SimDiskOp::Fsync,
                    Some(11),
                    Some(1),
                    Some("temp-rewriteaof-1013.aof"),
                    None,
                    Some(256),
                    Some(256),
                ),
                mk_n2_disk(
                    10,
                    440,
                    SimDiskOp::Rename,
                    Some(11),
                    Some(10),
                    Some("appendonlydir/appendonly.aof.2.base.rdb"),
                    Some("temp-rewriteaof-1013.aof"),
                    Some(256),
                    Some(256),
                ),
                mk_n2_disk(
                    11,
                    445,
                    SimDiskOp::Open,
                    Some(12),
                    Some(10),
                    Some("appendonlydir/temp-appendonly.aof.manifest"),
                    None,
                    Some(0),
                    Some(0),
                ),
                mk_n2_disk(
                    12,
                    450,
                    SimDiskOp::Write,
                    Some(12),
                    Some(10),
                    Some("appendonlydir/temp-appendonly.aof.manifest"),
                    None,
                    Some(64),
                    Some(0),
                ),
                mk_n2_disk(
                    13,
                    455,
                    SimDiskOp::Fsync,
                    Some(12),
                    Some(10),
                    Some("appendonlydir/temp-appendonly.aof.manifest"),
                    None,
                    Some(64),
                    Some(64),
                ),
                mk_n2_disk(
                    14,
                    460,
                    SimDiskOp::Rename,
                    Some(12),
                    Some(10),
                    Some("appendonlydir/appendonly.aof.manifest"),
                    Some("appendonlydir/temp-appendonly.aof.manifest"),
                    Some(64),
                    Some(64),
                ),
                mk_n2_disk(
                    15,
                    465,
                    SimDiskOp::FsyncDir,
                    Some(10),
                    None,
                    Some("appendonlydir"),
                    None,
                    None,
                    None,
                ),
                fin,
            ];

            reconstruct_nodes(&run, &ClockModel::empty(), &[])
        };

        let dc_res = run_case(true);
        let dc_rs = &dc_res.nodes["n2"].repl_syncs[0];
        assert_eq!(
            dc_rs.durable_us,
            Some(465),
            "dual-channel pre-ReplSync AOF rewrite must certify full sync durable at manifest FsyncDir"
        );

        let no_dc_res = run_case(false);
        let no_dc_rs = &no_dc_res.nodes["n2"].repl_syncs[0];
        assert_eq!(
            no_dc_rs.durable_us, None,
            "non-dual-channel pre-ReplSync AOF fork must NOT be promoted to cover later full sync"
        );
    }

    #[test]
    fn forkless_complete_altdir_paths_preserve_subdir_without_root_collision() {
        let cfg = NodeConfig::default();
        let boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::Off, None, &[]);
        let forkless = NodeTraceRecord {
            node_id: "n1".into(),
            boot_id: 1,
            seq: 2,
            t_us: 500,
            wall_ms: 1_500,
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
                target: ForklessTarget::Disk,
                ok: true,
                cut_seq: 1,
                repl_offset: 0,
                temp_file: Some(
                    "/dev/shm/valkey-dst-test/data/n1/altdir/temp-forkless-1001-1.rdb".into(),
                ),
                final_file: Some("/dev/shm/valkey-dst-test/data/n1/altdir/dump.rdb".into()),
            }),
        };
        let parsed = parse_node_trace(&[boot, forkless], &cfg);
        let cands = &parsed.boots[0].snapshots[0].candidate_paths;
        assert!(
            cands.iter().any(|c| c == "altdir/temp-forkless-1001-1.rdb"),
            "expected subdir temp_file candidate: {cands:?}"
        );
        assert!(
            cands.iter().any(|c| c == "altdir/dump.rdb"),
            "expected subdir final_file candidate: {cands:?}"
        );
        assert!(
            !cands.iter().any(|c| c == "dump.rdb"),
            "altdir save must NOT collide with root dump.rdb candidate: {cands:?}"
        );
    }

    #[test]
    fn pre_write_internal_deletes_tracks_multikey_crossdb_and_hash_commands() {
        let mk_eu = |eu_idx: usize, cause: MutateCause, db: DbId, argv: &[&str]| RawEu {
            eu_idx,
            first_seq: eu_idx as u64 + 1,
            last_seq: eu_idx as u64 + 1,
            t_us: (eu_idx as u64 + 1) * 100,
            wall_ms: 1_000_000 + eu_idx as i64,
            cause,
            conn_id: (cause == MutateCause::Client).then(|| "c1".into()),
            wire_seq: (cause == MutateCause::Client).then_some(eu_idx as u64 + 1),
            aof: None,
            repl: None,
            records: vec![MutateSubOp {
                seq: eu_idx as u64 + 1,
                tx_index: 0,
                cause,
                db,
                slot: 0,
                argv: argv.iter().map(|&s| ByteStr::from(s)).collect(),
                aof: None,
                repl: None,
                migration_job: None,
            }],
        };

        let slot_a = key_hash_slot(b"slot_a_key");
        let slot_a_str = slot_a.to_string();
        // Find a key that definitely hashes to a different slot than `slot_a`.
        let other_slot_key = if key_hash_slot(b"other_slot_1") != slot_a {
            "other_slot_1"
        } else {
            "other_slot_2"
        };

        let eus = vec![
            // Negative #1: genuine pre-write internal delete before any client touch.
            mk_eu(0, MutateCause::Internal, 1, &["DEL", "untouched"]),
            // Positive #1: MSETEX (argv[1] is numkeys "2", keys are s:3 and s:0).
            mk_eu(
                1,
                MutateCause::Client,
                1,
                &[
                    "MSETEX", "2", "s:3", "v_new", "s:0", "v_other", "NX", "PXAT", "2000000",
                ],
            ),
            mk_eu(2, MutateCause::Internal, 1, &["DEL", "s:3"]),
            mk_eu(3, MutateCause::Internal, 1, &["DEL", "s:0"]),
            // Positive #2: MSET second key k2.
            mk_eu(4, MutateCause::Client, 0, &["MSET", "k1", "v1", "k2", "v2"]),
            mk_eu(5, MutateCause::Internal, 0, &["DEL", "k2"]),
            // Positive #3: RENAME destination key.
            mk_eu(6, MutateCause::Client, 0, &["RENAME", "r_src", "r_dst"]),
            mk_eu(7, MutateCause::Internal, 0, &["DEL", "r_dst"]),
            // Positive #4 + Negative #3: COPY cross-DB marks dst on db 1, does NOT wipe
            // untouched sibling hash fields on source hash `h_src` in db 0.
            mk_eu(
                8,
                MutateCause::Client,
                0,
                &["COPY", "h_src", "c_dst", "DB", "1", "REPLACE"],
            ),
            mk_eu(9, MutateCause::Internal, 1, &["DEL", "c_dst"]),
            mk_eu(10, MutateCause::Internal, 0, &["HDEL", "h_src", "f_exp"]),
            // Positive #5: MOVE cross-DB marks key on db 1.
            mk_eu(
                11,
                MutateCause::Client,
                0,
                &["MOVE", "m_key", "1", "REPLACE"],
            ),
            mk_eu(12, MutateCause::Internal, 1, &["DEL", "m_key"]),
            // Positive #6: HSETEX followed by last-field expiry emitting HDEL + DEL.
            mk_eu(
                13,
                MutateCause::Client,
                0,
                &[
                    "HSETEX", "h_last", "PXAT", "2000000", "FIELDS", "1", "f1", "v1",
                ],
            ),
            mk_eu(14, MutateCause::Internal, 0, &["HDEL", "h_last", "f1"]),
            mk_eu(15, MutateCause::Internal, 0, &["DEL", "h_last"]),
            // Negative #2: HSET touches only f1; sibling field f2's internal HDEL MUST be kept.
            mk_eu(16, MutateCause::Client, 0, &["HSET", "h_keep", "f1", "v1"]),
            mk_eu(17, MutateCause::Internal, 0, &["HDEL", "h_keep", "f2"]),
            // Positive #7 + Negative #4: CLUSTER FLUSHSLOT suppresses only that slot.
            mk_eu(
                18,
                MutateCause::Client,
                0,
                &["CLUSTER", "FLUSHSLOT", slot_a_str.as_str()],
            ),
            mk_eu(19, MutateCause::Internal, 0, &["DEL", "slot_a_key"]),
            mk_eu(20, MutateCause::Internal, 0, &["DEL", other_slot_key]),
        ];

        let keep = collect_boot_pre_write_internal_deletes(&eus);

        // Positives: NONE of these post-write internal deletes may falsely retain RDB keys.
        assert!(!keep.keys.contains(&(1, b"s:3".to_vec())));
        assert!(!keep.keys.contains(&(1, b"s:0".to_vec())));
        assert!(!keep.keys.contains(&(0, b"k2".to_vec())));
        assert!(!keep.keys.contains(&(0, b"r_dst".to_vec())));
        assert!(!keep.keys.contains(&(1, b"c_dst".to_vec())));
        assert!(!keep.keys.contains(&(1, b"m_key".to_vec())));
        assert!(!keep.keys.contains(&(0, b"h_last".to_vec())));
        assert!(!keep
            .hash_fields
            .contains(&(0, b"h_last".to_vec(), b"f1".to_vec())));
        assert!(!keep.keys.contains(&(0, b"slot_a_key".to_vec())));

        // Negatives: genuine pre-write internal deletes MUST still be retained.
        assert!(keep.keys.contains(&(1, b"untouched".to_vec())));
        assert!(keep
            .hash_fields
            .contains(&(0, b"h_keep".to_vec(), b"f2".to_vec())));
        assert!(keep
            .hash_fields
            .contains(&(0, b"h_src".to_vec(), b"f_exp".to_vec())));
        assert!(keep.keys.contains(&(0, other_slot_key.as_bytes().to_vec())));
    }

    #[test]
    fn rdb_boot_msetex_nx_after_expired_rdb_key_not_blocked_by_later_internal_del() {
        let mut run = base_loaded_run(false, &[]);

        // Boot 1 (t=100us, wall=1_000_000ms): set s:3 (exp=1_000_200, long expired before boot 2)
        // and s:near (exp=1_004_995, near-boundary key that survives rdbLoadRio at boot 2).
        let b1 = mk_boot(1, 100, BootMode::Empty, TraceAofState::Off, None, &[]);
        let mut set_s3 = mk_mutate(
            1,
            2,
            150,
            1,
            &["SET", "s:3", "old_val", "PXAT", "1000200"],
            None,
        );
        if let NodeTracePayload::Mutate(m) = &mut set_s3.payload {
            m.db = 1;
        }
        let mut set_near = mk_mutate(
            1,
            3,
            160,
            2,
            &["SET", "s:near", "near_val", "PXAT", "1004995"],
            None,
        );
        if let NodeTracePayload::Mutate(m) = &mut set_near.payload {
            m.db = 1;
        }
        let rdb_save = NodeTraceRecord {
            node_id: "n1".into(),
            boot_id: 1,
            seq: 4,
            t_us: 200_000,
            wall_ms: 1_000_200,
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::RdbSave {
                cut_seq: 3,
                temp_file: "temp-1001.rdb".into(),
                filename: "dump.rdb".into(),
                req: 0,
                rdbflags: 0,
                repl_offset: 0,
                ok: true,
            }),
        };

        // Boot 2 (t=5_000_000us, wall=1_005_000ms): loads RDB.
        // - s:near has a pre-write internal DEL -> kept at boot start, deleted at seq=2.
        // - s:3 was expired in RDB (1_000_200 < 1_005_000), recreated by MSETEX ... NX at seq=3,
        //   then expires internally at seq=4 -> MUST be purged at boot start so MSETEX NX succeeds.
        let b2 = mk_boot(2, 5_000_000, BootMode::Rdb, TraceAofState::Off, None, &[]);
        let mut del_near = mk_mutate(2, 2, 5_010_000, 0, &["DEL", "s:near"], None);
        if let NodeTracePayload::Mutate(m) = &mut del_near.payload {
            m.db = 1;
            m.cause = MutateCause::Internal;
            m.conn_id = None;
            m.wire_seq = None;
        }
        let mut msetex = mk_mutate(
            2,
            3,
            5_100_000,
            1,
            &[
                "MSETEX",
                "2",
                "s:3",
                "fresh_val",
                "s:0",
                "fresh_s0",
                "NX",
                "PXAT",
                "1007100",
            ],
            None,
        );
        if let NodeTracePayload::Mutate(m) = &mut msetex.payload {
            m.db = 1;
        }
        let mut del_s3 = mk_mutate(2, 4, 7_110_000, 0, &["DEL", "s:3"], None);
        if let NodeTracePayload::Mutate(m) = &mut del_s3.payload {
            m.db = 1;
            m.cause = MutateCause::Internal;
            m.conn_id = None;
            m.wire_seq = None;
        }

        run.node_traces.insert(
            "n1".into(),
            vec![b1, set_s3, set_near, rdb_save, b2, del_near, msetex, del_s3],
        );
        run.simdisk_events = vec![
            mk_disk(
                1,
                180_000,
                180_000,
                SimDiskPhase::Complete,
                SimDiskOp::Open,
                Some(2),
                Some(1),
                Some("temp-1001.rdb"),
                None,
                None,
                None,
                Some(0),
                Some(0),
                0,
            ),
            mk_disk(
                2,
                185_000,
                185_000,
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                Some(2),
                Some(1),
                Some("temp-1001.rdb"),
                None,
                Some(0),
                Some(128),
                Some(128),
                Some(0),
                0,
            ),
            mk_disk(
                3,
                190_000,
                190_000,
                SimDiskPhase::Complete,
                SimDiskOp::Fsync,
                Some(2),
                Some(1),
                Some("temp-1001.rdb"),
                None,
                None,
                None,
                Some(128),
                Some(128),
                0,
            ),
            mk_disk(
                4,
                195_000,
                195_000,
                SimDiskPhase::Complete,
                SimDiskOp::Rename,
                Some(2),
                Some(1),
                Some("dump.rdb"),
                Some("temp-1001.rdb"),
                None,
                None,
                Some(128),
                Some(128),
                0,
            ),
            mk_disk(
                5,
                198_000,
                198_000,
                SimDiskPhase::Complete,
                SimDiskOp::FsyncDir,
                Some(1),
                Some(1),
                Some("."),
                None,
                None,
                None,
                None,
                None,
                0,
            ),
            mk_crash(6, 4_000_000, 1, CrashPolicy::Land, &[("dump.rdb", 2, 128)]),
            mk_final(7, 8_000_000, &[("dump.rdb", 2, 128)]),
        ];

        let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
        assert!(
            res.integrity_issues.is_empty(),
            "unexpected integrity issues: {:?}",
            res.integrity_issues
        );
        let tl = &res.nodes["n1"];
        let boot2 = tl.boots.iter().find(|b| b.boot_id == 2).unwrap();
        // s:3 MUST be purged on RDB load; s:near MUST be preserved until its pre-write DEL.
        assert!(
            boot2.start_state.get(1, b"s:3").is_none(),
            "expired RDB key s:3 must be purged when later DEL s:3 follows MSETEX"
        );
        assert_eq!(
            boot2.start_state.get(1, b"s:near").map(|e| &e.value),
            Some(&KvValue::String(b"near_val".to_vec())),
            "pre-write internal DEL key s:near must be preserved across RDB load"
        );

        // After MSETEX ... NX executes at boot 2 eu_idx=1, s:3 must hold `fresh_val` with PXAT 1007100.
        let msetex_eu = tl
            .units
            .iter()
            .find(|u| u.id.boot_id == 2 && u.first_seq == 3)
            .expect("boot 2 MSETEX EU");
        let after_msetex = tl.state_after(&msetex_eu.id).unwrap();
        let s3_entry = after_msetex
            .get(1, b"s:3")
            .expect("MSETEX NX must set s:3 after stale RDB key is purged");
        assert_eq!(s3_entry.value, KvValue::String(b"fresh_val".to_vec()));
        assert_eq!(s3_entry.expire_at_ms, Some(1_007_100));
        assert_eq!(
            after_msetex.get(1, b"s:0").map(|e| &e.value),
            Some(&KvValue::String(b"fresh_s0".to_vec()))
        );
    }
}
