// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Deterministic swarm workload and fault-schedule generator (`dst-gen`) for Valkey DST.

pub mod generator;
pub mod matrix;
pub mod profile;
pub mod scenario;

use dst_schema::{CommandTemplate, FaultSchedule, TopologyMode, WorkloadSpec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use crate::generator::generate_run;
pub use crate::matrix::compute_pairwise_matrix;
pub use crate::profile::{builtin_profile, load_profile_from_file};
pub use crate::scenario::load_scenario_bundle;

fn default_topology_mode() -> TopologyMode {
    TopologyMode::Standalone
}

/// Persistence mode explored by the single-node swarm generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceMode {
    AofAlways,
    AofEverysec,
    RdbOnly,
    HybridAofRdb,
    DynamicToggle,
}

/// Fault class toggled by per-seed swarm selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultClass {
    DiskStall,
    DiskDelay,
    DiskErrno,
    CrashDrop,
    CrashLand,
    CrashUnsyncedPrefix,
    ProcessPause,
    ClockJump,
    ClockSkew,
    AdminReconfig,
    BackgroundSave,
    BackgroundRewrite,
    ClientChurn,
    RecoveryIoError,
    /// Series 2: symmetric inter-node or client-node TCP partition (`Blackhole` / `RejectEconnreset`).
    PartitionSym,
    /// Series 2: asymmetric one-way (`OutboundOnly`) TCP partition.
    PartitionAsym,
    /// Series 2: explicit replica `FULLRESYNC` (`REPLICAOF NO ONE` -> `REPLICAOF <primary>`).
    ForceFullresync,
    /// Series 2: coordinated lossless failover (`FAILOVER TO <replica>`) exercising role change.
    RolePromotion,
    /// Series 3: atomic online slot migration (`CLUSTER MIGRATESLOTS`).
    SlotMigration,
    /// M8: deterministic socket-level short-write / `EAGAIN` / `ECONNRESET` / `EPIPE` injection.
    SocketIoFault,
}

/// Declarative administrative action template attached to a [`FeatureWorkloadProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminActionTemplate {
    pub id: String,
    pub settle_sensitive: bool,
    pub bind_to_current_run_id: bool,
    pub pipeline: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiesce_undo: Option<Vec<Vec<String>>>,
}

/// Declarative workload and fault profile loaded from `suites/profiles/<name>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureWorkloadProfile {
    pub profile_id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_topology_mode")]
    pub topology_mode: TopologyMode,
    #[serde(default)]
    pub node_count_choices: Vec<u32>,
    #[serde(default)]
    pub enable_wait_commands: bool,
    #[serde(default)]
    pub plugins: Vec<String>,
    #[serde(default)]
    pub persistence_modes: Vec<PersistenceMode>,
    #[serde(default)]
    pub fault_classes: Vec<FaultClass>,
    #[serde(default)]
    pub io_threads_choices: Vec<u32>,
    #[serde(default)]
    pub server_conf_overrides: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub extra_info_sections: Vec<String>,
    #[serde(default)]
    pub extra_command_templates: Vec<CommandTemplate>,
    #[serde(default)]
    pub extra_director_actions: Vec<AdminActionTemplate>,
    #[serde(default)]
    pub allow_fsync_dir_eio_during_bgrewrite: bool,
    /// Opt-in flag allowing `io-threads > 1` combined with `appendfsync always`, which hits
    /// upstream Valkey 9.2.0 Stock Bug 3 (`src/networking.c:3729-3766`: `processClientIOWriteDone`
    /// offloads pending replies to IO threads inside `beforeSleep` before `flushAppendOnlyFile`).
    #[serde(default)]
    pub allow_io_threads_fsync_always_bug: bool,
    /// Opt-in flag allowing recovery-time `Stat`/`Fstat` `EIO` on `appendonlydir/appendonly.aof.manifest`
    /// or `appendonlydir`, which hits upstream Valkey 9.2.0 U1 (`src/aof.c:238,245`: `dirExists` /
    /// `fileExist` treat any `stat() == -1` as `ENOENT`, booting with an empty database).
    #[serde(default)]
    pub allow_manifest_stat_eio_bug: bool,
    /// Opt-in flag allowing `CONFIG SET appendonly no` combined with `BGREWRITEAOF`, which hits
    /// upstream Valkey 9.2.0 U3 (`src/aof.c:741,1951`: rewriting AOF while disabled can leave
    /// stale or doomed `1.incr.aof` files that resurrect deleted keys or fail startup on reboot).
    #[serde(default)]
    pub allow_aof_off_rewrite_stale_incr_bug: bool,
    /// Opt-in flag allowing Stream `XTRIM`/`XADD MAXLEN` trimming combined with RESP AOF rewrite
    /// (`aof-use-rdb-preamble no`), which hits upstream Valkey 9.2.0 Bug #4 (`src/aof.c:2324-2348`,
    /// `src/t_stream.c:3381-3406`: `xclaimCommand` runs `streamEntryExists` before `if (force &&
    /// nack == NULL)`, silently dropping trimmed Stream PEL entries emitted as `XCLAIM ... FORCE`).
    #[serde(default)]
    pub allow_resp_aof_stream_pel_loss_bug: bool,
    /// Opt-in flag allowing `ErrorDirtyBehavior::DiscardDirtyPages` on `appendonlydir/*.incr.aof`
    /// `fdatasync`/`fsync` under non-`always` (`everysec`) persistence, which hits upstream Valkey
    /// 9.2.0 Bug #5 (`src/bio.c:296-311`, `src/server.c:5420-5436`: after a failed `BIO_AOF_FSYNC`
    /// evicts dirty pages, the next `fdatasync` returns 0 and resets `aof_bio_fsync_status = C_OK`,
    /// excising a silent mid-AOF hole while later commands append cleanly after it).
    #[serde(default)]
    pub allow_everysec_fsync_discard_dirty_bug: bool,
    /// Opt-in flag allowing an `UnsyncedPrefix` crash to race after `BGREWRITEAOF` under
    /// non-`always` (`everysec`) persistence, which hits upstream Valkey 9.2.0 Bug #6
    /// (`src/aof.c:810-829,2027-2031`: `openNewIncrAofForAppend()` persists a manifest listing
    /// `appendonly.aof.2.incr.aof` before `BIO_CLOSE_AOF` fsyncs `1.incr.aof`; power loss tears
    /// the non-final `1.incr.aof`, causing `loadAppendOnlyFiles()` to abort with
    /// `"the truncated file is not the last file"` or excise mid-history commands after in-place
    /// `ftruncate`).
    #[serde(default)]
    pub allow_everysec_bgrewrite_torn_incr_bug: bool,
    /// Opt-in flag allowing `fdatasync`/`fsync` `EIO`/`ENOSPC` on `appendonlydir/*.incr.aof` under
    /// non-`always` (`everysec`) persistence, which hits upstream Valkey 9.2.0 Bug #7
    /// (`src/aof.c:1199-1219,1401-1402`, `src/bio.c:300-304`, `src/server.c:5428-5432`:
    /// `flushAppendOnlyFile()` advances `aof_last_incr_fsync_offset = aof_last_incr_size` before
    /// `BIO_AOF_FSYNC` completes, so a single transient `fdatasync` failure permanently deadlocks
    /// writes into `-MISCONF` with zero future retry).
    #[serde(default)]
    pub allow_everysec_fsync_misconf_deadlock_bug: bool,
    /// Opt-in flag allowing `forkless-policy prefer-forkless` combined with diskless socket
    /// `FULLRESYNC` (`repl-diskless-sync yes`), which embeds `RDB_OPCODE_UPDATE` (242) inline
    /// commands into replica RDB files and hits upstream Valkey 9.2.0 Bug #8
    /// (`src/valkey-check-rdb.c:710-836`: `valkey-check-rdb` / `valkey-check-aof` fail with
    /// `Invalid object type: 242`) as well as pre-PR-#5365 Stock Bug 1 (`src/bgiteration.c:1514`).
    #[serde(default)]
    pub allow_forkless_socket_close_assert_bug: bool,
    /// Opt-in flag allowing all-`FAIL` `BITFIELD ... OVERFLOW FAIL` commands without a
    /// guaranteed-succeeding write sub-op, which hits upstream Valkey 9.2.0 Bug #16
    /// (`src/bitops.c:1303,1416`: `lookupStringForBitCommand()` creates an absent key via
    /// `dbAdd()` or zero-extends a shorter key via `sdsgrowzero()` before ops run, then
    /// `if (changes)` skips `signalModifiedKey()`, `notifyKeyspaceEvent()`, and `server.dirty`
    /// when every write sub-op hits `BFOVERFLOW_FAIL`).
    #[serde(default)]
    pub allow_bitfield_overflow_fail_unpropagated_bug: bool,
    /// Opt-in flag allowing `SWAPDB` when `CLIENT TRACKING` observers are active, which hits
    /// upstream Valkey 9.2.0 Bug #17 (`src/db.c:1828-1871`: `dbSwapDatabases()` omits
    /// `trackingInvalidateKeysOnFlush()`, leaving permanently stale client-side caches across
    /// Standard, OPTIN, and BCAST tracking modes).
    #[serde(default)]
    pub allow_swapdb_tracking_stale_cache_bug: bool,
    /// Forces encoding-transition stress mode (low listpack/intset/quicklist thresholds,
    /// all four collection types active, and grow/shrink encoding-churn templates). When
    /// `false`, non-smoke profiles still sample encoding-churn mode on a subset of seeds.
    #[serde(default)]
    pub encoding_churn: bool,
    /// Enables `activedefrag yes` with aggressive thresholds (`active-defrag-ignore-bytes 1mb`,
    /// `active-defrag-threshold-lower 5`, `active-defrag-cycle-min 25`,
    /// `active-defrag-cycle-max 75`). Always applied before `server_conf_overrides` so callers
    /// can tune or disable individual defrag directives cleanly.
    #[serde(default)]
    pub enable_activedefrag: bool,
    /// Enables Valkey 9.x hash field expiration (all 12 commands: `HEXPIRE`, `HPEXPIRE`,
    /// `HEXPIREAT`, `HPEXPIREAT`, `HPERSIST`, `HTTL`, `HPTTL`, `HEXPIRETIME`, `HPEXPIRETIME`,
    /// `HSETEX`, `HGETEX`, `HGETDEL`), always keeping `KeyDataType::Hash` active.
    #[serde(default)]
    pub hash_field_expiry: bool,
    /// Enables Lua scripting (`EVAL`, `EVALSHA`, `EVAL_RO`, `EVALSHA_RO`, `SCRIPT LOAD`,
    /// `SCRIPT FLUSH`) and Valkey Functions (`FUNCTION LOAD [REPLACE]`, `FUNCTION DELETE`,
    /// `FUNCTION FLUSH`, `FCALL`, `FCALL_RO`), always keeping `String`, `Hash`, and `List`
    /// keyspaces active.
    #[serde(default)]
    pub scripting_functions: bool,
    /// Enables blocking commands (`BLPOP`, `BRPOP`, `BLMOVE`, `BZPOPMIN`, `BZPOPMAX`,
    /// `BZMPOP`, `XREAD BLOCK`, `XREADGROUP BLOCK`), a dedicated `pool_blockers` consumer pool
    /// with per-pool `op_timeout_ms` and mid-block abrupt disconnects, and `CLIENT PAUSE
    /// WRITE|ALL` / `CLIENT UNPAUSE` director atoms, always keeping `List`, `ZSet`, and
    /// `Stream` keyspaces active.
    #[serde(default)]
    pub blocking_and_pause: bool,
    /// Enables extended single-shard data types and serialization commands: Bitmaps/Bitfields
    /// (`SETBIT`, `GETBIT`, `BITCOUNT`, `BITPOS`, `BITOP`, `BITFIELD`, `BITFIELD_RO`), Geo
    /// (`GEOADD`, `GEODIST`, `GEOPOS`, `GEOHASH`, `GEOSEARCH`, `GEOSEARCHSTORE`), HyperLogLog
    /// (`PFADD`, `PFCOUNT`, `PFMERGE` with lowered `hll-sparse-max-bytes` on a subset of seeds),
    /// stateful `DUMP`/`RESTORE` across all data types (`TemplateMode::DumpRestore`), and
    /// `SORT`/`SORT_RO`/`COPY`, always keeping all six base data types active alongside
    /// dedicated `ks_bitmap`, `ks_hll`, `ks_geo`, `ks_restore`, and `ks_num` keyspaces.
    #[serde(default)]
    pub extended_types: bool,
    /// Enables side-effect completeness workloads & observers: `Standard`, `BCAST PREFIX`, and
    /// `OPTIN`/`NOLOOP` `TrackingProbe` observers plus `SUBSCRIBE`/`PSUBSCRIBE`/`SSUBSCRIBE`
    /// `PubSub` observers (on both primary and replicas under `Replication`), paired with
    /// monotonic `PUBLISH`/`SPUBLISH` (`ArgExpr::Seq`) and tracking-stress mutations (`SET`,
    /// `DEL`, short-TTL expiry, hash-field expiry `HSETEX`/`HEXPIRE`, `RENAME`, `COPY`,
    /// `FLUSHDB`, and eviction).
    #[serde(default)]
    pub side_effects_completeness: bool,
    /// Enables M7 multi-user ACLs (`AUTH`, `ACL SETUSER`, `ACL DELUSER`, `ACL SAVE`, `ACL LOAD`,
    /// `ACL LIST`) and `aclfile users.acl` crash durability: seeds initial `users.acl`, bootstraps
    /// `rw_user`, `ro_user`, and `key_user` + `ACL SAVE`, spawns mixed authenticated worker pools
    /// exercising `-NOPERM` across single commands, `MULTI/EXEC`, Lua `EVAL`, `FCALL`, and
    /// `PUBLISH`, and injects `DiskErrno`/`DiskDelay`/`DiskStall` targeting `users.acl.tmp-*`,
    /// `users.acl`, and parent directory `fsync_dir`.
    #[serde(default)]
    pub acl_durability: bool,
    /// Enables M8 TLS state-machine hardening: configures `tls-port 6380` with Shadow-safe static
    /// test certificates (`suites/certs/`), randomizes `tls-auth-clients yes|optional`, enables
    /// `tls-replication yes` on `Replication` topologies, runs pure-Rust `rustls` mTLS workers
    /// with large multi-record payloads and pipelined/abrupt-FIN churn, attaches all 6 raw-TCP
    /// `TlsFaultKind` adversarial handshake attackers, injects `SocketIoFault` (`short_write`,
    /// `eagain`, `econnreset`, `epipe`), and exercises hot `CONFIG SET tls-cert-file` rotation.
    #[serde(default)]
    pub tls_state_machine: bool,
    /// Enables Phase L1 dynamic `MULTI/EXEC` (with optional `WATCH`) and dynamic `EVAL`/`EVAL_RO`
    /// (`--dst_dyn:{pcall|call|ro}`) composition across all command families, attaching dynamic
    /// transaction/script specs to primary pools, `EVAL_RO` dynamic batches to replica readers,
    /// `PUBLISH`/`SPUBLISH` templates with a Pub/Sub observer, and non-blocking `deny_blocking`
    /// composition of blocking commands inside transactions and Lua scripts.
    #[serde(default)]
    pub dynamic_tx_lua: bool,
    /// Enables Phase L2 realistic and adversarial client load generation: binary-hostile
    /// (`\0`, `\r\n`, RESP delimiters, `0x80..0xFF`, empty `""`) and 64KB-128KB `LargeBulk`
    /// value generators, a 256-384 key `ks_rehash` keyspace for real dict rehashing +
    /// `activedefrag`, 16-24 worker fan-in (`pool_burst_fanin`) with multi-phase bursty
    /// `traffic_phases` (including depth 12-24 pipelines), fragmented + inline wire framing,
    /// slow-reader `POLLIN` deferral (`pool_slow_reader`) paired with `client-output-buffer-limit
    /// normal 256kb 128kb 1` on ~50% of seeds, stateful cursor-walking `SCAN`/`HSCAN`/`SSCAN`/
    /// `ZSCAN` and `XPENDING -> XCLAIM -> XACK` workflows (`pool_stateful`), `maxmemory >= 16mb`,
    /// and TLS (`tls-port 6380` + `tls-replication yes`) on ~35% of seeds.
    #[serde(default)]
    pub adversarial_load: bool,
}

/// Self-contained curated regression or negative-control bundle stored under `suites/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioBundle {
    pub schema_version: u32,
    pub id: String,
    pub description: String,
    #[serde(default)]
    pub plugins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planted_bug: Option<String>,
    #[serde(default)]
    pub required_violations: Vec<String>,
    #[serde(default)]
    pub allowed_extra_violations: Vec<String>,
    pub workload: WorkloadSpec,
    pub schedule: FaultSchedule,
}

/// Coverage dimensions recorded for each generated seed for pairwise matrix reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmCoverageDims {
    pub persistence_mode: PersistenceMode,
    pub io_threads: u32,
    pub bg_op: String,
    pub eviction_mode: String,
    pub active_fault_classes: Vec<FaultClass>,
    #[serde(default)]
    pub encoding_churn: bool,
    #[serde(default)]
    pub lazyfree_mode: String,
    #[serde(default)]
    pub activedefrag: bool,
    #[serde(default)]
    pub aof_timestamp: bool,
    #[serde(default)]
    pub min_replicas_to_write: bool,
    #[serde(default)]
    pub chained_replication: bool,
    #[serde(default)]
    pub hash_field_expiry: bool,
    #[serde(default)]
    pub scripting_functions: bool,
    #[serde(default)]
    pub blocking_and_pause: bool,
    #[serde(default)]
    pub extended_types: bool,
    #[serde(default)]
    pub side_effects_completeness: bool,
    /// Enables M7 multi-user ACLs (`AUTH`, `ACL SETUSER`, `ACL DELUSER`, `ACL SAVE`, `ACL LOAD`,
    /// `ACL LIST`) and `aclfile users.acl` crash durability: seeds initial `users.acl`, bootstraps
    /// `rw_user`, `ro_user`, and `key_user` + `ACL SAVE`, spawns mixed authenticated worker pools
    /// exercising `-NOPERM` across single commands, `MULTI/EXEC`, Lua `EVAL`, `FCALL`, and
    /// `PUBLISH`, and injects `DiskErrno`/`DiskDelay`/`DiskStall` targeting `users.acl.tmp-*`,
    /// `users.acl`, and parent directory `fsync_dir`.
    #[serde(default)]
    pub acl_durability: bool,
    /// Enables M8 TLS state-machine hardening: configures `tls-port 6380` with Shadow-safe static
    /// test certificates (`suites/certs/`), randomizes `tls-auth-clients yes|optional`, enables
    /// `tls-replication yes` on `Replication` topologies, runs pure-Rust `rustls` mTLS workers
    /// with large multi-record payloads and pipelined/abrupt-FIN churn, attaches all 6 raw-TCP
    /// `TlsFaultKind` adversarial handshake attackers, injects `SocketIoFault` (`short_write`,
    /// `eagain`, `econnreset`, `epipe`), and exercises hot `CONFIG SET tls-cert-file` rotation.
    #[serde(default)]
    pub tls_state_machine: bool,
    /// Enables Phase L1 dynamic `MULTI/EXEC` (with optional `WATCH`) and dynamic `EVAL`/`EVAL_RO`
    /// (`--dst_dyn:{pcall|call|ro}`) composition across all command families, attaching dynamic
    /// transaction/script specs to primary pools, `EVAL_RO` dynamic batches to replica readers,
    /// `PUBLISH`/`SPUBLISH` templates with a Pub/Sub observer, and non-blocking `deny_blocking`
    /// composition of blocking commands inside transactions and Lua scripts.
    #[serde(default)]
    pub dynamic_tx_lua: bool,
    /// Enables Phase L2 realistic and adversarial client load generation: binary-hostile
    /// (`\0`, `\r\n`, RESP delimiters, `0x80..0xFF`, empty `""`) and 64KB-128KB `LargeBulk`
    /// value generators, a 256-384 key `ks_rehash` keyspace for real dict rehashing +
    /// `activedefrag`, 16-24 worker fan-in (`pool_burst_fanin`) with multi-phase bursty
    /// `traffic_phases` (including depth 12-24 pipelines), fragmented + inline wire framing,
    /// slow-reader `POLLIN` deferral (`pool_slow_reader`) paired with `client-output-buffer-limit
    /// normal 256kb 128kb 1` on ~50% of seeds, stateful cursor-walking `SCAN`/`HSCAN`/`SSCAN`/
    /// `ZSCAN` and `XPENDING -> XCLAIM -> XACK` workflows (`pool_stateful`), `maxmemory >= 16mb`,
    /// and TLS (`tls-port 6380` + `tls-replication yes`) on ~35% of seeds.
    #[serde(default)]
    pub adversarial_load: bool,
}

/// Options controlling [`generate_run`].
#[derive(Debug, Clone)]
pub struct GenOptions {
    pub seed: u64,
    pub profile: FeatureWorkloadProfile,
    pub io_threads_override: Option<u32>,
    pub duration_ms_override: Option<u64>,
}

/// Complete schema-validated run inputs emitted by [`generate_run`].
#[derive(Debug, Clone)]
pub struct GeneratedRun {
    pub workload: WorkloadSpec,
    pub schedule: FaultSchedule,
    pub coverage: SwarmCoverageDims,
    pub plugins: Vec<String>,
    pub planted_bug: Option<String>,
}

/// Summary of pairwise ($k=2$) interaction coverage across a seed range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairwiseMatrixReport {
    pub profile_id: String,
    pub seed_count: usize,
    pub total_pairs: usize,
    pub covered_pairs: usize,
    pub uncovered_pairs: Vec<String>,
}
