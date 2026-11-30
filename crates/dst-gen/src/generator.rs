// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Deterministic swarm workload and fault-schedule generator (`dst-gen`).
//!
//! Derives three domain-separated `ChaCha8Rng` streams via SHA-256 (`"topology_and_valkey_conf"`,
//! `"workload_spec"`, `"fault_atoms"`) and uses strictly integer arithmetic for all decisions so
//! identical `(seed, profile, overrides)` inputs produce byte-identical `workload.json` and
//! `fault_schedule.json` across platforms.

use crate::profile::{
    effective_fault_classes, effective_io_threads, effective_node_counts,
    effective_persistence_modes, validate_profile,
};
use crate::{
    FaultClass, FeatureWorkloadProfile, GenOptions, GeneratedRun, PersistenceMode,
    SwarmCoverageDims,
};
use dst_schema::{
    validate_pair, AbruptDisconnectSpec, ArgExpr, AtomTrigger, AtomWindow, BootstrapSpec,
    ChainPoint, ClientDirectiveSpec, ClientNodeEndpoint, ClientTlsSpec, ClientTrackingMode,
    ClockTarget, CommandTemplate, CrashPolicy, DisconnectMechanism, DiskEventPhase, DiskOpKind,
    DynamicEvalSpec, DynamicMultiSpec, EndpointSelector, ErrorDirtyBehavior, FaultAction,
    FaultAtom, FaultNodeRef, FaultSchedule, InitCmdSpec, InitialRole, InjectedErrno, KeyDataType,
    KeySlotSpec, KeyspaceSpec, LifecycleTransition, LinkDirection, NodeRoleHint, ObserverPoolSpec,
    PartitionDropMode, PartitionEndpoint, PartitionLinkRule, PipelineSpec, PortFilter,
    PreExecErrorRules, PreloadHashTagMode, PreloadSpec, QuiesceEnvelope, RangeU64, RedirectMode,
    RedirectPolicy, ReleaseOrder, RespProtocolVersion, ServerNodeSpec, SimDiskEndpointSpec,
    SlowReaderSpec, SocketIoFaultMode, SometimesAssertion, StatefulWorkflowSpec, TemplateMode,
    TemplateWeight, TlsFaultKind, TlsFaultPoolSpec, TopologyMode, TopologySpec, TrafficPhaseSpec,
    ValueGenSpec, WireFramingSpec, WorkerAuthSpec, WorkerPoolSpec, WorkerTargetPolicy,
    WorkloadSpec, WorkloadTiming, DUMP_PAYLOAD_PLACEHOLDER, SCHEMA_VERSION_V1,
};
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const DOMAIN_TOPO: &str = "topology_and_valkey_conf";
const DOMAIN_WORKLOAD: &str = "workload_spec";
const DOMAIN_FAULTS: &str = "fault_atoms";

const NODE_ID: &str = "n1";
const NODE_IP: &str = "11.0.0.1";
const NODE_PORT: u16 = 6379;
const NODE_TLS_PORT: u16 = 6380;
const CLUSTER_BUS_PORT: u16 = NODE_PORT + 10_000;
const SIMDISK_IP: &str = "11.0.0.100";
const SIMDISK_DATA_PORT: u16 = 19001;
const SIMDISK_CTRL_PORT: u16 = 19002;
const CLIENT_IP: &str = "11.0.0.10";
const AUTO_RESTART_MS: u64 = 600;
const WRITER_POOL_ID: &str = "pool_writers_r2";

/// Active hash slots distributed evenly across all 3 initial shards and overlapping
/// [`CLUSTER_MIGRATION_RANGES`] (`0..=128`, `5461..=5588`, `10923..=11050`).
const CLUSTER_ACTIVE_SLOTS: &[u16] = &[
    0, 64, 100, 1024, 5460, 5461, 5500, 6000, 10922, 10923, 11000, 16383,
];

/// Candidate `(source_primary, target_primary, lo_slot, hi_slot)` triples for online
/// `CLUSTER MIGRATESLOTS` atoms.
const CLUSTER_MIGRATION_RANGES: &[(&str, &str, u16, u16)] = &[
    ("n1", "n2", 0, 128),
    ("n2", "n3", 5461, 5588),
    ("n3", "n1", 10923, 11050),
];

/// Initial disjoint 3-shard slot assignment covering all 16,384 hash slots.
const CLUSTER_INITIAL_SLOTS: &[[u16; 2]] = &[[0, 5460], [5461, 10922], [10923, 16383]];

/// All eviction modes explored by the swarm generator.
pub(crate) const EVICTION_MODES: &[&str] = &[
    "none",
    "allkeys-lru",
    "volatile-lru",
    "allkeys-lfu",
    "volatile-lfu",
    "volatile-ttl",
    "allkeys-random",
    "volatile-random",
    "noeviction",
];

/// All six Valkey lazyfree configuration directives randomized by the generator.
pub(crate) const LAZYFREE_CONFIG_KEYS: &[&str] = &[
    "lazyfree-lazy-eviction",
    "lazyfree-lazy-expire",
    "lazyfree-lazy-server-del",
    "replica-lazy-flush",
    "lazyfree-lazy-user-del",
    "lazyfree-lazy-user-flush",
];

/// Aggregate lazyfree modes tracked in pairwise coverage reporting.
pub(crate) const LAZYFREE_MODES: &[&str] = &["off", "all", "mixed"];

/// Shadow simulation wall-clock epoch (`2000-01-01T00:00:00Z`) in seconds and milliseconds.
const SHADOW_EPOCH_SEC: i64 = 946_684_800;
const SHADOW_EPOCH_MS: i64 = 946_684_800_000;

/// M3 persistent Valkey Function library (`#!lua name=dstlib`) loaded once during bootstrap
/// with `reapply_on_run_id_change: false` so crashes/reboots exercise `RDB_OPCODE_FUNCTION2`
/// and AOF function durability.
pub const DSTLIB_CODE: &str = concat!(
    "#!lua name=dstlib\n",
    "server.register_function('dst_get_set', function(KEYS, ARGV) local old = server.call('GET', KEYS[1]); server.call('SET', KEYS[1], ARGV[1]); return {old, ARGV[1]} end)\n",
    "server.register_function{function_name='dst_ro_get2', callback=function(KEYS, ARGV) return {server.call('GET', KEYS[1]), server.call('GET', KEYS[2])} end, flags={'no-writes'}}\n",
    "server.register_function('dst_multi_rmw', function(KEYS, ARGV) server.call('SET', KEYS[1], ARGV[1]); server.call('HSET', KEYS[2], ARGV[2], ARGV[3]); server.call('RPUSH', KEYS[3], ARGV[1]); return server.call('LLEN', KEYS[3]) end)\n",
    "server.register_function('dst_partial_err', function(KEYS, ARGV) server.call('SET', KEYS[1], ARGV[1]); return server.call('INCR', KEYS[2]) end)",
);

/// M3 churn Valkey Function library (`#!lua name=dsttmp`, v1) replaced/deleted mid-workload.
pub const DSTTMP_V1_CODE: &str = concat!(
    "#!lua name=dsttmp\n",
    "server.register_function{function_name='dst_tmp_read', callback=function(KEYS, ARGV) return {'v1', server.call('GET', KEYS[1])} end, flags={'no-writes'}}",
);

/// M3 churn Valkey Function library (`#!lua name=dsttmp`, v2) testing `FUNCTION LOAD REPLACE`
/// overwrite durability across RDB/AOF/replication.
pub const DSTTMP_V2_CODE: &str = concat!(
    "#!lua name=dsttmp\n",
    "server.register_function{function_name='dst_tmp_read', callback=function(KEYS, ARGV) return {'v2', server.call('GET', KEYS[1])} end, flags={'no-writes'}}",
);

/// M3 Lua script: conditional compare-and-set (`EVAL` / `EVALSHA`).
pub const EVAL_CAS_SCRIPT: &str = "local cur = server.call('GET', KEYS[1]); if (not cur) or cur == ARGV[1] then server.call('SET', KEYS[1], ARGV[2]); return 1 else return 0 end";
/// Exact lowercase SHA-1 digest of [`EVAL_CAS_SCRIPT`].
pub const EVAL_CAS_SHA1: &str = "912cd46104d75637129fec2999e59375c3243f66";

/// M3 Lua script: multi-field hash growth crossing `hash-max-listpack-entries` in one EU.
pub const EVAL_ENCODE_LOOP_SCRIPT: &str = "local n = tonumber(ARGV[1]); for i=1,n do server.call('HSET', KEYS[1], 'lf'..i, ARGV[2]..i) end; return server.call('HLEN', KEYS[1])";
/// Exact lowercase SHA-1 digest of [`EVAL_ENCODE_LOOP_SCRIPT`].
pub const EVAL_ENCODE_LOOP_SHA1: &str = "6323bc3c680a9185b3cb475cd0d7ef1fa1c3e2a5";

/// M3 Lua script: read-only multi-type query (`EVAL_RO` / `EVALSHA_RO` on primary & replicas).
pub const EVAL_RO_READ_SCRIPT: &str =
    "return {server.call('GET', KEYS[1]), server.call('HLEN', KEYS[2])}";
/// Exact lowercase SHA-1 digest of [`EVAL_RO_READ_SCRIPT`].
pub const EVAL_RO_READ_SHA1: &str = "e7734d67e2c36722ea2f59b9e0a7880a7cad3cb4";

/// M3 Lua script: intentional mid-script error after a committed `SET` (`EVAL` / `EVALSHA`).
pub const EVAL_PARTIAL_ERR_SCRIPT: &str =
    "server.call('SET', KEYS[1], ARGV[1]); return server.call('INCR', KEYS[2])";
/// Exact lowercase SHA-1 digest of [`EVAL_PARTIAL_ERR_SCRIPT`].
pub const EVAL_PARTIAL_ERR_SHA1: &str = "4c3b6869248b4e653cd103ba22e920c903c41f47";

/// Derives an independent 256-bit `ChaCha8Rng` stream from `(seed, domain_tag)`.
pub(crate) fn derive_domain_rng(seed: u64, domain_tag: &str) -> ChaCha8Rng {
    let mut hasher = Sha256::new();
    hasher.update(seed.to_le_bytes());
    hasher.update(domain_tag.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    ChaCha8Rng::from_seed(digest)
}

/// Unbiased uniform integer in `[0, upper_exclusive)` using rejection sampling.
fn rng_below(rng: &mut ChaCha8Rng, upper_exclusive: u64) -> u64 {
    if upper_exclusive <= 1 {
        return 0;
    }
    let zone = u64::MAX - (u64::MAX % upper_exclusive);
    loop {
        let v = rng.next_u64();
        if v < zone {
            return v % upper_exclusive;
        }
    }
}

fn rng_usize(rng: &mut ChaCha8Rng, upper_exclusive: usize) -> usize {
    rng_below(rng, upper_exclusive as u64) as usize
}

fn rng_range_u64(rng: &mut ChaCha8Rng, lo: u64, hi: u64) -> u64 {
    if lo >= hi {
        return lo;
    }
    let span = hi - lo;
    if span == u64::MAX {
        return rng.next_u64();
    }
    lo + rng_below(rng, span + 1)
}

fn rng_pct(rng: &mut ChaCha8Rng, pct: u8) -> bool {
    rng_below(rng, 100) < pct as u64
}

fn rng_choose<'a, T>(rng: &mut ChaCha8Rng, slice: &'a [T]) -> &'a T {
    &slice[rng_usize(rng, slice.len())]
}

fn rng_shuffle<T>(rng: &mut ChaCha8Rng, slice: &mut [T]) {
    if slice.len() <= 1 {
        return;
    }
    for i in (1..slice.len()).rev() {
        let j = rng_usize(rng, i + 1);
        slice.swap(i, j);
    }
}

fn rng_nonzero_u64(rng: &mut ChaCha8Rng) -> u64 {
    loop {
        let v = rng.next_u64();
        if v != 0 {
            return v;
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct TimingParams {
    start_ms: u64,
    fault_start_ms: u64,
    fault_stop_ms: u64,
    stop_time_ms: u64,
    settle_ms: u64,
    quiesce_lead_ms: u64,
    liveness_bound_ms: u64,
    liveness_sustain_ms: u64,
    drain_lead_ms: u64,
    op_timeout_ms: u64,
}

fn compute_timing(
    is_smoke: bool,
    is_cluster: bool,
    duration_ms_override: Option<u64>,
) -> Result<TimingParams, String> {
    let base = if is_smoke {
        TimingParams {
            start_ms: 1000,
            fault_start_ms: 2500,
            fault_stop_ms: 5200,
            stop_time_ms: 8500,
            settle_ms: 600,
            quiesce_lead_ms: 400,
            liveness_bound_ms: 1200,
            liveness_sustain_ms: 500,
            drain_lead_ms: 300,
            op_timeout_ms: 1500,
        }
    } else if is_cluster {
        TimingParams {
            start_ms: 1200,
            fault_start_ms: 4000,
            fault_stop_ms: 9500,
            stop_time_ms: 17000,
            settle_ms: 1500,
            quiesce_lead_ms: 600,
            liveness_bound_ms: 4500,
            liveness_sustain_ms: 800,
            drain_lead_ms: 400,
            op_timeout_ms: 2000,
        }
    } else {
        TimingParams {
            start_ms: 1200,
            fault_start_ms: 3000,
            fault_stop_ms: 8200,
            stop_time_ms: 13500,
            settle_ms: 1000,
            quiesce_lead_ms: 500,
            liveness_bound_ms: 2200,
            liveness_sustain_ms: 1000,
            drain_lead_ms: 400,
            op_timeout_ms: 2000,
        }
    };

    let Some(target_stop) = duration_ms_override else {
        return Ok(base);
    };
    if target_stop < 6000 {
        return Err(format!(
            "duration_ms_override={target_stop} is too small (minimum 6000ms for quiesce + liveness)"
        ));
    }

    let scale =
        |v: u64| -> u64 { ((v as u128 * target_stop as u128) / base.stop_time_ms as u128) as u64 };
    let fault_start_ms = scale(base.fault_start_ms).max(2500);
    let start_ms = scale(base.start_ms).clamp(500, fault_start_ms.saturating_sub(500));
    let liveness_bound_ms = scale(base.liveness_bound_ms).clamp(800, 5000);
    let liveness_sustain_ms = scale(base.liveness_sustain_ms).clamp(300, 2000);
    let min_tail = liveness_bound_ms
        .saturating_add(liveness_sustain_ms)
        .saturating_add(800);
    if target_stop <= fault_start_ms.saturating_add(min_tail).saturating_add(800) {
        return Err(format!(
            "duration_ms_override={target_stop} cannot fit fault_start_ms ({fault_start_ms}) + fault window + tail ({min_tail})"
        ));
    }
    let fault_stop_ms = scale(base.fault_stop_ms)
        .min(target_stop - min_tail)
        .max(fault_start_ms + 800);
    let fault_span = fault_stop_ms - fault_start_ms;
    let settle_ms = scale(base.settle_ms).clamp(300, (fault_span / 3).max(300));
    let quiesce_lead_ms = scale(base.quiesce_lead_ms).clamp(200, (fault_span / 4).max(200));
    let drain_lead_ms = scale(base.drain_lead_ms).clamp(200, 1000);
    let op_timeout_ms = scale(base.op_timeout_ms).clamp(1000, 4000);

    Ok(TimingParams {
        start_ms,
        fault_start_ms,
        fault_stop_ms,
        stop_time_ms: target_stop,
        settle_ms,
        quiesce_lead_ms,
        liveness_bound_ms,
        liveness_sustain_ms,
        drain_lead_ms,
        op_timeout_ms,
    })
}

fn node_id_for_index(idx: u32) -> String {
    format!("n{}", idx + 1)
}

fn node_ip_for_index(idx: u32) -> String {
    format!("11.0.0.{}", idx + 1)
}

struct TopoChoice {
    topology_mode: TopologyMode,
    node_count: u32,
    persistence_mode: PersistenceMode,
    io_threads: u32,
    eviction_mode: String,
    initial_appendonly: bool,
    initial_appendfsync: String,
    encoding_churn: bool,
    lazyfree_mode: String,
    activedefrag: bool,
    aof_timestamp: bool,
    min_replicas_to_write: bool,
    chained_replication: bool,
    hash_field_expiry: bool,
    scripting_functions: bool,
    blocking_and_pause: bool,
    extended_types: bool,
    side_effects_completeness: bool,
    acl_durability: bool,
    tls_state_machine: bool,
    dynamic_tx_lua: bool,
    adversarial_load: bool,
    tls_port: Option<u16>,
    valkey_config: BTreeMap<String, Vec<String>>,
}

fn config_last_value<'a>(cfg: &'a BTreeMap<String, Vec<String>>, key: &str) -> Option<&'a str> {
    cfg.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .and_then(|(_, vals)| vals.last())
        .map(String::as_str)
}

fn compute_lazyfree_mode(cfg: &BTreeMap<String, Vec<String>>) -> String {
    let mut yes_count = 0usize;
    let mut no_count = 0usize;
    for &key in LAZYFREE_CONFIG_KEYS {
        if config_last_value(cfg, key).is_some_and(|v| v.eq_ignore_ascii_case("yes")) {
            yes_count += 1;
        } else {
            no_count += 1;
        }
    }
    if yes_count == 0 {
        "off".to_owned()
    } else if no_count == 0 {
        "all".to_owned()
    } else {
        "mixed".to_owned()
    }
}

fn build_topology_choice(
    opts: &GenOptions,
    is_smoke: bool,
    rng: &mut ChaCha8Rng,
) -> Result<TopoChoice, String> {
    let modes = effective_persistence_modes(&opts.profile);
    let mut persistence_mode = *rng_choose(rng, &modes);
    let allow_mt_always = opts.profile.allow_io_threads_fsync_always_bug;

    let mut io_threads = match opts.io_threads_override {
        Some(n) if (1..=64).contains(&n) => n,
        Some(n) => {
            return Err(format!("invalid io_threads_override={n} (expected 1..=64)"));
        }
        None => {
            let choices = effective_io_threads(&opts.profile);
            *rng_choose(rng, &choices)
        }
    };

    // Guard clean sweeps against upstream Valkey 9.2.0 Stock Bug 3 (`src/networking.c:3729-3766`:
    // `processClientIOWriteDone` offloads replies to IO threads before `flushAppendOnlyFile`
    // under `appendfsync always`).
    if !allow_mt_always && io_threads > 1 && persistence_mode == PersistenceMode::AofAlways {
        if opts.io_threads_override.is_none() {
            io_threads = 1;
        } else {
            let non_always: Vec<PersistenceMode> = modes
                .iter()
                .copied()
                .filter(|&m| m != PersistenceMode::AofAlways)
                .collect();
            if !non_always.is_empty() {
                persistence_mode = *rng_choose(rng, &non_always);
            }
        }
    }

    // Stratify eviction mode uniformly across consecutive seeds so short sweeps and the
    // 250-seed pairwise coverage matrix hit all 9 eviction policies evenly without starving
    // any policy; all other dimensions are drawn independently from SHA-256 domain RNGs.
    let eviction_mode =
        EVICTION_MODES[(opts.seed % EVICTION_MODES.len() as u64) as usize].to_owned();
    let preamble_yes = match persistence_mode {
        PersistenceMode::HybridAofRdb => true,
        _ => rng_pct(rng, 50),
    };

    let mut cfg: BTreeMap<String, Vec<String>> = BTreeMap::new();
    cfg.insert("io-threads".to_owned(), vec![io_threads.to_string()]);
    cfg.insert("notify-keyspace-events".to_owned(), vec!["KEA".to_owned()]);
    cfg.insert("crash-memcheck-enabled".to_owned(), vec!["no".to_owned()]);
    cfg.insert("save".to_owned(), vec![String::new()]);
    cfg.insert(
        "auto-aof-rewrite-percentage".to_owned(),
        vec!["0".to_owned()],
    );
    cfg.insert(
        "aof-rewrite-incremental-fsync".to_owned(),
        vec![if rng_pct(rng, 50) { "yes" } else { "no" }.to_owned()],
    );
    cfg.insert(
        "rdb-save-incremental-fsync".to_owned(),
        vec![if rng_pct(rng, 50) { "yes" } else { "no" }.to_owned()],
    );

    let (initial_appendonly, initial_appendfsync) = match persistence_mode {
        PersistenceMode::AofAlways => {
            let fsync = if !allow_mt_always && io_threads > 1 {
                "everysec"
            } else {
                "always"
            };
            cfg.insert("appendonly".to_owned(), vec!["yes".to_owned()]);
            cfg.insert("appendfsync".to_owned(), vec![fsync.to_owned()]);
            cfg.insert(
                "aof-use-rdb-preamble".to_owned(),
                vec![if preamble_yes { "yes" } else { "no" }.to_owned()],
            );
            (true, fsync.to_owned())
        }
        PersistenceMode::AofEverysec => {
            cfg.insert("appendonly".to_owned(), vec!["yes".to_owned()]);
            cfg.insert("appendfsync".to_owned(), vec!["everysec".to_owned()]);
            cfg.insert(
                "aof-use-rdb-preamble".to_owned(),
                vec![if preamble_yes { "yes" } else { "no" }.to_owned()],
            );
            (true, "everysec".to_owned())
        }
        PersistenceMode::RdbOnly => {
            cfg.insert("appendonly".to_owned(), vec!["no".to_owned()]);
            (false, "everysec".to_owned())
        }
        PersistenceMode::HybridAofRdb => {
            let fsync = if (allow_mt_always || io_threads == 1) && rng_pct(rng, 50) {
                "always"
            } else {
                "everysec"
            };
            cfg.insert("appendonly".to_owned(), vec!["yes".to_owned()]);
            cfg.insert("appendfsync".to_owned(), vec![fsync.to_owned()]);
            cfg.insert("aof-use-rdb-preamble".to_owned(), vec!["yes".to_owned()]);
            (true, fsync.to_owned())
        }
        PersistenceMode::DynamicToggle => {
            let fsync = if (allow_mt_always || io_threads == 1) && rng_pct(rng, 50) {
                "always"
            } else {
                "everysec"
            };
            cfg.insert("appendonly".to_owned(), vec!["yes".to_owned()]);
            cfg.insert("appendfsync".to_owned(), vec![fsync.to_owned()]);
            cfg.insert(
                "aof-use-rdb-preamble".to_owned(),
                vec![if preamble_yes { "yes" } else { "no" }.to_owned()],
            );
            (true, fsync.to_owned())
        }
    };

    if initial_appendonly {
        let aof_ts_pct = if opts.profile.encoding_churn { 50 } else { 40 };
        let aof_ts = rng_pct(rng, aof_ts_pct);
        cfg.insert(
            "aof-timestamp-enabled".to_owned(),
            vec![if aof_ts { "yes" } else { "no" }.to_owned()],
        );
    }

    let eviction_maxmemory = if opts.profile.adversarial_load {
        // Keep maxmemory >= 16mb when 64KB-128KB LargeBulk values (`v_huge`) and 256-384
        // rehash keys are active so startup and normal writes do not OOM-starve immediately.
        "16mb"
    } else if opts.profile.topology_mode == TopologyMode::Cluster {
        // Cluster startup (~3.8MB with 16384-slot kvstore + io-threads) plus a 1MB
        // replication backlog already exceeds 4MB before a single key is written.
        "8mb"
    } else {
        "4mb"
    };
    match eviction_mode.as_str() {
        "none" => {
            cfg.insert("maxmemory".to_owned(), vec!["0".to_owned()]);
        }
        "allkeys-lru" | "volatile-lru" | "allkeys-lfu" | "volatile-lfu" | "volatile-ttl"
        | "allkeys-random" | "volatile-random" | "noeviction" => {
            cfg.insert("maxmemory".to_owned(), vec![eviction_maxmemory.to_owned()]);
            cfg.insert("maxmemory-policy".to_owned(), vec![eviction_mode.clone()]);
        }
        _ => {}
    }

    // M1: Encoding-transition stress config (forced when profile.encoding_churn is true;
    // sampled on 25% of non-smoke seeds on general profiles).
    let encoding_churn = opts.profile.encoding_churn || (!is_smoke && rng_pct(rng, 25));
    if encoding_churn {
        cfg.insert("hash-max-listpack-entries".to_owned(), vec!["4".to_owned()]);
        cfg.insert("hash-max-listpack-value".to_owned(), vec!["16".to_owned()]);
        cfg.insert("list-max-listpack-size".to_owned(), vec!["2".to_owned()]);
        cfg.insert("list-compress-depth".to_owned(), vec!["1".to_owned()]);
        cfg.insert("set-max-intset-entries".to_owned(), vec!["4".to_owned()]);
        cfg.insert("set-max-listpack-entries".to_owned(), vec!["4".to_owned()]);
        cfg.insert("set-max-listpack-value".to_owned(), vec!["16".to_owned()]);
        cfg.insert("zset-max-listpack-entries".to_owned(), vec!["4".to_owned()]);
        cfg.insert("zset-max-listpack-value".to_owned(), vec!["16".to_owned()]);
    }

    // M1: Randomize all six lazyfree directives (25% all-off, 25% all-on, 50% per-knob mixed).
    let lazyfree_roll = rng_below(rng, 100);
    if lazyfree_roll < 25 {
        for &k in LAZYFREE_CONFIG_KEYS {
            cfg.insert(k.to_owned(), vec!["no".to_owned()]);
        }
    } else if lazyfree_roll < 50 {
        for &k in LAZYFREE_CONFIG_KEYS {
            cfg.insert(k.to_owned(), vec!["yes".to_owned()]);
        }
    } else {
        let mut bits: Vec<bool> = LAZYFREE_CONFIG_KEYS
            .iter()
            .map(|_| rng_pct(rng, 50))
            .collect();
        if bits.iter().all(|&b| b) || bits.iter().all(|&b| !b) {
            let flip = rng_usize(rng, bits.len());
            bits[flip] = !bits[flip];
        }
        for (&k, b) in LAZYFREE_CONFIG_KEYS.iter().zip(bits) {
            cfg.insert(k.to_owned(), vec![if b { "yes" } else { "no" }.to_owned()]);
        }
    }

    // M1: Optional aggressive activedefrag configuration (applied before server_conf_overrides
    // so callers/profiles can tune or disable individual directives cleanly).
    if opts.profile.enable_activedefrag {
        cfg.insert("activedefrag".to_owned(), vec!["yes".to_owned()]);
        cfg.insert(
            "active-defrag-ignore-bytes".to_owned(),
            vec!["1mb".to_owned()],
        );
        cfg.insert(
            "active-defrag-threshold-lower".to_owned(),
            vec!["5".to_owned()],
        );
        cfg.insert("active-defrag-cycle-min".to_owned(), vec!["25".to_owned()]);
        cfg.insert("active-defrag-cycle-max".to_owned(), vec!["75".to_owned()]);
    }

    // M5: Lower `hll-sparse-max-bytes` on 60% of extended_types seeds so HyperLogLog keys
    // frequently cross the sparse <-> dense encoding boundary while the remaining 40% retain
    // sparse HYLL payloads across RDB/AOF/crash/replication.
    if opts.profile.extended_types && rng_pct(rng, 60) {
        cfg.insert("hll-sparse-max-bytes".to_owned(), vec!["128".to_owned()]);
    }

    let mut chained_replication = false;
    let node_count = if matches!(
        opts.profile.topology_mode,
        TopologyMode::Replication | TopologyMode::Cluster
    ) {
        let counts = effective_node_counts(&opts.profile);
        let n = *rng_choose(rng, &counts);
        if opts.profile.topology_mode == TopologyMode::Cluster {
            cfg.insert("cluster-enabled".to_owned(), vec!["yes".to_owned()]);
            cfg.insert(
                "cluster-config-file".to_owned(),
                vec!["nodes.conf".to_owned()],
            );
            cfg.insert("cluster-node-timeout".to_owned(), vec!["1000".to_owned()]);
            cfg.insert(
                "cluster-replica-validity-factor".to_owned(),
                vec!["0".to_owned()],
            );
            cfg.insert(
                "cluster-allow-reads-when-down".to_owned(),
                vec!["no".to_owned()],
            );
            cfg.insert(
                "cluster-config-save-behavior".to_owned(),
                vec![if rng_pct(rng, 70) {
                    "sync"
                } else {
                    "best-effort"
                }
                .to_owned()],
            );
        }
        // Configure fast deterministic replication heartbeats/timeouts and explore
        // disk, diskless, and forkless FULLRESYNC transfer paths.
        cfg.insert("repl-ping-replica-period".to_owned(), vec!["1".to_owned()]);
        cfg.insert("repl-timeout".to_owned(), vec!["2".to_owned()]);
        cfg.insert("replica-read-only".to_owned(), vec!["yes".to_owned()]);
        cfg.insert(
            "replica-serve-stale-data".to_owned(),
            vec!["yes".to_owned()],
        );
        cfg.insert(
            "repl-backlog-size".to_owned(),
            vec![if rng_pct(rng, 70) { "1mb" } else { "64kb" }.to_owned()],
        );
        cfg.insert("repl-diskless-sync-delay".to_owned(), vec!["0".to_owned()]);

        let sync_mode_roll = rng_below(rng, 100);
        if sync_mode_roll < 40 {
            // Disk-backed FULLRESYNC (forked RDB -> dump.rdb -> restartAOFWithSyncRdb).
            cfg.insert("repl-diskless-sync".to_owned(), vec!["no".to_owned()]);
            cfg.insert("repl-diskless-load".to_owned(), vec!["disabled".to_owned()]);
        } else if sync_mode_roll < 80 {
            // Diskless socket FULLRESYNC (forked streaming RDB).
            cfg.insert("repl-diskless-sync".to_owned(), vec!["yes".to_owned()]);
            cfg.insert(
                "repl-diskless-load".to_owned(),
                vec![if rng_pct(rng, 60) {
                    "disabled"
                } else {
                    "on-empty-db"
                }
                .to_owned()],
            );
        } else {
            // Forkless RDB save path (`forkless-policy prefer-forkless`).
            // Guard diskless socket forkless behind `allow_forkless_socket_close_assert_bug`
            // until Stock Bug #8 (`src/valkey-check-rdb.c` missing `RDB_OPCODE_UPDATE` 242)
            // is fixed upstream (and Stock Bug 1 on pre-PR-#5365 trees).
            cfg.insert(
                "forkless-infrastructure-enabled".to_owned(),
                vec!["yes".to_owned()],
            );
            cfg.insert(
                "forkless-policy".to_owned(),
                vec!["prefer-forkless".to_owned()],
            );
            let use_diskless =
                opts.profile.allow_forkless_socket_close_assert_bug && rng_pct(rng, 75);
            cfg.insert(
                "repl-diskless-sync".to_owned(),
                vec![if use_diskless { "yes" } else { "no" }.to_owned()],
            );
            cfg.insert("repl-diskless-load".to_owned(), vec!["disabled".to_owned()]);
        }

        // M1: Chained replication (P=n1 -> R1=n2 -> R2=n3) on 40% of 3-node Replication seeds
        // unless profile server_conf_overrides explicitly pins replicaof/slaveof.
        let has_replicaof_override = opts
            .profile
            .server_conf_overrides
            .keys()
            .any(|k| k.eq_ignore_ascii_case("replicaof") || k.eq_ignore_ascii_case("slaveof"));
        if opts.profile.topology_mode == TopologyMode::Replication
            && n == 3
            && !has_replicaof_override
            && rng_pct(rng, 40)
        {
            chained_replication = true;
        }
        n
    } else {
        // Standalone encoding-churn seeds also explore forkless RDB saves (20%) alongside
        // standard forked BGSAVE and BGREWRITEAOF.
        if encoding_churn && rng_pct(rng, 20) {
            cfg.insert(
                "forkless-infrastructure-enabled".to_owned(),
                vec!["yes".to_owned()],
            );
            cfg.insert(
                "forkless-policy".to_owned(),
                vec!["prefer-forkless".to_owned()],
            );
        }
        1
    };

    if opts.profile.acl_durability
        && !opts
            .profile
            .server_conf_overrides
            .keys()
            .any(|k| k.eq_ignore_ascii_case("aclfile"))
    {
        cfg.insert("aclfile".to_owned(), vec!["users.acl".to_owned()]);
    }
    let has_ov = |name: &str| {
        opts.profile
            .server_conf_overrides
            .keys()
            .any(|k| k.eq_ignore_ascii_case(name))
    };
    let enable_tls =
        opts.profile.tls_state_machine || (opts.profile.adversarial_load && rng_pct(rng, 35));
    if enable_tls {
        if !has_ov("tls-port") {
            cfg.insert("tls-port".to_owned(), vec![NODE_TLS_PORT.to_string()]);
        }
        if !has_ov("tls-cert-file") {
            cfg.insert(
                "tls-cert-file".to_owned(),
                vec!["suites/certs/server.crt".to_owned()],
            );
        }
        if !has_ov("tls-key-file") {
            cfg.insert(
                "tls-key-file".to_owned(),
                vec!["suites/certs/server.key".to_owned()],
            );
        }
        if !has_ov("tls-ca-cert-file") {
            cfg.insert(
                "tls-ca-cert-file".to_owned(),
                vec!["suites/certs/ca.crt".to_owned()],
            );
        }
        if !has_ov("tls-auth-clients") {
            let auth_mode = if rng_pct(rng, 60) { "yes" } else { "optional" };
            cfg.insert("tls-auth-clients".to_owned(), vec![auth_mode.to_owned()]);
        }
        if opts.profile.topology_mode == TopologyMode::Replication && !has_ov("tls-replication") {
            cfg.insert("tls-replication".to_owned(), vec!["yes".to_owned()]);
        }
    }
    if opts.profile.adversarial_load && !has_ov("client-output-buffer-limit") && rng_pct(rng, 50) {
        cfg.insert(
            "client-output-buffer-limit".to_owned(),
            vec!["normal 256kb 128kb 1".to_owned()],
        );
    }

    for (k, vals) in &opts.profile.server_conf_overrides {
        cfg.insert(k.clone(), vals.clone());
    }

    let eff_tls_port = config_last_value(&cfg, "tls-port")
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0);

    // Recompute effective directives after profile overrides.
    let eff_appendonly = config_last_value(&cfg, "appendonly")
        .map(|s| s.eq_ignore_ascii_case("yes"))
        .unwrap_or(initial_appendonly);
    let eff_appendfsync = config_last_value(&cfg, "appendfsync")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or(initial_appendfsync);
    let eff_lazyfree_mode = compute_lazyfree_mode(&cfg);
    let eff_activedefrag =
        config_last_value(&cfg, "activedefrag").is_some_and(|s| s.eq_ignore_ascii_case("yes"));
    let eff_aof_timestamp = eff_appendonly
        && config_last_value(&cfg, "aof-timestamp-enabled")
            .is_some_and(|s| s.eq_ignore_ascii_case("yes"));
    let eff_min_replicas = config_last_value(&cfg, "min-replicas-to-write")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .is_some_and(|n| n > 0);
    let eff_eviction_mode = if config_last_value(&cfg, "maxmemory").is_some_and(|m| m.trim() == "0")
    {
        "none".to_owned()
    } else if let Some(pol) = config_last_value(&cfg, "maxmemory-policy") {
        pol.to_ascii_lowercase()
    } else {
        eviction_mode
    };

    Ok(TopoChoice {
        topology_mode: opts.profile.topology_mode,
        node_count,
        persistence_mode,
        io_threads,
        eviction_mode: eff_eviction_mode,
        initial_appendonly: eff_appendonly,
        initial_appendfsync: eff_appendfsync,
        encoding_churn,
        lazyfree_mode: eff_lazyfree_mode,
        activedefrag: eff_activedefrag,
        aof_timestamp: eff_aof_timestamp,
        min_replicas_to_write: eff_min_replicas,
        chained_replication,
        hash_field_expiry: opts.profile.hash_field_expiry,
        scripting_functions: opts.profile.scripting_functions,
        blocking_and_pause: opts.profile.blocking_and_pause,
        extended_types: opts.profile.extended_types,
        side_effects_completeness: opts.profile.side_effects_completeness,
        acl_durability: opts.profile.acl_durability,
        tls_state_machine: opts.profile.tls_state_machine,
        dynamic_tx_lua: opts.profile.dynamic_tx_lua,
        adversarial_load: opts.profile.adversarial_load,
        tls_port: eff_tls_port,
        valkey_config: cfg,
    })
}

/// Applies fault-plan-aware topology config knobs (`min-replicas-to-write`) after fault
/// classes are chosen, keeping `RolePromotion` (`FAILOVER TO`) free of `min-replicas-to-write`
/// interference while honoring any explicit `server_conf_overrides`.
fn apply_post_fault_topology_knobs(
    opts: &GenOptions,
    topo: &mut TopoChoice,
    faults: &FaultPlan,
    rng: &mut ChaCha8Rng,
) {
    let has_min_repl_override = opts.profile.server_conf_overrides.keys().any(|k| {
        k.eq_ignore_ascii_case("min-replicas-to-write")
            || k.eq_ignore_ascii_case("min-slaves-to-write")
            || k.eq_ignore_ascii_case("min-replicas-max-lag")
            || k.eq_ignore_ascii_case("min-slaves-max-lag")
    });
    if topo.topology_mode == TopologyMode::Replication
        && topo.node_count >= 2
        && !faults
            .active_fault_classes
            .contains(&FaultClass::RolePromotion)
        && !has_min_repl_override
        && rng_pct(rng, 40)
    {
        topo.valkey_config
            .insert("min-replicas-to-write".to_owned(), vec!["1".to_owned()]);
        topo.valkey_config
            .insert("min-replicas-max-lag".to_owned(), vec!["2".to_owned()]);
    }
    topo.min_replicas_to_write = config_last_value(&topo.valkey_config, "min-replicas-to-write")
        .or_else(|| config_last_value(&topo.valkey_config, "min-slaves-to-write"))
        .and_then(|s| s.trim().parse::<u32>().ok())
        .is_some_and(|n| n > 0);
}

struct FaultPlan {
    bg_op: String,
    active_fault_classes: Vec<FaultClass>,
    atoms: Vec<FaultAtom>,
    may_toggle_fsync_non_always: bool,
    may_set_preamble_no: bool,
    may_trigger_aof_rewrite: bool,
}

fn is_crash_class(fc: FaultClass) -> bool {
    matches!(
        fc,
        FaultClass::CrashDrop | FaultClass::CrashLand | FaultClass::CrashUnsyncedPrefix
    )
}

fn is_disk_class(fc: FaultClass) -> bool {
    matches!(
        fc,
        FaultClass::DiskStall | FaultClass::DiskDelay | FaultClass::DiskErrno
    )
}

fn is_replication_only_class(fc: FaultClass) -> bool {
    matches!(
        fc,
        FaultClass::PartitionSym
            | FaultClass::PartitionAsym
            | FaultClass::ForceFullresync
            | FaultClass::RolePromotion
    )
}

fn build_fault_plan(
    profile: &FeatureWorkloadProfile,
    topo: &TopoChoice,
    timing: &TimingParams,
    is_smoke: bool,
    rng: &mut ChaCha8Rng,
) -> FaultPlan {
    let is_repl = topo.topology_mode == TopologyMode::Replication && topo.node_count >= 2;
    let is_cluster = topo.topology_mode == TopologyMode::Cluster && topo.node_count >= 3;
    let is_multi = is_repl || is_cluster;
    let raw_classes = effective_fault_classes(profile);
    let mut allowed: BTreeSet<FaultClass> = BTreeSet::new();
    for fc in raw_classes {
        // Never run BGREWRITEAOF when appendonly is disabled (RdbOnly).
        if fc == FaultClass::BackgroundRewrite && !topo.initial_appendonly {
            continue;
        }
        if fc == FaultClass::ForceFullresync && !is_repl {
            continue;
        }
        if fc == FaultClass::SlotMigration && !is_cluster {
            continue;
        }
        if fc == FaultClass::RolePromotion && !(is_repl || (is_cluster && topo.node_count == 6)) {
            continue;
        }
        if !is_multi && is_replication_only_class(fc) {
            continue;
        }
        allowed.insert(fc);
    }
    // RecoveryIoError chains onto a Crash atom; omit it if the profile enables no crash classes.
    if !allowed.iter().any(|&fc| is_crash_class(fc)) {
        allowed.remove(&FaultClass::RecoveryIoError);
    }

    // 1. Choose background operation mode consistently with allowed classes and persistence mode.
    let mut bg_choices: Vec<&str> = vec!["none"];
    if allowed.contains(&FaultClass::BackgroundSave) {
        bg_choices.push("bgsave");
    }
    if allowed.contains(&FaultClass::BackgroundRewrite) && topo.initial_appendonly {
        bg_choices.push("bgrewriteaof");
    }
    let bg_op = (*rng_choose(rng, &bg_choices)).to_owned();

    // 2. Select 2..=5 distinct fault classes to instantiate as DAG-valid fault atoms.
    let target_count: usize = if is_smoke {
        rng_range_u64(rng, 2, 4) as usize
    } else if topo.tls_state_machine {
        rng_range_u64(rng, 4, 5) as usize
    } else {
        rng_range_u64(rng, 3, 5) as usize
    };

    let mut chosen: Vec<FaultClass> = Vec::new();
    let mut chosen_set: BTreeSet<FaultClass> = BTreeSet::new();

    if bg_op == "bgsave" && allowed.contains(&FaultClass::BackgroundSave) {
        chosen.push(FaultClass::BackgroundSave);
        chosen_set.insert(FaultClass::BackgroundSave);
    } else if bg_op == "bgrewriteaof" && allowed.contains(&FaultClass::BackgroundRewrite) {
        chosen.push(FaultClass::BackgroundRewrite);
        chosen_set.insert(FaultClass::BackgroundRewrite);
    }

    if is_cluster
        && allowed.contains(&FaultClass::SlotMigration)
        && chosen.len() < target_count
        && rng_pct(rng, 70)
    {
        chosen.push(FaultClass::SlotMigration);
        chosen_set.insert(FaultClass::SlotMigration);
    }

    // Encourage AdminReconfig on DynamicToggle seeds while still allowing non-reconfig combinations.
    if topo.persistence_mode == PersistenceMode::DynamicToggle
        && allowed.contains(&FaultClass::AdminReconfig)
        && rng_pct(rng, 65)
        && chosen.len() < target_count
    {
        chosen.push(FaultClass::AdminReconfig);
        chosen_set.insert(FaultClass::AdminReconfig);
    }

    // Guarantee healthy hit rates for `disk_fault_injected` and `crash_executed` sometimes assertions.
    let disk_pool: Vec<FaultClass> = allowed
        .iter()
        .copied()
        .filter(|&fc| is_disk_class(fc) && !chosen_set.contains(&fc))
        .collect();
    if !disk_pool.is_empty() && chosen.len() < target_count && rng_pct(rng, 65) {
        let pick = *rng_choose(rng, &disk_pool);
        chosen.push(pick);
        chosen_set.insert(pick);
    }

    let crash_pool: Vec<FaultClass> = allowed
        .iter()
        .copied()
        .filter(|&fc| is_crash_class(fc) && !chosen_set.contains(&fc))
        .collect();
    if !crash_pool.is_empty() && chosen.len() < target_count && rng_pct(rng, 65) {
        let pick = *rng_choose(rng, &crash_pool);
        chosen.push(pick);
        chosen_set.insert(pick);
    }

    if is_multi {
        let part_pool: Vec<FaultClass> = allowed
            .iter()
            .copied()
            .filter(|&fc| {
                matches!(fc, FaultClass::PartitionSym | FaultClass::PartitionAsym)
                    && !chosen_set.contains(&fc)
            })
            .collect();
        if !part_pool.is_empty() && chosen.len() < target_count && rng_pct(rng, 65) {
            let pick = *rng_choose(rng, &part_pool);
            chosen.push(pick);
            chosen_set.insert(pick);
        }
    }

    // On dedicated standalone hash-field-expiry profiles, gently encourage ClockJump/ClockSkew
    // alongside field TTLs (multi-node profiles already fill priority slots with partitions).
    if !is_multi && topo.hash_field_expiry && !topo.activedefrag && chosen.len() < target_count {
        let clock_pool: Vec<FaultClass> = allowed
            .iter()
            .copied()
            .filter(|&fc| {
                matches!(fc, FaultClass::ClockJump | FaultClass::ClockSkew)
                    && !chosen_set.contains(&fc)
            })
            .collect();
        if !clock_pool.is_empty() && rng_pct(rng, 45) {
            let pick = *rng_choose(rng, &clock_pool);
            chosen.push(pick);
            chosen_set.insert(pick);
        }
    }

    if is_cluster
        && topo.node_count == 6
        && allowed.contains(&FaultClass::RolePromotion)
        && !chosen_set.contains(&FaultClass::RolePromotion)
        && chosen.len() < target_count
        && rng_pct(rng, 55)
    {
        chosen.push(FaultClass::RolePromotion);
        chosen_set.insert(FaultClass::RolePromotion);
    }

    if !is_multi
        && topo.tls_state_machine
        && allowed.contains(&FaultClass::SocketIoFault)
        && !chosen_set.contains(&FaultClass::SocketIoFault)
        && chosen.len() < target_count
        && rng_pct(rng, 45)
    {
        chosen.push(FaultClass::SocketIoFault);
        chosen_set.insert(FaultClass::SocketIoFault);
    }

    // Fill remaining slots uniformly from all remaining non-bg allowed fault classes.
    let mut remaining: Vec<FaultClass> = allowed
        .iter()
        .copied()
        .filter(|&fc| {
            fc != FaultClass::BackgroundSave
                && fc != FaultClass::BackgroundRewrite
                && !chosen_set.contains(&fc)
        })
        .collect();
    rng_shuffle(rng, &mut remaining);

    // Allow at most 1 crash class per seed in smoke mode, up to 2 in full profiles.
    let max_crashes = if is_smoke { 1 } else { 2 };
    let mut crash_count = chosen.iter().filter(|&&fc| is_crash_class(fc)).count();

    for fc in remaining {
        if chosen.len() >= target_count {
            break;
        }
        if is_crash_class(fc) {
            if crash_count >= max_crashes {
                continue;
            }
            crash_count += 1;
        }
        chosen.push(fc);
        chosen_set.insert(fc);
    }

    // Ensure at least 2 atoms if the profile allows >= 2 classes.
    if chosen.len() < 2 {
        for &fc in &allowed {
            if fc == FaultClass::BackgroundSave
                || fc == FaultClass::BackgroundRewrite
                || (fc == FaultClass::RecoveryIoError && crash_count == 0)
            {
                continue;
            }
            if !chosen_set.contains(&fc) {
                if is_crash_class(fc) {
                    crash_count += 1;
                }
                chosen.push(fc);
                chosen_set.insert(fc);
                if chosen.len() >= 2 {
                    break;
                }
            }
        }
    }

    // RecoveryIoError requires at least one preceding Crash atom; add/swap one in while keeping <= 5 atoms.
    if chosen_set.contains(&FaultClass::RecoveryIoError) && crash_count == 0 {
        let allowed_crashes: Vec<FaultClass> = allowed
            .iter()
            .copied()
            .filter(|&fc| is_crash_class(fc))
            .collect();
        if let Some(&crash_fc) =
            (!allowed_crashes.is_empty()).then(|| rng_choose(rng, &allowed_crashes))
        {
            if chosen.len() >= 5 {
                if let Some(pos) = chosen.iter().rposition(|&fc| {
                    fc != FaultClass::BackgroundSave
                        && fc != FaultClass::BackgroundRewrite
                        && fc != FaultClass::RecoveryIoError
                }) {
                    let removed = chosen.swap_remove(pos);
                    chosen_set.remove(&removed);
                }
            }
            chosen.push(crash_fc);
            chosen_set.insert(crash_fc);
        }
    }

    // Guard clean sweeps against upstream Valkey 9.2.0 Bug #6 (`src/aof.c:810-829,2027-2031`):
    // `openNewIncrAofForAppend()` persists the new manifest listing `appendonly.aof.2.incr.aof`
    // before `BIO_CLOSE_AOF` fsyncs `1.incr.aof` under non-`always` `appendfsync`. Keep BOTH
    // `CrashUnsyncedPrefix` and `BackgroundRewrite` active (preserving 100% pairwise coverage),
    // but run `CrashUnsyncedPrefix` strictly BEFORE `BackgroundRewrite` so `1.incr.aof` is always
    // the final incr file during the torn-tail crash unless `allow_everysec_bgrewrite_torn_incr_bug`
    // is explicitly enabled.
    let may_be_non_always =
        topo.initial_appendfsync != "always" || chosen_set.contains(&FaultClass::AdminReconfig);
    let block_everysec_bgrewrite_torn_incr = !profile.allow_everysec_bgrewrite_torn_incr_bug
        && topo.initial_appendonly
        && chosen_set.contains(&FaultClass::BackgroundRewrite)
        && chosen_set.contains(&FaultClass::CrashUnsyncedPrefix)
        && may_be_non_always;

    // Order atoms cleanly for causal chaining. Randomly place AdminReconfig before Background*
    // ~40% of the time so dynamic reconfiguration can precede BGSAVE / BGREWRITEAOF.
    let admin_before_bg = rng_pct(rng, 40);
    chosen.sort_by_key(|fc| match fc {
        FaultClass::AdminReconfig if admin_before_bg => 0u8,
        FaultClass::CrashUnsyncedPrefix if block_everysec_bgrewrite_torn_incr => 1u8,
        FaultClass::BackgroundSave
        | FaultClass::BackgroundRewrite
        | FaultClass::ForceFullresync
        | FaultClass::SlotMigration => 2u8,
        FaultClass::DiskStall
        | FaultClass::DiskDelay
        | FaultClass::DiskErrno
        | FaultClass::AdminReconfig => 3u8,
        FaultClass::CrashDrop | FaultClass::CrashLand | FaultClass::CrashUnsyncedPrefix => 4u8,
        FaultClass::RecoveryIoError | FaultClass::RolePromotion => 5u8,
        FaultClass::ProcessPause
        | FaultClass::ClockJump
        | FaultClass::ClockSkew
        | FaultClass::ClientChurn
        | FaultClass::PartitionSym
        | FaultClass::PartitionAsym
        | FaultClass::SocketIoFault => 6u8,
    });

    let settle_deadline = timing.fault_stop_ms - timing.settle_ms;
    let non_settle_deadline = timing.fault_stop_ms - timing.quiesce_lead_ms - 100;
    let safe_span_end = settle_deadline.min(non_settle_deadline);
    let fault_start = timing.fault_start_ms;
    let slot_count = chosen.len().max(1) as u64;
    let total_span = safe_span_end.saturating_sub(fault_start).max(1);

    let mut atoms: Vec<FaultAtom> = Vec::with_capacity(chosen.len());
    let mut may_toggle_fsync_non_always = false;
    let mut may_set_preamble_no = false;
    let mut may_trigger_aof_rewrite = false;
    let mut bg_atom_id: Option<u32> = None;
    let mut unsynced_crash_before_bg_id: Option<u32> = None;
    let mut disk_stall_id: Option<u32> = None;
    let mut disk_stall_fdatasync = false;
    let mut prev_crash_id: Option<u32> = None;
    let mut slot_migration_info: Option<(u32, String, String)> = None;
    let mut crashed_cluster_shards: BTreeSet<u32> = BTreeSet::new();
    let mut used_extra_action = false;

    for (idx, &fc) in chosen.iter().enumerate() {
        let atom_id = (idx + 1) as u32;
        let rng_seed = rng_nonzero_u64(rng);

        // Allocate ordered time slices inside [fault_start, safe_span_end].
        let slice_lo = fault_start + (total_span * idx as u64) / slot_count;
        let slice_hi = fault_start + (total_span * (idx as u64 + 1)) / slot_count;
        let default_at = rng_range_u64(rng, slice_lo, slice_hi.max(slice_lo).min(safe_span_end));

        let action_is_settle_sensitive =
            is_crash_class(fc) || fc == FaultClass::DiskErrno || fc == FaultClass::RolePromotion;
        let cutoff = if action_is_settle_sensitive {
            settle_deadline
        } else {
            non_settle_deadline
        };

        let mut trigger = AtomTrigger::Time {
            at_ms: default_at.min(cutoff),
        };
        let mut delay_ms: u64 = 0;

        // Build trigger & target according to causal structure and DAG validity.
        let picked_node_id = if is_multi {
            let idx = rng_usize(rng, topo.node_count as usize) as u32;
            node_id_for_index(idx)
        } else {
            NODE_ID.to_owned()
        };
        let mut target_ref = FaultNodeRef::Node {
            node_id: picked_node_id.clone(),
        };
        let mut slot_migration_choice: Option<(&'static str, &'static str, u16, u16)> = None;

        match fc {
            FaultClass::BackgroundSave | FaultClass::BackgroundRewrite => {
                if fc == FaultClass::BackgroundRewrite {
                    if let Some(cid) = unsynced_crash_before_bg_id {
                        trigger = AtomTrigger::AtomChain {
                            ref_id: cid,
                            on: ChainPoint::End,
                        };
                        target_ref = FaultNodeRef::SameAsAtom { ref_id: cid };
                        delay_ms = rng_range_u64(rng, 120, 300);
                    } else if admin_before_bg && !atoms.is_empty() {
                        let parent_id = atoms[0].id;
                        trigger = AtomTrigger::AtomChain {
                            ref_id: parent_id,
                            on: ChainPoint::Fire,
                        };
                        target_ref = FaultNodeRef::SameAsAtom { ref_id: parent_id };
                        delay_ms = rng_range_u64(rng, 100, 350);
                    } else {
                        let at_ms = rng_range_u64(
                            rng,
                            fault_start,
                            fault_start.saturating_add(450).min(cutoff),
                        );
                        trigger = AtomTrigger::Time { at_ms };
                    }
                } else if admin_before_bg && !atoms.is_empty() {
                    let parent_id = atoms[0].id;
                    trigger = AtomTrigger::AtomChain {
                        ref_id: parent_id,
                        on: ChainPoint::Fire,
                    };
                    target_ref = FaultNodeRef::SameAsAtom { ref_id: parent_id };
                    delay_ms = rng_range_u64(rng, 100, 350);
                } else {
                    let at_ms = rng_range_u64(
                        rng,
                        fault_start,
                        fault_start.saturating_add(450).min(cutoff),
                    );
                    trigger = AtomTrigger::Time { at_ms };
                }
                bg_atom_id = Some(atom_id);
            }
            FaultClass::DiskStall | FaultClass::DiskDelay | FaultClass::DiskErrno => {
                // On replication and cluster topologies, Valkey replicas intentionally call
                // `serverPanic("Replica was unable to write command to disk.")`
                // (`src/server.c:4967`) upon AOF/RDB disk write errors when
                // `replica-ignore-disk-write-errors` is `no`. Keep `DiskErrno` aimed at a
                // current primary while replicas still receive `DiskStall`, `DiskDelay`,
                // crashes, partitions, and `RecoveryIoError`.
                let force_primary_disk_errno = is_multi && fc == FaultClass::DiskErrno;
                if force_primary_disk_errno {
                    target_ref = FaultNodeRef::CurrentRole {
                        role: InitialRole::Primary,
                    };
                }
                // Choose between Time, DiskEvent, or AtomChain(Fire) on a prior background op.
                let mode = rng_below(rng, 100);
                if mode < 35 {
                    if let Some(parent_id) = bg_atom_id {
                        let bg_node_ref = if force_primary_disk_errno {
                            FaultNodeRef::CurrentRole {
                                role: InitialRole::Primary,
                            }
                        } else if is_multi {
                            FaultNodeRef::SameAsAtom { ref_id: parent_id }
                        } else {
                            FaultNodeRef::Node {
                                node_id: NODE_ID.to_owned(),
                            }
                        };
                        if bg_op == "bgsave" && rng_pct(rng, 50) {
                            trigger = AtomTrigger::DiskEvent {
                                node: bg_node_ref,
                                ops: vec![DiskOpKind::Open],
                                path_glob: "temp-*.rdb".to_owned(),
                                phase: DiskEventPhase::Completed,
                            };
                            target_ref = if force_primary_disk_errno {
                                FaultNodeRef::CurrentRole {
                                    role: InitialRole::Primary,
                                }
                            } else {
                                FaultNodeRef::SameAsTrigger
                            };
                        } else if bg_op == "bgrewriteaof" && rng_pct(rng, 50) {
                            trigger = AtomTrigger::DiskEvent {
                                node: bg_node_ref,
                                ops: vec![DiskOpKind::Open],
                                path_glob: "temp-rewriteaof*".to_owned(),
                                phase: DiskEventPhase::Completed,
                            };
                            target_ref = if force_primary_disk_errno {
                                FaultNodeRef::CurrentRole {
                                    role: InitialRole::Primary,
                                }
                            } else {
                                FaultNodeRef::SameAsTrigger
                            };
                        } else {
                            trigger = AtomTrigger::AtomChain {
                                ref_id: parent_id,
                                on: ChainPoint::Fire,
                            };
                            target_ref = if force_primary_disk_errno {
                                FaultNodeRef::CurrentRole {
                                    role: InitialRole::Primary,
                                }
                            } else {
                                FaultNodeRef::SameAsAtom { ref_id: parent_id }
                            };
                            delay_ms = rng_range_u64(rng, 0, 120);
                        }
                    }
                } else if mode < 65 && topo.initial_appendonly {
                    trigger = AtomTrigger::DiskEvent {
                        node: if force_primary_disk_errno {
                            FaultNodeRef::CurrentRole {
                                role: InitialRole::Primary,
                            }
                        } else {
                            FaultNodeRef::Node {
                                node_id: picked_node_id.clone(),
                            }
                        },
                        ops: vec![DiskOpKind::Write],
                        path_glob: "appendonlydir/*.incr.aof".to_owned(),
                        phase: DiskEventPhase::Completed,
                    };
                    target_ref = if force_primary_disk_errno {
                        FaultNodeRef::CurrentRole {
                            role: InitialRole::Primary,
                        }
                    } else {
                        FaultNodeRef::SameAsTrigger
                    };
                }
            }
            FaultClass::CrashDrop | FaultClass::CrashLand | FaultClass::CrashUnsyncedPrefix => {
                if is_cluster {
                    // Pick a cluster node whose shard has not been crashed yet in this seed so a
                    // 3P+3R shard keeps at least one surviving peer across failovers.
                    let mut cands: Vec<u32> = (0..topo.node_count)
                        .filter(|&i| !crashed_cluster_shards.contains(&(i % 3)))
                        .collect();
                    if cands.is_empty() {
                        cands = (0..topo.node_count).collect();
                    }
                    let chosen_idx = *rng_choose(rng, &cands);
                    crashed_cluster_shards.insert(chosen_idx % 3);
                    target_ref = FaultNodeRef::Node {
                        node_id: node_id_for_index(chosen_idx),
                    };
                }
                if fc == FaultClass::CrashUnsyncedPrefix && block_everysec_bgrewrite_torn_incr {
                    // Schedule torn-tail crash strictly before BGREWRITEAOF (which chains on this
                    // atom's End) so `1.incr.aof` is always the final incr file during the crash.
                    let at_ms = rng_range_u64(
                        rng,
                        fault_start,
                        fault_start.saturating_add(450).min(cutoff),
                    );
                    trigger = AtomTrigger::Time { at_ms };
                    unsynced_crash_before_bg_id = Some(atom_id);
                } else if fc == FaultClass::CrashUnsyncedPrefix
                    && profile.allow_everysec_bgrewrite_torn_incr_bug
                    && bg_op == "bgrewriteaof"
                    && bg_atom_id.is_some()
                    && rng_pct(rng, 70)
                {
                    let parent_id = bg_atom_id.unwrap();
                    trigger = AtomTrigger::AtomChain {
                        ref_id: parent_id,
                        on: ChainPoint::Fire,
                    };
                    target_ref = FaultNodeRef::SameAsAtom { ref_id: parent_id };
                    delay_ms = rng_range_u64(rng, 40, 180);
                } else if let (true, Some((mig_id, _, ref mig_dst))) =
                    (is_cluster && rng_pct(rng, 45), slot_migration_info.as_ref())
                {
                    // Mid-migration crash hitting either the exporting source or importing target.
                    trigger = AtomTrigger::AtomChain {
                        ref_id: *mig_id,
                        on: ChainPoint::Fire,
                    };
                    target_ref = if rng_pct(rng, 50) {
                        FaultNodeRef::SameAsAtom { ref_id: *mig_id }
                    } else {
                        FaultNodeRef::Node {
                            node_id: mig_dst.clone(),
                        }
                    };
                    delay_ms = rng_range_u64(rng, 30, 180);
                } else {
                    let mode = rng_below(rng, 100);
                    if let (true, Some(stall_id)) =
                        (mode < 30 && disk_stall_fdatasync, disk_stall_id)
                    {
                        // Reactive crash while fsync/fdatasync is actively held.
                        let stall_node_ref = if is_multi {
                            FaultNodeRef::SameAsAtom { ref_id: stall_id }
                        } else {
                            FaultNodeRef::Node {
                                node_id: NODE_ID.to_owned(),
                            }
                        };
                        trigger = AtomTrigger::DiskEvent {
                            node: stall_node_ref,
                            ops: vec![DiskOpKind::Fdatasync, DiskOpKind::Fsync],
                            path_glob: if topo.initial_appendonly {
                                "appendonlydir/*.incr.aof".to_owned()
                            } else {
                                "temp-*.rdb".to_owned()
                            },
                            phase: DiskEventPhase::Held,
                        };
                        target_ref = FaultNodeRef::SameAsTrigger;
                        delay_ms = rng_range_u64(rng, 0, 80);
                    } else if mode < 55 && !atoms.is_empty() {
                        let parent = &atoms[rng_usize(rng, atoms.len())];
                        let chain_end = parent.action.has_bounded_lifecycle() && rng_pct(rng, 40);
                        trigger = AtomTrigger::AtomChain {
                            ref_id: parent.id,
                            on: if chain_end {
                                ChainPoint::End
                            } else {
                                ChainPoint::Fire
                            },
                        };
                        if !is_cluster && parent.action.target_node_ref().is_some() {
                            target_ref = FaultNodeRef::SameAsAtom { ref_id: parent.id };
                        }
                        delay_ms = rng_range_u64(rng, 40, 220);
                    } else if let (true, Some(bg_id)) = (mode < 70 && bg_op == "bgsave", bg_atom_id)
                    {
                        let bg_node_ref = if is_multi {
                            FaultNodeRef::SameAsAtom { ref_id: bg_id }
                        } else {
                            FaultNodeRef::Node {
                                node_id: NODE_ID.to_owned(),
                            }
                        };
                        trigger = AtomTrigger::InfoEdge {
                            node: bg_node_ref,
                            field: "rdb_bgsave_in_progress".to_owned(),
                            equals: "1".to_owned(),
                        };
                        target_ref = FaultNodeRef::SameAsTrigger;
                    }
                }
                prev_crash_id = Some(atom_id);
            }
            FaultClass::ProcessPause
            | FaultClass::ClockJump
            | FaultClass::ClockSkew
            | FaultClass::AdminReconfig
            | FaultClass::SocketIoFault => {
                let mode = rng_below(rng, 100);
                if mode < 30 {
                    if let Some(cid) = prev_crash_id {
                        if rng_pct(rng, 50) {
                            let crash_node_ref = if is_multi {
                                FaultNodeRef::SameAsAtom { ref_id: cid }
                            } else {
                                FaultNodeRef::Node {
                                    node_id: NODE_ID.to_owned(),
                                }
                            };
                            trigger = AtomTrigger::NodeLifecycle {
                                node: crash_node_ref,
                                transition: LifecycleTransition::Up,
                            };
                            target_ref = FaultNodeRef::SameAsTrigger;
                        } else {
                            trigger = AtomTrigger::AtomChain {
                                ref_id: cid,
                                on: ChainPoint::End,
                            };
                            target_ref = FaultNodeRef::SameAsAtom { ref_id: cid };
                        }
                        delay_ms = rng_range_u64(rng, 30, 150);
                    }
                } else if mode < 50 && !atoms.is_empty() {
                    let parent = &atoms[rng_usize(rng, atoms.len())];
                    trigger = AtomTrigger::AtomChain {
                        ref_id: parent.id,
                        on: ChainPoint::Fire,
                    };
                    if parent.action.target_node_ref().is_some() {
                        target_ref = FaultNodeRef::SameAsAtom { ref_id: parent.id };
                    }
                    delay_ms = rng_range_u64(rng, 20, 150);
                }
            }
            FaultClass::ClientChurn => {
                if !atoms.is_empty() && rng_pct(rng, 40) {
                    let parent = &atoms[rng_usize(rng, atoms.len())];
                    trigger = AtomTrigger::AtomChain {
                        ref_id: parent.id,
                        on: ChainPoint::Fire,
                    };
                    delay_ms = rng_range_u64(rng, 0, 120);
                }
            }
            FaultClass::RecoveryIoError => {
                let cid = prev_crash_id.expect("RecoveryIoError requires prior Crash atom");
                trigger = AtomTrigger::AtomChain {
                    ref_id: cid,
                    on: ChainPoint::Fire,
                };
                target_ref = FaultNodeRef::SameAsAtom { ref_id: cid };
                // Arm after supervisor kills the pre-crash process (~10ms poll) but well before
                // restart_after_ms (250..=650ms) spawns the recovering Valkey instance.
                delay_ms = 80;
            }
            FaultClass::PartitionSym | FaultClass::PartitionAsym => {
                if let (true, Some((mig_id, _, _))) =
                    (is_cluster && rng_pct(rng, 45), slot_migration_info.as_ref())
                {
                    trigger = AtomTrigger::AtomChain {
                        ref_id: *mig_id,
                        on: ChainPoint::Fire,
                    };
                    delay_ms = rng_range_u64(rng, 20, 160);
                } else if !atoms.is_empty() && rng_pct(rng, 35) {
                    let parent = &atoms[rng_usize(rng, atoms.len())];
                    trigger = AtomTrigger::AtomChain {
                        ref_id: parent.id,
                        on: ChainPoint::Fire,
                    };
                    delay_ms = rng_range_u64(rng, 20, 150);
                }
            }
            FaultClass::ForceFullresync => {
                let replica_idx = 1 + (rng_usize(rng, (topo.node_count - 1) as usize) as u32);
                target_ref = FaultNodeRef::Node {
                    node_id: node_id_for_index(replica_idx),
                };
                let at_ms = rng_range_u64(
                    rng,
                    fault_start,
                    fault_start.saturating_add(650).min(cutoff),
                );
                trigger = AtomTrigger::Time { at_ms };
            }
            FaultClass::RolePromotion => {
                if is_cluster {
                    let replica_idx = 3 + (rng_usize(rng, (topo.node_count - 3) as usize) as u32);
                    target_ref = FaultNodeRef::Node {
                        node_id: node_id_for_index(replica_idx),
                    };
                } else {
                    target_ref = FaultNodeRef::CurrentRole {
                        role: InitialRole::Primary,
                    };
                }
                if !atoms.is_empty() && rng_pct(rng, 40) {
                    let parent = &atoms[rng_usize(rng, atoms.len())];
                    let chain_end = parent.action.has_bounded_lifecycle() && rng_pct(rng, 50);
                    trigger = AtomTrigger::AtomChain {
                        ref_id: parent.id,
                        on: if chain_end {
                            ChainPoint::End
                        } else {
                            ChainPoint::Fire
                        },
                    };
                    delay_ms = rng_range_u64(rng, 60, 200);
                }
            }
            FaultClass::SlotMigration => {
                let &(src, dst, lo, hi) = rng_choose(rng, CLUSTER_MIGRATION_RANGES);
                slot_migration_choice = Some((src, dst, lo, hi));
                slot_migration_info = Some((atom_id, src.to_owned(), dst.to_owned()));
                target_ref = FaultNodeRef::Node {
                    node_id: src.to_owned(),
                };
                let at_ms = rng_range_u64(
                    rng,
                    fault_start,
                    fault_start.saturating_add(600).min(cutoff),
                );
                trigger = AtomTrigger::Time { at_ms };
            }
        }

        // Build concrete FaultAction for this FaultClass.
        let action = match fc {
            FaultClass::BackgroundSave => FaultAction::ValkeyAdmin {
                target: target_ref,
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![vec!["BGSAVE".to_owned()]],
                undo_after_ms: None,
                quiesce_undo: None,
            },
            FaultClass::BackgroundRewrite => FaultAction::ValkeyAdmin {
                target: target_ref,
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![vec!["BGREWRITEAOF".to_owned()]],
                undo_after_ms: None,
                quiesce_undo: None,
            },
            FaultClass::DiskStall => {
                let (ops, path_glob, holds_sync) = if topo.acl_durability && rng_pct(rng, 30) {
                    if rng_pct(rng, 65) {
                        (
                            vec![DiskOpKind::Write, DiskOpKind::Fsync, DiskOpKind::Fdatasync],
                            "users.acl.tmp-*".to_owned(),
                            true,
                        )
                    } else {
                        (vec![DiskOpKind::Rename], "users.acl".to_owned(), false)
                    }
                } else if is_cluster && rng_pct(rng, 20) {
                    (
                        vec![DiskOpKind::Write, DiskOpKind::Fsync, DiskOpKind::Fdatasync],
                        "nodes.conf.tmp-*".to_owned(),
                        true,
                    )
                } else if topo.initial_appendonly {
                    if rng_pct(rng, 70) {
                        (
                            vec![DiskOpKind::Fdatasync, DiskOpKind::Fsync],
                            "appendonlydir/*.incr.aof".to_owned(),
                            true,
                        )
                    } else {
                        (
                            vec![DiskOpKind::Write, DiskOpKind::Fdatasync],
                            "appendonlydir/*.incr.aof".to_owned(),
                            true,
                        )
                    }
                } else {
                    (
                        vec![DiskOpKind::Write, DiskOpKind::Fsync],
                        "temp-*.rdb".to_owned(),
                        true,
                    )
                };
                let release_order = *rng_choose(
                    rng,
                    &[
                        ReleaseOrder::Fifo,
                        ReleaseOrder::Lifo,
                        ReleaseOrder::SeededShuffle,
                    ],
                );
                let release_ms = rng_range_u64(rng, 180, 550);
                disk_stall_id = Some(atom_id);
                disk_stall_fdatasync = holds_sync;
                FaultAction::DiskStall {
                    target: target_ref,
                    ops,
                    path_glob,
                    release_ms,
                    release_order,
                    permanent: false,
                }
            }
            FaultClass::DiskDelay => {
                let (ops, path_glob) = if topo.acl_durability && rng_pct(rng, 30) {
                    (
                        vec![DiskOpKind::Write, DiskOpKind::Fsync, DiskOpKind::Fdatasync],
                        "users.acl.tmp-*".to_owned(),
                    )
                } else if is_cluster && rng_pct(rng, 20) {
                    (
                        vec![DiskOpKind::Write, DiskOpKind::Fsync, DiskOpKind::Fdatasync],
                        "nodes.conf.tmp-*".to_owned(),
                    )
                } else if topo.initial_appendonly {
                    (
                        vec![DiskOpKind::Write, DiskOpKind::Fdatasync],
                        "appendonlydir/*".to_owned(),
                    )
                } else {
                    (
                        vec![DiskOpKind::Write, DiskOpKind::Fsync],
                        "*.rdb".to_owned(),
                    )
                };
                let min_us = rng_range_u64(rng, 2_000, 12_000);
                let max_us = rng_range_u64(rng, min_us, 45_000);
                let duration_ms = rng_range_u64(rng, 400, 1200);
                FaultAction::DiskDelay {
                    target: target_ref,
                    ops,
                    path_glob,
                    min_us,
                    max_us,
                    duration_ms,
                }
            }
            FaultClass::DiskErrno => {
                let errno = if rng_pct(rng, 50) {
                    InjectedErrno::Eio
                } else {
                    InjectedErrno::Enospc
                };
                // Respect Stock Bug 2 caveat: never inject FsyncDir EIO on appendonlydir during
                // BGREWRITEAOF unless explicitly requested by profile.allow_fsync_dir_eio_during_bgrewrite.
                let (ops, path_glob) = if topo.acl_durability && rng_pct(rng, 60) {
                    let roll = rng_below(rng, 100);
                    if roll < 25 {
                        (vec![DiskOpKind::Write], "users.acl.tmp-*".to_owned())
                    } else if roll < 50 {
                        (
                            vec![DiskOpKind::Fsync, DiskOpKind::Fdatasync],
                            "users.acl.tmp-*".to_owned(),
                        )
                    } else if roll < 70 {
                        (vec![DiskOpKind::Rename], "users.acl".to_owned())
                    } else if roll < 85 {
                        (vec![DiskOpKind::Open], "users.acl.tmp-*".to_owned())
                    } else if bg_op != "bgrewriteaof"
                        || profile.allow_fsync_dir_eio_during_bgrewrite
                    {
                        (vec![DiskOpKind::FsyncDir], "*".to_owned())
                    } else {
                        (vec![DiskOpKind::Rename], "users.acl".to_owned())
                    }
                } else if is_cluster && rng_pct(rng, 25) {
                    let roll = rng_below(rng, 100);
                    if roll < 35 {
                        (vec![DiskOpKind::Write], "nodes.conf.tmp-*".to_owned())
                    } else if roll < 65 {
                        (
                            vec![DiskOpKind::Fsync, DiskOpKind::Fdatasync],
                            "nodes.conf.tmp-*".to_owned(),
                        )
                    } else if roll < 85 {
                        (vec![DiskOpKind::Open], "nodes.conf.tmp-*".to_owned())
                    } else {
                        (vec![DiskOpKind::Rename], "nodes.conf".to_owned())
                    }
                } else if bg_op == "bgrewriteaof"
                    && profile.allow_fsync_dir_eio_during_bgrewrite
                    && rng_pct(rng, 50)
                {
                    (vec![DiskOpKind::FsyncDir], "appendonlydir".to_owned())
                } else if !topo.initial_appendonly || bg_op == "bgsave" {
                    let roll = rng_below(rng, 100);
                    if roll < 35 {
                        (vec![DiskOpKind::Write], "temp-*.rdb".to_owned())
                    } else if roll < 60 {
                        (vec![DiskOpKind::Fsync], "temp-*.rdb".to_owned())
                    } else if roll < 75 {
                        (vec![DiskOpKind::Open], "temp-*.rdb".to_owned())
                    } else if roll < 90 {
                        (vec![DiskOpKind::Rename], "dump.rdb".to_owned())
                    } else {
                        (vec![DiskOpKind::Read], "dump.rdb".to_owned())
                    }
                } else {
                    // Guard clean sweeps against upstream Valkey 9.2.0 Bug #7
                    // (`src/aof.c:1199-1219,1401-1402`, `src/bio.c:300-304`, `src/server.c:5428-5432`):
                    // a single failed `fdatasync` on `appendonlydir/*.incr.aof` under non-`always`
                    // (`everysec`) persistence leaves `aof_last_incr_fsync_offset == aof_last_incr_size`
                    // and `aof_bio_fsync_status = C_ERR`, deadlocking all writes into `-MISCONF`
                    // forever (and with `DiscardDirtyPages`, hits Bug #5). Keep `Fdatasync` on
                    // strict `appendfsync=always` (which fails closed with `exit(1)` and recovers
                    // cleanly) or when either Bug #7 or Bug #5 opt-in flag is enabled.
                    let allow_aof_incr_fsync_errno = !may_be_non_always
                        || profile.allow_everysec_fsync_misconf_deadlock_bug
                        || profile.allow_everysec_fsync_discard_dirty_bug;
                    let roll = rng_below(rng, 100);
                    if roll < 30 {
                        (
                            vec![DiskOpKind::Write],
                            "appendonlydir/*.incr.aof".to_owned(),
                        )
                    } else if roll < 55 && allow_aof_incr_fsync_errno {
                        (
                            vec![DiskOpKind::Fdatasync],
                            "appendonlydir/*.incr.aof".to_owned(),
                        )
                    } else if roll < 55 {
                        (
                            vec![DiskOpKind::Write],
                            "appendonlydir/*.incr.aof".to_owned(),
                        )
                    } else if roll < 70 {
                        let glob = if rng_pct(rng, 50) {
                            "appendonlydir/*.incr.aof"
                        } else {
                            "appendonlydir/*.base.*"
                        };
                        (vec![DiskOpKind::Unlink], glob.to_owned())
                    } else if roll < 85 {
                        let glob = if rng_pct(rng, 50) {
                            "appendonlydir/*.base.*"
                        } else {
                            "appendonlydir/appendonly.aof.manifest"
                        };
                        (vec![DiskOpKind::Rename], glob.to_owned())
                    } else {
                        let glob = if rng_pct(rng, 50) {
                            "temp-rewriteaof*"
                        } else {
                            "appendonlydir/temp-*"
                        };
                        (vec![DiskOpKind::Open], glob.to_owned())
                    }
                };
                let short_write_bytes = if ops.as_slice() == [DiskOpKind::Write] && rng_pct(rng, 25)
                {
                    Some(rng_range_u64(rng, 1, 64) as u32)
                } else {
                    None
                };
                let supports_discard_dirty = ops.iter().any(|op| {
                    matches!(
                        op,
                        DiskOpKind::Write | DiskOpKind::Fsync | DiskOpKind::Fdatasync
                    )
                });
                // Guard clean sweeps against upstream Valkey 9.2.0 Bug #5 (`src/bio.c:296-311`,
                // `src/server.c:5420-5436`): discarding dirty pages on a failed `everysec`
                // `BIO_AOF_FSYNC` lets the next `fdatasync()` succeed and reset
                // `aof_bio_fsync_status = C_OK`, excising a silent mid-AOF hole.
                let is_aof_incr_fsync = topo.initial_appendonly
                    && path_glob.contains(".incr.aof")
                    && ops
                        .iter()
                        .any(|op| matches!(op, DiskOpKind::Fdatasync | DiskOpKind::Fsync));
                let block_everysec_fsync_discard_dirty = !profile
                    .allow_everysec_fsync_discard_dirty_bug
                    && is_aof_incr_fsync
                    && may_be_non_always;
                let discard_pct = if profile.allow_everysec_fsync_discard_dirty_bug
                    && is_aof_incr_fsync
                    && may_be_non_always
                {
                    70
                } else {
                    40
                };
                let error_dirty_behavior = if short_write_bytes.is_none()
                    && supports_discard_dirty
                    && !block_everysec_fsync_discard_dirty
                    && rng_pct(rng, discard_pct)
                {
                    ErrorDirtyBehavior::DiscardDirtyPages
                } else {
                    ErrorDirtyBehavior::RetainDirty
                };
                FaultAction::DiskErrno {
                    target: target_ref,
                    ops,
                    path_glob,
                    errno,
                    count: 1,
                    error_dirty_behavior,
                    short_write_bytes,
                }
            }
            FaultClass::RecoveryIoError => {
                let mut errno = if rng_pct(rng, 75) {
                    InjectedErrno::Eio
                } else {
                    InjectedErrno::Enospc
                };
                let (ops, path_glob, count) = if !topo.initial_appendonly {
                    if rng_pct(rng, 50) {
                        (vec![DiskOpKind::Open], "dump.rdb".to_owned(), 1)
                    } else {
                        (vec![DiskOpKind::Read], "dump.rdb".to_owned(), 1)
                    }
                } else if profile.allow_manifest_stat_eio_bug && rng_pct(rng, 50) {
                    errno = InjectedErrno::Eio;
                    let glob = if rng_pct(rng, 50) {
                        "appendonlydir/appendonly.aof.manifest"
                    } else {
                        "appendonlydir"
                    };
                    (vec![DiskOpKind::Stat], glob.to_owned(), 1)
                } else {
                    match rng_below(rng, 5) {
                        0 => (
                            vec![DiskOpKind::Open],
                            "appendonlydir/appendonly.aof.manifest".to_owned(),
                            1,
                        ),
                        1 => (
                            vec![DiskOpKind::Read],
                            "appendonlydir/appendonly.aof.manifest".to_owned(),
                            1,
                        ),
                        2 => (
                            vec![DiskOpKind::Open],
                            "appendonlydir/*.incr.aof".to_owned(),
                            1,
                        ),
                        3 => (
                            vec![DiskOpKind::Read],
                            "appendonlydir/*.incr.aof".to_owned(),
                            2,
                        ),
                        _ => (
                            vec![DiskOpKind::Open],
                            "appendonlydir/*.base.*".to_owned(),
                            1,
                        ),
                    }
                };
                FaultAction::DiskErrno {
                    target: target_ref,
                    ops,
                    path_glob,
                    errno,
                    count,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: None,
                }
            }
            FaultClass::CrashDrop => FaultAction::Crash {
                target: target_ref,
                crash_policy: CrashPolicy::Drop,
                restart_after_ms: Some(rng_range_u64(rng, 250, 650)),
            },
            FaultClass::CrashLand => FaultAction::Crash {
                target: target_ref,
                crash_policy: CrashPolicy::Land,
                restart_after_ms: Some(rng_range_u64(rng, 250, 650)),
            },
            FaultClass::CrashUnsyncedPrefix => FaultAction::Crash {
                target: target_ref,
                crash_policy: CrashPolicy::UnsyncedPrefix,
                restart_after_ms: Some(rng_range_u64(rng, 250, 650)),
            },
            FaultClass::ProcessPause => FaultAction::ProcessPause {
                target: target_ref,
                duration_ms: rng_range_u64(rng, 150, 550),
                freeze_monotonic: rng_pct(rng, 50),
            },
            FaultClass::ClockJump => {
                let clock = *rng_choose(
                    rng,
                    &[
                        ClockTarget::Realtime,
                        ClockTarget::Monotonic,
                        ClockTarget::Both,
                    ],
                );
                // Strictly non-negative delta_us for Monotonic / Both per validate_schedule!
                let delta_us: i64 = match clock {
                    ClockTarget::Realtime => {
                        let mag = rng_range_u64(rng, 100_000, 2_000_000) as i64;
                        if rng_pct(rng, 60) {
                            mag
                        } else {
                            -mag
                        }
                    }
                    ClockTarget::Monotonic | ClockTarget::Both => {
                        rng_range_u64(rng, 100_000, 2_000_000) as i64
                    }
                };
                FaultAction::ClockJump {
                    target: target_ref,
                    clock,
                    delta_us,
                }
            }
            FaultClass::ClockSkew => {
                // Strictly Realtime or Both (never Monotonic) and ppm >= -500_000 per validate_schedule!
                let clock = if rng_pct(rng, 60) {
                    ClockTarget::Realtime
                } else {
                    ClockTarget::Both
                };
                let ppm_choices: &[i32] = &[-250_000, -100_000, -50_000, 50_000, 150_000, 300_000];
                let ppm = *rng_choose(rng, ppm_choices);
                FaultAction::ClockSkew {
                    target: target_ref,
                    clock,
                    ppm,
                    duration_ms: rng_range_u64(rng, 500, 1400),
                }
            }
            FaultClass::AdminReconfig => {
                if !used_extra_action
                    && !profile.extra_director_actions.is_empty()
                    && rng_pct(rng, 50)
                {
                    used_extra_action = true;
                    let extra = rng_choose(rng, &profile.extra_director_actions);
                    if pipeline_may_set_fsync_non_always(&extra.pipeline) {
                        may_toggle_fsync_non_always = true;
                    }
                    if pipeline_may_set_preamble_no(&extra.pipeline)
                        || extra
                            .quiesce_undo
                            .as_deref()
                            .is_some_and(pipeline_may_set_preamble_no)
                    {
                        may_set_preamble_no = true;
                    }
                    if pipeline_may_trigger_aof_rewrite(&extra.pipeline)
                        || extra
                            .quiesce_undo
                            .as_deref()
                            .is_some_and(pipeline_may_trigger_aof_rewrite)
                    {
                        may_trigger_aof_rewrite = true;
                    }
                    FaultAction::ValkeyAdmin {
                        target: target_ref,
                        settle_sensitive: extra.settle_sensitive,
                        bind_to_current_run_id: extra.bind_to_current_run_id,
                        pipeline: extra.pipeline.clone(),
                        undo_after_ms: extra.undo_after_ms,
                        quiesce_undo: extra.quiesce_undo.clone(),
                    }
                } else if !topo.initial_appendonly {
                    match rng_below(rng, 3) {
                        0 => FaultAction::ValkeyAdmin {
                            target: target_ref,
                            settle_sensitive: false,
                            bind_to_current_run_id: false,
                            pipeline: vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "rdbcompression".to_owned(),
                                "no".to_owned(),
                            ]],
                            undo_after_ms: Some(rng_range_u64(rng, 600, 1400)),
                            quiesce_undo: Some(vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "rdbcompression".to_owned(),
                                "yes".to_owned(),
                            ]]),
                        },
                        1 => FaultAction::ValkeyAdmin {
                            target: target_ref,
                            settle_sensitive: false,
                            bind_to_current_run_id: false,
                            pipeline: vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "save".to_owned(),
                                "1 1".to_owned(),
                            ]],
                            undo_after_ms: Some(rng_range_u64(rng, 700, 1500)),
                            quiesce_undo: Some(vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "save".to_owned(),
                                String::new(),
                            ]]),
                        },
                        _ => FaultAction::ValkeyAdmin {
                            target: target_ref,
                            settle_sensitive: false,
                            bind_to_current_run_id: false,
                            pipeline: vec![vec!["SAVE".to_owned()]],
                            undo_after_ms: None,
                            quiesce_undo: None,
                        },
                    }
                } else {
                    // Guard clean sweeps against upstream Valkey 9.2.0 U3 (`CONFIG SET appendonly no`
                    // combined with `BGREWRITEAOF` leaves stale/doomed `1.incr.aof` across restart).
                    let can_toggle_aof_off =
                        bg_op != "bgrewriteaof" || profile.allow_aof_off_rewrite_stale_incr_bug;
                    let force_u3 = profile.allow_aof_off_rewrite_stale_incr_bug
                        && bg_op == "bgrewriteaof"
                        && rng_pct(rng, 55);
                    let roll = rng_below(rng, 100);
                    let aof_off_threshold =
                        if topo.persistence_mode == PersistenceMode::DynamicToggle {
                            35
                        } else {
                            15
                        };
                    if force_u3 || (can_toggle_aof_off && roll < aof_off_threshold) {
                        may_toggle_fsync_non_always = true;
                        may_trigger_aof_rewrite = true;
                        let undo_after_ms = if rng_pct(rng, 55) {
                            Some(rng_range_u64(rng, 700, 1500))
                        } else {
                            None
                        };
                        FaultAction::ValkeyAdmin {
                            target: target_ref,
                            settle_sensitive: false,
                            bind_to_current_run_id: false,
                            pipeline: vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "appendonly".to_owned(),
                                "no".to_owned(),
                            ]],
                            undo_after_ms,
                            quiesce_undo: Some(vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "appendonly".to_owned(),
                                "yes".to_owned(),
                            ]]),
                        }
                    } else if roll < aof_off_threshold + 15 {
                        FaultAction::ValkeyAdmin {
                            target: target_ref,
                            settle_sensitive: false,
                            bind_to_current_run_id: false,
                            pipeline: vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "aof-disable-auto-gc".to_owned(),
                                "yes".to_owned(),
                            ]],
                            undo_after_ms: if rng_pct(rng, 50) {
                                Some(rng_range_u64(rng, 700, 1500))
                            } else {
                                None
                            },
                            quiesce_undo: Some(vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "aof-disable-auto-gc".to_owned(),
                                "no".to_owned(),
                            ]]),
                        }
                    } else if roll < aof_off_threshold + 30 {
                        let initial_preamble = topo
                            .valkey_config
                            .get("aof-use-rdb-preamble")
                            .and_then(|v| v.last())
                            .map(|s| s.as_str())
                            .unwrap_or("yes");
                        let next_preamble = if initial_preamble == "yes" {
                            "no"
                        } else {
                            "yes"
                        };
                        if next_preamble == "no" {
                            may_set_preamble_no = true;
                        }
                        FaultAction::ValkeyAdmin {
                            target: target_ref,
                            settle_sensitive: false,
                            bind_to_current_run_id: false,
                            pipeline: vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "aof-use-rdb-preamble".to_owned(),
                                next_preamble.to_owned(),
                            ]],
                            undo_after_ms: Some(rng_range_u64(rng, 700, 1500)),
                            quiesce_undo: Some(vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "aof-use-rdb-preamble".to_owned(),
                                initial_preamble.to_owned(),
                            ]]),
                        }
                    } else {
                        let base = topo.initial_appendfsync.as_str();
                        let can_set_always =
                            profile.allow_io_threads_fsync_always_bug || topo.io_threads == 1;
                        let next_mode = if base == "always" {
                            may_toggle_fsync_non_always = true;
                            if rng_pct(rng, 70) {
                                "everysec"
                            } else {
                                "no"
                            }
                        } else if can_set_always && rng_pct(rng, 65) {
                            "always"
                        } else {
                            may_toggle_fsync_non_always = true;
                            "no"
                        };
                        let undo_after_ms = if rng_pct(rng, 50) {
                            Some(rng_range_u64(rng, 700, 1500))
                        } else {
                            None
                        };
                        FaultAction::ValkeyAdmin {
                            target: target_ref,
                            settle_sensitive: false,
                            bind_to_current_run_id: false,
                            pipeline: vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "appendfsync".to_owned(),
                                next_mode.to_owned(),
                            ]],
                            undo_after_ms,
                            quiesce_undo: Some(vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "appendfsync".to_owned(),
                                base.to_owned(),
                            ]]),
                        }
                    }
                }
            }
            FaultClass::ClientChurn => {
                let churn_pool_id = if topo.acl_durability {
                    "pool_rw_r3"
                } else if topo.adversarial_load {
                    "pool_burst_fanin"
                } else {
                    WRITER_POOL_ID
                };
                let directive = match rng_below(rng, 3) {
                    0 => ClientDirectiveSpec::LoadBurst {
                        pool_id: Some(churn_pool_id.to_owned()),
                        duration_ms: rng_range_u64(rng, 400, 900),
                    },
                    1 => ClientDirectiveSpec::ForcePipeline {
                        pool_id: Some(churn_pool_id.to_owned()),
                        depth: rng_range_u64(rng, 3, 6) as u8,
                        count: rng_range_u64(rng, 4, 10) as u32,
                    },
                    _ => ClientDirectiveSpec::AbruptDisconnect {
                        pool_id: Some(churn_pool_id.to_owned()),
                        mechanism: DisconnectMechanism::CloseFin,
                        count: rng_range_u64(rng, 1, 3) as u32,
                    },
                };
                FaultAction::ClientDirective { directive }
            }
            FaultClass::PartitionSym => {
                let mode = if rng_pct(rng, 70) {
                    PartitionDropMode::Blackhole
                } else {
                    PartitionDropMode::RejectEconnreset
                };
                if is_cluster {
                    let node_port_filter = match rng_below(rng, 100) {
                        0..=39 => PortFilter::ClusterBusPort,
                        40..=69 => PortFilter::DataPort,
                        _ => PortFilter::All,
                    };
                    let mode_roll = rng_below(rng, 100);
                    let isolate_pct = if topo.node_count == 6 { 50 } else { 35 };
                    let (links, duration_ms) = if mode_roll < isolate_pct {
                        // Isolate one primary from all other cluster nodes long enough (> 1000ms
                        // cluster-node-timeout) to exercise PFAIL/FAIL and automatic failover.
                        let p_idx = rng_usize(rng, 3) as u32;
                        let p_id = node_id_for_index(p_idx);
                        let links: Vec<PartitionLinkRule> = (0..topo.node_count)
                            .filter(|&j| j != p_idx)
                            .map(|j| PartitionLinkRule {
                                src: PartitionEndpoint::Node {
                                    node_id: p_id.clone(),
                                },
                                dst: PartitionEndpoint::Node {
                                    node_id: node_id_for_index(j),
                                },
                                direction: LinkDirection::Symmetric,
                                mode,
                                port_filter: node_port_filter.clone(),
                            })
                            .collect();
                        // Exceed Valkey's 2000ms CLUSTER_WRITABLE_DELAY so Cluster sweeps also
                        // probe partitioned-reboot writability, split-brain, and failover reads.
                        let max_fit = timing
                            .fault_stop_ms
                            .saturating_sub(timing.fault_start_ms)
                            .saturating_sub(500)
                            .max(2200);
                        (links, rng_range_u64(rng, 2200, max_fit.min(3400)))
                    } else if mode_roll < isolate_pct + 35 {
                        // Partition a pair of primaries (preferring active SlotMigration endpoints).
                        let (a_id, b_id) = if let Some((_, ref src, ref dst)) = slot_migration_info
                        {
                            (src.clone(), dst.clone())
                        } else {
                            let a = rng_usize(rng, 3) as u32;
                            let b = (a + 1 + rng_usize(rng, 2) as u32) % 3;
                            (node_id_for_index(a), node_id_for_index(b))
                        };
                        (
                            vec![PartitionLinkRule {
                                src: PartitionEndpoint::Node { node_id: a_id },
                                dst: PartitionEndpoint::Node { node_id: b_id },
                                direction: LinkDirection::Symmetric,
                                mode,
                                port_filter: node_port_filter,
                            }],
                            rng_range_u64(rng, 600, 1500),
                        )
                    } else {
                        // Partition ClientHost <-> one cluster node (data port / all).
                        let n_idx = rng_usize(rng, topo.node_count as usize) as u32;
                        let client_pf = if rng_pct(rng, 70) {
                            PortFilter::DataPort
                        } else {
                            PortFilter::All
                        };
                        (
                            vec![PartitionLinkRule {
                                src: PartitionEndpoint::ClientHost,
                                dst: PartitionEndpoint::Node {
                                    node_id: node_id_for_index(n_idx),
                                },
                                direction: LinkDirection::Symmetric,
                                mode,
                                port_filter: client_pf,
                            }],
                            rng_range_u64(rng, 500, 1200),
                        )
                    };
                    FaultAction::NetworkPartition { links, duration_ms }
                } else {
                    let replica_idx = 1 + (rng_usize(rng, (topo.node_count - 1) as usize) as u32);
                    let replica_id = node_id_for_index(replica_idx);
                    // In chained replication (n1 -> n2 -> n3), partition n3 against its actual
                    // upstream peer n2 so every inter-node partition breaks a live replication link.
                    let upstream_id = if topo.chained_replication && replica_idx == 2 {
                        node_id_for_index(1)
                    } else {
                        NODE_ID.to_owned()
                    };
                    let repl_uses_tls = topo.tls_state_machine
                        || (topo.adversarial_load && topo.tls_port.is_some());
                    let repl_port = if repl_uses_tls {
                        topo.tls_port.unwrap_or(NODE_PORT)
                    } else {
                        NODE_PORT
                    };
                    let port_filter = if repl_uses_tls {
                        if rng_pct(rng, 70) {
                            PortFilter::ExactPort { port: repl_port }
                        } else {
                            PortFilter::All
                        }
                    } else if rng_pct(rng, 70) {
                        PortFilter::DataPort
                    } else {
                        PortFilter::All
                    };
                    let links = match rng_below(rng, 3) {
                        0 => vec![PartitionLinkRule {
                            src: PartitionEndpoint::Node {
                                node_id: upstream_id,
                            },
                            dst: PartitionEndpoint::Node {
                                node_id: replica_id,
                            },
                            direction: LinkDirection::Symmetric,
                            mode,
                            port_filter,
                        }],
                        1 => vec![
                            PartitionLinkRule {
                                src: PartitionEndpoint::Node {
                                    node_id: upstream_id,
                                },
                                dst: PartitionEndpoint::Node {
                                    node_id: replica_id.clone(),
                                },
                                direction: LinkDirection::Symmetric,
                                mode,
                                port_filter: port_filter.clone(),
                            },
                            PartitionLinkRule {
                                src: PartitionEndpoint::ClientHost,
                                dst: PartitionEndpoint::Node {
                                    node_id: replica_id,
                                },
                                direction: LinkDirection::Symmetric,
                                mode,
                                port_filter,
                            },
                        ],
                        _ => vec![PartitionLinkRule {
                            src: PartitionEndpoint::ClientHost,
                            dst: PartitionEndpoint::Node {
                                node_id: if rng_pct(rng, 50) {
                                    NODE_ID.to_owned()
                                } else {
                                    replica_id
                                },
                            },
                            direction: LinkDirection::Symmetric,
                            mode,
                            port_filter,
                        }],
                    };
                    FaultAction::NetworkPartition {
                        links,
                        duration_ms: rng_range_u64(rng, 450, 1200),
                    }
                }
            }
            FaultClass::PartitionAsym => {
                let mode = if rng_pct(rng, 70) {
                    PartitionDropMode::Blackhole
                } else {
                    PartitionDropMode::RejectEconnreset
                };
                if is_cluster {
                    let (src, dst, port_filter) = if rng_pct(rng, 75) {
                        let a = rng_usize(rng, topo.node_count as usize) as u32;
                        let mut b = rng_usize(rng, (topo.node_count - 1) as usize) as u32;
                        if b >= a {
                            b += 1;
                        }
                        let pf = match rng_below(rng, 100) {
                            0..=39 => PortFilter::ClusterBusPort,
                            40..=74 => PortFilter::DataPort,
                            _ => PortFilter::All,
                        };
                        (
                            PartitionEndpoint::Node {
                                node_id: node_id_for_index(a),
                            },
                            PartitionEndpoint::Node {
                                node_id: node_id_for_index(b),
                            },
                            pf,
                        )
                    } else {
                        let n_idx = rng_usize(rng, topo.node_count as usize) as u32;
                        let pf = if rng_pct(rng, 70) {
                            PortFilter::DataPort
                        } else {
                            PortFilter::All
                        };
                        (
                            PartitionEndpoint::ClientHost,
                            PartitionEndpoint::Node {
                                node_id: node_id_for_index(n_idx),
                            },
                            pf,
                        )
                    };
                    FaultAction::NetworkPartition {
                        links: vec![PartitionLinkRule {
                            src,
                            dst,
                            direction: LinkDirection::OutboundOnly,
                            mode,
                            port_filter,
                        }],
                        duration_ms: rng_range_u64(rng, 600, 1500),
                    }
                } else {
                    let replica_idx = 1 + (rng_usize(rng, (topo.node_count - 1) as usize) as u32);
                    let replica_id = node_id_for_index(replica_idx);
                    let upstream_id = if topo.chained_replication && replica_idx == 2 {
                        node_id_for_index(1)
                    } else {
                        NODE_ID.to_owned()
                    };
                    let repl_uses_tls = topo.tls_state_machine
                        || (topo.adversarial_load && topo.tls_port.is_some());
                    let repl_port = if repl_uses_tls {
                        topo.tls_port.unwrap_or(NODE_PORT)
                    } else {
                        NODE_PORT
                    };
                    let port_filter = if repl_uses_tls {
                        if rng_pct(rng, 70) {
                            PortFilter::ExactPort { port: repl_port }
                        } else {
                            PortFilter::All
                        }
                    } else if rng_pct(rng, 70) {
                        PortFilter::DataPort
                    } else {
                        PortFilter::All
                    };
                    let (src, dst) = match rng_below(rng, 3) {
                        0 => (
                            PartitionEndpoint::Node {
                                node_id: upstream_id,
                            },
                            PartitionEndpoint::Node {
                                node_id: replica_id,
                            },
                        ),
                        1 => (
                            PartitionEndpoint::Node {
                                node_id: replica_id,
                            },
                            PartitionEndpoint::Node {
                                node_id: upstream_id,
                            },
                        ),
                        _ => (
                            PartitionEndpoint::ClientHost,
                            PartitionEndpoint::Node {
                                node_id: replica_id,
                            },
                        ),
                    };
                    FaultAction::NetworkPartition {
                        links: vec![PartitionLinkRule {
                            src,
                            dst,
                            direction: LinkDirection::OutboundOnly,
                            mode,
                            port_filter,
                        }],
                        duration_ms: rng_range_u64(rng, 400, 1000),
                    }
                }
            }
            FaultClass::ForceFullresync => {
                // Preserve chained replication (n1 -> n2 -> n3) when forcing a fullresync on n3.
                let target_is_chained_r2 = topo.chained_replication
                    && matches!(&target_ref, FaultNodeRef::Node { node_id } if node_id == "n3");
                let upstream_ip = if target_is_chained_r2 {
                    node_ip_for_index(1)
                } else {
                    NODE_IP.to_owned()
                };
                let repl_port = if topo.tls_state_machine
                    || (topo.adversarial_load && topo.tls_port.is_some())
                {
                    topo.tls_port.unwrap_or(NODE_PORT)
                } else {
                    NODE_PORT
                };
                FaultAction::ValkeyAdmin {
                    target: target_ref,
                    settle_sensitive: false,
                    bind_to_current_run_id: false,
                    pipeline: vec![
                        vec!["REPLICAOF".to_owned(), "NO".to_owned(), "ONE".to_owned()],
                        vec!["REPLICAOF".to_owned(), upstream_ip, repl_port.to_string()],
                    ],
                    undo_after_ms: None,
                    quiesce_undo: None,
                }
            }
            FaultClass::RolePromotion => {
                if is_cluster {
                    FaultAction::ValkeyAdmin {
                        target: target_ref,
                        settle_sensitive: true,
                        bind_to_current_run_id: false,
                        pipeline: vec![vec!["CLUSTER".to_owned(), "FAILOVER".to_owned()]],
                        undo_after_ms: None,
                        quiesce_undo: None,
                    }
                } else {
                    let promote_idx = if topo.chained_replication {
                        // In P(n1) -> R1(n2) -> R2(n3), only n2 is a direct replica of n1;
                        // Valkey's `FAILOVER TO` rejects non-direct replicas.
                        1
                    } else {
                        1 + (rng_usize(rng, (topo.node_count - 1) as usize) as u32)
                    };
                    let promote_ip = node_ip_for_index(promote_idx);
                    let repl_port = if topo.tls_state_machine
                        || (topo.adversarial_load && topo.tls_port.is_some())
                    {
                        topo.tls_port.unwrap_or(NODE_PORT)
                    } else {
                        NODE_PORT
                    };
                    FaultAction::ValkeyAdmin {
                        target: target_ref,
                        settle_sensitive: true,
                        bind_to_current_run_id: false,
                        pipeline: vec![vec![
                            "FAILOVER".to_owned(),
                            "TO".to_owned(),
                            promote_ip,
                            repl_port.to_string(),
                            "TIMEOUT".to_owned(),
                            "600".to_owned(),
                        ]],
                        undo_after_ms: None,
                        quiesce_undo: None,
                    }
                }
            }
            FaultClass::SlotMigration => {
                let (_, dst, lo, hi) = slot_migration_choice
                    .expect("SlotMigration trigger must populate slot_migration_choice");
                FaultAction::ValkeyAdmin {
                    target: target_ref,
                    settle_sensitive: false,
                    bind_to_current_run_id: false,
                    pipeline: vec![vec![
                        "CLUSTER".to_owned(),
                        "MIGRATESLOTS".to_owned(),
                        "SLOTSRANGE".to_owned(),
                        lo.to_string(),
                        hi.to_string(),
                        "NODE".to_owned(),
                        format!("@cluster_id:{dst}"),
                    ]],
                    undo_after_ms: None,
                    quiesce_undo: None,
                }
            }
            FaultClass::SocketIoFault => {
                let mode = *rng_choose(
                    rng,
                    &[
                        SocketIoFaultMode::ShortWrite,
                        SocketIoFaultMode::Eagain,
                        SocketIoFaultMode::Econnreset,
                        SocketIoFaultMode::Epipe,
                    ],
                );
                let every_n = rng_range_u64(rng, 2, 6) as u32;
                let short_bytes = (mode == SocketIoFaultMode::ShortWrite)
                    .then(|| rng_range_u64(rng, 7, 128) as u32);
                let duration_ms = rng_range_u64(rng, 400, 1200);
                FaultAction::SocketIoFault {
                    target: target_ref,
                    mode,
                    every_n,
                    short_bytes,
                    duration_ms,
                }
            }
        };

        // Recompute exact cutoff based on the realized action's settle sensitivity.
        let eff_cutoff = if action.is_settle_sensitive() || fc == FaultClass::DiskErrno {
            settle_deadline.min(non_settle_deadline)
        } else {
            non_settle_deadline
        };
        let max_until = eff_cutoff.saturating_sub(delay_ms).max(fault_start);
        if max_until == fault_start {
            delay_ms = 0;
        }
        let max_until = eff_cutoff.saturating_sub(delay_ms).max(fault_start);

        let window = match &mut trigger {
            AtomTrigger::Time { at_ms } => {
                *at_ms = (*at_ms).clamp(fault_start, max_until);
                let after_ms = (*at_ms).saturating_sub(100).max(fault_start);
                let until_ms = (*at_ms).saturating_add(200).min(max_until);
                AtomWindow {
                    after_ms,
                    until_ms: until_ms.max(*at_ms),
                    delay_ms,
                }
            }
            _ => AtomWindow {
                after_ms: fault_start,
                until_ms: max_until,
                delay_ms,
            },
        };

        atoms.push(FaultAtom {
            id: atom_id,
            rng_seed,
            trigger,
            window,
            action,
        });
    }

    // M4: Schedule 1..=2 non-overlapping `CLIENT PAUSE <300..800> WRITE|ALL` director atoms
    // strictly inside the pre-quiesce fault window so quiesce is never paused.
    if topo.blocking_and_pause {
        let pause_cutoff = settle_deadline.min(non_settle_deadline);
        let pause_target = if is_multi {
            FaultNodeRef::CurrentRole {
                role: InitialRole::Primary,
            }
        } else {
            FaultNodeRef::Node {
                node_id: NODE_ID.to_owned(),
            }
        };
        let want_two = rng_pct(rng, 50);
        let modes: Vec<&str> = if want_two {
            if rng_pct(rng, 50) {
                vec!["WRITE", "ALL"]
            } else {
                vec!["ALL", "WRITE"]
            }
        } else if rng_pct(rng, 55) {
            vec!["WRITE"]
        } else {
            vec!["ALL"]
        };

        let mut earliest_next_ms = fault_start.saturating_add(150);
        for (p_idx, mode) in modes.into_iter().enumerate() {
            let pause_ms = rng_range_u64(rng, 300, 800);
            let max_at_ms = pause_cutoff.saturating_sub(pause_ms.saturating_add(200));
            if max_at_ms < earliest_next_ms {
                if p_idx > 0 {
                    break;
                }
                // Tight duration_ms_override fallback: clamp cleanly within [fault_start, safe_span_end].
                let clamped_pause = pause_ms.min(
                    safe_span_end
                        .saturating_sub(fault_start)
                        .saturating_sub(100)
                        .max(300),
                );
                let at_ms = fault_start.min(safe_span_end);
                let undo_after_ms = if rng_pct(rng, 55) {
                    Some(rng_range_u64(
                        rng,
                        150,
                        clamped_pause.saturating_sub(80).clamp(150, 500),
                    ))
                } else {
                    None
                };
                atoms.push(FaultAtom {
                    id: (atoms.len() + 1) as u32,
                    rng_seed: rng_nonzero_u64(rng),
                    trigger: AtomTrigger::Time { at_ms },
                    window: AtomWindow {
                        after_ms: fault_start,
                        until_ms: at_ms.saturating_add(150).min(safe_span_end).max(at_ms),
                        delay_ms: 0,
                    },
                    action: FaultAction::ValkeyAdmin {
                        target: pause_target.clone(),
                        settle_sensitive: false,
                        bind_to_current_run_id: false,
                        pipeline: vec![vec![
                            "CLIENT".to_owned(),
                            "PAUSE".to_owned(),
                            clamped_pause.to_string(),
                            mode.to_owned(),
                        ]],
                        undo_after_ms,
                        quiesce_undo: Some(vec![vec!["CLIENT".to_owned(), "UNPAUSE".to_owned()]]),
                    },
                });
                break;
            }
            let hi_ms = if want_two && p_idx == 0 {
                let mid = earliest_next_ms + (max_at_ms - earliest_next_ms) / 2;
                mid.max(earliest_next_ms)
            } else {
                max_at_ms
            };
            let at_ms = rng_range_u64(rng, earliest_next_ms, hi_ms);
            let after_ms = at_ms.saturating_sub(100).max(fault_start);
            let until_ms = at_ms.saturating_add(150).min(max_at_ms).max(at_ms);
            let undo_after_ms = if rng_pct(rng, 55) {
                Some(rng_range_u64(
                    rng,
                    150,
                    pause_ms.saturating_sub(80).clamp(150, 500),
                ))
            } else {
                None
            };
            atoms.push(FaultAtom {
                id: (atoms.len() + 1) as u32,
                rng_seed: rng_nonzero_u64(rng),
                trigger: AtomTrigger::Time { at_ms },
                window: AtomWindow {
                    after_ms,
                    until_ms,
                    delay_ms: 0,
                },
                action: FaultAction::ValkeyAdmin {
                    target: pause_target.clone(),
                    settle_sensitive: false,
                    bind_to_current_run_id: false,
                    pipeline: vec![vec![
                        "CLIENT".to_owned(),
                        "PAUSE".to_owned(),
                        pause_ms.to_string(),
                        mode.to_owned(),
                    ]],
                    undo_after_ms,
                    quiesce_undo: Some(vec![vec!["CLIENT".to_owned(), "UNPAUSE".to_owned()]]),
                },
            });
            earliest_next_ms = until_ms.saturating_add(pause_ms).saturating_add(200);
        }
    }

    // M8: Exercise hot TLS certificate rotation (`CONFIG SET tls-cert-file ... tls-key-file ...`)
    // and optional `tls-auth-clients` toggling mid-run strictly before quiesce.
    if topo.tls_state_machine && rng_pct(rng, 65) {
        let rot_cutoff = settle_deadline.min(non_settle_deadline);
        let at_ms = rng_range_u64(
            rng,
            fault_start.saturating_add(200).min(rot_cutoff),
            rot_cutoff
                .saturating_sub(200)
                .max(fault_start)
                .min(rot_cutoff),
        );
        let target = if is_multi {
            FaultNodeRef::CurrentRole {
                role: InitialRole::Primary,
            }
        } else {
            FaultNodeRef::Node {
                node_id: NODE_ID.to_owned(),
            }
        };
        let mut cmd = vec![
            "CONFIG".to_owned(),
            "SET".to_owned(),
            "tls-cert-file".to_owned(),
            "suites/certs/server2.crt".to_owned(),
            "tls-key-file".to_owned(),
            "suites/certs/server2.key".to_owned(),
        ];
        if rng_pct(rng, 40) {
            cmd.push("tls-auth-clients".to_owned());
            cmd.push(if rng_pct(rng, 50) { "yes" } else { "optional" }.to_owned());
        }
        atoms.push(FaultAtom {
            id: (atoms.len() + 1) as u32,
            rng_seed: rng_nonzero_u64(rng),
            trigger: AtomTrigger::Time { at_ms },
            window: AtomWindow {
                after_ms: at_ms.saturating_sub(100).max(fault_start),
                until_ms: at_ms.saturating_add(150).min(rot_cutoff).max(at_ms),
                delay_ms: 0,
            },
            action: FaultAction::ValkeyAdmin {
                target,
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![cmd],
                undo_after_ms: None,
                quiesce_undo: None,
            },
        });
    }

    let mut active_fault_classes: Vec<FaultClass> = chosen_set.into_iter().collect();
    active_fault_classes.sort();

    FaultPlan {
        bg_op,
        active_fault_classes,
        atoms,
        may_toggle_fsync_non_always,
        may_set_preamble_no,
        may_trigger_aof_rewrite,
    }
}

fn pipeline_may_set_fsync_non_always(pipeline: &[Vec<String>]) -> bool {
    for cmd in pipeline {
        if cmd.len() >= 4
            && cmd[0].eq_ignore_ascii_case("CONFIG")
            && cmd[1].eq_ignore_ascii_case("SET")
        {
            let mut i = 2;
            while i + 1 < cmd.len() {
                if (cmd[i].eq_ignore_ascii_case("appendfsync")
                    && !cmd[i + 1].eq_ignore_ascii_case("always"))
                    || (cmd[i].eq_ignore_ascii_case("appendonly")
                        && cmd[i + 1].eq_ignore_ascii_case("no"))
                {
                    return true;
                }
                i += 2;
            }
        }
    }
    false
}

fn pipeline_may_set_preamble_no(pipeline: &[Vec<String>]) -> bool {
    for cmd in pipeline {
        if cmd.len() >= 4
            && cmd[0].eq_ignore_ascii_case("CONFIG")
            && cmd[1].eq_ignore_ascii_case("SET")
        {
            let mut i = 2;
            while i + 1 < cmd.len() {
                if cmd[i].eq_ignore_ascii_case("aof-use-rdb-preamble")
                    && cmd[i + 1].eq_ignore_ascii_case("no")
                {
                    return true;
                }
                i += 2;
            }
        }
    }
    false
}

fn pipeline_may_trigger_aof_rewrite(pipeline: &[Vec<String>]) -> bool {
    for cmd in pipeline {
        if cmd
            .first()
            .is_some_and(|c| c.eq_ignore_ascii_case("BGREWRITEAOF"))
        {
            return true;
        }
        if cmd.len() >= 4
            && cmd[0].eq_ignore_ascii_case("CONFIG")
            && cmd[1].eq_ignore_ascii_case("SET")
        {
            let mut i = 2;
            while i + 1 < cmd.len() {
                if cmd[i].eq_ignore_ascii_case("appendonly") {
                    return true;
                }
                i += 2;
            }
        }
    }
    false
}

fn lit(val: &str) -> ArgExpr {
    ArgExpr::Lit {
        val: val.to_owned(),
    }
}

fn key_expr(ks: &str) -> ArgExpr {
    ArgExpr::Key {
        keyspace: ks.to_owned(),
        bind: None,
        same_slot_as: None,
        distinct_from: None,
    }
}

fn key_bind(ks: &str, bind: &str) -> ArgExpr {
    ArgExpr::Key {
        keyspace: ks.to_owned(),
        bind: Some(bind.to_owned()),
        same_slot_as: None,
        distinct_from: None,
    }
}

fn key_distinct(ks: &str, distinct_from: &str) -> ArgExpr {
    ArgExpr::Key {
        keyspace: ks.to_owned(),
        bind: None,
        same_slot_as: None,
        distinct_from: Some(distinct_from.to_owned()),
    }
}

fn key_same_slot(ks: &str, same_slot_as: &str) -> ArgExpr {
    ArgExpr::Key {
        keyspace: ks.to_owned(),
        bind: None,
        same_slot_as: Some(same_slot_as.to_owned()),
        distinct_from: None,
    }
}

fn key_distinct_same_slot(ks: &str, bind: &str) -> ArgExpr {
    ArgExpr::Key {
        keyspace: ks.to_owned(),
        bind: None,
        same_slot_as: Some(bind.to_owned()),
        distinct_from: Some(bind.to_owned()),
    }
}

fn val_expr(gen: &str) -> ArgExpr {
    ArgExpr::Val {
        gen: gen.to_owned(),
    }
}

fn single_tpl(
    id: &str,
    mutates_state_hint: bool,
    pipeline_eligible: bool,
    argv: Vec<ArgExpr>,
) -> CommandTemplate {
    CommandTemplate {
        id: id.to_owned(),
        mode: TemplateMode::Single,
        mutates_state_hint,
        pipeline_eligible,
        argv,
        watch_keys: Vec::new(),
        sub_commands: Vec::new(),
    }
}

fn dump_restore_tpl(
    id: &str,
    dump_argv: Vec<ArgExpr>,
    restore_argv: Vec<ArgExpr>,
) -> CommandTemplate {
    CommandTemplate {
        id: id.to_owned(),
        mode: TemplateMode::DumpRestore,
        mutates_state_hint: true,
        pipeline_eligible: false,
        argv: Vec::new(),
        watch_keys: Vec::new(),
        sub_commands: vec![dump_argv, restore_argv],
    }
}

fn build_workload_spec(
    opts: &GenOptions,
    topo: &TopoChoice,
    faults: &FaultPlan,
    timing: &TimingParams,
    is_smoke: bool,
    rng: &mut ChaCha8Rng,
) -> WorkloadSpec {
    // 1. Swarm-select active data types, always including String (dedicated hash-expiry
    //    profiles focus tightly on String + Hash for high field-TTL op density; dedicated
    //    scripting/functions profiles focus on String + Hash + List; dedicated blocking/pause
    //    profiles focus on String + List + ZSet + Stream; dedicated side-effects profiles focus
    //    on String + Hash + optional List/Set for high tracking/PubSub density; general
    //    encoding_churn profiles always include all four collection types).
    let is_dedicated_hash_expiry = topo.hash_field_expiry
        && !topo.activedefrag
        && !topo.scripting_functions
        && !topo.blocking_and_pause
        && !topo.extended_types
        && !topo.side_effects_completeness
        && !topo.acl_durability
        && !topo.dynamic_tx_lua
        && !topo.adversarial_load;
    let is_dedicated_scripting = topo.scripting_functions
        && !topo.hash_field_expiry
        && !topo.activedefrag
        && !topo.blocking_and_pause
        && !topo.extended_types
        && !topo.side_effects_completeness
        && !topo.acl_durability
        && !topo.dynamic_tx_lua
        && !topo.adversarial_load;
    let is_dedicated_blocking_and_pause = topo.blocking_and_pause
        && !topo.hash_field_expiry
        && !topo.scripting_functions
        && !topo.activedefrag
        && !topo.extended_types
        && !topo.side_effects_completeness
        && !topo.acl_durability
        && !topo.dynamic_tx_lua
        && !topo.adversarial_load;
    let is_dedicated_side_effects = topo.side_effects_completeness
        && !topo.hash_field_expiry
        && !topo.scripting_functions
        && !topo.activedefrag
        && !topo.blocking_and_pause
        && !topo.extended_types
        && !topo.acl_durability
        && !topo.dynamic_tx_lua
        && !topo.adversarial_load;
    let is_dedicated_acl = topo.acl_durability
        && !topo.hash_field_expiry
        && !topo.scripting_functions
        && !topo.activedefrag
        && !topo.blocking_and_pause
        && !topo.extended_types
        && !topo.side_effects_completeness
        && !topo.dynamic_tx_lua
        && !topo.adversarial_load;
    let mut active_types: Vec<KeyDataType> = vec![KeyDataType::String];
    if is_dedicated_hash_expiry {
        active_types.push(KeyDataType::Hash);
    } else if is_dedicated_scripting || is_dedicated_acl {
        active_types.extend([KeyDataType::Hash, KeyDataType::List]);
    } else if is_dedicated_blocking_and_pause {
        active_types.extend([KeyDataType::List, KeyDataType::ZSet, KeyDataType::Stream]);
    } else if is_dedicated_side_effects {
        active_types.push(KeyDataType::Hash);
        let mut extra_types = vec![KeyDataType::List, KeyDataType::Set];
        rng_shuffle(rng, &mut extra_types);
        let extra_cnt = rng_range_u64(rng, 0, 2) as usize;
        active_types.extend(extra_types.into_iter().take(extra_cnt));
    } else if topo.encoding_churn {
        active_types.extend([
            KeyDataType::List,
            KeyDataType::Hash,
            KeyDataType::Set,
            KeyDataType::ZSet,
        ]);
        let mut extra_types = vec![KeyDataType::IntCounter, KeyDataType::Stream];
        rng_shuffle(rng, &mut extra_types);
        let extra_cnt = rng_range_u64(rng, 0, 2) as usize;
        active_types.extend(extra_types.into_iter().take(extra_cnt));
        if (topo.blocking_and_pause
            || topo.extended_types
            || topo.dynamic_tx_lua
            || topo.adversarial_load)
            && !active_types.contains(&KeyDataType::Stream)
        {
            active_types.push(KeyDataType::Stream);
        }
        if (topo.dynamic_tx_lua || topo.adversarial_load)
            && !active_types.contains(&KeyDataType::IntCounter)
        {
            active_types.push(KeyDataType::IntCounter);
        }
    } else {
        let mut optional_types = vec![
            KeyDataType::IntCounter,
            KeyDataType::List,
            KeyDataType::Hash,
            KeyDataType::Set,
            KeyDataType::ZSet,
            KeyDataType::Stream,
        ];
        rng_shuffle(rng, &mut optional_types);
        let extra_type_count = if is_smoke {
            rng_range_u64(rng, 1, 3) as usize
        } else {
            rng_range_u64(rng, 1, 5) as usize
        };
        active_types.extend(optional_types.into_iter().take(extra_type_count));
        if topo.hash_field_expiry && !active_types.contains(&KeyDataType::Hash) {
            active_types.push(KeyDataType::Hash);
        }
        if topo.scripting_functions {
            if !active_types.contains(&KeyDataType::Hash) {
                active_types.push(KeyDataType::Hash);
            }
            if !active_types.contains(&KeyDataType::List) {
                active_types.push(KeyDataType::List);
            }
        }
        if topo.blocking_and_pause {
            for ty in [KeyDataType::List, KeyDataType::ZSet, KeyDataType::Stream] {
                if !active_types.contains(&ty) {
                    active_types.push(ty);
                }
            }
        }
        if topo.extended_types {
            for ty in [
                KeyDataType::List,
                KeyDataType::Hash,
                KeyDataType::Set,
                KeyDataType::ZSet,
                KeyDataType::Stream,
            ] {
                if !active_types.contains(&ty) {
                    active_types.push(ty);
                }
            }
        }
        if topo.side_effects_completeness && !active_types.contains(&KeyDataType::Hash) {
            active_types.push(KeyDataType::Hash);
        }
        if topo.acl_durability {
            if !active_types.contains(&KeyDataType::Hash) {
                active_types.push(KeyDataType::Hash);
            }
            if !active_types.contains(&KeyDataType::List) {
                active_types.push(KeyDataType::List);
            }
        }
        if topo.dynamic_tx_lua || topo.adversarial_load {
            for ty in [
                KeyDataType::IntCounter,
                KeyDataType::List,
                KeyDataType::Hash,
                KeyDataType::Set,
                KeyDataType::ZSet,
                KeyDataType::Stream,
            ] {
                if !active_types.contains(&ty) {
                    active_types.push(ty);
                }
            }
        }
    }

    let is_cluster = topo.topology_mode == TopologyMode::Cluster && topo.node_count >= 3;
    let default_slot_spec = if is_cluster {
        KeySlotSpec::HashTaggedSlots {
            slots: CLUSTER_ACTIVE_SLOTS.to_vec(),
        }
    } else {
        KeySlotSpec::Untagged
    };

    // 2. Build disjoint keyspaces (all count >= 2 for distinct_from validity, disjoint from preload `p:`).
    let mut keyspaces: Vec<KeyspaceSpec> = Vec::new();
    let has_type = |ty: KeyDataType| active_types.contains(&ty);
    let (coll_min, coll_max, coll_hot_lo, coll_hot_hi) = if topo.encoding_churn {
        (2u64, 4u64, 35u64, 60u64)
    } else {
        (4u64, 10u64, 15u64, 40u64)
    };

    keyspaces.push(KeyspaceSpec {
        id: "ks_str".to_owned(),
        data_type: KeyDataType::String,
        prefix: "s:".to_owned(),
        count: rng_range_u64(rng, 8, 20) as u32,
        hot_key_bias_pct: rng_range_u64(rng, 20, 45) as u8,
        slot_spec: default_slot_spec.clone(),
    });
    if has_type(KeyDataType::IntCounter) {
        keyspaces.push(KeyspaceSpec {
            id: "ks_cnt".to_owned(),
            data_type: KeyDataType::IntCounter,
            prefix: "c:".to_owned(),
            count: rng_range_u64(rng, 4, 12) as u32,
            hot_key_bias_pct: rng_range_u64(rng, 20, 45) as u8,
            slot_spec: default_slot_spec.clone(),
        });
    }
    if has_type(KeyDataType::List) {
        keyspaces.push(KeyspaceSpec {
            id: "ks_list".to_owned(),
            data_type: KeyDataType::List,
            prefix: "l:".to_owned(),
            count: rng_range_u64(rng, coll_min, coll_max) as u32,
            hot_key_bias_pct: rng_range_u64(rng, coll_hot_lo, coll_hot_hi) as u8,
            slot_spec: default_slot_spec.clone(),
        });
    }
    if has_type(KeyDataType::Hash) {
        keyspaces.push(KeyspaceSpec {
            id: "ks_hash".to_owned(),
            data_type: KeyDataType::Hash,
            prefix: "h:".to_owned(),
            count: rng_range_u64(rng, coll_min, coll_max) as u32,
            hot_key_bias_pct: rng_range_u64(rng, coll_hot_lo, coll_hot_hi) as u8,
            slot_spec: default_slot_spec.clone(),
        });
    }
    if has_type(KeyDataType::Set) {
        keyspaces.push(KeyspaceSpec {
            id: "ks_set".to_owned(),
            data_type: KeyDataType::Set,
            prefix: "set:".to_owned(),
            count: rng_range_u64(rng, coll_min, coll_max) as u32,
            hot_key_bias_pct: rng_range_u64(rng, coll_hot_lo, coll_hot_hi) as u8,
            slot_spec: default_slot_spec.clone(),
        });
    }
    if has_type(KeyDataType::ZSet) {
        keyspaces.push(KeyspaceSpec {
            id: "ks_zset".to_owned(),
            data_type: KeyDataType::ZSet,
            prefix: "z:".to_owned(),
            count: rng_range_u64(rng, coll_min, coll_max) as u32,
            hot_key_bias_pct: rng_range_u64(rng, coll_hot_lo, coll_hot_hi) as u8,
            slot_spec: default_slot_spec.clone(),
        });
    }
    let mut stream_key_count: u32 = 0;
    if has_type(KeyDataType::Stream) {
        let count = rng_range_u64(rng, 2, 6) as u32;
        stream_key_count = count;
        keyspaces.push(KeyspaceSpec {
            id: "ks_stream".to_owned(),
            data_type: KeyDataType::Stream,
            prefix: "st:".to_owned(),
            count,
            hot_key_bias_pct: rng_range_u64(rng, 15, 35) as u8,
            slot_spec: default_slot_spec.clone(),
        });
    }
    if topo.extended_types {
        keyspaces.push(KeyspaceSpec {
            id: "ks_bitmap".to_owned(),
            data_type: KeyDataType::String,
            prefix: "bm:".to_owned(),
            count: rng_range_u64(rng, 3, 6) as u32,
            hot_key_bias_pct: rng_range_u64(rng, 25, 45) as u8,
            slot_spec: default_slot_spec.clone(),
        });
        keyspaces.push(KeyspaceSpec {
            id: "ks_hll".to_owned(),
            data_type: KeyDataType::String,
            prefix: "hll:".to_owned(),
            count: rng_range_u64(rng, 3, 6) as u32,
            hot_key_bias_pct: rng_range_u64(rng, 25, 45) as u8,
            slot_spec: default_slot_spec.clone(),
        });
        keyspaces.push(KeyspaceSpec {
            id: "ks_geo".to_owned(),
            data_type: KeyDataType::ZSet,
            prefix: "geo:".to_owned(),
            count: rng_range_u64(rng, 2, 5) as u32,
            hot_key_bias_pct: rng_range_u64(rng, 30, 50) as u8,
            slot_spec: default_slot_spec.clone(),
        });
        keyspaces.push(KeyspaceSpec {
            id: "ks_restore".to_owned(),
            data_type: KeyDataType::Any,
            prefix: "rst:".to_owned(),
            count: rng_range_u64(rng, 4, 8) as u32,
            hot_key_bias_pct: rng_range_u64(rng, 25, 45) as u8,
            slot_spec: default_slot_spec.clone(),
        });
        keyspaces.push(KeyspaceSpec {
            id: "ks_num".to_owned(),
            data_type: KeyDataType::List,
            prefix: "num:".to_owned(),
            count: rng_range_u64(rng, 2, 4) as u32,
            hot_key_bias_pct: rng_range_u64(rng, 30, 50) as u8,
            slot_spec: default_slot_spec.clone(),
        });
    }
    if topo.adversarial_load {
        keyspaces.push(KeyspaceSpec {
            id: "ks_rehash".to_owned(),
            data_type: KeyDataType::String,
            prefix: "rh:".to_owned(),
            count: rng_range_u64(rng, 256, 384) as u32,
            hot_key_bias_pct: 15,
            slot_spec: default_slot_spec.clone(),
        });
        keyspaces.push(KeyspaceSpec {
            id: "ks_bin".to_owned(),
            data_type: KeyDataType::String,
            prefix: "bin:".to_owned(),
            count: 6,
            hot_key_bias_pct: 30,
            slot_spec: default_slot_spec.clone(),
        });
        keyspaces.push(KeyspaceSpec {
            id: "ks_huge".to_owned(),
            data_type: KeyDataType::String,
            prefix: "huge:".to_owned(),
            count: 4,
            hot_key_bias_pct: 50,
            slot_spec: default_slot_spec,
        });
    }

    // 3. Value generators (strictly deterministic integer / fixed-decimal / tagged ASCII).
    let mut value_generators: BTreeMap<String, ValueGenSpec> = BTreeMap::new();
    value_generators.insert(
        "v_small".to_owned(),
        ValueGenSpec::TaggedAscii {
            min_bytes: 16,
            max_bytes: 48,
        },
    );
    value_generators.insert(
        "v_medium".to_owned(),
        ValueGenSpec::TaggedAscii {
            min_bytes: 48,
            max_bytes: 192,
        },
    );
    value_generators.insert(
        "v_int".to_owned(),
        ValueGenSpec::IntRange { min: -25, max: 25 },
    );
    value_generators.insert(
        "v_score".to_owned(),
        ValueGenSpec::FixedDecimal {
            min_scaled: -5000,
            max_scaled: 5000,
            scale: 2,
        },
    );
    value_generators.insert(
        "v_zincr".to_owned(),
        ValueGenSpec::EnumSet {
            values: vec![
                "-2.5".to_owned(),
                "-1.25".to_owned(),
                "-0.5".to_owned(),
                "0.25".to_owned(),
                "0.5".to_owned(),
                "1.25".to_owned(),
                "2.5".to_owned(),
            ],
        },
    );
    value_generators.insert(
        "v_member".to_owned(),
        ValueGenSpec::EnumSet {
            values: (0..8).map(|i| format!("m{i}")).collect(),
        },
    );
    value_generators.insert(
        "v_list_elem".to_owned(),
        ValueGenSpec::EnumSet {
            values: (0..6).map(|i| format!("e{i}")).collect(),
        },
    );
    value_generators.insert(
        "v_stream_val".to_owned(),
        ValueGenSpec::TaggedAscii {
            min_bytes: 12,
            max_bytes: 32,
        },
    );
    if topo.tls_state_machine {
        value_generators.insert(
            "v_tls_large".to_owned(),
            ValueGenSpec::TaggedAscii {
                min_bytes: 6144,
                max_bytes: 16384,
            },
        );
    }
    if topo.adversarial_load {
        value_generators.insert(
            "v_bin".to_owned(),
            ValueGenSpec::Binary {
                min_bytes: 0,
                max_bytes: 64,
            },
        );
        value_generators.insert(
            "v_huge".to_owned(),
            ValueGenSpec::LargeBulk {
                min_bytes: 65_536,
                max_bytes: 131_072,
            },
        );
    }
    if topo.encoding_churn
        || topo.activedefrag
        || topo.hash_field_expiry
        || topo.scripting_functions
        || topo.extended_types
        || topo.side_effects_completeness
        || topo.acl_durability
    {
        // <= 12 bytes stays below hash/zset-max-listpack-value (16) so collections grow inside
        // listpack (and HASH_LISTPACK_EX) before crossing entry-count or big-value thresholds.
        value_generators.insert(
            "v_tiny".to_owned(),
            ValueGenSpec::TaggedAscii {
                min_bytes: 4,
                max_bytes: 12,
            },
        );
    }
    if topo.encoding_churn || topo.activedefrag || topo.extended_types {
        // 8 distinct integers spanning int16, int32, and int64 encodings to exercise intset
        // creation, intsetUpgradeAndAdd, and intset -> listpack/hashtable conversion (> 4 entries).
        value_generators.insert(
            "v_int_member".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "1".to_owned(),
                    "2".to_owned(),
                    "3".to_owned(),
                    "4".to_owned(),
                    "40000".to_owned(),
                    "-40000".to_owned(),
                    "5000000000".to_owned(),
                    "-5000000000".to_owned(),
                ],
            },
        );
        // Repetitive 64-byte strings exceed quicklist MIN_COMPRESS_BYTES (48) and compress cleanly
        // under LZF (list-compress-depth 1), unlike incompressible random ASCII.
        value_generators.insert(
            "v_compressible".to_owned(),
            ValueGenSpec::EnumSet {
                values: ['a', 'b', 'c', 'd']
                    .iter()
                    .enumerate()
                    .map(|(idx, &ch)| {
                        let mut s = std::iter::repeat_n(ch, 63).collect::<String>();
                        s.push(char::from(b'0' + idx as u8));
                        s
                    })
                    .collect(),
            },
        );
        // Medium/large allocations drive jemalloc fragmentation for activedefrag and memory
        // pressure for eviction / -OOM testing.
        value_generators.insert(
            "v_large".to_owned(),
            ValueGenSpec::TaggedAscii {
                min_bytes: 256,
                max_bytes: 1024,
            },
        );
    }
    if topo.hash_field_expiry {
        // M2: Deterministic relative & absolute hash-field-expiry generators anchored to Shadow's
        // wall-clock epoch (2000-01-01T00:00:00Z = 946684800s / 946684800000ms). Includes past
        // timestamps (immediate expiry -> reply 2 / HDEL), near-future (mid-run expiry + ClockJump
        // / ClockSkew interaction), and far-future (+120s, surviving into Stage-2 snapshot check).
        value_generators.insert(
            "v_hexpire_sec_short".to_owned(),
            ValueGenSpec::IntRange { min: 1, max: 5 },
        );
        value_generators.insert(
            "v_hexpire_sec_long".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["60".to_owned(), "120".to_owned(), "300".to_owned()],
            },
        );
        value_generators.insert(
            "v_hexpire_ms".to_owned(),
            ValueGenSpec::IntRange {
                min: 300,
                max: 3500,
            },
        );
        value_generators.insert(
            "v_hexpire_at_sec".to_owned(),
            ValueGenSpec::EnumSet {
                values: [
                    SHADOW_EPOCH_SEC - 100, // past: immediate expiry
                    SHADOW_EPOCH_SEC + 2,
                    SHADOW_EPOCH_SEC + 4,
                    SHADOW_EPOCH_SEC + 6,
                    SHADOW_EPOCH_SEC + 9,
                    SHADOW_EPOCH_SEC + 12,
                    SHADOW_EPOCH_SEC + 120, // far-future: survives to snapshot
                ]
                .into_iter()
                .map(|t| t.to_string())
                .collect(),
            },
        );
        value_generators.insert(
            "v_hexpire_at_ms".to_owned(),
            ValueGenSpec::EnumSet {
                values: [
                    SHADOW_EPOCH_MS - 100_000, // past: immediate expiry
                    SHADOW_EPOCH_MS + 2_500,
                    SHADOW_EPOCH_MS + 4_500,
                    SHADOW_EPOCH_MS + 7_000,
                    SHADOW_EPOCH_MS + 10_000,
                    SHADOW_EPOCH_MS + 13_000,
                    SHADOW_EPOCH_MS + 120_000, // far-future: survives to snapshot
                ]
                .into_iter()
                .map(|t| t.to_string())
                .collect(),
            },
        );
        value_generators.insert(
            "v_hexpire_cond".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "NX".to_owned(),
                    "XX".to_owned(),
                    "GT".to_owned(),
                    "LT".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_hsetex_cond".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["FNX".to_owned(), "FXX".to_owned()],
            },
        );
    }
    if topo.scripting_functions {
        // M3: Compact value sets so `eval_cas` exercises all 3 branches (missing, match,
        // mismatch), `eval_encode_loop` crosses both entry-count and value-size listpack
        // thresholds, and `SCRIPT FLUSH` / `FUNCTION FLUSH` exercise both SYNC and ASYNC.
        value_generators.insert(
            "v_cas_val".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "cas0".to_owned(),
                    "cas1".to_owned(),
                    "cas2".to_owned(),
                    "cas3".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_lua_prefix".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "p".to_owned(),
                    "v".to_owned(),
                    "longprefix_exceeds16_".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_flush_mode".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["SYNC".to_owned(), "ASYNC".to_owned()],
            },
        );
    }
    if topo.blocking_and_pause {
        // M4: Short deterministic blocking timeouts (300ms..1s) paired with `pool_blockers`
        // `op_timeout_ms: Some(4000)` and mid-block abrupt disconnects (`20..150ms`).
        value_generators.insert(
            "v_block_sec".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["0.3".to_owned(), "0.5".to_owned(), "1".to_owned()],
            },
        );
        value_generators.insert(
            "v_block_sec_short".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["0.3".to_owned(), "0.5".to_owned()],
            },
        );
        value_generators.insert(
            "v_block_ms".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["300".to_owned(), "500".to_owned()],
            },
        );
        value_generators.insert(
            "v_list_dir".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["LEFT".to_owned(), "RIGHT".to_owned()],
            },
        );
        value_generators.insert(
            "v_zset_where".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["MIN".to_owned(), "MAX".to_owned()],
            },
        );
        value_generators.insert(
            "v_block_count".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["1".to_owned(), "2".to_owned()],
            },
        );
        value_generators.insert(
            "v_xread_id".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["$".to_owned(), "0-0".to_owned()],
            },
        );
        value_generators.insert(
            "v_stream_consumer".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["c1".to_owned(), "c2".to_owned()],
            },
        );
    }
    if topo.extended_types {
        // M5: Bitmaps & Bitfields value generators.
        value_generators.insert(
            "v_bit_offset".to_owned(),
            ValueGenSpec::IntRange { min: 0, max: 511 },
        );
        value_generators.insert(
            "v_bit_val".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["0".to_owned(), "1".to_owned()],
            },
        );
        value_generators.insert(
            "v_bit_byte_start".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "0".to_owned(),
                    "1".to_owned(),
                    "2".to_owned(),
                    "-4".to_owned(),
                    "-1".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_bit_byte_end".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "3".to_owned(),
                    "8".to_owned(),
                    "32".to_owned(),
                    "-1".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_bit_bit_start".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "0".to_owned(),
                    "8".to_owned(),
                    "16".to_owned(),
                    "-32".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_bit_bit_end".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "31".to_owned(),
                    "63".to_owned(),
                    "127".to_owned(),
                    "-1".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_bitop_kind".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["AND".to_owned(), "OR".to_owned(), "XOR".to_owned()],
            },
        );
        value_generators.insert(
            "v_bf_type".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "u4".to_owned(),
                    "u8".to_owned(),
                    "i8".to_owned(),
                    "u16".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_bf_offset".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "#0".to_owned(),
                    "#1".to_owned(),
                    "#2".to_owned(),
                    "#3".to_owned(),
                    "0".to_owned(),
                    "4".to_owned(),
                    "8".to_owned(),
                    "16".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_bf_set_val".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "-15".to_owned(),
                    "-1".to_owned(),
                    "0".to_owned(),
                    "5".to_owned(),
                    "15".to_owned(),
                    "16".to_owned(),
                    "127".to_owned(),
                    "128".to_owned(),
                    "255".to_owned(),
                    "300".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_bf_incr_val".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "-20".to_owned(),
                    "-5".to_owned(),
                    "-1".to_owned(),
                    "1".to_owned(),
                    "5".to_owned(),
                    "16".to_owned(),
                    "130".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_bf_overflow_safe".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["WRAP".to_owned(), "SAT".to_owned()],
            },
        );

        // M5: Geo value generators (all combinations lie strictly within WGS84 Mercator bounds).
        value_generators.insert(
            "v_geo_sf_lon".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "-122.4194".to_owned(),
                    "-122.4000".to_owned(),
                    "-122.4100".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_geo_sf_lat".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "37.7749".to_owned(),
                    "37.7850".to_owned(),
                    "37.7800".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_geo_lon".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "-122.4194".to_owned(),
                    "-122.4000".to_owned(),
                    "139.6917".to_owned(),
                    "2.3522".to_owned(),
                    "-0.1276".to_owned(),
                    "0.0".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_geo_lat".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec![
                    "37.7749".to_owned(),
                    "37.7850".to_owned(),
                    "35.6895".to_owned(),
                    "48.8566".to_owned(),
                    "51.5072".to_owned(),
                    "0.0".to_owned(),
                ],
            },
        );
        value_generators.insert(
            "v_geo_unit".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["m".to_owned(), "km".to_owned()],
            },
        );
        value_generators.insert(
            "v_geo_order".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["ASC".to_owned(), "DESC".to_owned()],
            },
        );
        value_generators.insert(
            "v_geo_cond".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["NX".to_owned(), "XX".to_owned()],
            },
        );
        value_generators.insert(
            "v_geo_radius".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["5".to_owned(), "50".to_owned(), "5000".to_owned()],
            },
        );
        value_generators.insert(
            "v_geo_box".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["10".to_owned(), "100".to_owned(), "5000".to_owned()],
            },
        );
        value_generators.insert(
            "v_geo_count".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["2".to_owned(), "4".to_owned(), "8".to_owned()],
            },
        );

        // M5: HyperLogLog value generators.
        value_generators.insert(
            "v_hll_elem".to_owned(),
            ValueGenSpec::EnumSet {
                values: (0..32).map(|i| format!("e{i}")).collect(),
            },
        );

        // M5: DUMP/RESTORE & SORT/SORT_RO value generators.
        value_generators.insert(
            "v_restore_ttl".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["0".to_owned(), "5000".to_owned()],
            },
        );
        value_generators.insert(
            "v_sort_order".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["ASC".to_owned(), "DESC".to_owned()],
            },
        );
        value_generators.insert(
            "v_sort_offset".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["0".to_owned(), "1".to_owned()],
            },
        );
        value_generators.insert(
            "v_sort_count".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["3".to_owned(), "6".to_owned()],
            },
        );
    }
    if topo.side_effects_completeness {
        // M6: PubSub / Sharded PubSub channels and short TTLs for tracking invalidation
        // completeness across explicit mutations, key expiry, and hash-field expiry.
        value_generators.insert(
            "v_ps_channel".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["ch:0".to_owned(), "ch:1".to_owned(), "ch:2".to_owned()],
            },
        );
        value_generators.insert(
            "v_sps_channel".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["sch:0".to_owned(), "sch:1".to_owned()],
            },
        );
        value_generators.insert(
            "v_se_px_ms".to_owned(),
            ValueGenSpec::IntRange {
                min: 300,
                max: 1500,
            },
        );
        value_generators.insert(
            "v_se_sec".to_owned(),
            ValueGenSpec::IntRange { min: 1, max: 3 },
        );
    } else if topo.dynamic_tx_lua {
        value_generators.insert(
            "v_ps_channel".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["ch:0".to_owned(), "ch:1".to_owned(), "ch:2".to_owned()],
            },
        );
        value_generators.insert(
            "v_sps_channel".to_owned(),
            ValueGenSpec::EnumSet {
                values: vec!["sch:0".to_owned(), "sch:1".to_owned()],
            },
        );
    }

    // 4. Command templates (100% supported by both sim-client and dst-oracle kv_model).
    let mut templates: Vec<CommandTemplate> = Vec::new();
    let mut writer_weights: Vec<TemplateWeight> = Vec::new();
    let mut reader_weights: Vec<TemplateWeight> = Vec::new();

    let mut add_tpl = |tpl: CommandTemplate, w_writer: u32, w_reader: u32| {
        let id = tpl.id.clone();
        templates.push(tpl);
        if w_writer > 0 {
            writer_weights.push(TemplateWeight {
                template_id: id.clone(),
                weight: w_writer,
            });
        }
        if w_reader > 0 {
            reader_weights.push(TemplateWeight {
                template_id: id,
                weight: w_reader,
            });
        }
    };

    // String + TTL + multi-key + multi-DB + MultiExec (always present).
    add_tpl(
        single_tpl(
            "str_set",
            true,
            true,
            vec![lit("SET"), key_expr("ks_str"), val_expr("v_small")],
        ),
        24,
        0,
    );
    add_tpl(
        single_tpl(
            "str_set_px",
            true,
            true,
            vec![
                lit("SET"),
                key_expr("ks_str"),
                val_expr("v_medium"),
                lit("PX"),
                ArgExpr::Int {
                    min: 1500,
                    max: 5000,
                },
            ],
        ),
        14,
        0,
    );
    add_tpl(
        single_tpl(
            "str_set_nx",
            true,
            true,
            vec![
                lit("SET"),
                key_expr("ks_str"),
                val_expr("v_small"),
                lit("NX"),
            ],
        ),
        6,
        0,
    );
    add_tpl(
        single_tpl(
            "str_set_get",
            true,
            true,
            vec![
                lit("SET"),
                key_expr("ks_str"),
                val_expr("v_small"),
                lit("GET"),
            ],
        ),
        6,
        0,
    );
    let mset_argv = if is_cluster {
        vec![
            lit("MSET"),
            key_bind("ks_str", "m1"),
            val_expr("v_small"),
            ArgExpr::PairList {
                first: Box::new(key_same_slot("ks_str", "m1")),
                second: Box::new(val_expr("v_small")),
                min_pairs: 1,
                max_pairs: 2,
            },
        ]
    } else {
        vec![
            lit("MSET"),
            ArgExpr::PairList {
                first: Box::new(key_expr("ks_str")),
                second: Box::new(val_expr("v_small")),
                min_pairs: 2,
                max_pairs: 3,
            },
        ]
    };
    add_tpl(single_tpl("str_mset", true, true, mset_argv), 8, 0);
    add_tpl(
        single_tpl("str_get", false, true, vec![lit("GET"), key_expr("ks_str")]),
        12,
        28,
    );
    add_tpl(
        single_tpl(
            "str_mget",
            false,
            true,
            vec![
                lit("MGET"),
                ArgExpr::KeyList {
                    keyspace: "ks_str".to_owned(),
                    min_count: 2,
                    max_count: 4,
                    same_slot: is_cluster,
                },
            ],
        ),
        6,
        16,
    );
    add_tpl(
        single_tpl(
            "str_strlen",
            false,
            true,
            vec![lit("STRLEN"), key_expr("ks_str")],
        ),
        3,
        6,
    );
    add_tpl(
        single_tpl("str_del", true, true, vec![lit("DEL"), key_expr("ks_str")]),
        8,
        0,
    );
    add_tpl(
        single_tpl(
            "str_unlink",
            true,
            true,
            vec![lit("UNLINK"), key_expr("ks_str")],
        ),
        4,
        0,
    );
    if topo.activedefrag || topo.encoding_churn {
        add_tpl(
            single_tpl(
                "str_set_large",
                true,
                true,
                vec![lit("SET"), key_expr("ks_str"), val_expr("v_large")],
            ),
            6,
            0,
        );
    }
    add_tpl(
        single_tpl(
            "str_rename",
            true,
            true,
            vec![
                lit("RENAME"),
                key_bind("ks_str", "src"),
                if is_cluster {
                    key_distinct_same_slot("ks_str", "src")
                } else {
                    key_distinct("ks_str", "src")
                },
            ],
        ),
        4,
        0,
    );
    if is_cluster {
        add_tpl(
            single_tpl(
                "str_copy_same_slot",
                true,
                true,
                vec![
                    lit("COPY"),
                    key_bind("ks_str", "src"),
                    key_distinct_same_slot("ks_str", "src"),
                    lit("REPLACE"),
                ],
            ),
            4,
            0,
        );
    } else {
        add_tpl(
            single_tpl(
                "str_copy_other_db",
                true,
                true,
                vec![
                    lit("COPY"),
                    key_bind("ks_str", "src"),
                    key_distinct("ks_str", "src"),
                    lit("DB"),
                    ArgExpr::OtherDb,
                    lit("REPLACE"),
                ],
            ),
            4,
            0,
        );
    }
    add_tpl(
        single_tpl(
            "ttl_pexpire",
            true,
            true,
            vec![
                lit("PEXPIRE"),
                key_expr("ks_str"),
                ArgExpr::Int {
                    min: 1200,
                    max: 4500,
                },
            ],
        ),
        8,
        0,
    );
    add_tpl(
        single_tpl(
            "ttl_pttl",
            false,
            true,
            vec![lit("PTTL"), key_expr("ks_str")],
        ),
        5,
        14,
    );
    add_tpl(
        single_tpl(
            "ttl_persist",
            true,
            true,
            vec![lit("PERSIST"), key_expr("ks_str")],
        ),
        5,
        0,
    );
    add_tpl(
        single_tpl(
            "ttl_exists",
            false,
            true,
            vec![lit("EXISTS"), key_expr("ks_str")],
        ),
        3,
        8,
    );

    // MULTI/EXEC without WATCH and with WATCH.
    add_tpl(
        CommandTemplate {
            id: "tx_multi_set_get".to_owned(),
            mode: TemplateMode::MultiExec,
            mutates_state_hint: true,
            pipeline_eligible: false,
            argv: Vec::new(),
            watch_keys: Vec::new(),
            sub_commands: vec![
                vec![lit("SET"), key_bind("ks_str", "k1"), val_expr("v_small")],
                vec![
                    lit("SET"),
                    if is_cluster {
                        key_distinct_same_slot("ks_str", "k1")
                    } else {
                        key_distinct("ks_str", "k1")
                    },
                    val_expr("v_small"),
                ],
                vec![
                    lit("GET"),
                    if is_cluster {
                        key_same_slot("ks_str", "k1")
                    } else {
                        key_expr("ks_str")
                    },
                ],
            ],
        },
        8,
        0,
    );
    add_tpl(
        CommandTemplate {
            id: "tx_watch_multi_set".to_owned(),
            mode: TemplateMode::MultiExec,
            mutates_state_hint: true,
            pipeline_eligible: false,
            argv: Vec::new(),
            watch_keys: vec![key_bind("ks_str", "wk")],
            sub_commands: vec![
                vec![
                    lit("SET"),
                    if is_cluster {
                        key_distinct_same_slot("ks_str", "wk")
                    } else {
                        key_distinct("ks_str", "wk")
                    },
                    val_expr("v_small"),
                ],
                vec![
                    lit("PEXPIRE"),
                    if is_cluster {
                        key_same_slot("ks_str", "wk")
                    } else {
                        key_expr("ks_str")
                    },
                    ArgExpr::Int {
                        min: 1500,
                        max: 4500,
                    },
                ],
            ],
        },
        6,
        0,
    );

    // Emit WAITAOF strictly when persistence_mode == AofAlways, appendonly is yes, appendfsync
    // is always, and no admin atom can toggle appendfsync away from always (upstream Valkey
    // 9.2.0 src/aof.c:1212 updates fsynced_reploff_pending without fsyncing under everysec).
    let waitaof_safe = topo.persistence_mode == PersistenceMode::AofAlways
        && topo.initial_appendonly
        && topo.initial_appendfsync == "always"
        && !faults.may_toggle_fsync_non_always;
    if waitaof_safe {
        add_tpl(
            single_tpl(
                "waitaof_local",
                false,
                false,
                vec![lit("WAITAOF"), lit("1"), lit("0"), lit("500")],
            ),
            8,
            0,
        );
    }

    if has_type(KeyDataType::IntCounter) {
        add_tpl(
            single_tpl(
                "cnt_incr",
                true,
                true,
                vec![lit("INCR"), key_expr("ks_cnt")],
            ),
            10,
            0,
        );
        add_tpl(
            single_tpl(
                "cnt_incrby",
                true,
                true,
                vec![lit("INCRBY"), key_expr("ks_cnt"), val_expr("v_int")],
            ),
            8,
            0,
        );
        add_tpl(
            single_tpl(
                "cnt_decr",
                true,
                true,
                vec![lit("DECR"), key_expr("ks_cnt")],
            ),
            6,
            0,
        );
        add_tpl(
            single_tpl("cnt_get", false, true, vec![lit("GET"), key_expr("ks_cnt")]),
            6,
            12,
        );
    }

    if has_type(KeyDataType::List) {
        let list_prod_bonus = if topo.blocking_and_pause { 6 } else { 0 };
        add_tpl(
            single_tpl(
                "list_lpush",
                true,
                true,
                vec![lit("LPUSH"), key_expr("ks_list"), val_expr("v_list_elem")],
            ),
            10 + list_prod_bonus,
            0,
        );
        add_tpl(
            single_tpl(
                "list_rpush",
                true,
                true,
                vec![lit("RPUSH"), key_expr("ks_list"), val_expr("v_list_elem")],
            ),
            8 + list_prod_bonus,
            0,
        );
        add_tpl(
            single_tpl(
                "list_lpop",
                true,
                true,
                vec![lit("LPOP"), key_expr("ks_list")],
            ),
            7,
            0,
        );
        add_tpl(
            single_tpl(
                "list_ltrim",
                true,
                true,
                vec![lit("LTRIM"), key_expr("ks_list"), lit("0"), lit("15")],
            ),
            5,
            0,
        );
        add_tpl(
            single_tpl(
                "list_lmove",
                true,
                true,
                vec![
                    lit("LMOVE"),
                    key_bind("ks_list", "src"),
                    if is_cluster {
                        key_distinct_same_slot("ks_list", "src")
                    } else {
                        key_distinct("ks_list", "src")
                    },
                    lit("RIGHT"),
                    lit("LEFT"),
                ],
            ),
            4,
            0,
        );
        add_tpl(
            single_tpl(
                "list_lrange",
                false,
                true,
                vec![lit("LRANGE"), key_expr("ks_list"), lit("0"), lit("10")],
            ),
            5,
            12,
        );
        add_tpl(
            single_tpl(
                "list_llen",
                false,
                true,
                vec![lit("LLEN"), key_expr("ks_list")],
            ),
            3,
            8,
        );
        if topo.encoding_churn {
            add_tpl(
                single_tpl(
                    "list_rpush_compress",
                    true,
                    true,
                    vec![
                        lit("RPUSH"),
                        key_expr("ks_list"),
                        val_expr("v_compressible"),
                        val_expr("v_compressible"),
                    ],
                ),
                10,
                0,
            );
            add_tpl(
                single_tpl(
                    "list_rpop",
                    true,
                    true,
                    vec![lit("RPOP"), key_expr("ks_list")],
                ),
                7,
                0,
            );
            add_tpl(
                single_tpl(
                    "list_ltrim_shrink",
                    true,
                    true,
                    vec![lit("LTRIM"), key_expr("ks_list"), lit("0"), lit("1")],
                ),
                6,
                0,
            );
            add_tpl(
                single_tpl(
                    "list_unlink",
                    true,
                    true,
                    vec![lit("UNLINK"), key_expr("ks_list")],
                ),
                4,
                0,
            );
        }
    }

    if has_type(KeyDataType::Hash) {
        add_tpl(
            single_tpl(
                "hash_hset",
                true,
                true,
                vec![
                    lit("HSET"),
                    key_expr("ks_hash"),
                    ArgExpr::PairList {
                        first: Box::new(ArgExpr::Field {
                            prefix: "f".to_owned(),
                            count: 8,
                        }),
                        second: Box::new(val_expr("v_small")),
                        min_pairs: 1,
                        max_pairs: 3,
                    },
                ],
            ),
            10,
            0,
        );
        add_tpl(
            single_tpl(
                "hash_hdel",
                true,
                true,
                vec![
                    lit("HDEL"),
                    key_expr("ks_hash"),
                    ArgExpr::Field {
                        prefix: "f".to_owned(),
                        count: 8,
                    },
                ],
            ),
            6,
            0,
        );
        add_tpl(
            single_tpl(
                "hash_hincrby",
                true,
                true,
                vec![
                    lit("HINCRBY"),
                    key_expr("ks_hash"),
                    ArgExpr::Field {
                        prefix: "n".to_owned(),
                        count: 4,
                    },
                    val_expr("v_int"),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            single_tpl(
                "hash_hget",
                false,
                true,
                vec![
                    lit("HGET"),
                    key_expr("ks_hash"),
                    ArgExpr::Field {
                        prefix: "f".to_owned(),
                        count: 8,
                    },
                ],
            ),
            5,
            10,
        );
        add_tpl(
            single_tpl(
                "hash_hgetall",
                false,
                true,
                vec![lit("HGETALL"), key_expr("ks_hash")],
            ),
            4,
            10,
        );
        if topo.encoding_churn {
            add_tpl(
                single_tpl(
                    "hash_hset_tiny",
                    true,
                    true,
                    vec![
                        lit("HSET"),
                        key_expr("ks_hash"),
                        ArgExpr::PairList {
                            first: Box::new(ArgExpr::Field {
                                prefix: "f".to_owned(),
                                count: 8,
                            }),
                            second: Box::new(val_expr("v_tiny")),
                            min_pairs: 1,
                            max_pairs: 3,
                        },
                    ],
                ),
                12,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hdel_multi",
                    true,
                    true,
                    vec![
                        lit("HDEL"),
                        key_expr("ks_hash"),
                        ArgExpr::Field {
                            prefix: "f".to_owned(),
                            count: 8,
                        },
                        ArgExpr::Field {
                            prefix: "f".to_owned(),
                            count: 8,
                        },
                    ],
                ),
                8,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_unlink",
                    true,
                    true,
                    vec![lit("UNLINK"), key_expr("ks_hash")],
                ),
                5,
                0,
            );
        }
        if topo.hash_field_expiry {
            // M2: Full Valkey 9.x 12-command hash field expiration suite sharing the `f0..f7`
            // field namespace with `HSET`/`HDEL`/`HGET`/`HGETALL`.
            let w: u32 = if is_dedicated_hash_expiry { 2 } else { 1 };
            let hf = || ArgExpr::Field {
                prefix: "f".to_owned(),
                count: 8,
            };

            // 1. HEXPIRE (relative seconds, plain + NX/XX/GT/LT)
            add_tpl(
                single_tpl(
                    "hash_hexpire_1",
                    true,
                    true,
                    vec![
                        lit("HEXPIRE"),
                        key_expr("ks_hash"),
                        val_expr("v_hexpire_sec_short"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                    ],
                ),
                6 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hexpire_cond",
                    true,
                    true,
                    vec![
                        lit("HEXPIRE"),
                        key_expr("ks_hash"),
                        val_expr("v_hexpire_sec_long"),
                        val_expr("v_hexpire_cond"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                6 * w,
                0,
            );

            // 2. HPEXPIRE (relative ms, plain + NX/XX/GT/LT)
            add_tpl(
                single_tpl(
                    "hash_hpexpire_2",
                    true,
                    true,
                    vec![
                        lit("HPEXPIRE"),
                        key_expr("ks_hash"),
                        val_expr("v_hexpire_ms"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                7 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hpexpire_cond",
                    true,
                    true,
                    vec![
                        lit("HPEXPIRE"),
                        key_expr("ks_hash"),
                        val_expr("v_hexpire_ms"),
                        val_expr("v_hexpire_cond"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                    ],
                ),
                5 * w,
                0,
            );

            // 3. HEXPIREAT (absolute unix seconds: past / near-future / far-future + NX/XX/GT/LT)
            add_tpl(
                single_tpl(
                    "hash_hexpireat",
                    true,
                    true,
                    vec![
                        lit("HEXPIREAT"),
                        key_expr("ks_hash"),
                        val_expr("v_hexpire_at_sec"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                6 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hexpireat_cond",
                    true,
                    true,
                    vec![
                        lit("HEXPIREAT"),
                        key_expr("ks_hash"),
                        val_expr("v_hexpire_at_sec"),
                        val_expr("v_hexpire_cond"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                    ],
                ),
                4 * w,
                0,
            );

            // 4. HPEXPIREAT (absolute unix ms: past / near-future / far-future + NX/XX/GT/LT)
            add_tpl(
                single_tpl(
                    "hash_hpexpireat",
                    true,
                    true,
                    vec![
                        lit("HPEXPIREAT"),
                        key_expr("ks_hash"),
                        val_expr("v_hexpire_at_ms"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                6 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hpexpireat_cond",
                    true,
                    true,
                    vec![
                        lit("HPEXPIREAT"),
                        key_expr("ks_hash"),
                        val_expr("v_hexpire_at_ms"),
                        val_expr("v_hexpire_cond"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                    ],
                ),
                4 * w,
                0,
            );

            // 5. HPERSIST
            add_tpl(
                single_tpl(
                    "hash_hpersist",
                    true,
                    true,
                    vec![
                        lit("HPERSIST"),
                        key_expr("ks_hash"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                6 * w,
                0,
            );

            // 6-9. Read-only TTL / expiry-time inspection (primary + replica readers)
            add_tpl(
                single_tpl(
                    "hash_httl",
                    false,
                    true,
                    vec![
                        lit("HTTL"),
                        key_expr("ks_hash"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                4 * w,
                8 * w,
            );
            add_tpl(
                single_tpl(
                    "hash_hpttl",
                    false,
                    true,
                    vec![
                        lit("HPTTL"),
                        key_expr("ks_hash"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                4 * w,
                8 * w,
            );
            add_tpl(
                single_tpl(
                    "hash_hexpiretime",
                    false,
                    true,
                    vec![
                        lit("HEXPIRETIME"),
                        key_expr("ks_hash"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                4 * w,
                8 * w,
            );
            add_tpl(
                single_tpl(
                    "hash_hpexpiretime",
                    false,
                    true,
                    vec![
                        lit("HPEXPIRETIME"),
                        key_expr("ks_hash"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                4 * w,
                8 * w,
            );

            // 10. HSETEX (FNX/FXX + EX/PX/EXAT/PXAT/KEEPTTL, 1 & 2 fields, small & oversized vals)
            add_tpl(
                single_tpl(
                    "hash_hsetex_px",
                    true,
                    true,
                    vec![
                        lit("HSETEX"),
                        key_expr("ks_hash"),
                        lit("PX"),
                        val_expr("v_hexpire_ms"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        val_expr("v_tiny"),
                        hf(),
                        val_expr("v_tiny"),
                    ],
                ),
                10 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hsetex_ex_cond",
                    true,
                    true,
                    vec![
                        lit("HSETEX"),
                        key_expr("ks_hash"),
                        val_expr("v_hsetex_cond"),
                        lit("EX"),
                        val_expr("v_hexpire_sec_long"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                        val_expr("v_small"),
                    ],
                ),
                7 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hsetex_exat",
                    true,
                    true,
                    vec![
                        lit("HSETEX"),
                        key_expr("ks_hash"),
                        lit("EXAT"),
                        val_expr("v_hexpire_at_sec"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                        val_expr("v_tiny"),
                    ],
                ),
                6 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hsetex_pxat_cond",
                    true,
                    true,
                    vec![
                        lit("HSETEX"),
                        key_expr("ks_hash"),
                        val_expr("v_hsetex_cond"),
                        lit("PXAT"),
                        val_expr("v_hexpire_at_ms"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        val_expr("v_tiny"),
                        hf(),
                        val_expr("v_tiny"),
                    ],
                ),
                6 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hsetex_keepttl",
                    true,
                    true,
                    vec![
                        lit("HSETEX"),
                        key_expr("ks_hash"),
                        lit("KEEPTTL"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        val_expr("v_tiny"),
                        hf(),
                        val_expr("v_tiny"),
                    ],
                ),
                8 * w,
                0,
            );

            // 11. HGETEX (EX/PX/EXAT/PXAT/PERSIST + plain; WRITE-flagged in Valkey so primary-only)
            add_tpl(
                single_tpl(
                    "hash_hgetex_px",
                    true,
                    true,
                    vec![
                        lit("HGETEX"),
                        key_expr("ks_hash"),
                        lit("PX"),
                        val_expr("v_hexpire_ms"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                6 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hgetex_ex",
                    true,
                    true,
                    vec![
                        lit("HGETEX"),
                        key_expr("ks_hash"),
                        lit("EX"),
                        val_expr("v_hexpire_sec_long"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                    ],
                ),
                5 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hgetex_exat",
                    true,
                    true,
                    vec![
                        lit("HGETEX"),
                        key_expr("ks_hash"),
                        lit("EXAT"),
                        val_expr("v_hexpire_at_sec"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                    ],
                ),
                5 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hgetex_pxat",
                    true,
                    true,
                    vec![
                        lit("HGETEX"),
                        key_expr("ks_hash"),
                        lit("PXAT"),
                        val_expr("v_hexpire_at_ms"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                    ],
                ),
                5 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hgetex_persist",
                    true,
                    true,
                    vec![
                        lit("HGETEX"),
                        key_expr("ks_hash"),
                        lit("PERSIST"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                6 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hgetex_ro",
                    false,
                    true,
                    vec![
                        lit("HGETEX"),
                        key_expr("ks_hash"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                4 * w,
                0,
            );

            // 12. HGETDEL (1 & 2 fields)
            add_tpl(
                single_tpl(
                    "hash_hgetdel_1",
                    true,
                    true,
                    vec![
                        lit("HGETDEL"),
                        key_expr("ks_hash"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                    ],
                ),
                6 * w,
                0,
            );
            add_tpl(
                single_tpl(
                    "hash_hgetdel_2",
                    true,
                    true,
                    vec![
                        lit("HGETDEL"),
                        key_expr("ks_hash"),
                        lit("FIELDS"),
                        lit("2"),
                        hf(),
                        hf(),
                    ],
                ),
                5 * w,
                0,
            );
        }
    }

    if has_type(KeyDataType::Set) {
        add_tpl(
            single_tpl(
                "set_sadd",
                true,
                true,
                vec![lit("SADD"), key_expr("ks_set"), val_expr("v_member")],
            ),
            10,
            0,
        );
        add_tpl(
            single_tpl(
                "set_srem",
                true,
                true,
                vec![lit("SREM"), key_expr("ks_set"), val_expr("v_member")],
            ),
            7,
            0,
        );
        add_tpl(
            single_tpl(
                "set_smove",
                true,
                true,
                vec![
                    lit("SMOVE"),
                    key_bind("ks_set", "src"),
                    if is_cluster {
                        key_distinct_same_slot("ks_set", "src")
                    } else {
                        key_distinct("ks_set", "src")
                    },
                    val_expr("v_member"),
                ],
            ),
            4,
            0,
        );
        add_tpl(
            single_tpl(
                "set_smembers",
                false,
                true,
                vec![lit("SMEMBERS"), key_expr("ks_set")],
            ),
            5,
            12,
        );
        add_tpl(
            single_tpl(
                "set_scard",
                false,
                true,
                vec![lit("SCARD"), key_expr("ks_set")],
            ),
            3,
            8,
        );
        if topo.encoding_churn {
            add_tpl(
                single_tpl(
                    "set_sadd_int",
                    true,
                    true,
                    vec![lit("SADD"), key_expr("ks_set"), val_expr("v_int_member")],
                ),
                12,
                0,
            );
            add_tpl(
                single_tpl(
                    "set_sadd_bigval",
                    true,
                    true,
                    vec![lit("SADD"), key_expr("ks_set"), val_expr("v_small")],
                ),
                5,
                0,
            );
            add_tpl(
                single_tpl(
                    "set_srem_int",
                    true,
                    true,
                    vec![lit("SREM"), key_expr("ks_set"), val_expr("v_int_member")],
                ),
                6,
                0,
            );
            add_tpl(
                single_tpl(
                    "set_spop",
                    true,
                    true,
                    vec![lit("SPOP"), key_expr("ks_set")],
                ),
                6,
                0,
            );
            add_tpl(
                single_tpl(
                    "set_unlink",
                    true,
                    true,
                    vec![lit("UNLINK"), key_expr("ks_set")],
                ),
                5,
                0,
            );
        }
    }

    if has_type(KeyDataType::ZSet) {
        let zset_prod_bonus = if topo.blocking_and_pause { 8 } else { 0 };
        add_tpl(
            single_tpl(
                "zset_zadd",
                true,
                true,
                vec![
                    lit("ZADD"),
                    key_expr("ks_zset"),
                    ArgExpr::PairList {
                        first: Box::new(val_expr("v_score")),
                        second: Box::new(val_expr("v_member")),
                        min_pairs: 1,
                        max_pairs: 3,
                    },
                ],
            ),
            10 + zset_prod_bonus,
            0,
        );
        add_tpl(
            single_tpl(
                "zset_zincrby",
                true,
                true,
                vec![
                    lit("ZINCRBY"),
                    key_expr("ks_zset"),
                    val_expr("v_zincr"),
                    val_expr("v_member"),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            single_tpl(
                "zset_zrem",
                true,
                true,
                vec![lit("ZREM"), key_expr("ks_zset"), val_expr("v_member")],
            ),
            6,
            0,
        );
        add_tpl(
            single_tpl(
                "zset_zpopmin",
                true,
                true,
                vec![lit("ZPOPMIN"), key_expr("ks_zset")],
            ),
            4,
            0,
        );
        add_tpl(
            single_tpl(
                "zset_zrange",
                false,
                true,
                vec![
                    lit("ZRANGE"),
                    key_expr("ks_zset"),
                    lit("0"),
                    lit("10"),
                    lit("WITHSCORES"),
                ],
            ),
            5,
            12,
        );
        add_tpl(
            single_tpl(
                "zset_zscore",
                false,
                true,
                vec![lit("ZSCORE"), key_expr("ks_zset"), val_expr("v_member")],
            ),
            4,
            8,
        );
        if topo.encoding_churn {
            add_tpl(
                single_tpl(
                    "zset_zadd_multi",
                    true,
                    true,
                    vec![
                        lit("ZADD"),
                        key_expr("ks_zset"),
                        ArgExpr::PairList {
                            first: Box::new(val_expr("v_score")),
                            second: Box::new(val_expr("v_member")),
                            min_pairs: 2,
                            max_pairs: 4,
                        },
                    ],
                ),
                10,
                0,
            );
            add_tpl(
                single_tpl(
                    "zset_zadd_bigval",
                    true,
                    true,
                    vec![
                        lit("ZADD"),
                        key_expr("ks_zset"),
                        val_expr("v_score"),
                        val_expr("v_small"),
                    ],
                ),
                5,
                0,
            );
            add_tpl(
                single_tpl(
                    "zset_zpopmax",
                    true,
                    true,
                    vec![lit("ZPOPMAX"), key_expr("ks_zset")],
                ),
                6,
                0,
            );
            add_tpl(
                single_tpl(
                    "zset_zremrange",
                    true,
                    true,
                    vec![
                        lit("ZREMRANGEBYRANK"),
                        key_expr("ks_zset"),
                        lit("0"),
                        lit("2"),
                    ],
                ),
                5,
                0,
            );
            add_tpl(
                single_tpl(
                    "zset_unlink",
                    true,
                    true,
                    vec![lit("UNLINK"), key_expr("ks_zset")],
                ),
                5,
                0,
            );
        }
    }

    let preload_allowed =
        !topo.eviction_mode.starts_with("allkeys-") && topo.eviction_mode != "noeviction";
    if !is_cluster && (topo.encoding_churn || topo.side_effects_completeness) && !preload_allowed {
        // Low-weight FLUSHDB exercises `lazyfree-lazy-user-flush` and tracking flush invalidations
        // (`invalidate` nil) without clearing preload keys.
        let flush_weight = if topo.side_effects_completeness { 3 } else { 1 };
        add_tpl(
            single_tpl("db_flushdb", true, false, vec![lit("FLUSHDB")]),
            flush_weight,
            0,
        );
    }

    if has_type(KeyDataType::Stream) {
        let initial_preamble_no = topo
            .valkey_config
            .get("aof-use-rdb-preamble")
            .and_then(|v| v.last())
            .is_some_and(|s| s.eq_ignore_ascii_case("no"));
        let auto_rewrite_enabled = topo
            .valkey_config
            .get("auto-aof-rewrite-percentage")
            .and_then(|v| v.last())
            .is_some_and(|s| s != "0");
        // On replication topologies, any replica `FULLRESYNC` under `aof-use-rdb-preamble no`
        // (or `repl-diskless-load on-empty-db`) automatically invokes `rewriteAppendOnlyFileBackground()`
        // in `src/replication.c`, so treat multi-node runs with RESP AOF as rewrite-capable.
        let resp_aof_rewrite_possible = topo.initial_appendonly
            && (initial_preamble_no || faults.may_set_preamble_no)
            && (faults.bg_op == "bgrewriteaof"
                || faults.may_trigger_aof_rewrite
                || auto_rewrite_enabled
                || topo.node_count > 1);
        let avoid_stream_trim =
            !opts.profile.allow_resp_aof_stream_pel_loss_bug && resp_aof_rewrite_possible;

        let stream_prod_bonus = if topo.blocking_and_pause { 8 } else { 0 };
        if avoid_stream_trim {
            // Guard clean sweeps against upstream Valkey 9.2.0 Bug #4 (`src/aof.c:2324-2348`,
            // `src/t_stream.c:3381-3406`): RESP AOF rewrite emits `XCLAIM ... FORCE` for trimmed
            // PEL entries, which `xclaimCommand` silently drops because `streamEntryExists` runs
            // before `if (force && nack == NULL)`. Keep full Stream + XREADGROUP + XPENDING +
            // RESP AOF rewrite coverage by omitting MAXLEN trimming on those seeds.
            add_tpl(
                single_tpl(
                    "stream_xadd",
                    true,
                    true,
                    vec![
                        lit("XADD"),
                        key_expr("ks_stream"),
                        lit("*"),
                        lit("f"),
                        val_expr("v_stream_val"),
                    ],
                ),
                10 + stream_prod_bonus,
                0,
            );
        } else {
            // Exact `MAXLEN = 16` matches dst-oracle StreamModel::apply_trim identically.
            add_tpl(
                single_tpl(
                    "stream_xadd",
                    true,
                    true,
                    vec![
                        lit("XADD"),
                        key_expr("ks_stream"),
                        lit("MAXLEN"),
                        lit("="),
                        lit("16"),
                        lit("*"),
                        lit("f"),
                        val_expr("v_stream_val"),
                    ],
                ),
                10 + stream_prod_bonus,
                0,
            );
            add_tpl(
                single_tpl(
                    "stream_xtrim",
                    true,
                    true,
                    vec![
                        lit("XTRIM"),
                        key_expr("ks_stream"),
                        lit("MAXLEN"),
                        lit("="),
                        lit("8"),
                    ],
                ),
                4,
                0,
            );
        }
        add_tpl(
            single_tpl(
                "stream_xgroup_create",
                true,
                true,
                vec![
                    lit("XGROUP"),
                    lit("CREATE"),
                    key_expr("ks_stream"),
                    lit("g0"),
                    lit("0"),
                    lit("MKSTREAM"),
                ],
            ),
            4,
            0,
        );
        add_tpl(
            single_tpl(
                "stream_xreadgroup",
                true,
                true,
                vec![
                    lit("XREADGROUP"),
                    lit("GROUP"),
                    lit("g0"),
                    lit("c0"),
                    lit("COUNT"),
                    lit("2"),
                    lit("STREAMS"),
                    key_expr("ks_stream"),
                    lit(">"),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            single_tpl(
                "stream_xrange",
                false,
                true,
                vec![
                    lit("XRANGE"),
                    key_expr("ks_stream"),
                    lit("-"),
                    lit("+"),
                    lit("COUNT"),
                    lit("8"),
                ],
            ),
            5,
            10,
        );
        add_tpl(
            single_tpl(
                "stream_xlen",
                false,
                true,
                vec![lit("XLEN"), key_expr("ks_stream")],
            ),
            3,
            6,
        );
        add_tpl(
            single_tpl(
                "stream_xpending",
                false,
                true,
                vec![lit("XPENDING"), key_expr("ks_stream"), lit("g0")],
            ),
            3,
            6,
        );
    }

    if topo.scripting_functions {
        // M3: Deterministic Lua scripting (EVAL/EVALSHA/EVAL_RO/EVALSHA_RO/SCRIPT LOAD/FLUSH)
        // and Valkey Functions (FUNCTION LOAD [REPLACE]/DELETE/FLUSH, FCALL/FCALL_RO) suite.
        let is_multi_node =
            is_cluster || (topo.topology_mode == TopologyMode::Replication && topo.node_count >= 2);
        let hf = || ArgExpr::Field {
            prefix: "f".to_owned(),
            count: 8,
        };

        // 1. Persistent Valkey Function library (`dstlib`, loaded once in bootstrap).
        add_tpl(
            single_tpl(
                "fn_fcall_get_set",
                true,
                true,
                vec![
                    lit("FCALL"),
                    lit("dst_get_set"),
                    lit("1"),
                    key_expr("ks_str"),
                    val_expr("v_small"),
                ],
            ),
            14,
            0,
        );
        add_tpl(
            single_tpl(
                "fn_fcall_ro_get2",
                false,
                true,
                vec![
                    lit("FCALL_RO"),
                    lit("dst_ro_get2"),
                    lit("2"),
                    key_bind("ks_str", "k1"),
                    if is_cluster {
                        key_distinct_same_slot("ks_str", "k1")
                    } else {
                        key_distinct("ks_str", "k1")
                    },
                ],
            ),
            8,
            18,
        );
        add_tpl(
            single_tpl(
                "fn_fcall_multi_rmw",
                true,
                true,
                vec![
                    lit("FCALL"),
                    lit("dst_multi_rmw"),
                    lit("3"),
                    key_bind("ks_str", "k1"),
                    if is_cluster {
                        key_same_slot("ks_hash", "k1")
                    } else {
                        key_expr("ks_hash")
                    },
                    if is_cluster {
                        key_same_slot("ks_list", "k1")
                    } else {
                        key_expr("ks_list")
                    },
                    val_expr("v_small"),
                    hf(),
                    val_expr("v_tiny"),
                ],
            ),
            12,
            0,
        );
        add_tpl(
            single_tpl(
                "fn_fcall_partial_err_str",
                true,
                true,
                vec![
                    lit("FCALL"),
                    lit("dst_partial_err"),
                    lit("2"),
                    key_bind("ks_str", "k1"),
                    if is_cluster {
                        key_distinct_same_slot("ks_str", "k1")
                    } else {
                        key_distinct("ks_str", "k1")
                    },
                    val_expr("v_small"),
                ],
            ),
            8,
            0,
        );
        add_tpl(
            single_tpl(
                "fn_fcall_partial_err_wrongtype",
                true,
                true,
                vec![
                    lit("FCALL"),
                    lit("dst_partial_err"),
                    lit("2"),
                    key_bind("ks_str", "k1"),
                    if is_cluster {
                        key_same_slot("ks_hash", "k1")
                    } else {
                        key_expr("ks_hash")
                    },
                    val_expr("v_small"),
                ],
            ),
            6,
            0,
        );

        // 2. Mid-workload Valkey Function churn library (`dsttmp` v1/v2 + DELETE + optional FLUSH).
        add_tpl(
            single_tpl(
                "fn_load_dsttmp_v1",
                true,
                false,
                vec![
                    lit("FUNCTION"),
                    lit("LOAD"),
                    lit("REPLACE"),
                    lit(DSTTMP_V1_CODE),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            single_tpl(
                "fn_load_dsttmp_v2",
                true,
                false,
                vec![
                    lit("FUNCTION"),
                    lit("LOAD"),
                    lit("REPLACE"),
                    lit(DSTTMP_V2_CODE),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            single_tpl(
                "fn_load_dsttmp_v1_noreplace",
                true,
                false,
                vec![lit("FUNCTION"), lit("LOAD"), lit(DSTTMP_V1_CODE)],
            ),
            3,
            0,
        );
        add_tpl(
            single_tpl(
                "fn_delete_dsttmp",
                true,
                false,
                vec![lit("FUNCTION"), lit("DELETE"), lit("dsttmp")],
            ),
            4,
            0,
        );
        add_tpl(
            single_tpl(
                "fn_fcall_ro_tmp_read",
                false,
                true,
                vec![
                    lit("FCALL_RO"),
                    lit("dst_tmp_read"),
                    lit("1"),
                    key_expr("ks_str"),
                ],
            ),
            8,
            14,
        );

        // Dedicated standalone FUNCTION FLUSH churn seeds (~25%): pair FUNCTION FLUSH with a
        // mid-run dstlib reload while keeping the other ~75% standalone seeds (and 100% of
        // replication seeds) strictly testing single-shot bootstrap dstlib durability.
        if !is_multi_node && rng_pct(rng, 25) {
            add_tpl(
                single_tpl(
                    "fn_flush",
                    true,
                    false,
                    vec![lit("FUNCTION"), lit("FLUSH"), val_expr("v_flush_mode")],
                ),
                1,
                0,
            );
            add_tpl(
                single_tpl(
                    "fn_load_dstlib_replace",
                    true,
                    false,
                    vec![
                        lit("FUNCTION"),
                        lit("LOAD"),
                        lit("REPLACE"),
                        lit(DSTLIB_CODE),
                    ],
                ),
                4,
                0,
            );
        }

        // 3. Lua EVAL / EVALSHA / EVAL_RO / EVALSHA_RO + SCRIPT LOAD / SCRIPT FLUSH.
        add_tpl(
            single_tpl(
                "lua_eval_cas",
                true,
                true,
                vec![
                    lit("EVAL"),
                    lit(EVAL_CAS_SCRIPT),
                    lit("1"),
                    key_expr("ks_str"),
                    val_expr("v_cas_val"),
                    val_expr("v_cas_val"),
                ],
            ),
            10,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_evalsha_cas",
                true,
                true,
                vec![
                    lit("EVALSHA"),
                    lit(EVAL_CAS_SHA1),
                    lit("1"),
                    key_expr("ks_str"),
                    val_expr("v_cas_val"),
                    val_expr("v_cas_val"),
                ],
            ),
            10,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_eval_encode_loop",
                true,
                true,
                vec![
                    lit("EVAL"),
                    lit(EVAL_ENCODE_LOOP_SCRIPT),
                    lit("1"),
                    key_expr("ks_hash"),
                    ArgExpr::Int { min: 1, max: 8 },
                    val_expr("v_lua_prefix"),
                ],
            ),
            10,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_evalsha_encode_loop",
                true,
                true,
                vec![
                    lit("EVALSHA"),
                    lit(EVAL_ENCODE_LOOP_SHA1),
                    lit("1"),
                    key_expr("ks_hash"),
                    ArgExpr::Int { min: 1, max: 8 },
                    val_expr("v_lua_prefix"),
                ],
            ),
            10,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_eval_ro_read",
                false,
                true,
                vec![
                    lit("EVAL_RO"),
                    lit(EVAL_RO_READ_SCRIPT),
                    lit("2"),
                    key_bind("ks_str", "k1"),
                    if is_cluster {
                        key_same_slot("ks_hash", "k1")
                    } else {
                        key_expr("ks_hash")
                    },
                ],
            ),
            8,
            16,
        );
        add_tpl(
            single_tpl(
                "lua_evalsha_ro_read",
                false,
                true,
                vec![
                    lit("EVALSHA_RO"),
                    lit(EVAL_RO_READ_SHA1),
                    lit("2"),
                    key_bind("ks_str", "k1"),
                    if is_cluster {
                        key_same_slot("ks_hash", "k1")
                    } else {
                        key_expr("ks_hash")
                    },
                ],
            ),
            8,
            16,
        );
        add_tpl(
            single_tpl(
                "lua_eval_partial_err_str",
                true,
                true,
                vec![
                    lit("EVAL"),
                    lit(EVAL_PARTIAL_ERR_SCRIPT),
                    lit("2"),
                    key_bind("ks_str", "k1"),
                    if is_cluster {
                        key_distinct_same_slot("ks_str", "k1")
                    } else {
                        key_distinct("ks_str", "k1")
                    },
                    val_expr("v_small"),
                ],
            ),
            5,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_eval_partial_err_wrongtype",
                true,
                true,
                vec![
                    lit("EVAL"),
                    lit(EVAL_PARTIAL_ERR_SCRIPT),
                    lit("2"),
                    key_bind("ks_str", "k1"),
                    if is_cluster {
                        key_same_slot("ks_hash", "k1")
                    } else {
                        key_expr("ks_hash")
                    },
                    val_expr("v_small"),
                ],
            ),
            4,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_evalsha_partial_err_str",
                true,
                true,
                vec![
                    lit("EVALSHA"),
                    lit(EVAL_PARTIAL_ERR_SHA1),
                    lit("2"),
                    key_bind("ks_str", "k1"),
                    if is_cluster {
                        key_distinct_same_slot("ks_str", "k1")
                    } else {
                        key_distinct("ks_str", "k1")
                    },
                    val_expr("v_small"),
                ],
            ),
            5,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_evalsha_partial_err_wrongtype",
                true,
                true,
                vec![
                    lit("EVALSHA"),
                    lit(EVAL_PARTIAL_ERR_SHA1),
                    lit("2"),
                    key_bind("ks_str", "k1"),
                    if is_cluster {
                        key_same_slot("ks_hash", "k1")
                    } else {
                        key_expr("ks_hash")
                    },
                    val_expr("v_small"),
                ],
            ),
            4,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_script_load_cas",
                false,
                false,
                vec![lit("SCRIPT"), lit("LOAD"), lit(EVAL_CAS_SCRIPT)],
            ),
            2,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_script_load_encode",
                false,
                false,
                vec![lit("SCRIPT"), lit("LOAD"), lit(EVAL_ENCODE_LOOP_SCRIPT)],
            ),
            2,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_script_load_ro",
                false,
                false,
                vec![lit("SCRIPT"), lit("LOAD"), lit(EVAL_RO_READ_SCRIPT)],
            ),
            2,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_script_load_partial",
                false,
                false,
                vec![lit("SCRIPT"), lit("LOAD"), lit(EVAL_PARTIAL_ERR_SCRIPT)],
            ),
            2,
            0,
        );
        add_tpl(
            single_tpl(
                "lua_script_flush",
                false,
                false,
                vec![lit("SCRIPT"), lit("FLUSH"), val_expr("v_flush_mode")],
            ),
            2,
            0,
        );
    }

    let mut blocker_weights: Vec<TemplateWeight> = Vec::new();
    if topo.blocking_and_pause {
        // M4: Ensure consumer group `g1` is also created dynamically if writers switch DBs or
        // recreate streams after eviction/flush.
        add_tpl(
            single_tpl(
                "stream_xgroup_create_g1",
                true,
                true,
                vec![
                    lit("XGROUP"),
                    lit("CREATE"),
                    key_expr("ks_stream"),
                    lit("g1"),
                    lit("0"),
                    lit("MKSTREAM"),
                ],
            ),
            4,
            0,
        );

        let mut add_blocker_tpl = |tpl: CommandTemplate, weight: u32| {
            let id = tpl.id.clone();
            add_tpl(tpl, 0, 0);
            blocker_weights.push(TemplateWeight {
                template_id: id,
                weight,
            });
        };

        // 1. BLPOP (1-key & 2-key)
        add_blocker_tpl(
            single_tpl(
                "blk_blpop_1",
                true,
                false,
                vec![lit("BLPOP"), key_expr("ks_list"), val_expr("v_block_sec")],
            ),
            10,
        );
        add_blocker_tpl(
            single_tpl(
                "blk_blpop_2",
                true,
                false,
                vec![
                    lit("BLPOP"),
                    key_bind("ks_list", "k1"),
                    if is_cluster {
                        key_distinct_same_slot("ks_list", "k1")
                    } else {
                        key_distinct("ks_list", "k1")
                    },
                    val_expr("v_block_sec"),
                ],
            ),
            10,
        );

        // 2. BRPOP (1-key & 2-key)
        add_blocker_tpl(
            single_tpl(
                "blk_brpop_1",
                true,
                false,
                vec![lit("BRPOP"), key_expr("ks_list"), val_expr("v_block_sec")],
            ),
            10,
        );
        add_blocker_tpl(
            single_tpl(
                "blk_brpop_2",
                true,
                false,
                vec![
                    lit("BRPOP"),
                    key_bind("ks_list", "k1"),
                    if is_cluster {
                        key_distinct_same_slot("ks_list", "k1")
                    } else {
                        key_distinct("ks_list", "k1")
                    },
                    val_expr("v_block_sec"),
                ],
            ),
            10,
        );

        // 3. BLMOVE (LEFT|RIGHT -> LEFT|RIGHT)
        add_blocker_tpl(
            single_tpl(
                "blk_blmove",
                true,
                false,
                vec![
                    lit("BLMOVE"),
                    key_bind("ks_list", "src"),
                    if is_cluster {
                        key_distinct_same_slot("ks_list", "src")
                    } else {
                        key_distinct("ks_list", "src")
                    },
                    val_expr("v_list_dir"),
                    val_expr("v_list_dir"),
                    val_expr("v_block_sec_short"),
                ],
            ),
            12,
        );

        // 4. BZPOPMIN (1-key & 2-key)
        add_blocker_tpl(
            single_tpl(
                "blk_bzpopmin_1",
                true,
                false,
                vec![
                    lit("BZPOPMIN"),
                    key_expr("ks_zset"),
                    val_expr("v_block_sec"),
                ],
            ),
            10,
        );
        add_blocker_tpl(
            single_tpl(
                "blk_bzpopmin_2",
                true,
                false,
                vec![
                    lit("BZPOPMIN"),
                    key_bind("ks_zset", "k1"),
                    if is_cluster {
                        key_distinct_same_slot("ks_zset", "k1")
                    } else {
                        key_distinct("ks_zset", "k1")
                    },
                    val_expr("v_block_sec"),
                ],
            ),
            8,
        );

        // 5. BZPOPMAX (1-key & 2-key)
        add_blocker_tpl(
            single_tpl(
                "blk_bzpopmax_1",
                true,
                false,
                vec![
                    lit("BZPOPMAX"),
                    key_expr("ks_zset"),
                    val_expr("v_block_sec"),
                ],
            ),
            10,
        );
        add_blocker_tpl(
            single_tpl(
                "blk_bzpopmax_2",
                true,
                false,
                vec![
                    lit("BZPOPMAX"),
                    key_bind("ks_zset", "k1"),
                    if is_cluster {
                        key_distinct_same_slot("ks_zset", "k1")
                    } else {
                        key_distinct("ks_zset", "k1")
                    },
                    val_expr("v_block_sec"),
                ],
            ),
            8,
        );

        // 6. BZMPOP (1-key & 2-key, MIN|MAX, COUNT 1|2)
        add_blocker_tpl(
            single_tpl(
                "blk_bzmpop_1",
                true,
                false,
                vec![
                    lit("BZMPOP"),
                    lit("0.5"),
                    lit("1"),
                    key_expr("ks_zset"),
                    val_expr("v_zset_where"),
                    lit("COUNT"),
                    val_expr("v_block_count"),
                ],
            ),
            10,
        );
        add_blocker_tpl(
            single_tpl(
                "blk_bzmpop_2",
                true,
                false,
                vec![
                    lit("BZMPOP"),
                    lit("0.5"),
                    lit("2"),
                    key_bind("ks_zset", "k1"),
                    if is_cluster {
                        key_distinct_same_slot("ks_zset", "k1")
                    } else {
                        key_distinct("ks_zset", "k1")
                    },
                    val_expr("v_zset_where"),
                    lit("COUNT"),
                    val_expr("v_block_count"),
                ],
            ),
            8,
        );

        // 7. XREAD COUNT 1|2 BLOCK 300|500 STREAMS <k> $|0-0
        add_blocker_tpl(
            single_tpl(
                "blk_xread",
                false,
                false,
                vec![
                    lit("XREAD"),
                    lit("COUNT"),
                    val_expr("v_block_count"),
                    lit("BLOCK"),
                    val_expr("v_block_ms"),
                    lit("STREAMS"),
                    key_expr("ks_stream"),
                    val_expr("v_xread_id"),
                ],
            ),
            12,
        );

        // 8. XREADGROUP GROUP g1 c1|c2 COUNT 1|2 BLOCK 300|500 STREAMS <k> >
        add_blocker_tpl(
            single_tpl(
                "blk_xreadgroup",
                true,
                false,
                vec![
                    lit("XREADGROUP"),
                    lit("GROUP"),
                    lit("g1"),
                    val_expr("v_stream_consumer"),
                    lit("COUNT"),
                    val_expr("v_block_count"),
                    lit("BLOCK"),
                    val_expr("v_block_ms"),
                    lit("STREAMS"),
                    key_expr("ks_stream"),
                    lit(">"),
                ],
            ),
            14,
        );
    }

    // M5: Extended data types (Bitmaps/Bitfields, Geo, HyperLogLog), stateful DUMP/RESTORE
    // across all data types, and SORT/SORT_RO/COPY.
    if topo.extended_types {
        // --- Bitmaps & Bitfields ---
        add_tpl(
            single_tpl(
                "bm_setbit",
                true,
                true,
                vec![
                    lit("SETBIT"),
                    key_expr("ks_bitmap"),
                    val_expr("v_bit_offset"),
                    val_expr("v_bit_val"),
                ],
            ),
            14,
            0,
        );
        add_tpl(
            single_tpl(
                "bm_getbit",
                false,
                true,
                vec![
                    lit("GETBIT"),
                    key_expr("ks_bitmap"),
                    val_expr("v_bit_offset"),
                ],
            ),
            4,
            10,
        );
        add_tpl(
            single_tpl(
                "bm_bitcount_plain",
                false,
                true,
                vec![lit("BITCOUNT"), key_expr("ks_bitmap")],
            ),
            2,
            8,
        );
        add_tpl(
            single_tpl(
                "bm_bitcount_byte",
                false,
                true,
                vec![
                    lit("BITCOUNT"),
                    key_expr("ks_bitmap"),
                    val_expr("v_bit_byte_start"),
                    val_expr("v_bit_byte_end"),
                ],
            ),
            2,
            8,
        );
        add_tpl(
            single_tpl(
                "bm_bitcount_bit",
                false,
                true,
                vec![
                    lit("BITCOUNT"),
                    key_expr("ks_bitmap"),
                    val_expr("v_bit_bit_start"),
                    val_expr("v_bit_bit_end"),
                    lit("BIT"),
                ],
            ),
            2,
            8,
        );
        add_tpl(
            single_tpl(
                "bm_bitpos_plain",
                false,
                true,
                vec![lit("BITPOS"), key_expr("ks_bitmap"), val_expr("v_bit_val")],
            ),
            2,
            8,
        );
        add_tpl(
            single_tpl(
                "bm_bitpos_range",
                false,
                true,
                vec![
                    lit("BITPOS"),
                    key_expr("ks_bitmap"),
                    val_expr("v_bit_val"),
                    val_expr("v_bit_byte_start"),
                    val_expr("v_bit_byte_end"),
                ],
            ),
            2,
            8,
        );
        add_tpl(
            single_tpl(
                "bm_bitpos_bit",
                false,
                true,
                vec![
                    lit("BITPOS"),
                    key_expr("ks_bitmap"),
                    val_expr("v_bit_val"),
                    val_expr("v_bit_bit_start"),
                    val_expr("v_bit_bit_end"),
                    lit("BIT"),
                ],
            ),
            2,
            6,
        );
        add_tpl(
            single_tpl(
                "bm_bitop_bin",
                true,
                true,
                vec![
                    lit("BITOP"),
                    val_expr("v_bitop_kind"),
                    key_bind("ks_bitmap", "dst"),
                    if is_cluster {
                        key_distinct_same_slot("ks_bitmap", "dst")
                    } else {
                        key_distinct("ks_bitmap", "dst")
                    },
                    if is_cluster {
                        key_same_slot("ks_bitmap", "dst")
                    } else {
                        key_expr("ks_bitmap")
                    },
                ],
            ),
            10,
            0,
        );
        add_tpl(
            single_tpl(
                "bm_bitop_not",
                true,
                true,
                vec![
                    lit("BITOP"),
                    lit("NOT"),
                    key_bind("ks_bitmap", "dst"),
                    if is_cluster {
                        key_distinct_same_slot("ks_bitmap", "dst")
                    } else {
                        key_distinct("ks_bitmap", "dst")
                    },
                ],
            ),
            6,
            0,
        );
        add_tpl(
            single_tpl(
                "bm_bitfield_write",
                true,
                true,
                vec![
                    lit("BITFIELD"),
                    key_expr("ks_bitmap"),
                    lit("OVERFLOW"),
                    val_expr("v_bf_overflow_safe"),
                    lit("SET"),
                    val_expr("v_bf_type"),
                    val_expr("v_bf_offset"),
                    val_expr("v_bf_set_val"),
                    lit("INCRBY"),
                    val_expr("v_bf_type"),
                    val_expr("v_bf_offset"),
                    val_expr("v_bf_incr_val"),
                    lit("GET"),
                    val_expr("v_bf_type"),
                    val_expr("v_bf_offset"),
                ],
            ),
            8,
            0,
        );
        // Exercise `OVERFLOW FAIL` with a leading guaranteed-mutating `OVERFLOW WRAP INCRBY u4 0 1`
        // (`oldval != newval`, so `changes >= 1` always) to avoid upstream Valkey 9.2.0 Bug #16
        // (`src/bitops.c:1303,1416`: all-FAIL `BITFIELD` creates/extends key without propagating).
        add_tpl(
            single_tpl(
                "bm_bitfield_overflow_fail",
                true,
                true,
                vec![
                    lit("BITFIELD"),
                    key_expr("ks_bitmap"),
                    lit("OVERFLOW"),
                    lit("WRAP"),
                    lit("INCRBY"),
                    lit("u4"),
                    lit("0"),
                    lit("1"),
                    lit("OVERFLOW"),
                    lit("FAIL"),
                    lit("SET"),
                    val_expr("v_bf_type"),
                    val_expr("v_bf_offset"),
                    val_expr("v_bf_set_val"),
                    lit("INCRBY"),
                    val_expr("v_bf_type"),
                    val_expr("v_bf_offset"),
                    val_expr("v_bf_incr_val"),
                    lit("GET"),
                    val_expr("v_bf_type"),
                    val_expr("v_bf_offset"),
                ],
            ),
            4,
            0,
        );
        if opts.profile.allow_bitfield_overflow_fail_unpropagated_bug {
            add_tpl(
                single_tpl(
                    "bm_bitfield_overflow_fail_all",
                    true,
                    true,
                    vec![
                        lit("BITFIELD"),
                        key_expr("ks_bitmap"),
                        lit("OVERFLOW"),
                        lit("FAIL"),
                        lit("SET"),
                        val_expr("v_bf_type"),
                        val_expr("v_bf_offset"),
                        val_expr("v_bf_set_val"),
                        lit("INCRBY"),
                        val_expr("v_bf_type"),
                        val_expr("v_bf_offset"),
                        val_expr("v_bf_incr_val"),
                        lit("GET"),
                        val_expr("v_bf_type"),
                        val_expr("v_bf_offset"),
                    ],
                ),
                4,
                0,
            );
        }
        add_tpl(
            single_tpl(
                "bm_bitfield_ro",
                false,
                true,
                vec![
                    lit("BITFIELD_RO"),
                    key_expr("ks_bitmap"),
                    lit("GET"),
                    val_expr("v_bf_type"),
                    val_expr("v_bf_offset"),
                    lit("GET"),
                    val_expr("v_bf_type"),
                    val_expr("v_bf_offset"),
                ],
            ),
            3,
            10,
        );

        // --- Geo ---
        add_tpl(
            single_tpl(
                "geo_add_sf",
                true,
                true,
                vec![
                    lit("GEOADD"),
                    key_expr("ks_geo"),
                    val_expr("v_geo_sf_lon"),
                    val_expr("v_geo_sf_lat"),
                    val_expr("v_member"),
                    val_expr("v_geo_sf_lon"),
                    val_expr("v_geo_sf_lat"),
                    val_expr("v_member"),
                ],
            ),
            12,
            0,
        );
        add_tpl(
            single_tpl(
                "geo_add_global",
                true,
                true,
                vec![
                    lit("GEOADD"),
                    key_expr("ks_geo"),
                    val_expr("v_geo_lon"),
                    val_expr("v_geo_lat"),
                    val_expr("v_member"),
                ],
            ),
            8,
            0,
        );
        add_tpl(
            single_tpl(
                "geo_add_cond_ch",
                true,
                true,
                vec![
                    lit("GEOADD"),
                    key_expr("ks_geo"),
                    val_expr("v_geo_cond"),
                    lit("CH"),
                    val_expr("v_geo_lon"),
                    val_expr("v_geo_lat"),
                    val_expr("v_member"),
                ],
            ),
            8,
            0,
        );
        add_tpl(
            single_tpl(
                "geo_dist",
                false,
                true,
                vec![
                    lit("GEODIST"),
                    key_expr("ks_geo"),
                    val_expr("v_member"),
                    val_expr("v_member"),
                    val_expr("v_geo_unit"),
                ],
            ),
            3,
            10,
        );
        add_tpl(
            single_tpl(
                "geo_pos",
                false,
                true,
                vec![
                    lit("GEOPOS"),
                    key_expr("ks_geo"),
                    val_expr("v_member"),
                    val_expr("v_member"),
                ],
            ),
            3,
            10,
        );
        add_tpl(
            single_tpl(
                "geo_hash",
                false,
                true,
                vec![
                    lit("GEOHASH"),
                    key_expr("ks_geo"),
                    val_expr("v_member"),
                    val_expr("v_member"),
                ],
            ),
            3,
            10,
        );
        add_tpl(
            single_tpl(
                "geo_search_member_radius",
                false,
                true,
                vec![
                    lit("GEOSEARCH"),
                    key_expr("ks_geo"),
                    lit("FROMMEMBER"),
                    val_expr("v_member"),
                    lit("BYRADIUS"),
                    val_expr("v_geo_radius"),
                    val_expr("v_geo_unit"),
                    val_expr("v_geo_order"),
                    lit("COUNT"),
                    val_expr("v_geo_count"),
                    lit("WITHDIST"),
                    lit("WITHHASH"),
                ],
            ),
            3,
            10,
        );
        add_tpl(
            single_tpl(
                "geo_search_lonlat_box",
                false,
                true,
                vec![
                    lit("GEOSEARCH"),
                    key_expr("ks_geo"),
                    lit("FROMLONLAT"),
                    val_expr("v_geo_sf_lon"),
                    val_expr("v_geo_sf_lat"),
                    lit("BYBOX"),
                    val_expr("v_geo_box"),
                    val_expr("v_geo_box"),
                    val_expr("v_geo_unit"),
                    val_expr("v_geo_order"),
                    lit("COUNT"),
                    val_expr("v_geo_count"),
                    lit("WITHCOORD"),
                    lit("WITHDIST"),
                ],
            ),
            3,
            10,
        );
        add_tpl(
            single_tpl(
                "geo_searchstore_plain",
                true,
                true,
                vec![
                    lit("GEOSEARCHSTORE"),
                    key_bind("ks_geo", "dst"),
                    if is_cluster {
                        key_distinct_same_slot("ks_geo", "dst")
                    } else {
                        key_distinct("ks_geo", "dst")
                    },
                    lit("FROMLONLAT"),
                    val_expr("v_geo_sf_lon"),
                    val_expr("v_geo_sf_lat"),
                    lit("BYRADIUS"),
                    val_expr("v_geo_radius"),
                    lit("km"),
                    val_expr("v_geo_order"),
                    lit("COUNT"),
                    val_expr("v_geo_count"),
                ],
            ),
            8,
            0,
        );
        add_tpl(
            single_tpl(
                "geo_searchstore_dist",
                true,
                true,
                vec![
                    lit("GEOSEARCHSTORE"),
                    key_bind("ks_restore", "dst"),
                    if is_cluster {
                        key_same_slot("ks_geo", "dst")
                    } else {
                        key_expr("ks_geo")
                    },
                    lit("FROMMEMBER"),
                    val_expr("v_member"),
                    lit("BYBOX"),
                    val_expr("v_geo_box"),
                    val_expr("v_geo_box"),
                    lit("km"),
                    val_expr("v_geo_order"),
                    lit("COUNT"),
                    val_expr("v_geo_count"),
                    lit("STOREDIST"),
                ],
            ),
            8,
            0,
        );

        // --- HyperLogLog ---
        add_tpl(
            single_tpl(
                "hll_pfadd_enum",
                true,
                true,
                vec![
                    lit("PFADD"),
                    key_expr("ks_hll"),
                    val_expr("v_hll_elem"),
                    val_expr("v_hll_elem"),
                    val_expr("v_hll_elem"),
                ],
            ),
            14,
            0,
        );
        add_tpl(
            single_tpl(
                "hll_pfadd_tiny",
                true,
                true,
                vec![
                    lit("PFADD"),
                    key_expr("ks_hll"),
                    val_expr("v_tiny"),
                    val_expr("v_hll_elem"),
                ],
            ),
            10,
            0,
        );
        add_tpl(
            single_tpl(
                "hll_pfcount_single",
                false,
                true,
                vec![lit("PFCOUNT"), key_expr("ks_hll")],
            ),
            3,
            10,
        );
        add_tpl(
            single_tpl(
                "hll_pfcount_multi",
                false,
                true,
                vec![
                    lit("PFCOUNT"),
                    key_bind("ks_hll", "k1"),
                    if is_cluster {
                        key_distinct_same_slot("ks_hll", "k1")
                    } else {
                        key_distinct("ks_hll", "k1")
                    },
                ],
            ),
            3,
            10,
        );
        add_tpl(
            single_tpl(
                "hll_pfmerge",
                true,
                true,
                vec![
                    lit("PFMERGE"),
                    key_bind("ks_hll", "dst"),
                    if is_cluster {
                        key_distinct_same_slot("ks_hll", "dst")
                    } else {
                        key_distinct("ks_hll", "dst")
                    },
                    if is_cluster {
                        key_same_slot("ks_hll", "dst")
                    } else {
                        key_expr("ks_hll")
                    },
                ],
            ),
            10,
            0,
        );

        // Ensure `ks_hash` carries volatile hash field TTLs for DUMP/RESTORE and COPY even
        // when `hash_field_expiry` is not separately enabled.
        if !topo.hash_field_expiry {
            add_tpl(
                single_tpl(
                    "ext_hash_hsetex_px",
                    true,
                    true,
                    vec![
                        lit("HSETEX"),
                        key_expr("ks_hash"),
                        lit("PX"),
                        lit("120000"),
                        lit("FIELDS"),
                        lit("1"),
                        ArgExpr::Field {
                            prefix: "f:".to_owned(),
                            count: 8,
                        },
                        val_expr("v_tiny"),
                    ],
                ),
                8,
                0,
            );
            add_tpl(
                single_tpl(
                    "ext_hash_hpexpire",
                    true,
                    true,
                    vec![
                        lit("HPEXPIRE"),
                        key_expr("ks_hash"),
                        lit("5000"),
                        lit("FIELDS"),
                        lit("1"),
                        ArgExpr::Field {
                            prefix: "f:".to_owned(),
                            count: 8,
                        },
                    ],
                ),
                6,
                0,
            );
        }

        // --- Stateful DUMP / RESTORE across all 8 source keyspaces ---
        let restore_dst = |is_cluster: bool| -> ArgExpr {
            if is_cluster {
                key_same_slot("ks_restore", "src")
            } else {
                key_expr("ks_restore")
            }
        };
        let absttl_ms = (SHADOW_EPOCH_MS + 120_000).to_string(); // 946684920000

        add_tpl(
            dump_restore_tpl(
                "dr_str_replace",
                vec![lit("DUMP"), key_bind("ks_str", "src")],
                vec![
                    lit("RESTORE"),
                    restore_dst(is_cluster),
                    val_expr("v_restore_ttl"),
                    lit(DUMP_PAYLOAD_PLACEHOLDER),
                    lit("REPLACE"),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            dump_restore_tpl(
                "dr_str_noreplace",
                vec![lit("DUMP"), key_bind("ks_str", "src")],
                vec![
                    lit("RESTORE"),
                    restore_dst(is_cluster),
                    lit("0"),
                    lit(DUMP_PAYLOAD_PLACEHOLDER),
                ],
            ),
            5,
            0,
        );
        add_tpl(
            dump_restore_tpl(
                "dr_hash_absttl",
                vec![lit("DUMP"), key_bind("ks_hash", "src")],
                vec![
                    lit("RESTORE"),
                    restore_dst(is_cluster),
                    lit(&absttl_ms),
                    lit(DUMP_PAYLOAD_PLACEHOLDER),
                    lit("REPLACE"),
                    lit("ABSTTL"),
                ],
            ),
            8,
            0,
        );
        add_tpl(
            dump_restore_tpl(
                "dr_list_relttl",
                vec![lit("DUMP"), key_bind("ks_list", "src")],
                vec![
                    lit("RESTORE"),
                    restore_dst(is_cluster),
                    lit("5000"),
                    lit(DUMP_PAYLOAD_PLACEHOLDER),
                    lit("REPLACE"),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            dump_restore_tpl(
                "dr_set_replace",
                vec![lit("DUMP"), key_bind("ks_set", "src")],
                vec![
                    lit("RESTORE"),
                    restore_dst(is_cluster),
                    lit("0"),
                    lit(DUMP_PAYLOAD_PLACEHOLDER),
                    lit("REPLACE"),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            dump_restore_tpl(
                "dr_zset_absttl",
                vec![lit("DUMP"), key_bind("ks_zset", "src")],
                vec![
                    lit("RESTORE"),
                    restore_dst(is_cluster),
                    lit(&absttl_ms),
                    lit(DUMP_PAYLOAD_PLACEHOLDER),
                    lit("REPLACE"),
                    lit("ABSTTL"),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            dump_restore_tpl(
                "dr_stream_replace",
                vec![lit("DUMP"), key_bind("ks_stream", "src")],
                vec![
                    lit("RESTORE"),
                    restore_dst(is_cluster),
                    lit("0"),
                    lit(DUMP_PAYLOAD_PLACEHOLDER),
                    lit("REPLACE"),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            dump_restore_tpl(
                "dr_hll_replace",
                vec![lit("DUMP"), key_bind("ks_hll", "src")],
                vec![
                    lit("RESTORE"),
                    restore_dst(is_cluster),
                    val_expr("v_restore_ttl"),
                    lit(DUMP_PAYLOAD_PLACEHOLDER),
                    lit("REPLACE"),
                ],
            ),
            8,
            0,
        );
        add_tpl(
            dump_restore_tpl(
                "dr_geo_replace",
                vec![lit("DUMP"), key_bind("ks_geo", "src")],
                vec![
                    lit("RESTORE"),
                    restore_dst(is_cluster),
                    lit("0"),
                    lit(DUMP_PAYLOAD_PLACEHOLDER),
                    lit("REPLACE"),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            single_tpl(
                "dr_restore_type",
                false,
                true,
                vec![lit("TYPE"), key_expr("ks_restore")],
            ),
            2,
            8,
        );
        add_tpl(
            single_tpl(
                "dr_restore_pttl",
                false,
                true,
                vec![lit("PTTL"), key_expr("ks_restore")],
            ),
            2,
            6,
        );

        // --- SORT, SORT_RO, COPY ---
        add_tpl(
            single_tpl(
                "num_list_rpush",
                true,
                true,
                vec![
                    lit("RPUSH"),
                    key_expr("ks_num"),
                    val_expr("v_int_member"),
                    val_expr("v_int_member"),
                ],
            ),
            10,
            0,
        );
        add_tpl(
            single_tpl(
                "num_list_ltrim",
                true,
                true,
                vec![lit("LTRIM"), key_expr("ks_num"), lit("0"), lit("15")],
            ),
            4,
            0,
        );
        add_tpl(
            single_tpl(
                "sort_num",
                false,
                true,
                vec![
                    lit("SORT"),
                    key_expr("ks_num"),
                    val_expr("v_sort_order"),
                    lit("LIMIT"),
                    val_expr("v_sort_offset"),
                    val_expr("v_sort_count"),
                ],
            ),
            4,
            0,
        );
        add_tpl(
            single_tpl(
                "sort_ro_num",
                false,
                true,
                vec![
                    lit("SORT_RO"),
                    key_expr("ks_num"),
                    val_expr("v_sort_order"),
                    lit("LIMIT"),
                    val_expr("v_sort_offset"),
                    val_expr("v_sort_count"),
                ],
            ),
            3,
            10,
        );
        add_tpl(
            single_tpl(
                "sort_num_store",
                true,
                true,
                vec![
                    lit("SORT"),
                    key_bind("ks_num", "src"),
                    val_expr("v_sort_order"),
                    lit("LIMIT"),
                    val_expr("v_sort_offset"),
                    val_expr("v_sort_count"),
                    lit("STORE"),
                    restore_dst(is_cluster),
                ],
            ),
            8,
            0,
        );
        add_tpl(
            single_tpl(
                "sort_list_alpha_store",
                true,
                true,
                vec![
                    lit("SORT"),
                    key_bind("ks_list", "src"),
                    lit("ALPHA"),
                    val_expr("v_sort_order"),
                    lit("LIMIT"),
                    val_expr("v_sort_offset"),
                    val_expr("v_sort_count"),
                    lit("STORE"),
                    restore_dst(is_cluster),
                ],
            ),
            8,
            0,
        );
        add_tpl(
            single_tpl(
                "sort_ro_list_alpha",
                false,
                true,
                vec![
                    lit("SORT_RO"),
                    key_expr("ks_list"),
                    lit("ALPHA"),
                    val_expr("v_sort_order"),
                    lit("LIMIT"),
                    val_expr("v_sort_offset"),
                    val_expr("v_sort_count"),
                ],
            ),
            3,
            8,
        );
        add_tpl(
            single_tpl(
                "sort_ro_set_alpha",
                false,
                true,
                vec![
                    lit("SORT_RO"),
                    key_expr("ks_set"),
                    lit("ALPHA"),
                    val_expr("v_sort_order"),
                    lit("LIMIT"),
                    val_expr("v_sort_offset"),
                    val_expr("v_sort_count"),
                ],
            ),
            3,
            10,
        );
        add_tpl(
            single_tpl(
                "sort_ro_zset_alpha",
                false,
                true,
                vec![
                    lit("SORT_RO"),
                    key_expr("ks_zset"),
                    lit("ALPHA"),
                    val_expr("v_sort_order"),
                    lit("LIMIT"),
                    val_expr("v_sort_offset"),
                    val_expr("v_sort_count"),
                ],
            ),
            3,
            10,
        );
        add_tpl(
            single_tpl(
                "copy_hash_replace",
                true,
                true,
                vec![
                    lit("COPY"),
                    key_bind("ks_hash", "src"),
                    restore_dst(is_cluster),
                    lit("REPLACE"),
                ],
            ),
            6,
            0,
        );
        add_tpl(
            single_tpl(
                "copy_same_db_noreplace",
                true,
                true,
                vec![
                    lit("COPY"),
                    key_bind("ks_bitmap", "src"),
                    restore_dst(is_cluster),
                ],
            ),
            5,
            0,
        );
        if !is_cluster {
            add_tpl(
                single_tpl(
                    "copy_other_db_replace",
                    true,
                    true,
                    vec![
                        lit("COPY"),
                        key_bind("ks_zset", "src"),
                        key_expr("ks_restore"),
                        lit("DB"),
                        ArgExpr::OtherDb,
                        lit("REPLACE"),
                    ],
                ),
                6,
                0,
            );
        }
    }

    // Series 2: optional WAIT / WAITAOF replication quorum templates on primary writer pools.
    if opts.profile.enable_wait_commands {
        add_tpl(
            single_tpl(
                "wait_1",
                false,
                false,
                vec![lit("WAIT"), lit("1"), lit("250")],
            ),
            10,
            0,
        );
        if topo.node_count >= 3 {
            add_tpl(
                single_tpl(
                    "wait_2",
                    false,
                    false,
                    vec![lit("WAIT"), lit("2"), lit("250")],
                ),
                6,
                0,
            );
        }
        // Guard WAITAOF replica durability queries behind `appendonly yes` + `appendfsync always`
        // (matching `waitaof_local` above for upstream Valkey 9.2.0 `src/aof.c:1212`).
        let repl_waitaof_safe = topo.initial_appendonly
            && topo.initial_appendfsync == "always"
            && !faults.may_toggle_fsync_non_always;
        if repl_waitaof_safe {
            add_tpl(
                single_tpl(
                    "waitaof_both_1",
                    false,
                    false,
                    vec![lit("WAITAOF"), lit("1"), lit("1"), lit("250")],
                ),
                12,
                0,
            );
            if topo.node_count >= 3 {
                add_tpl(
                    single_tpl(
                        "waitaof_both_2",
                        false,
                        false,
                        vec![lit("WAITAOF"), lit("1"), lit("2"), lit("250")],
                    ),
                    8,
                    0,
                );
            }
        }
    }

    if topo.side_effects_completeness {
        // M6: Monotonic PubSub / Sharded PubSub traffic (`ArgExpr::Seq`) plus high-density
        // short-TTL key expiry and hash-field expiry mutations exercising `TrackingCompleteness`
        // and `PubSubCompleteness` across primary and replicas.
        add_tpl(
            single_tpl(
                "ps_publish",
                false,
                true,
                vec![
                    lit("PUBLISH"),
                    val_expr("v_ps_channel"),
                    ArgExpr::Seq {
                        prefix: "ps".to_owned(),
                    },
                ],
            ),
            14,
            0,
        );
        add_tpl(
            single_tpl(
                "ps_spublish",
                false,
                true,
                vec![
                    lit("SPUBLISH"),
                    val_expr("v_sps_channel"),
                    ArgExpr::Seq {
                        prefix: "sps".to_owned(),
                    },
                ],
            ),
            10,
            0,
        );
        add_tpl(
            single_tpl(
                "se_str_set_px",
                true,
                true,
                vec![
                    lit("SET"),
                    key_expr("ks_str"),
                    val_expr("v_tiny"),
                    lit("PX"),
                    val_expr("v_se_px_ms"),
                ],
            ),
            10,
            0,
        );
        if !topo.hash_field_expiry {
            let hf = || ArgExpr::Field {
                prefix: "f".to_owned(),
                count: 8,
            };
            add_tpl(
                single_tpl(
                    "se_hash_hsetex_px",
                    true,
                    true,
                    vec![
                        lit("HSETEX"),
                        key_expr("ks_hash"),
                        lit("PX"),
                        val_expr("v_se_px_ms"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                        val_expr("v_tiny"),
                    ],
                ),
                10,
                0,
            );
            add_tpl(
                single_tpl(
                    "se_hash_hexpire",
                    true,
                    true,
                    vec![
                        lit("HEXPIRE"),
                        key_expr("ks_hash"),
                        val_expr("v_se_sec"),
                        lit("FIELDS"),
                        lit("1"),
                        hf(),
                    ],
                ),
                8,
                0,
            );
        }
        // Opt-in guard for Stock Valkey 9.2.0 Bug #17 (`src/db.c:1828-1871`, `dbSwapDatabases()`
        // omits `trackingInvalidateKeysOnFlush()`). Clean sweeps omit `SWAPDB`; setting
        // `allow_swapdb_tracking_stale_cache_bug: true` enables `SWAPDB 0 1` to reproduce Bug #17.
        if !is_cluster && opts.profile.allow_swapdb_tracking_stale_cache_bug {
            add_tpl(
                single_tpl(
                    "se_swapdb",
                    true,
                    false,
                    vec![lit("SWAPDB"), lit("0"), lit("1")],
                ),
                3,
                0,
            );
        }
    }

    let mut acl_admin_weights: Vec<TemplateWeight> = Vec::new();
    let mut acl_ro_weights: Vec<TemplateWeight> = Vec::new();
    let mut acl_key_weights: Vec<TemplateWeight> = Vec::new();
    if topo.acl_durability {
        // M7: Multi-user ACL management (`ACL SETUSER`/`DELUSER`/`SAVE`/`LOAD`/`LIST`) and
        // cross-subsystem permission enforcement (`MULTI/EXEC`, Lua `EVAL`, `FCALL`, `PUBLISH`).
        let mut push_acl_tpl = |tpl: CommandTemplate| {
            templates.push(tpl);
        };
        push_acl_tpl(single_tpl(
            "acl_setuser_dyn1_ro",
            false,
            false,
            vec![
                lit("ACL"),
                lit("SETUSER"),
                lit("dyn_user"),
                lit("reset"),
                lit("on"),
                lit(">dynpass1"),
                lit("~s:*"),
                lit("+@read"),
                lit("-@write"),
                lit("+ping"),
            ],
        ));
        push_acl_tpl(single_tpl(
            "acl_setuser_dyn1_rw",
            false,
            false,
            vec![
                lit("ACL"),
                lit("SETUSER"),
                lit("dyn_user"),
                lit("reset"),
                lit("on"),
                lit(">dynpass2"),
                lit("~s:*"),
                lit("~h:*"),
                lit("+@read"),
                lit("+@write"),
                lit("+ping"),
            ],
        ));
        push_acl_tpl(single_tpl(
            "acl_deluser_dyn1",
            false,
            false,
            vec![lit("ACL"), lit("DELUSER"), lit("dyn_user")],
        ));
        push_acl_tpl(single_tpl(
            "acl_setuser_dyn2",
            false,
            false,
            vec![
                lit("ACL"),
                lit("SETUSER"),
                lit("dyn_user2"),
                lit("reset"),
                lit("on"),
                lit(">dynpass3"),
                lit("~*"),
                lit("+@read"),
                lit("-@write"),
                lit("+ping"),
            ],
        ));
        push_acl_tpl(single_tpl(
            "acl_deluser_dyn2",
            false,
            false,
            vec![lit("ACL"), lit("DELUSER"), lit("dyn_user2")],
        ));
        push_acl_tpl(single_tpl(
            "acl_ro_revoke_hget",
            false,
            false,
            vec![
                lit("ACL"),
                lit("SETUSER"),
                lit("ro_user"),
                lit("reset"),
                lit("on"),
                lit(">ropass"),
                lit("~*"),
                lit("&*"),
                lit("+@read"),
                lit("-@write"),
                lit("-hget"),
                lit("+@transaction"),
                lit("+ping"),
                lit("+select"),
                lit("+hello"),
            ],
        ));
        push_acl_tpl(single_tpl(
            "acl_ro_grant_hget",
            false,
            false,
            vec![
                lit("ACL"),
                lit("SETUSER"),
                lit("ro_user"),
                lit("reset"),
                lit("on"),
                lit(">ropass"),
                lit("~*"),
                lit("&*"),
                lit("+@read"),
                lit("-@write"),
                lit("+@transaction"),
                lit("+ping"),
                lit("+select"),
                lit("+hello"),
            ],
        ));
        push_acl_tpl(single_tpl(
            "acl_save",
            false,
            false,
            vec![lit("ACL"), lit("SAVE")],
        ));
        push_acl_tpl(single_tpl(
            "acl_load",
            false,
            false,
            vec![lit("ACL"), lit("LOAD")],
        ));
        push_acl_tpl(single_tpl(
            "acl_list",
            false,
            false,
            vec![lit("ACL"), lit("LIST")],
        ));
        push_acl_tpl(CommandTemplate {
            id: "acl_multi_set_s".to_owned(),
            mode: TemplateMode::MultiExec,
            mutates_state_hint: true,
            pipeline_eligible: false,
            argv: Vec::new(),
            watch_keys: Vec::new(),
            sub_commands: vec![vec![lit("SET"), key_expr("ks_str"), val_expr("v_tiny")]],
        });
        push_acl_tpl(CommandTemplate {
            id: "acl_multi_hset_h".to_owned(),
            mode: TemplateMode::MultiExec,
            mutates_state_hint: true,
            pipeline_eligible: false,
            argv: Vec::new(),
            watch_keys: Vec::new(),
            sub_commands: vec![vec![
                lit("HSET"),
                key_expr("ks_hash"),
                ArgExpr::Field {
                    prefix: "f".to_owned(),
                    count: 6,
                },
                val_expr("v_tiny"),
            ]],
        });
        push_acl_tpl(single_tpl(
            "acl_eval_set_s",
            true,
            false,
            vec![
                lit("EVAL"),
                lit("return server.call('SET', KEYS[1], ARGV[1])"),
                lit("1"),
                key_expr("ks_str"),
                val_expr("v_tiny"),
            ],
        ));
        push_acl_tpl(single_tpl(
            "acl_eval_hset_h",
            true,
            false,
            vec![
                lit("EVAL"),
                lit("return server.call('HSET', KEYS[1], 'f0', ARGV[1])"),
                lit("1"),
                key_expr("ks_hash"),
                val_expr("v_tiny"),
            ],
        ));
        push_acl_tpl(single_tpl(
            "acl_fcall_set_s",
            true,
            false,
            vec![
                lit("FCALL"),
                lit("dst_get_set"),
                lit("1"),
                key_expr("ks_str"),
                val_expr("v_tiny"),
            ],
        ));
        push_acl_tpl(single_tpl(
            "acl_fcall_set_h",
            true,
            false,
            vec![
                lit("FCALL"),
                lit("dst_get_set"),
                lit("1"),
                key_expr("ks_hash"),
                val_expr("v_tiny"),
            ],
        ));
        push_acl_tpl(single_tpl(
            "acl_pub_ch",
            false,
            true,
            vec![
                lit("PUBLISH"),
                lit("ch:0"),
                ArgExpr::Seq {
                    prefix: "aclps".to_owned(),
                },
            ],
        ));
        push_acl_tpl(single_tpl(
            "acl_pub_denied",
            false,
            true,
            vec![
                lit("PUBLISH"),
                lit("other:0"),
                ArgExpr::Seq {
                    prefix: "aclps".to_owned(),
                },
            ],
        ));

        let wt = |id: &str, w: u32| TemplateWeight {
            template_id: id.to_owned(),
            weight: w,
        };
        acl_admin_weights.extend(writer_weights.iter().cloned());
        acl_admin_weights.extend([
            wt("acl_setuser_dyn1_ro", 14),
            wt("acl_setuser_dyn1_rw", 12),
            wt("acl_deluser_dyn1", 10),
            wt("acl_setuser_dyn2", 10),
            wt("acl_deluser_dyn2", 8),
            wt("acl_ro_revoke_hget", 6),
            wt("acl_ro_grant_hget", 8),
            wt("acl_save", 26),
            wt("acl_load", 10),
            wt("acl_list", 6),
            wt("acl_multi_set_s", 8),
            wt("acl_multi_hset_h", 6),
            wt("acl_eval_set_s", 8),
            wt("acl_fcall_set_s", 8),
            wt("acl_pub_ch", 8),
        ]);

        // pool_ro: allowed reads + intentional disallowed writes across single, MULTI, EVAL, FCALL, PUBLISH.
        acl_ro_weights.extend(reader_weights.iter().cloned());
        acl_ro_weights.extend([
            wt("str_set", 12),
            wt("hash_hset", 10),
            wt("list_lpush", 8),
            wt("acl_multi_set_s", 10),
            wt("acl_eval_set_s", 10),
            wt("acl_fcall_set_s", 10),
            wt("acl_pub_ch", 8),
        ]);

        // pool_key_scoped: allowed ops on s:* and ch:* + disallowed ops on h:*/l:*/other:*/scripting.
        acl_key_weights.extend([
            wt("str_set", 24),
            wt("str_get", 18),
            wt("str_del", 8),
            wt("acl_multi_set_s", 10),
            wt("acl_pub_ch", 10),
            wt("hash_hset", 12),
            wt("hash_hget", 10),
            wt("list_lpush", 10),
            wt("list_lrange", 8),
            wt("acl_multi_hset_h", 10),
            wt("acl_eval_hset_h", 10),
            wt("acl_fcall_set_h", 10),
            wt("acl_pub_denied", 10),
        ]);
    }

    if topo.tls_state_machine {
        templates.push(single_tpl(
            "tls_set_large",
            true,
            true,
            vec![lit("SET"), key_expr("ks_str"), val_expr("v_tls_large")],
        ));
        templates.push(single_tpl(
            "tls_eval_set",
            true,
            false,
            vec![
                lit("EVAL"),
                lit("return server.call('SET', KEYS[1], ARGV[1])"),
                lit("1"),
                key_expr("ks_str"),
                val_expr("v_medium"),
            ],
        ));
        writer_weights.push(TemplateWeight {
            template_id: "tls_set_large".to_owned(),
            weight: 16,
        });
        writer_weights.push(TemplateWeight {
            template_id: "tls_eval_set".to_owned(),
            weight: 10,
        });
    }

    if topo.dynamic_tx_lua {
        if !topo.side_effects_completeness {
            templates.push(single_tpl(
                "ps_publish",
                false,
                true,
                vec![
                    lit("PUBLISH"),
                    val_expr("v_ps_channel"),
                    ArgExpr::Seq {
                        prefix: "ps".to_owned(),
                    },
                ],
            ));
            templates.push(single_tpl(
                "ps_spublish",
                false,
                true,
                vec![
                    lit("SPUBLISH"),
                    val_expr("v_sps_channel"),
                    ArgExpr::Seq {
                        prefix: "sps".to_owned(),
                    },
                ],
            ));
            writer_weights.push(TemplateWeight {
                template_id: "ps_publish".to_owned(),
                weight: 8,
            });
            writer_weights.push(TemplateWeight {
                template_id: "ps_spublish".to_owned(),
                weight: 6,
            });
        }
        if topo.blocking_and_pause {
            // Include a modest weight of blocking templates in writer_weights so dynamic
            // MULTI/EXEC and dynamic EVAL (with `allow_blocking_cmds: true`) compose blocking
            // commands directly alongside writes/reads (exercising Valkey's `deny_blocking`).
            for blk_id in [
                "blk_blpop_1",
                "blk_brpop_1",
                "blk_blmove",
                "blk_bzpopmin_1",
                "blk_bzpopmax_1",
                "blk_bzmpop_1",
                "blk_xread",
                "blk_xreadgroup",
            ] {
                writer_weights.push(TemplateWeight {
                    template_id: blk_id.to_owned(),
                    weight: 2,
                });
            }
        }
    }

    if topo.adversarial_load {
        templates.push(single_tpl(
            "adv_bin_set",
            true,
            true,
            vec![lit("SET"), key_expr("ks_bin"), val_expr("v_bin")],
        ));
        templates.push(single_tpl(
            "adv_bin_get",
            false,
            true,
            vec![lit("GET"), key_expr("ks_bin")],
        ));
        templates.push(single_tpl(
            "adv_bin_hset",
            true,
            true,
            vec![
                lit("HSET"),
                key_expr("ks_hash"),
                ArgExpr::Field {
                    prefix: "f".to_owned(),
                    count: 8,
                },
                val_expr("v_bin"),
            ],
        ));
        templates.push(single_tpl(
            "adv_bin_lpush",
            true,
            true,
            vec![lit("LPUSH"), key_expr("ks_list"), val_expr("v_bin")],
        ));
        templates.push(single_tpl(
            "adv_bin_sadd",
            true,
            true,
            vec![lit("SADD"), key_expr("ks_set"), val_expr("v_bin")],
        ));
        templates.push(single_tpl(
            "adv_bin_zadd",
            true,
            true,
            vec![
                lit("ZADD"),
                key_expr("ks_zset"),
                val_expr("v_score"),
                val_expr("v_bin"),
            ],
        ));
        templates.push(single_tpl(
            "adv_bin_xadd",
            true,
            true,
            vec![
                lit("XADD"),
                key_expr("ks_stream"),
                lit("*"),
                lit("f"),
                val_expr("v_bin"),
            ],
        ));
        // Keep `adv_huge_set` single-op (`pipeline_eligible: false`) so deep 12-24 burst
        // pipelines do not burst multi-MB writes in one batch, while `adv_huge_get` and
        // `adv_huge_mget` stay pipeline-eligible for slow-reader output-buffer backpressure.
        templates.push(single_tpl(
            "adv_huge_set",
            true,
            false,
            vec![lit("SET"), key_expr("ks_huge"), val_expr("v_huge")],
        ));
        templates.push(single_tpl(
            "adv_huge_get",
            false,
            true,
            vec![lit("GET"), key_expr("ks_huge")],
        ));
        templates.push(single_tpl(
            "adv_huge_mget",
            false,
            true,
            vec![
                lit("MGET"),
                ArgExpr::KeyList {
                    keyspace: "ks_huge".to_owned(),
                    min_count: 4,
                    max_count: 4,
                    same_slot: is_cluster,
                },
            ],
        ));
        templates.push(single_tpl(
            "adv_rehash_set",
            true,
            true,
            vec![lit("SET"), key_expr("ks_rehash"), val_expr("v_small")],
        ));
        templates.push(single_tpl(
            "adv_rehash_get",
            false,
            true,
            vec![lit("GET"), key_expr("ks_rehash")],
        ));
        templates.push(single_tpl(
            "adv_rehash_del",
            true,
            true,
            vec![lit("DEL"), key_expr("ks_rehash")],
        ));
        templates.push(single_tpl(
            "adv_xreadgroup_g1",
            true,
            false,
            vec![
                lit("XREADGROUP"),
                lit("GROUP"),
                lit("g1"),
                lit("c1"),
                lit("COUNT"),
                lit("2"),
                lit("STREAMS"),
                key_expr("ks_stream"),
                lit(">"),
            ],
        ));

        for (tid, w) in [
            ("adv_bin_set", 16),
            ("adv_bin_get", 8),
            ("adv_bin_hset", 10),
            ("adv_bin_lpush", 8),
            ("adv_bin_sadd", 8),
            ("adv_bin_zadd", 8),
            ("adv_bin_xadd", 8),
            ("adv_huge_set", 2),
            ("adv_huge_get", 4),
            ("adv_rehash_set", 22),
            ("adv_rehash_get", 10),
            ("adv_rehash_del", 8),
            ("adv_xreadgroup_g1", 8),
        ] {
            writer_weights.push(TemplateWeight {
                template_id: tid.to_owned(),
                weight: w,
            });
        }
        for (tid, w) in [
            ("adv_bin_get", 12),
            ("adv_huge_get", 6),
            ("adv_huge_mget", 6),
            ("adv_rehash_get", 14),
        ] {
            reader_weights.push(TemplateWeight {
                template_id: tid.to_owned(),
                weight: w,
            });
        }
    }

    // Append any profile-declared extra command templates.
    let mut existing_ids: BTreeSet<String> = templates.iter().map(|t| t.id.clone()).collect();
    for extra in &opts.profile.extra_command_templates {
        if existing_ids.insert(extra.id.clone()) {
            let id = extra.id.clone();
            templates.push(extra.clone());
            writer_weights.push(TemplateWeight {
                template_id: id,
                weight: 10,
            });
        }
    }

    // 5. Worker pools: RESP2 writers + RESP3 tracked mixed pool + dedicated reader pool.
    let churn_active = faults
        .active_fault_classes
        .contains(&FaultClass::ClientChurn);
    let writer_pipeline = if rng_pct(rng, 70) {
        PipelineSpec {
            prob_pct: rng_range_u64(rng, 20, 45) as u8,
            min_depth: 2,
            max_depth: rng_range_u64(rng, 3, 5) as u8,
        }
    } else {
        PipelineSpec {
            prob_pct: 0,
            min_depth: 2,
            max_depth: 2,
        }
    };
    let writer_disconnect = if churn_active {
        AbruptDisconnectSpec {
            prob_pct: rng_range_u64(rng, 2, 5) as u8,
            mechanism: DisconnectMechanism::CloseFin,
            delay_after_send_us: RangeU64 { min: 0, max: 2000 },
        }
    } else if topo.tls_state_machine {
        AbruptDisconnectSpec {
            prob_pct: rng_range_u64(rng, 3, 6) as u8,
            mechanism: DisconnectMechanism::CloseFin,
            delay_after_send_us: RangeU64 { min: 0, max: 2000 },
        }
    } else {
        AbruptDisconnectSpec {
            prob_pct: 0,
            mechanism: DisconnectMechanism::CloseFin,
            delay_after_send_us: RangeU64 { min: 0, max: 0 },
        }
    };

    let resp3_tracking = *rng_choose(
        rng,
        &[
            ClientTrackingMode::Off,
            ClientTrackingMode::Standard,
            ClientTrackingMode::Bcast,
        ],
    );
    let reader_proto = if rng_pct(rng, 50) {
        RespProtocolVersion::Resp3
    } else {
        RespProtocolVersion::Resp2
    };
    let reader_tracking = if reader_proto == RespProtocolVersion::Resp3 {
        *rng_choose(
            rng,
            &[
                ClientTrackingMode::Off,
                ClientTrackingMode::Standard,
                ClientTrackingMode::Bcast,
            ],
        )
    } else {
        ClientTrackingMode::Off
    };

    let is_repl = topo.topology_mode == TopologyMode::Replication && topo.node_count >= 2;
    let is_multi = is_repl || is_cluster;
    let all_node_ids: Vec<String> = (0..topo.node_count).map(node_id_for_index).collect();
    let primary_target = if is_cluster {
        WorkerTargetPolicy::ClusterSlotMap {
            seed_nodes: all_node_ids,
        }
    } else if is_repl {
        WorkerTargetPolicy::Role {
            role: NodeRoleHint::Primary,
        }
    } else {
        WorkerTargetPolicy::FixedNode {
            node_id: NODE_ID.to_owned(),
        }
    };
    let pool_dbs = if is_cluster { vec![0] } else { vec![0, 1] };

    let pool_use_tls = (topo.tls_state_machine || topo.adversarial_load) && topo.tls_port.is_some();
    let mut worker_pools = if topo.acl_durability {
        let admin_auth = if rng_pct(rng, 50) {
            Some(WorkerAuthSpec {
                username: "rw_user".to_owned(),
                password: "rwpass".to_owned(),
            })
        } else {
            None
        };
        let admin_proto = if rng_pct(rng, 50) {
            RespProtocolVersion::Resp3
        } else {
            RespProtocolVersion::Resp2
        };
        let ro_proto = if rng_pct(rng, 50) {
            RespProtocolVersion::Resp3
        } else {
            RespProtocolVersion::Resp2
        };
        let key_proto = if rng_pct(rng, 50) {
            RespProtocolVersion::Resp3
        } else {
            RespProtocolVersion::Resp2
        };
        vec![
            WorkerPoolSpec {
                pool_id: "pool_admin_rw".to_owned(),
                count: 1,
                target: primary_target.clone(),
                protocol: admin_proto,
                tracking: ClientTrackingMode::Off,
                dbs: pool_dbs.clone(),
                db_switch_prob_pct: if is_cluster { 0 } else { 15 },
                pacing_us: RangeU64 {
                    min: 18_000,
                    max: 45_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: None,
                auth: admin_auth,
                use_tls: pool_use_tls,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: acl_admin_weights,
            },
            WorkerPoolSpec {
                pool_id: "pool_rw_r3".to_owned(),
                count: 1,
                target: primary_target.clone(),
                protocol: RespProtocolVersion::Resp3,
                tracking: resp3_tracking,
                dbs: pool_dbs.clone(),
                db_switch_prob_pct: if is_cluster { 0 } else { 15 },
                pacing_us: RangeU64 {
                    min: 20_000,
                    max: 50_000,
                },
                pipeline: writer_pipeline,
                abrupt_disconnect: writer_disconnect,
                op_timeout_ms: None,
                auth: Some(WorkerAuthSpec {
                    username: "rw_user".to_owned(),
                    password: "rwpass".to_owned(),
                }),
                use_tls: pool_use_tls,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: writer_weights,
            },
            WorkerPoolSpec {
                pool_id: "pool_ro".to_owned(),
                count: rng_range_u64(rng, 1, 2) as u32,
                target: primary_target.clone(),
                protocol: ro_proto,
                tracking: ClientTrackingMode::Off,
                dbs: pool_dbs.clone(),
                db_switch_prob_pct: if is_cluster { 0 } else { 15 },
                pacing_us: RangeU64 {
                    min: 18_000,
                    max: 45_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 20,
                    min_depth: 2,
                    max_depth: 3,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: if churn_active { 2 } else { 0 },
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 1500 },
                },
                op_timeout_ms: None,
                auth: Some(WorkerAuthSpec {
                    username: "ro_user".to_owned(),
                    password: "ropass".to_owned(),
                }),
                use_tls: pool_use_tls,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: acl_ro_weights,
            },
            WorkerPoolSpec {
                pool_id: "pool_key_scoped".to_owned(),
                count: rng_range_u64(rng, 1, 2) as u32,
                target: primary_target.clone(),
                protocol: key_proto,
                tracking: ClientTrackingMode::Off,
                dbs: pool_dbs.clone(),
                db_switch_prob_pct: if is_cluster { 0 } else { 15 },
                pacing_us: RangeU64 {
                    min: 18_000,
                    max: 45_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 20,
                    min_depth: 2,
                    max_depth: 3,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: if churn_active { 2 } else { 0 },
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 1500 },
                },
                op_timeout_ms: None,
                auth: Some(WorkerAuthSpec {
                    username: "key_user".to_owned(),
                    password: "keypass".to_owned(),
                }),
                use_tls: pool_use_tls,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: acl_key_weights,
            },
        ]
    } else if topo.adversarial_load {
        let dyn_writer_multi = topo.dynamic_tx_lua.then_some(DynamicMultiSpec {
            prob_pct: 22,
            min_cmds: 2,
            max_cmds: 5,
            watch_prob_pct: 30,
            allow_blocking_cmds: true,
        });
        let dyn_writer_eval = topo.dynamic_tx_lua.then_some(DynamicEvalSpec {
            prob_pct: 22,
            min_cmds: 1,
            max_cmds: 4,
            pcall_prob_pct: 60,
            ro_prob_pct: 25,
            allow_blocking_cmds: true,
        });
        let active_ms = timing
            .stop_time_ms
            .saturating_sub(timing.start_ms.saturating_add(timing.drain_lead_ms))
            .max(500);
        let t1 = active_ms / 5;
        let t2 = active_ms.saturating_mul(2) / 5;
        let t3 = active_ms.saturating_mul(3) / 5;
        let t4 = active_ms.saturating_mul(4) / 5;
        let burst_phases = vec![
            TrafficPhaseSpec {
                start_offset_ms: 0,
                end_offset_ms: t1,
                pacing_us: RangeU64 {
                    min: 220_000,
                    max: 380_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 15,
                    min_depth: 2,
                    max_depth: 4,
                },
            },
            TrafficPhaseSpec {
                start_offset_ms: t1,
                end_offset_ms: t2,
                pacing_us: RangeU64 {
                    min: 110_000,
                    max: 210_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 40,
                    min_depth: 12,
                    max_depth: 24,
                },
            },
            TrafficPhaseSpec {
                start_offset_ms: t2,
                end_offset_ms: t3,
                pacing_us: RangeU64 {
                    min: 450_000,
                    max: 750_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
                },
            },
            TrafficPhaseSpec {
                start_offset_ms: t3,
                end_offset_ms: t4,
                pacing_us: RangeU64 {
                    min: 100_000,
                    max: 190_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 45,
                    min_depth: 12,
                    max_depth: 20,
                },
            },
            TrafficPhaseSpec {
                start_offset_ms: t4,
                end_offset_ms: active_ms,
                pacing_us: RangeU64 {
                    min: 200_000,
                    max: 340_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 15,
                    min_depth: 2,
                    max_depth: 4,
                },
            },
        ];
        let slow_reader_weights = vec![
            TemplateWeight {
                template_id: "adv_huge_mget".to_owned(),
                weight: 55,
            },
            TemplateWeight {
                template_id: "adv_huge_get".to_owned(),
                weight: 20,
            },
            TemplateWeight {
                template_id: "adv_huge_set".to_owned(),
                weight: 15,
            },
            TemplateWeight {
                template_id: "adv_bin_get".to_owned(),
                weight: 10,
            },
        ];
        let stateful_weights = vec![
            TemplateWeight {
                template_id: "adv_xreadgroup_g1".to_owned(),
                weight: 35,
            },
            TemplateWeight {
                template_id: "stream_xadd".to_owned(),
                weight: 25,
            },
            TemplateWeight {
                template_id: "adv_rehash_set".to_owned(),
                weight: 20,
            },
            TemplateWeight {
                template_id: "adv_bin_set".to_owned(),
                weight: 20,
            },
        ];
        let fanin_count = rng_range_u64(rng, 16, 24) as u32;
        vec![
            WorkerPoolSpec {
                pool_id: "pool_burst_fanin".to_owned(),
                count: fanin_count,
                target: primary_target.clone(),
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                dbs: pool_dbs.clone(),
                db_switch_prob_pct: if is_cluster { 0 } else { 15 },
                pacing_us: RangeU64 {
                    min: 150_000,
                    max: 280_000,
                },
                pipeline: writer_pipeline,
                abrupt_disconnect: writer_disconnect,
                op_timeout_ms: Some(4000),
                auth: None,
                use_tls: pool_use_tls,
                dynamic_multi: dyn_writer_multi,
                dynamic_eval: dyn_writer_eval,
                wire_framing: Some(WireFramingSpec {
                    fragment_prob_pct: 25,
                    min_chunk_bytes: 1,
                    max_chunk_bytes: 8,
                    inter_chunk_delay_us: RangeU64 { min: 100, max: 600 },
                    inline_prob_pct: 20,
                }),
                slow_reader: None,
                traffic_phases: burst_phases,
                stateful_workflow: None,
                weights: writer_weights.clone(),
            },
            WorkerPoolSpec {
                pool_id: "pool_mixed_r3".to_owned(),
                count: 2,
                target: primary_target.clone(),
                protocol: RespProtocolVersion::Resp3,
                tracking: resp3_tracking,
                dbs: pool_dbs.clone(),
                db_switch_prob_pct: if is_cluster { 0 } else { 15 },
                pacing_us: RangeU64 {
                    min: 40_000,
                    max: 90_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 30,
                    min_depth: 2,
                    max_depth: 6,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: if churn_active { 3 } else { 0 },
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 1500 },
                },
                op_timeout_ms: Some(4000),
                auth: None,
                use_tls: pool_use_tls,
                dynamic_multi: dyn_writer_multi,
                dynamic_eval: dyn_writer_eval,
                wire_framing: Some(WireFramingSpec {
                    fragment_prob_pct: 35,
                    min_chunk_bytes: 1,
                    max_chunk_bytes: 4,
                    inter_chunk_delay_us: RangeU64 { min: 150, max: 800 },
                    inline_prob_pct: 15,
                }),
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: writer_weights,
            },
            WorkerPoolSpec {
                pool_id: "pool_slow_reader".to_owned(),
                count: 2,
                target: primary_target.clone(),
                protocol: reader_proto,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 120_000,
                    max: 260_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 70,
                    min_depth: 8,
                    max_depth: 14,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: Some(4000),
                auth: None,
                use_tls: pool_use_tls,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: Some(WireFramingSpec {
                    fragment_prob_pct: 20,
                    min_chunk_bytes: 1,
                    max_chunk_bytes: 16,
                    inter_chunk_delay_us: RangeU64 { min: 100, max: 500 },
                    inline_prob_pct: 10,
                }),
                slow_reader: Some(SlowReaderSpec {
                    pause_prob_pct: 45,
                    pause_duration_us: RangeU64 {
                        min: 1_100_000,
                        max: 1_800_000,
                    },
                }),
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: slow_reader_weights,
            },
            WorkerPoolSpec {
                pool_id: "pool_stateful".to_owned(),
                count: 2,
                target: primary_target.clone(),
                protocol: RespProtocolVersion::Resp3,
                tracking: reader_tracking,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 35_000,
                    max: 80_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: Some(4000),
                auth: None,
                use_tls: pool_use_tls,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: Some(WireFramingSpec {
                    fragment_prob_pct: 20,
                    min_chunk_bytes: 1,
                    max_chunk_bytes: 8,
                    inter_chunk_delay_us: RangeU64 { min: 100, max: 400 },
                    inline_prob_pct: 10,
                }),
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: Some(StatefulWorkflowSpec {
                    scan_prob_pct: 55,
                    stream_claim_prob_pct: 35,
                }),
                weights: stateful_weights,
            },
        ]
    } else {
        let dyn_writer_multi = topo.dynamic_tx_lua.then_some(DynamicMultiSpec {
            prob_pct: 25,
            min_cmds: 2,
            max_cmds: 5,
            watch_prob_pct: 30,
            allow_blocking_cmds: true,
        });
        let dyn_writer_eval = topo.dynamic_tx_lua.then_some(DynamicEvalSpec {
            prob_pct: 25,
            min_cmds: 1,
            max_cmds: 4,
            pcall_prob_pct: 60,
            ro_prob_pct: 25,
            allow_blocking_cmds: true,
        });
        let dyn_reader_multi = topo.dynamic_tx_lua.then_some(DynamicMultiSpec {
            prob_pct: 20,
            min_cmds: 2,
            max_cmds: 4,
            watch_prob_pct: 25,
            allow_blocking_cmds: false,
        });
        let dyn_reader_eval = topo.dynamic_tx_lua.then_some(DynamicEvalSpec {
            prob_pct: 30,
            min_cmds: 2,
            max_cmds: 4,
            pcall_prob_pct: 100,
            ro_prob_pct: 100,
            allow_blocking_cmds: false,
        });
        let writer_op_timeout = if topo.dynamic_tx_lua && topo.blocking_and_pause {
            Some(4000)
        } else {
            None
        };
        vec![
            WorkerPoolSpec {
                pool_id: WRITER_POOL_ID.to_owned(),
                count: if is_smoke {
                    2
                } else {
                    rng_range_u64(rng, 2, 3) as u32
                },
                target: primary_target.clone(),
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                dbs: pool_dbs.clone(),
                db_switch_prob_pct: if is_cluster {
                    0
                } else {
                    rng_range_u64(rng, 15, 30) as u8
                },
                pacing_us: RangeU64 {
                    min: 15_000,
                    max: 45_000,
                },
                pipeline: writer_pipeline,
                abrupt_disconnect: writer_disconnect,
                op_timeout_ms: writer_op_timeout,
                auth: None,
                use_tls: pool_use_tls,
                dynamic_multi: dyn_writer_multi,
                dynamic_eval: dyn_writer_eval,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: writer_weights.clone(),
            },
            WorkerPoolSpec {
                pool_id: "pool_mixed_r3".to_owned(),
                count: if is_smoke {
                    1
                } else {
                    rng_range_u64(rng, 1, 2) as u32
                },
                target: primary_target.clone(),
                protocol: RespProtocolVersion::Resp3,
                tracking: resp3_tracking,
                dbs: pool_dbs.clone(),
                db_switch_prob_pct: if is_cluster {
                    0
                } else {
                    rng_range_u64(rng, 10, 25) as u8
                },
                pacing_us: RangeU64 {
                    min: 20_000,
                    max: 55_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: rng_range_u64(rng, 15, 35) as u8,
                    min_depth: 2,
                    max_depth: 4,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: if churn_active || topo.tls_state_machine {
                        3
                    } else {
                        0
                    },
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 1500 },
                },
                op_timeout_ms: writer_op_timeout,
                auth: None,
                use_tls: pool_use_tls,
                dynamic_multi: dyn_writer_multi,
                dynamic_eval: dyn_writer_eval,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: writer_weights,
            },
            WorkerPoolSpec {
                pool_id: "pool_readers".to_owned(),
                count: 1,
                target: primary_target.clone(),
                protocol: reader_proto,
                tracking: reader_tracking,
                dbs: pool_dbs.clone(),
                db_switch_prob_pct: if is_cluster {
                    0
                } else {
                    rng_range_u64(rng, 15, 25) as u8
                },
                pacing_us: RangeU64 {
                    min: 18_000,
                    max: 42_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 25,
                    min_depth: 2,
                    max_depth: 4,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: None,
                auth: None,
                use_tls: pool_use_tls,
                dynamic_multi: dyn_reader_multi,
                dynamic_eval: dyn_reader_eval,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: reader_weights.clone(),
            },
        ]
    };
    if topo.blocking_and_pause {
        let blocker_proto = if rng_pct(rng, 50) {
            RespProtocolVersion::Resp3
        } else {
            RespProtocolVersion::Resp2
        };
        worker_pools.push(WorkerPoolSpec {
            pool_id: "pool_blockers".to_owned(),
            count: rng_range_u64(rng, 2, 4) as u32,
            target: primary_target,
            protocol: blocker_proto,
            tracking: ClientTrackingMode::Off,
            dbs: vec![0],
            db_switch_prob_pct: 0,
            pacing_us: RangeU64 {
                min: 15_000,
                max: 45_000,
            },
            pipeline: PipelineSpec {
                prob_pct: 0,
                min_depth: 2,
                max_depth: 2,
            },
            abrupt_disconnect: AbruptDisconnectSpec {
                prob_pct: rng_range_u64(rng, 10, 20) as u8,
                mechanism: DisconnectMechanism::CloseFin,
                delay_after_send_us: RangeU64 {
                    min: 20_000,
                    max: 150_000,
                },
            },
            op_timeout_ms: Some(4000),
            auth: None,
            use_tls: pool_use_tls,
            dynamic_multi: None,
            dynamic_eval: None,
            wire_framing: None,
            slow_reader: None,
            traffic_phases: Vec::new(),
            stateful_workflow: None,
            weights: blocker_weights,
        });
    }
    if is_repl {
        let repl_reader_auth = if topo.acl_durability && rng_pct(rng, 50) {
            Some(WorkerAuthSpec {
                username: "ro_user".to_owned(),
                password: "ropass".to_owned(),
            })
        } else {
            None
        };
        worker_pools.push(WorkerPoolSpec {
            pool_id: "pool_replica_readers".to_owned(),
            count: (topo.node_count - 1).min(2),
            target: WorkerTargetPolicy::Role {
                role: NodeRoleHint::Replica,
            },
            protocol: RespProtocolVersion::Resp2,
            tracking: ClientTrackingMode::Off,
            dbs: vec![0, 1],
            db_switch_prob_pct: 20,
            pacing_us: RangeU64 {
                min: 20_000,
                max: 50_000,
            },
            pipeline: PipelineSpec {
                prob_pct: 25,
                min_depth: 2,
                max_depth: 4,
            },
            abrupt_disconnect: AbruptDisconnectSpec {
                prob_pct: 0,
                mechanism: DisconnectMechanism::CloseFin,
                delay_after_send_us: RangeU64 { min: 0, max: 0 },
            },
            op_timeout_ms: if topo.adversarial_load {
                Some(4000)
            } else {
                None
            },
            auth: repl_reader_auth,
            use_tls: pool_use_tls,
            dynamic_multi: None,
            dynamic_eval: topo.dynamic_tx_lua.then_some(DynamicEvalSpec {
                prob_pct: 35,
                min_cmds: 2,
                max_cmds: 4,
                pcall_prob_pct: 100,
                ro_prob_pct: 100,
                allow_blocking_cmds: false,
            }),
            wire_framing: topo.adversarial_load.then_some(WireFramingSpec {
                fragment_prob_pct: 25,
                min_chunk_bytes: 1,
                max_chunk_bytes: 8,
                inter_chunk_delay_us: RangeU64 { min: 100, max: 500 },
                inline_prob_pct: 20,
            }),
            slow_reader: topo.adversarial_load.then_some(SlowReaderSpec {
                pause_prob_pct: 25,
                pause_duration_us: RangeU64 {
                    min: 800_000,
                    max: 1_400_000,
                },
            }),
            traffic_phases: Vec::new(),
            stateful_workflow: None,
            weights: reader_weights,
        });
    }

    // 6. Observer pools: always InfoSampler + swarm-selected Monitor/PubSub/TrackingProbe/ScanPttlReader.
    let mut info_sections: Vec<String> = vec![
        "server".to_owned(),
        "persistence".to_owned(),
        "replication".to_owned(),
        "stats".to_owned(),
    ];
    if is_cluster && !info_sections.iter().any(|s| s == "cluster_info") {
        info_sections.push("cluster_info".to_owned());
    }
    for extra_sec in &opts.profile.extra_info_sections {
        if !extra_sec.trim().is_empty() && !info_sections.iter().any(|s| s == extra_sec) {
            info_sections.push(extra_sec.clone());
        }
    }

    let mut observer_pools = vec![ObserverPoolSpec::InfoSampler {
        observer_id: "obs_info".to_owned(),
        target: if is_multi {
            EndpointSelector::AllNodes
        } else {
            EndpointSelector::Node {
                node_id: NODE_ID.to_owned(),
            }
        },
        interval_ms: 100,
        sections: info_sections,
    }];

    if rng_pct(rng, 65) || topo.acl_durability {
        observer_pools.push(ObserverPoolSpec::Monitor {
            observer_id: "obs_monitor".to_owned(),
            target: EndpointSelector::Node {
                node_id: NODE_ID.to_owned(),
            },
        });
    }
    if topo.side_effects_completeness {
        let obs_target = if is_repl {
            EndpointSelector::AllNodes
        } else {
            EndpointSelector::Node {
                node_id: NODE_ID.to_owned(),
            }
        };
        let bcast_noloop = rng_pct(rng, 50);
        let optin_noloop = rng_pct(rng, 50);
        let pubsub_proto = if rng_pct(rng, 50) {
            RespProtocolVersion::Resp3
        } else {
            RespProtocolVersion::Resp2
        };
        observer_pools.push(ObserverPoolSpec::PubSub {
            observer_id: "obs_pubsub_m6".to_owned(),
            target: obs_target.clone(),
            protocol: pubsub_proto,
            patterns: vec!["__keyspace@*__:*".to_owned(), "ch:*".to_owned()],
            channels: vec!["ch:0".to_owned(), "ch:1".to_owned()],
            sharded_channels: vec!["sch:0".to_owned(), "sch:1".to_owned()],
        });
        observer_pools.push(ObserverPoolSpec::TrackingProbe {
            observer_id: "obs_trk_std".to_owned(),
            target: obs_target.clone(),
            mode: ClientTrackingMode::Standard,
            arm_interval_ms: 250,
            probe_keyspaces: vec!["ks_str".to_owned(), "ks_hash".to_owned()],
            prefixes: Vec::new(),
            noloop: false,
            optin: false,
        });
        observer_pools.push(ObserverPoolSpec::TrackingProbe {
            observer_id: "obs_trk_bcast".to_owned(),
            target: obs_target.clone(),
            mode: ClientTrackingMode::Bcast,
            arm_interval_ms: 0,
            probe_keyspaces: Vec::new(),
            prefixes: vec!["s:".to_owned(), "h:".to_owned()],
            noloop: bcast_noloop,
            optin: false,
        });
        observer_pools.push(ObserverPoolSpec::TrackingProbe {
            observer_id: "obs_trk_optin".to_owned(),
            target: obs_target,
            mode: ClientTrackingMode::Standard,
            arm_interval_ms: 300,
            probe_keyspaces: vec!["ks_str".to_owned(), "ks_hash".to_owned()],
            prefixes: Vec::new(),
            noloop: optin_noloop,
            optin: true,
        });
    } else {
        if rng_pct(rng, 65) {
            observer_pools.push(ObserverPoolSpec::PubSub {
                observer_id: "obs_pubsub".to_owned(),
                target: EndpointSelector::Node {
                    node_id: NODE_ID.to_owned(),
                },
                protocol: if rng_pct(rng, 50) {
                    RespProtocolVersion::Resp3
                } else {
                    RespProtocolVersion::Resp2
                },
                patterns: vec!["__keyspace@*__:*".to_owned()],
                channels: Vec::new(),
                sharded_channels: Vec::new(),
            });
        }
        if rng_pct(rng, 55) {
            let mode = if rng_pct(rng, 55) {
                ClientTrackingMode::Standard
            } else {
                ClientTrackingMode::Bcast
            };
            observer_pools.push(ObserverPoolSpec::TrackingProbe {
                observer_id: "obs_tracking".to_owned(),
                target: EndpointSelector::Node {
                    node_id: NODE_ID.to_owned(),
                },
                mode,
                arm_interval_ms: 400,
                probe_keyspaces: vec!["ks_str".to_owned()],
                prefixes: Vec::new(),
                noloop: false,
                optin: false,
            });
        }
    }
    if rng_pct(rng, 55) {
        observer_pools.push(ObserverPoolSpec::ScanPttlReader {
            observer_id: "obs_scan_pttl".to_owned(),
            target: if is_multi {
                EndpointSelector::AllNodes
            } else {
                EndpointSelector::Node {
                    node_id: NODE_ID.to_owned(),
                }
            },
            dbs: pool_dbs,
            interval_ms: 500,
            count_hint: 16,
        });
    }
    if topo.dynamic_tx_lua && !topo.side_effects_completeness {
        observer_pools.push(ObserverPoolSpec::PubSub {
            observer_id: "obs_pubsub_l1".to_owned(),
            target: if is_repl {
                EndpointSelector::AllNodes
            } else {
                EndpointSelector::Node {
                    node_id: NODE_ID.to_owned(),
                }
            },
            protocol: RespProtocolVersion::Resp3,
            patterns: vec!["ch:*".to_owned()],
            channels: vec!["ch:0".to_owned(), "ch:1".to_owned()],
            sharded_channels: vec!["sch:0".to_owned(), "sch:1".to_owned()],
        });
    }

    // 7. Preload: disabled under all `allkeys-*` policies (eviction could evict preload keys)
    // and under `noeviction` (so preload never fails on OOM); compatible with `none` and all
    // `volatile-*` policies (preload keys have no TTL).
    let preload_enabled = preload_allowed && (is_smoke || rng_pct(rng, 75));
    let preload = if preload_enabled {
        let key_count = if is_smoke || topo.eviction_mode != "none" {
            rng_range_u64(rng, 6, 14) as u32
        } else {
            rng_range_u64(rng, 10, 28) as u32
        };
        PreloadSpec {
            enabled: true,
            target_node: if is_cluster {
                "by_slot".to_owned()
            } else {
                NODE_ID.to_owned()
            },
            db: 0,
            key_prefix: "p:".to_owned(),
            key_count,
            hash_tag_mode: if is_cluster {
                PreloadHashTagMode::UniformSlots { slot_buckets: 12 }
            } else {
                PreloadHashTagMode::None
            },
            value_bytes: rng_range_u64(rng, 24, 64) as u32,
            trigger_bgrewriteaof_min_bytes: None,
            stop_on_oom: topo.eviction_mode != "none",
        }
    } else {
        PreloadSpec {
            enabled: false,
            target_node: if is_cluster {
                "by_slot".to_owned()
            } else {
                NODE_ID.to_owned()
            },
            db: 0,
            key_prefix: "p:".to_owned(),
            key_count: 0,
            hash_tag_mode: PreloadHashTagMode::None,
            value_bytes: 32,
            trigger_bgrewriteaof_min_bytes: None,
            stop_on_oom: true,
        }
    };

    let client_nodes: Vec<ClientNodeEndpoint> = (0..topo.node_count)
        .map(|idx| ClientNodeEndpoint {
            node_id: node_id_for_index(idx),
            ip: node_ip_for_index(idx),
            port: NODE_PORT,
            tls_port: topo.tls_port,
            role_hint: if is_cluster {
                if idx < 3 {
                    NodeRoleHint::Primary
                } else {
                    NodeRoleHint::Replica
                }
            } else if idx == 0 {
                NodeRoleHint::Primary
            } else {
                NodeRoleHint::Replica
            },
        })
        .collect();

    let mut init_commands: Vec<InitCmdSpec> = Vec::new();
    let all_or_n1 = if is_multi {
        EndpointSelector::AllNodes
    } else {
        EndpointSelector::Node {
            node_id: NODE_ID.to_owned(),
        }
    };
    if topo.scripting_functions {
        // Load persistent `dstlib` once on primary with `reapply_on_run_id_change: false` BEFORE
        // bootstrap `SAVE` so `RDB_OPCODE_FUNCTION2` and AOF durability are genuinely tested
        // across crashes/reboots (including RdbOnly boot-1 CrashDrop) rather than masked by
        // re-bootstrap.
        init_commands.push(InitCmdSpec {
            target: EndpointSelector::Node {
                node_id: NODE_ID.to_owned(),
            },
            argv: vec![
                "FUNCTION".to_owned(),
                "LOAD".to_owned(),
                "REPLACE".to_owned(),
                DSTLIB_CODE.to_owned(),
            ],
            reapply_on_run_id_change: false,
        });
        if is_repl {
            let direct_replicas = if topo.chained_replication {
                1
            } else {
                topo.node_count - 1
            };
            init_commands.push(InitCmdSpec {
                target: EndpointSelector::Node {
                    node_id: NODE_ID.to_owned(),
                },
                argv: vec![
                    "WAIT".to_owned(),
                    direct_replicas.to_string(),
                    "2000".to_owned(),
                ],
                reapply_on_run_id_change: false,
            });
        }
        // Pre-load all 4 Lua scripts into each node's local script cache (`SCRIPT LOAD` does not
        // replicate) so `EVALSHA` / `EVALSHA_RO` hit immediately on primary & replicas while
        // `reapply_on_run_id_change: false` lets crashes and `SCRIPT FLUSH` exercise `-NOSCRIPT`.
        for script in [
            EVAL_CAS_SCRIPT,
            EVAL_ENCODE_LOOP_SCRIPT,
            EVAL_RO_READ_SCRIPT,
            EVAL_PARTIAL_ERR_SCRIPT,
        ] {
            init_commands.push(InitCmdSpec {
                target: all_or_n1.clone(),
                argv: vec!["SCRIPT".to_owned(), "LOAD".to_owned(), script.to_owned()],
                reapply_on_run_id_change: false,
            });
        }
    }
    if (topo.blocking_and_pause || topo.adversarial_load) && !is_cluster {
        // Bootstrap consumer group `g1` on every `ks_stream` key (`st:0..st:{N-1}`) BEFORE `SAVE`
        // so `XREADGROUP GROUP g1 ... BLOCK` consumers block immediately without `-NOGROUP` spam.
        for idx in 0..stream_key_count {
            init_commands.push(InitCmdSpec {
                target: EndpointSelector::Node {
                    node_id: NODE_ID.to_owned(),
                },
                argv: vec![
                    "XGROUP".to_owned(),
                    "CREATE".to_owned(),
                    format!("st:{idx}"),
                    "g1".to_owned(),
                    "0".to_owned(),
                    "MKSTREAM".to_owned(),
                ],
                reapply_on_run_id_change: false,
            });
        }
        if is_repl && stream_key_count > 0 {
            let direct_replicas = if topo.chained_replication {
                1
            } else {
                topo.node_count - 1
            };
            init_commands.push(InitCmdSpec {
                target: EndpointSelector::Node {
                    node_id: NODE_ID.to_owned(),
                },
                argv: vec![
                    "WAIT".to_owned(),
                    direct_replicas.to_string(),
                    "2000".to_owned(),
                ],
                reapply_on_run_id_change: false,
            });
        }
    }
    if topo.acl_durability {
        if !topo.scripting_functions {
            // Load `dstlib` once on primary before `SAVE` so `FCALL dst_get_set` executes cleanly
            // for `rw_user` and hits `-NOPERM` for `ro_user`/`key_user` across crashes and replicas.
            init_commands.push(InitCmdSpec {
                target: EndpointSelector::Node {
                    node_id: NODE_ID.to_owned(),
                },
                argv: vec![
                    "FUNCTION".to_owned(),
                    "LOAD".to_owned(),
                    "REPLACE".to_owned(),
                    DSTLIB_CODE.to_owned(),
                ],
                reapply_on_run_id_change: false,
            });
            if is_repl {
                let direct_replicas = if topo.chained_replication {
                    1
                } else {
                    topo.node_count - 1
                };
                init_commands.push(InitCmdSpec {
                    target: EndpointSelector::Node {
                        node_id: NODE_ID.to_owned(),
                    },
                    argv: vec![
                        "WAIT".to_owned(),
                        direct_replicas.to_string(),
                        "2000".to_owned(),
                    ],
                    reapply_on_run_id_change: false,
                });
            }
        }
        // Bootstrap initial ACL users and persist via `ACL SAVE` with
        // `reapply_on_run_id_change: false` so post-crash reboot MUST recover users from `users.acl`.
        for argv in [
            vec![
                "ACL", "SETUSER", "rw_user", "on", ">rwpass", "~*", "&*", "+@all",
            ],
            vec![
                "ACL",
                "SETUSER",
                "ro_user",
                "on",
                ">ropass",
                "~*",
                "&*",
                "+@read",
                "-@write",
                "+@transaction",
                "+ping",
                "+select",
                "+hello",
            ],
            vec![
                "ACL",
                "SETUSER",
                "key_user",
                "on",
                ">keypass",
                "~s:*",
                "&ch:*",
                "+@read",
                "+@write",
                "+@transaction",
                "+publish",
                "-@dangerous",
                "-@admin",
                "+ping",
                "+select",
                "+hello",
            ],
            vec!["ACL", "SAVE"],
        ] {
            init_commands.push(InitCmdSpec {
                target: all_or_n1.clone(),
                argv: argv.into_iter().map(str::to_owned).collect(),
                reapply_on_run_id_change: false,
            });
        }
    }
    // Bootstrap SAVE fsyncs the root data directory so `appendonlydir/` and `dump.rdb`
    // survive CrashPolicy::Drop on boot 1 (and persists `dstlib` into `dump.rdb`).
    init_commands.push(InitCmdSpec {
        target: all_or_n1,
        argv: vec!["SAVE".to_owned()],
        reapply_on_run_id_change: false,
    });
    if is_cluster {
        // Form a direct mesh across all 3 primaries and pair each replica directly with its
        // primary so cluster bus handshakes converge immediately.
        for (src_idx, peer_idx) in [(1u32, 0u32), (2, 0), (2, 1)] {
            init_commands.push(InitCmdSpec {
                target: EndpointSelector::Node {
                    node_id: node_id_for_index(src_idx),
                },
                argv: vec![
                    "CLUSTER".to_owned(),
                    "MEET".to_owned(),
                    node_ip_for_index(peer_idx),
                    NODE_PORT.to_string(),
                ],
                reapply_on_run_id_change: false,
            });
        }
        if topo.node_count == 6 {
            for r_idx in 3..6u32 {
                init_commands.push(InitCmdSpec {
                    target: EndpointSelector::Node {
                        node_id: node_id_for_index(r_idx),
                    },
                    argv: vec![
                        "CLUSTER".to_owned(),
                        "MEET".to_owned(),
                        node_ip_for_index(r_idx - 3),
                        NODE_PORT.to_string(),
                    ],
                    reapply_on_run_id_change: false,
                });
            }
        }
        for (p_idx, &[lo, hi]) in CLUSTER_INITIAL_SLOTS.iter().enumerate() {
            init_commands.push(InitCmdSpec {
                target: EndpointSelector::Node {
                    node_id: node_id_for_index(p_idx as u32),
                },
                argv: vec![
                    "CLUSTER".to_owned(),
                    "ADDSLOTSRANGE".to_owned(),
                    lo.to_string(),
                    hi.to_string(),
                ],
                reapply_on_run_id_change: false,
            });
        }
        if topo.node_count == 6 {
            for r_idx in 3..6u32 {
                let primary_id = node_id_for_index(r_idx - 3);
                init_commands.push(InitCmdSpec {
                    target: EndpointSelector::Node {
                        node_id: node_id_for_index(r_idx),
                    },
                    argv: vec![
                        "CLUSTER".to_owned(),
                        "REPLICATE".to_owned(),
                        format!("@cluster_id:{primary_id}"),
                    ],
                    reapply_on_run_id_change: false,
                });
            }
        }
    }

    let (tls, tls_fault_pools) = if topo.tls_state_machine && topo.tls_port.is_some() {
        let atk_count = rng_range_u64(rng, 2, 4) as u32;
        (
            Some(ClientTlsSpec {
                ca_cert_path: "suites/certs/ca.crt".to_owned(),
                client_cert_path: Some("suites/certs/client.crt".to_owned()),
                client_key_path: Some("suites/certs/client.key".to_owned()),
                server_name: None,
            }),
            vec![TlsFaultPoolSpec {
                pool_id: "pool_tls_faults".to_owned(),
                count: atk_count,
                target: if is_multi {
                    EndpointSelector::AllNodes
                } else {
                    EndpointSelector::Node {
                        node_id: NODE_ID.to_owned(),
                    }
                },
                pacing_us: RangeU64 {
                    min: 10_000,
                    max: 30_000,
                },
                modes: vec![
                    TlsFaultKind::ImmediateFin,
                    TlsFaultKind::PartialClientHelloFin,
                    TlsFaultKind::PartialClientHelloStall,
                    TlsFaultKind::CorruptRecord,
                    TlsFaultKind::PlaintextOnTlsPort,
                    TlsFaultKind::FatalAlertMidHandshake,
                ],
                stall_ms: Some(RangeU64 { min: 30, max: 150 }),
            }],
        )
    } else if topo.adversarial_load && topo.tls_port.is_some() {
        (
            Some(ClientTlsSpec {
                ca_cert_path: "suites/certs/ca.crt".to_owned(),
                client_cert_path: Some("suites/certs/client.crt".to_owned()),
                client_key_path: Some("suites/certs/client.key".to_owned()),
                server_name: None,
            }),
            Vec::new(),
        )
    } else {
        (None, Vec::new())
    };

    WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: opts.seed,
        suite: opts.profile.profile_id.clone(),
        timing: WorkloadTiming {
            start_ms: timing.start_ms,
            fault_start_ms: timing.fault_start_ms,
            fault_stop_ms: timing.fault_stop_ms,
            stop_time_ms: timing.stop_time_ms,
            drain_lead_ms: timing.drain_lead_ms,
            op_timeout_ms: timing.op_timeout_ms,
            no_quiesce: false,
        },
        nodes: client_nodes,
        bootstrap: BootstrapSpec {
            ready_timeout_ms: if is_cluster {
                8000
            } else if topo.chained_replication {
                6500
            } else if is_repl {
                5000
            } else {
                4000
            },
            wait_repl_connected: is_repl || (is_cluster && topo.node_count == 6),
            wait_cluster_ok: is_cluster,
            init_commands,
        },
        preload,
        redirect_policy: if is_cluster {
            RedirectPolicy {
                mode: RedirectMode::FollowMovedAsk,
                max_hops: 6,
                update_slot_table_on_moved: true,
                send_readonly_on_replica: false,
            }
        } else {
            RedirectPolicy {
                mode: RedirectMode::None,
                max_hops: 0,
                update_slot_table_on_moved: false,
                send_readonly_on_replica: false,
            }
        },
        preexec_error_rules: PreExecErrorRules::default_v1(),
        keyspaces,
        value_generators,
        command_templates: templates,
        worker_pools,
        observer_pools,
        tls,
        tls_fault_pools,
        explicit_worker_ops: None,
    }
}

/// Generates a complete, schema-validated DST workload and fault schedule from `opts`
/// (supporting `Standalone`, multi-node `Replication`, and multi-shard `Cluster` topologies).
pub fn generate_run(opts: &GenOptions) -> Result<GeneratedRun, String> {
    validate_profile(&opts.profile)?;
    let is_smoke = opts.profile.profile_id == "smoke";
    let is_cluster_mode = opts.profile.topology_mode == TopologyMode::Cluster;
    let timing = compute_timing(is_smoke, is_cluster_mode, opts.duration_ms_override)?;

    let mut topo_rng = derive_domain_rng(opts.seed, DOMAIN_TOPO);
    let mut workload_rng = derive_domain_rng(opts.seed, DOMAIN_WORKLOAD);
    let mut fault_rng = derive_domain_rng(opts.seed, DOMAIN_FAULTS);

    let mut topo = build_topology_choice(opts, is_smoke, &mut topo_rng)?;
    let faults = build_fault_plan(&opts.profile, &topo, &timing, is_smoke, &mut fault_rng);
    apply_post_fault_topology_knobs(opts, &mut topo, &faults, &mut topo_rng);
    let workload = build_workload_spec(opts, &topo, &faults, &timing, is_smoke, &mut workload_rng);

    let is_repl = topo.topology_mode == TopologyMode::Replication && topo.node_count >= 2;
    let is_cluster = topo.topology_mode == TopologyMode::Cluster && topo.node_count >= 3;
    let server_nodes: Vec<ServerNodeSpec> = (0..topo.node_count)
        .map(|idx| {
            let (initial_role, initial_primary_node, initial_slots) = if is_cluster {
                if idx < 3 {
                    (
                        InitialRole::Primary,
                        None,
                        Some(vec![CLUSTER_INITIAL_SLOTS[idx as usize]]),
                    )
                } else {
                    (InitialRole::Replica, Some(node_id_for_index(idx - 3)), None)
                }
            } else if idx == 0 {
                (InitialRole::Primary, None, None)
            } else {
                (InitialRole::Replica, Some(NODE_ID.to_owned()), None)
            };
            let mut valkey_config = topo.valkey_config.clone();
            if topo.chained_replication && idx == 2 {
                // Chained replication (P=n1 -> R1=n2 -> R2=n3): `dst-runner` honors an explicit
                // `replicaof` entry in `valkey_config` over `initial_primary_node`, while keeping
                // `initial_primary_node = Some("n1")` valid under `dst-schema`.
                let repl_port = if topo.tls_state_machine
                    || (topo.adversarial_load && topo.tls_port.is_some())
                {
                    topo.tls_port.unwrap_or(NODE_PORT)
                } else {
                    NODE_PORT
                };
                valkey_config.insert(
                    "replicaof".to_owned(),
                    vec![format!("{} {}", node_ip_for_index(1), repl_port)],
                );
            }
            ServerNodeSpec {
                node_id: node_id_for_index(idx),
                ip: node_ip_for_index(idx),
                port: NODE_PORT,
                cluster_bus_port: is_cluster.then_some(CLUSTER_BUS_PORT),
                bandwidth_mbps: 1000,
                initial_role,
                initial_primary_node,
                initial_slots,
                simdisk_enabled: true,
                auto_restart_ms: Some(AUTO_RESTART_MS),
                valkey_config,
            }
        })
        .collect();

    let mut sometimes_assertions = vec![
        SometimesAssertion {
            id: "crash_executed".to_owned(),
            min_hits_per_100_seeds: 20,
        },
        SometimesAssertion {
            id: "disk_fault_injected".to_owned(),
            min_hits_per_100_seeds: 20,
        },
        SometimesAssertion {
            id: "snapshot_verified".to_owned(),
            min_hits_per_100_seeds: 80,
        },
    ];
    if is_repl {
        sometimes_assertions.push(SometimesAssertion {
            id: "partition_applied".to_owned(),
            min_hits_per_100_seeds: 20,
        });
        sometimes_assertions.push(SometimesAssertion {
            id: "fullresync_executed".to_owned(),
            min_hits_per_100_seeds: 50,
        });
    }
    if is_cluster {
        sometimes_assertions.push(SometimesAssertion {
            id: "partition_applied".to_owned(),
            min_hits_per_100_seeds: 20,
        });
        sometimes_assertions.push(SometimesAssertion {
            id: "cluster_config_saved".to_owned(),
            min_hits_per_100_seeds: 90,
        });
        if effective_fault_classes(&opts.profile).contains(&FaultClass::SlotMigration) {
            sometimes_assertions.push(SometimesAssertion {
                id: "slot_migration_executed".to_owned(),
                min_hits_per_100_seeds: 40,
            });
        }
    }

    let schedule = FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: opts.seed,
        scenario: opts.profile.profile_id.clone(),
        topology: TopologySpec {
            mode: topo.topology_mode,
            switch_latency_us: 1000,
            simdisk: SimDiskEndpointSpec {
                ip: SIMDISK_IP.to_owned(),
                data_port: SIMDISK_DATA_PORT,
                ctrl_port: SIMDISK_CTRL_PORT,
            },
            client_ip: CLIENT_IP.to_owned(),
            nodes: server_nodes,
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: timing.fault_start_ms,
            fault_stop_ms: timing.fault_stop_ms,
            settle_ms: timing.settle_ms,
            quiesce_lead_ms: timing.quiesce_lead_ms,
            liveness_bound_ms: timing.liveness_bound_ms,
            liveness_sustain_ms: timing.liveness_sustain_ms,
            stop_time_ms: timing.stop_time_ms,
            no_quiesce: false,
        },
        expected_violations: Vec::new(),
        sometimes_assertions,
        atoms: faults.atoms,
    };

    validate_pair(&workload, &schedule)
        .map_err(|err| format!("generated invalid run for seed {}: {err}", opts.seed))?;

    let coverage = SwarmCoverageDims {
        persistence_mode: topo.persistence_mode,
        io_threads: topo.io_threads,
        bg_op: faults.bg_op,
        eviction_mode: topo.eviction_mode,
        active_fault_classes: faults.active_fault_classes,
        encoding_churn: topo.encoding_churn,
        lazyfree_mode: topo.lazyfree_mode,
        activedefrag: topo.activedefrag,
        aof_timestamp: topo.aof_timestamp,
        min_replicas_to_write: topo.min_replicas_to_write,
        chained_replication: topo.chained_replication,
        hash_field_expiry: topo.hash_field_expiry,
        scripting_functions: topo.scripting_functions,
        blocking_and_pause: topo.blocking_and_pause,
        extended_types: topo.extended_types,
        side_effects_completeness: topo.side_effects_completeness,
        acl_durability: topo.acl_durability,
        tls_state_machine: topo.tls_state_machine,
        dynamic_tx_lua: topo.dynamic_tx_lua,
        adversarial_load: topo.adversarial_load,
    };

    Ok(GeneratedRun {
        workload,
        schedule,
        coverage,
        plugins: opts.profile.plugins.clone(),
        planted_bug: None,
    })
}
