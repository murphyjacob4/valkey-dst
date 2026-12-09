// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Deterministic swarm workload and fault-schedule generator (`dst-gen`) driven purely
//! by declarative Profile JSON Schema (`FeatureWorkloadProfile`).
//!
//! Uses keyed domain-separated `ChaCha8Rng` streams via SHA-256
//! (`(seed_le, domain_tag, kind, item_id)`) and strictly integer arithmetic so:
//! - identical `(seed, profile, overrides)` inputs produce byte-identical `workload.json`
//!   and `fault_schedule.json` across platforms, and
//! - adding, removing, or reordering unrelated JSON packs/axes does not perturb random
//!   decisions for other items on the same seed.

use crate::profile::{
    effective_fault_classes, effective_io_threads, effective_persistence_modes, validate_profile,
};
use crate::profile_schema::{
    known_bugs, BootstrapPhase, ConditionExpr, ConfigAxisStage, ConfigAxisVariant,
    DirectorActionSchedule, PoolTlsMode, ProfileDirectorAction, ProfileObserverSpec,
    ProfileTrafficPhaseSpec, SampledChoice, SampledChoiceSpec, SampledDisconnectSpec, SampledInt,
    SampledIntSpec, SampledPipelineSpec, SampledVar, SampledVarSpec, SymbolicEndpoint,
    SymbolicFaultTarget, SymbolicWorkerTarget, TimingPreset, TopologyLayout, TrafficPhaseWindow,
    WeightOp, WeightedChoice,
};
use crate::{
    FaultClass, FeatureWorkloadProfile, GenOptions, GeneratedRun, KeyspaceActivation,
    PersistenceMode, SwarmCoverageDims,
};
use dst_schema::{
    validate_pair, AbruptDisconnectSpec, ArgExpr, AtomTrigger, AtomWindow, BootstrapSpec,
    ChainPoint, ClientDirectiveSpec, ClientNodeEndpoint, ClientTrackingMode, ClockTarget,
    CommandTemplate, CrashPolicy, DisconnectMechanism, DiskEventPhase, DiskOpKind,
    EndpointSelector, ErrorDirtyBehavior, FaultAction, FaultAtom, FaultNodeRef, FaultSchedule,
    InitCmdSpec, InitialRole, InjectedErrno, KeySlotSpec, KeyspaceSpec, LifecycleTransition,
    LinkDirection, NodeRoleHint, ObserverPoolSpec, PartitionDropMode, PartitionEndpoint,
    PartitionLinkRule, PipelineSpec, PortFilter, PreExecErrorRules, PreloadHashTagMode,
    PreloadSpec, QuiesceEnvelope, RedirectMode, RedirectPolicy, ReleaseOrder, ServerNodeSpec,
    SimDiskEndpointSpec, SocketIoFaultMode, SometimesAssertion, TemplateWeight, TlsFaultPoolSpec,
    TopologyMode, TopologySpec, TrafficPhaseSpec, WorkerPoolSpec, WorkerTargetPolicy, WorkloadSpec,
    WorkloadTiming, SCHEMA_VERSION_V1,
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
const CLUSTER_BUS_PORT: u16 = NODE_PORT + 10_000;
const SIMDISK_IP: &str = "11.0.0.100";
const SIMDISK_DATA_PORT: u16 = 19001;
const SIMDISK_CTRL_PORT: u16 = 19002;
const CLIENT_IP: &str = "11.0.0.10";
const AUTO_RESTART_MS: u64 = 600;

/// Active hash slots for 3-shard clusters overlapping [`CLUSTER_MIGRATION_RANGES_3`].
const CLUSTER_ACTIVE_SLOTS_3: &[u16] = &[
    0, 64, 100, 1024, 5460, 5461, 5500, 6000, 10922, 10923, 11000, 16383,
];

/// Default 3-shard slot ranges covering all 16,384 hash slots.
const CLUSTER_INITIAL_SLOTS_3: &[[u16; 2]] = &[[0, 5460], [5461, 10922], [10923, 16383]];

/// All 9 eviction modes explored by the swarm generator.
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

/// Derives an independent 256-bit `ChaCha8Rng` stream from `(seed, domain, kind, id)`.
pub(crate) fn derive_keyed_rng(seed: u64, domain: &str, kind: &str, id: &str) -> ChaCha8Rng {
    let mut hasher = Sha256::new();
    hasher.update(seed.to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update([0u8]);
    hasher.update(kind.as_bytes());
    hasher.update([0u8]);
    hasher.update(id.as_bytes());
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

fn rng_range_i64(rng: &mut ChaCha8Rng, lo: i64, hi: i64) -> i64 {
    if lo >= hi {
        return lo;
    }
    let span = (hi as i128 - lo as i128) as u64;
    let off = if span == u64::MAX {
        rng.next_u64()
    } else {
        rng_below(rng, span + 1)
    };
    (lo as i128 + off as i128) as i64
}

fn rng_pct(rng: &mut ChaCha8Rng, pct: u8) -> bool {
    rng_below(rng, 100) < pct as u64
}

fn rng_choose<'a, T>(rng: &mut ChaCha8Rng, slice: &'a [T]) -> &'a T {
    &slice[rng_usize(rng, slice.len())]
}

fn rng_weighted<'a, T>(
    rng: &mut ChaCha8Rng,
    items: &'a [T],
    weight_fn: impl Fn(&T) -> u32,
) -> Option<&'a T> {
    let total: u64 = items.iter().map(|i| weight_fn(i) as u64).sum();
    if total == 0 {
        return None;
    }
    let mut pick = rng_below(rng, total);
    for item in items {
        let w = weight_fn(item) as u64;
        if w == 0 {
            continue;
        }
        if pick < w {
            return Some(item);
        }
        pick -= w;
    }
    items.last()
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

fn sample_u32(rng: &mut ChaCha8Rng, spec: &SampledInt<u32>, node_count: u32) -> u32 {
    match spec {
        SampledInt::Fixed(v) => *v,
        SampledInt::Spec(SampledIntSpec::Range { min, max }) => {
            rng_range_u64(rng, *min as u64, *max as u64) as u32
        }
        SampledInt::Spec(SampledIntSpec::OneOf { choices }) => {
            rng_weighted(rng, choices, |c| c.weight)
                .map(|c| c.value)
                .unwrap_or(0)
        }
        SampledInt::Spec(SampledIntSpec::PerReplica { max }) => {
            node_count.saturating_sub(1).min(*max).max(1)
        }
    }
}

fn sample_u8(rng: &mut ChaCha8Rng, spec: &SampledInt<u8>, node_count: u32) -> u8 {
    match spec {
        SampledInt::Fixed(v) => *v,
        SampledInt::Spec(SampledIntSpec::Range { min, max }) => {
            rng_range_u64(rng, *min as u64, *max as u64) as u8
        }
        SampledInt::Spec(SampledIntSpec::OneOf { choices }) => {
            rng_weighted(rng, choices, |c| c.weight)
                .map(|c| c.value)
                .unwrap_or(0)
        }
        SampledInt::Spec(SampledIntSpec::PerReplica { max }) => {
            node_count.saturating_sub(1).min(*max as u32).max(1) as u8
        }
    }
}

fn sample_choice<T: Clone>(rng: &mut ChaCha8Rng, spec: &SampledChoice<T>) -> T {
    match spec {
        SampledChoice::Fixed(v) => v.clone(),
        SampledChoice::Spec(SampledChoiceSpec::OneOf { choices }) => {
            rng_weighted(rng, choices, |c| c.weight)
                .expect("validated one_of must have weight > 0")
                .value
                .clone()
        }
    }
}

fn sample_pipeline(
    rng: &mut ChaCha8Rng,
    spec: &SampledPipelineSpec,
    node_count: u32,
) -> PipelineSpec {
    if spec.enabled_prob_pct == 0
        || (spec.enabled_prob_pct < 100 && !rng_pct(rng, spec.enabled_prob_pct))
    {
        return PipelineSpec {
            prob_pct: 0,
            min_depth: 2,
            max_depth: 2,
        };
    }
    let min_d = sample_u8(rng, &spec.min_depth, node_count).max(1);
    let max_d = sample_u8(rng, &spec.max_depth, node_count).max(min_d);
    PipelineSpec {
        prob_pct: sample_u8(rng, &spec.prob_pct, node_count),
        min_depth: min_d,
        max_depth: max_d,
    }
}

fn sample_disconnect(
    rng: &mut ChaCha8Rng,
    spec: &SampledDisconnectSpec,
    churn_active: bool,
    node_count: u32,
) -> AbruptDisconnectSpec {
    let prob = if churn_active {
        spec.when_churn_prob_pct
            .as_ref()
            .map(|s| sample_u8(rng, s, node_count))
            .unwrap_or_else(|| sample_u8(rng, &spec.prob_pct, node_count))
    } else {
        sample_u8(rng, &spec.prob_pct, node_count)
    };
    AbruptDisconnectSpec {
        prob_pct: prob,
        mechanism: spec.mechanism,
        delay_after_send_us: spec.delay_after_send_us,
    }
}

fn node_id_for_index(idx: u32) -> String {
    format!("n{}", idx + 1)
}

fn node_ip_for_index(idx: u32) -> String {
    format!("11.0.0.{}", idx + 1)
}

fn cluster_initial_slots(shards: u32) -> Vec<[u16; 2]> {
    if shards == 3 {
        return CLUSTER_INITIAL_SLOTS_3.to_vec();
    }
    (0..shards)
        .map(|i| {
            let lo = ((i * 16_384) / shards) as u16;
            let hi = ((((i + 1) * 16_384) / shards) - 1) as u16;
            [lo, hi]
        })
        .collect()
}

fn cluster_active_slots(shards: u32) -> Vec<u16> {
    if shards == 3 {
        return CLUSTER_ACTIVE_SLOTS_3.to_vec();
    }
    let mut out = Vec::new();
    for [lo, hi] in cluster_initial_slots(shards) {
        out.push(lo);
        if lo + 64 < hi {
            out.push(lo + 64);
        }
        if lo + 100 < hi {
            out.push(lo + 100);
        }
        out.push(hi);
    }
    out
}

fn cluster_migration_ranges(shards: u32) -> Vec<(String, String, u16, u16)> {
    let ranges = cluster_initial_slots(shards);
    (0..shards)
        .map(|s| {
            let src = node_id_for_index(s);
            let dst = node_id_for_index((s + 1) % shards);
            let [lo, hi] = ranges[s as usize];
            let end = if shards == 3 && s == 0 {
                128
            } else {
                lo.saturating_add(127).min(hi)
            };
            (src, dst, lo, end)
        })
        .collect()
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
    preset: TimingPreset,
    duration_ms_override: Option<u64>,
) -> Result<TimingParams, String> {
    let base = match preset {
        TimingPreset::Smoke => TimingParams {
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
        },
        TimingPreset::Cluster => TimingParams {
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
        },
        TimingPreset::Default => TimingParams {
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
        },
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

fn config_last_value<'a>(cfg: &'a BTreeMap<String, Vec<String>>, key: &str) -> Option<&'a str> {
    cfg.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .and_then(|(_, vals)| vals.last())
        .map(String::as_str)
}

fn has_conf_override(profile: &FeatureWorkloadProfile, key: &str) -> bool {
    profile
        .server_conf_overrides
        .keys()
        .any(|k| k.eq_ignore_ascii_case(key))
}

/// Runtime evaluation context built incrementally across Phases 1..=4 for [`ConditionExpr`].
struct EvalContext<'a> {
    profile: &'a FeatureWorkloadProfile,
    layout: TopologyLayout,
    io_threads: u32,
    persistence_mode: PersistenceMode,
    appendonly: bool,
    appendfsync: String,
    eviction_active: bool,
    tls_enabled: bool,
    axis_values: BTreeMap<String, String>,
    // Phase 2
    bg_op: Option<String>,
    active_fault_classes: BTreeSet<FaultClass>,
    may_toggle_fsync_non_always: bool,
    // Phase 3
    preload_allowed: Option<bool>,
    active_keyspaces: BTreeSet<String>,
}

impl<'a> EvalContext<'a> {
    fn matches(&self, cond: &ConditionExpr) -> bool {
        if !cond.topology_in.is_empty() && !cond.topology_in.contains(&self.layout.topology_mode())
        {
            return false;
        }
        if !cond.layout_in.is_empty() && !cond.layout_in.contains(&self.layout.kind()) {
            return false;
        }
        let nc = self.layout.node_count();
        if let Some(min_n) = cond.min_nodes {
            if nc < min_n {
                return false;
            }
        }
        if let Some(max_n) = cond.max_nodes {
            if nc > max_n {
                return false;
            }
        }
        if let Some(min_io) = cond.min_io_threads {
            if self.io_threads < min_io {
                return false;
            }
        }
        if !cond.persistence_in.is_empty() && !cond.persistence_in.contains(&self.persistence_mode)
        {
            return false;
        }
        if let Some(aof) = cond.appendonly {
            if self.appendonly != aof {
                return false;
            }
        }
        if !cond.appendfsync_in.is_empty()
            && !cond
                .appendfsync_in
                .iter()
                .any(|f| f.eq_ignore_ascii_case(&self.appendfsync))
        {
            return false;
        }
        if let Some(v) = cond.may_toggle_fsync_non_always {
            if self.may_toggle_fsync_non_always != v {
                return false;
            }
        }
        if let Some(v) = cond.tls_enabled {
            if self.tls_enabled != v {
                return false;
            }
        }
        if let Some(v) = cond.eviction_active {
            if self.eviction_active != v {
                return false;
            }
        }
        if let Some(v) = cond.preload_allowed {
            if self.preload_allowed != Some(v) {
                return false;
            }
        }
        if !cond.bg_op_in.is_empty() {
            let Some(ref bg) = self.bg_op else {
                return false;
            };
            if !cond.bg_op_in.iter().any(|b| b == bg) {
                return false;
            }
        }
        for req in &cond.require_axes {
            if !self.axis_matches(req) {
                return false;
            }
        }
        for forb in &cond.forbid_axes {
            if self.axis_matches(forb) {
                return false;
            }
        }
        for fc in &cond.require_fault_classes {
            if !self.active_fault_classes.contains(fc) {
                return false;
            }
        }
        for fc in &cond.forbid_fault_classes {
            if self.active_fault_classes.contains(fc) {
                return false;
            }
        }
        for ks in &cond.require_keyspaces {
            if !self.active_keyspaces.contains(ks) {
                return false;
            }
        }
        for ks in &cond.forbid_keyspaces {
            if self.active_keyspaces.contains(ks) {
                return false;
            }
        }
        for pack in &cond.require_packs {
            if !self.has_pack(pack) {
                return false;
            }
        }
        for pack in &cond.forbid_packs {
            if self.has_pack(pack) {
                return false;
            }
        }
        for bug in &cond.require_known_bugs {
            if !self.profile.allows_bug(bug) {
                return false;
            }
        }
        for bug in &cond.forbid_known_bugs {
            if self.profile.allows_bug(bug) {
                return false;
            }
        }
        if !cond.any_of.is_empty() && !cond.any_of.iter().any(|sub| self.matches(sub)) {
            return false;
        }
        if let Some(neg) = &cond.not {
            if self.matches(neg) {
                return false;
            }
        }
        true
    }

    fn matches_opt(&self, cond: Option<&ConditionExpr>) -> bool {
        cond.is_none_or(|c| self.matches(c))
    }

    fn axis_matches(&self, expr: &str) -> bool {
        if let Some((axis_id, variant)) = expr.split_once('=') {
            self.axis_values.get(axis_id).is_some_and(|v| v == variant)
        } else {
            self.axis_values.get(expr).is_some_and(|v| v != "off")
        }
    }

    fn has_pack(&self, pack: &str) -> bool {
        self.profile.resolved_packs.contains(pack) || self.profile.profile_id == pack
    }
}

/// Evaluates all `config_axes` belonging to `stage`, mutating `valkey_config` and `ctx.axis_values`.
fn apply_config_axes(
    seed: u64,
    profile: &FeatureWorkloadProfile,
    stage: ConfigAxisStage,
    cfg: &mut BTreeMap<String, Vec<String>>,
    ctx: &mut EvalContext<'_>,
) {
    for axis in &profile.config_axes {
        if axis.stage != stage {
            continue;
        }
        if !axis.enabled {
            ctx.axis_values.insert(axis.id.clone(), "off".to_owned());
            continue;
        }
        if axis
            .skip_if_conf_overridden
            .iter()
            .any(|k| has_conf_override(profile, k))
        {
            ctx.axis_values.insert(axis.id.clone(), "off".to_owned());
            continue;
        }
        if !ctx.matches_opt(axis.when.as_ref()) {
            ctx.axis_values.insert(axis.id.clone(), "off".to_owned());
            continue;
        }

        let mut rng = derive_keyed_rng(seed, DOMAIN_TOPO, "config_axis", &axis.id);
        let active =
            axis.prob_pct >= 100 || (axis.prob_pct > 0 && rng_pct(&mut rng, axis.prob_pct));
        if !active {
            ctx.axis_values.insert(axis.id.clone(), "off".to_owned());
            continue;
        }

        let eligible: Vec<&ConfigAxisVariant> = axis
            .variants
            .iter()
            .filter(|v| v.weight > 0 && ctx.matches_opt(v.when.as_ref()))
            .collect();
        let Some(&variant) = rng_weighted(&mut rng, &eligible, |v| v.weight) else {
            ctx.axis_values.insert(axis.id.clone(), "off".to_owned());
            continue;
        };

        for (k, vals) in &variant.conf {
            cfg.insert(k.clone(), vals.clone());
        }
        if !variant.conf_sampled.is_empty() {
            let mut drawn: Vec<(String, String, &SampledChoice<String>)> = variant
                .conf_sampled
                .iter()
                .map(|(k, spec)| (k.clone(), sample_choice(&mut rng, spec), spec))
                .collect();
            if variant.ensure_non_uniform && drawn.len() >= 2 {
                let first = drawn[0].1.clone();
                if drawn.iter().all(|(_, v, _)| v == &first) {
                    let flip_idx = rng_usize(&mut rng, drawn.len());
                    if let SampledChoice::Spec(SampledChoiceSpec::OneOf { choices }) =
                        drawn[flip_idx].2
                    {
                        if let Some(alt) = choices.iter().find(|c| c.value != first) {
                            drawn[flip_idx].1 = alt.value.clone();
                        }
                    }
                }
            }
            for (k, val, _) in drawn {
                cfg.insert(k, vec![val]);
            }
        }
        ctx.axis_values.insert(axis.id.clone(), variant.id.clone());

        // Keep ctx.tls_enabled live so subsequent axes (like `tls_replication`) can depend on it.
        if config_last_value(cfg, "tls-port")
            .and_then(|s| s.trim().parse::<u16>().ok())
            .is_some_and(|p| p > 0)
        {
            ctx.tls_enabled = true;
        }
    }
}

struct TopoChoice {
    layout: TopologyLayout,
    persistence_mode: PersistenceMode,
    io_threads: u32,
    eviction_mode: String,
    initial_appendonly: bool,
    initial_appendfsync: String,
    tls_port: Option<u16>,
    tls_replication: bool,
    valkey_config: BTreeMap<String, Vec<String>>,
}

fn build_phase1_topology<'a>(
    opts: &'a GenOptions,
) -> Result<(TopoChoice, EvalContext<'a>), String> {
    let profile = &opts.profile;
    let layouts = profile.effective_layouts();
    let mut layout_rng = derive_keyed_rng(opts.seed, DOMAIN_TOPO, "core", "layout");
    let layout = rng_weighted(&mut layout_rng, &layouts, |l| l.weight)
        .expect("validated topology layouts must have weight > 0")
        .layout
        .clone();

    let modes = effective_persistence_modes(profile);
    let mut pm_rng = derive_keyed_rng(opts.seed, DOMAIN_TOPO, "core", "persistence");
    let persistence_mode = *rng_choose(&mut pm_rng, &modes);

    let mut io_rng = derive_keyed_rng(opts.seed, DOMAIN_TOPO, "core", "io_threads");
    let io_threads = match opts.io_threads_override {
        Some(n) if (1..=64).contains(&n) => n,
        Some(n) => {
            return Err(format!("invalid io_threads_override={n} (expected 1..=64)"));
        }
        None => {
            let choices = effective_io_threads(profile);
            *rng_choose(&mut io_rng, &choices)
        }
    };

    // Stratify eviction mode uniformly across consecutive seeds so short sweeps hit all policies evenly.
    let ev_pool: Vec<&str> = if profile.persistence.eviction_modes.is_empty() {
        EVICTION_MODES.to_vec()
    } else {
        profile
            .persistence
            .eviction_modes
            .iter()
            .map(String::as_str)
            .collect()
    };
    let eviction_mode = ev_pool[(opts.seed % ev_pool.len() as u64) as usize].to_owned();

    let mut pre_rng = derive_keyed_rng(opts.seed, DOMAIN_TOPO, "core", "preamble");
    let preamble_yes = match persistence_mode {
        PersistenceMode::HybridAofRdb => true,
        _ => rng_pct(&mut pre_rng, 50),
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

    let (initial_appendonly, initial_appendfsync) = match persistence_mode {
        PersistenceMode::AofAlways => {
            cfg.insert("appendonly".to_owned(), vec!["yes".to_owned()]);
            cfg.insert("appendfsync".to_owned(), vec!["always".to_owned()]);
            cfg.insert(
                "aof-use-rdb-preamble".to_owned(),
                vec![if preamble_yes { "yes" } else { "no" }.to_owned()],
            );
            (true, "always".to_owned())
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
            let fsync = if rng_pct(&mut pm_rng, 50) {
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
            let fsync = if rng_pct(&mut pm_rng, 50) {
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

    let eviction_maxmemory = profile
        .persistence
        .eviction_maxmemory
        .as_deref()
        .unwrap_or_else(|| {
            if layout.topology_mode() == TopologyMode::Cluster {
                "8mb"
            } else {
                "4mb"
            }
        });
    if eviction_mode == "none" {
        cfg.insert("maxmemory".to_owned(), vec!["0".to_owned()]);
    } else {
        cfg.insert("maxmemory".to_owned(), vec![eviction_maxmemory.to_owned()]);
        cfg.insert("maxmemory-policy".to_owned(), vec![eviction_mode.clone()]);
    }

    // Topology-intrinsic base directives
    if layout.topology_mode() == TopologyMode::Cluster {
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
    }
    if matches!(
        layout.topology_mode(),
        TopologyMode::Replication | TopologyMode::Cluster
    ) {
        cfg.insert("repl-ping-replica-period".to_owned(), vec!["1".to_owned()]);
        cfg.insert("repl-timeout".to_owned(), vec!["2".to_owned()]);
        cfg.insert("replica-read-only".to_owned(), vec!["yes".to_owned()]);
        cfg.insert(
            "replica-serve-stale-data".to_owned(),
            vec!["yes".to_owned()],
        );
        cfg.insert("repl-diskless-sync-delay".to_owned(), vec!["0".to_owned()]);
    }

    let mut ctx = EvalContext {
        profile,
        layout: layout.clone(),
        io_threads,
        persistence_mode,
        appendonly: initial_appendonly,
        appendfsync: initial_appendfsync.clone(),
        eviction_active: eviction_mode != "none",
        tls_enabled: false,
        axis_values: BTreeMap::new(),
        bg_op: None,
        active_fault_classes: BTreeSet::new(),
        may_toggle_fsync_non_always: false,
        preload_allowed: None,
        active_keyspaces: BTreeSet::new(),
    };

    // Apply all PreFault config_axes deterministically via keyed sub-RNGs.
    apply_config_axes(
        opts.seed,
        profile,
        ConfigAxisStage::PreFault,
        &mut cfg,
        &mut ctx,
    );

    // Apply static server_conf_overrides (always win over PreFault axes).
    for (k, vals) in &profile.server_conf_overrides {
        cfg.insert(k.clone(), vals.clone());
    }

    let eff_tls_port = config_last_value(&cfg, "tls-port")
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0);
    let eff_tls_repl = eff_tls_port.is_some()
        && config_last_value(&cfg, "tls-replication")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("yes"));
    let eff_appendonly = config_last_value(&cfg, "appendonly")
        .map(|s| s.eq_ignore_ascii_case("yes"))
        .unwrap_or(initial_appendonly);
    let eff_appendfsync = config_last_value(&cfg, "appendfsync")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or(initial_appendfsync);
    let eff_eviction_mode = if config_last_value(&cfg, "maxmemory").is_some_and(|m| m.trim() == "0")
    {
        "none".to_owned()
    } else if let Some(pol) = config_last_value(&cfg, "maxmemory-policy") {
        pol.to_ascii_lowercase()
    } else {
        eviction_mode
    };

    ctx.appendonly = eff_appendonly;
    ctx.appendfsync = eff_appendfsync.clone();
    ctx.eviction_active = eff_eviction_mode != "none";
    ctx.tls_enabled = eff_tls_port.is_some();

    let topo = TopoChoice {
        layout,
        persistence_mode,
        io_threads,
        eviction_mode: eff_eviction_mode,
        initial_appendonly: eff_appendonly,
        initial_appendfsync: eff_appendfsync,
        tls_port: eff_tls_port,
        tls_replication: eff_tls_repl,
        valkey_config: cfg,
    };

    Ok((topo, ctx))
}

struct FaultPlan {
    bg_op: String,
    active_fault_classes: Vec<FaultClass>,
    atoms: Vec<FaultAtom>,
    may_toggle_fsync_non_always: bool,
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

fn resolve_fault_target(target: &SymbolicFaultTarget, is_multi: bool) -> FaultNodeRef {
    match target {
        SymbolicFaultTarget::Primary => {
            if is_multi {
                FaultNodeRef::CurrentRole {
                    role: InitialRole::Primary,
                }
            } else {
                FaultNodeRef::Node {
                    node_id: NODE_ID.to_owned(),
                }
            }
        }
        SymbolicFaultTarget::Replica => FaultNodeRef::CurrentRole {
            role: InitialRole::Replica,
        },
        SymbolicFaultTarget::AnyServer => {
            if is_multi {
                FaultNodeRef::AnyServer
            } else {
                FaultNodeRef::Node {
                    node_id: NODE_ID.to_owned(),
                }
            }
        }
        SymbolicFaultTarget::Node { node_id } => FaultNodeRef::Node {
            node_id: node_id.clone(),
        },
    }
}

fn substitute_vars(template: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = template.to_owned();
    for (k, v) in vars {
        out = out.replace(&format!("{{var:{k}}}"), v);
    }
    out
}

fn sample_action_vars(
    act: &ProfileDirectorAction,
    rng: &mut ChaCha8Rng,
    used_unique: &mut BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, String> {
    let mut drawn = BTreeMap::new();
    for (name, spec) in &act.vars {
        let val = match spec {
            SampledVar::Fixed(s) => s.clone(),
            SampledVar::Spec(SampledVarSpec::Range { min, max }) => {
                rng_range_i64(rng, *min, *max).to_string()
            }
            SampledVar::Spec(SampledVarSpec::OneOf {
                choices,
                unique_across_atoms,
            }) => {
                if *unique_across_atoms {
                    let used = used_unique.entry(name.clone()).or_default();
                    let unused: Vec<&WeightedChoice<String>> = choices
                        .iter()
                        .filter(|c| c.weight > 0 && !used.contains(&c.value))
                        .collect();
                    let chosen = if !unused.is_empty() {
                        rng_weighted(rng, &unused, |c| c.weight)
                            .map(|c| c.value.clone())
                            .unwrap_or_default()
                    } else {
                        rng_weighted(rng, choices, |c| c.weight)
                            .map(|c| c.value.clone())
                            .unwrap_or_default()
                    };
                    used.insert(chosen.clone());
                    chosen
                } else {
                    rng_weighted(rng, choices, |c| c.weight)
                        .map(|c| c.value.clone())
                        .unwrap_or_default()
                }
            }
        };
        drawn.insert(name.clone(), val);
    }
    drawn
}

fn render_director_pipeline(
    act: &ProfileDirectorAction,
    rng: &mut ChaCha8Rng,
    vars: &BTreeMap<String, String>,
) -> Vec<Vec<String>> {
    let raw = if !act.pipelines.is_empty() {
        rng_weighted(rng, &act.pipelines, |p| p.weight)
            .map(|p| p.pipeline.as_slice())
            .unwrap_or(&[])
    } else {
        act.pipeline.as_slice()
    };
    raw.iter()
        .map(|cmd| cmd.iter().map(|arg| substitute_vars(arg, vars)).collect())
        .collect()
}

fn sample_undo_ms(
    act: &ProfileDirectorAction,
    rng: &mut ChaCha8Rng,
    vars: &BTreeMap<String, String>,
) -> Option<u64> {
    let spec = act.undo_after_ms.as_ref()?;
    if spec.prob_pct == 0 || (spec.prob_pct < 100 && !rng_pct(rng, spec.prob_pct)) {
        return None;
    }
    let mut max_ms = spec.max_ms;
    if let Some((ref var_name, delta)) = spec.max_var_minus {
        if let Some(v) = vars.get(var_name).and_then(|s| s.parse::<u64>().ok()) {
            max_ms = v.saturating_sub(delta).clamp(spec.min_ms, spec.max_ms);
        }
    }
    Some(rng_range_u64(rng, spec.min_ms, max_ms.max(spec.min_ms)))
}

fn try_custom_disk_target(
    seed: u64,
    fc: FaultClass,
    ctx: &EvalContext<'_>,
) -> Option<(Vec<DiskOpKind>, String, bool)> {
    for rule in &ctx.profile.faults.disk_fault_targets {
        if !rule.fault_classes.contains(&fc) || !ctx.matches_opt(rule.when.as_ref()) {
            continue;
        }
        let mut rng = derive_keyed_rng(
            seed,
            DOMAIN_FAULTS,
            "disk_target",
            &format!("{}:{fc:?}", rule.id),
        );
        if rule.prob_pct == 0 || (rule.prob_pct < 100 && !rng_pct(&mut rng, rule.prob_pct)) {
            continue;
        }
        let eligible: Vec<_> = rule
            .choices
            .iter()
            .filter(|c| c.weight > 0 && ctx.matches_opt(c.when.as_ref()))
            .collect();
        if let Some(&ch) = rng_weighted(&mut rng, &eligible, |c| c.weight) {
            return Some((ch.ops.clone(), ch.path_glob.clone(), ch.holds_sync));
        }
    }
    None
}

fn build_phase2_fault_plan(
    seed: u64,
    profile: &FeatureWorkloadProfile,
    topo: &TopoChoice,
    timing: &TimingParams,
    ctx: &mut EvalContext<'_>,
) -> FaultPlan {
    let mut rng = derive_keyed_rng(seed, DOMAIN_FAULTS, "core", "fault_plan");
    let node_count = topo.layout.node_count();
    let mode = topo.layout.topology_mode();
    let is_repl = mode == TopologyMode::Replication && node_count >= 2;
    let is_cluster = mode == TopologyMode::Cluster && node_count >= 3;
    let is_multi = is_repl || is_cluster;
    let cluster_has_replicas = topo.layout.cluster_shards().is_some_and(|(_, rps)| rps > 0);
    let is_smoke = profile.effective_timing_preset() == TimingPreset::Smoke;

    let raw_classes = effective_fault_classes(profile, mode);
    let mut allowed: BTreeSet<FaultClass> = BTreeSet::new();
    for fc in raw_classes {
        if fc == FaultClass::BackgroundRewrite && !topo.initial_appendonly {
            continue;
        }
        if fc == FaultClass::ForceFullresync && !is_repl {
            continue;
        }
        if fc == FaultClass::SlotMigration && !is_cluster {
            continue;
        }
        if fc == FaultClass::RolePromotion && !(is_repl || (is_cluster && cluster_has_replicas)) {
            continue;
        }
        if !is_multi && is_replication_only_class(fc) {
            continue;
        }
        allowed.insert(fc);
    }
    if !allowed.iter().any(|&fc| is_crash_class(fc)) {
        allowed.remove(&FaultClass::RecoveryIoError);
    }

    // 1. Choose background op mode consistently with allowed classes and persistence mode.
    let mut bg_choices: Vec<&str> = vec!["none"];
    if allowed.contains(&FaultClass::BackgroundSave) {
        bg_choices.push("bgsave");
    }
    if allowed.contains(&FaultClass::BackgroundRewrite) && topo.initial_appendonly {
        bg_choices.push("bgrewriteaof");
    }
    let bg_op = (*rng_choose(&mut rng, &bg_choices)).to_owned();
    ctx.bg_op = Some(bg_op.clone());

    // 2. Select target_count distinct fault classes.
    let target_count: usize = if let Some(ref tc) = profile.faults.target_atom_count {
        sample_u32(&mut rng, tc, node_count).clamp(1, 8) as usize
    } else if is_smoke {
        rng_range_u64(&mut rng, 2, 4) as usize
    } else {
        rng_range_u64(&mut rng, 3, 5) as usize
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

    if topo.persistence_mode == PersistenceMode::DynamicToggle
        && allowed.contains(&FaultClass::AdminReconfig)
        && rng_pct(&mut rng, 65)
        && chosen.len() < target_count
    {
        chosen.push(FaultClass::AdminReconfig);
        chosen_set.insert(FaultClass::AdminReconfig);
    }

    let disk_pool: Vec<FaultClass> = allowed
        .iter()
        .copied()
        .filter(|&fc| is_disk_class(fc) && !chosen_set.contains(&fc))
        .collect();
    if !disk_pool.is_empty() && chosen.len() < target_count && rng_pct(&mut rng, 65) {
        let pick = *rng_choose(&mut rng, &disk_pool);
        chosen.push(pick);
        chosen_set.insert(pick);
    }

    let crash_pool: Vec<FaultClass> = allowed
        .iter()
        .copied()
        .filter(|&fc| is_crash_class(fc) && !chosen_set.contains(&fc))
        .collect();
    if !crash_pool.is_empty() && chosen.len() < target_count && rng_pct(&mut rng, 65) {
        let pick = *rng_choose(&mut rng, &crash_pool);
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
        if !part_pool.is_empty() && chosen.len() < target_count && rng_pct(&mut rng, 65) {
            let pick = *rng_choose(&mut rng, &part_pool);
            chosen.push(pick);
            chosen_set.insert(pick);
        }
    }

    // Declarative profile fault-class biases (e.g., SlotMigration, RolePromotion, ClockJump, SocketIoFault).
    for bias in &profile.faults.bias_classes {
        if chosen.len() >= target_count {
            break;
        }
        if !ctx.matches_opt(bias.when.as_ref()) {
            continue;
        }
        let pool: Vec<FaultClass> = bias
            .classes
            .iter()
            .copied()
            .filter(|fc| allowed.contains(fc) && !chosen_set.contains(fc))
            .collect();
        if pool.is_empty() {
            continue;
        }
        let mut brng = derive_keyed_rng(seed, DOMAIN_FAULTS, "fault_bias", &bias.id);
        if bias.prob_pct >= 100 || (bias.prob_pct > 0 && rng_pct(&mut brng, bias.prob_pct)) {
            let pick = *rng_choose(&mut brng, &pool);
            chosen.push(pick);
            chosen_set.insert(pick);
        }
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
    rng_shuffle(&mut rng, &mut remaining);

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

    if chosen_set.contains(&FaultClass::RecoveryIoError) && crash_count == 0 {
        let allowed_crashes: Vec<FaultClass> = allowed
            .iter()
            .copied()
            .filter(|&fc| is_crash_class(fc))
            .collect();
        if let Some(&crash_fc) =
            (!allowed_crashes.is_empty()).then(|| rng_choose(&mut rng, &allowed_crashes))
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

    ctx.active_fault_classes = chosen_set.clone();

    let allow_bug2 = profile.allows_bug(known_bugs::BUG2_FSYNC_DIR_EIO_BGREWRITE);
    let allow_bug5 = profile.allows_bug(known_bugs::BUG5_EVERYSEC_FSYNC_DISCARD_DIRTY);
    let allow_bug6 = profile.allows_bug(known_bugs::BUG6_EVERYSEC_BGREWRITE_TORN_INCR);
    let allow_bug7 = profile.allows_bug(known_bugs::BUG7_EVERYSEC_FSYNC_MISCONF_DEADLOCK);

    let may_be_non_always =
        topo.initial_appendfsync != "always" || chosen_set.contains(&FaultClass::AdminReconfig);
    let block_everysec_bgrewrite_torn_incr = !allow_bug6
        && topo.initial_appendonly
        && chosen_set.contains(&FaultClass::BackgroundRewrite)
        && chosen_set.contains(&FaultClass::CrashUnsyncedPrefix)
        && may_be_non_always;

    let admin_before_bg = rng_pct(&mut rng, 40);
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

    let admin_pool_actions: Vec<&ProfileDirectorAction> = profile
        .faults
        .director_actions
        .iter()
        .filter(|a| {
            matches!(a.schedule, DirectorActionSchedule::AdminReconfigPool { .. })
                && ctx.matches_opt(a.when.as_ref())
        })
        .collect();

    let mut atoms: Vec<FaultAtom> = Vec::with_capacity(chosen.len());
    let mut may_toggle_fsync_non_always = false;
    let mut bg_atom_id: Option<u32> = None;
    let mut unsynced_crash_before_bg_id: Option<u32> = None;
    let mut disk_stall_id: Option<u32> = None;
    let mut disk_stall_fdatasync = false;
    let mut prev_crash_id: Option<u32> = None;
    let mut slot_migration_info: Option<(u32, String, String)> = None;
    let mut crashed_cluster_shards: BTreeSet<u32> = BTreeSet::new();
    let mut used_extra_action = false;

    let cluster_shards = topo.layout.cluster_shards().map(|(s, _)| s).unwrap_or(3);
    let cluster_mig_ranges = if is_cluster {
        cluster_migration_ranges(cluster_shards)
    } else {
        Vec::new()
    };

    for (idx, &fc) in chosen.iter().enumerate() {
        let atom_id = (idx + 1) as u32;
        let rng_seed = rng_nonzero_u64(&mut rng);

        let slice_lo = fault_start + (total_span * idx as u64) / slot_count;
        let slice_hi = fault_start + (total_span * (idx as u64 + 1)) / slot_count;
        let default_at = rng_range_u64(
            &mut rng,
            slice_lo,
            slice_hi.max(slice_lo).min(safe_span_end),
        );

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

        let picked_node_id = if is_multi {
            let n_idx = rng_usize(&mut rng, node_count as usize) as u32;
            node_id_for_index(n_idx)
        } else {
            NODE_ID.to_owned()
        };
        let mut target_ref = FaultNodeRef::Node {
            node_id: picked_node_id.clone(),
        };
        let mut slot_migration_choice: Option<(String, String, u16, u16)> = None;
        let mut fullresync_replica_idx: Option<u32> = None;

        match fc {
            FaultClass::BackgroundSave | FaultClass::BackgroundRewrite => {
                if fc == FaultClass::BackgroundRewrite {
                    if let Some(cid) = unsynced_crash_before_bg_id {
                        trigger = AtomTrigger::AtomChain {
                            ref_id: cid,
                            on: ChainPoint::End,
                        };
                        target_ref = FaultNodeRef::SameAsAtom { ref_id: cid };
                        delay_ms = rng_range_u64(&mut rng, 120, 300);
                    } else if admin_before_bg && !atoms.is_empty() {
                        let parent_id = atoms[0].id;
                        trigger = AtomTrigger::AtomChain {
                            ref_id: parent_id,
                            on: ChainPoint::Fire,
                        };
                        target_ref = FaultNodeRef::SameAsAtom { ref_id: parent_id };
                        delay_ms = rng_range_u64(&mut rng, 100, 350);
                    } else {
                        let at_ms = rng_range_u64(
                            &mut rng,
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
                    delay_ms = rng_range_u64(&mut rng, 100, 350);
                } else {
                    let at_ms = rng_range_u64(
                        &mut rng,
                        fault_start,
                        fault_start.saturating_add(450).min(cutoff),
                    );
                    trigger = AtomTrigger::Time { at_ms };
                }
                bg_atom_id = Some(atom_id);
            }
            FaultClass::DiskStall | FaultClass::DiskDelay | FaultClass::DiskErrno => {
                let force_primary_disk_errno = is_multi && fc == FaultClass::DiskErrno;
                if force_primary_disk_errno {
                    target_ref = FaultNodeRef::CurrentRole {
                        role: InitialRole::Primary,
                    };
                }
                let mode_roll = rng_below(&mut rng, 100);
                let bg_chain_pct = if fc == FaultClass::DiskErrno && bg_atom_id.is_some() {
                    if bg_op == "bgsave" {
                        85
                    } else {
                        65
                    }
                } else {
                    35
                };
                if mode_roll < bg_chain_pct {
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
                        let open_trigger_pct = if fc == FaultClass::DiskErrno { 25 } else { 50 };
                        if bg_op == "bgsave" && rng_pct(&mut rng, open_trigger_pct) {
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
                        } else if bg_op == "bgrewriteaof" && rng_pct(&mut rng, open_trigger_pct) {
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
                            delay_ms = if fc == FaultClass::DiskErrno {
                                0
                            } else {
                                rng_range_u64(&mut rng, 0, 120)
                            };
                        }
                    }
                } else if mode_roll < bg_chain_pct.max(65) && topo.initial_appendonly {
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
                    let mut cands: Vec<u32> = (0..node_count)
                        .filter(|&i| !crashed_cluster_shards.contains(&(i % cluster_shards)))
                        .collect();
                    if cands.is_empty() {
                        cands = (0..node_count).collect();
                    }
                    let chosen_idx = *rng_choose(&mut rng, &cands);
                    crashed_cluster_shards.insert(chosen_idx % cluster_shards);
                    target_ref = FaultNodeRef::Node {
                        node_id: node_id_for_index(chosen_idx),
                    };
                }
                if fc == FaultClass::CrashUnsyncedPrefix && block_everysec_bgrewrite_torn_incr {
                    let at_ms = rng_range_u64(
                        &mut rng,
                        fault_start,
                        fault_start.saturating_add(450).min(cutoff),
                    );
                    trigger = AtomTrigger::Time { at_ms };
                    unsynced_crash_before_bg_id = Some(atom_id);
                } else if fc == FaultClass::CrashUnsyncedPrefix
                    && allow_bug6
                    && bg_op == "bgrewriteaof"
                    && bg_atom_id.is_some()
                    && rng_pct(&mut rng, 70)
                {
                    let parent_id = bg_atom_id.unwrap();
                    trigger = AtomTrigger::AtomChain {
                        ref_id: parent_id,
                        on: ChainPoint::Fire,
                    };
                    target_ref = FaultNodeRef::SameAsAtom { ref_id: parent_id };
                    delay_ms = rng_range_u64(&mut rng, 40, 180);
                } else if let (true, Some((mig_id, _, ref mig_dst))) = (
                    is_cluster && rng_pct(&mut rng, 45),
                    slot_migration_info.as_ref(),
                ) {
                    trigger = AtomTrigger::AtomChain {
                        ref_id: *mig_id,
                        on: ChainPoint::Fire,
                    };
                    target_ref = if rng_pct(&mut rng, 50) {
                        FaultNodeRef::SameAsAtom { ref_id: *mig_id }
                    } else {
                        FaultNodeRef::Node {
                            node_id: mig_dst.clone(),
                        }
                    };
                    delay_ms = rng_range_u64(&mut rng, 30, 180);
                } else {
                    let mode_roll = rng_below(&mut rng, 100);
                    if let (true, Some(stall_id)) =
                        (mode_roll < 30 && disk_stall_fdatasync, disk_stall_id)
                    {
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
                        delay_ms = rng_range_u64(&mut rng, 0, 80);
                    } else if mode_roll < 55 && !atoms.is_empty() {
                        let parent = &atoms[rng_usize(&mut rng, atoms.len())];
                        let chain_end =
                            parent.action.has_bounded_lifecycle() && rng_pct(&mut rng, 40);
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
                        delay_ms = rng_range_u64(&mut rng, 40, 220);
                    } else if let (true, Some(bg_id)) =
                        (mode_roll < 70 && bg_op == "bgsave", bg_atom_id)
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
                let mode_roll = rng_below(&mut rng, 100);
                if mode_roll < 30 {
                    if let Some(cid) = prev_crash_id {
                        if rng_pct(&mut rng, 50) {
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
                        delay_ms = rng_range_u64(&mut rng, 30, 150);
                    }
                } else if mode_roll < 50 && !atoms.is_empty() {
                    let parent = &atoms[rng_usize(&mut rng, atoms.len())];
                    trigger = AtomTrigger::AtomChain {
                        ref_id: parent.id,
                        on: ChainPoint::Fire,
                    };
                    if parent.action.target_node_ref().is_some() {
                        target_ref = FaultNodeRef::SameAsAtom { ref_id: parent.id };
                    }
                    delay_ms = rng_range_u64(&mut rng, 20, 150);
                }
            }
            FaultClass::ClientChurn => {
                if !atoms.is_empty() && rng_pct(&mut rng, 40) {
                    let parent = &atoms[rng_usize(&mut rng, atoms.len())];
                    trigger = AtomTrigger::AtomChain {
                        ref_id: parent.id,
                        on: ChainPoint::Fire,
                    };
                    delay_ms = rng_range_u64(&mut rng, 0, 120);
                }
            }
            FaultClass::RecoveryIoError => {
                let cid = prev_crash_id.expect("RecoveryIoError requires prior Crash atom");
                trigger = AtomTrigger::AtomChain {
                    ref_id: cid,
                    on: ChainPoint::Fire,
                };
                target_ref = FaultNodeRef::SameAsAtom { ref_id: cid };
                delay_ms = 80;
            }
            FaultClass::PartitionSym | FaultClass::PartitionAsym => {
                if let (true, Some((mig_id, _, _))) = (
                    is_cluster && rng_pct(&mut rng, 45),
                    slot_migration_info.as_ref(),
                ) {
                    trigger = AtomTrigger::AtomChain {
                        ref_id: *mig_id,
                        on: ChainPoint::Fire,
                    };
                    delay_ms = rng_range_u64(&mut rng, 20, 160);
                } else if !atoms.is_empty() && rng_pct(&mut rng, 35) {
                    let parent = &atoms[rng_usize(&mut rng, atoms.len())];
                    trigger = AtomTrigger::AtomChain {
                        ref_id: parent.id,
                        on: ChainPoint::Fire,
                    };
                    delay_ms = rng_range_u64(&mut rng, 20, 150);
                }
            }
            FaultClass::ForceFullresync => {
                let r_idx = 1 + (rng_usize(&mut rng, (node_count - 1) as usize) as u32);
                fullresync_replica_idx = Some(r_idx);
                target_ref = FaultNodeRef::Node {
                    node_id: node_id_for_index(r_idx),
                };
                let at_ms = rng_range_u64(
                    &mut rng,
                    fault_start,
                    fault_start.saturating_add(650).min(cutoff),
                );
                trigger = AtomTrigger::Time { at_ms };
            }
            FaultClass::RolePromotion => {
                if is_cluster {
                    let replica_count = node_count - cluster_shards;
                    let r_idx =
                        cluster_shards + (rng_usize(&mut rng, replica_count as usize) as u32);
                    target_ref = FaultNodeRef::Node {
                        node_id: node_id_for_index(r_idx),
                    };
                } else {
                    target_ref = FaultNodeRef::CurrentRole {
                        role: InitialRole::Primary,
                    };
                }
                if !atoms.is_empty() && rng_pct(&mut rng, 40) {
                    let parent = &atoms[rng_usize(&mut rng, atoms.len())];
                    let chain_end = parent.action.has_bounded_lifecycle() && rng_pct(&mut rng, 50);
                    trigger = AtomTrigger::AtomChain {
                        ref_id: parent.id,
                        on: if chain_end {
                            ChainPoint::End
                        } else {
                            ChainPoint::Fire
                        },
                    };
                    delay_ms = rng_range_u64(&mut rng, 60, 200);
                }
            }
            FaultClass::SlotMigration => {
                let (src, dst, lo, hi) = rng_choose(&mut rng, &cluster_mig_ranges).clone();
                slot_migration_info = Some((atom_id, src.clone(), dst.clone()));
                target_ref = FaultNodeRef::Node {
                    node_id: src.clone(),
                };
                slot_migration_choice = Some((src, dst, lo, hi));
                let at_ms = rng_range_u64(
                    &mut rng,
                    fault_start,
                    fault_start.saturating_add(600).min(cutoff),
                );
                trigger = AtomTrigger::Time { at_ms };
            }
        }

        let repl_port = if topo.tls_replication {
            topo.tls_port.unwrap_or(NODE_PORT)
        } else {
            NODE_PORT
        };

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
                let (ops, path_glob, holds_sync) =
                    if let Some(custom) = try_custom_disk_target(seed, fc, ctx) {
                        custom
                    } else if topo.initial_appendonly {
                        if rng_pct(&mut rng, 70) {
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
                    &mut rng,
                    &[
                        ReleaseOrder::Fifo,
                        ReleaseOrder::Lifo,
                        ReleaseOrder::SeededShuffle,
                    ],
                );
                let release_ms = rng_range_u64(&mut rng, 180, 550);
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
                let (ops, path_glob) =
                    if let Some((ops, glob, _)) = try_custom_disk_target(seed, fc, ctx) {
                        (ops, glob)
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
                let min_us = rng_range_u64(&mut rng, 2_000, 12_000);
                let max_us = rng_range_u64(&mut rng, min_us, 45_000);
                let duration_ms = rng_range_u64(&mut rng, 400, 1200);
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
                let errno = if rng_pct(&mut rng, 50) {
                    InjectedErrno::Eio
                } else {
                    InjectedErrno::Enospc
                };
                let triggered_on_temp_aof_open = matches!(
                    &trigger,
                    AtomTrigger::DiskEvent { ops, path_glob, .. }
                        if path_glob == "temp-rewriteaof*" && ops.contains(&DiskOpKind::Open)
                );
                let triggered_on_bg_aof_chain = bg_op == "bgrewriteaof"
                    && matches!(
                        &trigger,
                        AtomTrigger::AtomChain { ref_id, .. } if Some(*ref_id) == bg_atom_id
                    );
                let triggered_on_temp_rdb_open = matches!(
                    &trigger,
                    AtomTrigger::DiskEvent { ops, path_glob, .. }
                        if path_glob == "temp-*.rdb" && ops.contains(&DiskOpKind::Open)
                );
                let (ops, path_glob) = if let Some((ops, glob, _)) =
                    try_custom_disk_target(seed, fc, ctx)
                {
                    (ops, glob)
                } else if bg_op == "bgrewriteaof" && allow_bug2 && rng_pct(&mut rng, 50) {
                    (vec![DiskOpKind::FsyncDir], "appendonlydir".to_owned())
                } else if !topo.initial_appendonly || bg_op == "bgsave" {
                    let roll = rng_below(&mut rng, 100);
                    if triggered_on_temp_rdb_open {
                        if roll < 60 {
                            (vec![DiskOpKind::Write], "temp-*.rdb".to_owned())
                        } else if roll < 85 {
                            (vec![DiskOpKind::Fsync], "temp-*.rdb".to_owned())
                        } else {
                            (vec![DiskOpKind::Rename], "dump.rdb".to_owned())
                        }
                    } else if roll < 35 {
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
                } else if triggered_on_temp_aof_open {
                    if rng_pct(&mut rng, 75) {
                        (vec![DiskOpKind::Write], "temp-rewriteaof*".to_owned())
                    } else {
                        (vec![DiskOpKind::Fsync], "temp-rewriteaof*".to_owned())
                    }
                } else if triggered_on_bg_aof_chain {
                    let roll = rng_below(&mut rng, 100);
                    if roll < 65 {
                        (vec![DiskOpKind::Write], "temp-rewriteaof*".to_owned())
                    } else if roll < 88 {
                        (vec![DiskOpKind::Fsync], "temp-rewriteaof*".to_owned())
                    } else {
                        (vec![DiskOpKind::Open], "temp-rewriteaof*".to_owned())
                    }
                } else if bg_op == "bgrewriteaof" {
                    let allow_aof_incr_fsync_errno = !may_be_non_always || allow_bug7 || allow_bug5;
                    let roll = rng_below(&mut rng, 100);
                    if roll < 35 {
                        (vec![DiskOpKind::Write], "temp-rewriteaof*".to_owned())
                    } else if roll < 45 {
                        (vec![DiskOpKind::Fsync], "temp-rewriteaof*".to_owned())
                    } else if roll < 60 {
                        (
                            vec![DiskOpKind::Write],
                            "appendonlydir/*.incr.aof".to_owned(),
                        )
                    } else if roll < 72 && allow_aof_incr_fsync_errno {
                        (
                            vec![DiskOpKind::Fdatasync],
                            "appendonlydir/*.incr.aof".to_owned(),
                        )
                    } else if roll < 72 {
                        (
                            vec![DiskOpKind::Write],
                            "appendonlydir/*.incr.aof".to_owned(),
                        )
                    } else if roll < 82 {
                        let glob = if rng_pct(&mut rng, 50) {
                            "appendonlydir/*.incr.aof"
                        } else {
                            "appendonlydir/*.base.*"
                        };
                        (vec![DiskOpKind::Unlink], glob.to_owned())
                    } else if roll < 92 {
                        let glob = if rng_pct(&mut rng, 50) {
                            "appendonlydir/*.base.*"
                        } else {
                            "appendonlydir/appendonly.aof.manifest"
                        };
                        (vec![DiskOpKind::Rename], glob.to_owned())
                    } else {
                        let glob = if rng_pct(&mut rng, 50) {
                            "temp-rewriteaof*"
                        } else {
                            "appendonlydir/temp-*"
                        };
                        (vec![DiskOpKind::Open], glob.to_owned())
                    }
                } else {
                    let allow_aof_incr_fsync_errno = !may_be_non_always || allow_bug7 || allow_bug5;
                    let roll = rng_below(&mut rng, 100);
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
                        let glob = if rng_pct(&mut rng, 50) {
                            "appendonlydir/*.incr.aof"
                        } else {
                            "appendonlydir/*.base.*"
                        };
                        (vec![DiskOpKind::Unlink], glob.to_owned())
                    } else if roll < 85 {
                        let glob = if rng_pct(&mut rng, 50) {
                            "appendonlydir/*.base.*"
                        } else {
                            "appendonlydir/appendonly.aof.manifest"
                        };
                        (vec![DiskOpKind::Rename], glob.to_owned())
                    } else {
                        let glob = if rng_pct(&mut rng, 50) {
                            "temp-rewriteaof*"
                        } else {
                            "appendonlydir/temp-*"
                        };
                        (vec![DiskOpKind::Open], glob.to_owned())
                    }
                };
                let is_temp_rewrite_target =
                    path_glob == "temp-rewriteaof*" || path_glob == "temp-*.rdb";
                let is_temp_write_or_sync = is_temp_rewrite_target
                    && ops.iter().any(|op| {
                        matches!(
                            op,
                            DiskOpKind::Write
                                | DiskOpKind::Pwrite
                                | DiskOpKind::Fsync
                                | DiskOpKind::Fdatasync
                        )
                    });
                // 50% early failure (skip_hits=0) vs 50% mid/late rewrite failure (skip_hits in
                // 1..=12 for writes, 1..=2 for fsync) to reach tail sections (rewriteFunctions,
                // RDB_OPCODE_EOF, checksums, late key flushes).
                let skip_hits = if is_temp_write_or_sync && rng_pct(&mut rng, 50) {
                    if ops
                        .iter()
                        .any(|op| matches!(op, DiskOpKind::Write | DiskOpKind::Pwrite))
                    {
                        if rng_pct(&mut rng, 65) {
                            rng_range_u64(&mut rng, 1, 6) as u32
                        } else {
                            rng_range_u64(&mut rng, 7, 12) as u32
                        }
                    } else {
                        rng_range_u64(&mut rng, 1, 2) as u32
                    }
                } else {
                    0
                };
                let short_write_bytes =
                    if ops.as_slice() == [DiskOpKind::Write] && rng_pct(&mut rng, 25) {
                        Some(rng_range_u64(&mut rng, 1, 64) as u32)
                    } else {
                        None
                    };
                let supports_discard_dirty = ops.iter().any(|op| {
                    matches!(
                        op,
                        DiskOpKind::Write | DiskOpKind::Fsync | DiskOpKind::Fdatasync
                    )
                });
                let is_aof_incr_fsync = topo.initial_appendonly
                    && path_glob.contains(".incr.aof")
                    && ops
                        .iter()
                        .any(|op| matches!(op, DiskOpKind::Fdatasync | DiskOpKind::Fsync));
                let block_everysec_fsync_discard_dirty =
                    !allow_bug5 && is_aof_incr_fsync && may_be_non_always;
                let discard_pct = if allow_bug5 && is_aof_incr_fsync && may_be_non_always {
                    70
                } else {
                    40
                };
                let error_dirty_behavior = if short_write_bytes.is_none()
                    && supports_discard_dirty
                    && !block_everysec_fsync_discard_dirty
                    && rng_pct(&mut rng, discard_pct)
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
                    skip_hits,
                    error_dirty_behavior,
                    short_write_bytes,
                }
            }
            FaultClass::RecoveryIoError => {
                let mut errno = if rng_pct(&mut rng, 75) {
                    InjectedErrno::Eio
                } else {
                    InjectedErrno::Enospc
                };
                let (ops, path_glob, count) = if !topo.initial_appendonly {
                    if rng_pct(&mut rng, 50) {
                        (vec![DiskOpKind::Open], "dump.rdb".to_owned(), 1)
                    } else {
                        (vec![DiskOpKind::Read], "dump.rdb".to_owned(), 1)
                    }
                } else {
                    match rng_below(&mut rng, 7) {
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
                        4 => (
                            vec![DiskOpKind::Open],
                            "appendonlydir/*.base.*".to_owned(),
                            1,
                        ),
                        5 => {
                            errno = InjectedErrno::Eio;
                            (
                                vec![DiskOpKind::Stat],
                                "appendonlydir/appendonly.aof.manifest".to_owned(),
                                1,
                            )
                        }
                        _ => {
                            errno = InjectedErrno::Eio;
                            (vec![DiskOpKind::Stat], "appendonlydir".to_owned(), 1)
                        }
                    }
                };
                FaultAction::DiskErrno {
                    target: target_ref,
                    ops,
                    path_glob,
                    errno,
                    count,
                    skip_hits: 0,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: None,
                }
            }
            FaultClass::CrashDrop => FaultAction::Crash {
                target: target_ref,
                crash_policy: CrashPolicy::Drop,
                restart_after_ms: Some(rng_range_u64(&mut rng, 250, 650)),
            },
            FaultClass::CrashLand => FaultAction::Crash {
                target: target_ref,
                crash_policy: CrashPolicy::Land,
                restart_after_ms: Some(rng_range_u64(&mut rng, 250, 650)),
            },
            FaultClass::CrashUnsyncedPrefix => FaultAction::Crash {
                target: target_ref,
                crash_policy: CrashPolicy::UnsyncedPrefix,
                restart_after_ms: Some(rng_range_u64(&mut rng, 250, 650)),
            },
            FaultClass::ProcessPause => FaultAction::ProcessPause {
                target: target_ref,
                duration_ms: rng_range_u64(&mut rng, 150, 550),
                freeze_monotonic: rng_pct(&mut rng, 50),
            },
            FaultClass::ClockJump => {
                let clock = *rng_choose(
                    &mut rng,
                    &[
                        ClockTarget::Realtime,
                        ClockTarget::Monotonic,
                        ClockTarget::Both,
                    ],
                );
                let delta_us: i64 = match clock {
                    ClockTarget::Realtime => {
                        let mag = rng_range_u64(&mut rng, 100_000, 2_000_000) as i64;
                        if rng_pct(&mut rng, 60) {
                            mag
                        } else {
                            -mag
                        }
                    }
                    ClockTarget::Monotonic | ClockTarget::Both => {
                        rng_range_u64(&mut rng, 100_000, 2_000_000) as i64
                    }
                };
                FaultAction::ClockJump {
                    target: target_ref,
                    clock,
                    delta_us,
                }
            }
            FaultClass::ClockSkew => {
                let clock = if rng_pct(&mut rng, 60) {
                    ClockTarget::Realtime
                } else {
                    ClockTarget::Both
                };
                let ppm_choices: &[i32] = &[-250_000, -100_000, -50_000, 50_000, 150_000, 300_000];
                let ppm = *rng_choose(&mut rng, ppm_choices);
                FaultAction::ClockSkew {
                    target: target_ref,
                    clock,
                    ppm,
                    duration_ms: rng_range_u64(&mut rng, 500, 1400),
                }
            }
            FaultClass::AdminReconfig => {
                if !used_extra_action && !admin_pool_actions.is_empty() && rng_pct(&mut rng, 50) {
                    used_extra_action = true;
                    let extra = rng_weighted(&mut rng, &admin_pool_actions, |a| match a.schedule {
                        DirectorActionSchedule::AdminReconfigPool { weight } => weight,
                        DirectorActionSchedule::DedicatedWindow { .. } => 0,
                    })
                    .copied()
                    .unwrap_or(admin_pool_actions[0]);
                    let mut arng =
                        derive_keyed_rng(seed, DOMAIN_FAULTS, "director_action", &extra.id);
                    let mut used_u = BTreeMap::new();
                    let vars = sample_action_vars(extra, &mut arng, &mut used_u);
                    let pipeline = render_director_pipeline(extra, &mut arng, &vars);
                    let undo_after_ms = sample_undo_ms(extra, &mut arng, &vars);
                    let quiesce_undo = extra.quiesce_undo.as_ref().map(|qu| {
                        qu.iter()
                            .map(|cmd| cmd.iter().map(|arg| substitute_vars(arg, &vars)).collect())
                            .collect::<Vec<Vec<String>>>()
                    });
                    if pipeline_may_set_fsync_non_always(&pipeline) {
                        may_toggle_fsync_non_always = true;
                    }
                    FaultAction::ValkeyAdmin {
                        target: target_ref,
                        settle_sensitive: extra.settle_sensitive,
                        bind_to_current_run_id: extra.bind_to_current_run_id,
                        pipeline,
                        undo_after_ms,
                        quiesce_undo,
                    }
                } else if !topo.initial_appendonly {
                    match rng_below(&mut rng, 3) {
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
                            undo_after_ms: Some(rng_range_u64(&mut rng, 600, 1400)),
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
                            undo_after_ms: Some(rng_range_u64(&mut rng, 700, 1500)),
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
                    let roll = rng_below(&mut rng, 100);
                    let aof_off_threshold =
                        if topo.persistence_mode == PersistenceMode::DynamicToggle {
                            35
                        } else {
                            15
                        };
                    if roll < aof_off_threshold {
                        may_toggle_fsync_non_always = true;
                        let undo_after_ms = if rng_pct(&mut rng, 55) {
                            Some(rng_range_u64(&mut rng, 700, 1500))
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
                            undo_after_ms: if rng_pct(&mut rng, 50) {
                                Some(rng_range_u64(&mut rng, 700, 1500))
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
                        let initial_preamble =
                            config_last_value(&topo.valkey_config, "aof-use-rdb-preamble")
                                .unwrap_or("yes");
                        let next_preamble = if initial_preamble.eq_ignore_ascii_case("yes") {
                            "no"
                        } else {
                            "yes"
                        };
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
                            undo_after_ms: Some(rng_range_u64(&mut rng, 700, 1500)),
                            quiesce_undo: Some(vec![vec![
                                "CONFIG".to_owned(),
                                "SET".to_owned(),
                                "aof-use-rdb-preamble".to_owned(),
                                initial_preamble.to_owned(),
                            ]]),
                        }
                    } else {
                        let base = topo.initial_appendfsync.as_str();
                        let next_mode = if base == "always" {
                            may_toggle_fsync_non_always = true;
                            if rng_pct(&mut rng, 70) {
                                "everysec"
                            } else {
                                "no"
                            }
                        } else if rng_pct(&mut rng, 65) {
                            "always"
                        } else {
                            may_toggle_fsync_non_always = true;
                            "no"
                        };
                        let undo_after_ms = if rng_pct(&mut rng, 50) {
                            Some(rng_range_u64(&mut rng, 700, 1500))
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
                // Placeholder `None` gets patched with the exact emitted churn-target `pool_id`
                // right after Phase 4 constructs `worker_pools`.
                let directive = match rng_below(&mut rng, 3) {
                    0 => ClientDirectiveSpec::LoadBurst {
                        pool_id: None,
                        duration_ms: rng_range_u64(&mut rng, 400, 900),
                    },
                    1 => ClientDirectiveSpec::ForcePipeline {
                        pool_id: None,
                        depth: rng_range_u64(&mut rng, 3, 6) as u8,
                        count: rng_range_u64(&mut rng, 4, 10) as u32,
                    },
                    _ => ClientDirectiveSpec::AbruptDisconnect {
                        pool_id: None,
                        mechanism: DisconnectMechanism::CloseFin,
                        count: rng_range_u64(&mut rng, 1, 3) as u32,
                    },
                };
                FaultAction::ClientDirective { directive }
            }
            FaultClass::PartitionSym => {
                let drop_mode = if rng_pct(&mut rng, 70) {
                    PartitionDropMode::Blackhole
                } else {
                    PartitionDropMode::RejectEconnreset
                };
                if is_cluster {
                    let node_port_filter = match rng_below(&mut rng, 100) {
                        0..=39 => PortFilter::ClusterBusPort,
                        40..=69 => PortFilter::DataPort,
                        _ => PortFilter::All,
                    };
                    let mode_roll = rng_below(&mut rng, 100);
                    let isolate_pct = if cluster_has_replicas { 50 } else { 35 };
                    let (links, duration_ms) = if mode_roll < isolate_pct {
                        let p_idx = rng_usize(&mut rng, cluster_shards as usize) as u32;
                        let p_id = node_id_for_index(p_idx);
                        let links: Vec<PartitionLinkRule> = (0..node_count)
                            .filter(|&j| j != p_idx)
                            .map(|j| PartitionLinkRule {
                                src: PartitionEndpoint::Node {
                                    node_id: p_id.clone(),
                                },
                                dst: PartitionEndpoint::Node {
                                    node_id: node_id_for_index(j),
                                },
                                direction: LinkDirection::Symmetric,
                                mode: drop_mode,
                                port_filter: node_port_filter.clone(),
                            })
                            .collect();
                        let max_fit = timing
                            .fault_stop_ms
                            .saturating_sub(timing.fault_start_ms)
                            .saturating_sub(500)
                            .max(2200);
                        (links, rng_range_u64(&mut rng, 2200, max_fit.min(3400)))
                    } else if mode_roll < isolate_pct + 35 {
                        let (a_id, b_id) = if let Some((_, ref src, ref dst)) = slot_migration_info
                        {
                            (src.clone(), dst.clone())
                        } else {
                            let a = rng_usize(&mut rng, cluster_shards as usize) as u32;
                            let b =
                                (a + 1 + rng_usize(&mut rng, (cluster_shards - 1) as usize) as u32)
                                    % cluster_shards;
                            (node_id_for_index(a), node_id_for_index(b))
                        };
                        (
                            vec![PartitionLinkRule {
                                src: PartitionEndpoint::Node { node_id: a_id },
                                dst: PartitionEndpoint::Node { node_id: b_id },
                                direction: LinkDirection::Symmetric,
                                mode: drop_mode,
                                port_filter: node_port_filter,
                            }],
                            rng_range_u64(&mut rng, 600, 1500),
                        )
                    } else {
                        let n_idx = rng_usize(&mut rng, node_count as usize) as u32;
                        let client_pf = if rng_pct(&mut rng, 70) {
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
                                mode: drop_mode,
                                port_filter: client_pf,
                            }],
                            rng_range_u64(&mut rng, 500, 1200),
                        )
                    };
                    FaultAction::NetworkPartition { links, duration_ms }
                } else {
                    let replica_idx = 1 + (rng_usize(&mut rng, (node_count - 1) as usize) as u32);
                    let replica_id = node_id_for_index(replica_idx);
                    let upstream_idx = topo.layout.upstream_of(replica_idx).unwrap_or(0);
                    let upstream_id = node_id_for_index(upstream_idx);
                    let port_filter = if topo.tls_replication {
                        if rng_pct(&mut rng, 70) {
                            PortFilter::ExactPort { port: repl_port }
                        } else {
                            PortFilter::All
                        }
                    } else if rng_pct(&mut rng, 70) {
                        PortFilter::DataPort
                    } else {
                        PortFilter::All
                    };
                    let links = match rng_below(&mut rng, 3) {
                        0 => vec![PartitionLinkRule {
                            src: PartitionEndpoint::Node {
                                node_id: upstream_id,
                            },
                            dst: PartitionEndpoint::Node {
                                node_id: replica_id,
                            },
                            direction: LinkDirection::Symmetric,
                            mode: drop_mode,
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
                                mode: drop_mode,
                                port_filter: port_filter.clone(),
                            },
                            PartitionLinkRule {
                                src: PartitionEndpoint::ClientHost,
                                dst: PartitionEndpoint::Node {
                                    node_id: replica_id,
                                },
                                direction: LinkDirection::Symmetric,
                                mode: drop_mode,
                                port_filter,
                            },
                        ],
                        _ => vec![PartitionLinkRule {
                            src: PartitionEndpoint::ClientHost,
                            dst: PartitionEndpoint::Node {
                                node_id: if rng_pct(&mut rng, 50) {
                                    NODE_ID.to_owned()
                                } else {
                                    replica_id
                                },
                            },
                            direction: LinkDirection::Symmetric,
                            mode: drop_mode,
                            port_filter,
                        }],
                    };
                    FaultAction::NetworkPartition {
                        links,
                        duration_ms: rng_range_u64(&mut rng, 450, 1200),
                    }
                }
            }
            FaultClass::PartitionAsym => {
                let drop_mode = if rng_pct(&mut rng, 70) {
                    PartitionDropMode::Blackhole
                } else {
                    PartitionDropMode::RejectEconnreset
                };
                if is_cluster {
                    let (src, dst, port_filter) = if rng_pct(&mut rng, 75) {
                        let a = rng_usize(&mut rng, node_count as usize) as u32;
                        let mut b = rng_usize(&mut rng, (node_count - 1) as usize) as u32;
                        if b >= a {
                            b += 1;
                        }
                        let pf = match rng_below(&mut rng, 100) {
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
                        let n_idx = rng_usize(&mut rng, node_count as usize) as u32;
                        let pf = if rng_pct(&mut rng, 70) {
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
                            mode: drop_mode,
                            port_filter,
                        }],
                        duration_ms: rng_range_u64(&mut rng, 600, 1500),
                    }
                } else {
                    let replica_idx = 1 + (rng_usize(&mut rng, (node_count - 1) as usize) as u32);
                    let replica_id = node_id_for_index(replica_idx);
                    let upstream_idx = topo.layout.upstream_of(replica_idx).unwrap_or(0);
                    let upstream_id = node_id_for_index(upstream_idx);
                    let port_filter = if topo.tls_replication {
                        if rng_pct(&mut rng, 70) {
                            PortFilter::ExactPort { port: repl_port }
                        } else {
                            PortFilter::All
                        }
                    } else if rng_pct(&mut rng, 70) {
                        PortFilter::DataPort
                    } else {
                        PortFilter::All
                    };
                    let (src, dst) = match rng_below(&mut rng, 3) {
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
                            mode: drop_mode,
                            port_filter,
                        }],
                        duration_ms: rng_range_u64(&mut rng, 400, 1000),
                    }
                }
            }
            FaultClass::ForceFullresync => {
                let r_idx = fullresync_replica_idx.unwrap_or(1);
                let upstream_idx = topo.layout.upstream_of(r_idx).unwrap_or(0);
                let upstream_ip = node_ip_for_index(upstream_idx);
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
                    let cmd = if rng_pct(&mut rng, 40) {
                        vec![
                            "CLUSTER".to_owned(),
                            "FAILOVER".to_owned(),
                            "TAKEOVER".to_owned(),
                        ]
                    } else {
                        vec!["CLUSTER".to_owned(), "FAILOVER".to_owned()]
                    };
                    FaultAction::ValkeyAdmin {
                        target: target_ref,
                        settle_sensitive: true,
                        bind_to_current_run_id: false,
                        pipeline: vec![cmd],
                        undo_after_ms: None,
                        quiesce_undo: None,
                    }
                } else {
                    let direct = topo.layout.direct_replica_indices();
                    let promote_idx = if !direct.is_empty() {
                        *rng_choose(&mut rng, &direct)
                    } else {
                        1
                    };
                    let promote_ip = node_ip_for_index(promote_idx);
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
                let sio_mode = *rng_choose(
                    &mut rng,
                    &[
                        SocketIoFaultMode::ShortWrite,
                        SocketIoFaultMode::Eagain,
                        SocketIoFaultMode::Econnreset,
                        SocketIoFaultMode::Epipe,
                    ],
                );
                // Half of EPIPE/ECONNRESET faults use a wider `every_n` (14..=30) so
                // multi-iovec `connTLSWritev()` replies exceeding `NET_MAX_WRITES_PER_EVENT`
                // (64 KiB, >= 13 TLS `write()` syscalls including RESP `$len\r\n`/`\r\n`
                // framing) can cross 64 KiB before failing on a subsequent iovec (exercising
                // mid-writev error handling / valkey#4953).
                let every_n = match sio_mode {
                    SocketIoFaultMode::Epipe | SocketIoFaultMode::Econnreset => {
                        if rng_pct(&mut rng, 50) {
                            rng_range_u64(&mut rng, 2, 6) as u32
                        } else {
                            rng_range_u64(&mut rng, 14, 30) as u32
                        }
                    }
                    SocketIoFaultMode::ShortWrite | SocketIoFaultMode::Eagain => {
                        rng_range_u64(&mut rng, 2, 6) as u32
                    }
                };
                let short_bytes = (sio_mode == SocketIoFaultMode::ShortWrite)
                    .then(|| rng_range_u64(&mut rng, 7, 128) as u32);
                let duration_ms = rng_range_u64(&mut rng, 400, 1200);
                FaultAction::SocketIoFault {
                    target: target_ref,
                    mode: sio_mode,
                    every_n,
                    short_bytes,
                    duration_ms,
                }
            }
        };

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

    // Dedicated-window declarative director actions (e.g., CLIENT PAUSE, hot TLS cert rotation).
    for act in &profile.faults.director_actions {
        let DirectorActionSchedule::DedicatedWindow {
            prob_pct,
            ref count,
            min_gap_ms,
        } = act.schedule
        else {
            continue;
        };
        if !ctx.matches_opt(act.when.as_ref()) {
            continue;
        }
        let mut arng = derive_keyed_rng(seed, DOMAIN_FAULTS, "director_action", &act.id);
        if prob_pct == 0 || (prob_pct < 100 && !rng_pct(&mut arng, prob_pct)) {
            continue;
        }
        let n_atoms = sample_u32(&mut arng, count, node_count);
        if n_atoms == 0 {
            continue;
        }
        let act_cutoff = settle_deadline.min(non_settle_deadline);
        let mut earliest_next_ms = fault_start.saturating_add(150).min(act_cutoff);
        let mut used_unique = BTreeMap::new();
        let target = resolve_fault_target(&act.target, is_multi);

        for a_idx in 0..n_atoms {
            let vars = sample_action_vars(act, &mut arng, &mut used_unique);
            let span_hint_ms = vars
                .get("pause_ms")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let max_at_ms = act_cutoff.saturating_sub(span_hint_ms.saturating_add(200));
            let (at_ms, after_ms, until_ms) = if max_at_ms < earliest_next_ms {
                if a_idx > 0 {
                    break;
                }
                let at = fault_start.min(act_cutoff);
                (
                    at,
                    fault_start,
                    at.saturating_add(150).min(act_cutoff).max(at),
                )
            } else {
                let remaining_slots = (n_atoms - a_idx) as u64;
                let hi_ms = if remaining_slots > 1 {
                    let slice = (max_at_ms - earliest_next_ms) / remaining_slots;
                    earliest_next_ms.saturating_add(slice).max(earliest_next_ms)
                } else {
                    max_at_ms
                };
                let at = rng_range_u64(&mut arng, earliest_next_ms, hi_ms);
                let after = at.saturating_sub(100).max(fault_start);
                let until = at.saturating_add(150).min(max_at_ms).max(at);
                (at, after, until)
            };

            let pipeline = render_director_pipeline(act, &mut arng, &vars);
            let undo_after_ms = sample_undo_ms(act, &mut arng, &vars);
            let quiesce_undo = act.quiesce_undo.as_ref().map(|qu| {
                qu.iter()
                    .map(|cmd| cmd.iter().map(|arg| substitute_vars(arg, &vars)).collect())
                    .collect::<Vec<Vec<String>>>()
            });

            if pipeline_may_set_fsync_non_always(&pipeline) {
                may_toggle_fsync_non_always = true;
            }

            atoms.push(FaultAtom {
                id: (atoms.len() + 1) as u32,
                rng_seed: rng_nonzero_u64(&mut arng),
                trigger: AtomTrigger::Time { at_ms },
                window: AtomWindow {
                    after_ms,
                    until_ms,
                    delay_ms: 0,
                },
                action: FaultAction::ValkeyAdmin {
                    target: target.clone(),
                    settle_sensitive: act.settle_sensitive,
                    bind_to_current_run_id: act.bind_to_current_run_id,
                    pipeline,
                    undo_after_ms,
                    quiesce_undo,
                },
            });

            earliest_next_ms = until_ms
                .saturating_add(span_hint_ms)
                .saturating_add(min_gap_ms);
        }
    }

    let mut active_fault_classes: Vec<FaultClass> = chosen_set.into_iter().collect();
    active_fault_classes.sort();

    FaultPlan {
        bg_op,
        active_fault_classes,
        atoms,
        may_toggle_fsync_non_always,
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

fn collect_arg_refs(
    expr: &ArgExpr,
    keyspaces: &mut BTreeSet<String>,
    val_gens: &mut BTreeSet<String>,
) {
    match expr {
        ArgExpr::Key { keyspace, .. } | ArgExpr::KeyList { keyspace, .. } => {
            keyspaces.insert(keyspace.clone());
        }
        ArgExpr::Val { gen } => {
            val_gens.insert(gen.clone());
        }
        ArgExpr::PairList { first, second, .. } => {
            collect_arg_refs(first, keyspaces, val_gens);
            collect_arg_refs(second, keyspaces, val_gens);
        }
        ArgExpr::Lit { .. }
        | ArgExpr::Int { .. }
        | ArgExpr::Field { .. }
        | ArgExpr::Seq { .. }
        | ArgExpr::OtherDb
        | ArgExpr::RecentStreamId { .. } => {}
    }
}

fn strip_same_slot_arg(expr: &mut ArgExpr) {
    match expr {
        ArgExpr::Key { same_slot_as, .. } => {
            *same_slot_as = None;
        }
        ArgExpr::KeyList { same_slot, .. } => {
            *same_slot = false;
        }
        ArgExpr::PairList { first, second, .. } => {
            strip_same_slot_arg(first);
            strip_same_slot_arg(second);
        }
        _ => {}
    }
}

fn normalize_template_for_topology(tpl: &mut CommandTemplate, is_cluster: bool) {
    if is_cluster {
        return;
    }
    for arg in &mut tpl.argv {
        strip_same_slot_arg(arg);
    }
    for arg in &mut tpl.watch_keys {
        strip_same_slot_arg(arg);
    }
    for sub in &mut tpl.sub_commands {
        for arg in sub {
            strip_same_slot_arg(arg);
        }
    }
}

fn resolve_endpoint(sel: &SymbolicEndpoint, is_multi: bool) -> EndpointSelector {
    match sel {
        SymbolicEndpoint::Primary => EndpointSelector::Node {
            node_id: NODE_ID.to_owned(),
        },
        SymbolicEndpoint::Replicas => EndpointSelector::Role {
            role: NodeRoleHint::Replica,
        },
        SymbolicEndpoint::AllNodes => {
            if is_multi {
                EndpointSelector::AllNodes
            } else {
                EndpointSelector::Node {
                    node_id: NODE_ID.to_owned(),
                }
            }
        }
        SymbolicEndpoint::Node { node_id } => EndpointSelector::Node {
            node_id: node_id.clone(),
        },
    }
}

fn resolve_worker_target(
    target: &SymbolicWorkerTarget,
    layout: &TopologyLayout,
) -> WorkerTargetPolicy {
    let mode = layout.topology_mode();
    let cluster_seed_nodes = || {
        let shards = layout.cluster_shards().map(|(s, _)| s).unwrap_or(3);
        (0..shards).map(node_id_for_index).collect::<Vec<String>>()
    };
    match target {
        SymbolicWorkerTarget::Primary => match mode {
            TopologyMode::Cluster => WorkerTargetPolicy::ClusterSlotMap {
                seed_nodes: cluster_seed_nodes(),
            },
            TopologyMode::Replication => WorkerTargetPolicy::Role {
                role: NodeRoleHint::Primary,
            },
            TopologyMode::Standalone => WorkerTargetPolicy::FixedNode {
                node_id: NODE_ID.to_owned(),
            },
        },
        SymbolicWorkerTarget::Replica => WorkerTargetPolicy::Role {
            role: NodeRoleHint::Replica,
        },
        SymbolicWorkerTarget::ClusterSlotMap => WorkerTargetPolicy::ClusterSlotMap {
            seed_nodes: cluster_seed_nodes(),
        },
        SymbolicWorkerTarget::Node { node_id } => WorkerTargetPolicy::FixedNode {
            node_id: node_id.clone(),
        },
    }
}

fn render_traffic_phases(
    phases: &[ProfileTrafficPhaseSpec],
    timing: &TimingParams,
) -> Vec<TrafficPhaseSpec> {
    let active_ms = timing
        .stop_time_ms
        .saturating_sub(timing.start_ms.saturating_add(timing.drain_lead_ms))
        .max(500);
    phases
        .iter()
        .map(|p| {
            let (start_offset_ms, end_offset_ms) = match p.window {
                TrafficPhaseWindow::Pct { start_pct, end_pct } => (
                    active_ms.saturating_mul(start_pct as u64) / 100,
                    active_ms.saturating_mul(end_pct as u64) / 100,
                ),
                TrafficPhaseWindow::Ms {
                    start_offset_ms,
                    end_offset_ms,
                } => (start_offset_ms, end_offset_ms),
            };
            TrafficPhaseSpec {
                start_offset_ms,
                end_offset_ms: end_offset_ms.max(start_offset_ms.saturating_add(1)),
                pacing_us: p.pacing_us,
                pipeline: p.pipeline,
            }
        })
        .collect()
}

fn build_phase3_4_workload(
    opts: &GenOptions,
    topo: &TopoChoice,
    faults: &mut FaultPlan,
    timing: &TimingParams,
    ctx: &mut EvalContext<'_>,
) -> Result<WorkloadSpec, String> {
    let profile = &opts.profile;
    let node_count = topo.layout.node_count();
    let mode = topo.layout.topology_mode();
    let is_repl = mode == TopologyMode::Replication && node_count >= 2;
    let is_cluster = mode == TopologyMode::Cluster && node_count >= 3;
    let is_multi = is_repl || is_cluster;
    let is_smoke = profile.effective_timing_preset() == TimingPreset::Smoke;

    let preload_allowed =
        !topo.eviction_mode.starts_with("allkeys-") && topo.eviction_mode != "noeviction";
    ctx.preload_allowed = Some(preload_allowed);

    // Phase 3: Keyspaces
    let default_slot_spec = if is_cluster {
        let shards = topo.layout.cluster_shards().map(|(s, _)| s).unwrap_or(3);
        KeySlotSpec::HashTaggedSlots {
            slots: cluster_active_slots(shards),
        }
    } else {
        KeySlotSpec::Untagged
    };

    // Determine effective activation + sizing overrides per declared keyspace.
    let mut required_ids: Vec<String> = Vec::new();
    let mut optional_ids: Vec<String> = Vec::new();
    let mut sizing_count: BTreeMap<String, SampledInt<u32>> = BTreeMap::new();
    let mut sizing_hot: BTreeMap<String, SampledInt<u8>> = BTreeMap::new();

    for ks in &profile.keyspaces {
        if !ctx.matches_opt(ks.when.as_ref()) {
            continue;
        }
        let mut forced_req = false;
        let mut count_spec = ks.count.clone();
        let mut hot_spec = ks.hot_key_bias_pct.clone();
        for ov in &profile.keyspace_selection.overrides {
            if !ctx.matches_opt(ov.when.as_ref()) {
                continue;
            }
            let matches_id = !ov.match_ids.is_empty() && ov.match_ids.contains(&ks.id);
            let matches_tag =
                !ov.match_tags.is_empty() && ov.match_tags.iter().any(|t| ks.tags.contains(t));
            if matches_id || matches_tag {
                if let Some(ref c) = ov.count {
                    count_spec = c.clone();
                }
                if let Some(ref h) = ov.hot_key_bias_pct {
                    hot_spec = h.clone();
                }
                if ov.force_required {
                    forced_req = true;
                }
            }
        }
        sizing_count.insert(ks.id.clone(), count_spec);
        sizing_hot.insert(ks.id.clone(), hot_spec);
        match ks.activation {
            KeyspaceActivation::Required | KeyspaceActivation::Conditional => {
                required_ids.push(ks.id.clone());
            }
            KeyspaceActivation::Optional => {
                if forced_req {
                    required_ids.push(ks.id.clone());
                } else {
                    optional_ids.push(ks.id.clone());
                }
            }
        }
    }

    let mut chosen_ks_ids: BTreeSet<String> = required_ids.into_iter().collect();
    if !optional_ids.is_empty() {
        let mut opt_rng =
            derive_keyed_rng(opts.seed, DOMAIN_WORKLOAD, "core", "optional_keyspaces");
        let want = match &profile.keyspace_selection.optional_count {
            Some(spec) => {
                (sample_u32(&mut opt_rng, spec, node_count) as usize).min(optional_ids.len())
            }
            None => optional_ids.len(),
        };
        rng_shuffle(&mut opt_rng, &mut optional_ids);
        for id in optional_ids.into_iter().take(want) {
            chosen_ks_ids.insert(id);
        }
    }

    let mut keyspaces: Vec<KeyspaceSpec> = Vec::new();
    let mut ks_by_id: BTreeMap<String, KeyspaceSpec> = BTreeMap::new();
    for ks in &profile.keyspaces {
        if !chosen_ks_ids.contains(&ks.id) {
            continue;
        }
        let mut krng = derive_keyed_rng(opts.seed, DOMAIN_WORKLOAD, "keyspace", &ks.id);
        let count = sample_u32(&mut krng, &sizing_count[&ks.id], node_count).max(2);
        let hot_key_bias_pct = sample_u8(&mut krng, &sizing_hot[&ks.id], node_count).min(100);
        let spec = KeyspaceSpec {
            id: ks.id.clone(),
            data_type: ks.data_type,
            prefix: ks.prefix.clone(),
            count,
            hot_key_bias_pct,
            slot_spec: ks
                .slot_spec
                .clone()
                .unwrap_or_else(|| default_slot_spec.clone()),
        };
        ks_by_id.insert(spec.id.clone(), spec.clone());
        keyspaces.push(spec);
    }
    ctx.active_keyspaces = chosen_ks_ids;

    let value_generators = profile.value_generators.clone();

    // Phase 4: Command templates + per-bucket weights + weight_adjustments
    let mut templates: Vec<CommandTemplate> = Vec::new();
    let mut active_tpl_tags: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut bucket_weights: BTreeMap<String, BTreeMap<String, u32>> = BTreeMap::new();
    let mut tpl_order: Vec<String> = Vec::new();

    for ptpl in &profile.command_templates {
        if !ctx.matches_opt(ptpl.when.as_ref()) {
            continue;
        }
        // Auto-prune templates referencing inactive keyspaces or missing value generators.
        let mut req_ks = BTreeSet::new();
        let mut req_vg = BTreeSet::new();
        for arg in &ptpl.template.argv {
            collect_arg_refs(arg, &mut req_ks, &mut req_vg);
        }
        for arg in &ptpl.template.watch_keys {
            collect_arg_refs(arg, &mut req_ks, &mut req_vg);
        }
        for sub in &ptpl.template.sub_commands {
            for arg in sub {
                collect_arg_refs(arg, &mut req_ks, &mut req_vg);
            }
        }
        if !req_ks.iter().all(|k| ctx.active_keyspaces.contains(k)) {
            continue;
        }
        if !req_vg.iter().all(|v| value_generators.contains_key(v)) {
            continue;
        }

        let mut concrete = ptpl.template.clone();
        normalize_template_for_topology(&mut concrete, is_cluster);
        let tid = concrete.id.clone();
        tpl_order.push(tid.clone());
        active_tpl_tags.insert(tid.clone(), ptpl.tags.clone());
        for (bucket, &w) in &ptpl.weights {
            if w > 0 {
                bucket_weights
                    .entry(bucket.clone())
                    .or_default()
                    .insert(tid.clone(), w);
            }
        }
        templates.push(concrete);
    }

    // Apply declarative weight adjustments across active templates.
    for adj in &profile.weight_adjustments {
        if !ctx.matches_opt(adj.when.as_ref()) {
            continue;
        }
        let bmap = bucket_weights.entry(adj.bucket.clone()).or_default();
        for tid in &tpl_order {
            let matches_id = !adj.match_ids.is_empty() && adj.match_ids.contains(tid);
            let matches_tag = !adj.match_tags.is_empty()
                && active_tpl_tags
                    .get(tid)
                    .is_some_and(|tags| adj.match_tags.iter().any(|t| tags.contains(t)));
            if !(matches_id || matches_tag) {
                continue;
            }
            let cur = bmap.get(tid).copied().unwrap_or(0);
            let next = match adj.op {
                WeightOp::Set(v) => v,
                WeightOp::Add(delta) => (cur as i64 + delta as i64).max(0) as u32,
                WeightOp::MulPct(pct) => {
                    if cur == 0 || pct == 0 {
                        0
                    } else {
                        ((cur as u64 * pct as u64) / 100).max(1) as u32
                    }
                }
            };
            if next > 0 {
                bmap.insert(tid.clone(), next);
            } else {
                bmap.remove(tid);
            }
        }
    }

    // Worker pools + overlays
    let churn_active = faults
        .active_fault_classes
        .contains(&FaultClass::ClientChurn);
    let default_dbs = if is_cluster { vec![0] } else { vec![0, 1] };
    let churn_role = profile
        .faults
        .churn_target_role
        .as_deref()
        .unwrap_or("churn_target");
    let mut resolved_churn_pool_id: Option<String> = None;

    let mut worker_pools: Vec<WorkerPoolSpec> = Vec::new();
    for ppool in &profile.worker_pools {
        if !ctx.matches_opt(ppool.when.as_ref()) {
            continue;
        }
        // Merge weight buckets in order (later bucket wins per template).
        let mut merged_w: BTreeMap<String, u32> = BTreeMap::new();
        for bname in &ppool.weight_buckets {
            if let Some(bmap) = bucket_weights.get(bname) {
                for (tid, &w) in bmap {
                    if w > 0 {
                        merged_w.insert(tid.clone(), w);
                    }
                }
            }
        }
        let weights: Vec<TemplateWeight> = tpl_order
            .iter()
            .filter_map(|tid| {
                merged_w.get(tid).copied().map(|weight| TemplateWeight {
                    template_id: tid.clone(),
                    weight,
                })
            })
            .collect();
        if weights.is_empty() {
            continue;
        }

        let mut prng = derive_keyed_rng(opts.seed, DOMAIN_WORKLOAD, "worker_pool", &ppool.pool_id);
        let count = sample_u32(&mut prng, &ppool.count, node_count).max(1);
        let protocol = sample_choice(&mut prng, &ppool.protocol);
        let tracking = if protocol == dst_schema::RespProtocolVersion::Resp3 {
            sample_choice(&mut prng, &ppool.tracking)
        } else {
            ClientTrackingMode::Off
        };
        let dbs = if is_cluster {
            vec![0]
        } else if ppool.dbs.is_empty() {
            default_dbs.clone()
        } else {
            ppool.dbs.clone()
        };
        let db_switch_prob_pct = if is_cluster {
            0
        } else {
            sample_u8(&mut prng, &ppool.db_switch_prob_pct, node_count).min(100)
        };
        let pipeline = sample_pipeline(&mut prng, &ppool.pipeline, node_count);
        let mut abrupt_disconnect = sample_disconnect(
            &mut prng,
            &ppool.abrupt_disconnect,
            churn_active,
            node_count,
        );
        let mut op_timeout_ms = ppool.op_timeout_ms;
        let mut auth = ppool
            .auth
            .as_ref()
            .and_then(|a| sample_choice(&mut prng, a));
        let mut tls_mode = ppool.tls_mode;
        let mut dynamic_multi = ppool.dynamic_multi;
        let mut dynamic_eval = ppool.dynamic_eval;
        let mut wire_framing = ppool.wire_framing;
        let mut slow_reader = ppool.slow_reader;
        let mut traffic_phases = render_traffic_phases(&ppool.traffic_phases, timing);
        let mut stateful_workflow = ppool.stateful_workflow;

        // Apply matching worker_pool_overlays in declaration order.
        for ov in &profile.worker_pool_overlays {
            if !ctx.matches_opt(ov.when.as_ref()) {
                continue;
            }
            let match_id =
                !ov.match_pool_ids.is_empty() && ov.match_pool_ids.contains(&ppool.pool_id);
            let match_role = !ov.match_roles.is_empty()
                && ov
                    .match_roles
                    .iter()
                    .any(|r| r == "all" || ppool.roles.contains(r));
            if !(match_id || match_role) {
                continue;
            }
            let mut orng = derive_keyed_rng(
                opts.seed,
                DOMAIN_WORKLOAD,
                "worker_overlay",
                &format!("{}:{}", ov.id, ppool.pool_id),
            );
            if let Some(t) = ov.op_timeout_ms {
                op_timeout_ms = Some(t);
            }
            if let Some(ref a) = ov.auth {
                auth = sample_choice(&mut orng, a);
            }
            if let Some(tm) = ov.tls_mode {
                tls_mode = tm;
            }
            if let Some(ref dp) = ov.abrupt_disconnect_prob_pct {
                let p = sample_u8(&mut orng, dp, node_count);
                abrupt_disconnect.prob_pct = abrupt_disconnect.prob_pct.max(p);
            }
            if let Some(dm) = ov.dynamic_multi {
                dynamic_multi = Some(dm);
            }
            if let Some(de) = ov.dynamic_eval {
                dynamic_eval = Some(de);
            }
            if let Some(wf) = ov.wire_framing {
                wire_framing = Some(wf);
            }
            if let Some(sr) = ov.slow_reader {
                slow_reader = Some(sr);
            }
            if let Some(ref tp) = ov.traffic_phases {
                traffic_phases = render_traffic_phases(tp, timing);
            }
            if let Some(sw) = ov.stateful_workflow {
                stateful_workflow = Some(sw);
            }
        }

        let use_tls = match tls_mode {
            PoolTlsMode::Auto => topo.tls_port.is_some(),
            PoolTlsMode::Always => true,
            PoolTlsMode::Never => false,
        };

        if resolved_churn_pool_id.is_none() && ppool.roles.contains(churn_role) {
            resolved_churn_pool_id = Some(ppool.pool_id.clone());
        }

        worker_pools.push(WorkerPoolSpec {
            pool_id: ppool.pool_id.clone(),
            count,
            target: resolve_worker_target(&ppool.target, &topo.layout),
            protocol,
            tracking,
            dbs,
            db_switch_prob_pct,
            pacing_us: ppool.pacing_us,
            pipeline,
            abrupt_disconnect,
            op_timeout_ms,
            auth,
            use_tls,
            dynamic_multi,
            dynamic_eval,
            wire_framing,
            slow_reader,
            traffic_phases,
            stateful_workflow,
            weights,
        });
    }

    if worker_pools.is_empty() {
        return Err(format!(
            "profile `{}` seed {} produced zero active worker_pools",
            profile.profile_id, opts.seed
        ));
    }

    // Patch any ClientChurn directives to target the resolved churn pool ID.
    let churn_target_pool =
        resolved_churn_pool_id.unwrap_or_else(|| worker_pools[0].pool_id.clone());
    for atom in &mut faults.atoms {
        if let FaultAction::ClientDirective { directive } = &mut atom.action {
            match directive {
                ClientDirectiveSpec::LoadBurst { pool_id, .. }
                | ClientDirectiveSpec::ForcePipeline { pool_id, .. }
                | ClientDirectiveSpec::AbruptDisconnect { pool_id, .. } => {
                    if pool_id.is_none() {
                        *pool_id = Some(churn_target_pool.clone());
                    }
                }
            }
        }
    }

    // Observer pools
    let mut observer_pools: Vec<ObserverPoolSpec> = Vec::new();
    for obs in &profile.observer_pools {
        if !ctx.matches_opt(obs.when()) {
            continue;
        }
        let mut orng = derive_keyed_rng(opts.seed, DOMAIN_WORKLOAD, "observer", obs.observer_id());
        match obs {
            ProfileObserverSpec::Monitor {
                observer_id,
                target,
                prob_pct,
                ..
            } => {
                if *prob_pct < 100 && !rng_pct(&mut orng, *prob_pct) {
                    continue;
                }
                observer_pools.push(ObserverPoolSpec::Monitor {
                    observer_id: observer_id.clone(),
                    target: resolve_endpoint(target, is_multi),
                });
            }
            ProfileObserverSpec::PubSub {
                observer_id,
                target,
                protocol,
                patterns,
                channels,
                sharded_channels,
                prob_pct,
                ..
            } => {
                if *prob_pct < 100 && !rng_pct(&mut orng, *prob_pct) {
                    continue;
                }
                observer_pools.push(ObserverPoolSpec::PubSub {
                    observer_id: observer_id.clone(),
                    target: resolve_endpoint(target, is_multi),
                    protocol: sample_choice(&mut orng, protocol),
                    patterns: patterns.clone(),
                    channels: channels.clone(),
                    sharded_channels: sharded_channels.clone(),
                });
            }
            ProfileObserverSpec::TrackingProbe {
                observer_id,
                target,
                mode,
                arm_interval_ms,
                probe_keyspaces,
                prefixes,
                noloop,
                optin,
                prob_pct,
                ..
            } => {
                if *prob_pct < 100 && !rng_pct(&mut orng, *prob_pct) {
                    continue;
                }
                let trk_mode = sample_choice(&mut orng, mode);
                let active_probe_ks: Vec<String> = probe_keyspaces
                    .iter()
                    .filter(|k| ctx.active_keyspaces.contains(*k))
                    .cloned()
                    .collect();
                if trk_mode == ClientTrackingMode::Standard && active_probe_ks.is_empty() {
                    continue;
                }
                observer_pools.push(ObserverPoolSpec::TrackingProbe {
                    observer_id: observer_id.clone(),
                    target: resolve_endpoint(target, is_multi),
                    mode: trk_mode,
                    arm_interval_ms: *arm_interval_ms,
                    probe_keyspaces: active_probe_ks,
                    prefixes: prefixes.clone(),
                    noloop: sample_choice(&mut orng, noloop),
                    optin: sample_choice(&mut orng, optin),
                });
            }
            ProfileObserverSpec::ScanPttlReader {
                observer_id,
                target,
                dbs,
                interval_ms,
                count_hint,
                prob_pct,
                ..
            } => {
                if *prob_pct < 100 && !rng_pct(&mut orng, *prob_pct) {
                    continue;
                }
                let eff_dbs = if is_cluster {
                    vec![0]
                } else if dbs.is_empty() {
                    default_dbs.clone()
                } else {
                    dbs.clone()
                };
                observer_pools.push(ObserverPoolSpec::ScanPttlReader {
                    observer_id: observer_id.clone(),
                    target: resolve_endpoint(target, is_multi),
                    dbs: eff_dbs,
                    interval_ms: *interval_ms,
                    count_hint: *count_hint,
                });
            }
            ProfileObserverSpec::InfoSampler {
                observer_id,
                target,
                interval_ms,
                sections,
                prob_pct,
                ..
            } => {
                if *prob_pct < 100 && !rng_pct(&mut orng, *prob_pct) {
                    continue;
                }
                let mut merged_sections = sections.clone();
                if is_cluster && !merged_sections.iter().any(|s| s == "cluster_info") {
                    merged_sections.push("cluster_info".to_owned());
                }
                for extra_sec in &profile.extra_info_sections {
                    if !extra_sec.trim().is_empty()
                        && !merged_sections.iter().any(|s| s == extra_sec)
                    {
                        merged_sections.push(extra_sec.clone());
                    }
                }
                observer_pools.push(ObserverPoolSpec::InfoSampler {
                    observer_id: observer_id.clone(),
                    target: resolve_endpoint(target, is_multi),
                    interval_ms: *interval_ms,
                    sections: merged_sections,
                });
            }
        }
    }

    // Preload
    let mut pre_rng = derive_keyed_rng(opts.seed, DOMAIN_WORKLOAD, "core", "preload");
    let preload_pct =
        profile
            .persistence
            .preload_prob_pct
            .unwrap_or(if is_smoke { 100 } else { 75 });
    let preload_enabled = preload_allowed
        && (preload_pct >= 100 || (preload_pct > 0 && rng_pct(&mut pre_rng, preload_pct)));
    let preload = if preload_enabled {
        let key_count = if is_smoke || topo.eviction_mode != "none" {
            rng_range_u64(&mut pre_rng, 6, 14) as u32
        } else {
            rng_range_u64(&mut pre_rng, 10, 28) as u32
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
            value_bytes: rng_range_u64(&mut pre_rng, 24, 64) as u32,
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

    let cluster_shards = topo.layout.cluster_shards().map(|(s, _)| s).unwrap_or(3);
    let client_nodes: Vec<ClientNodeEndpoint> = (0..node_count)
        .map(|idx| ClientNodeEndpoint {
            node_id: node_id_for_index(idx),
            ip: node_ip_for_index(idx),
            port: NODE_PORT,
            tls_port: topo.tls_port,
            role_hint: if is_cluster {
                if idx < cluster_shards {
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

    // Bootstrap commands (PreSave -> SAVE -> Cluster mesh -> PostSave)
    let direct_replicas = topo.layout.direct_replica_indices().len();
    let expand_bootstrap_arg = |raw: &str, key: Option<&str>, idx: Option<u32>| -> String {
        let mut s = raw
            .replace("{direct_replicas}", &direct_replicas.to_string())
            .replace("{primary_ip}", NODE_IP)
            .replace("{node_port}", &NODE_PORT.to_string())
            .replace(
                "{tls_port}",
                &topo.tls_port.unwrap_or(NODE_PORT).to_string(),
            );
        if let Some(k) = key {
            s = s.replace("{key}", k);
        }
        if let Some(i) = idx {
            s = s.replace("{idx}", &i.to_string());
        }
        s
    };

    let emit_bootstrap_phase = |phase: BootstrapPhase, out: &mut Vec<InitCmdSpec>| {
        for bc in &profile.bootstrap_commands {
            if bc.phase != phase || !ctx.matches_opt(bc.when.as_ref()) {
                continue;
            }
            let target = resolve_endpoint(&bc.target, is_multi);
            if let Some(ref ks_id) = bc.for_each_key_in {
                let Some(ks) = ks_by_id.get(ks_id) else {
                    continue;
                };
                for idx in 0..ks.count {
                    let key_name = format!("{}{idx}", ks.prefix);
                    let argv = bc
                        .argv
                        .iter()
                        .map(|a| expand_bootstrap_arg(a, Some(&key_name), Some(idx)))
                        .collect();
                    out.push(InitCmdSpec {
                        target: target.clone(),
                        argv,
                        reapply_on_run_id_change: bc.reapply_on_run_id_change,
                    });
                }
            } else {
                let argv = bc
                    .argv
                    .iter()
                    .map(|a| expand_bootstrap_arg(a, None, None))
                    .collect();
                out.push(InitCmdSpec {
                    target,
                    argv,
                    reapply_on_run_id_change: bc.reapply_on_run_id_change,
                });
            }
        }
    };

    let mut init_commands: Vec<InitCmdSpec> = Vec::new();
    emit_bootstrap_phase(BootstrapPhase::PreSave, &mut init_commands);

    let all_or_n1 = if is_multi {
        EndpointSelector::AllNodes
    } else {
        EndpointSelector::Node {
            node_id: NODE_ID.to_owned(),
        }
    };
    init_commands.push(InitCmdSpec {
        target: all_or_n1,
        argv: vec!["SAVE".to_owned()],
        reapply_on_run_id_change: false,
    });

    if is_cluster {
        let initial_slots = cluster_initial_slots(cluster_shards);
        // Mesh all primaries directly so cluster bus handshakes converge immediately.
        for src_idx in 1..cluster_shards {
            for peer_idx in 0..src_idx {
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
        }
        // Pair every replica (0, 1, or 2 per shard) directly with its primary.
        for r_idx in cluster_shards..node_count {
            let p_idx = r_idx % cluster_shards;
            init_commands.push(InitCmdSpec {
                target: EndpointSelector::Node {
                    node_id: node_id_for_index(r_idx),
                },
                argv: vec![
                    "CLUSTER".to_owned(),
                    "MEET".to_owned(),
                    node_ip_for_index(p_idx),
                    NODE_PORT.to_string(),
                ],
                reapply_on_run_id_change: false,
            });
        }
        for (p_idx, &[lo, hi]) in initial_slots.iter().enumerate() {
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
        for r_idx in cluster_shards..node_count {
            let primary_id = node_id_for_index(r_idx % cluster_shards);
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

    emit_bootstrap_phase(BootstrapPhase::PostSave, &mut init_commands);

    // TLS client & adversarial TLS fault pools
    let (tls, tls_fault_pools) = if topo.tls_port.is_some() {
        if let Some(ref p_tls) = profile.tls {
            let mut fps = Vec::new();
            for fp in &p_tls.fault_pools {
                if !ctx.matches_opt(fp.when.as_ref()) {
                    continue;
                }
                let mut trng =
                    derive_keyed_rng(opts.seed, DOMAIN_WORKLOAD, "tls_fault_pool", &fp.pool_id);
                fps.push(TlsFaultPoolSpec {
                    pool_id: fp.pool_id.clone(),
                    count: sample_u32(&mut trng, &fp.count, node_count).max(1),
                    target: resolve_endpoint(&fp.target, is_multi),
                    pacing_us: fp.pacing_us,
                    modes: fp.modes.clone(),
                    stall_ms: fp.stall_ms,
                });
            }
            (Some(p_tls.client.clone()), fps)
        } else {
            (None, Vec::new())
        }
    } else {
        (None, Vec::new())
    };

    let cluster_has_replicas = topo.layout.cluster_shards().is_some_and(|(_, rps)| rps > 0);
    let ready_timeout_ms = if is_cluster {
        8000
    } else if topo.layout.is_chained_replication() {
        6500
    } else if is_repl {
        5000
    } else {
        4000
    };

    Ok(WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: opts.seed,
        suite: profile.profile_id.clone(),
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
            ready_timeout_ms,
            wait_repl_connected: is_repl || (is_cluster && cluster_has_replicas),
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
        preexec_error_rules: profile
            .preexec_error_rules
            .clone()
            .unwrap_or_else(PreExecErrorRules::default_v1),
        keyspaces,
        value_generators,
        command_templates: templates,
        worker_pools,
        observer_pools,
        tls,
        tls_fault_pools,
        explicit_worker_ops: None,
    })
}

/// Generates a complete, schema-validated DST workload and fault schedule from `opts`.
pub fn generate_run(opts: &GenOptions) -> Result<GeneratedRun, String> {
    validate_profile(&opts.profile)?;
    let timing = compute_timing(
        opts.profile.effective_timing_preset(),
        opts.duration_ms_override,
    )?;

    // Phase 1: Topology, persistence, and PreFault config_axes.
    let (mut topo, mut ctx) = build_phase1_topology(opts)?;

    // Phase 2: Fault plan + PostFault config_axes.
    let mut faults = build_phase2_fault_plan(opts.seed, &opts.profile, &topo, &timing, &mut ctx);
    ctx.may_toggle_fsync_non_always = faults.may_toggle_fsync_non_always;

    apply_config_axes(
        opts.seed,
        &opts.profile,
        ConfigAxisStage::PostFault,
        &mut topo.valkey_config,
        &mut ctx,
    );
    // Re-apply static overrides so they strictly win over PostFault axes as well.
    for (k, vals) in &opts.profile.server_conf_overrides {
        topo.valkey_config.insert(k.clone(), vals.clone());
    }

    // Dynamic `CONFIG SET dir` requires `enable-protected-configs yes` (Shadow client IP is
    // non-loopback `11.0.0.10`, so `local` is insufficient). Auto-enable only when the generated
    // schedule actually contains a `CONFIG SET dir` admin action and the profile did not override it.
    let has_dynamic_config_dir = faults.atoms.iter().any(|atom| {
        let FaultAction::ValkeyAdmin {
            pipeline,
            quiesce_undo,
            ..
        } = &atom.action
        else {
            return false;
        };
        pipeline
            .iter()
            .chain(quiesce_undo.iter().flat_map(|v| v.iter()))
            .any(|cmd| {
                cmd.len() >= 4
                    && cmd[0].eq_ignore_ascii_case("CONFIG")
                    && cmd[1].eq_ignore_ascii_case("SET")
                    && cmd[2].eq_ignore_ascii_case("dir")
            })
    });
    if has_dynamic_config_dir && !has_conf_override(&opts.profile, "enable-protected-configs") {
        topo.valkey_config.insert(
            "enable-protected-configs".to_owned(),
            vec!["yes".to_owned()],
        );
    }

    // Phase 3 & 4: Keyspaces, commands, pools, observers, bootstrap, TLS.
    let workload = build_phase3_4_workload(opts, &topo, &mut faults, &timing, &mut ctx)?;

    // Build ServerNodeSpec entries for all nodes in the chosen TopologyLayout.
    let node_count = topo.layout.node_count();
    let mode = topo.layout.topology_mode();
    let is_repl = mode == TopologyMode::Replication && node_count >= 2;
    let is_cluster = mode == TopologyMode::Cluster && node_count >= 3;
    let cluster_shards = topo.layout.cluster_shards().map(|(s, _)| s).unwrap_or(3);
    let cluster_slots = if is_cluster {
        cluster_initial_slots(cluster_shards)
    } else {
        Vec::new()
    };
    let has_replicaof_override = has_conf_override(&opts.profile, "replicaof")
        || has_conf_override(&opts.profile, "slaveof");
    let repl_port = if topo.tls_replication {
        topo.tls_port.unwrap_or(NODE_PORT)
    } else {
        NODE_PORT
    };

    let server_nodes: Vec<ServerNodeSpec> = (0..node_count)
        .map(|idx| {
            let (initial_role, initial_primary_node, initial_slots) = if is_cluster {
                if idx < cluster_shards {
                    (
                        InitialRole::Primary,
                        None,
                        Some(vec![cluster_slots[idx as usize]]),
                    )
                } else {
                    (
                        InitialRole::Replica,
                        Some(node_id_for_index(idx % cluster_shards)),
                        None,
                    )
                }
            } else if idx == 0 {
                (InitialRole::Primary, None, None)
            } else {
                (InitialRole::Replica, Some(NODE_ID.to_owned()), None)
            };

            let mut valkey_config = topo.valkey_config.clone();
            if is_repl && !has_replicaof_override {
                if let Some(upstream_idx) = topo.layout.upstream_of(idx) {
                    if upstream_idx > 0 {
                        // Chained / tree replication (`n{idx+1}` follows `n{upstream_idx+1}`):
                        // `dst-runner` honors explicit `replicaof` in `valkey_config` over
                        // `initial_primary_node`, keeping `initial_primary_node = Some("n1")`
                        // valid under `dst-schema`.
                        valkey_config.insert(
                            "replicaof".to_owned(),
                            vec![format!("{} {}", node_ip_for_index(upstream_idx), repl_port)],
                        );
                    }
                }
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
        if effective_fault_classes(&opts.profile, mode).contains(&FaultClass::SlotMigration) {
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
            mode,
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
        topology_layout: topo.layout.label(),
        persistence_mode: topo.persistence_mode,
        io_threads: topo.io_threads,
        bg_op: faults.bg_op,
        eviction_mode: topo.eviction_mode,
        active_fault_classes: faults.active_fault_classes,
        axis_values: ctx.axis_values,
        active_packs: opts.profile.resolved_packs.clone(),
    };

    Ok(GeneratedRun {
        workload,
        schedule,
        coverage,
        plugins: opts.profile.plugins.clone(),
        planted_bug: None,
    })
}
