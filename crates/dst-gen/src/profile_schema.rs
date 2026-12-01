// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Declarative Profile JSON Schema (`schema_version: 1`), recursive `extends` resolver,
//! `$file:` payload loader, and static phase-order validator for `dst-gen`.

use crate::{FaultClass, PersistenceMode};
use dst_schema::{
    ArgExpr, ClientTlsSpec, ClientTrackingMode, CommandTemplate, DisconnectMechanism, DiskOpKind,
    DynamicEvalSpec, DynamicMultiSpec, KeyDataType, KeySlotSpec, PipelineSpec, PreExecErrorRules,
    RangeU64, RespProtocolVersion, SlowReaderSpec, StatefulWorkflowSpec, TlsFaultKind,
    TopologyMode, ValueGenSpec, WireFramingSpec, WorkerAuthSpec,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Current declarative profile JSON schema version.
pub const PROFILE_SCHEMA_VERSION: u32 = 1;

/// Canonical known-bug gate identifiers used in `allow_known_bugs` and `ConditionExpr`.
pub mod known_bugs {
    pub const BUG2_FSYNC_DIR_EIO_BGREWRITE: &str = "bug2_fsync_dir_eio_bgrewrite";
    pub const BUG3_IO_THREADS_FSYNC_ALWAYS: &str = "bug3_io_threads_fsync_always";
    pub const U1_MANIFEST_STAT_EIO: &str = "u1_manifest_stat_eio";
    pub const U3_AOF_OFF_REWRITE_STALE_INCR: &str = "u3_aof_off_rewrite_stale_incr";
    pub const BUG4_RESP_AOF_STREAM_PEL_LOSS: &str = "bug4_resp_aof_stream_pel_loss";
    pub const BUG5_EVERYSEC_FSYNC_DISCARD_DIRTY: &str = "bug5_everysec_fsync_discard_dirty";
    pub const BUG6_EVERYSEC_BGREWRITE_TORN_INCR: &str = "bug6_everysec_bgrewrite_torn_incr";
    pub const BUG7_EVERYSEC_FSYNC_MISCONF_DEADLOCK: &str = "bug7_everysec_fsync_misconf_deadlock";
    pub const BUG8_FORKLESS_DISKLESS_RDB_OPCODE_242: &str = "bug8_forkless_diskless_rdb_opcode_242";
    pub const BUG16_BITFIELD_OVERFLOW_FAIL_UNPROPAGATED: &str =
        "bug16_bitfield_overflow_fail_unpropagated";
    pub const BUG17_SWAPDB_TRACKING_STALE_CACHE: &str = "bug17_swapdb_tracking_stale_cache";
}

fn default_true() -> bool {
    true
}

fn default_pct_100() -> u8 {
    100
}

fn default_weight_one() -> u32 {
    1
}

fn default_close_fin() -> DisconnectMechanism {
    DisconnectMechanism::CloseFin
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Weighted discrete candidate used by `SampledInt`, `SampledChoice`, and `SampledVar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeightedChoice<T> {
    pub value: T,
    #[serde(default = "default_weight_one")]
    pub weight: u32,
}

/// Deterministic per-seed integer sampler (`fixed` literal, inclusive `range`, `one_of`, or `per_replica`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SampledInt<T> {
    Spec(SampledIntSpec<T>),
    Fixed(T),
}

impl<T: Default> Default for SampledInt<T> {
    fn default() -> Self {
        Self::Fixed(T::default())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "sample", rename_all = "snake_case", deny_unknown_fields)]
pub enum SampledIntSpec<T> {
    Range {
        min: T,
        max: T,
    },
    OneOf {
        choices: Vec<WeightedChoice<T>>,
    },
    /// Scales with topology replica count (`(node_count - 1).clamp(1, max)`).
    PerReplica {
        max: T,
    },
}

/// Deterministic per-seed discrete value sampler (`fixed` value or weighted `one_of`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SampledChoice<T> {
    Spec(SampledChoiceSpec<T>),
    Fixed(T),
}

impl<T: Default> Default for SampledChoice<T> {
    fn default() -> Self {
        Self::Fixed(T::default())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "sample", rename_all = "snake_case", deny_unknown_fields)]
pub enum SampledChoiceSpec<T> {
    OneOf { choices: Vec<WeightedChoice<T>> },
}

/// Deterministic per-atom string/integer variable sampler for `ProfileDirectorAction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SampledVar {
    Spec(SampledVarSpec),
    Fixed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "sample", rename_all = "snake_case", deny_unknown_fields)]
pub enum SampledVarSpec {
    Range {
        min: i64,
        max: i64,
    },
    OneOf {
        choices: Vec<WeightedChoice<String>>,
        /// When `true` and a `DedicatedWindow` action emits multiple atoms, avoid reusing
        /// previously chosen values until exhausted (e.g., `WRITE` then `ALL`).
        #[serde(default)]
        unique_across_atoms: bool,
    },
}

/// Merge mode for list sections (`keyspaces`, `worker_pools`, `observer_pools`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListMergeMode {
    #[default]
    Merge,
    Replace,
}

/// Coarse topology layout discriminator usable inside `ConditionExpr::layout_in`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyLayoutKind {
    Standalone,
    ReplicationStar,
    ReplicationChained,
    ReplicationTree,
    Cluster,
}

/// First-class topology layout variant selected per seed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TopologyLayout {
    Standalone,
    /// 1 primary (`n1`) + `nodes - 1` direct replicas (`nodes` in `2..=5`).
    ReplicationStar {
        nodes: u32,
    },
    /// Linear chain `n1 -> n2 -> ... -> n{nodes}` (`nodes` in `3..=5`).
    ReplicationChained {
        nodes: u32,
    },
    /// Arbitrary replication tree rooted at `n1` (`parents[i]` = 0-based upstream index for `n{i+2}`).
    ReplicationTree {
        parents: Vec<u32>,
    },
    /// Multi-shard Valkey Cluster (`shards` in `3..=6`, `replicas_per_shard` in `0..=2`).
    Cluster {
        shards: u32,
        replicas_per_shard: u32,
    },
}

impl TopologyLayout {
    pub fn kind(&self) -> TopologyLayoutKind {
        match self {
            Self::Standalone => TopologyLayoutKind::Standalone,
            Self::ReplicationStar { .. } => TopologyLayoutKind::ReplicationStar,
            Self::ReplicationChained { .. } => TopologyLayoutKind::ReplicationChained,
            Self::ReplicationTree { .. } => TopologyLayoutKind::ReplicationTree,
            Self::Cluster { .. } => TopologyLayoutKind::Cluster,
        }
    }

    pub fn topology_mode(&self) -> TopologyMode {
        match self {
            Self::Standalone => TopologyMode::Standalone,
            Self::ReplicationStar { .. }
            | Self::ReplicationChained { .. }
            | Self::ReplicationTree { .. } => TopologyMode::Replication,
            Self::Cluster { .. } => TopologyMode::Cluster,
        }
    }

    pub fn node_count(&self) -> u32 {
        match self {
            Self::Standalone => 1,
            Self::ReplicationStar { nodes } | Self::ReplicationChained { nodes } => *nodes,
            Self::ReplicationTree { parents } => parents.len() as u32 + 1,
            Self::Cluster {
                shards,
                replicas_per_shard,
            } => shards * (1 + replicas_per_shard),
        }
    }

    pub fn cluster_shards(&self) -> Option<(u32, u32)> {
        match self {
            Self::Cluster {
                shards,
                replicas_per_shard,
            } => Some((*shards, *replicas_per_shard)),
            _ => None,
        }
    }

    /// Returns the 0-based upstream primary/parent node index for 0-based node `idx`.
    pub fn upstream_of(&self, idx: u32) -> Option<u32> {
        match self {
            Self::Standalone => None,
            Self::ReplicationStar { .. } => (idx > 0).then_some(0),
            Self::ReplicationChained { .. } => (idx > 0).then(|| idx - 1),
            Self::ReplicationTree { parents } => {
                if idx == 0 {
                    None
                } else {
                    parents.get((idx - 1) as usize).copied()
                }
            }
            Self::Cluster { shards, .. } => (idx >= *shards).then_some(idx % *shards),
        }
    }

    /// Returns 0-based indices of direct replicas of primary `n1` (`idx == 0`).
    pub fn direct_replica_indices(&self) -> Vec<u32> {
        (1..self.node_count())
            .filter(|&i| self.upstream_of(i) == Some(0))
            .collect()
    }

    /// Returns `true` iff this is a multi-hop replication topology (some replica has upstream != `n1`).
    pub fn is_chained_replication(&self) -> bool {
        self.topology_mode() == TopologyMode::Replication
            && (1..self.node_count()).any(|i| self.upstream_of(i).is_some_and(|u| u > 0))
    }

    /// Canonical matrix/coverage label for this topology layout.
    pub fn label(&self) -> String {
        match self {
            Self::Standalone => "standalone".to_owned(),
            Self::ReplicationStar { nodes } => format!("replication_star_{nodes}"),
            Self::ReplicationChained { nodes } => format!("replication_chained_{nodes}"),
            Self::ReplicationTree { parents } => {
                let p: Vec<String> = parents.iter().map(ToString::to_string).collect();
                format!("replication_tree_{}", p.join("_"))
            }
            Self::Cluster {
                shards,
                replicas_per_shard,
            } => format!("cluster_{shards}x{replicas_per_shard}"),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Standalone => Ok(()),
            Self::ReplicationStar { nodes } => {
                if !(2..=5).contains(nodes) {
                    return Err(format!(
                        "replication_star nodes={nodes} out of range (expected 2..=5)"
                    ));
                }
                Ok(())
            }
            Self::ReplicationChained { nodes } => {
                if !(3..=5).contains(nodes) {
                    return Err(format!(
                        "replication_chained nodes={nodes} out of range (expected 3..=5)"
                    ));
                }
                Ok(())
            }
            Self::ReplicationTree { parents } => {
                if parents.is_empty() || parents.len() > 4 {
                    return Err(format!(
                        "replication_tree parents length {} out of range (expected 1..=4, i.e. 2..=5 nodes)",
                        parents.len()
                    ));
                }
                for (i, &p) in parents.iter().enumerate() {
                    if (p as usize) > i {
                        return Err(format!(
                            "replication_tree parents[{i}]={p} must reference an earlier node (0..={i})"
                        ));
                    }
                }
                Ok(())
            }
            Self::Cluster {
                shards,
                replicas_per_shard,
            } => {
                if !(3..=6).contains(shards) {
                    return Err(format!(
                        "cluster shards={shards} out of range (expected 3..=6)"
                    ));
                }
                if *replicas_per_shard > 2 {
                    return Err(format!(
                        "cluster replicas_per_shard={replicas_per_shard} out of range (expected 0..=2)"
                    ));
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightedTopologyLayout {
    #[serde(flatten)]
    pub layout: TopologyLayout,
    #[serde(default = "default_weight_one")]
    pub weight: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimingPreset {
    Default,
    Smoke,
    Cluster,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopologyProfileSpec {
    #[serde(default)]
    pub layouts: Vec<WeightedTopologyLayout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing_preset: Option<TimingPreset>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistenceProfileSpec {
    #[serde(default)]
    pub modes: Vec<PersistenceMode>,
    #[serde(default)]
    pub io_threads_choices: Vec<u32>,
    #[serde(default)]
    pub eviction_modes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eviction_maxmemory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preload_prob_pct: Option<u8>,
}

/// Typed cross-dimension guard predicate evaluated deterministically per seed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionExpr {
    #[serde(default)]
    pub topology_in: Vec<TopologyMode>,
    #[serde(default)]
    pub layout_in: Vec<TopologyLayoutKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_nodes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_nodes: Option<u32>,
    #[serde(default)]
    pub persistence_in: Vec<PersistenceMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appendonly: Option<bool>,
    #[serde(default)]
    pub appendfsync_in: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub may_toggle_fsync_non_always: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resp_aof_rewrite_possible: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eviction_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preload_allowed: Option<bool>,
    #[serde(default)]
    pub bg_op_in: Vec<String>,
    /// Match chosen config axis variant: `"axis_id"` (any variant != `"off"`) or `"axis_id=variant"`.
    #[serde(default)]
    pub require_axes: Vec<String>,
    #[serde(default)]
    pub forbid_axes: Vec<String>,
    #[serde(default)]
    pub require_fault_classes: Vec<FaultClass>,
    #[serde(default)]
    pub forbid_fault_classes: Vec<FaultClass>,
    #[serde(default)]
    pub require_keyspaces: Vec<String>,
    #[serde(default)]
    pub forbid_keyspaces: Vec<String>,
    #[serde(default)]
    pub require_packs: Vec<String>,
    #[serde(default)]
    pub forbid_packs: Vec<String>,
    #[serde(default)]
    pub require_known_bugs: Vec<String>,
    #[serde(default)]
    pub forbid_known_bugs: Vec<String>,
    #[serde(default)]
    pub any_of: Vec<ConditionExpr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not: Option<Box<ConditionExpr>>,
}

/// Evaluation phase ordering used for static validation of `ConditionExpr` references.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvalPhase {
    Phase1PreFaultConfig = 1,
    Phase2FaultAndPostConfig = 2,
    Phase3Keyspaces = 3,
    Phase4Workload = 4,
}

impl ConditionExpr {
    /// Statically rejects any predicate that references state not yet computed in `phase`.
    pub fn validate_for_phase(&self, phase: EvalPhase, context: &str) -> Result<(), String> {
        if phase < EvalPhase::Phase2FaultAndPostConfig
            && (!self.bg_op_in.is_empty()
                || !self.require_fault_classes.is_empty()
                || !self.forbid_fault_classes.is_empty()
                || self.may_toggle_fsync_non_always.is_some()
                || self.resp_aof_rewrite_possible.is_some())
        {
            return Err(format!(
                "{context}: condition references Phase-2 fault predicates during Phase 1"
            ));
        }
        if phase < EvalPhase::Phase3Keyspaces && self.preload_allowed.is_some() {
            return Err(format!(
                "{context}: condition references preload_allowed before Phase 3"
            ));
        }
        if phase < EvalPhase::Phase4Workload
            && (!self.require_keyspaces.is_empty() || !self.forbid_keyspaces.is_empty())
        {
            return Err(format!(
                "{context}: condition references keyspaces before Phase 4"
            ));
        }
        for sub in &self.any_of {
            sub.validate_for_phase(phase, context)?;
        }
        if let Some(neg) = &self.not {
            neg.validate_for_phase(phase, context)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigAxisStage {
    #[default]
    PreFault,
    PostFault,
}

/// Per-seed randomized `valkey.conf` dimension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigAxisSpec {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub stage: ConfigAxisStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    /// Skip evaluating this axis (leaving it `"off"`) if `server_conf_overrides` explicitly sets
    /// any of these case-insensitive directive names.
    #[serde(default)]
    pub skip_if_conf_overridden: Vec<String>,
    #[serde(default = "default_pct_100")]
    pub prob_pct: u8,
    #[serde(default)]
    pub variants: Vec<ConfigAxisVariant>,
    #[serde(default)]
    pub track_in_matrix: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigAxisVariant {
    pub id: String,
    #[serde(default = "default_weight_one")]
    pub weight: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    #[serde(default)]
    pub conf: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub conf_sampled: BTreeMap<String, SampledChoice<String>>,
    /// When `true` and `conf_sampled` has >= 2 keys whose sampled values are all identical,
    /// deterministically flip one key to an alternate choice (used by mixed lazyfree).
    #[serde(default, skip_serializing_if = "is_false")]
    pub ensure_non_uniform: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyspaceActivation {
    #[default]
    Required,
    Optional,
    /// Activated whenever `when` passes (never counted toward `optional_count`).
    Conditional,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyspaceSelectionSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optional_count: Option<SampledInt<u32>>,
    #[serde(default)]
    pub overrides: Vec<KeyspaceSizingOverride>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyspaceSizingOverride {
    pub id: String,
    #[serde(default)]
    pub match_tags: Vec<String>,
    #[serde(default)]
    pub match_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<SampledInt<u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hot_key_bias_pct: Option<SampledInt<u8>>,
    /// When `true`, promotes matching `Optional` keyspaces to `Required` when `when` passes
    /// (e.g., `encoding_churn` requiring all four collection types).
    #[serde(default, skip_serializing_if = "is_false")]
    pub force_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileKeyspaceSpec {
    pub id: String,
    pub data_type: KeyDataType,
    pub prefix: String,
    pub count: SampledInt<u32>,
    pub hot_key_bias_pct: SampledInt<u8>,
    #[serde(default)]
    pub activation: KeyspaceActivation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    #[serde(default)]
    pub tags: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_spec: Option<KeySlotSpec>,
}

/// Declarative command template with conditional guards, per-bucket weights, and tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileCommandTemplate {
    #[serde(flatten)]
    pub template: CommandTemplate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    #[serde(default)]
    pub weights: BTreeMap<String, u32>,
    #[serde(default)]
    pub tags: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeightAdjustmentRule {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    #[serde(default)]
    pub match_ids: Vec<String>,
    #[serde(default)]
    pub match_tags: Vec<String>,
    pub bucket: String,
    pub op: WeightOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WeightOp {
    Set(u32),
    Add(i32),
    MulPct(u32),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapPhase {
    #[default]
    PreSave,
    PostSave,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SymbolicEndpoint {
    Primary,
    Replicas,
    AllNodes,
    Node { node_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapCmdTemplate {
    pub id: String,
    #[serde(default)]
    pub phase: BootstrapPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    pub target: SymbolicEndpoint,
    pub argv: Vec<String>,
    #[serde(default)]
    pub reapply_on_run_id_change: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_each_key_in: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SymbolicWorkerTarget {
    Primary,
    Replica,
    ClusterSlotMap,
    Node { node_id: String },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolTlsMode {
    #[default]
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SampledPipelineSpec {
    #[serde(default = "default_pct_100")]
    pub enabled_prob_pct: u8,
    pub prob_pct: SampledInt<u8>,
    pub min_depth: SampledInt<u8>,
    pub max_depth: SampledInt<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SampledDisconnectSpec {
    #[serde(default)]
    pub prob_pct: SampledInt<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when_churn_prob_pct: Option<SampledInt<u8>>,
    #[serde(default = "default_close_fin")]
    pub mechanism: DisconnectMechanism,
    pub delay_after_send_us: RangeU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TrafficPhaseWindow {
    Pct {
        start_pct: u8,
        end_pct: u8,
    },
    Ms {
        start_offset_ms: u64,
        end_offset_ms: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileTrafficPhaseSpec {
    #[serde(flatten)]
    pub window: TrafficPhaseWindow,
    pub pacing_us: RangeU64,
    pub pipeline: PipelineSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileWorkerPoolSpec {
    pub pool_id: String,
    #[serde(default)]
    pub roles: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    pub count: SampledInt<u32>,
    pub target: SymbolicWorkerTarget,
    pub protocol: SampledChoice<RespProtocolVersion>,
    pub tracking: SampledChoice<ClientTrackingMode>,
    #[serde(default)]
    pub dbs: Vec<u32>,
    #[serde(default)]
    pub db_switch_prob_pct: SampledInt<u8>,
    pub pacing_us: RangeU64,
    pub pipeline: SampledPipelineSpec,
    pub abrupt_disconnect: SampledDisconnectSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<SampledChoice<Option<WorkerAuthSpec>>>,
    #[serde(default)]
    pub tls_mode: PoolTlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_multi: Option<DynamicMultiSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_eval: Option<DynamicEvalSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_framing: Option<WireFramingSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow_reader: Option<SlowReaderSpec>,
    #[serde(default)]
    pub traffic_phases: Vec<ProfileTrafficPhaseSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stateful_workflow: Option<StatefulWorkflowSpec>,
    /// Ordered weight buckets from `command_templates[*].weights` merged for this pool
    /// (e.g., `["writer"]`, or `["writer", "acl_admin"]`; later buckets override earlier ones).
    pub weight_buckets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerPoolOverlaySpec {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    #[serde(default)]
    pub match_pool_ids: Vec<String>,
    #[serde(default)]
    pub match_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<SampledChoice<Option<WorkerAuthSpec>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_mode: Option<PoolTlsMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abrupt_disconnect_prob_pct: Option<SampledInt<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_multi: Option<DynamicMultiSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_eval: Option<DynamicEvalSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_framing: Option<WireFramingSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow_reader: Option<SlowReaderSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_phases: Option<Vec<ProfileTrafficPhaseSpec>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stateful_workflow: Option<StatefulWorkflowSpec>,
}

/// Declarative observer specification supporting `prob_pct`, `when`, and per-seed sampling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProfileObserverSpec {
    Monitor {
        observer_id: String,
        target: SymbolicEndpoint,
        #[serde(default = "default_pct_100")]
        prob_pct: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when: Option<ConditionExpr>,
    },
    PubSub {
        observer_id: String,
        target: SymbolicEndpoint,
        protocol: SampledChoice<RespProtocolVersion>,
        #[serde(default)]
        patterns: Vec<String>,
        #[serde(default)]
        channels: Vec<String>,
        #[serde(default)]
        sharded_channels: Vec<String>,
        #[serde(default = "default_pct_100")]
        prob_pct: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when: Option<ConditionExpr>,
    },
    TrackingProbe {
        observer_id: String,
        target: SymbolicEndpoint,
        mode: SampledChoice<ClientTrackingMode>,
        arm_interval_ms: u64,
        #[serde(default)]
        probe_keyspaces: Vec<String>,
        #[serde(default)]
        prefixes: Vec<String>,
        #[serde(default)]
        noloop: SampledChoice<bool>,
        #[serde(default)]
        optin: SampledChoice<bool>,
        #[serde(default = "default_pct_100")]
        prob_pct: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when: Option<ConditionExpr>,
    },
    ScanPttlReader {
        observer_id: String,
        target: SymbolicEndpoint,
        #[serde(default)]
        dbs: Vec<u32>,
        interval_ms: u64,
        count_hint: u32,
        #[serde(default = "default_pct_100")]
        prob_pct: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when: Option<ConditionExpr>,
    },
    InfoSampler {
        observer_id: String,
        target: SymbolicEndpoint,
        interval_ms: u64,
        sections: Vec<String>,
        #[serde(default = "default_pct_100")]
        prob_pct: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when: Option<ConditionExpr>,
    },
}

impl ProfileObserverSpec {
    pub fn observer_id(&self) -> &str {
        match self {
            Self::Monitor { observer_id, .. }
            | Self::PubSub { observer_id, .. }
            | Self::TrackingProbe { observer_id, .. }
            | Self::ScanPttlReader { observer_id, .. }
            | Self::InfoSampler { observer_id, .. } => observer_id,
        }
    }

    pub fn when(&self) -> Option<&ConditionExpr> {
        match self {
            Self::Monitor { when, .. }
            | Self::PubSub { when, .. }
            | Self::TrackingProbe { when, .. }
            | Self::ScanPttlReader { when, .. }
            | Self::InfoSampler { when, .. } => when.as_ref(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileTlsSpec {
    pub client: ClientTlsSpec,
    #[serde(default)]
    pub fault_pools: Vec<ProfileTlsFaultPoolSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileTlsFaultPoolSpec {
    pub pool_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    pub count: SampledInt<u32>,
    pub target: SymbolicEndpoint,
    pub pacing_us: RangeU64,
    pub modes: Vec<TlsFaultKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stall_ms: Option<RangeU64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultClassBias {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    pub classes: Vec<FaultClass>,
    pub prob_pct: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskFaultTargetRule {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    pub fault_classes: Vec<FaultClass>,
    pub prob_pct: u8,
    pub choices: Vec<DiskFaultTargetChoice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskFaultTargetChoice {
    #[serde(default = "default_weight_one")]
    pub weight: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    pub ops: Vec<DiskOpKind>,
    pub path_glob: String,
    #[serde(default)]
    pub holds_sync: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SymbolicFaultTarget {
    #[default]
    Primary,
    Replica,
    AnyServer,
    Node {
        node_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DirectorActionSchedule {
    AdminReconfigPool {
        #[serde(default = "default_weight_one")]
        weight: u32,
    },
    DedicatedWindow {
        #[serde(default = "default_pct_100")]
        prob_pct: u8,
        count: SampledInt<u32>,
        #[serde(default)]
        min_gap_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeightedPipeline {
    #[serde(default = "default_weight_one")]
    pub weight: u32,
    pub pipeline: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SampledUndoSpec {
    #[serde(default = "default_pct_100")]
    pub prob_pct: u8,
    pub min_ms: u64,
    pub max_ms: u64,
    /// Optional clamp of `max_ms` to `(var_value - delta)` when referencing a numeric `vars` entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_var_minus: Option<(String, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileDirectorAction {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ConditionExpr>,
    pub schedule: DirectorActionSchedule,
    #[serde(default)]
    pub target: SymbolicFaultTarget,
    pub settle_sensitive: bool,
    pub bind_to_current_run_id: bool,
    #[serde(default)]
    pub vars: BTreeMap<String, SampledVar>,
    #[serde(default)]
    pub pipeline: Vec<Vec<String>>,
    #[serde(default)]
    pub pipelines: Vec<WeightedPipeline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_after_ms: Option<SampledUndoSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiesce_undo: Option<Vec<Vec<String>>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultProfileSpec {
    #[serde(default)]
    pub classes: Vec<FaultClass>,
    /// Additional fault classes unioned onto inherited `classes` without replacing the full list.
    #[serde(default)]
    pub add_classes: Vec<FaultClass>,
    /// Fault classes removed from inherited `classes`.
    #[serde(default)]
    pub exclude_classes: Vec<FaultClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_atom_count: Option<SampledInt<u32>>,
    #[serde(default)]
    pub bias_classes: Vec<FaultClassBias>,
    #[serde(default)]
    pub disk_fault_targets: Vec<DiskFaultTargetRule>,
    #[serde(default)]
    pub director_actions: Vec<ProfileDirectorAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub churn_target_role: Option<String>,
}

/// Raw JSON document on disk (`suites/profiles/*.json` or `suites/packs/*.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileDocument {
    pub schema_version: u32,
    pub profile_id: String,
    #[serde(default, rename = "abstract")]
    pub is_abstract: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub extends: Vec<String>,
    #[serde(default)]
    pub topology: TopologyProfileSpec,
    #[serde(default)]
    pub persistence: PersistenceProfileSpec,
    #[serde(default)]
    pub plugins: Vec<String>,
    #[serde(default)]
    pub allow_known_bugs: BTreeSet<String>,
    #[serde(default)]
    pub exclude_known_bugs: BTreeSet<String>,
    #[serde(default)]
    pub server_conf_overrides: BTreeMap<String, Option<Vec<String>>>,
    #[serde(default)]
    pub config_axes: Vec<ConfigAxisSpec>,
    #[serde(default)]
    pub keyspaces_mode: ListMergeMode,
    #[serde(default)]
    pub keyspace_selection: KeyspaceSelectionSpec,
    #[serde(default)]
    pub keyspaces: Vec<ProfileKeyspaceSpec>,
    #[serde(default)]
    pub value_generators: BTreeMap<String, ValueGenSpec>,
    #[serde(default)]
    pub command_templates: Vec<ProfileCommandTemplate>,
    #[serde(default)]
    pub weight_adjustments: Vec<WeightAdjustmentRule>,
    #[serde(default)]
    pub bootstrap_commands: Vec<BootstrapCmdTemplate>,
    #[serde(default)]
    pub worker_pools_mode: ListMergeMode,
    #[serde(default)]
    pub worker_pools: Vec<ProfileWorkerPoolSpec>,
    #[serde(default)]
    pub worker_pool_overlays: Vec<WorkerPoolOverlaySpec>,
    #[serde(default)]
    pub observer_pools_mode: ListMergeMode,
    #[serde(default)]
    pub observer_pools: Vec<ProfileObserverSpec>,
    #[serde(default)]
    pub extra_info_sections: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ProfileTlsSpec>,
    #[serde(default)]
    pub faults: FaultProfileSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preexec_error_rules: Option<PreExecErrorRules>,
}

/// Fully merged, `$file:`-expanded, validated profile consumed by `dst-gen` and `matrix.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureWorkloadProfile {
    pub schema_version: u32,
    pub profile_id: String,
    pub description: String,
    pub resolved_packs: BTreeSet<String>,
    pub topology: TopologyProfileSpec,
    pub persistence: PersistenceProfileSpec,
    pub plugins: Vec<String>,
    pub allow_known_bugs: BTreeSet<String>,
    pub server_conf_overrides: BTreeMap<String, Vec<String>>,
    pub config_axes: Vec<ConfigAxisSpec>,
    pub keyspace_selection: KeyspaceSelectionSpec,
    pub keyspaces: Vec<ProfileKeyspaceSpec>,
    pub value_generators: BTreeMap<String, ValueGenSpec>,
    pub command_templates: Vec<ProfileCommandTemplate>,
    pub weight_adjustments: Vec<WeightAdjustmentRule>,
    pub bootstrap_commands: Vec<BootstrapCmdTemplate>,
    pub worker_pools: Vec<ProfileWorkerPoolSpec>,
    pub worker_pool_overlays: Vec<WorkerPoolOverlaySpec>,
    pub observer_pools: Vec<ProfileObserverSpec>,
    pub extra_info_sections: Vec<String>,
    pub tls: Option<ProfileTlsSpec>,
    pub faults: FaultProfileSpec,
    pub preexec_error_rules: Option<PreExecErrorRules>,
}

impl FeatureWorkloadProfile {
    /// Returns `true` iff `bug_id` is explicitly opted into via `allow_known_bugs`.
    pub fn allows_bug(&self, bug_id: &str) -> bool {
        self.allow_known_bugs.contains(bug_id)
    }

    /// Returns effective weighted topology layouts (defaulting to `[Standalone]`).
    pub fn effective_layouts(&self) -> Vec<WeightedTopologyLayout> {
        if self.topology.layouts.is_empty() {
            vec![WeightedTopologyLayout {
                layout: TopologyLayout::Standalone,
                weight: 1,
            }]
        } else {
            self.topology.layouts.clone()
        }
    }

    /// Returns the primary `TopologyMode` when all layouts share one mode (or first layout's mode).
    pub fn primary_topology_mode(&self) -> TopologyMode {
        self.effective_layouts()
            .first()
            .map(|l| l.layout.topology_mode())
            .unwrap_or(TopologyMode::Standalone)
    }

    /// Returns the effective `TimingPreset`.
    pub fn effective_timing_preset(&self) -> TimingPreset {
        if let Some(p) = self.topology.timing_preset {
            return p;
        }
        if self.profile_id == "smoke" {
            TimingPreset::Smoke
        } else if self.primary_topology_mode() == TopologyMode::Cluster {
            TimingPreset::Cluster
        } else {
            TimingPreset::Default
        }
    }
}

/// Upserts `items` into `dst` by key `key_fn`, preserving first-seen order when replacing.
fn upsert_by_id<T, F: Fn(&T) -> &str>(dst: &mut Vec<T>, items: Vec<T>, key_fn: F) {
    for item in items {
        let id = key_fn(&item).to_owned();
        if let Some(slot) = dst.iter_mut().find(|existing| key_fn(existing) == id) {
            *slot = item;
        } else {
            dst.push(item);
        }
    }
}

fn union_sorted(dst: &mut Vec<String>, items: Vec<String>) {
    let mut set: BTreeSet<String> = dst.drain(..).collect();
    for item in items {
        if !item.trim().is_empty() {
            set.insert(item);
        }
    }
    dst.extend(set);
}

/// Merges `child` onto `acc` according to profile deterministic inheritance rules.
fn merge_document(acc: &mut FeatureWorkloadProfile, child: ProfileDocument) {
    acc.profile_id = child.profile_id.clone();
    if !child.description.is_empty() {
        acc.description = child.description;
    }

    // Topology
    if !child.topology.layouts.is_empty() {
        acc.topology.layouts = child.topology.layouts;
    }
    if let Some(tp) = child.topology.timing_preset {
        acc.topology.timing_preset = Some(tp);
    }

    // Persistence
    if !child.persistence.modes.is_empty() {
        acc.persistence.modes = child.persistence.modes;
    }
    if !child.persistence.io_threads_choices.is_empty() {
        acc.persistence.io_threads_choices = child.persistence.io_threads_choices;
    }
    if !child.persistence.eviction_modes.is_empty() {
        acc.persistence.eviction_modes = child.persistence.eviction_modes;
    }
    if let Some(mm) = child.persistence.eviction_maxmemory {
        acc.persistence.eviction_maxmemory = Some(mm);
    }
    if let Some(pp) = child.persistence.preload_prob_pct {
        acc.persistence.preload_prob_pct = Some(pp);
    }

    // Plugins & known bugs
    union_sorted(&mut acc.plugins, child.plugins);
    for bug in child.allow_known_bugs {
        acc.allow_known_bugs.insert(bug);
    }
    for bug in child.exclude_known_bugs {
        acc.allow_known_bugs.remove(&bug);
    }

    // Static server_conf_overrides (`null` deletes inherited key)
    for (k, v_opt) in child.server_conf_overrides {
        match v_opt {
            Some(vals) => {
                acc.server_conf_overrides.insert(k, vals);
            }
            None => {
                acc.server_conf_overrides.remove(&k);
            }
        }
    }

    // Config axes (upsert by id)
    upsert_by_id(&mut acc.config_axes, child.config_axes, |a| a.id.as_str());

    // Keyspaces
    if child.keyspaces_mode == ListMergeMode::Replace {
        acc.keyspaces.clear();
    }
    if let Some(opt_cnt) = child.keyspace_selection.optional_count {
        acc.keyspace_selection.optional_count = Some(opt_cnt);
    }
    upsert_by_id(
        &mut acc.keyspace_selection.overrides,
        child.keyspace_selection.overrides,
        |o| o.id.as_str(),
    );
    upsert_by_id(&mut acc.keyspaces, child.keyspaces, |k| k.id.as_str());

    // Value generators
    for (k, v) in child.value_generators {
        acc.value_generators.insert(k, v);
    }

    // Command templates & weight adjustments
    upsert_by_id(&mut acc.command_templates, child.command_templates, |t| {
        t.template.id.as_str()
    });
    upsert_by_id(&mut acc.weight_adjustments, child.weight_adjustments, |w| {
        w.id.as_str()
    });

    // Bootstrap commands
    upsert_by_id(&mut acc.bootstrap_commands, child.bootstrap_commands, |b| {
        b.id.as_str()
    });

    // Worker pools & overlays
    if child.worker_pools_mode == ListMergeMode::Replace {
        acc.worker_pools.clear();
    }
    upsert_by_id(&mut acc.worker_pools, child.worker_pools, |p| {
        p.pool_id.as_str()
    });
    upsert_by_id(
        &mut acc.worker_pool_overlays,
        child.worker_pool_overlays,
        |o| o.id.as_str(),
    );

    // Observer pools & extra_info_sections
    if child.observer_pools_mode == ListMergeMode::Replace {
        acc.observer_pools.clear();
    }
    upsert_by_id(&mut acc.observer_pools, child.observer_pools, |o| {
        o.observer_id()
    });
    union_sorted(&mut acc.extra_info_sections, child.extra_info_sections);

    // TLS
    if let Some(tls) = child.tls {
        acc.tls = Some(tls);
    }

    // Faults
    if !child.faults.classes.is_empty() {
        acc.faults.classes = child.faults.classes;
        acc.faults.add_classes.clear();
        acc.faults.exclude_classes.clear();
    }
    if !child.faults.add_classes.is_empty() {
        for fc in child.faults.add_classes {
            acc.faults.exclude_classes.retain(|x| x != &fc);
            if acc.faults.classes.is_empty() {
                if !acc.faults.add_classes.contains(&fc) {
                    acc.faults.add_classes.push(fc);
                }
            } else if !acc.faults.classes.contains(&fc) {
                acc.faults.classes.push(fc);
            }
        }
    }
    if !child.faults.exclude_classes.is_empty() {
        for fc in child.faults.exclude_classes {
            acc.faults.add_classes.retain(|x| x != &fc);
            if acc.faults.classes.is_empty() {
                if !acc.faults.exclude_classes.contains(&fc) {
                    acc.faults.exclude_classes.push(fc);
                }
            } else {
                acc.faults.classes.retain(|x| x != &fc);
            }
        }
    }
    if let Some(tc) = child.faults.target_atom_count {
        acc.faults.target_atom_count = Some(tc);
    }
    upsert_by_id(
        &mut acc.faults.bias_classes,
        child.faults.bias_classes,
        |b| b.id.as_str(),
    );
    upsert_by_id(
        &mut acc.faults.disk_fault_targets,
        child.faults.disk_fault_targets,
        |d| d.id.as_str(),
    );
    upsert_by_id(
        &mut acc.faults.director_actions,
        child.faults.director_actions,
        |a| a.id.as_str(),
    );
    if let Some(role) = child.faults.churn_target_role {
        acc.faults.churn_target_role = Some(role);
    }

    if let Some(rules) = child.preexec_error_rules {
        acc.preexec_error_rules = Some(rules);
    }
}

/// Discovers the default `suites/` directory (`VALKEY_DST_SUITES_DIR`, compile-time crate
/// relative `../../suites`, or `./suites`).
pub fn default_suites_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("VALKEY_DST_SUITES_DIR") {
        let p = PathBuf::from(env_dir);
        if p.is_dir() {
            return p;
        }
    }
    let manifest_suites = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../suites");
    if manifest_suites.is_dir() {
        return manifest_suites;
    }
    PathBuf::from("suites")
}

/// Attempts to infer the `suites/` root directory from a profile file path by walking ancestors.
fn infer_suites_dir_from_path(profile_path: &Path) -> PathBuf {
    let mut cur = profile_path.parent();
    while let Some(dir) = cur {
        if dir.join("packs").is_dir() {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    default_suites_dir()
}

/// Loads, resolves `extends` inheritance + `$file:` references, and validates profile files.
pub struct ProfileResolver {
    suites_dir: PathBuf,
    file_cache: BTreeMap<String, String>,
}

impl ProfileResolver {
    pub fn new(suites_dir: PathBuf) -> Self {
        Self {
            suites_dir,
            file_cache: BTreeMap::new(),
        }
    }

    pub fn suites_dir(&self) -> &Path {
        &self.suites_dir
    }

    /// Resolves a profile name (e.g., `"smoke"`, `"hash_expiry"`, `"cluster"`) or direct file path.
    pub fn resolve_name_or_path(
        &mut self,
        name_or_path: &str,
    ) -> Result<FeatureWorkloadProfile, String> {
        let direct = Path::new(name_or_path);
        if direct.is_file() {
            return self.load_file(direct);
        }
        let file_name = if name_or_path.ends_with(".json") {
            name_or_path.to_owned()
        } else {
            format!("{name_or_path}.json")
        };
        for candidate in [
            self.suites_dir.join("profiles").join(&file_name),
            self.suites_dir.join("cluster/profiles").join(&file_name),
            self.suites_dir.join(&file_name),
        ] {
            if candidate.is_file() {
                return self.load_file(&candidate);
            }
        }
        Err(format!(
            "profile `{name_or_path}` not found under `{}`",
            self.suites_dir.display()
        ))
    }

    /// Loads and resolves a profile JSON file, rejecting `abstract: true` top-level files.
    pub fn load_file(&mut self, path: &Path) -> Result<FeatureWorkloadProfile, String> {
        let canonical = fs::canonicalize(path)
            .map_err(|err| format!("failed to canonicalize profile `{}`: {err}", path.display()))?;
        let top_doc = Self::parse_doc(&canonical)?;
        if top_doc.is_abstract {
            return Err(format!(
                "profile `{}` (`{}`) is marked abstract and can only be inherited via `extends`",
                top_doc.profile_id,
                path.display()
            ));
        }

        let mut stack: Vec<PathBuf> = Vec::new();
        let mut applied_paths: BTreeSet<PathBuf> = BTreeSet::new();
        let mut ordered_docs: Vec<(PathBuf, ProfileDocument)> = Vec::new();
        self.collect_chain(
            canonical,
            Some(top_doc),
            &mut stack,
            &mut applied_paths,
            &mut ordered_docs,
        )?;

        let mut resolved = FeatureWorkloadProfile {
            schema_version: PROFILE_SCHEMA_VERSION,
            profile_id: String::new(),
            description: String::new(),
            resolved_packs: BTreeSet::new(),
            topology: TopologyProfileSpec::default(),
            persistence: PersistenceProfileSpec::default(),
            plugins: Vec::new(),
            allow_known_bugs: BTreeSet::new(),
            server_conf_overrides: BTreeMap::new(),
            config_axes: Vec::new(),
            keyspace_selection: KeyspaceSelectionSpec::default(),
            keyspaces: Vec::new(),
            value_generators: BTreeMap::new(),
            command_templates: Vec::new(),
            weight_adjustments: Vec::new(),
            bootstrap_commands: Vec::new(),
            worker_pools: Vec::new(),
            worker_pool_overlays: Vec::new(),
            observer_pools: Vec::new(),
            extra_info_sections: Vec::new(),
            tls: None,
            faults: FaultProfileSpec::default(),
            preexec_error_rules: None,
        };

        let last_idx = ordered_docs.len().saturating_sub(1);
        for (idx, (_, doc)) in ordered_docs.into_iter().enumerate() {
            if idx < last_idx {
                resolved.resolved_packs.insert(doc.profile_id.clone());
            }
            merge_document(&mut resolved, doc);
        }

        self.expand_file_refs(&mut resolved)?;
        validate_profile_schema(&resolved)?;
        Ok(resolved)
    }

    fn parse_doc(path: &Path) -> Result<ProfileDocument, String> {
        let raw = fs::read_to_string(path)
            .map_err(|err| format!("failed to read profile `{}`: {err}", path.display()))?;
        let doc: ProfileDocument = serde_json::from_str(&raw)
            .map_err(|err| format!("failed to parse profile `{}`: {err}", path.display()))?;
        if doc.schema_version != PROFILE_SCHEMA_VERSION {
            return Err(format!(
                "profile `{}` has unsupported schema_version {} (expected {})",
                path.display(),
                doc.schema_version,
                PROFILE_SCHEMA_VERSION
            ));
        }
        if doc.profile_id.trim().is_empty() {
            return Err(format!("profile `{}` has empty profile_id", path.display()));
        }
        Ok(doc)
    }

    fn resolve_extends_ref(&self, current_file: &Path, ext_ref: &str) -> Result<PathBuf, String> {
        let trimmed = ext_ref.trim();
        if trimmed.is_empty() {
            return Err(format!(
                "profile `{}` contains empty extends reference",
                current_file.display()
            ));
        }
        if Path::new(trimmed).is_absolute() {
            return Err(format!(
                "profile `{}` extends reference `{trimmed}` must not be absolute",
                current_file.display()
            ));
        }
        let with_ext = if trimmed.ends_with(".json") {
            trimmed.to_owned()
        } else {
            format!("{trimmed}.json")
        };

        if trimmed.starts_with("./") || trimmed.starts_with("../") {
            let base_dir = current_file.parent().unwrap_or_else(|| Path::new("."));
            let joined = base_dir.join(&with_ext);
            let canon = fs::canonicalize(&joined).map_err(|err| {
                format!(
                    "profile `{}` failed to resolve relative extends `{trimmed}` (`{}`): {err}",
                    current_file.display(),
                    joined.display()
                )
            })?;
            return Ok(canon);
        }

        // Disallow `..` traversal in non-relative pack/profile references.
        for comp in Path::new(&with_ext).components() {
            if matches!(comp, Component::ParentDir | Component::RootDir) {
                return Err(format!(
                    "profile `{}` extends reference `{trimmed}` contains disallowed path traversal",
                    current_file.display()
                ));
            }
        }

        for candidate in [
            self.suites_dir.join(&with_ext),
            self.suites_dir.join("packs").join(&with_ext),
            self.suites_dir.join("profiles").join(&with_ext),
            self.suites_dir.join("cluster/profiles").join(&with_ext),
        ] {
            if candidate.is_file() {
                return fs::canonicalize(&candidate).map_err(|err| {
                    format!(
                        "failed to canonicalize extends `{trimmed}` (`{}`): {err}",
                        candidate.display()
                    )
                });
            }
        }

        Err(format!(
            "profile `{}` extends unknown pack/profile `{trimmed}` (searched under `{}`)",
            current_file.display(),
            self.suites_dir.display()
        ))
    }

    fn collect_chain(
        &self,
        canonical: PathBuf,
        preparsed: Option<ProfileDocument>,
        stack: &mut Vec<PathBuf>,
        applied: &mut BTreeSet<PathBuf>,
        out: &mut Vec<(PathBuf, ProfileDocument)>,
    ) -> Result<(), String> {
        if let Some(pos) = stack.iter().position(|p| p == &canonical) {
            let mut chain: Vec<String> = stack[pos..]
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            chain.push(canonical.display().to_string());
            return Err(format!(
                "profile extends cycle detected: {}",
                chain.join(" -> ")
            ));
        }
        if applied.contains(&canonical) {
            return Ok(());
        }

        let doc = match preparsed {
            Some(d) => d,
            None => Self::parse_doc(&canonical)?,
        };
        stack.push(canonical.clone());
        for ext_ref in &doc.extends {
            let parent_path = self.resolve_extends_ref(&canonical, ext_ref)?;
            self.collect_chain(parent_path, None, stack, applied, out)?;
        }
        stack.pop();
        applied.insert(canonical.clone());
        out.push((canonical, doc));
        Ok(())
    }

    fn resolve_file_token(&mut self, val: &str) -> Result<String, String> {
        let Some(raw_rel) = val.strip_prefix("$file:") else {
            return Ok(val.to_owned());
        };
        let rel = raw_rel.strip_prefix("suites/").unwrap_or(raw_rel).trim();
        if rel.is_empty() || Path::new(rel).is_absolute() {
            return Err(format!(
                "invalid $file: reference `{val}` (must be a non-empty relative path under suites/)"
            ));
        }
        for comp in Path::new(rel).components() {
            if matches!(
                comp,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            ) {
                return Err(format!(
                    "disallowed path traversal in $file: reference `{val}`"
                ));
            }
        }
        if let Some(cached) = self.file_cache.get(rel) {
            return Ok(cached.clone());
        }
        let full = self.suites_dir.join(rel);
        let suites_canon = fs::canonicalize(&self.suites_dir).map_err(|err| {
            format!(
                "failed to canonicalize suites_dir `{}`: {err}",
                self.suites_dir.display()
            )
        })?;
        let full_canon = fs::canonicalize(&full).map_err(|err| {
            format!(
                "failed to resolve $file: reference `{val}` (`{}`): {err}",
                full.display()
            )
        })?;
        if !full_canon.starts_with(&suites_canon) {
            return Err(format!(
                "$file: reference `{val}` escapes suites_dir `{}`",
                suites_canon.display()
            ));
        }
        let contents = fs::read_to_string(&full_canon).map_err(|err| {
            format!(
                "failed to read $file: reference `{val}` (`{}`): {err}",
                full_canon.display()
            )
        })?;
        let trimmed = contents.trim_end_matches('\n').to_owned();
        self.file_cache.insert(rel.to_owned(), trimmed.clone());
        Ok(trimmed)
    }

    fn expand_arg_expr(&mut self, expr: &mut ArgExpr) -> Result<(), String> {
        match expr {
            ArgExpr::Lit { val } => {
                if val.starts_with("$file:") {
                    *val = self.resolve_file_token(val)?;
                }
            }
            ArgExpr::PairList { first, second, .. } => {
                self.expand_arg_expr(first)?;
                self.expand_arg_expr(second)?;
            }
            ArgExpr::Key { .. }
            | ArgExpr::KeyList { .. }
            | ArgExpr::Val { .. }
            | ArgExpr::Int { .. }
            | ArgExpr::Field { .. }
            | ArgExpr::Seq { .. }
            | ArgExpr::OtherDb => {}
        }
        Ok(())
    }

    fn expand_file_refs(&mut self, profile: &mut FeatureWorkloadProfile) -> Result<(), String> {
        for bc in &mut profile.bootstrap_commands {
            for arg in &mut bc.argv {
                if arg.starts_with("$file:") {
                    *arg = self.resolve_file_token(arg)?;
                }
            }
        }
        for tpl in &mut profile.command_templates {
            for arg in &mut tpl.template.argv {
                self.expand_arg_expr(arg)?;
            }
            for arg in &mut tpl.template.watch_keys {
                self.expand_arg_expr(arg)?;
            }
            for sub in &mut tpl.template.sub_commands {
                for arg in sub {
                    self.expand_arg_expr(arg)?;
                }
            }
        }
        for act in &mut profile.faults.director_actions {
            for cmd in &mut act.pipeline {
                for arg in cmd {
                    if arg.starts_with("$file:") {
                        *arg = self.resolve_file_token(arg)?;
                    }
                }
            }
            for wp in &mut act.pipelines {
                for cmd in &mut wp.pipeline {
                    for arg in cmd {
                        if arg.starts_with("$file:") {
                            *arg = self.resolve_file_token(arg)?;
                        }
                    }
                }
            }
            if let Some(qu) = &mut act.quiesce_undo {
                for cmd in qu {
                    for arg in cmd {
                        if arg.starts_with("$file:") {
                            *arg = self.resolve_file_token(arg)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn validate_sampled_int<T: Ord + std::fmt::Display>(
    spec: &SampledInt<T>,
    ctx: &str,
) -> Result<(), String> {
    match spec {
        SampledInt::Fixed(_) => Ok(()),
        SampledInt::Spec(SampledIntSpec::Range { min, max }) => {
            if min > max {
                return Err(format!("{ctx}: range min ({min}) > max ({max})"));
            }
            Ok(())
        }
        SampledInt::Spec(SampledIntSpec::OneOf { choices }) => {
            if choices.is_empty() || choices.iter().all(|c| c.weight == 0) {
                return Err(format!(
                    "{ctx}: one_of must have at least one choice with weight > 0"
                ));
            }
            Ok(())
        }
        SampledInt::Spec(SampledIntSpec::PerReplica { .. }) => Ok(()),
    }
}

fn validate_sampled_choice<T>(spec: &SampledChoice<T>, ctx: &str) -> Result<(), String> {
    match spec {
        SampledChoice::Fixed(_) => Ok(()),
        SampledChoice::Spec(SampledChoiceSpec::OneOf { choices }) => {
            if choices.is_empty() || choices.iter().all(|c| c.weight == 0) {
                return Err(format!(
                    "{ctx}: one_of must have at least one choice with weight > 0"
                ));
            }
            Ok(())
        }
    }
}

/// Validates structural invariants and phase-ordering of a resolved [`FeatureWorkloadProfile`].
pub fn validate_profile_schema(profile: &FeatureWorkloadProfile) -> Result<(), String> {
    if profile.schema_version != PROFILE_SCHEMA_VERSION {
        return Err(format!(
            "profile `{}` has invalid schema_version {} (expected {})",
            profile.profile_id, profile.schema_version, PROFILE_SCHEMA_VERSION
        ));
    }
    if profile.profile_id.trim().is_empty() {
        return Err("profile.profile_id must not be empty".to_owned());
    }

    // Topology layouts
    for (idx, wl) in profile.topology.layouts.iter().enumerate() {
        if wl.weight == 0 {
            return Err(format!(
                "profile `{}` topology.layouts[{idx}] weight must be > 0",
                profile.profile_id
            ));
        }
        wl.layout.validate().map_err(|e| {
            format!(
                "profile `{}` topology.layouts[{idx}]: {e}",
                profile.profile_id
            )
        })?;
    }

    // Persistence
    for &threads in &profile.persistence.io_threads_choices {
        if threads == 0 || threads > 64 {
            return Err(format!(
                "profile `{}` has invalid io_threads choice {threads} (expected 1..=64)",
                profile.profile_id
            ));
        }
    }
    if let Some(pp) = profile.persistence.preload_prob_pct {
        if pp > 100 {
            return Err(format!(
                "profile `{}` persistence.preload_prob_pct={pp} exceeds 100",
                profile.profile_id
            ));
        }
    }

    // Static conf overrides
    for key in profile.server_conf_overrides.keys() {
        if key.trim().is_empty() {
            return Err(format!(
                "profile `{}` has empty server_conf_overrides key",
                profile.profile_id
            ));
        }
    }

    // Config axes (validate phase-ordering & weights)
    let mut seen_axes: BTreeSet<&str> = BTreeSet::new();
    for axis in &profile.config_axes {
        if axis.id.trim().is_empty() {
            return Err(format!(
                "profile `{}` has config_axis with empty id",
                profile.profile_id
            ));
        }
        if !seen_axes.insert(axis.id.as_str()) {
            return Err(format!(
                "profile `{}` has duplicate config_axis id `{}`",
                profile.profile_id, axis.id
            ));
        }
        if axis.prob_pct > 100 {
            return Err(format!(
                "profile `{}` config_axis `{}` prob_pct={} exceeds 100",
                profile.profile_id, axis.id, axis.prob_pct
            ));
        }
        let phase = match axis.stage {
            ConfigAxisStage::PreFault => EvalPhase::Phase1PreFaultConfig,
            ConfigAxisStage::PostFault => EvalPhase::Phase2FaultAndPostConfig,
        };
        if let Some(when) = &axis.when {
            when.validate_for_phase(
                phase,
                &format!("profile `{}` config_axis `{}`", profile.profile_id, axis.id),
            )?;
        }
        if axis.enabled && axis.variants.is_empty() {
            return Err(format!(
                "profile `{}` config_axis `{}` must define at least one variant",
                profile.profile_id, axis.id
            ));
        }
        let mut seen_var: BTreeSet<&str> = BTreeSet::new();
        for v in &axis.variants {
            if v.id.trim().is_empty() || v.id == "off" {
                return Err(format!(
                    "profile `{}` config_axis `{}` variant id `{}` must be non-empty and not `off`",
                    profile.profile_id, axis.id, v.id
                ));
            }
            if !seen_var.insert(v.id.as_str()) {
                return Err(format!(
                    "profile `{}` config_axis `{}` has duplicate variant id `{}`",
                    profile.profile_id, axis.id, v.id
                ));
            }
            if let Some(when) = &v.when {
                when.validate_for_phase(
                    phase,
                    &format!(
                        "profile `{}` config_axis `{}` variant `{}`",
                        profile.profile_id, axis.id, v.id
                    ),
                )?;
            }
            for (k, sampled) in &v.conf_sampled {
                validate_sampled_choice(
                    sampled,
                    &format!(
                        "profile `{}` config_axis `{}` variant `{}` conf_sampled `{k}`",
                        profile.profile_id, axis.id, v.id
                    ),
                )?;
            }
        }
    }

    // Keyspaces (Phase 3)
    if let Some(opt_cnt) = &profile.keyspace_selection.optional_count {
        validate_sampled_int(
            opt_cnt,
            &format!(
                "profile `{}` keyspace_selection.optional_count",
                profile.profile_id
            ),
        )?;
    }
    for ov in &profile.keyspace_selection.overrides {
        if let Some(when) = &ov.when {
            when.validate_for_phase(
                EvalPhase::Phase3Keyspaces,
                &format!(
                    "profile `{}` keyspace override `{}`",
                    profile.profile_id, ov.id
                ),
            )?;
        }
        if let Some(c) = &ov.count {
            validate_sampled_int(
                c,
                &format!(
                    "profile `{}` keyspace override `{}`.count",
                    profile.profile_id, ov.id
                ),
            )?;
        }
        if let Some(h) = &ov.hot_key_bias_pct {
            validate_sampled_int(
                h,
                &format!(
                    "profile `{}` keyspace override `{}`.hot_key_bias_pct",
                    profile.profile_id, ov.id
                ),
            )?;
        }
    }
    let mut seen_ks: BTreeSet<&str> = BTreeSet::new();
    for ks in &profile.keyspaces {
        if ks.id.trim().is_empty() || ks.prefix.trim().is_empty() {
            return Err(format!(
                "profile `{}` keyspace `{}` has empty id or prefix",
                profile.profile_id, ks.id
            ));
        }
        if !seen_ks.insert(ks.id.as_str()) {
            return Err(format!(
                "profile `{}` has duplicate keyspace `{}`",
                profile.profile_id, ks.id
            ));
        }
        validate_sampled_int(
            &ks.count,
            &format!(
                "profile `{}` keyspace `{}`.count",
                profile.profile_id, ks.id
            ),
        )?;
        validate_sampled_int(
            &ks.hot_key_bias_pct,
            &format!(
                "profile `{}` keyspace `{}`.hot_key_bias_pct",
                profile.profile_id, ks.id
            ),
        )?;
        if let Some(when) = &ks.when {
            when.validate_for_phase(
                EvalPhase::Phase3Keyspaces,
                &format!("profile `{}` keyspace `{}`", profile.profile_id, ks.id),
            )?;
        }
    }

    // Worker pools & overlays (Phase 4)
    for pool in &profile.worker_pools {
        if pool.pool_id.trim().is_empty()
            || pool.weight_buckets.is_empty()
            || pool.weight_buckets.iter().any(|b| b.trim().is_empty())
        {
            return Err(format!(
                "profile `{}` worker_pool `{}` requires non-empty pool_id and weight_buckets",
                profile.profile_id, pool.pool_id
            ));
        }
        validate_sampled_int(
            &pool.count,
            &format!(
                "profile `{}` worker_pool `{}`.count",
                profile.profile_id, pool.pool_id
            ),
        )?;
        validate_sampled_choice(
            &pool.protocol,
            &format!(
                "profile `{}` worker_pool `{}`.protocol",
                profile.profile_id, pool.pool_id
            ),
        )?;
        validate_sampled_choice(
            &pool.tracking,
            &format!(
                "profile `{}` worker_pool `{}`.tracking",
                profile.profile_id, pool.pool_id
            ),
        )?;
        validate_sampled_int(
            &pool.db_switch_prob_pct,
            &format!(
                "profile `{}` worker_pool `{}`.db_switch_prob_pct",
                profile.profile_id, pool.pool_id
            ),
        )?;
        validate_sampled_int(
            &pool.pipeline.prob_pct,
            &format!(
                "profile `{}` worker_pool `{}`.pipeline.prob_pct",
                profile.profile_id, pool.pool_id
            ),
        )?;
        validate_sampled_int(
            &pool.abrupt_disconnect.prob_pct,
            &format!(
                "profile `{}` worker_pool `{}`.abrupt_disconnect.prob_pct",
                profile.profile_id, pool.pool_id
            ),
        )?;
        if let Some(auth) = &pool.auth {
            validate_sampled_choice(
                auth,
                &format!(
                    "profile `{}` worker_pool `{}`.auth",
                    profile.profile_id, pool.pool_id
                ),
            )?;
        }
    }

    // Fault rules (Phase 2)
    for bias in &profile.faults.bias_classes {
        if bias.prob_pct > 100 || bias.classes.is_empty() {
            return Err(format!(
                "profile `{}` fault bias `{}` has invalid prob_pct or empty classes",
                profile.profile_id, bias.id
            ));
        }
        if let Some(when) = &bias.when {
            when.validate_for_phase(
                EvalPhase::Phase2FaultAndPostConfig,
                &format!("profile `{}` fault bias `{}`", profile.profile_id, bias.id),
            )?;
        }
    }
    for rule in &profile.faults.disk_fault_targets {
        if rule.prob_pct > 100 || rule.choices.is_empty() {
            return Err(format!(
                "profile `{}` disk_fault_target `{}` has invalid prob_pct or empty choices",
                profile.profile_id, rule.id
            ));
        }
        if let Some(when) = &rule.when {
            when.validate_for_phase(
                EvalPhase::Phase2FaultAndPostConfig,
                &format!(
                    "profile `{}` disk_fault_target `{}`",
                    profile.profile_id, rule.id
                ),
            )?;
        }
        for ch in &rule.choices {
            if ch.ops.is_empty() || ch.path_glob.trim().is_empty() {
                return Err(format!(
                    "profile `{}` disk_fault_target `{}` has choice with empty ops or path_glob",
                    profile.profile_id, rule.id
                ));
            }
            if let Some(when) = &ch.when {
                when.validate_for_phase(
                    EvalPhase::Phase2FaultAndPostConfig,
                    &format!(
                        "profile `{}` disk_fault_target `{}` choice",
                        profile.profile_id, rule.id
                    ),
                )?;
            }
        }
    }
    for act in &profile.faults.director_actions {
        if act.id.trim().is_empty() {
            return Err(format!(
                "profile `{}` has director_action with empty id",
                profile.profile_id
            ));
        }
        if act.pipeline.is_empty() && act.pipelines.is_empty() {
            return Err(format!(
                "profile `{}` director_action `{}` must set `pipeline` or `pipelines`",
                profile.profile_id, act.id
            ));
        }
        if !act.pipeline.is_empty()
            && act
                .pipeline
                .iter()
                .any(|cmd| cmd.is_empty() || cmd[0].trim().is_empty())
        {
            return Err(format!(
                "profile `{}` director_action `{}` has empty pipeline command",
                profile.profile_id, act.id
            ));
        }
        for wp in &act.pipelines {
            if wp.pipeline.is_empty()
                || wp
                    .pipeline
                    .iter()
                    .any(|cmd| cmd.is_empty() || cmd[0].trim().is_empty())
            {
                return Err(format!(
                    "profile `{}` director_action `{}` has empty weighted pipeline command",
                    profile.profile_id, act.id
                ));
            }
        }
        if let Some(when) = &act.when {
            when.validate_for_phase(
                EvalPhase::Phase2FaultAndPostConfig,
                &format!(
                    "profile `{}` director_action `{}`",
                    profile.profile_id, act.id
                ),
            )?;
        }
        if let Some(undo) = &act.undo_after_ms {
            if undo.prob_pct > 100 || undo.min_ms == 0 || undo.min_ms > undo.max_ms {
                return Err(format!(
                    "profile `{}` director_action `{}` has invalid undo_after_ms",
                    profile.profile_id, act.id
                ));
            }
        }
        if let Some(qu) = &act.quiesce_undo {
            if qu.is_empty() || qu.iter().any(|c| c.is_empty() || c[0].trim().is_empty()) {
                return Err(format!(
                    "profile `{}` director_action `{}` has empty quiesce_undo command",
                    profile.profile_id, act.id
                ));
            }
        }
    }

    Ok(())
}

/// Loads and resolves a profile JSON file, auto-discovering `suites/` for `extends` and `$file:`.
pub fn load_profile_from_file(path: &Path) -> Result<FeatureWorkloadProfile, String> {
    let suites_dir = infer_suites_dir_from_path(path);
    load_profile_from_file_with_suites_dir(path, &suites_dir)
}

/// Loads and resolves a profile JSON file using an explicit `suites_dir` for `extends` and `$file:`.
pub fn load_profile_from_file_with_suites_dir(
    path: &Path,
    suites_dir: &Path,
) -> Result<FeatureWorkloadProfile, String> {
    let mut resolver = ProfileResolver::new(suites_dir.to_path_buf());
    resolver.load_file(path)
}

/// Resolves a profile by built-in name (`"smoke"`, `"hash_expiry"`, `"cluster"`, ...) or path
/// using [`default_suites_dir`].
pub fn builtin_profile(name: &str) -> Result<FeatureWorkloadProfile, String> {
    let mut resolver = ProfileResolver::new(default_suites_dir());
    resolver.resolve_name_or_path(name)
}
