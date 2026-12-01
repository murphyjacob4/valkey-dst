// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Deterministic swarm workload and fault-schedule generator (`dst-gen`) for Valkey DST.

pub mod generator;
pub mod matrix;
pub mod profile;
pub mod profile_schema;
pub mod scenario;

use dst_schema::{FaultSchedule, WorkloadSpec};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::generator::generate_run;
pub use crate::matrix::compute_pairwise_matrix;
pub use crate::profile_schema::{
    builtin_profile, default_suites_dir, known_bugs, load_profile_from_file,
    load_profile_from_file_with_suites_dir, validate_profile_schema, BootstrapCmdTemplate,
    BootstrapPhase, ConditionExpr, ConfigAxisSpec, ConfigAxisStage, ConfigAxisVariant,
    DirectorActionSchedule, DiskFaultTargetChoice, DiskFaultTargetRule, EvalPhase, FaultClassBias,
    FaultProfileSpec, FeatureWorkloadProfile, KeyspaceActivation, KeyspaceSelectionSpec,
    KeyspaceSizingOverride, ListMergeMode, PersistenceProfileSpec, PoolTlsMode,
    ProfileCommandTemplate, ProfileDirectorAction, ProfileDocument, ProfileKeyspaceSpec,
    ProfileObserverSpec, ProfileResolver, ProfileTlsFaultPoolSpec, ProfileTlsSpec,
    ProfileTrafficPhaseSpec, ProfileWorkerPoolSpec, SampledChoice, SampledChoiceSpec,
    SampledDisconnectSpec, SampledInt, SampledIntSpec, SampledPipelineSpec, SampledUndoSpec,
    SampledVar, SampledVarSpec, SymbolicEndpoint, SymbolicFaultTarget, SymbolicWorkerTarget,
    TimingPreset, TopologyLayout, TopologyLayoutKind, TopologyProfileSpec, TrafficPhaseWindow,
    WeightAdjustmentRule, WeightOp, WeightedChoice, WeightedPipeline, WeightedTopologyLayout,
    WorkerPoolOverlaySpec, PROFILE_SCHEMA_VERSION,
};
pub use crate::scenario::load_scenario_bundle;

/// Persistence mode explored by the swarm generator.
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

/// Dynamic coverage dimensions recorded for each generated seed for pairwise matrix reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmCoverageDims {
    pub topology_layout: String,
    pub persistence_mode: PersistenceMode,
    pub io_threads: u32,
    pub bg_op: String,
    pub eviction_mode: String,
    pub active_fault_classes: Vec<FaultClass>,
    /// Chosen variant ID (or `"off"`) for every active `config_axis` in the profile.
    #[serde(default)]
    pub axis_values: BTreeMap<String, String>,
    /// All pack IDs inherited via `extends` for this profile.
    #[serde(default)]
    pub active_packs: BTreeSet<String>,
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
