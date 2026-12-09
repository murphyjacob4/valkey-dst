// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use crate::workload::DisconnectMechanism;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Complete `fault_schedule.json` input specification (`schema_version: 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultSchedule {
    pub schema_version: u32,
    pub seed: u64,
    pub scenario: String,
    pub topology: TopologySpec,
    pub quiesce: QuiesceEnvelope,
    #[serde(default)]
    pub expected_violations: Vec<String>,
    #[serde(default)]
    pub sometimes_assertions: Vec<SometimesAssertion>,
    pub atoms: Vec<FaultAtom>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopologySpec {
    pub mode: TopologyMode,
    pub switch_latency_us: u64,
    pub simdisk: SimDiskEndpointSpec,
    pub client_ip: String,
    pub nodes: Vec<ServerNodeSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyMode {
    Standalone,
    Replication,
    Cluster,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimDiskEndpointSpec {
    pub ip: String,
    pub data_port: u16,
    pub ctrl_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerNodeSpec {
    pub node_id: String,
    pub ip: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_bus_port: Option<u16>,
    pub bandwidth_mbps: u32,
    pub initial_role: InitialRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_primary_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_slots: Option<Vec<[u16; 2]>>,
    pub simdisk_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_restart_ms: Option<u64>,
    /// Logical `valkey.conf` directives rendered deterministically in sorted key order.
    ///
    /// Values are unescaped logical strings: e.g., `"save": [""]` disables RDB snapshots
    /// (`dst-runner` emits `save ""` when an element is empty and applies `sdscatrepr`-style
    /// quoting when an element contains whitespace or quotes). Multi-element vectors emit
    /// one `<key> <rendered_val>` line per element.
    pub valkey_config: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitialRole {
    Primary,
    Replica,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuiesceEnvelope {
    pub fault_start_ms: u64,
    pub fault_stop_ms: u64,
    pub settle_ms: u64,
    pub quiesce_lead_ms: u64,
    pub liveness_bound_ms: u64,
    pub liveness_sustain_ms: u64,
    pub stop_time_ms: u64,
    pub no_quiesce: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultAtom {
    pub id: u32,
    pub rng_seed: u64,
    pub trigger: AtomTrigger,
    pub window: AtomWindow,
    pub action: FaultAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtomWindow {
    pub after_ms: u64,
    pub until_ms: u64,
    pub delay_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AtomTrigger {
    Time {
        at_ms: u64,
    },
    DiskEvent {
        node: FaultNodeRef,
        ops: Vec<DiskOpKind>,
        path_glob: String,
        phase: DiskEventPhase,
    },
    InfoEdge {
        node: FaultNodeRef,
        field: String,
        equals: String,
    },
    NodeLifecycle {
        node: FaultNodeRef,
        transition: LifecycleTransition,
    },
    AtomChain {
        ref_id: u32,
        on: ChainPoint,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskOpKind {
    Open,
    Read,
    Write,
    Pwrite,
    Truncate,
    Fsync,
    Fdatasync,
    FsyncDir,
    Rename,
    Unlink,
    Mkdir,
    Rmdir,
    Stat,
    Fstat,
    Readdir,
    Access,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskEventPhase {
    Held,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleTransition {
    Up,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainPoint {
    Fire,
    End,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "select", rename_all = "snake_case", deny_unknown_fields)]
pub enum FaultNodeRef {
    Node { node_id: String },
    CurrentRole { role: InitialRole },
    AnyServer,
    SameAsTrigger,
    SameAsAtom { ref_id: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FaultAction {
    Crash {
        target: FaultNodeRef,
        crash_policy: CrashPolicy,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        restart_after_ms: Option<u64>,
    },
    Restart {
        target: FaultNodeRef,
    },
    DiskStall {
        target: FaultNodeRef,
        ops: Vec<DiskOpKind>,
        path_glob: String,
        release_ms: u64,
        release_order: ReleaseOrder,
        permanent: bool,
    },
    DiskDelay {
        target: FaultNodeRef,
        ops: Vec<DiskOpKind>,
        path_glob: String,
        min_us: u64,
        max_us: u64,
        duration_ms: u64,
    },
    DiskErrno {
        target: FaultNodeRef,
        ops: Vec<DiskOpKind>,
        path_glob: String,
        errno: InjectedErrno,
        count: u32,
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        skip_hits: u32,
        #[serde(default)]
        error_dirty_behavior: ErrorDirtyBehavior,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        short_write_bytes: Option<u32>,
    },
    ProcessPause {
        target: FaultNodeRef,
        duration_ms: u64,
        freeze_monotonic: bool,
    },
    ClockJump {
        target: FaultNodeRef,
        clock: ClockTarget,
        delta_us: i64,
    },
    ClockSkew {
        target: FaultNodeRef,
        clock: ClockTarget,
        ppm: i32,
        duration_ms: u64,
    },
    NetworkPartition {
        links: Vec<PartitionLinkRule>,
        duration_ms: u64,
    },
    ValkeyAdmin {
        target: FaultNodeRef,
        settle_sensitive: bool,
        bind_to_current_run_id: bool,
        pipeline: Vec<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        undo_after_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quiesce_undo: Option<Vec<Vec<String>>>,
    },
    ClientDirective {
        directive: ClientDirectiveSpec,
    },
    SocketIoFault {
        target: FaultNodeRef,
        mode: SocketIoFaultMode,
        every_n: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        short_bytes: Option<u32>,
        duration_ms: u64,
    },
}

/// Placeholder token expanded at runtime by `sim-client` to `<work_root>/data/<node_id>`
/// inside `FaultAction::ValkeyAdmin` pipelines / `quiesce_undo` (e.g., `CONFIG SET dir`),
/// keeping generated `fault_schedule.json` portable and byte-identical across scratch runs.
pub const NODE_DATA_DIR_PLACEHOLDER: &str = "__NODE_DATA_DIR__";

/// Socket I/O fault mode injected by `libsimfaults_preload.so` on non-simdisk TCP FDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketIoFaultMode {
    ShortWrite,
    Eagain,
    Econnreset,
    Epipe,
}

impl SocketIoFaultMode {
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::ShortWrite => "short_write",
            Self::Eagain => "eagain",
            Self::Econnreset => "econnreset",
            Self::Epipe => "epipe",
        }
    }
}

impl FaultAction {
    /// Returns `true` iff this action has a well-defined end event that can trigger
    /// `AtomTrigger::AtomChain { on: ChainPoint::End, .. }`.
    pub fn has_bounded_lifecycle(&self) -> bool {
        matches!(
            self,
            Self::Crash {
                restart_after_ms: Some(_),
                ..
            } | Self::DiskStall {
                permanent: false,
                ..
            } | Self::DiskDelay { .. }
                | Self::ProcessPause { .. }
                | Self::ClockSkew { .. }
                | Self::NetworkPartition { .. }
                | Self::SocketIoFault { .. }
                | Self::ValkeyAdmin {
                    undo_after_ms: Some(_),
                    ..
                }
        )
    }

    /// Returns `true` for disruptive actions restricted by `quiesce.settle_ms`.
    pub fn is_settle_sensitive(&self) -> bool {
        matches!(
            self,
            Self::Crash { .. }
                | Self::Restart { .. }
                | Self::ValkeyAdmin {
                    settle_sensitive: true,
                    ..
                }
        )
    }

    /// Returns the node target selector if this action targets a single server node.
    pub fn target_node_ref(&self) -> Option<&FaultNodeRef> {
        match self {
            Self::Crash { target, .. }
            | Self::Restart { target }
            | Self::DiskStall { target, .. }
            | Self::DiskDelay { target, .. }
            | Self::DiskErrno { target, .. }
            | Self::ProcessPause { target, .. }
            | Self::ClockJump { target, .. }
            | Self::ClockSkew { target, .. }
            | Self::SocketIoFault { target, .. }
            | Self::ValkeyAdmin { target, .. } => Some(target),
            Self::NetworkPartition { .. } | Self::ClientDirective { .. } => None,
        }
    }
}

/// Crash durability transition policy applied by `simdisk_server` on node termination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CrashPolicy {
    Drop,
    Land,
    UnsyncedPrefix,
    /// Negative-control-only fault that rolls back up to `max_bytes` of already-`fsync`ed
    /// durable tail bytes on crash. Rejected by `validate_schedule` when `expected_violations`
    /// is empty.
    SabotageDropDurableBytes {
        max_bytes: u64,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseOrder {
    #[default]
    Fifo,
    Lifo,
    SeededShuffle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InjectedErrno {
    Eio,
    Enospc,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorDirtyBehavior {
    #[default]
    RetainDirty,
    DiscardDirtyPages,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClockTarget {
    Monotonic,
    Realtime,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionLinkRule {
    pub src: PartitionEndpoint,
    pub dst: PartitionEndpoint,
    pub direction: LinkDirection,
    pub port_filter: PortFilter,
    pub mode: PartitionDropMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PartitionEndpoint {
    Node { node_id: String },
    ClientHost,
    SimDiskHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkDirection {
    Symmetric,
    OutboundOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortFilter {
    All,
    DataPort,
    ClusterBusPort,
    ExactPort { port: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionDropMode {
    Blackhole,
    RejectEconnreset,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientDirectiveSpec {
    LoadBurst {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool_id: Option<String>,
        duration_ms: u64,
    },
    ForcePipeline {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool_id: Option<String>,
        depth: u8,
        count: u32,
    },
    AbruptDisconnect {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool_id: Option<String>,
        mechanism: DisconnectMechanism,
        count: u32,
    },
}

impl ClientDirectiveSpec {
    pub fn pool_id(&self) -> Option<&str> {
        match self {
            Self::LoadBurst { pool_id, .. }
            | Self::ForcePipeline { pool_id, .. }
            | Self::AbruptDisconnect { pool_id, .. } => pool_id.as_deref(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SometimesAssertion {
    pub id: String,
    pub min_hits_per_100_seeds: u32,
}
