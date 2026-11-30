// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Extensible invariant and feature plug-in trait surface for `dst-oracle`.
//!
//! Built-in stock Valkey invariants and opt-in `--plugin <id>` feature checkers
//! share the same pre-joined read-only [`CheckContext`] and emit structured
//! [`Violation`] records into a [`ViolationSink`].

use crate::clock::ClockModel;
use crate::durability::{ExecutionUnit, NodeTimeline, PersistenceIssue};
use crate::kv_model::{DbId, ExecutionUnitId, KvState};
use crate::lineage::ReplicationLineageDag;
use crate::linearizability::LinearizabilitySolution;
use crate::loader::{LoadedRun, OracleError};
use crate::snapshot_verifier::SnapshotIssue;
use dst_schema::{
    ByteStr, ClientHistoryRecord, FaultSchedule, NodeSampleRecord, SideEffectRecord,
    SimDiskEventRecord, WorkloadSpec,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub use crate::kv_model::{CustomCommandModel, CustomOpBehavior};

/// Classification of an invariant violation as safety or liveness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InvariantCategory {
    Safety,
    Liveness,
}

/// Single structured invariant violation emitted by a stock or plug-in [`Invariant`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Violation {
    pub invariant: &'static str,
    pub category: InvariantCategory,
    pub message: String,
    pub node_id: Option<String>,
    pub op_id: Option<u64>,
    pub eu_id: Option<ExecutionUnitId>,
    pub evidence: serde_json::Value,
}

/// Sink collecting [`Violation`] records across all enabled invariants.
#[derive(Clone, Debug, Default)]
pub struct ViolationSink {
    violations: Vec<Violation>,
}

impl ViolationSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn emit(&mut self, violation: Violation) {
        self.violations.push(violation);
    }

    pub fn violations(&self) -> &[Violation] {
        &self.violations
    }

    pub fn into_violations(self) -> Vec<Violation> {
        self.violations
    }

    pub fn is_empty(&self) -> bool {
        self.violations.is_empty()
    }

    pub fn len(&self) -> usize {
        self.violations.len()
    }
}

/// Single state discrepancy between a live verification `valkey-server` snapshot
/// (`ObservedSnapshot`) and `KvModel`'s predicted durable [`KvState`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SnapshotStateDiff {
    pub db: DbId,
    pub key: Option<ByteStr>,
    pub kind: &'static str,
    pub message: String,
    pub evidence: serde_json::Value,
}

/// Combined Stage 1/2 static/live verification issues and state diffs for one snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SnapshotCheckOutcome {
    pub node_id: String,
    pub snap_id: String,
    pub issues: Vec<SnapshotIssue>,
    pub diffs: Vec<SnapshotStateDiff>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes_conf: Option<crate::snapshot_verifier::ObservedNodesConf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_users: Option<BTreeMap<String, String>>,
}

/// Read-only, pre-joined view over the entire simulation run passed to every [`Invariant`].
pub struct CheckContext<'a> {
    pub run: &'a LoadedRun,
    pub workload: &'a WorkloadSpec,
    pub schedule: &'a FaultSchedule,
    pub client_ops: &'a [ClientHistoryRecord],
    pub side_effects: &'a [SideEffectRecord],
    pub node_samples: &'a BTreeMap<String, Vec<NodeSampleRecord>>,
    pub disk_events: &'a [SimDiskEventRecord],
    pub clock: &'a ClockModel,
    pub nodes: &'a BTreeMap<String, NodeTimeline>,
    pub durability_issues: &'a [PersistenceIssue],
    pub snapshot_outcomes: &'a [SnapshotCheckOutcome],
    pub lineage: &'a ReplicationLineageDag,
    pub lin: &'a LinearizabilitySolution,
}

impl<'a> CheckContext<'a> {
    /// Returns the `ExecutionUnit` matched to `op_id` via `(target_node, conn_id, wire_seq)`.
    pub fn matched_eu(&self, op_id: u64) -> Option<ExecutionUnitId> {
        self.lin.matched_eu_by_op.get(&op_id).cloned()
    }

    /// Returns the `ExecutionUnit` matched to a specific `(op_id, attempt)` attempt.
    pub fn matched_eu_for_attempt(&self, op_id: u64, attempt: u32) -> Option<ExecutionUnitId> {
        self.lin
            .matched_eu_by_attempt
            .get(&(op_id, attempt))
            .cloned()
    }

    /// Looks up the reconstructed [`ExecutionUnit`] metadata for `eu`.
    pub fn unit(&self, eu: &ExecutionUnitId) -> Option<&'a ExecutionUnit> {
        self.nodes.get(&eu.node_id)?.unit(eu)
    }

    /// Returns the earliest simulated microsecond at which `eu` became crash-safe on `simdisk`.
    pub fn durable_us(&self, eu: &ExecutionUnitId) -> Option<u64> {
        self.unit(eu)?.durable_us
    }

    /// Returns the reconstructed [`KvState`] immediately after `eu`.
    pub fn state_after(&self, eu: &ExecutionUnitId) -> Option<&'a KvState> {
        self.nodes.get(&eu.node_id)?.state_after(eu)
    }

    /// Returns the latest producing `ExecutionUnit` observed by pure read `op_id` at its
    /// solved linearization point.
    pub fn read_source_eu(&self, op_id: u64) -> Option<ExecutionUnitId> {
        self.lin.read_source_eu_by_op.get(&op_id).cloned()
    }

    /// Returns all producing `ExecutionUnit`s observed by pure read `op_id` (e.g., multi-key
    /// `MGET` / `EXISTS` / read-only `MULTI`) at its solved linearization point.
    pub fn read_source_eus(&self, op_id: u64) -> &[ExecutionUnitId] {
        self.lin
            .read_source_eus_by_op
            .get(&op_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

/// Single self-contained safety or liveness check.
pub trait Invariant: Send + Sync {
    fn name(&self) -> &'static str;
    fn category(&self) -> InvariantCategory;
    fn is_enabled(&self, _ctx: &CheckContext<'_>) -> bool {
        true
    }
    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink);
}

/// Top-level feature plug-in bundle activated via `--plugin <plugin_id>`.
pub trait FeaturePlugin: Send + Sync {
    fn plugin_id(&self) -> &'static str;
    fn invariants(&self) -> Vec<Box<dyn Invariant>>;
    fn custom_commands(&self) -> Vec<Box<dyn CustomCommandModel>> {
        Vec::new()
    }
    fn reachability_counters(&self, _ctx: &CheckContext<'_>) -> BTreeMap<String, u64> {
        BTreeMap::new()
    }
}

/// Deterministic registry mapping plugin IDs to [`FeaturePlugin`] implementations.
#[derive(Default)]
pub struct PluginRegistry {
    plugins: BTreeMap<String, Box<dyn FeaturePlugin>>,
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, plugin: Box<dyn FeaturePlugin>) {
        self.plugins.insert(plugin.plugin_id().to_owned(), plugin);
    }

    pub fn get(&self, plugin_id: &str) -> Option<&dyn FeaturePlugin> {
        self.plugins.get(plugin_id).map(Box::as_ref)
    }

    /// Resolves a list of requested plugin IDs in order, rejecting any unknown ID with
    /// [`OracleError::UnknownPlugin`] and deduplicating repeated IDs.
    pub fn resolve(&self, plugin_ids: &[String]) -> Result<Vec<&dyn FeaturePlugin>, OracleError> {
        let mut resolved = Vec::with_capacity(plugin_ids.len());
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for id in plugin_ids {
            let plugin = self
                .get(id)
                .ok_or_else(|| OracleError::UnknownPlugin(id.clone()))?;
            if seen.insert(plugin.plugin_id()) {
                resolved.push(plugin);
            }
        }
        Ok(resolved)
    }
}
