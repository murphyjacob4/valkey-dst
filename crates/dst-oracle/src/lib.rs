// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Offline post-run correctness oracle for `valkey-dst`.

pub mod clock;
pub mod durability;
pub mod invariants;
pub mod kv_model;
pub mod lean_export;
pub mod lineage;
pub mod linearizability;
pub mod loader;
pub mod plugin;
pub mod snapshot_verifier;

pub use crate::loader::OracleError;
pub use crate::plugin::{
    CheckContext, CustomCommandModel, CustomOpBehavior, FeaturePlugin, Invariant,
    InvariantCategory, PluginRegistry, SnapshotCheckOutcome, SnapshotStateDiff, Violation,
    ViolationSink,
};

use crate::clock::ClockModel;
use crate::durability::NodeTimeline;
use crate::invariants::stock_invariants;
use crate::kv_model::{DbId, KvState, KvValue, OrderedF64, StreamId, StreamModel};
use crate::lean_export::write_protocol_events;
use crate::lineage::ReplicationLineageDag;
use crate::loader::LoadedRun;
use crate::snapshot_verifier::{
    resolve_verifier_bins, verify_snapshot, ObservedSnapshot, ObservedStream, ObservedValue,
    SnapshotCheckStage, SnapshotVerifyRequest,
};
use dst_schema::{ByteStr, ClientOutcome, LifecycleEvent, NodeTracePayload, SimFaultsTraceRecord};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Configuration controlling how [`check_run_dir`] verifies a simulation run directory.
#[derive(Debug, Clone)]
pub struct OracleConfig {
    /// Path containing executable `valkey-server`, `valkey-check-aof`, and `valkey-check-rdb`.
    pub valkey_bin_dir: Option<PathBuf>,
    /// Path containing `libsimfaults_preload.so` (defaults to `c/build` inside `valkey-dst`).
    pub preload_shim_dir: Option<PathBuf>,
    /// Enables mandatory two-stage snapshot verification (`true` by default).
    pub verify_snapshots: bool,
    /// Optional feature plug-in IDs resolved via [`PluginRegistry`] (`--plugin <id>`).
    pub enabled_plugins: Vec<String>,
}

impl Default for OracleConfig {
    fn default() -> Self {
        Self {
            valkey_bin_dir: None,
            preload_shim_dir: None,
            verify_snapshots: true,
            enabled_plugins: Vec::new(),
        }
    }
}

/// Summary statistics recorded alongside violations in [`CheckReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CheckStats {
    pub client_ops: usize,
    pub node_count: usize,
    pub execution_units: usize,
    pub snapshots_verified: usize,
    pub safety_violations: usize,
    pub liveness_violations: usize,
}

/// Complete deterministic verification report emitted by [`check_run_dir`].
#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub ok: bool,
    pub run_dir: PathBuf,
    pub violations: Vec<Violation>,
    pub stats: CheckStats,
    pub reachability: BTreeMap<String, u64>,
}

/// Runs the full offline verification pipeline on `run_dir` using all stock invariants plus
/// any plug-ins requested in `config.enabled_plugins`.
pub fn check_run_dir(
    run_dir: &Path,
    config: &OracleConfig,
    registry: &PluginRegistry,
) -> Result<CheckReport, OracleError> {
    let (report, _) = check_run_dir_with_projection(run_dir, config, registry, None)?;
    Ok(report)
}

fn discover_default_preload_shim_dir(valkey_bin_dir: &Path) -> PathBuf {
    if let Some(dir) = std::env::var_os("VALKEY_DST_SHIM_DIR")
        .or_else(|| std::env::var_os("SIMFAULTS_PRELOAD_DIR"))
        .filter(|v| !v.is_empty())
    {
        return PathBuf::from(dir);
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..5 {
            let Some(dir) = cur else { break };
            let candidate = dir.join("c/build");
            if candidate.join("libsimfaults_preload.so").is_file() {
                return candidate;
            }
            cur = dir.parent();
        }
    }
    let manifest_c = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c/build");
    if manifest_c.join("libsimfaults_preload.so").is_file() {
        return manifest_c;
    }
    valkey_bin_dir
        .parent()
        .map(|p| p.join("tests/dst/c/build"))
        .unwrap_or_else(|| valkey_bin_dir.join("../tests/dst/c/build"))
}

/// Runs the full offline verification pipeline on `run_dir`, optionally projecting abstract
/// [`ProtocolEvent`] NDJSON transitions to `protocol_events_out` (Lean 4 seam).
pub fn check_run_dir_with_projection(
    run_dir: &Path,
    config: &OracleConfig,
    registry: &PluginRegistry,
    protocol_events_out: Option<&Path>,
) -> Result<(CheckReport, usize), OracleError> {
    // 1. Fail fast on unknown plug-ins (exit code 2).
    let plugins = registry.resolve(&config.enabled_plugins)?;

    // 2. Fail fast on missing Valkey / preload verifier binaries when snapshot verification is enabled.
    let verifier_bins =
        if config.verify_snapshots {
            let bin_dir = config.valkey_bin_dir.as_deref().ok_or_else(|| {
                OracleError::MissingValkeyBinary {
                    name: "valkey-server".to_owned(),
                    searched: PathBuf::from("<unset --valkey-bin-dir>"),
                }
            })?;
            let default_shim_dir;
            let shim_dir = match config.preload_shim_dir.as_deref() {
                Some(dir) => dir,
                None => {
                    default_shim_dir = discover_default_preload_shim_dir(bin_dir);
                    default_shim_dir.as_path()
                }
            };
            Some(resolve_verifier_bins(bin_dir, shim_dir)?)
        } else {
            None
        };

    // 3. Strictly load all JSON/JSONL run artifacts.
    let loaded = loader::load_run_dir(run_dir)?;

    // 4. Build per-node piecewise-linear clock model.
    let clock = build_clock_model(&loaded);

    // 5. Collect custom command models from enabled plug-ins and reconstruct node timelines.
    let custom_owned: Vec<Box<dyn CustomCommandModel>> =
        plugins.iter().flat_map(|p| p.custom_commands()).collect();
    let custom_refs: Vec<&dyn CustomCommandModel> = custom_owned.iter().map(Box::as_ref).collect();

    let dur = durability::reconstruct_nodes(&loaded, &clock, &custom_refs);

    // 6. Build global replication lineage DAG (incorporating primary INFO samples).
    let lineage = ReplicationLineageDag::build_with_samples(&dur.nodes, &loaded.node_samples);

    // 7. Run 3-log wire matcher + O(N log N) linearizability / atomicity solver.
    let lin = linearizability::solve_linearizability(&loaded, &clock, &dur.nodes, &custom_refs);

    // 8. Run mandatory two-stage snapshot verification and diff against predicted KvState.
    let mut snapshot_outcomes: Vec<SnapshotCheckOutcome> = Vec::new();
    let mut verified_keys: BTreeSet<(String, String)> = BTreeSet::new();

    let is_cluster_run = loaded.schedule.topology.mode == dst_schema::TopologyMode::Cluster;
    let acl_filenames: BTreeMap<String, String> = loaded
        .schedule
        .topology
        .nodes
        .iter()
        .filter_map(|n| node_acl_filename(n).map(|f| (n.node_id.clone(), f)))
        .collect();
    if let Some(bins) = &verifier_bins {
        for (node_id, timeline) in &dur.nodes {
            for snap in &timeline.snapshots {
                let Some(snap_dir) = &snap.snap_dir else {
                    continue;
                };
                verified_keys.insert((node_id.clone(), snap.snap_id.clone()));

                let mut req = SnapshotVerifyRequest::new(snap_dir.as_path(), snap.appendonly);
                req.aof_dirname = &snap.aof_dirname;
                req.rdb_filename = &snap.rdb_filename;
                req.dbnum = snap.dbnum;
                req.allow_torn_final_incr = snap.allow_torn_final_incr;
                req.expect_load_failure = snap.has_manifest_error;
                req.cluster_mode = is_cluster_run;
                req.acl_filename = acl_filenames.get(node_id).map(String::as_str);

                let observed = verify_snapshot(bins, &req)?;
                let boot_failed = observed
                    .issues
                    .iter()
                    .any(|i| i.stage == SnapshotCheckStage::ServerBoot);
                let diffs = if !snap.has_manifest_error && !boot_failed {
                    diff_observed_vs_expected(&observed, &snap.predicted_state)
                } else {
                    Vec::new()
                };

                snapshot_outcomes.push(SnapshotCheckOutcome {
                    node_id: node_id.clone(),
                    snap_id: snap.snap_id.clone(),
                    issues: observed.issues,
                    diffs,
                    nodes_conf: observed.nodes_conf,
                    acl_users: observed.acl_users,
                });
            }
        }

        // Also verify materialized `final` snapshots when a synthetic run omitted simdisk_history.
        for ((node_id, snap_id), disc) in &loaded.snapshots {
            if verified_keys.contains(&(node_id.clone(), snap_id.clone())) {
                continue;
            }
            if snap_id != "final" {
                continue;
            }
            let Some(timeline) = dur.nodes.get(node_id) else {
                continue;
            };
            let mut req = SnapshotVerifyRequest::new(disc.dir.as_path(), timeline.appendonly);
            req.aof_dirname = &timeline.aof_dirname;
            req.rdb_filename = &timeline.rdb_filename;
            req.dbnum = timeline.dbnum;
            req.cluster_mode = is_cluster_run;
            req.acl_filename = acl_filenames.get(node_id).map(String::as_str);

            let observed = verify_snapshot(bins, &req)?;
            let boot_failed = observed
                .issues
                .iter()
                .any(|i| i.stage == SnapshotCheckStage::ServerBoot);
            let expected = timeline
                .states
                .last()
                .cloned()
                .unwrap_or_else(|| KvState::new(timeline.dbnum));
            let diffs = if !boot_failed {
                diff_observed_vs_expected(&observed, &expected)
            } else {
                Vec::new()
            };

            snapshot_outcomes.push(SnapshotCheckOutcome {
                node_id: node_id.clone(),
                snap_id: snap_id.clone(),
                issues: observed.issues,
                diffs,
                nodes_conf: observed.nodes_conf,
                acl_users: observed.acl_users,
            });
        }
    }

    // 9. Assemble CheckContext and execute all stock + plug-in invariants.
    let ctx = CheckContext {
        run: &loaded,
        workload: &loaded.workload,
        schedule: &loaded.schedule,
        client_ops: &loaded.client_ops,
        side_effects: &loaded.side_effects,
        node_samples: &loaded.node_samples,
        disk_events: &loaded.simdisk_events,
        clock: &clock,
        nodes: &dur.nodes,
        durability_issues: &dur.integrity_issues,
        snapshot_outcomes: &snapshot_outcomes,
        lineage: &lineage,
        lin: &lin,
    };

    let mut sink = ViolationSink::new();
    for inv in stock_invariants() {
        if inv.is_enabled(&ctx) {
            inv.check(&ctx, &mut sink);
        }
    }
    for plugin in &plugins {
        for inv in plugin.invariants() {
            if inv.is_enabled(&ctx) {
                inv.check(&ctx, &mut sink);
            }
        }
    }

    // 10. Sort violations deterministically and compute summary stats & reachability counters.
    let mut violations = sink.into_violations();
    violations.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.invariant.cmp(b.invariant))
            .then_with(|| a.node_id.cmp(&b.node_id))
            .then_with(|| a.op_id.cmp(&b.op_id))
            .then_with(|| a.eu_id.cmp(&b.eu_id))
            .then_with(|| a.message.cmp(&b.message))
    });

    let safety_violations = violations
        .iter()
        .filter(|v| v.category == InvariantCategory::Safety)
        .count();
    let liveness_violations = violations
        .iter()
        .filter(|v| v.category == InvariantCategory::Liveness)
        .count();
    let execution_units: usize = dur.nodes.values().map(|n| n.units.len()).sum();

    let stats = CheckStats {
        client_ops: loaded.client_ops.len(),
        node_count: dur.nodes.len(),
        execution_units,
        snapshots_verified: snapshot_outcomes.len(),
        safety_violations,
        liveness_violations,
    };

    let mut reachability =
        build_reachability_counters(&loaded, &dur.nodes, snapshot_outcomes.len());
    for (k, v) in crate::invariants::cluster_safety::cluster_safety_reachability_counters(&ctx) {
        reachability.insert(k, v);
    }
    for plugin in &plugins {
        for (k, v) in plugin.reachability_counters(&ctx) {
            reachability.insert(k, v);
        }
    }

    let projected_count = match protocol_events_out {
        Some(out_path) => write_protocol_events(&loaded, &dur.nodes, &lin, out_path)?,
        None => 0,
    };

    let report = CheckReport {
        ok: violations.is_empty(),
        run_dir: run_dir.to_path_buf(),
        violations,
        stats,
        reachability,
    };

    Ok((report, projected_count))
}

/// Extracts the relative `aclfile` path inside a node's `data_dir` / `snap_dir` when
/// `node.valkey_config` configures `"aclfile"` (handling both relative paths like `"users.acl"`
/// and absolute paths like `"/.../data/n1/users.acl"`).
pub fn node_acl_filename(spec: &dst_schema::ServerNodeSpec) -> Option<String> {
    let raw = spec
        .valkey_config
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("aclfile"))
        .and_then(|(_, vals)| vals.last())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())?;
    let p = Path::new(raw);
    if p.is_absolute() {
        p.file_name().map(|n| n.to_string_lossy().into_owned())
    } else {
        Some(raw.trim_start_matches("./").to_owned())
    }
}

/// Projects a run directory's traces into abstract Lean 4 [`ProtocolEvent`] NDJSON records.
pub fn emit_protocol_events(run_dir: &Path, out_path: &Path) -> Result<usize, OracleError> {
    let loaded = loader::load_run_dir(run_dir)?;
    let clock = build_clock_model(&loaded);
    let dur = durability::reconstruct_nodes(&loaded, &clock, &[]);
    let lin = linearizability::solve_linearizability(&loaded, &clock, &dur.nodes, &[]);
    write_protocol_events(&loaded, &dur.nodes, &lin, out_path)
}

/// Compares a live verification `valkey-server` [`ObservedSnapshot`] against `KvModel`'s
/// predicted durable [`KvState`] across every DB, key, expiry (`PEXPIRETIME`), and all 6 types.
pub fn diff_observed_vs_expected(
    observed: &ObservedSnapshot,
    expected: &KvState,
) -> Vec<SnapshotStateDiff> {
    let mut diffs = Vec::new();
    let mut all_dbs: BTreeSet<DbId> = BTreeSet::new();

    for (&db, entries) in &observed.dbs {
        if !entries.is_empty() {
            all_dbs.insert(db);
        }
    }
    for (idx, table) in expected.dbs().iter().enumerate() {
        if !table.is_empty() {
            all_dbs.insert(idx as DbId);
        }
    }

    for db in all_dbs {
        let obs_map = observed.dbs.get(&db);
        let exp_map = expected.db(db).map(|t| t.entries());

        let mut all_keys: BTreeSet<&[u8]> = BTreeSet::new();
        if let Some(m) = obs_map {
            for k in m.keys() {
                all_keys.insert(k.as_slice());
            }
        }
        if let Some(m) = exp_map {
            for k in m.keys() {
                all_keys.insert(k.as_slice());
            }
        }

        for key in all_keys {
            let obs_entry = obs_map.and_then(|m| m.get(key));
            let exp_entry = exp_map.and_then(|m| m.get(key));
            let key_bs = ByteStr::from(key);

            match (obs_entry, exp_entry) {
                (None, Some(exp)) => {
                    diffs.push(SnapshotStateDiff {
                        db,
                        key: Some(key_bs.clone()),
                        kind: "missing_key",
                        message: format!(
                            "expected key {:?} (type={}) missing from live snapshot",
                            key_bs.to_lossy_string(),
                            exp.value.type_name()
                        ),
                        evidence: serde_json::json!({
                            "expected_type": exp.value.type_name(),
                            "expected_expire_at_ms": exp.expire_at_ms,
                        }),
                    });
                }
                (Some(obs), None) => {
                    diffs.push(SnapshotStateDiff {
                        db,
                        key: Some(key_bs.clone()),
                        kind: "extra_key",
                        message: format!(
                            "unexpected extra key {:?} (type={}) present in live snapshot",
                            key_bs.to_lossy_string(),
                            observed_type_name(&obs.value)
                        ),
                        evidence: serde_json::json!({
                            "observed_type": observed_type_name(&obs.value),
                            "observed_expire_at_ms": obs.expire_at_ms,
                        }),
                    });
                }
                (Some(obs), Some(exp)) => {
                    if obs.expire_at_ms != exp.expire_at_ms {
                        diffs.push(SnapshotStateDiff {
                            db,
                            key: Some(key_bs.clone()),
                            kind: "expiry_mismatch",
                            message: format!(
                                "key {:?} PEXPIRETIME mismatch: observed={:?}, expected={:?}",
                                key_bs.to_lossy_string(),
                                obs.expire_at_ms,
                                exp.expire_at_ms
                            ),
                            evidence: serde_json::json!({
                                "observed_expire_at_ms": obs.expire_at_ms,
                                "expected_expire_at_ms": exp.expire_at_ms,
                            }),
                        });
                    }
                    diff_value(db, &key_bs, &obs.value, &exp.value, &mut diffs);
                }
                (None, None) => {}
            }
        }
    }

    // Diff loaded Valkey Function libraries (`FUNCTION LIST WITHCODE` vs modeled `KvState.functions`).
    for (name, exp_code) in expected.functions() {
        match observed.functions.get(name) {
            None => {
                diffs.push(SnapshotStateDiff {
                    db: 0,
                    key: Some(ByteStr::from(format!("function:{name}"))),
                    kind: "missing_function_library",
                    message: format!(
                        "expected Valkey Function library `{name}` (len={}) missing from live snapshot",
                        exp_code.len()
                    ),
                    evidence: serde_json::json!({
                        "library_name": name,
                        "expected_code_len": exp_code.len(),
                    }),
                });
            }
            Some(obs_code) if obs_code != exp_code => {
                diffs.push(SnapshotStateDiff {
                    db: 0,
                    key: Some(ByteStr::from(format!("function:{name}"))),
                    kind: "function_library_code_mismatch",
                    message: format!(
                        "Valkey Function library `{name}` code mismatch (observed_len={}, expected_len={})",
                        obs_code.len(),
                        exp_code.len()
                    ),
                    evidence: serde_json::json!({
                        "library_name": name,
                        "observed_code_len": obs_code.len(),
                        "expected_code_len": exp_code.len(),
                        "observed_code": obs_code,
                        "expected_code": exp_code,
                    }),
                });
            }
            Some(_) => {}
        }
    }
    for (name, obs_code) in &observed.functions {
        if !expected.functions().contains_key(name) {
            diffs.push(SnapshotStateDiff {
                db: 0,
                key: Some(ByteStr::from(format!("function:{name}"))),
                kind: "extra_function_library",
                message: format!(
                    "unexpected extra Valkey Function library `{name}` (len={}) present in live snapshot",
                    obs_code.len()
                ),
                evidence: serde_json::json!({
                    "library_name": name,
                    "observed_code_len": obs_code.len(),
                }),
            });
        }
    }

    diffs
}

fn observed_type_name(v: &ObservedValue) -> &'static str {
    match v {
        ObservedValue::String(_) => "string",
        ObservedValue::List(_) => "list",
        ObservedValue::Hash(_) => "hash",
        ObservedValue::Set(_) => "set",
        ObservedValue::ZSet(_) => "zset",
        ObservedValue::Stream(_) => "stream",
    }
}

fn diff_value(
    db: DbId,
    key: &ByteStr,
    obs: &ObservedValue,
    exp: &KvValue,
    diffs: &mut Vec<SnapshotStateDiff>,
) {
    match (obs, exp) {
        (ObservedValue::String(o), KvValue::String(e)) => {
            if !kv_model::hll::hll_bytes_equivalent(o, e) {
                let hll_reg_diffs = kv_model::hll::hll_register_diff_count(o, e);
                let message = match hll_reg_diffs {
                    Some(n) => format!(
                        "HLL key {:?} register mismatch ({n}/16384 registers differ; observed_len={}, expected_len={})",
                        key.to_lossy_string(),
                        o.len(),
                        e.len()
                    ),
                    None => format!(
                        "string key {:?} value mismatch (observed_len={}, expected_len={})",
                        key.to_lossy_string(),
                        o.len(),
                        e.len()
                    ),
                };
                diffs.push(SnapshotStateDiff {
                    db,
                    key: Some(key.clone()),
                    kind: "value_mismatch",
                    message,
                    evidence: serde_json::json!({
                        "type": if hll_reg_diffs.is_some() { "hll" } else { "string" },
                        "hll_register_diffs": hll_reg_diffs,
                        "observed": ByteStr::from(o.as_slice()),
                        "expected": ByteStr::from(e.as_slice()),
                    }),
                });
            }
        }
        (ObservedValue::List(o), KvValue::List(e)) => {
            let equal = o.len() == e.len() && o.iter().zip(e.iter()).all(|(a, b)| a == b);
            if !equal {
                diffs.push(SnapshotStateDiff {
                    db,
                    key: Some(key.clone()),
                    kind: "value_mismatch",
                    message: format!(
                        "list key {:?} mismatch (observed_len={}, expected_len={})",
                        key.to_lossy_string(),
                        o.len(),
                        e.len()
                    ),
                    evidence: serde_json::json!({
                        "type": "list",
                        "observed_len": o.len(),
                        "expected_len": e.len(),
                    }),
                });
            }
        }
        (ObservedValue::Hash(o), KvValue::Hash(e)) => {
            let mut missing_fields = 0usize;
            let mut extra_fields = 0usize;
            let mut value_mismatches = 0usize;
            let mut expiry_mismatches = 0usize;
            let mut sample_expiry_diffs: Vec<serde_json::Value> = Vec::new();
            let mut sample_value_diffs: Vec<String> = Vec::new();

            for (field, exp_fe) in e.fields() {
                match o.get(field) {
                    None => {
                        missing_fields += 1;
                        if sample_value_diffs.len() < 8 {
                            sample_value_diffs.push(format!(
                                "missing:{}",
                                ByteStr::from(field.as_slice()).to_lossy_string()
                            ));
                        }
                    }
                    Some(obs_fe) => {
                        if obs_fe.value != exp_fe.value {
                            value_mismatches += 1;
                            if sample_value_diffs.len() < 8 {
                                sample_value_diffs.push(format!(
                                    "value:{}",
                                    ByteStr::from(field.as_slice()).to_lossy_string()
                                ));
                            }
                        }
                        if obs_fe.expire_at_ms != exp_fe.expire_at_ms {
                            expiry_mismatches += 1;
                            if sample_expiry_diffs.len() < 8 {
                                sample_expiry_diffs.push(serde_json::json!({
                                    "field": ByteStr::from(field.as_slice()),
                                    "observed_expire_at_ms": obs_fe.expire_at_ms,
                                    "expected_expire_at_ms": exp_fe.expire_at_ms,
                                }));
                            }
                        }
                    }
                }
            }
            for field in o.keys() {
                if !e.contains_key(field) {
                    extra_fields += 1;
                    if sample_value_diffs.len() < 8 {
                        sample_value_diffs.push(format!(
                            "extra:{}",
                            ByteStr::from(field.as_slice()).to_lossy_string()
                        ));
                    }
                }
            }

            if missing_fields > 0 || extra_fields > 0 || value_mismatches > 0 {
                diffs.push(SnapshotStateDiff {
                    db,
                    key: Some(key.clone()),
                    kind: "value_mismatch",
                    message: format!(
                        "hash key {:?} mismatch (observed_fields={}, expected_fields={}, missing={}, extra={}, value_mismatch={}, field_expiry_mismatch={})",
                        key.to_lossy_string(),
                        o.len(),
                        e.len(),
                        missing_fields,
                        extra_fields,
                        value_mismatches,
                        expiry_mismatches
                    ),
                    evidence: serde_json::json!({
                        "type": "hash",
                        "observed_fields": o.len(),
                        "expected_fields": e.len(),
                        "missing_fields": missing_fields,
                        "extra_fields": extra_fields,
                        "value_mismatches": value_mismatches,
                        "field_expiry_mismatches": expiry_mismatches,
                        "sample_value_diffs": sample_value_diffs,
                        "sample_expiry_diffs": sample_expiry_diffs,
                    }),
                });
            } else if expiry_mismatches > 0 {
                diffs.push(SnapshotStateDiff {
                    db,
                    key: Some(key.clone()),
                    kind: "hash_field_expiry_mismatch",
                    message: format!(
                        "hash key {:?} per-field HPEXPIRETIME mismatch ({expiry_mismatches} field(s))",
                        key.to_lossy_string(),
                    ),
                    evidence: serde_json::json!({
                        "type": "hash",
                        "observed_fields": o.len(),
                        "expected_fields": e.len(),
                        "field_expiry_mismatches": expiry_mismatches,
                        "sample_expiry_diffs": sample_expiry_diffs,
                    }),
                });
            }
        }
        (ObservedValue::Set(o), KvValue::Set(e)) => {
            if o != e {
                diffs.push(SnapshotStateDiff {
                    db,
                    key: Some(key.clone()),
                    kind: "value_mismatch",
                    message: format!(
                        "set key {:?} mismatch (observed_members={}, expected_members={})",
                        key.to_lossy_string(),
                        o.len(),
                        e.len()
                    ),
                    evidence: serde_json::json!({
                        "type": "set",
                        "observed_members": o.len(),
                        "expected_members": e.len(),
                    }),
                });
            }
        }
        (ObservedValue::ZSet(o), KvValue::ZSet(e)) => {
            let mut mismatch_reason: Option<String> = None;
            if o.len() != e.len() {
                mismatch_reason = Some(format!(
                    "zset cardinality {} != expected {}",
                    o.len(),
                    e.len()
                ));
            } else {
                let mut prev: Option<(OrderedF64, &[u8])> = None;
                for (idx, (obs_m, obs_s)) in o.iter().enumerate() {
                    let Some(obs_ord) = OrderedF64::new(*obs_s) else {
                        mismatch_reason = Some(format!("zset[{idx}] has NaN score"));
                        break;
                    };
                    if let Some((ps, pm)) = prev {
                        if (obs_ord, obs_m.as_slice()) <= (ps, pm) {
                            mismatch_reason = Some(format!(
                                "zset[{idx}] out of sorted order: ({:?}, {}) <= ({:?}, {})",
                                ByteStr::from(obs_m.as_slice()).to_lossy_string(),
                                obs_ord,
                                ByteStr::from(pm).to_lossy_string(),
                                ps
                            ));
                            break;
                        }
                    }
                    prev = Some((obs_ord, obs_m.as_slice()));
                    match e.score(obs_m) {
                        None => {
                            mismatch_reason = Some(format!(
                                "zset[{idx}] unexpected member {:?}",
                                ByteStr::from(obs_m.as_slice()).to_lossy_string()
                            ));
                            break;
                        }
                        Some(exp_s) if !kv_model::floats_approx_eq(obs_ord.get(), exp_s.get()) => {
                            mismatch_reason = Some(format!(
                                "zset[{idx}] member {:?} observed score {} != expected {}",
                                ByteStr::from(obs_m.as_slice()).to_lossy_string(),
                                obs_ord,
                                exp_s
                            ));
                            break;
                        }
                        Some(_) => {}
                    }
                }
            }
            if let Some(reason) = mismatch_reason {
                diffs.push(SnapshotStateDiff {
                    db,
                    key: Some(key.clone()),
                    kind: "value_mismatch",
                    message: format!("zset key {:?} mismatch: {reason}", key.to_lossy_string()),
                    evidence: serde_json::json!({
                        "type": "zset",
                        "reason": reason,
                        "observed_len": o.len(),
                        "expected_len": e.len(),
                    }),
                });
            }
        }
        (ObservedValue::Stream(o), KvValue::Stream(e)) => {
            diff_stream(db, key, o, e, diffs);
        }
        (obs_other, exp_other) => {
            diffs.push(SnapshotStateDiff {
                db,
                key: Some(key.clone()),
                kind: "type_mismatch",
                message: format!(
                    "key {:?} type mismatch: observed={}, expected={}",
                    key.to_lossy_string(),
                    observed_type_name(obs_other),
                    exp_other.type_name()
                ),
                evidence: serde_json::json!({
                    "observed_type": observed_type_name(obs_other),
                    "expected_type": exp_other.type_name(),
                }),
            });
        }
    }
}

fn diff_stream(
    db: DbId,
    key: &ByteStr,
    obs: &ObservedStream,
    exp: &StreamModel,
    diffs: &mut Vec<SnapshotStateDiff>,
) {
    // 1. Entries sequence (IDs + field/value pairs).
    let entries_match = obs.entries.len() == exp.entries.len()
        && obs
            .entries
            .iter()
            .zip(exp.entries.iter())
            .all(|((oid, ofv), (eid, efv))| {
                StreamId::parse_strict(oid.as_bytes()) == Some(*eid) && ofv == efv
            });
    if !entries_match {
        diffs.push(SnapshotStateDiff {
            db,
            key: Some(key.clone()),
            kind: "stream_entries_mismatch",
            message: format!(
                "stream key {:?} entries mismatch (observed_len={}, expected_len={})",
                key.to_lossy_string(),
                obs.entries.len(),
                exp.entries.len()
            ),
            evidence: serde_json::json!({
                "type": "stream",
                "observed_len": obs.entries.len(),
                "expected_len": exp.entries.len(),
            }),
        });
    }

    // 2. last_generated_id.
    if StreamId::parse_strict(obs.last_generated_id.as_bytes()) != Some(exp.last_generated_id) {
        diffs.push(SnapshotStateDiff {
            db,
            key: Some(key.clone()),
            kind: "stream_metadata_mismatch",
            message: format!(
                "stream key {:?} last_generated_id mismatch: observed={}, expected={}",
                key.to_lossy_string(),
                obs.last_generated_id,
                exp.last_generated_id
            ),
            evidence: serde_json::json!({
                "field": "last_generated_id",
                "observed": obs.last_generated_id,
                "expected": exp.last_generated_id.to_string(),
            }),
        });
    }

    // 3. max_deleted_entry_id.
    let max_del_ok = match &obs.max_deleted_entry_id {
        Some(s) => StreamId::parse_strict(s.as_bytes()) == Some(exp.max_deleted_entry_id),
        None => exp.max_deleted_entry_id.is_zero(),
    };
    if !max_del_ok {
        diffs.push(SnapshotStateDiff {
            db,
            key: Some(key.clone()),
            kind: "stream_metadata_mismatch",
            message: format!(
                "stream key {:?} max_deleted_entry_id mismatch: observed={:?}, expected={}",
                key.to_lossy_string(),
                obs.max_deleted_entry_id,
                exp.max_deleted_entry_id
            ),
            evidence: serde_json::json!({
                "field": "max_deleted_entry_id",
                "observed": obs.max_deleted_entry_id,
                "expected": exp.max_deleted_entry_id.to_string(),
            }),
        });
    }

    // 4. entries_added.
    if let Some(obs_added) = obs.entries_added {
        if obs_added != exp.entries_added {
            diffs.push(SnapshotStateDiff {
                db,
                key: Some(key.clone()),
                kind: "stream_metadata_mismatch",
                message: format!(
                    "stream key {:?} entries_added mismatch: observed={obs_added}, expected={}",
                    key.to_lossy_string(),
                    exp.entries_added
                ),
                evidence: serde_json::json!({
                    "field": "entries_added",
                    "observed": obs_added,
                    "expected": exp.entries_added,
                }),
            });
        }
    }

    // 5. Consumer groups, PELs, and consumers.
    let mut group_names: BTreeSet<&[u8]> = BTreeSet::new();
    for g in obs.groups.keys() {
        group_names.insert(g.as_slice());
    }
    for g in exp.groups.keys() {
        group_names.insert(g.as_slice());
    }

    for gname in group_names {
        let gname_bs = ByteStr::from(gname);
        match (obs.groups.get(gname), exp.groups.get(gname)) {
            (None, Some(_)) => {
                diffs.push(SnapshotStateDiff {
                    db,
                    key: Some(key.clone()),
                    kind: "stream_group_mismatch",
                    message: format!(
                        "stream key {:?} missing expected consumer group {:?}",
                        key.to_lossy_string(),
                        gname_bs.to_lossy_string()
                    ),
                    evidence: serde_json::json!({ "group": gname_bs, "issue": "missing" }),
                });
            }
            (Some(_), None) => {
                diffs.push(SnapshotStateDiff {
                    db,
                    key: Some(key.clone()),
                    kind: "stream_group_mismatch",
                    message: format!(
                        "stream key {:?} has unexpected extra consumer group {:?}",
                        key.to_lossy_string(),
                        gname_bs.to_lossy_string()
                    ),
                    evidence: serde_json::json!({ "group": gname_bs, "issue": "extra" }),
                });
            }
            (Some(og), Some(eg)) => {
                if StreamId::parse_strict(og.last_delivered_id.as_bytes())
                    != Some(eg.last_delivered_id)
                {
                    diffs.push(SnapshotStateDiff {
                        db,
                        key: Some(key.clone()),
                        kind: "stream_group_mismatch",
                        message: format!(
                            "stream key {:?} group {:?} last_delivered_id mismatch: observed={}, expected={}",
                            key.to_lossy_string(),
                            gname_bs.to_lossy_string(),
                            og.last_delivered_id,
                            eg.last_delivered_id
                        ),
                        evidence: serde_json::json!({
                            "group": gname_bs,
                            "observed_last_delivered_id": og.last_delivered_id,
                            "expected_last_delivered_id": eg.last_delivered_id.to_string(),
                        }),
                    });
                }

                if eg.entries_read.is_some() && og.entries_read != eg.entries_read {
                    diffs.push(SnapshotStateDiff {
                        db,
                        key: Some(key.clone()),
                        kind: "stream_group_mismatch",
                        message: format!(
                            "stream key {:?} group {:?} entries_read mismatch: observed={:?}, expected={:?}",
                            key.to_lossy_string(),
                            gname_bs.to_lossy_string(),
                            og.entries_read,
                            eg.entries_read
                        ),
                        evidence: serde_json::json!({
                            "group": gname_bs,
                            "observed_entries_read": og.entries_read,
                            "expected_entries_read": eg.entries_read,
                        }),
                    });
                }

                let exp_pel: BTreeSet<String> = eg.pel.keys().map(ToString::to_string).collect();
                if og.pel_ids != exp_pel {
                    diffs.push(SnapshotStateDiff {
                        db,
                        key: Some(key.clone()),
                        kind: "stream_pel_mismatch",
                        message: format!(
                            "stream key {:?} group {:?} PEL mismatch (observed={}, expected={})",
                            key.to_lossy_string(),
                            gname_bs.to_lossy_string(),
                            og.pel_ids.len(),
                            exp_pel.len()
                        ),
                        evidence: serde_json::json!({
                            "group": gname_bs,
                            "observed_pel": og.pel_ids,
                            "expected_pel": exp_pel,
                        }),
                    });
                }

                let exp_consumers: BTreeMap<Vec<u8>, BTreeSet<String>> = eg
                    .consumers
                    .iter()
                    .map(|(cname, ids)| {
                        (cname.clone(), ids.iter().map(ToString::to_string).collect())
                    })
                    .collect();
                // Since Valkey #4961, every consumer creation (including empty `XREADGROUP`,
                // `XCLAIM`, and `XAUTOCLAIM`) propagates `XGROUP CREATECONSUMER`, so observed and
                // expected consumer maps (including 0-PEL consumers) must match identically.
                let consumers_match = og.consumers == exp_consumers;
                if !consumers_match {
                    diffs.push(SnapshotStateDiff {
                        db,
                        key: Some(key.clone()),
                        kind: "stream_consumers_mismatch",
                        message: format!(
                            "stream key {:?} group {:?} consumers/PEL ownership mismatch",
                            key.to_lossy_string(),
                            gname_bs.to_lossy_string()
                        ),
                        evidence: serde_json::json!({
                            "group": gname_bs,
                            "observed_consumers": og.consumers.len(),
                            "expected_consumers": exp_consumers.len(),
                        }),
                    });
                }
            }
            (None, None) => {}
        }
    }
}

fn build_clock_model(loaded: &LoadedRun) -> ClockModel {
    let flat_simfaults: Vec<SimFaultsTraceRecord> = loaded
        .simfaults_traces
        .values()
        .flat_map(|evs| evs.iter().cloned())
        .collect();

    let mut boot_anchors: BTreeMap<String, (u64, i64)> = BTreeMap::new();
    for (node_id, recs) in &loaded.node_traces {
        let mut earliest: Option<(u32, u64, u64, i64)> = None;
        for rec in recs {
            if matches!(
                rec.payload,
                NodeTracePayload::Lifecycle(LifecycleEvent::Boot { .. })
            ) {
                let cand = (rec.boot_id, rec.seq, rec.t_us, rec.wall_ms);
                if earliest.is_none_or(|prev| (cand.0, cand.1) < (prev.0, prev.1)) {
                    earliest = Some(cand);
                }
            }
        }
        if let Some((_, _, t_us, wall_ms)) = earliest {
            boot_anchors.insert(node_id.clone(), (t_us, wall_ms));
        }
    }

    ClockModel::from_traces(&flat_simfaults, &boot_anchors)
}

fn build_reachability_counters(
    loaded: &LoadedRun,
    nodes: &BTreeMap<String, NodeTimeline>,
    snapshots_verified: usize,
) -> BTreeMap<String, u64> {
    let mut ok_ops = 0u64;
    let mut failed_ops = 0u64;
    let mut unknown_ops = 0u64;
    for op in &loaded.client_ops {
        match op.outcome {
            ClientOutcome::Ok => ok_ops += 1,
            ClientOutcome::Failed => failed_ops += 1,
            ClientOutcome::Unknown => unknown_ops += 1,
        }
    }

    let total_eus: u64 = nodes.values().map(|n| n.units.len() as u64).sum();
    let crashes: u64 = nodes
        .values()
        .map(|n| n.snapshots.iter().filter(|s| s.crash_id.is_some()).count() as u64)
        .sum();

    let mut counters = BTreeMap::new();
    counters.insert(
        "total_client_ops".to_owned(),
        loaded.client_ops.len() as u64,
    );
    counters.insert("ok_ops".to_owned(), ok_ops);
    counters.insert("failed_ops".to_owned(), failed_ops);
    counters.insert("unknown_ops".to_owned(), unknown_ops);
    counters.insert("total_eus".to_owned(), total_eus);
    counters.insert("crashes".to_owned(), crashes);
    counters.insert("snapshots_verified".to_owned(), snapshots_verified as u64);
    counters
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kv_model::stream::{ConsumerGroupModel, StreamId, StreamModel};
    use crate::snapshot_verifier::{ObservedConsumerGroup, ObservedStream};

    #[test]
    fn diff_stream_requires_exact_consumer_match_including_zero_pel_consumers() {
        let mut exp = StreamModel::new();
        exp.groups.insert(
            b"g0".to_vec(),
            ConsumerGroupModel::new(StreamId::ZERO, Some(0)),
        );

        let mut obs_group = ObservedConsumerGroup {
            last_delivered_id: "0-0".to_owned(),
            entries_read: Some(0),
            pel_ids: BTreeSet::new(),
            consumers: BTreeMap::new(),
        };
        obs_group
            .consumers
            .insert(b"c_lazy".to_vec(), BTreeSet::new());

        let mut obs = ObservedStream {
            entries: Vec::new(),
            last_generated_id: "0-0".to_owned(),
            max_deleted_entry_id: None,
            entries_added: Some(0),
            groups: BTreeMap::new(),
        };
        obs.groups.insert(b"g0".to_vec(), obs_group);

        let key = ByteStr::from("st:0");
        // Post-#4961, an unexpected 0-PEL consumer missing from the expected model must fail.
        let mut diffs = Vec::new();
        diff_stream(0, &key, &obs, &exp, &mut diffs);
        assert!(
            diffs.iter().any(|d| d.kind == "stream_consumers_mismatch"),
            "unexpected 0-PEL consumer must be flagged post-#4961: {diffs:?}"
        );

        // Once the model includes the propagated `XGROUP CREATECONSUMER` 0-PEL consumer, it matches.
        exp.groups
            .get_mut(b"g0".as_slice())
            .unwrap()
            .consumers
            .insert(b"c_lazy".to_vec(), BTreeSet::new());
        diffs.clear();
        diff_stream(0, &key, &obs, &exp, &mut diffs);
        assert!(
            diffs.is_empty(),
            "matching 0-PEL consumer must pass: {diffs:?}"
        );

        // Non-empty PEL mismatch on a consumer must still fail PersistenceIntegrity.
        obs.groups
            .get_mut(b"g0".as_slice())
            .unwrap()
            .consumers
            .get_mut(b"c_lazy".as_slice())
            .unwrap()
            .insert("1-0".to_owned());
        diff_stream(0, &key, &obs, &exp, &mut diffs);
        assert!(
            diffs.iter().any(|d| d.kind == "stream_consumers_mismatch"),
            "consumer owning unexpected PEL entries must be flagged: {diffs:?}"
        );
    }
}
