// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Structured JSONL reachability evaluation for `SometimesAssertion` batch gates.

use dst_oracle::CheckReport;
use dst_schema::{
    DirectorEventKind, DirectorTraceRecord, ForkPurpose, LifecycleEvent, NodeTracePayload,
    NodeTraceRecord, SimDiskEventRecord, SimDiskOp, SimDiskPhase, SimFaultsEventKind,
    SimFaultsTraceRecord, SometimesAssertion,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// Minimum number of runs in a sweep batch required to enforce `sometimes` gates.
pub const SOMETIMES_ENFORCEMENT_MIN_RUNS: usize = 50;

/// Lightweight deserializable view of `oracle_report.json` (used for both `sometimes`
/// evaluation and `replay`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredOracleReport {
    pub ok: bool,
    #[serde(default)]
    pub run_dir: Option<String>,
    #[serde(default)]
    pub violations: Vec<StoredViolation>,
    #[serde(default)]
    pub stats: StoredOracleStats,
    #[serde(default)]
    pub reachability: BTreeMap<String, u64>,
}

/// Lightweight deserializable view of a single `Violation` from `oracle_report.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredViolation {
    pub invariant: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub op_id: Option<u64>,
}

/// Lightweight deserializable view of `CheckStats` from `oracle_report.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredOracleStats {
    #[serde(default)]
    pub client_ops: usize,
    #[serde(default)]
    pub node_count: usize,
    #[serde(default)]
    pub execution_units: usize,
    #[serde(default)]
    pub snapshots_verified: usize,
    #[serde(default)]
    pub safety_violations: usize,
    #[serde(default)]
    pub liveness_violations: usize,
}

/// Structured per-run trace inputs used to evaluate `SometimesAssertion` predicates.
#[derive(Debug, Clone, Default)]
pub struct RunSometimesInput {
    pub director_trace: Vec<DirectorTraceRecord>,
    pub simdisk_events: Vec<SimDiskEventRecord>,
    pub node_traces: Vec<NodeTraceRecord>,
    pub simfaults_traces: Vec<SimFaultsTraceRecord>,
    pub snapshots_verified: usize,
    pub reachability: BTreeMap<String, u64>,
}

/// Per-assertion outcome aggregated across a batch of runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SometimesCheckResult {
    pub id: String,
    pub hits: usize,
    pub total_runs: usize,
    pub min_hits_per_100_seeds: u32,
    pub enforced: bool,
    pub meets_threshold: bool,
    pub passed: bool,
}

/// Batch reachability gate report emitted at the end of a sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SometimesBatchReport {
    pub total_runs: usize,
    pub enforced: bool,
    pub all_passed: bool,
    pub checks: Vec<SometimesCheckResult>,
}

/// Evaluates every built-in `SometimesAssertion` predicate plus any positive oracle
/// reachability counters for a single run's structured traces.
pub fn evaluate_run_observations(obs: &RunSometimesInput) -> BTreeSet<String> {
    let mut hits = BTreeSet::new();

    if obs
        .simdisk_events
        .iter()
        .any(|e| e.phase == SimDiskPhase::Crash)
    {
        hits.insert("crash_executed".to_owned());
    }

    if obs.director_trace.iter().any(|e| {
        e.event == DirectorEventKind::AtomFired
            && e.action_kind
                .as_deref()
                .is_some_and(|k| k.starts_with("disk_"))
    }) {
        hits.insert("disk_fault_injected".to_owned());
    }

    if obs.snapshots_verified > 0 {
        hits.insert("snapshot_verified".to_owned());
    }

    if detect_crash_while_fsync_held(&obs.simdisk_events) {
        hits.insert("crash_while_fsync_held".to_owned());
    }

    if obs.node_traces.iter().any(is_bgrewrite_record) {
        hits.insert("bgrewrite_executed".to_owned());
    }

    if obs.node_traces.iter().any(is_bgsave_record) {
        hits.insert("bgsave_executed".to_owned());
    }

    let pause_from_director = obs.director_trace.iter().any(|e| {
        e.event == DirectorEventKind::AtomFired && e.action_kind.as_deref() == Some("process_pause")
    });
    let pause_from_shim = obs
        .simfaults_traces
        .iter()
        .any(|e| e.event == SimFaultsEventKind::PauseEnter);
    if pause_from_director || pause_from_shim {
        hits.insert("pause_executed".to_owned());
    }

    let clock_from_director = obs.director_trace.iter().any(|e| {
        e.event == DirectorEventKind::AtomFired
            && matches!(e.action_kind.as_deref(), Some("clock_jump" | "clock_skew"))
    });
    let clock_from_shim = obs.simfaults_traces.iter().any(|e| {
        matches!(
            e.event,
            SimFaultsEventKind::ClockSet
                | SimFaultsEventKind::ClockStep
                | SimFaultsEventKind::ClockSkew
        )
    });
    if clock_from_director || clock_from_shim {
        hits.insert("clock_fault_executed".to_owned());
    }

    let partition_from_director = obs.director_trace.iter().any(|e| {
        e.event == DirectorEventKind::AtomFired
            && e.action_kind.as_deref() == Some("network_partition")
    });
    let partition_from_shim = obs
        .simfaults_traces
        .iter()
        .any(|e| e.event == SimFaultsEventKind::PartitionApply);
    if partition_from_director || partition_from_shim {
        hits.insert("partition_applied".to_owned());
    }

    if obs
        .simfaults_traces
        .iter()
        .any(|e| e.event == SimFaultsEventKind::PartitionHeal)
    {
        hits.insert("partition_healed".to_owned());
    }

    if obs.node_traces.iter().any(|rec| {
        matches!(
            rec.payload,
            NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                full_sync: true,
                ..
            })
        )
    }) {
        hits.insert("fullresync_executed".to_owned());
    }

    if obs.node_traces.iter().any(|rec| {
        matches!(
            rec.payload,
            NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                full_sync: false,
                ..
            })
        )
    }) {
        hits.insert("partial_resync_executed".to_owned());
    }

    if obs.node_traces.iter().any(|rec| {
        matches!(
            rec.payload,
            NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange { .. })
        )
    }) {
        hits.insert("role_changed".to_owned());
    }

    if obs.node_traces.iter().any(|rec| {
        matches!(
            rec.payload,
            NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete { .. })
        )
    }) {
        hits.insert("forkless_complete".to_owned());
    }

    if obs.node_traces.iter().any(|rec| {
        matches!(
            rec.payload,
            NodeTracePayload::Lifecycle(LifecycleEvent::ClusterConfig { .. })
        )
    }) {
        hits.insert("cluster_config_saved".to_owned());
    }

    if obs.node_traces.iter().any(|rec| {
        matches!(
            &rec.payload,
            NodeTracePayload::Mutate(m) if m.cause == dst_schema::MutateCause::SlotImport
        )
    }) {
        hits.insert("slot_migration_executed".to_owned());
    }

    for (counter, &count) in &obs.reachability {
        if count > 0 {
            hits.insert(counter.clone());
        }
    }

    hits
}

/// Loads structured JSONL logs and `oracle_report.json` (or uses `report_override`) from
/// `run_dir` and evaluates all reached `SometimesAssertion` IDs for that run.
pub fn evaluate_run_dir(
    run_dir: &Path,
    report_override: Option<&CheckReport>,
) -> Result<BTreeSet<String>, String> {
    let director_trace = read_optional_jsonl::<DirectorTraceRecord>(&[
        run_dir.join("director_trace.jsonl"),
        run_dir.join("client/director_trace.jsonl"),
    ])?;
    let simdisk_events = read_optional_jsonl::<SimDiskEventRecord>(&[
        run_dir.join("simdisk_history.jsonl"),
        run_dir.join("simdisk/simdisk_history.jsonl"),
    ])?;
    let node_traces = read_all_per_node_jsonl::<NodeTraceRecord>(run_dir, "node_trace.jsonl")?;
    let simfaults_traces =
        read_all_per_node_jsonl::<SimFaultsTraceRecord>(run_dir, "simfaults_trace.jsonl")?;

    let (snapshots_verified, reachability) = if let Some(report) = report_override {
        (report.stats.snapshots_verified, report.reachability.clone())
    } else {
        let report_path = run_dir.join("oracle_report.json");
        if report_path.is_file() {
            let text = fs::read_to_string(&report_path)
                .map_err(|e| format!("failed to read `{}`: {e}", report_path.display()))?;
            let stored: StoredOracleReport = serde_json::from_str(&text)
                .map_err(|e| format!("failed to parse `{}`: {e}", report_path.display()))?;
            (stored.stats.snapshots_verified, stored.reachability)
        } else {
            (0, BTreeMap::new())
        }
    };

    let input = RunSometimesInput {
        director_trace,
        simdisk_events,
        node_traces,
        simfaults_traces,
        snapshots_verified,
        reachability,
    };

    Ok(evaluate_run_observations(&input))
}

/// Merges `SometimesAssertion` lists across a batch of runs deterministically, keeping the
/// strictest (maximum) `min_hits_per_100_seeds` threshold for each unique assertion ID.
pub fn merge_assertions<'a, I>(lists: I) -> Vec<SometimesAssertion>
where
    I: IntoIterator<Item = &'a [SometimesAssertion]>,
{
    let mut by_id: BTreeMap<String, u32> = BTreeMap::new();
    for list in lists {
        for a in list {
            by_id
                .entry(a.id.clone())
                .and_modify(|prev| *prev = (*prev).max(a.min_hits_per_100_seeds))
                .or_insert(a.min_hits_per_100_seeds);
        }
    }
    by_id
        .into_iter()
        .map(|(id, min_hits_per_100_seeds)| SometimesAssertion {
            id,
            min_hits_per_100_seeds,
        })
        .collect()
}

/// Aggregates per-run reachability hits against `assertions` and enforces
/// `hits * 100 >= min_hits_per_100_seeds * total_runs` when `total_runs >= 50`.
pub fn evaluate_batch(
    assertions: &[SometimesAssertion],
    per_run_hits: &[BTreeSet<String>],
) -> SometimesBatchReport {
    let total_runs = per_run_hits.len();
    let enforced = total_runs >= SOMETIMES_ENFORCEMENT_MIN_RUNS;
    let mut checks = Vec::with_capacity(assertions.len());
    let mut all_passed = true;

    for assertion in assertions {
        let hits = per_run_hits
            .iter()
            .filter(|set| set.contains(&assertion.id))
            .count();
        let lhs = (hits as u128) * 100u128;
        let rhs = (assertion.min_hits_per_100_seeds as u128) * (total_runs as u128);
        let meets_threshold = lhs >= rhs;
        let passed = !enforced || meets_threshold;
        if !passed {
            all_passed = false;
        }
        checks.push(SometimesCheckResult {
            id: assertion.id.clone(),
            hits,
            total_runs,
            min_hits_per_100_seeds: assertion.min_hits_per_100_seeds,
            enforced,
            meets_threshold,
            passed,
        });
    }

    SometimesBatchReport {
        total_runs,
        enforced,
        all_passed,
        checks,
    }
}

fn is_fsync_op(op: SimDiskOp) -> bool {
    matches!(
        op,
        SimDiskOp::Fsync | SimDiskOp::Fdatasync | SimDiskOp::FsyncDir
    )
}

fn detect_crash_while_fsync_held(events: &[SimDiskEventRecord]) -> bool {
    let mut sorted: Vec<&SimDiskEventRecord> = events.iter().collect();
    sorted.sort_by_key(|e| e.seq);

    let mut held_by_node: BTreeMap<&str, Vec<(SimDiskOp, u64)>> = BTreeMap::new();

    for ev in sorted {
        match ev.phase {
            SimDiskPhase::Held if is_fsync_op(ev.op) => {
                held_by_node
                    .entry(ev.node_id.as_str())
                    .or_default()
                    .push((ev.op, ev.submit_us));
            }
            SimDiskPhase::Complete if is_fsync_op(ev.op) => {
                if let Some(held) = held_by_node.get_mut(ev.node_id.as_str()) {
                    if let Some(pos) = held
                        .iter()
                        .position(|&(op, submit_us)| op == ev.op && submit_us == ev.submit_us)
                    {
                        held.remove(pos);
                    }
                }
            }
            SimDiskPhase::Crash => {
                if held_by_node
                    .get(ev.node_id.as_str())
                    .is_some_and(|v| !v.is_empty())
                {
                    return true;
                }
                held_by_node.remove(ev.node_id.as_str());
            }
            _ => {}
        }
    }
    false
}

fn is_bgrewrite_record(rec: &NodeTraceRecord) -> bool {
    match &rec.payload {
        NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
            purpose: ForkPurpose::Aof,
            ..
        }) => true,
        NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
            temp_file,
            final_file,
            ..
        }) => {
            path_contains_ascii_icase(temp_file.as_deref(), "aof")
                || path_contains_ascii_icase(final_file.as_deref(), "aof")
        }
        _ => false,
    }
}

fn is_bgsave_record(rec: &NodeTraceRecord) -> bool {
    match &rec.payload {
        NodeTracePayload::Lifecycle(
            LifecycleEvent::SnapshotFork {
                purpose: ForkPurpose::Rdb,
                ..
            }
            | LifecycleEvent::RdbSave { .. },
        ) => true,
        NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
            temp_file,
            final_file,
            ..
        }) => {
            path_contains_ascii_icase(temp_file.as_deref(), "rdb")
                || path_contains_ascii_icase(final_file.as_deref(), "rdb")
        }
        _ => false,
    }
}

fn path_contains_ascii_icase(opt: Option<&str>, needle_lower: &str) -> bool {
    opt.is_some_and(|s| s.to_ascii_lowercase().contains(needle_lower))
}

fn read_optional_jsonl<T: for<'de> Deserialize<'de>>(
    candidates: &[PathBuf],
) -> Result<Vec<T>, String> {
    let Some(path) = candidates.iter().find(|p| p.is_file()) else {
        return Ok(Vec::new());
    };
    parse_jsonl_file(path)
}

fn read_all_per_node_jsonl<T: for<'de> Deserialize<'de>>(
    run_dir: &Path,
    filename: &str,
) -> Result<Vec<T>, String> {
    let mut paths: BTreeSet<PathBuf> = BTreeSet::new();
    let flat = run_dir.join(filename);
    if flat.is_file() {
        paths.insert(flat);
    }
    let traces_dir = run_dir.join("traces");
    if traces_dir.is_dir() {
        let rd = fs::read_dir(&traces_dir)
            .map_err(|e| format!("failed to read `{}`: {e}", traces_dir.display()))?;
        for entry in rd {
            let entry =
                entry.map_err(|e| format!("failed reading `{}`: {e}", traces_dir.display()))?;
            let p = entry.path();
            if p.is_dir() {
                let candidate = p.join(filename);
                if candidate.is_file() {
                    paths.insert(candidate);
                }
            }
        }
    }

    let mut out = Vec::new();
    for path in paths {
        out.extend(parse_jsonl_file::<T>(&path)?);
    }
    Ok(out)
}

fn parse_jsonl_file<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>, String> {
    let file = File::open(path).map_err(|e| format!("failed to open `{}`: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut line_no = 0usize;
    let mut out = Vec::new();

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed reading `{}`: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: T = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSONL in `{}` line {line_no}: {e}", path.display()))?;
        out.push(rec);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dst_schema::CrashPolicy;

    fn simdisk_ev(
        seq: u64,
        phase: SimDiskPhase,
        op: SimDiskOp,
        submit_us: u64,
    ) -> SimDiskEventRecord {
        SimDiskEventRecord {
            seq,
            node_id: "n1".to_owned(),
            t_us: submit_us,
            submit_us,
            phase,
            op,
            inode: None,
            dir_inode: None,
            path: Some("appendonlydir/appendonly.aof.1.incr.aof".to_owned()),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: None,
            durable_size: None,
            errno: 0,
            crash_id: (phase == SimDiskPhase::Crash).then_some(1),
            crash_policy: (phase == SimDiskPhase::Crash).then_some(CrashPolicy::Drop),
            durable_files: None,
        }
    }

    #[test]
    fn evaluates_all_builtin_sometimes_predicates() {
        let input = RunSometimesInput {
            director_trace: vec![
                DirectorTraceRecord {
                    seq: 1,
                    t_us: 3_000_000,
                    event: DirectorEventKind::AtomFired,
                    atom_id: Some(1),
                    action_kind: Some("disk_stall".to_owned()),
                    resolved_target: Some("n1".to_owned()),
                    detail: None,
                },
                DirectorTraceRecord {
                    seq: 2,
                    t_us: 3_500_000,
                    event: DirectorEventKind::AtomFired,
                    atom_id: Some(2),
                    action_kind: Some("process_pause".to_owned()),
                    resolved_target: Some("n1".to_owned()),
                    detail: None,
                },
                DirectorTraceRecord {
                    seq: 3,
                    t_us: 3_800_000,
                    event: DirectorEventKind::AtomFired,
                    atom_id: Some(3),
                    action_kind: Some("clock_jump".to_owned()),
                    resolved_target: Some("n1".to_owned()),
                    detail: None,
                },
            ],
            simdisk_events: vec![
                simdisk_ev(1, SimDiskPhase::Held, SimDiskOp::Fdatasync, 3_100_000),
                simdisk_ev(2, SimDiskPhase::Crash, SimDiskOp::Crash, 3_200_000),
            ],
            node_traces: vec![
                NodeTraceRecord {
                    node_id: "n1".to_owned(),
                    boot_id: 1,
                    seq: 1,
                    t_us: 2_800_000,
                    wall_ms: 946_684_802_800,
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                        purpose: ForkPurpose::Aof,
                        child_pid: 1002,
                        cut_seq: 10,
                        repl_offset: 0,
                        temp_file: Some("temp-rewriteaof-1002.aof".to_owned()),
                        final_file: None,
                    }),
                },
                NodeTraceRecord {
                    node_id: "n1".to_owned(),
                    boot_id: 1,
                    seq: 2,
                    t_us: 2_900_000,
                    wall_ms: 946_684_802_900,
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                        purpose: ForkPurpose::Rdb,
                        child_pid: 1003,
                        cut_seq: 12,
                        repl_offset: 0,
                        temp_file: Some("temp-1003.rdb".to_owned()),
                        final_file: Some("dump.rdb".to_owned()),
                    }),
                },
            ],
            simfaults_traces: Vec::new(),
            snapshots_verified: 2,
            reachability: BTreeMap::new(),
        };

        let hits = evaluate_run_observations(&input);
        for expected in [
            "crash_executed",
            "disk_fault_injected",
            "snapshot_verified",
            "crash_while_fsync_held",
            "bgrewrite_executed",
            "bgsave_executed",
            "pause_executed",
            "clock_fault_executed",
        ] {
            assert!(hits.contains(expected), "missing expected hit `{expected}`");
        }
    }

    #[test]
    fn crash_after_held_fsync_completed_does_not_count_as_held_crash() {
        let input = RunSometimesInput {
            simdisk_events: vec![
                simdisk_ev(1, SimDiskPhase::Held, SimDiskOp::Fsync, 3_100_000),
                simdisk_ev(2, SimDiskPhase::Complete, SimDiskOp::Fsync, 3_100_000),
                simdisk_ev(3, SimDiskPhase::Crash, SimDiskOp::Crash, 3_200_000),
            ],
            ..RunSometimesInput::default()
        };
        let hits = evaluate_run_observations(&input);
        assert!(hits.contains("crash_executed"));
        assert!(!hits.contains("crash_while_fsync_held"));
    }

    #[test]
    fn batch_aggregation_enforces_at_50_runs_and_exact_integer_math() {
        let assertions = vec![
            SometimesAssertion {
                id: "crash_executed".to_owned(),
                min_hits_per_100_seeds: 20,
            },
            SometimesAssertion {
                id: "snapshot_verified".to_owned(),
                min_hits_per_100_seeds: 80,
            },
        ];

        // 49 runs with 0 hits: below threshold of 50, so not enforced (all_passed = true).
        let under_50 = vec![BTreeSet::new(); 49];
        let rep_small = evaluate_batch(&assertions, &under_50);
        assert!(!rep_small.enforced);
        assert!(rep_small.all_passed);
        assert!(!rep_small.checks[0].meets_threshold);

        // 50 runs: need >= 10 crash_executed (10*100 >= 20*50) and >= 40 snapshot_verified.
        let mut runs_pass: Vec<BTreeSet<String>> = Vec::with_capacity(50);
        for i in 0..50 {
            let mut set = BTreeSet::new();
            if i < 10 {
                set.insert("crash_executed".to_owned());
            }
            if i < 40 {
                set.insert("snapshot_verified".to_owned());
            }
            runs_pass.push(set);
        }
        let rep_pass = evaluate_batch(&assertions, &runs_pass);
        assert!(rep_pass.enforced);
        assert!(rep_pass.all_passed);
        assert!(rep_pass.checks.iter().all(|c| c.passed));

        // Drop 1 crash hit (9/50 = 18% < 20%): MUST fail when enforced.
        runs_pass[0].remove("crash_executed");
        let rep_fail = evaluate_batch(&assertions, &runs_pass);
        assert!(rep_fail.enforced);
        assert!(!rep_fail.all_passed);
        assert!(!rep_fail.checks[0].passed);
        assert!(rep_fail.checks[1].passed);
    }
}
