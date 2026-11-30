// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Strict JSON/JSONL run-directory loader and structural `HistoryIntegrity` checks.

use dst_schema::{
    validate_pair, ClientHistoryRecord, ClientOutcome, DirectorTraceRecord, FaultSchedule,
    LifecycleEvent, NodeSampleRecord, NodeTracePayload, NodeTraceRecord, SideEffectRecord,
    SimDiskEventRecord, SimDiskPhase, SimFaultsTraceRecord, SupervisorEventRecord, WorkloadSpec,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// Infrastructure, invocation, or unrecoverable input error from `dst-oracle`.
#[derive(Debug)]
pub enum OracleError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    RunDirNotFound(PathBuf),
    MissingRequiredFile(PathBuf),
    InvalidJsonFile {
        path: PathBuf,
        message: String,
    },
    MissingValkeyBinary {
        name: String,
        searched: PathBuf,
    },
    MissingPreloadShim {
        path: PathBuf,
    },
    UnknownPlugin(String),
    CliUsage(String),
}

impl fmt::Display for OracleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "I/O error on {}: {source}", path.display()),
            Self::RunDirNotFound(path) => {
                write!(f, "run directory not found: {}", path.display())
            }
            Self::MissingRequiredFile(path) => {
                write!(f, "missing required run file: {}", path.display())
            }
            Self::InvalidJsonFile { path, message } => {
                write!(f, "invalid JSON in {}: {message}", path.display())
            }
            Self::MissingValkeyBinary { name, searched } => write!(
                f,
                "missing or non-executable Valkey binary `{name}` in {}",
                searched.display()
            ),
            Self::MissingPreloadShim { path } => {
                write!(f, "missing preload shim library: {}", path.display())
            }
            Self::UnknownPlugin(id) => write!(f, "unknown oracle plugin `{id}`"),
            Self::CliUsage(msg) => write!(f, "CLI usage error: {msg}"),
        }
    }
}

impl std::error::Error for OracleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Structural integrity issue recorded while loading or validating run-directory logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryIssue {
    pub file: String,
    pub line: Option<usize>,
    pub node_id: Option<String>,
    pub op_id: Option<u64>,
    pub message: String,
}

/// Materialised `simdisk` snapshot directory discovered under `<run_dir>/snapshots/<node_id>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSnapshot {
    pub node_id: String,
    pub snap_id: String,
    pub crash_id: Option<u32>,
    pub dir: PathBuf,
}

/// Complete, strictly parsed representation of a DST simulation run directory.
#[derive(Debug, Clone)]
pub struct LoadedRun {
    pub run_dir: PathBuf,
    pub workload: WorkloadSpec,
    pub schedule: FaultSchedule,
    pub client_ops: Vec<ClientHistoryRecord>,
    pub node_traces: BTreeMap<String, Vec<NodeTraceRecord>>,
    pub simdisk_events: Vec<SimDiskEventRecord>,
    pub side_effects: Vec<SideEffectRecord>,
    pub node_samples: BTreeMap<String, Vec<NodeSampleRecord>>,
    pub supervisor_events: BTreeMap<String, Vec<SupervisorEventRecord>>,
    pub simfaults_traces: BTreeMap<String, Vec<SimFaultsTraceRecord>>,
    pub director_trace: Vec<DirectorTraceRecord>,
    pub snapshots: BTreeMap<(String, String), DiscoveredSnapshot>,
    pub server_stderr_paths: BTreeMap<String, Vec<PathBuf>>,
    pub history_issues: Vec<HistoryIssue>,
}

/// Loads all JSON/JSONL artifacts and snapshots from `run_dir`, running structural
/// `HistoryIntegrity` checks and collecting issues into [`LoadedRun::history_issues`].
pub fn load_run_dir(run_dir: &Path) -> Result<LoadedRun, OracleError> {
    if !run_dir.is_dir() {
        return Err(OracleError::RunDirNotFound(run_dir.to_path_buf()));
    }

    let workload: WorkloadSpec = read_required_json(&run_dir.join("workload.json"))?;
    let schedule: FaultSchedule = read_required_json(&run_dir.join("fault_schedule.json"))?;

    let mut history_issues = Vec::new();
    if let Err(err) = validate_pair(&workload, &schedule) {
        history_issues.push(HistoryIssue {
            file: "workload.json / fault_schedule.json".to_owned(),
            line: None,
            node_id: None,
            op_id: None,
            message: format!("schema validation failed: {err}"),
        });
    }

    let topology_nodes: BTreeSet<String> = schedule
        .topology
        .nodes
        .iter()
        .map(|n| n.node_id.clone())
        .collect();

    // 1. client_history.jsonl (required; missing file recorded as HistoryIssue).
    let mut client_ops = Vec::new();
    if let Some(client_path) = first_existing_file(&[
        run_dir.join("client_history.jsonl"),
        run_dir.join("client").join("client_history.jsonl"),
    ]) {
        let rel = display_rel(run_dir, &client_path);
        let mut parsed = Vec::new();
        parse_jsonl_file::<ClientHistoryRecord, _>(
            &client_path,
            &rel,
            &mut history_issues,
            |line, rec, _| parsed.push((line, rec)),
        )?;
        validate_client_history(&rel, &parsed, &mut history_issues);
        client_ops.extend(parsed.into_iter().map(|(_, rec)| rec));
    } else {
        history_issues.push(HistoryIssue {
            file: "client_history.jsonl".to_owned(),
            line: None,
            node_id: None,
            op_id: None,
            message: "missing required client_history.jsonl".to_owned(),
        });
    }

    // 2. node_trace.jsonl (multi-node per-node layouts + flat layout).
    let mut node_traces: BTreeMap<String, Vec<NodeTraceRecord>> = BTreeMap::new();
    let mut located_node_traces: Vec<(String, usize, NodeTraceRecord)> = Vec::new();
    for path in discover_node_trace_files(run_dir, &topology_nodes)? {
        let rel = display_rel(run_dir, &path);
        parse_jsonl_file::<NodeTraceRecord, _>(
            &path,
            &rel,
            &mut history_issues,
            |line, rec, _| located_node_traces.push((rel.clone(), line, rec)),
        )?;
    }
    validate_node_traces(&located_node_traces, &mut history_issues);
    for (_, _, rec) in located_node_traces {
        node_traces
            .entry(rec.node_id.clone())
            .or_default()
            .push(rec);
    }

    // 3. simdisk_history.jsonl (optional if absent, checked strictly if present).
    let mut simdisk_events = Vec::new();
    let mut located_simdisk: Vec<(String, usize, SimDiskEventRecord)> = Vec::new();
    if let Some(simdisk_path) = first_existing_file(&[
        run_dir.join("simdisk_history.jsonl"),
        run_dir.join("simdisk").join("simdisk_history.jsonl"),
    ]) {
        let rel = display_rel(run_dir, &simdisk_path);
        parse_jsonl_file::<SimDiskEventRecord, _>(
            &simdisk_path,
            &rel,
            &mut history_issues,
            |line, rec, _| located_simdisk.push((rel.clone(), line, rec)),
        )?;
        validate_simdisk_history(&located_simdisk, &mut history_issues);
        simdisk_events.extend(located_simdisk.iter().map(|(_, _, rec)| rec.clone()));
    }

    // 4. side_effects.jsonl (optional).
    let mut side_effects = Vec::new();
    if let Some(se_path) = first_existing_file(&[
        run_dir.join("side_effects.jsonl"),
        run_dir.join("client").join("side_effects.jsonl"),
    ]) {
        let rel = display_rel(run_dir, &se_path);
        let mut prev_seq: Option<u64> = None;
        parse_jsonl_file::<SideEffectRecord, _>(
            &se_path,
            &rel,
            &mut history_issues,
            |line, rec, issues| {
                if let Some(prev) = prev_seq {
                    if rec.seq <= prev {
                        issues.push(HistoryIssue {
                            file: rel.clone(),
                            line: Some(line),
                            node_id: Some(rec.node_id.clone()),
                            op_id: None,
                            message: format!(
                                "non-monotonic side_effects seq: got {}, previous high-water {prev}",
                                rec.seq
                            ),
                        });
                    }
                }
                prev_seq = Some(prev_seq.map_or(rec.seq, |p| p.max(rec.seq)));
                side_effects.push(rec);
            },
        )?;
    }

    // 5. node_samples.jsonl (optional).
    let mut node_samples: BTreeMap<String, Vec<NodeSampleRecord>> = BTreeMap::new();
    if let Some(ns_path) = first_existing_file(&[
        run_dir.join("node_samples.jsonl"),
        run_dir.join("client").join("node_samples.jsonl"),
    ]) {
        let rel = display_rel(run_dir, &ns_path);
        let mut prev_seq: Option<u64> = None;
        parse_jsonl_file::<NodeSampleRecord, _>(
            &ns_path,
            &rel,
            &mut history_issues,
            |line, rec, issues| {
                if let Some(prev) = prev_seq {
                    if rec.seq <= prev {
                        issues.push(HistoryIssue {
                            file: rel.clone(),
                            line: Some(line),
                            node_id: Some(rec.node_id.clone()),
                            op_id: None,
                            message: format!(
                                "non-monotonic node_samples seq: got {}, previous high-water {prev}",
                                rec.seq
                            ),
                        });
                    }
                }
                prev_seq = Some(prev_seq.map_or(rec.seq, |p| p.max(rec.seq)));
                node_samples
                    .entry(rec.node_id.clone())
                    .or_default()
                    .push(rec);
            },
        )?;
    }

    // 6. director_trace.jsonl (optional).
    let mut director_trace = Vec::new();
    if let Some(dt_path) = first_existing_file(&[
        run_dir.join("director_trace.jsonl"),
        run_dir.join("client").join("director_trace.jsonl"),
    ]) {
        let rel = display_rel(run_dir, &dt_path);
        let mut prev_seq: Option<u64> = None;
        parse_jsonl_file::<DirectorTraceRecord, _>(
            &dt_path,
            &rel,
            &mut history_issues,
            |line, rec, issues| {
                if let Some(prev) = prev_seq {
                    if rec.seq <= prev {
                        issues.push(HistoryIssue {
                            file: rel.clone(),
                            line: Some(line),
                            node_id: rec.resolved_target.clone(),
                            op_id: None,
                            message: format!(
                                "non-monotonic director_trace seq: got {}, previous high-water {prev}",
                                rec.seq
                            ),
                        });
                    }
                }
                prev_seq = Some(prev_seq.map_or(rec.seq, |p| p.max(rec.seq)));
                director_trace.push(rec);
            },
        )?;
    }

    // 7. supervisor_events.jsonl (per-node and/or flat).
    let mut supervisor_events: BTreeMap<String, Vec<SupervisorEventRecord>> = BTreeMap::new();
    for path in discover_per_node_or_flat_files(
        run_dir,
        &topology_nodes,
        "supervisor_events.jsonl",
        &["supervisor"],
    )? {
        let rel = display_rel(run_dir, &path);
        parse_jsonl_file::<SupervisorEventRecord, _>(
            &path,
            &rel,
            &mut history_issues,
            |_line, rec, _| {
                supervisor_events
                    .entry(rec.node_id.clone())
                    .or_default()
                    .push(rec);
            },
        )?;
    }

    // 8. simfaults_trace.jsonl (per-node and/or flat).
    let mut simfaults_traces: BTreeMap<String, Vec<SimFaultsTraceRecord>> = BTreeMap::new();
    for path in
        discover_per_node_or_flat_files(run_dir, &topology_nodes, "simfaults_trace.jsonl", &[])?
    {
        let rel = display_rel(run_dir, &path);
        parse_jsonl_file::<SimFaultsTraceRecord, _>(
            &path,
            &rel,
            &mut history_issues,
            |_line, rec, _| {
                simfaults_traces
                    .entry(rec.node_id.clone())
                    .or_default()
                    .push(rec);
            },
        )?;
    }

    // 9. Snapshots under <run_dir>/snapshots/<node_id>/{crash_<k>,final}/.
    let snapshots_root = run_dir.join("snapshots");
    let snapshots = discover_snapshots(&snapshots_root)?;
    if snapshots_root.is_dir() {
        validate_simdisk_snapshots(&located_simdisk, &snapshots, &mut history_issues);
    }

    // 10. Optional server stderr/log files for ASan/assert diagnostics in ProcessCrash.
    let server_stderr_paths = discover_server_stderr_paths(run_dir, &topology_nodes)?;

    Ok(LoadedRun {
        run_dir: run_dir.to_path_buf(),
        workload,
        schedule,
        client_ops,
        node_traces,
        simdisk_events,
        side_effects,
        node_samples,
        supervisor_events,
        simfaults_traces,
        director_trace,
        snapshots,
        server_stderr_paths,
        history_issues,
    })
}

fn read_required_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, OracleError> {
    if !path.is_file() {
        return Err(OracleError::MissingRequiredFile(path.to_path_buf()));
    }
    let text = fs::read_to_string(path).map_err(|source| OracleError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_str(&text).map_err(|err| OracleError::InvalidJsonFile {
        path: path.to_path_buf(),
        message: err.to_string(),
    })
}

fn first_existing_file(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find(|p| p.is_file()).cloned()
}

fn display_rel(run_dir: &Path, path: &Path) -> String {
    path.strip_prefix(run_dir)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

fn parse_jsonl_file<T, F>(
    path: &Path,
    rel_label: &str,
    issues: &mut Vec<HistoryIssue>,
    mut on_record: F,
) -> Result<(), OracleError>
where
    T: for<'de> Deserialize<'de>,
    F: FnMut(usize, T, &mut Vec<HistoryIssue>),
{
    let file = File::open(path).map_err(|source| OracleError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut line_no = 0usize;

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|source| OracleError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            break;
        }
        line_no += 1;

        while buf.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
            buf.pop();
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }

        match serde_json::from_slice::<T>(&buf) {
            Ok(rec) => on_record(line_no, rec, issues),
            Err(err) => issues.push(HistoryIssue {
                file: rel_label.to_owned(),
                line: Some(line_no),
                node_id: None,
                op_id: None,
                message: format!("malformed JSONL record: {err}"),
            }),
        }
    }

    Ok(())
}

fn discover_node_trace_files(
    run_dir: &Path,
    topology_nodes: &BTreeSet<String>,
) -> Result<Vec<PathBuf>, OracleError> {
    discover_per_node_or_flat_files(run_dir, topology_nodes, "node_trace.jsonl", &[])
}

fn discover_per_node_or_flat_files(
    run_dir: &Path,
    topology_nodes: &BTreeSet<String>,
    filename: &str,
    extra_parent_dirs: &[&str],
) -> Result<Vec<PathBuf>, OracleError> {
    let mut found: BTreeSet<PathBuf> = BTreeSet::new();

    for node_id in topology_nodes {
        for candidate in [
            run_dir.join("traces").join(node_id).join(filename),
            run_dir.join(node_id).join(filename),
        ] {
            if candidate.is_file() {
                found.insert(candidate);
            }
        }
        for parent in extra_parent_dirs {
            let candidate = run_dir.join(parent).join(node_id).join(filename);
            if candidate.is_file() {
                found.insert(candidate);
            }
        }
    }

    // Also discover any additional subdirectories under <run_dir>/traces/ deterministically.
    let traces_dir = run_dir.join("traces");
    if traces_dir.is_dir() {
        for child in sorted_dir_entries(&traces_dir)? {
            if child.is_dir() {
                let candidate = child.join(filename);
                if candidate.is_file() {
                    found.insert(candidate);
                }
            }
        }
    }

    let flat = run_dir.join(filename);
    if flat.is_file() {
        found.insert(flat);
    }

    Ok(found.into_iter().collect())
}

fn sorted_dir_entries(dir: &Path) -> Result<Vec<PathBuf>, OracleError> {
    let rd = fs::read_dir(dir).map_err(|source| OracleError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut paths = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|source| OracleError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        paths.push(entry.path());
    }
    paths.sort();
    Ok(paths)
}

fn discover_snapshots(
    snapshots_root: &Path,
) -> Result<BTreeMap<(String, String), DiscoveredSnapshot>, OracleError> {
    let mut snapshots = BTreeMap::new();
    if !snapshots_root.is_dir() {
        return Ok(snapshots);
    }

    for node_dir in sorted_dir_entries(snapshots_root)? {
        if !node_dir.is_dir() {
            continue;
        }
        let Some(node_id) = node_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        for snap_dir in sorted_dir_entries(&node_dir)? {
            if !snap_dir.is_dir() {
                continue;
            }
            let Some(snap_name) = snap_dir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if snap_name == "final" {
                snapshots.insert(
                    (node_id.to_owned(), "final".to_owned()),
                    DiscoveredSnapshot {
                        node_id: node_id.to_owned(),
                        snap_id: "final".to_owned(),
                        crash_id: None,
                        dir: snap_dir,
                    },
                );
            } else if let Some(num_str) = snap_name.strip_prefix("crash_") {
                if let Ok(crash_id) = num_str.parse::<u32>() {
                    if crash_id >= 1 && num_str == crash_id.to_string() {
                        snapshots.insert(
                            (node_id.to_owned(), snap_name.to_owned()),
                            DiscoveredSnapshot {
                                node_id: node_id.to_owned(),
                                snap_id: snap_name.to_owned(),
                                crash_id: Some(crash_id),
                                dir: snap_dir,
                            },
                        );
                    }
                }
            }
        }
    }

    Ok(snapshots)
}

fn is_stderr_or_log_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    name.ends_with(".stderr") || name.ends_with(".log")
}

fn discover_server_stderr_paths(
    run_dir: &Path,
    topology_nodes: &BTreeSet<String>,
) -> Result<BTreeMap<String, Vec<PathBuf>>, OracleError> {
    let mut by_node: BTreeMap<String, BTreeSet<PathBuf>> = BTreeMap::new();

    for node_id in topology_nodes {
        let candidate_dirs = [
            run_dir.join("traces").join(node_id),
            run_dir.join(node_id),
            run_dir.join("logs").join(node_id),
            run_dir.join("shadow.data").join("hosts").join(node_id),
        ];
        for dir in candidate_dirs {
            if !dir.is_dir() {
                continue;
            }
            for entry in sorted_dir_entries(&dir)? {
                if is_stderr_or_log_file(&entry) {
                    by_node.entry(node_id.clone()).or_default().insert(entry);
                }
            }
        }

        for ext in ["stderr", "log"] {
            let flat = run_dir.join(format!("{node_id}.{ext}"));
            if flat.is_file() {
                by_node.entry(node_id.clone()).or_default().insert(flat);
            }
        }
    }

    if topology_nodes.len() == 1 {
        if let Some(only_node) = topology_nodes.iter().next() {
            for name in ["valkey.stderr", "server.stderr", "valkey.log", "server.log"] {
                let flat = run_dir.join(name);
                if flat.is_file() {
                    by_node.entry(only_node.clone()).or_default().insert(flat);
                }
            }
        }
    }

    Ok(by_node
        .into_iter()
        .map(|(node_id, set)| (node_id, set.into_iter().collect()))
        .collect())
}

fn validate_client_history(
    file: &str,
    records: &[(usize, ClientHistoryRecord)],
    issues: &mut Vec<HistoryIssue>,
) {
    let mut seen_attempts: BTreeSet<(u64, u32)> = BTreeSet::new();

    for (line, rec) in records {
        if !seen_attempts.insert((rec.op_id, rec.attempt)) {
            issues.push(HistoryIssue {
                file: file.to_owned(),
                line: Some(*line),
                node_id: Some(rec.target_node.clone()),
                op_id: Some(rec.op_id),
                message: format!(
                    "duplicate client_history (op_id={}, attempt={})",
                    rec.op_id, rec.attempt
                ),
            });
        }

        if rec.outcome == ClientOutcome::Ok {
            if rec.complete_us.is_none() {
                issues.push(HistoryIssue {
                    file: file.to_owned(),
                    line: Some(*line),
                    node_id: Some(rec.target_node.clone()),
                    op_id: Some(rec.op_id),
                    message: "client outcome `ok` missing complete_us".to_owned(),
                });
            }
            if rec.reply.is_none() {
                issues.push(HistoryIssue {
                    file: file.to_owned(),
                    line: Some(*line),
                    node_id: Some(rec.target_node.clone()),
                    op_id: Some(rec.op_id),
                    message: "client outcome `ok` missing reply".to_owned(),
                });
            }
        }

        if rec.outcome == ClientOutcome::Unknown && rec.reply.is_none() && rec.complete_us.is_some()
        {
            issues.push(HistoryIssue {
                file: file.to_owned(),
                line: Some(*line),
                node_id: Some(rec.target_node.clone()),
                op_id: Some(rec.op_id),
                message: "client outcome `unknown` with reply=None must not set complete_us"
                    .to_owned(),
            });
        }

        if let Some(comp_us) = rec.complete_us {
            if comp_us < rec.invoke_us {
                issues.push(HistoryIssue {
                    file: file.to_owned(),
                    line: Some(*line),
                    node_id: Some(rec.target_node.clone()),
                    op_id: Some(rec.op_id),
                    message: format!("complete_us ({comp_us}) < invoke_us ({})", rec.invoke_us),
                });
            }
        }
    }
}

struct BootTraceState {
    first_file: String,
    first_line: usize,
    high_seq: Option<u64>,
    boot_count: u32,
}

fn validate_node_traces(
    records: &[(String, usize, NodeTraceRecord)],
    issues: &mut Vec<HistoryIssue>,
) {
    let mut by_boot: BTreeMap<(String, u32), BootTraceState> = BTreeMap::new();

    for (file, line, rec) in records {
        if rec.boot_id == 0 {
            issues.push(HistoryIssue {
                file: file.clone(),
                line: Some(*line),
                node_id: Some(rec.node_id.clone()),
                op_id: None,
                message: "node_trace boot_id must be >= 1".to_owned(),
            });
        }
        if rec.seq == 0 {
            issues.push(HistoryIssue {
                file: file.clone(),
                line: Some(*line),
                node_id: Some(rec.node_id.clone()),
                op_id: None,
                message: format!("node_trace seq must be >= 1 (boot_id={})", rec.boot_id),
            });
        }

        let state = by_boot
            .entry((rec.node_id.clone(), rec.boot_id))
            .or_insert_with(|| BootTraceState {
                first_file: file.clone(),
                first_line: *line,
                high_seq: None,
                boot_count: 0,
            });

        if let Some(prev) = state.high_seq {
            if rec.seq <= prev {
                issues.push(HistoryIssue {
                    file: file.clone(),
                    line: Some(*line),
                    node_id: Some(rec.node_id.clone()),
                    op_id: None,
                    message: format!(
                        "non-monotonic node_trace seq for boot_id={}: got {}, previous high-water {prev}",
                        rec.boot_id, rec.seq
                    ),
                });
            }
        }
        state.high_seq = Some(state.high_seq.map_or(rec.seq, |p| p.max(rec.seq)));

        if matches!(
            rec.payload,
            NodeTracePayload::Lifecycle(LifecycleEvent::Boot { .. })
        ) {
            state.boot_count += 1;
            if state.boot_count > 1 {
                issues.push(HistoryIssue {
                    file: file.clone(),
                    line: Some(*line),
                    node_id: Some(rec.node_id.clone()),
                    op_id: None,
                    message: format!(
                        "duplicate Boot lifecycle record for node_id={}, boot_id={}",
                        rec.node_id, rec.boot_id
                    ),
                });
            }
        }
    }

    for ((node_id, boot_id), state) in by_boot {
        if state.boot_count == 0 {
            issues.push(HistoryIssue {
                file: state.first_file,
                line: Some(state.first_line),
                node_id: Some(node_id.clone()),
                op_id: None,
                message: format!(
                    "missing Boot lifecycle record for node_id={node_id}, boot_id={boot_id}"
                ),
            });
        }
    }
}

fn validate_simdisk_history(
    records: &[(String, usize, SimDiskEventRecord)],
    issues: &mut Vec<HistoryIssue>,
) {
    let mut high_seq: Option<u64> = None;

    for (file, line, rec) in records {
        if let Some(prev) = high_seq {
            if rec.seq <= prev {
                issues.push(HistoryIssue {
                    file: file.clone(),
                    line: Some(*line),
                    node_id: Some(rec.node_id.clone()),
                    op_id: None,
                    message: format!(
                        "non-monotonic simdisk_history seq: got {}, previous high-water {prev}",
                        rec.seq
                    ),
                });
            }
        }
        high_seq = Some(high_seq.map_or(rec.seq, |p| p.max(rec.seq)));

        if rec.phase == SimDiskPhase::Crash {
            if rec.crash_id.is_none() {
                issues.push(HistoryIssue {
                    file: file.clone(),
                    line: Some(*line),
                    node_id: Some(rec.node_id.clone()),
                    op_id: None,
                    message: "simdisk crash event missing crash_id".to_owned(),
                });
            }
            if rec.durable_files.is_none() {
                issues.push(HistoryIssue {
                    file: file.clone(),
                    line: Some(*line),
                    node_id: Some(rec.node_id.clone()),
                    op_id: None,
                    message: "simdisk crash event missing durable_files".to_owned(),
                });
            }
        }
    }
}

fn validate_simdisk_snapshots(
    records: &[(String, usize, SimDiskEventRecord)],
    snapshots: &BTreeMap<(String, String), DiscoveredSnapshot>,
    issues: &mut Vec<HistoryIssue>,
) {
    for (file, line, rec) in records {
        match rec.phase {
            SimDiskPhase::Crash => {
                if let Some(crash_id) = rec.crash_id {
                    let snap_id = format!("crash_{crash_id}");
                    if !snapshots.contains_key(&(rec.node_id.clone(), snap_id.clone())) {
                        issues.push(HistoryIssue {
                            file: file.clone(),
                            line: Some(*line),
                            node_id: Some(rec.node_id.clone()),
                            op_id: None,
                            message: format!(
                                "missing snapshot directory snapshots/{}/{snap_id} for simdisk crash event",
                                rec.node_id
                            ),
                        });
                    }
                }
            }
            SimDiskPhase::FinalSnapshot => {
                if !snapshots.contains_key(&(rec.node_id.clone(), "final".to_owned())) {
                    issues.push(HistoryIssue {
                        file: file.clone(),
                        line: Some(*line),
                        node_id: Some(rec.node_id.clone()),
                        op_id: None,
                        message: format!(
                            "missing snapshot directory snapshots/{}/final for simdisk final_snapshot event",
                            rec.node_id
                        ),
                    });
                }
            }
            SimDiskPhase::Held | SimDiskPhase::Complete => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dst_schema::{
        AbruptDisconnectSpec, ArgExpr, BootMode, BootstrapSpec, ByteStr, ClientNodeEndpoint,
        ClientTrackingMode, CommandTemplate, CrashPolicy, DirectorEventKind, DisconnectMechanism,
        DurableFileEntry, InitialRole, KeyDataType, KeySlotSpec, KeyspaceSpec, MutateCause,
        MutateRecord, NodeRole, NodeRoleHint, PipelineSpec, PreExecErrorRules, PreloadHashTagMode,
        PreloadSpec, QuiesceEnvelope, RangeU64, RedirectMode, RedirectPolicy, RespProtocolVersion,
        RespValue, ServerNodeSpec, SideEffectKind, SimDiskEndpointSpec, SimDiskOp, TemplateMode,
        TemplateWeight, TopologyMode, TopologySpec, TraceAofState, ValueGenSpec, WorkerPoolSpec,
        WorkerTargetPolicy, SCHEMA_VERSION_V1,
    };
    use tempfile::TempDir;

    fn sample_workload_and_schedule(multi_node: bool) -> (WorkloadSpec, FaultSchedule) {
        let mut w_nodes = vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "11.0.0.1".into(),
            port: 6379,
            tls_port: None,
            role_hint: NodeRoleHint::Primary,
        }];
        let mut s_nodes = vec![ServerNodeSpec {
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
            valkey_config: BTreeMap::new(),
        }];
        if multi_node {
            w_nodes.push(ClientNodeEndpoint {
                node_id: "n2".into(),
                ip: "11.0.0.2".into(),
                port: 6379,
                tls_port: None,
                role_hint: NodeRoleHint::Replica,
            });
            s_nodes.push(ServerNodeSpec {
                node_id: "n2".into(),
                ip: "11.0.0.2".into(),
                port: 6379,
                cluster_bus_port: None,
                bandwidth_mbps: 1000,
                initial_role: InitialRole::Replica,
                initial_primary_node: Some("n1".into()),
                initial_slots: None,
                simdisk_enabled: true,
                auto_restart_ms: Some(100),
                valkey_config: BTreeMap::new(),
            });
        }

        let workload = WorkloadSpec {
            schema_version: SCHEMA_VERSION_V1,
            seed: 42,
            suite: "unit_loader".into(),
            timing: dst_schema::WorkloadTiming {
                start_ms: 1000,
                fault_start_ms: 3000,
                fault_stop_ms: 8000,
                stop_time_ms: 12000,
                drain_lead_ms: 500,
                op_timeout_ms: 2000,
                no_quiesce: false,
            },
            nodes: w_nodes,
            bootstrap: BootstrapSpec {
                ready_timeout_ms: 2000,
                wait_repl_connected: multi_node,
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
                value_bytes: 32,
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
            keyspaces: vec![KeyspaceSpec {
                id: "ks".into(),
                data_type: KeyDataType::String,
                prefix: "k:".into(),
                count: 4,
                hot_key_bias_pct: 0,
                slot_spec: KeySlotSpec::Untagged,
            }],
            value_generators: BTreeMap::from([(
                "val".into(),
                ValueGenSpec::TaggedAscii {
                    min_bytes: 4,
                    max_bytes: 16,
                },
            )]),
            command_templates: vec![CommandTemplate {
                id: "set_k".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: true,
                pipeline_eligible: true,
                argv: vec![
                    ArgExpr::Lit { val: "SET".into() },
                    ArgExpr::Key {
                        keyspace: "ks".into(),
                        bind: None,
                        same_slot_as: None,
                        distinct_from: None,
                    },
                    ArgExpr::Val { gen: "val".into() },
                ],
                watch_keys: vec![],
                sub_commands: vec![],
            }],
            worker_pools: vec![WorkerPoolSpec {
                pool_id: "w".into(),
                count: 1,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                auth: None,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 { min: 100, max: 200 },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 0,
                    max_depth: 0,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: None,
                use_tls: false,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: vec![TemplateWeight {
                    template_id: "set_k".into(),
                    weight: 1,
                }],
            }],
            observer_pools: vec![],
            tls: None,
            tls_fault_pools: vec![],
            explicit_worker_ops: None,
        };

        let schedule = FaultSchedule {
            schema_version: SCHEMA_VERSION_V1,
            seed: 42,
            scenario: "unit_loader".into(),
            topology: TopologySpec {
                mode: if multi_node {
                    TopologyMode::Replication
                } else {
                    TopologyMode::Standalone
                },
                switch_latency_us: 100,
                simdisk: SimDiskEndpointSpec {
                    ip: "11.0.0.10".into(),
                    data_port: 19001,
                    ctrl_port: 19002,
                },
                client_ip: "11.0.0.20".into(),
                nodes: s_nodes,
            },
            quiesce: QuiesceEnvelope {
                fault_start_ms: 3000,
                fault_stop_ms: 8000,
                settle_ms: 1000,
                quiesce_lead_ms: 500,
                liveness_bound_ms: 1000,
                liveness_sustain_ms: 500,
                stop_time_ms: 12000,
                no_quiesce: false,
            },
            expected_violations: vec![],
            sometimes_assertions: vec![],
            atoms: vec![],
        };

        (workload, schedule)
    }

    fn write_json<T: Serialize>(path: &Path, value: &T) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap();
    }

    fn write_jsonl<T: Serialize>(path: &Path, records: &[T]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut out = String::new();
        for rec in records {
            out.push_str(&serde_json::to_string(rec).unwrap());
            out.push('\n');
        }
        fs::write(path, out).unwrap();
    }

    fn sample_ok_op(op_id: u64, attempt: u32) -> ClientHistoryRecord {
        ClientHistoryRecord {
            op_id,
            attempt,
            worker_id: 0,
            pipe_id: None,
            target_node: "n1".into(),
            conn_id: "c1".into(),
            wire_seq: Some(op_id),
            slot: None,
            db: 0,
            cmd: ByteStr::from("SET"),
            args: vec![ByteStr::from("k:0"), ByteStr::from("v")],
            sub_ops: None,
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(RespValue::Status {
                val: ByteStr::from("OK"),
            }),
            invoke_us: 1_000_000 + op_id * 1000,
            complete_us: Some(1_000_500 + op_id * 1000),
            disconnect_us: None,
        }
    }

    fn sample_boot(node_id: &str, boot_id: u32, seq: u64) -> NodeTraceRecord {
        NodeTraceRecord {
            node_id: node_id.into(),
            boot_id,
            seq,
            t_us: 100_000,
            wall_ms: 946_684_800_100,
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                schema_version: Some(SCHEMA_VERSION_V1),
                mode: BootMode::Empty,
                run_id: "run1".into(),
                role: if node_id == "n1" {
                    NodeRole::Primary
                } else {
                    NodeRole::Replica
                },
                aof_state: TraceAofState::On,
                replid: "r1".into(),
                repl_offset: 0,
                replid2: "0000000000000000000000000000000000000000".into(),
                second_replid_offset: -1,
                aof_base_file: None,
                aof_incr_files: vec![],
            }),
        }
    }

    fn sample_mutate(node_id: &str, boot_id: u32, seq: u64) -> NodeTraceRecord {
        NodeTraceRecord {
            node_id: node_id.into(),
            boot_id,
            seq,
            t_us: 1_001_100,
            wall_ms: 946_684_801_001,
            payload: NodeTracePayload::Mutate(MutateRecord {
                conn_id: Some("c1".into()),
                wire_seq: Some(1),
                tx_index: 0,
                cause: MutateCause::Client,
                db: 0,
                slot: -1,
                argv: vec![
                    ByteStr::from("SET"),
                    ByteStr::from("k:0"),
                    ByteStr::from("v"),
                ],
                aof: None,
                repl: None,
                migration_job: None,
            }),
        }
    }

    fn sample_simdisk_crash(
        seq: u64,
        node_id: &str,
        crash_id: Option<u32>,
        files: Option<Vec<DurableFileEntry>>,
    ) -> SimDiskEventRecord {
        SimDiskEventRecord {
            seq,
            node_id: node_id.into(),
            t_us: 2_000_000,
            submit_us: 2_000_000,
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
            crash_id,
            crash_policy: Some(CrashPolicy::Drop),
            durable_files: files,
        }
    }

    #[test]
    fn loads_valid_multi_node_run_dir() {
        let dir = TempDir::new().unwrap();
        let (wl, sched) = sample_workload_and_schedule(true);
        write_json(&dir.path().join("workload.json"), &wl);
        write_json(&dir.path().join("fault_schedule.json"), &sched);
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[sample_ok_op(1, 1)],
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[sample_boot("n1", 1, 1), sample_mutate("n1", 1, 2)],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[sample_boot("n2", 1, 1)],
        );
        write_jsonl(
            &dir.path().join("simdisk_history.jsonl"),
            &[
                sample_simdisk_crash(1, "n1", Some(1), Some(vec![])),
                SimDiskEventRecord {
                    seq: 2,
                    node_id: "n1".into(),
                    t_us: 12_000_000,
                    submit_us: 12_000_000,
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
                    durable_files: Some(vec![]),
                },
            ],
        );
        fs::create_dir_all(dir.path().join("snapshots/n1/crash_1")).unwrap();
        fs::create_dir_all(dir.path().join("snapshots/n1/final")).unwrap();
        fs::write(dir.path().join("traces/n1/valkey.stderr"), b"ok\n").unwrap();

        let loaded = load_run_dir(dir.path()).unwrap();
        assert!(
            loaded.history_issues.is_empty(),
            "{:?}",
            loaded.history_issues
        );
        assert_eq!(loaded.client_ops.len(), 1);
        assert_eq!(loaded.node_traces["n1"].len(), 2);
        assert_eq!(loaded.node_traces["n2"].len(), 1);
        assert_eq!(loaded.simdisk_events.len(), 2);
        assert_eq!(loaded.snapshots.len(), 2);
        assert_eq!(
            loaded.snapshots[&("n1".into(), "crash_1".into())].crash_id,
            Some(1)
        );
        assert_eq!(
            loaded.snapshots[&("n1".into(), "final".into())].crash_id,
            None
        );
        assert_eq!(loaded.server_stderr_paths["n1"].len(), 1);
    }

    #[test]
    fn loads_valid_flat_single_node_run_dir() {
        let dir = TempDir::new().unwrap();
        let (wl, sched) = sample_workload_and_schedule(false);
        write_json(&dir.path().join("workload.json"), &wl);
        write_json(&dir.path().join("fault_schedule.json"), &sched);
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[sample_ok_op(1, 1)],
        );
        write_jsonl(
            &dir.path().join("node_trace.jsonl"),
            &[sample_boot("n1", 1, 1), sample_mutate("n1", 1, 2)],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[SideEffectRecord {
                seq: 1,
                recv_us: 1_001_200,
                observer_id: "mon0".into(),
                node_id: "n1".into(),
                conn_id: "obs0".into(),
                kind: SideEffectKind::Monitor {
                    server_ts_raw: "946684801.001200".into(),
                    db: 0,
                    client_addr: "11.0.0.20:50000".into(),
                    argv: vec![
                        ByteStr::from("SET"),
                        ByteStr::from("k:0"),
                        ByteStr::from("v"),
                    ],
                },
            }],
        );
        write_jsonl(
            &dir.path().join("director_trace.jsonl"),
            &[DirectorTraceRecord {
                seq: 1,
                t_us: 1_000_000,
                event: DirectorEventKind::QuiesceComplete,
                atom_id: None,
                action_kind: None,
                resolved_target: None,
                detail: None,
            }],
        );

        let loaded = load_run_dir(dir.path()).unwrap();
        assert!(
            loaded.history_issues.is_empty(),
            "{:?}",
            loaded.history_issues
        );
        assert_eq!(loaded.node_traces["n1"].len(), 2);
        assert_eq!(loaded.side_effects.len(), 1);
        assert_eq!(loaded.director_trace.len(), 1);
    }

    #[test]
    fn malformed_jsonl_line_records_exact_line_and_continues() {
        let dir = TempDir::new().unwrap();
        let (wl, sched) = sample_workload_and_schedule(false);
        write_json(&dir.path().join("workload.json"), &wl);
        write_json(&dir.path().join("fault_schedule.json"), &sched);
        let op1 = serde_json::to_string(&sample_ok_op(1, 1)).unwrap();
        let op2 = serde_json::to_string(&sample_ok_op(2, 1)).unwrap();
        fs::write(
            dir.path().join("client_history.jsonl"),
            format!("{op1}\n{{\"bad\": true}}\n{op2}\n"),
        )
        .unwrap();

        let loaded = load_run_dir(dir.path()).unwrap();
        assert_eq!(loaded.client_ops.len(), 2);
        assert_eq!(loaded.history_issues.len(), 1);
        assert_eq!(loaded.history_issues[0].file, "client_history.jsonl");
        assert_eq!(loaded.history_issues[0].line, Some(2));
    }

    #[test]
    fn flags_client_history_integrity_violations() {
        let dir = TempDir::new().unwrap();
        let (wl, sched) = sample_workload_and_schedule(false);
        write_json(&dir.path().join("workload.json"), &wl);
        write_json(&dir.path().join("fault_schedule.json"), &sched);

        let dup_a = sample_ok_op(1, 1);
        let dup_b = sample_ok_op(1, 1);
        let mut unknown_bad = sample_ok_op(2, 1);
        unknown_bad.outcome = ClientOutcome::Unknown;
        unknown_bad.reply = None;
        unknown_bad.complete_us = Some(1_005_000);

        // Unknown WITH a reply (e.g. EVAL runtime error) is valid under Finding #12.
        let mut unknown_ok_with_reply = sample_ok_op(3, 1);
        unknown_ok_with_reply.outcome = ClientOutcome::Unknown;
        unknown_ok_with_reply.reply = Some(RespValue::Error {
            code: "ERR".into(),
            val: ByteStr::from("ERR script failed"),
        });

        let mut ok_missing_fields = sample_ok_op(4, 1);
        ok_missing_fields.complete_us = None;
        ok_missing_fields.reply = None;

        let mut inverted_ts = sample_ok_op(5, 1);
        inverted_ts.complete_us = Some(inverted_ts.invoke_us - 1);

        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                dup_a,
                dup_b,
                unknown_bad,
                unknown_ok_with_reply,
                ok_missing_fields,
                inverted_ts,
            ],
        );

        let loaded = load_run_dir(dir.path()).unwrap();
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.op_id == Some(1) && i.message.contains("duplicate")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.op_id == Some(2) && i.message.contains("unknown")));
        assert!(!loaded.history_issues.iter().any(|i| i.op_id == Some(3)));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.op_id == Some(4) && i.message.contains("complete_us")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.op_id == Some(4) && i.message.contains("reply")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.op_id == Some(5) && i.message.contains("invoke_us")));
    }

    #[test]
    fn flags_non_monotonic_seq_missing_boot_and_missing_snapshot() {
        let dir = TempDir::new().unwrap();
        let (wl, sched) = sample_workload_and_schedule(false);
        write_json(&dir.path().join("workload.json"), &wl);
        write_json(&dir.path().join("fault_schedule.json"), &sched);
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[sample_ok_op(1, 1)],
        );

        // Boot 1 has non-monotonic seq (2 then 2) and duplicate Boot; Boot 2 lacks Boot record.
        write_jsonl(
            &dir.path().join("node_trace.jsonl"),
            &[
                sample_boot("n1", 1, 1),
                sample_mutate("n1", 1, 2),
                sample_mutate("n1", 1, 2),
                sample_boot("n1", 1, 3),
                sample_mutate("n1", 2, 1),
            ],
        );

        // Simdisk has non-monotonic seq, crash without fields, and crash_2 missing snapshot dir.
        write_jsonl(
            &dir.path().join("simdisk_history.jsonl"),
            &[
                sample_simdisk_crash(2, "n1", None, None),
                sample_simdisk_crash(1, "n1", Some(2), Some(vec![])),
            ],
        );
        fs::create_dir_all(dir.path().join("snapshots/n1/crash_1")).unwrap();

        // Non-monotonic side_effects & director_trace seq.
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                SideEffectRecord {
                    seq: 5,
                    recv_us: 10,
                    observer_id: "m".into(),
                    node_id: "n1".into(),
                    conn_id: "c".into(),
                    kind: SideEffectKind::TrackingInvalidation {
                        mode: dst_schema::TrackingInvalidationMode::Standard,
                        flush: true,
                        keys: None,
                    },
                },
                SideEffectRecord {
                    seq: 4,
                    recv_us: 20,
                    observer_id: "m".into(),
                    node_id: "n1".into(),
                    conn_id: "c".into(),
                    kind: SideEffectKind::TrackingInvalidation {
                        mode: dst_schema::TrackingInvalidationMode::Standard,
                        flush: true,
                        keys: None,
                    },
                },
            ],
        );
        write_jsonl(
            &dir.path().join("director_trace.jsonl"),
            &[
                DirectorTraceRecord {
                    seq: 2,
                    t_us: 10,
                    event: DirectorEventKind::QuiesceStart,
                    atom_id: None,
                    action_kind: None,
                    resolved_target: None,
                    detail: None,
                },
                DirectorTraceRecord {
                    seq: 2,
                    t_us: 20,
                    event: DirectorEventKind::QuiesceComplete,
                    atom_id: None,
                    action_kind: None,
                    resolved_target: None,
                    detail: None,
                },
            ],
        );

        let loaded = load_run_dir(dir.path()).unwrap();
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.message.contains("non-monotonic node_trace")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.message.contains("duplicate Boot")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.message.contains("missing Boot")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.message.contains("non-monotonic simdisk_history")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.message.contains("missing crash_id")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.message.contains("missing durable_files")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.message.contains("snapshots/n1/crash_2")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.message.contains("non-monotonic side_effects")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.message.contains("non-monotonic director_trace")));
    }

    #[test]
    fn error_variants_for_missing_or_invalid_required_files() {
        let missing = PathBuf::from("/nonexistent-dst-oracle-run-dir");
        assert!(matches!(
            load_run_dir(&missing),
            Err(OracleError::RunDirNotFound(_))
        ));

        let dir = TempDir::new().unwrap();
        assert!(matches!(
            load_run_dir(dir.path()),
            Err(OracleError::MissingRequiredFile(_))
        ));

        fs::write(dir.path().join("workload.json"), "{not valid json").unwrap();
        assert!(matches!(
            load_run_dir(dir.path()),
            Err(OracleError::InvalidJsonFile { .. })
        ));
    }

    #[test]
    fn loads_optional_per_node_and_flat_auxiliary_logs_and_flags_schema_mismatch() {
        let dir = TempDir::new().unwrap();
        let (wl, mut sched) = sample_workload_and_schedule(false);
        // Trigger a schema pair mismatch (quiesce.stop_time_ms != workload.timing.stop_time_ms).
        sched.quiesce.stop_time_ms = 13000;
        write_json(&dir.path().join("workload.json"), &wl);
        write_json(&dir.path().join("fault_schedule.json"), &sched);

        // Missing client_history.jsonl records a HistoryIssue rather than panicking.
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[NodeSampleRecord {
                seq: 1,
                node_id: "n1".into(),
                invoke_us: 1_000_000,
                t_us: 1_000_500,
                reachable: true,
                error: None,
                fields: BTreeMap::from([("role".into(), "master".into())]),
            }],
        );
        write_jsonl(
            &dir.path().join("traces/n1/supervisor_events.jsonl"),
            &[SupervisorEventRecord {
                t_us: 100,
                node_id: "n1".into(),
                boot_id: 1,
                event: dst_schema::SupervisorEventKind::BootSpawn,
                pid: 1234,
                expected: true,
                exit_code: None,
                signal: None,
                crash_id: None,
            }],
        );
        write_jsonl(
            &dir.path().join("simfaults_trace.jsonl"),
            &[SimFaultsTraceRecord {
                t_us: 500,
                node_id: "n1".into(),
                event: dst_schema::SimFaultsEventKind::ClockStep,
                clock: Some(dst_schema::ClockTarget::Realtime),
                wall_ms: None,
                delta_us: Some(5000),
                ppm: None,
                start_ms: None,
                end_ms: None,
                freeze_monotonic: None,
                duration_us: None,
                src: None,
                dst: None,
                port: None,
                mode: None,
                direction: None,
                fd: None,
                open_accepted_tcp_fds: None,
                open_connect_tcp_fds: None,
                epoll_registered_fds: None,
                total_accepts: None,
                total_closes: None,
                close_while_in_epoll_count: None,
            }],
        );

        let loaded = load_run_dir(dir.path()).unwrap();
        assert_eq!(loaded.node_samples["n1"].len(), 1);
        assert_eq!(loaded.supervisor_events["n1"].len(), 1);
        assert_eq!(loaded.simfaults_traces["n1"].len(), 1);
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.message.contains("schema validation failed")));
        assert!(loaded
            .history_issues
            .iter()
            .any(|i| i.message.contains("missing required client_history.jsonl")));
    }
}
