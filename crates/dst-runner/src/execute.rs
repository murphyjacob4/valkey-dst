// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Shadow simulation execution, process-group timeout management, portable
//! `run_meta.json` / `oracle_report.json` emission, recursive directory copying,
//! and [`ShadowEvaluator`] for `dst-minimise`.

use crate::determinism::{hash_run_tree, RunTreeDigest};
use crate::paths::{RunnerPaths, ValidatedShadowBins};
use crate::shadow_yaml::{
    collect_admin_seeded_subdirs, configured_aclfile, render_shadow_yaml,
    render_valkey_conf_for_topology, resolve_tls_paths_for_staging, ShadowRunSpec,
    DEFAULT_INITIAL_ACLFILE_CONTENT,
};
use crate::sometimes::{evaluate_run_observations, RunSometimesInput, StoredOracleReport};
use dst_minimise::{CandidateEvaluator, EvalOutcome};
use dst_oracle::{check_run_dir, CheckReport, OracleConfig, PluginRegistry};
use dst_schema::{
    validate_pair, ClientHistoryRecord, DirectorEventKind, FaultSchedule, SimDiskPhase,
    WorkloadSpec, SCHEMA_VERSION_V1,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Default wall-clock timeout per Shadow simulation run (240 seconds).
pub const DEFAULT_TIMEOUT_SECS: u64 = 240;

const TIMEOUT_POLL_INTERVAL: Duration = Duration::from_millis(50);
const TIMEOUT_TERM_GRACE: Duration = Duration::from_secs(2);
const ERRNO_EIO: i32 = 5;
const ERRNO_ENOSPC: i32 = 28;

/// Portable per-run metadata written to `<run_dir>/run_meta.json` using strictly relative paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunMeta {
    pub schema_version: u32,
    pub workload_file: String,
    pub fault_schedule_file: String,
    pub shadow_yaml_file: String,
    pub oracle_report_file: String,
    pub seed: u64,
    pub suite: String,
    pub scenario: String,
    #[serde(default)]
    pub plugins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planted_bug: Option<String>,
    pub shadow_exit_code: Option<i32>,
    pub timed_out: bool,
    pub wall_ms: u64,
}

/// Inputs for executing a single Shadow simulation + offline `dst-oracle` check.
#[derive(Debug, Clone)]
pub struct RunRequest {
    pub workload: WorkloadSpec,
    pub schedule: FaultSchedule,
    pub plugins: Vec<String>,
    pub planted_bug: Option<String>,
    pub timeout: Duration,
    pub out_dir: Option<PathBuf>,
    pub only_persist_on_failure: bool,
    pub compute_digest: bool,
}

/// Completed Shadow + `dst-oracle` execution outcome and extracted telemetry.
#[derive(Debug, Clone)]
pub struct RunOutput {
    pub meta: RunMeta,
    pub report: CheckReport,
    pub sometimes_hits: BTreeSet<String>,
    pub had_injected_disk_errno: bool,
    pub latest_fired_atom_ms: Option<u64>,
    pub client_ops: Vec<ClientHistoryRecord>,
    pub tree_digest: Option<RunTreeDigest>,
    pub persisted_dir: Option<PathBuf>,
}

/// Previously recorded run inputs loaded from an existing `<run_dir>`.
#[derive(Debug, Clone)]
pub struct LoadedRunInputs {
    pub workload: WorkloadSpec,
    pub schedule: FaultSchedule,
    pub meta: Option<RunMeta>,
    pub prior_report: Option<StoredOracleReport>,
}

/// Outcome of running a child process in its own process group with a wall-clock timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessWaitResult {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub wall_ms: u64,
}

/// Allocates an ephemeral scratch directory under `/dev/shm` if writable, falling back
/// to `std::env::temp_dir()`.
pub fn create_scratch_dir() -> Result<TempDir, String> {
    let shm = Path::new("/dev/shm");
    if shm.is_dir() {
        if let Ok(dir) = tempfile::Builder::new()
            .prefix("valkey-dst-")
            .tempdir_in(shm)
        {
            return Ok(dir);
        }
    }
    tempfile::Builder::new()
        .prefix("valkey-dst-")
        .tempdir()
        .map_err(|e| format!("failed to create scratch directory: {e}"))
}

/// Executes a full Shadow simulation run in an ephemeral scratch directory, writes portable
/// `run_meta.json` and `oracle_report.json`, runs `dst_oracle::check_run_dir` in-process,
/// and optionally copies the completed run directory to `req.out_dir`.
pub fn execute_shadow_run(
    paths: &RunnerPaths,
    bins: &ValidatedShadowBins,
    req: &RunRequest,
) -> Result<RunOutput, String> {
    validate_pair(&req.workload, &req.schedule)
        .map_err(|e| format!("invalid (workload, fault_schedule) pair: {e}"))?;

    let scratch = create_scratch_dir()?;
    let work_root = scratch.path();

    stage_run_dir(work_root, paths, bins, req)?;

    let wait_res = run_shadow_process(bins, work_root, req.timeout)?;

    let meta = RunMeta {
        schema_version: SCHEMA_VERSION_V1,
        workload_file: "workload.json".to_owned(),
        fault_schedule_file: "fault_schedule.json".to_owned(),
        shadow_yaml_file: "shadow.yaml".to_owned(),
        oracle_report_file: "oracle_report.json".to_owned(),
        seed: req.schedule.seed,
        suite: req.workload.suite.clone(),
        scenario: req.schedule.scenario.clone(),
        plugins: req.plugins.clone(),
        planted_bug: req.planted_bug.clone(),
        shadow_exit_code: wait_res.exit_code,
        timed_out: wait_res.timed_out,
        wall_ms: wait_res.wall_ms,
    };
    write_pretty_json(&work_root.join("run_meta.json"), &meta)?;

    let oracle_cfg = OracleConfig {
        valkey_bin_dir: Some(paths.valkey_bin_dir.clone()),
        preload_shim_dir: Some(paths.shim_dir.clone()),
        verify_snapshots: true,
        enabled_plugins: req.plugins.clone(),
    };
    let registry = PluginRegistry::new();
    let report = match check_run_dir(work_root, &oracle_cfg, &registry) {
        Ok(rep) => rep,
        Err(err) => {
            // Preserve scratch artifacts on oracle error when --out-dir was requested.
            if let Some(ref out_dir) = req.out_dir {
                let _ = copy_run_dir(work_root, out_dir);
            }
            return Err(format!("dst-oracle failed on run: {err}"));
        }
    };

    write_portable_oracle_report(&work_root.join("oracle_report.json"), &report)?;

    let telemetry = extract_run_telemetry(work_root, &report)?;

    let tree_digest = if req.compute_digest {
        Some(hash_run_tree(work_root, Some(work_root))?)
    } else {
        None
    };

    let clean_pass = !meta.timed_out && meta.shadow_exit_code == Some(0) && report.ok;
    let persisted_dir = if let Some(ref out_dir) = req.out_dir {
        if !req.only_persist_on_failure || !clean_pass {
            copy_run_dir(work_root, out_dir)?;
            Some(out_dir.clone())
        } else {
            None
        }
    } else {
        None
    };

    Ok(RunOutput {
        meta,
        report,
        sometimes_hits: telemetry.sometimes_hits,
        had_injected_disk_errno: telemetry.had_injected_disk_errno,
        latest_fired_atom_ms: telemetry.latest_fired_atom_ms,
        client_ops: telemetry.client_ops,
        tree_digest,
        persisted_dir,
    })
}

/// Loads `workload.json`, `fault_schedule.json`, and optional `run_meta.json` and
/// `oracle_report.json` from a previously recorded run directory.
pub fn load_run_inputs_from_dir(run_dir: &Path) -> Result<LoadedRunInputs, String> {
    if !run_dir.is_dir() {
        return Err(format!(
            "run directory does not exist: `{}`",
            run_dir.display()
        ));
    }

    let workload_path = run_dir.join("workload.json");
    let schedule_path = run_dir.join("fault_schedule.json");

    let workload_text = fs::read_to_string(&workload_path)
        .map_err(|e| format!("failed to read `{}`: {e}", workload_path.display()))?;
    let workload: WorkloadSpec = serde_json::from_str(&workload_text)
        .map_err(|e| format!("failed to parse `{}`: {e}", workload_path.display()))?;

    let schedule_text = fs::read_to_string(&schedule_path)
        .map_err(|e| format!("failed to read `{}`: {e}", schedule_path.display()))?;
    let schedule: FaultSchedule = serde_json::from_str(&schedule_text)
        .map_err(|e| format!("failed to parse `{}`: {e}", schedule_path.display()))?;

    validate_pair(&workload, &schedule)
        .map_err(|e| format!("invalid run inputs in `{}`: {e}", run_dir.display()))?;

    let meta_path = run_dir.join("run_meta.json");
    let meta = if meta_path.is_file() {
        let text = fs::read_to_string(&meta_path)
            .map_err(|e| format!("failed to read `{}`: {e}", meta_path.display()))?;
        let parsed: RunMeta = serde_json::from_str(&text)
            .map_err(|e| format!("failed to parse `{}`: {e}", meta_path.display()))?;
        Some(parsed)
    } else {
        None
    };

    let report_path = run_dir.join("oracle_report.json");
    let prior_report = if report_path.is_file() {
        let text = fs::read_to_string(&report_path)
            .map_err(|e| format!("failed to read `{}`: {e}", report_path.display()))?;
        let parsed: StoredOracleReport = serde_json::from_str(&text)
            .map_err(|e| format!("failed to parse `{}`: {e}", report_path.display()))?;
        Some(parsed)
    } else {
        None
    };

    Ok(LoadedRunInputs {
        workload,
        schedule,
        meta,
        prior_report,
    })
}

/// Recursively copies all regular files and directories from `src` to `dst` in deterministic
/// sorted order. Symlinks are never copied or created so archived runs remain 100% portable.
pub fn copy_run_dir(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_dir() {
        return Err(format!(
            "cannot copy `{}`: source is not a directory",
            src.display()
        ));
    }
    fs::create_dir_all(dst)
        .map_err(|e| format!("failed to create directory `{}`: {e}", dst.display()))?;

    let rd = fs::read_dir(src)
        .map_err(|e| format!("failed to read directory `{}`: {e}", src.display()))?;
    let mut entries = Vec::new();
    for entry in rd {
        let entry =
            entry.map_err(|e| format!("failed reading entry in `{}`: {e}", src.display()))?;
        entries.push(entry.path());
    }
    entries.sort();

    for src_path in entries {
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("failed to stat `{}`: {e}", src_path.display()))?;
        let Some(file_name) = src_path.file_name() else {
            continue;
        };
        let dst_path = dst.join(file_name);

        if meta.file_type().is_dir() {
            copy_run_dir(&src_path, &dst_path)?;
        } else if meta.file_type().is_file() {
            fs::copy(&src_path, &dst_path).map_err(|e| {
                format!(
                    "failed to copy `{}` -> `{}`: {e}",
                    src_path.display(),
                    dst_path.display()
                )
            })?;
        }
        // Intentionally skip symlinks and special files so persisted runs contain no
        // dangling or absolute `/dev/shm` symlinks.
    }

    Ok(())
}

/// Writes `oracle_report.json` with a portable `"."` `run_dir` field while preserving every
/// violation, evidence object, statistic, and reachability counter from `report`.
pub fn write_portable_oracle_report(path: &Path, report: &CheckReport) -> Result<(), String> {
    let mut value = serde_json::to_value(report)
        .map_err(|e| format!("failed to serialize oracle report: {e}"))?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "run_dir".to_owned(),
            serde_json::Value::String(".".to_owned()),
        );
    }
    write_pretty_json(path, &value)
}

/// Live Shadow evaluator implementing `dst_minimise::CandidateEvaluator`.
#[derive(Debug, Clone)]
pub struct ShadowEvaluator {
    pub paths: RunnerPaths,
    pub bins: ValidatedShadowBins,
    pub plugins: Vec<String>,
    pub planted_bug: Option<String>,
    pub timeout: Duration,
}

impl CandidateEvaluator for ShadowEvaluator {
    fn evaluate(
        &self,
        workload: &WorkloadSpec,
        schedule: &FaultSchedule,
    ) -> Result<EvalOutcome, String> {
        let req = RunRequest {
            workload: workload.clone(),
            schedule: schedule.clone(),
            plugins: self.plugins.clone(),
            planted_bug: self.planted_bug.clone(),
            timeout: self.timeout,
            out_dir: None,
            only_persist_on_failure: false,
            compute_digest: false,
        };
        let out = execute_shadow_run(&self.paths, &self.bins, &req)?;
        Ok(EvalOutcome {
            report: out.report,
            had_injected_disk_errno: out.had_injected_disk_errno,
            latest_fired_atom_ms: out.latest_fired_atom_ms,
            client_ops: out.client_ops,
        })
    }
}

struct ExtractedTelemetry {
    sometimes_hits: BTreeSet<String>,
    had_injected_disk_errno: bool,
    latest_fired_atom_ms: Option<u64>,
    client_ops: Vec<ClientHistoryRecord>,
}

fn extract_run_telemetry(
    work_root: &Path,
    report: &CheckReport,
) -> Result<ExtractedTelemetry, String> {
    let loaded = dst_oracle::loader::load_run_dir(work_root)
        .map_err(|e| format!("failed to load run traces for telemetry: {e}"))?;

    let had_injected_disk_errno = loaded.simdisk_events.iter().any(|ev| {
        ev.phase == SimDiskPhase::Complete && (ev.errno == ERRNO_EIO || ev.errno == ERRNO_ENOSPC)
    });

    let latest_fired_atom_ms = loaded
        .director_trace
        .iter()
        .filter(|rec| rec.event == DirectorEventKind::AtomFired)
        .map(|rec| rec.t_us.div_ceil(1000))
        .max();

    let node_traces = loaded.node_traces.into_values().flatten().collect();
    let simfaults_traces = loaded.simfaults_traces.into_values().flatten().collect();

    let sometimes_input = RunSometimesInput {
        director_trace: loaded.director_trace,
        simdisk_events: loaded.simdisk_events,
        node_traces,
        simfaults_traces,
        snapshots_verified: report.stats.snapshots_verified,
        reachability: report.reachability.clone(),
    };
    let sometimes_hits = evaluate_run_observations(&sometimes_input);

    Ok(ExtractedTelemetry {
        sometimes_hits,
        had_injected_disk_errno,
        latest_fired_atom_ms,
        client_ops: loaded.client_ops,
    })
}

fn stage_run_dir(
    work_root: &Path,
    paths: &RunnerPaths,
    bins: &ValidatedShadowBins,
    req: &RunRequest,
) -> Result<(), String> {
    let dst_root = paths.suites_dir.parent().unwrap_or(&paths.repo_root);
    let (staged_workload, staged_schedule) =
        resolve_tls_paths_for_staging(&req.workload, &req.schedule, dst_root);

    for sub in ["snapshots", "ctl", "conf"] {
        let dir = work_root.join(sub);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create `{}`: {e}", dir.display()))?;
    }

    let admin_seeded_subdirs = collect_admin_seeded_subdirs(&staged_schedule);
    for node in &staged_schedule.topology.nodes {
        for sub in ["traces", "data", "scratch"] {
            let dir = work_root.join(sub).join(&node.node_id);
            fs::create_dir_all(&dir)
                .map_err(|e| format!("failed to create `{}`: {e}", dir.display()))?;
        }
        let data_dir = work_root.join("data").join(&node.node_id);
        for sub in &admin_seeded_subdirs {
            let sub_dir = data_dir.join(sub);
            fs::create_dir_all(&sub_dir)
                .map_err(|e| format!("failed to create `{}`: {e}", sub_dir.display()))?;
        }
        if let Some(acl_rel) = configured_aclfile(node) {
            let acl_path = if Path::new(acl_rel).is_absolute() {
                PathBuf::from(acl_rel)
            } else {
                data_dir.join(acl_rel)
            };
            if let Some(parent) = acl_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create `{}`: {e}", parent.display()))?;
            }
            fs::write(&acl_path, DEFAULT_INITIAL_ACLFILE_CONTENT)
                .map_err(|e| format!("failed to seed `{}`: {e}", acl_path.display()))?;
        }
        let conf_text =
            render_valkey_conf_for_topology(node, &staged_schedule.topology.nodes, &data_dir);
        let conf_path = work_root
            .join("conf")
            .join(format!("{}.conf", node.node_id));
        fs::write(&conf_path, conf_text)
            .map_err(|e| format!("failed to write `{}`: {e}", conf_path.display()))?;
    }

    write_pretty_json(&work_root.join("workload.json"), &staged_workload)?;
    write_pretty_json(&work_root.join("fault_schedule.json"), &staged_schedule)?;

    let shadow_spec = ShadowRunSpec::from_validated_bins(
        staged_schedule,
        work_root.to_path_buf(),
        bins,
        req.planted_bug.clone(),
    );
    let shadow_yaml = render_shadow_yaml(&shadow_spec);
    let yaml_path = work_root.join("shadow.yaml");
    fs::write(&yaml_path, shadow_yaml)
        .map_err(|e| format!("failed to write `{}`: {e}", yaml_path.display()))?;

    Ok(())
}

fn run_shadow_process(
    bins: &ValidatedShadowBins,
    work_root: &Path,
    timeout: Duration,
) -> Result<ProcessWaitResult, String> {
    let stdout_path = work_root.join("shadow.stdout.log");
    let stderr_path = work_root.join("shadow.stderr.log");
    let stdout_file = File::create(&stdout_path)
        .map_err(|e| format!("failed to create `{}`: {e}", stdout_path.display()))?;
    let stderr_file = File::create(&stderr_path)
        .map_err(|e| format!("failed to create `{}`: {e}", stderr_path.display()))?;

    let mut cmd = Command::new(&bins.shadow_bin);
    cmd.arg("--data-directory")
        .arg(work_root.join("shadow.data"))
        .arg(work_root.join("shadow.yaml"))
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .process_group(0);

    spawn_and_wait_with_timeout(cmd, timeout)
}

/// Spawns `cmd` (expected to have `process_group(0)` configured) and waits with a
/// wall-clock timeout. On timeout, delivers `SIGTERM`, waits up to 2 seconds, and then
/// delivers `SIGKILL` to the child's process group (`-pgid`) using `kill` (zero `unsafe`).
pub fn spawn_and_wait_with_timeout(
    mut cmd: Command,
    timeout: Duration,
) -> Result<ProcessWaitResult, String> {
    let start = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn subprocess: {e}"))?;
    wait_child_with_timeout(&mut child, start, timeout)
}

fn wait_child_with_timeout(
    child: &mut Child,
    start: Instant,
    timeout: Duration,
) -> Result<ProcessWaitResult, String> {
    loop {
        match child
            .try_wait()
            .map_err(|e| format!("try_wait failed on child process: {e}"))?
        {
            Some(status) => {
                return Ok(ProcessWaitResult {
                    exit_code: status.code(),
                    timed_out: false,
                    wall_ms: start.elapsed().as_millis() as u64,
                });
            }
            None => {
                if start.elapsed() >= timeout {
                    terminate_process_group(child)?;
                    return Ok(ProcessWaitResult {
                        exit_code: None,
                        timed_out: true,
                        wall_ms: start.elapsed().as_millis() as u64,
                    });
                }
                thread::sleep(TIMEOUT_POLL_INTERVAL);
            }
        }
    }
}

fn terminate_process_group(child: &mut Child) -> Result<(), String> {
    let pgid = child.id();
    let neg_pgid = format!("-{pgid}");

    let _ = Command::new("kill")
        .args(["-TERM", "--", &neg_pgid])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let grace_start = Instant::now();
    while grace_start.elapsed() < TIMEOUT_TERM_GRACE {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => thread::sleep(TIMEOUT_POLL_INTERVAL),
            Err(_) => break,
        }
    }

    let _ = Command::new("kill")
        .args(["-KILL", "--", &neg_pgid])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let _ = child.wait();
    Ok(())
}

/// Writes a serializable value as pretty-printed JSON with a trailing newline.
pub fn write_pretty_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let mut encoded = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize `{}`: {e}", path.display()))?;
    encoded.push('\n');
    fs::write(path, encoded).map_err(|e| format!("failed to write `{}`: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn copy_run_dir_copies_regular_files_and_skips_symlinks() {
        let src = TempDir::new().unwrap();
        let dst = TempDir::new().unwrap();

        fs::create_dir_all(src.path().join("traces/n1")).unwrap();
        fs::write(src.path().join("workload.json"), b"{\"a\":1}\n").unwrap();
        fs::write(src.path().join("traces/n1/node_trace.jsonl"), b"{}\n").unwrap();
        symlink("/dev/shm/nonexistent", src.path().join("bad_link")).unwrap();

        copy_run_dir(src.path(), dst.path()).unwrap();

        assert_eq!(
            fs::read(dst.path().join("workload.json")).unwrap(),
            b"{\"a\":1}\n"
        );
        assert_eq!(
            fs::read(dst.path().join("traces/n1/node_trace.jsonl")).unwrap(),
            b"{}\n"
        );
        assert!(!dst.path().join("bad_link").exists());
        assert!(fs::symlink_metadata(dst.path().join("bad_link")).is_err());
    }

    #[test]
    fn spawn_and_wait_handles_success_and_timeout() {
        let mut ok_cmd = Command::new("true");
        ok_cmd.process_group(0);
        let ok_res = spawn_and_wait_with_timeout(ok_cmd, Duration::from_secs(5)).unwrap();
        assert!(!ok_res.timed_out);
        assert_eq!(ok_res.exit_code, Some(0));

        let mut slow_cmd = Command::new("sleep");
        slow_cmd.arg("30").process_group(0);
        let slow_res = spawn_and_wait_with_timeout(slow_cmd, Duration::from_millis(120)).unwrap();
        assert!(slow_res.timed_out);
        assert_eq!(slow_res.exit_code, None);
    }

    #[test]
    fn write_portable_oracle_report_normalizes_run_dir() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("oracle_report.json");
        let report = CheckReport {
            ok: true,
            run_dir: PathBuf::from("/dev/shm/valkey-dst-ephemeral"),
            violations: Vec::new(),
            stats: dst_oracle::CheckStats::default(),
            reachability: std::collections::BTreeMap::new(),
        };
        write_portable_oracle_report(&out, &report).unwrap();
        let text = fs::read_to_string(&out).unwrap();
        assert!(!text.contains("/dev/shm/valkey-dst-ephemeral"));
        let stored: StoredOracleReport = serde_json::from_str(&text).unwrap();
        assert!(stored.ok);
        assert_eq!(stored.run_dir.as_deref(), Some("."));
    }
}
