// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! CLI argument parsing and subcommand execution for `dst-runner`.
//!
//! Supports both positional subcommands (`unit`, `smoke`, `run`, `sweep`, `replay`,
//! `verify-determinism`, `neg-controls`, `regressions`, `minimise`, `matrix-report`)
//! and top-level flag aliases (`--verify-determinism`, `--neg-controls`, `--regression`,
//! `--regressions`, `--seeds`, `--replay`).

use crate::determinism::{diff_trees, hash_run_tree, verify_determinism_digests};
use crate::execute::{
    execute_shadow_run, load_run_inputs_from_dir, write_pretty_json, RunOutput, RunRequest,
    ShadowEvaluator, DEFAULT_TIMEOUT_SECS,
};
use crate::paths::{is_executable_file, PathOverrides, RunnerPaths, ValidatedShadowBins};
use crate::sometimes::{evaluate_batch, merge_assertions};
use dst_gen::{
    compute_pairwise_matrix, generate_run, load_scenario_bundle, GenOptions, ScenarioBundle,
};
use dst_minimise::{minimise, MinimiseConfig};
use dst_schema::{FaultSchedule, SometimesAssertion, SCHEMA_VERSION_V1};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// CLI usage summary displayed on `--help` or invocation errors.
pub const USAGE: &str = "\
Usage: dst-runner [GLOBAL OPTIONS] <SUBCOMMAND> [OPTIONS]

Global options:
  --dst-root <path>         Path to valkey-dst repository root (alias: --repo-root)
  --valkey-bin-dir <path>   Directory containing valkey-server / valkey-check-{aof,rdb}
  --shim-dir <path>         Directory containing simfaults_supervisor and preload .so shims
  --rust-bin-dir <path>     Directory containing simdisk_server and sim_client
  --shadow-bin <path>       Path to Shadow v3.3.0 executable
  --shadow-libc <path>      Path to libshadow_libc.so
  --timeout-secs <u64>      Per-run wall-clock timeout in seconds (default: 240)
  -h, --help                Print this help message

Subcommands (flag aliases shown in parentheses):
  unit
      Run `make test` and `DstTraceTest.*` gtests if built.
  smoke [--io-threads <n>] [--out-dir <dir>]
      Run 2 seeds of the `smoke` profile through Shadow and `dst-oracle`.
  run (--profile <name|path> --seed <u64> | --schedule <dir_or_bundle.json>)
      [--io-threads <n>] [--out-dir <dir>] [--timeout-secs <u64>]
      [--expect-violation <inv>]*
  sweep [--profile <name|path>] --seeds <N | A..B> [--jobs <J>]
      [--out-dir <dir>] [--clean-passing] [--io-threads <n>]
      (alias: --seeds <N | A..B> ...)
  replay (--run-dir <dir> | --results <results.jsonl>) [--verify-byte-identical]
      (alias: --replay <dir_or_results.jsonl> ...)
  verify-determinism [--profile <name>] [--seed-a <u64>] [--seed-b <u64>]
      [--io-threads <csv, e.g. 1,2,4>]
      (alias: --verify-determinism ...)
  neg-controls [--only <id>]
      (alias: --neg-controls ...)
  regressions [--regression <name>] [--expect-violation <inv>]*
      (aliases: --regressions, --regression <name> ...)
  cluster-suite [--mode conformance|neg-controls|regressions|all] [--only <id>] [--out-dir <dir>]
      Run the optional Valkey Cluster / Cluster v2 conformance suite under `suites/cluster/`
      (alias: --cluster-suite ...)
  minimise (--run-dir <dir> | --bundle <path.json>) --out-dir <dir>
      [--jobs <J>] [--no-shrink-ops] [--max-evals <N>]
  matrix-report [--profile <name>] [--seeds <N | A..B>] [--json]

Exit codes:
  0  Passed
  1  Invariant violation, reproduction failure, or determinism divergence
  2  CLI/infrastructure error, or `sometimes` reachability gate miss (>= 50 seeds)";

/// Parsed top-level CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCli {
    pub overrides: PathOverrides,
    pub timeout_secs: u64,
    pub command: CliCommand,
}

/// Parsed subcommand and its validated options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Help,
    Unit,
    Smoke {
        io_threads: Option<u32>,
        out_dir: Option<PathBuf>,
    },
    Run {
        source: RunSource,
        io_threads: Option<u32>,
        out_dir: Option<PathBuf>,
        expect_violations: Vec<String>,
    },
    Sweep {
        profile: String,
        seeds: Vec<u64>,
        jobs: usize,
        out_dir: Option<PathBuf>,
        clean_passing: bool,
        io_threads: Option<u32>,
    },
    Replay {
        source: ReplaySource,
        verify_byte_identical: bool,
        out_dir: Option<PathBuf>,
    },
    VerifyDeterminism {
        profile: String,
        seed_a: u64,
        seed_b: u64,
        io_threads: Vec<u32>,
    },
    NegControls {
        only: Option<String>,
    },
    Regressions {
        only: Option<String>,
        expect_violations: Vec<String>,
    },
    ClusterSuite {
        mode: ClusterSuiteMode,
        only: Option<String>,
        out_dir: Option<PathBuf>,
    },
    Minimise {
        source: MinimiseSource,
        out_dir: PathBuf,
        jobs: usize,
        shrink_ops: bool,
        max_evals: usize,
    },
    MatrixReport {
        profile: String,
        seeds: Vec<u64>,
        json: bool,
    },
}

/// Selection mode for the optional `cluster-suite` subcommand.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ClusterSuiteMode {
    #[default]
    Conformance,
    NegControls,
    Regressions,
    All,
}

/// Input specification for `run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunSource {
    ProfileSeed { profile: String, seed: u64 },
    SchedulePath(PathBuf),
}

/// Input specification for `replay`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplaySource {
    RunDir(PathBuf),
    ResultsFile(PathBuf),
}

/// Input specification for `minimise`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MinimiseSource {
    RunDir(PathBuf),
    Bundle(PathBuf),
}

/// Single portable line written to `<out_dir>/results.jsonl` during `sweep`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepResultEntry {
    pub schema_version: u32,
    pub profile: String,
    pub seed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_threads_override: Option<u32>,
    pub ok: bool,
    pub timed_out: bool,
    pub shadow_exit_code: Option<i32>,
    pub wall_ms: u64,
    pub violations: Vec<String>,
    pub safety_violations: usize,
    pub liveness_violations: usize,
    pub snapshots_verified: usize,
    pub client_ops: usize,
    pub sometimes_hits: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Verdict of checking fired invariants against required and allowed-extra sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVerdict {
    pub passed: bool,
    pub fired: BTreeSet<String>,
    pub missing_required: Vec<String>,
    pub unexpected: Vec<String>,
}

/// Evaluates whether `fired_invariants` satisfies `required` and (when
/// `enforce_allowed_set` is true) stays within `required ∪ allowed_extra`.
pub fn evaluate_bundle_verdict(
    fired_invariants: &BTreeSet<String>,
    required: &[String],
    allowed_extra: &[String],
    enforce_allowed_set: bool,
) -> BundleVerdict {
    let required_set: BTreeSet<&str> = required.iter().map(String::as_str).collect();
    let mut allowed_union: BTreeSet<&str> = required_set.clone();
    for inv in allowed_extra {
        allowed_union.insert(inv.as_str());
    }

    let missing_required: Vec<String> = required_set
        .iter()
        .filter(|&&inv| !fired_invariants.contains(inv))
        .map(|&s| s.to_owned())
        .collect();

    let unexpected: Vec<String> = if enforce_allowed_set {
        fired_invariants
            .iter()
            .filter(|inv| !allowed_union.contains(inv.as_str()))
            .cloned()
            .collect()
    } else if required_set.is_empty() {
        fired_invariants.iter().cloned().collect()
    } else {
        Vec::new()
    };

    let passed = missing_required.is_empty() && unexpected.is_empty();
    BundleVerdict {
        passed,
        fired: fired_invariants.clone(),
        missing_required,
        unexpected,
    }
}

/// Parses a seed specification: `<N>` (`1..=N`), `<A>..<B>` (`A..B`), or `<A>..=<B>` (`A..=B`).
pub fn parse_seed_spec(spec: &str) -> Result<Vec<u64>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("seed specification must not be empty".to_owned());
    }
    if let Some((start_s, end_s)) = trimmed.split_once("..=") {
        let start: u64 = start_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid seed range start `{start_s}` in `{spec}`"))?;
        let end: u64 = end_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid seed range end `{end_s}` in `{spec}`"))?;
        if start > end {
            return Err(format!("empty seed range `{spec}` (start > end)"));
        }
        return Ok((start..=end).collect());
    }
    if let Some((start_s, end_s)) = trimmed.split_once("..") {
        let start: u64 = start_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid seed range start `{start_s}` in `{spec}`"))?;
        let end: u64 = end_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid seed range end `{end_s}` in `{spec}`"))?;
        if start >= end {
            return Err(format!("empty seed range `{spec}` (start >= end)"));
        }
        return Ok((start..end).collect());
    }
    let count: u64 = trimmed
        .parse()
        .map_err(|_| format!("invalid seed count `{spec}` (expected N or A..B)"))?;
    if count == 0 {
        return Err("seed count must be >= 1".to_owned());
    }
    Ok((1..=count).collect())
}

/// Parses a comma-separated list of positive `io-threads` counts (e.g. `"1,2,4"`).
pub fn parse_io_threads_csv(spec: &str) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return Err(format!("empty entry in --io-threads list `{spec}`"));
        }
        let n: u32 = trimmed
            .parse()
            .map_err(|_| format!("invalid --io-threads value `{trimmed}` in `{spec}`"))?;
        if n == 0 {
            return Err("--io-threads values must be >= 1".to_owned());
        }
        out.push(n);
    }
    if out.is_empty() {
        return Err("--io-threads list must not be empty".to_owned());
    }
    Ok(out)
}

/// Parses CLI arguments (excluding argv[0]) into a [`ParsedCli`].
pub fn parse_args(args: &[OsString]) -> Result<ParsedCli, String> {
    let mut overrides = PathOverrides::default();
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;
    let mut rest: Vec<OsString> = Vec::with_capacity(args.len());

    let mut i = 0;
    while i < args.len() {
        let raw = &args[i];
        match raw.to_str() {
            Some("-h" | "--help") => {
                return Ok(ParsedCli {
                    overrides,
                    timeout_secs,
                    command: CliCommand::Help,
                });
            }
            Some("--repo-root") | Some("--dst-root") => {
                overrides.repo_root = Some(PathBuf::from(take_val(args, &mut i, "--dst-root")?));
            }
            Some("--valkey-bin-dir") => {
                overrides.valkey_bin_dir =
                    Some(PathBuf::from(take_val(args, &mut i, "--valkey-bin-dir")?));
            }
            Some("--shim-dir") => {
                overrides.shim_dir = Some(PathBuf::from(take_val(args, &mut i, "--shim-dir")?));
            }
            Some("--rust-bin-dir") => {
                overrides.rust_bin_dir =
                    Some(PathBuf::from(take_val(args, &mut i, "--rust-bin-dir")?));
            }
            Some("--shadow-bin") => {
                overrides.shadow_bin = Some(PathBuf::from(take_val(args, &mut i, "--shadow-bin")?));
            }
            Some("--shadow-libc") => {
                overrides.shadow_libc =
                    Some(PathBuf::from(take_val(args, &mut i, "--shadow-libc")?));
            }
            Some("--timeout-secs") => {
                timeout_secs = parse_positive_u64(
                    &take_str(args, &mut i, "--timeout-secs")?,
                    "--timeout-secs",
                )?;
            }
            Some(s) if s.starts_with("--repo-root=") => {
                overrides.repo_root = Some(PathBuf::from(&s["--repo-root=".len()..]));
            }
            Some(s) if s.starts_with("--dst-root=") => {
                overrides.repo_root = Some(PathBuf::from(&s["--dst-root=".len()..]));
            }
            Some(s) if s.starts_with("--valkey-bin-dir=") => {
                overrides.valkey_bin_dir = Some(PathBuf::from(&s["--valkey-bin-dir=".len()..]));
            }
            Some(s) if s.starts_with("--shim-dir=") => {
                overrides.shim_dir = Some(PathBuf::from(&s["--shim-dir=".len()..]));
            }
            Some(s) if s.starts_with("--rust-bin-dir=") => {
                overrides.rust_bin_dir = Some(PathBuf::from(&s["--rust-bin-dir=".len()..]));
            }
            Some(s) if s.starts_with("--shadow-bin=") => {
                overrides.shadow_bin = Some(PathBuf::from(&s["--shadow-bin=".len()..]));
            }
            Some(s) if s.starts_with("--shadow-libc=") => {
                overrides.shadow_libc = Some(PathBuf::from(&s["--shadow-libc=".len()..]));
            }
            Some(s) if s.starts_with("--timeout-secs=") => {
                timeout_secs = parse_positive_u64(&s["--timeout-secs=".len()..], "--timeout-secs")?;
            }
            _ => rest.push(raw.clone()),
        }
        i += 1;
    }

    let Some(first) = rest.first().and_then(|s| s.to_str()) else {
        return Err(format!("missing subcommand\n\n{USAGE}"));
    };

    let command = match first {
        "help" => CliCommand::Help,
        "unit" => parse_unit_args(&rest[1..])?,
        "smoke" => parse_smoke_args(&rest[1..])?,
        "run" => parse_run_args(&rest[1..])?,
        "sweep" => parse_sweep_args(&rest[1..])?,
        "replay" => parse_replay_args(&rest[1..])?,
        "verify-determinism" => parse_verify_determinism_args(&rest[1..])?,
        "neg-controls" => parse_neg_controls_args(&rest[1..])?,
        "regressions" => parse_regressions_args(&rest[1..])?,
        "cluster-suite" => parse_cluster_suite_args(&rest[1..])?,
        "minimise" | "minimize" => parse_minimise_args(&rest[1..])?,
        "matrix-report" => parse_matrix_report_args(&rest[1..])?,
        other if !other.starts_with('-') => {
            return Err(format!("unknown subcommand `{other}`\n\n{USAGE}"));
        }
        _ => parse_flag_alias_invocation(&rest)?,
    };

    Ok(ParsedCli {
        overrides,
        timeout_secs,
        command,
    })
}

fn parse_flag_alias_invocation(args: &[OsString]) -> Result<CliCommand, String> {
    if has_flag(args, "--verify-determinism") {
        let filtered = strip_bool_flag(args, "--verify-determinism");
        return parse_verify_determinism_args(&filtered);
    }
    if has_flag(args, "--neg-controls") {
        let filtered = strip_bool_flag(args, "--neg-controls");
        return parse_neg_controls_args(&filtered);
    }
    if has_flag(args, "--regressions") || has_flag_or_eq(args, "--regression") {
        let filtered = strip_bool_flag(args, "--regressions");
        return parse_regressions_args(&filtered);
    }
    if has_flag(args, "--cluster-suite") {
        let filtered = strip_bool_flag(args, "--cluster-suite");
        return parse_cluster_suite_args(&filtered);
    }
    if has_flag_or_eq(args, "--replay") {
        let rewritten = rewrite_replay_alias(args);
        return parse_replay_args(&rewritten);
    }
    if has_flag_or_eq(args, "--seeds") {
        return parse_sweep_args(args);
    }
    if has_flag_or_eq(args, "--seed") || has_flag_or_eq(args, "--schedule") {
        return parse_run_args(args);
    }

    let first = args
        .first()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    Err(format!("unrecognized flag `{first}`\n\n{USAGE}"))
}

fn has_flag(args: &[OsString], flag: &str) -> bool {
    args.iter().any(|a| a.to_str() == Some(flag))
}

fn has_flag_or_eq(args: &[OsString], flag: &str) -> bool {
    let prefix = format!("{flag}=");
    args.iter().any(|a| {
        a.to_str()
            .is_some_and(|s| s == flag || s.starts_with(&prefix))
    })
}

fn strip_bool_flag(args: &[OsString], flag: &str) -> Vec<OsString> {
    args.iter()
        .filter(|a| a.to_str() != Some(flag))
        .cloned()
        .collect()
}

fn rewrite_replay_alias(args: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::with_capacity(args.len() + 1);
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--replay") => {
                if let Some(next) = args.get(i + 1) {
                    let is_flag = next.to_str().is_some_and(|s| s.starts_with('-'));
                    if !is_flag {
                        let target_flag = if is_jsonl_path(next) {
                            "--results"
                        } else {
                            "--run-dir"
                        };
                        out.push(OsString::from(target_flag));
                        out.push(next.clone());
                        i += 2;
                        continue;
                    }
                }
                i += 1;
            }
            Some(s) if s.starts_with("--replay=") => {
                let val = &s["--replay=".len()..];
                let target_flag = if val.ends_with(".jsonl") {
                    "--results"
                } else {
                    "--run-dir"
                };
                out.push(OsString::from(target_flag));
                out.push(OsString::from(val));
                i += 1;
            }
            _ => {
                out.push(args[i].clone());
                i += 1;
            }
        }
    }
    out
}

fn is_jsonl_path(os: &OsStr) -> bool {
    Path::new(os)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jsonl"))
}

fn parse_unit_args(args: &[OsString]) -> Result<CliCommand, String> {
    if let Some(extra) = args.first() {
        return Err(format!(
            "unexpected argument `{}` for `unit`",
            extra.to_string_lossy()
        ));
    }
    Ok(CliCommand::Unit)
}

fn parse_smoke_args(args: &[OsString]) -> Result<CliCommand, String> {
    let mut io_threads = None;
    let mut out_dir = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--io-threads") => {
                io_threads = Some(parse_positive_u32(
                    &take_str(args, &mut i, "--io-threads")?,
                    "--io-threads",
                )?);
            }
            Some(s) if s.starts_with("--io-threads=") => {
                io_threads = Some(parse_positive_u32(
                    &s["--io-threads=".len()..],
                    "--io-threads",
                )?);
            }
            Some("--out-dir") => {
                out_dir = Some(PathBuf::from(take_val(args, &mut i, "--out-dir")?));
            }
            Some(s) if s.starts_with("--out-dir=") => {
                out_dir = Some(PathBuf::from(&s["--out-dir=".len()..]));
            }
            _ => {
                return Err(format!(
                    "unexpected argument `{}` for `smoke`",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }
    Ok(CliCommand::Smoke {
        io_threads,
        out_dir,
    })
}

fn parse_run_args(args: &[OsString]) -> Result<CliCommand, String> {
    let mut profile: Option<String> = None;
    let mut seed: Option<u64> = None;
    let mut schedule: Option<PathBuf> = None;
    let mut io_threads: Option<u32> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut expect_violations: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--profile") => profile = Some(take_str(args, &mut i, "--profile")?),
            Some(s) if s.starts_with("--profile=") => {
                profile = Some(s["--profile=".len()..].to_owned());
            }
            Some("--seed") => {
                let raw = take_str(args, &mut i, "--seed")?;
                seed = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --seed `{raw}`"))?,
                );
            }
            Some(s) if s.starts_with("--seed=") => {
                let raw = &s["--seed=".len()..];
                seed = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --seed `{raw}`"))?,
                );
            }
            Some("--schedule") => {
                schedule = Some(PathBuf::from(take_val(args, &mut i, "--schedule")?));
            }
            Some(s) if s.starts_with("--schedule=") => {
                schedule = Some(PathBuf::from(&s["--schedule=".len()..]));
            }
            Some("--io-threads") => {
                io_threads = Some(parse_positive_u32(
                    &take_str(args, &mut i, "--io-threads")?,
                    "--io-threads",
                )?);
            }
            Some(s) if s.starts_with("--io-threads=") => {
                io_threads = Some(parse_positive_u32(
                    &s["--io-threads=".len()..],
                    "--io-threads",
                )?);
            }
            Some("--out-dir") => {
                out_dir = Some(PathBuf::from(take_val(args, &mut i, "--out-dir")?));
            }
            Some(s) if s.starts_with("--out-dir=") => {
                out_dir = Some(PathBuf::from(&s["--out-dir=".len()..]));
            }
            Some("--expect-violation") => {
                expect_violations.push(take_str(args, &mut i, "--expect-violation")?);
            }
            Some(s) if s.starts_with("--expect-violation=") => {
                expect_violations.push(s["--expect-violation=".len()..].to_owned());
            }
            _ => {
                return Err(format!(
                    "unexpected argument `{}` for `run`",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    let source = match (schedule, profile, seed) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            return Err(
                "`run`: `--schedule` cannot be combined with `--profile` or `--seed`".to_owned(),
            );
        }
        (Some(path), None, None) => RunSource::SchedulePath(path),
        (None, Some(prof), Some(s)) => RunSource::ProfileSeed {
            profile: prof,
            seed: s,
        },
        (None, None, Some(s)) => RunSource::ProfileSeed {
            profile: "smoke".to_owned(),
            seed: s,
        },
        (None, Some(_), None) => {
            return Err("`run`: `--profile` requires `--seed <u64>`".to_owned());
        }
        (None, None, None) => {
            return Err(
                "`run`: requires either `--profile <name|path> --seed <u64>` or `--schedule <dir_or_bundle.json>`"
                    .to_owned(),
            );
        }
    };

    Ok(CliCommand::Run {
        source,
        io_threads,
        out_dir,
        expect_violations,
    })
}

fn parse_sweep_args(args: &[OsString]) -> Result<CliCommand, String> {
    let mut profile = "smoke".to_owned();
    let mut seeds_spec: Option<String> = None;
    let mut jobs: usize = 1;
    let mut out_dir: Option<PathBuf> = None;
    let mut clean_passing = false;
    let mut io_threads: Option<u32> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--profile") => profile = take_str(args, &mut i, "--profile")?,
            Some(s) if s.starts_with("--profile=") => {
                profile = s["--profile=".len()..].to_owned();
            }
            Some("--seeds") => seeds_spec = Some(take_str(args, &mut i, "--seeds")?),
            Some(s) if s.starts_with("--seeds=") => {
                seeds_spec = Some(s["--seeds=".len()..].to_owned());
            }
            Some("--jobs") => {
                jobs = parse_positive_usize(&take_str(args, &mut i, "--jobs")?, "--jobs")?;
            }
            Some(s) if s.starts_with("--jobs=") => {
                jobs = parse_positive_usize(&s["--jobs=".len()..], "--jobs")?;
            }
            Some("--out-dir") => {
                out_dir = Some(PathBuf::from(take_val(args, &mut i, "--out-dir")?));
            }
            Some(s) if s.starts_with("--out-dir=") => {
                out_dir = Some(PathBuf::from(&s["--out-dir=".len()..]));
            }
            Some("--clean-passing") => clean_passing = true,
            Some("--io-threads") => {
                io_threads = Some(parse_positive_u32(
                    &take_str(args, &mut i, "--io-threads")?,
                    "--io-threads",
                )?);
            }
            Some(s) if s.starts_with("--io-threads=") => {
                io_threads = Some(parse_positive_u32(
                    &s["--io-threads=".len()..],
                    "--io-threads",
                )?);
            }
            _ => {
                return Err(format!(
                    "unexpected argument `{}` for `sweep`",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    let seeds_spec =
        seeds_spec.ok_or_else(|| "`sweep` requires `--seeds <N | A..B>`".to_owned())?;
    let seeds = parse_seed_spec(&seeds_spec)?;

    Ok(CliCommand::Sweep {
        profile,
        seeds,
        jobs,
        out_dir,
        clean_passing,
        io_threads,
    })
}

fn parse_replay_args(args: &[OsString]) -> Result<CliCommand, String> {
    let mut run_dir: Option<PathBuf> = None;
    let mut results: Option<PathBuf> = None;
    let mut verify_byte_identical = false;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--run-dir") => {
                run_dir = Some(PathBuf::from(take_val(args, &mut i, "--run-dir")?));
            }
            Some(s) if s.starts_with("--run-dir=") => {
                run_dir = Some(PathBuf::from(&s["--run-dir=".len()..]));
            }
            Some("--results") => {
                results = Some(PathBuf::from(take_val(args, &mut i, "--results")?));
            }
            Some(s) if s.starts_with("--results=") => {
                results = Some(PathBuf::from(&s["--results=".len()..]));
            }
            Some("--verify-byte-identical") => verify_byte_identical = true,
            Some("--out-dir") => {
                out_dir = Some(PathBuf::from(take_val(args, &mut i, "--out-dir")?));
            }
            Some(s) if s.starts_with("--out-dir=") => {
                out_dir = Some(PathBuf::from(&s["--out-dir=".len()..]));
            }
            _ => {
                return Err(format!(
                    "unexpected argument `{}` for `replay`",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    let source = match (run_dir, results) {
        (Some(_), Some(_)) => {
            return Err("`replay`: `--run-dir` and `--results` are mutually exclusive".to_owned());
        }
        (Some(dir), None) => ReplaySource::RunDir(dir),
        (None, Some(res)) => ReplaySource::ResultsFile(res),
        (None, None) => {
            return Err(
                "`replay` requires either `--run-dir <dir>` or `--results <results.jsonl>`"
                    .to_owned(),
            );
        }
    };

    Ok(CliCommand::Replay {
        source,
        verify_byte_identical,
        out_dir,
    })
}

fn parse_verify_determinism_args(args: &[OsString]) -> Result<CliCommand, String> {
    let mut profile = "smoke".to_owned();
    let mut seed_a: u64 = 1001;
    let mut seed_b: u64 = 1002;
    let mut io_threads = vec![1, 2, 4];

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--profile") => profile = take_str(args, &mut i, "--profile")?,
            Some(s) if s.starts_with("--profile=") => {
                profile = s["--profile=".len()..].to_owned();
            }
            Some("--seed-a") => {
                let raw = take_str(args, &mut i, "--seed-a")?;
                seed_a = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --seed-a `{raw}`"))?;
            }
            Some(s) if s.starts_with("--seed-a=") => {
                let raw = &s["--seed-a=".len()..];
                seed_a = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --seed-a `{raw}`"))?;
            }
            Some("--seed-b") => {
                let raw = take_str(args, &mut i, "--seed-b")?;
                seed_b = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --seed-b `{raw}`"))?;
            }
            Some(s) if s.starts_with("--seed-b=") => {
                let raw = &s["--seed-b=".len()..];
                seed_b = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --seed-b `{raw}`"))?;
            }
            Some("--io-threads") => {
                io_threads = parse_io_threads_csv(&take_str(args, &mut i, "--io-threads")?)?;
            }
            Some(s) if s.starts_with("--io-threads=") => {
                io_threads = parse_io_threads_csv(&s["--io-threads=".len()..])?;
            }
            _ => {
                return Err(format!(
                    "unexpected argument `{}` for `verify-determinism`",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    if seed_a == seed_b {
        return Err("`verify-determinism`: `--seed-a` and `--seed-b` must be distinct".to_owned());
    }

    Ok(CliCommand::VerifyDeterminism {
        profile,
        seed_a,
        seed_b,
        io_threads,
    })
}

fn parse_neg_controls_args(args: &[OsString]) -> Result<CliCommand, String> {
    let mut only = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--only" | "--neg-control") => {
                only = Some(take_str(args, &mut i, "--only")?);
            }
            Some(s) if s.starts_with("--only=") => {
                only = Some(s["--only=".len()..].to_owned());
            }
            Some(s) if s.starts_with("--neg-control=") => {
                only = Some(s["--neg-control=".len()..].to_owned());
            }
            _ => {
                return Err(format!(
                    "unexpected argument `{}` for `neg-controls`",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }
    Ok(CliCommand::NegControls { only })
}

fn parse_regressions_args(args: &[OsString]) -> Result<CliCommand, String> {
    let mut only = None;
    let mut expect_violations = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--regression" | "--only") => {
                only = Some(take_str(args, &mut i, "--regression")?);
            }
            Some(s) if s.starts_with("--regression=") => {
                only = Some(s["--regression=".len()..].to_owned());
            }
            Some(s) if s.starts_with("--only=") => {
                only = Some(s["--only=".len()..].to_owned());
            }
            Some("--expect-violation") => {
                expect_violations.push(take_str(args, &mut i, "--expect-violation")?);
            }
            Some(s) if s.starts_with("--expect-violation=") => {
                expect_violations.push(s["--expect-violation=".len()..].to_owned());
            }
            _ => {
                return Err(format!(
                    "unexpected argument `{}` for `regressions`",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }
    Ok(CliCommand::Regressions {
        only,
        expect_violations,
    })
}

fn parse_cluster_suite_mode(raw: &str) -> Result<ClusterSuiteMode, String> {
    match raw {
        "conformance" => Ok(ClusterSuiteMode::Conformance),
        "neg-controls" | "neg_controls" => Ok(ClusterSuiteMode::NegControls),
        "regressions" => Ok(ClusterSuiteMode::Regressions),
        "all" => Ok(ClusterSuiteMode::All),
        _ => Err(format!(
            "invalid `--mode` value `{raw}` for `cluster-suite` (expected `conformance`, `neg-controls`, `regressions`, or `all`)"
        )),
    }
}

fn parse_cluster_suite_args(args: &[OsString]) -> Result<CliCommand, String> {
    let mut mode = ClusterSuiteMode::Conformance;
    let mut only = None;
    let mut out_dir = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--mode") => {
                mode = parse_cluster_suite_mode(&take_str(args, &mut i, "--mode")?)?;
            }
            Some(s) if s.starts_with("--mode=") => {
                mode = parse_cluster_suite_mode(&s["--mode=".len()..])?;
            }
            Some("--only") => {
                only = Some(take_str(args, &mut i, "--only")?);
            }
            Some(s) if s.starts_with("--only=") => {
                only = Some(s["--only=".len()..].to_owned());
            }
            Some("--out-dir") => {
                out_dir = Some(PathBuf::from(take_val(args, &mut i, "--out-dir")?));
            }
            Some(s) if s.starts_with("--out-dir=") => {
                out_dir = Some(PathBuf::from(&s["--out-dir=".len()..]));
            }
            _ => {
                return Err(format!(
                    "unexpected argument `{}` for `cluster-suite`",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    Ok(CliCommand::ClusterSuite {
        mode,
        only,
        out_dir,
    })
}

fn parse_minimise_args(args: &[OsString]) -> Result<CliCommand, String> {
    let defaults = MinimiseConfig::default();
    let mut run_dir: Option<PathBuf> = None;
    let mut bundle: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut jobs = defaults.jobs;
    let mut shrink_ops = defaults.shrink_ops;
    let mut max_evals = defaults.max_evals;

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--run-dir") => {
                run_dir = Some(PathBuf::from(take_val(args, &mut i, "--run-dir")?));
            }
            Some(s) if s.starts_with("--run-dir=") => {
                run_dir = Some(PathBuf::from(&s["--run-dir=".len()..]));
            }
            Some("--bundle") => {
                bundle = Some(PathBuf::from(take_val(args, &mut i, "--bundle")?));
            }
            Some(s) if s.starts_with("--bundle=") => {
                bundle = Some(PathBuf::from(&s["--bundle=".len()..]));
            }
            Some("--out-dir") => {
                out_dir = Some(PathBuf::from(take_val(args, &mut i, "--out-dir")?));
            }
            Some(s) if s.starts_with("--out-dir=") => {
                out_dir = Some(PathBuf::from(&s["--out-dir=".len()..]));
            }
            Some("--jobs") => {
                jobs = parse_positive_usize(&take_str(args, &mut i, "--jobs")?, "--jobs")?;
            }
            Some(s) if s.starts_with("--jobs=") => {
                jobs = parse_positive_usize(&s["--jobs=".len()..], "--jobs")?;
            }
            Some("--no-shrink-ops") => shrink_ops = false,
            Some("--max-evals") => {
                max_evals =
                    parse_positive_usize(&take_str(args, &mut i, "--max-evals")?, "--max-evals")?;
            }
            Some(s) if s.starts_with("--max-evals=") => {
                max_evals = parse_positive_usize(&s["--max-evals=".len()..], "--max-evals")?;
            }
            _ => {
                return Err(format!(
                    "unexpected argument `{}` for `minimise`",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    let source = match (run_dir, bundle) {
        (Some(_), Some(_)) => {
            return Err("`minimise`: `--run-dir` and `--bundle` are mutually exclusive".to_owned());
        }
        (Some(d), None) => MinimiseSource::RunDir(d),
        (None, Some(b)) => MinimiseSource::Bundle(b),
        (None, None) => {
            return Err(
                "`minimise` requires either `--run-dir <dir>` or `--bundle <path.json>`".to_owned(),
            );
        }
    };
    let out_dir = out_dir.ok_or_else(|| "`minimise` requires `--out-dir <dir>`".to_owned())?;

    Ok(CliCommand::Minimise {
        source,
        out_dir,
        jobs,
        shrink_ops,
        max_evals,
    })
}

fn parse_matrix_report_args(args: &[OsString]) -> Result<CliCommand, String> {
    let mut profile = "persistence_single".to_owned();
    let mut seeds_spec = "250".to_owned();
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--profile") => profile = take_str(args, &mut i, "--profile")?,
            Some(s) if s.starts_with("--profile=") => {
                profile = s["--profile=".len()..].to_owned();
            }
            Some("--seeds") => seeds_spec = take_str(args, &mut i, "--seeds")?,
            Some(s) if s.starts_with("--seeds=") => {
                seeds_spec = s["--seeds=".len()..].to_owned();
            }
            Some("--json") => json = true,
            _ => {
                return Err(format!(
                    "unexpected argument `{}` for `matrix-report`",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    let seeds = parse_seed_spec(&seeds_spec)?;
    Ok(CliCommand::MatrixReport {
        profile,
        seeds,
        json,
    })
}

fn take_val(args: &[OsString], idx: &mut usize, flag: &str) -> Result<OsString, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for `{flag}`"))
}

fn take_str(args: &[OsString], idx: &mut usize, flag: &str) -> Result<String, String> {
    let val = take_val(args, idx, flag)?;
    val.into_string()
        .map_err(|_| format!("non-UTF-8 value for `{flag}`"))
}

fn parse_positive_u32(raw: &str, flag: &str) -> Result<u32, String> {
    let n: u32 = raw.parse().map_err(|_| format!("invalid {flag} `{raw}`"))?;
    if n == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(n)
}

fn parse_positive_u64(raw: &str, flag: &str) -> Result<u64, String> {
    let n: u64 = raw.parse().map_err(|_| format!("invalid {flag} `{raw}`"))?;
    if n == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(n)
}

fn parse_positive_usize(raw: &str, flag: &str) -> Result<usize, String> {
    let n: usize = raw.parse().map_err(|_| format!("invalid {flag} `{raw}`"))?;
    if n == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(n)
}

/// Top-level CLI entrypoint executed by `main.rs`.
pub fn run_cli(args: &[OsString]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("dst-runner error: {msg}");
            return ExitCode::from(2);
        }
    };

    if matches!(parsed.command, CliCommand::Help) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let paths = match RunnerPaths::discover(&parsed.overrides) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("dst-runner error: {msg}");
            return ExitCode::from(2);
        }
    };
    let timeout = Duration::from_secs(parsed.timeout_secs);

    let result = match parsed.command {
        CliCommand::Help => Ok(ExitCode::SUCCESS),
        CliCommand::Unit => cmd_unit(&paths),
        CliCommand::Smoke {
            io_threads,
            out_dir,
        } => cmd_smoke(&paths, io_threads, out_dir.as_deref(), timeout),
        CliCommand::Run {
            source,
            io_threads,
            out_dir,
            expect_violations,
        } => cmd_run(
            &paths,
            &source,
            io_threads,
            out_dir.as_deref(),
            &expect_violations,
            timeout,
        ),
        CliCommand::Sweep {
            profile,
            seeds,
            jobs,
            out_dir,
            clean_passing,
            io_threads,
        } => cmd_sweep(
            &paths,
            &profile,
            &seeds,
            jobs,
            out_dir.as_deref(),
            clean_passing,
            io_threads,
            timeout,
        ),
        CliCommand::Replay {
            source,
            verify_byte_identical,
            out_dir,
        } => cmd_replay(
            &paths,
            &source,
            verify_byte_identical,
            out_dir.as_deref(),
            timeout,
        ),
        CliCommand::VerifyDeterminism {
            profile,
            seed_a,
            seed_b,
            io_threads,
        } => cmd_verify_determinism(&paths, &profile, seed_a, seed_b, &io_threads, timeout),
        CliCommand::NegControls { only } => cmd_neg_controls(&paths, only.as_deref(), timeout),
        CliCommand::Regressions {
            only,
            expect_violations,
        } => cmd_regressions(&paths, only.as_deref(), &expect_violations, timeout),
        CliCommand::ClusterSuite {
            mode,
            only,
            out_dir,
        } => cmd_cluster_suite(&paths, mode, only.as_deref(), out_dir.as_deref(), timeout),
        CliCommand::Minimise {
            source,
            out_dir,
            jobs,
            shrink_ops,
            max_evals,
        } => cmd_minimise(
            &paths, &source, &out_dir, jobs, shrink_ops, max_evals, timeout,
        ),
        CliCommand::MatrixReport {
            profile,
            seeds,
            json,
        } => cmd_matrix_report(&paths, &profile, &seeds, json),
    };

    match result {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("dst-runner error: {msg}");
            ExitCode::from(2)
        }
    }
}

fn cmd_unit(paths: &RunnerPaths) -> Result<ExitCode, String> {
    let dst_dir = paths.dst_dir();
    let status = Command::new("make")
        .arg("-C")
        .arg(&dst_dir)
        .arg("test")
        .status()
        .map_err(|e| format!("failed to run `make -C {} test`: {e}", dst_dir.display()))?;
    if !status.success() {
        return Ok(ExitCode::from(1));
    }

    let gtests = paths.valkey_unit_gtests_bin();
    if is_executable_file(&gtests) {
        println!("running {} --gtest_filter=DstTraceTest.*", gtests.display());
        let gtest_status = Command::new(&gtests)
            .arg("--gtest_filter=DstTraceTest.*")
            .status()
            .map_err(|e| format!("failed to run `{}`: {e}", gtests.display()))?;
        if !gtest_status.success() {
            return Ok(ExitCode::from(1));
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_smoke(
    paths: &RunnerPaths,
    io_threads: Option<u32>,
    out_dir: Option<&Path>,
    timeout: Duration,
) -> Result<ExitCode, String> {
    let bins = paths.validate_for_shadow()?;
    let profile = paths.load_profile("smoke")?;
    let smoke_seeds = [1001u64, 1002u64];
    let mut all_ok = true;

    for seed in smoke_seeds {
        let generated = generate_run(&GenOptions {
            seed,
            profile: profile.clone(),
            io_threads_override: io_threads,
            duration_ms_override: None,
        })?;
        let seed_out = out_dir.map(|d| d.join(format!("seed_{seed}")));
        let req = RunRequest {
            workload: generated.workload,
            schedule: generated.schedule,
            plugins: generated.plugins,
            planted_bug: generated.planted_bug,
            timeout,
            out_dir: seed_out,
            only_persist_on_failure: false,
            compute_digest: false,
        };
        let out = execute_shadow_run(paths, &bins, &req)?;
        let passed = is_clean_pass(&out);
        print_run_summary(&format!("smoke seed={seed}"), &out, passed);
        if !passed {
            all_ok = false;
        }
    }

    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_run(
    paths: &RunnerPaths,
    source: &RunSource,
    io_threads: Option<u32>,
    out_dir: Option<&Path>,
    expect_violations: &[String],
    timeout: Duration,
) -> Result<ExitCode, String> {
    let bins = paths.validate_for_shadow()?;

    let (workload, mut schedule, plugins, planted_bug, bundle_req, bundle_allowed, label) =
        match source {
            RunSource::ProfileSeed { profile, seed } => {
                let prof = paths.load_profile(profile)?;
                let generated = generate_run(&GenOptions {
                    seed: *seed,
                    profile: prof,
                    io_threads_override: io_threads,
                    duration_ms_override: None,
                })?;
                (
                    generated.workload,
                    generated.schedule,
                    generated.plugins,
                    generated.planted_bug,
                    Vec::new(),
                    Vec::new(),
                    format!("profile={profile} seed={seed}"),
                )
            }
            RunSource::SchedulePath(path) => {
                if path.is_dir() {
                    let loaded = load_run_inputs_from_dir(path)?;
                    let (plugins, planted_bug) = loaded
                        .meta
                        .map(|m| (m.plugins, m.planted_bug))
                        .unwrap_or_default();
                    let req_v = loaded.schedule.expected_violations.clone();
                    (
                        loaded.workload,
                        loaded.schedule,
                        plugins,
                        planted_bug,
                        req_v,
                        Vec::new(),
                        format!("dir={}", path.display()),
                    )
                } else {
                    let bundle = load_scenario_bundle(path)?;
                    let label = format!("bundle={}", bundle.id);
                    (
                        bundle.workload,
                        bundle.schedule,
                        bundle.plugins,
                        bundle.planted_bug,
                        bundle.required_violations,
                        bundle.allowed_extra_violations,
                        label,
                    )
                }
            }
        };

    if let Some(threads) = io_threads {
        apply_io_threads_override(&mut schedule, threads);
    }

    let req = RunRequest {
        workload,
        schedule,
        plugins,
        planted_bug,
        timeout,
        out_dir: out_dir.map(Path::to_path_buf),
        only_persist_on_failure: false,
        compute_digest: false,
    };
    let out = execute_shadow_run(paths, &bins, &req)?;

    let passed = if !expect_violations.is_empty() {
        let fired = collect_fired_invariants(&out);
        let verdict = evaluate_bundle_verdict(&fired, expect_violations, &[], false);
        !out.meta.timed_out && verdict.passed
    } else if !bundle_req.is_empty() {
        let fired = collect_fired_invariants(&out);
        let enforce_allowed = !bundle_allowed.is_empty();
        let verdict =
            evaluate_bundle_verdict(&fired, &bundle_req, &bundle_allowed, enforce_allowed);
        !out.meta.timed_out && verdict.passed
    } else {
        is_clean_pass(&out)
    };

    print_run_summary(&label, &out, passed);
    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

#[allow(clippy::too_many_arguments)]
fn cmd_sweep(
    paths: &RunnerPaths,
    profile_name: &str,
    seeds: &[u64],
    jobs: usize,
    out_dir: Option<&Path>,
    clean_passing: bool,
    io_threads: Option<u32>,
    timeout: Duration,
) -> Result<ExitCode, String> {
    let bins = paths.validate_for_shadow()?;
    let profile = paths.load_profile(profile_name)?;

    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create sweep out_dir `{}`: {e}", dir.display()))?;
    }

    let next_idx = AtomicUsize::new(0);
    let results_lock: Mutex<Vec<(usize, SweepResultEntry, Vec<SometimesAssertion>)>> =
        Mutex::new(Vec::with_capacity(seeds.len()));

    let worker_count = jobs.max(1).min(seeds.len().max(1));

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= seeds.len() {
                    break;
                }
                let seed = seeds[idx];
                let (entry, assertions) = run_single_sweep_seed(
                    paths,
                    &bins,
                    profile_name,
                    &profile,
                    seed,
                    io_threads,
                    out_dir,
                    clean_passing,
                    timeout,
                );
                if let Ok(mut guard) = results_lock.lock() {
                    guard.push((idx, entry, assertions));
                }
            });
        }
    });

    let mut collected = results_lock
        .into_inner()
        .map_err(|_| "sweep worker thread panicked".to_owned())?;
    collected.sort_by_key(|(idx, _, _)| *idx);

    if let Some(dir) = out_dir {
        let results_path = dir.join("results.jsonl");
        let file = File::create(&results_path)
            .map_err(|e| format!("failed to create `{}`: {e}", results_path.display()))?;
        let mut writer = BufWriter::new(file);
        for (_, entry, _) in &collected {
            let line = serde_json::to_string(entry)
                .map_err(|e| format!("failed to serialize sweep result: {e}"))?;
            writeln!(writer, "{line}")
                .map_err(|e| format!("failed writing `{}`: {e}", results_path.display()))?;
        }
        writer
            .flush()
            .map_err(|e| format!("failed flushing `{}`: {e}", results_path.display()))?;
    }

    let mut passed_count = 0usize;
    let mut failed_count = 0usize;
    for (_, entry, _) in &collected {
        if entry.ok {
            passed_count += 1;
        } else {
            failed_count += 1;
            println!(
                "FAIL seed={}: exit={:?} timed_out={} violations={:?} error={:?}",
                entry.seed, entry.shadow_exit_code, entry.timed_out, entry.violations, entry.error
            );
        }
    }

    let merged_assertions = merge_assertions(collected.iter().map(|(_, _, a)| a.as_slice()));
    let per_run_hits: Vec<BTreeSet<String>> = collected
        .iter()
        .map(|(_, entry, _)| entry.sometimes_hits.clone())
        .collect();
    let sometimes_report = evaluate_batch(&merged_assertions, &per_run_hits);

    println!(
        "sweep `{}` complete: total={}, passed={}, failed={}, sometimes_enforced={}, sometimes_passed={}",
        profile_name,
        collected.len(),
        passed_count,
        failed_count,
        sometimes_report.enforced,
        sometimes_report.all_passed
    );
    for chk in &sometimes_report.checks {
        let status = if chk.passed { "PASS" } else { "MISS" };
        println!(
            "  sometimes [{status}] {}: {}/{} hits (required >= {} per 100, enforced={})",
            chk.id, chk.hits, chk.total_runs, chk.min_hits_per_100_seeds, chk.enforced
        );
    }

    if failed_count > 0 {
        Ok(ExitCode::from(1))
    } else if sometimes_report.enforced && !sometimes_report.all_passed {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

#[allow(clippy::too_many_arguments)]
fn run_single_sweep_seed(
    paths: &RunnerPaths,
    bins: &ValidatedShadowBins,
    profile_name: &str,
    profile: &dst_gen::FeatureWorkloadProfile,
    seed: u64,
    io_threads: Option<u32>,
    out_dir: Option<&Path>,
    clean_passing: bool,
    timeout: Duration,
) -> (SweepResultEntry, Vec<SometimesAssertion>) {
    let generated = match generate_run(&GenOptions {
        seed,
        profile: profile.clone(),
        io_threads_override: io_threads,
        duration_ms_override: None,
    }) {
        Ok(g) => g,
        Err(err) => {
            return (
                SweepResultEntry {
                    schema_version: SCHEMA_VERSION_V1,
                    profile: profile_name.to_owned(),
                    seed,
                    io_threads_override: io_threads,
                    ok: false,
                    timed_out: false,
                    shadow_exit_code: None,
                    wall_ms: 0,
                    violations: Vec::new(),
                    safety_violations: 0,
                    liveness_violations: 0,
                    snapshots_verified: 0,
                    client_ops: 0,
                    sometimes_hits: BTreeSet::new(),
                    run_dir: None,
                    error: Some(err),
                },
                Vec::new(),
            );
        }
    };

    let assertions = generated.schedule.sometimes_assertions.clone();
    let rel_run_name = format!("seed_{seed}");
    let seed_out = out_dir.map(|d| d.join(&rel_run_name));

    let req = RunRequest {
        workload: generated.workload,
        schedule: generated.schedule,
        plugins: generated.plugins,
        planted_bug: generated.planted_bug,
        timeout,
        out_dir: seed_out,
        only_persist_on_failure: clean_passing,
        compute_digest: false,
    };

    match execute_shadow_run(paths, bins, &req) {
        Ok(out) => {
            let ok = is_clean_pass(&out);
            let violations: Vec<String> = collect_fired_invariants(&out).into_iter().collect();
            let run_dir = out.persisted_dir.as_ref().map(|_| rel_run_name);
            (
                SweepResultEntry {
                    schema_version: SCHEMA_VERSION_V1,
                    profile: profile_name.to_owned(),
                    seed,
                    io_threads_override: io_threads,
                    ok,
                    timed_out: out.meta.timed_out,
                    shadow_exit_code: out.meta.shadow_exit_code,
                    wall_ms: out.meta.wall_ms,
                    violations,
                    safety_violations: out.report.stats.safety_violations,
                    liveness_violations: out.report.stats.liveness_violations,
                    snapshots_verified: out.report.stats.snapshots_verified,
                    client_ops: out.report.stats.client_ops,
                    sometimes_hits: out.sometimes_hits,
                    run_dir,
                    error: None,
                },
                assertions,
            )
        }
        Err(err) => (
            SweepResultEntry {
                schema_version: SCHEMA_VERSION_V1,
                profile: profile_name.to_owned(),
                seed,
                io_threads_override: io_threads,
                ok: false,
                timed_out: false,
                shadow_exit_code: None,
                wall_ms: 0,
                violations: Vec::new(),
                safety_violations: 0,
                liveness_violations: 0,
                snapshots_verified: 0,
                client_ops: 0,
                sometimes_hits: BTreeSet::new(),
                run_dir: out_dir.map(|_| rel_run_name),
                error: Some(err),
            },
            assertions,
        ),
    }
}

fn cmd_replay(
    paths: &RunnerPaths,
    source: &ReplaySource,
    verify_byte_identical: bool,
    out_dir: Option<&Path>,
    timeout: Duration,
) -> Result<ExitCode, String> {
    let bins = paths.validate_for_shadow()?;

    match source {
        ReplaySource::RunDir(run_dir) => {
            let ok = replay_single_run_dir(
                paths,
                &bins,
                run_dir,
                verify_byte_identical,
                out_dir,
                timeout,
            )?;
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        ReplaySource::ResultsFile(results_path) => {
            let entries = read_sweep_results(results_path)?;
            let base_dir = results_path.parent().unwrap_or_else(|| Path::new("."));
            let failing: Vec<&SweepResultEntry> = entries.iter().filter(|e| !e.ok).collect();
            let targets: Vec<&SweepResultEntry> = if !failing.is_empty() {
                failing
            } else if verify_byte_identical {
                entries.iter().filter(|e| e.run_dir.is_some()).collect()
            } else {
                println!(
                    "replay `{}`: 0 failing runs to reproduce (total entries={})",
                    results_path.display(),
                    entries.len()
                );
                return Ok(ExitCode::SUCCESS);
            };

            let mut all_ok = true;
            for entry in targets {
                let target_out = out_dir.map(|d| d.join(format!("seed_{}", entry.seed)));
                if let Some(ref rel_dir) = entry.run_dir {
                    let full_dir = base_dir.join(rel_dir);
                    if full_dir.is_dir() {
                        let ok = replay_single_run_dir(
                            paths,
                            &bins,
                            &full_dir,
                            verify_byte_identical,
                            target_out.as_deref(),
                            timeout,
                        )?;
                        if !ok {
                            all_ok = false;
                        }
                        continue;
                    }
                }

                // Fallback when run directory was not persisted: regenerate deterministically.
                let profile = paths.load_profile(&entry.profile)?;
                let generated = generate_run(&GenOptions {
                    seed: entry.seed,
                    profile,
                    io_threads_override: entry.io_threads_override,
                    duration_ms_override: None,
                })?;
                let req = RunRequest {
                    workload: generated.workload,
                    schedule: generated.schedule,
                    plugins: generated.plugins,
                    planted_bug: generated.planted_bug,
                    timeout,
                    out_dir: target_out,
                    only_persist_on_failure: false,
                    compute_digest: false,
                };
                let replayed = execute_shadow_run(paths, &bins, &req)?;
                let fired = collect_fired_invariants(&replayed);
                let expected: BTreeSet<String> = entry.violations.iter().cloned().collect();
                let reproduced = if !expected.is_empty() {
                    expected.is_subset(&fired)
                } else {
                    is_clean_pass(&replayed) == entry.ok
                };
                println!(
                    "replay seed={} (regenerated): reproduced={} expected={:?} fired={:?}",
                    entry.seed, reproduced, expected, fired
                );
                if !reproduced {
                    all_ok = false;
                }
            }

            Ok(if all_ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

fn replay_single_run_dir(
    paths: &RunnerPaths,
    bins: &ValidatedShadowBins,
    run_dir: &Path,
    verify_byte_identical: bool,
    out_dir: Option<&Path>,
    timeout: Duration,
) -> Result<bool, String> {
    let loaded = load_run_inputs_from_dir(run_dir)?;
    let (plugins, planted_bug) = loaded
        .meta
        .as_ref()
        .map(|m| (m.plugins.clone(), m.planted_bug.clone()))
        .unwrap_or_default();

    let orig_digest = if verify_byte_identical {
        Some(hash_run_tree(run_dir, None)?)
    } else {
        None
    };

    let req = RunRequest {
        workload: loaded.workload,
        schedule: loaded.schedule.clone(),
        plugins,
        planted_bug,
        timeout,
        out_dir: out_dir.map(Path::to_path_buf),
        only_persist_on_failure: false,
        compute_digest: verify_byte_identical,
    };
    let replayed = execute_shadow_run(paths, bins, &req)?;

    let mut ok = true;
    if let (Some(orig), Some(rep)) = (&orig_digest, &replayed.tree_digest) {
        let diff = diff_trees(orig, rep);
        if !diff.is_identical() {
            eprintln!(
                "replay byte-identical mismatch for `{}`:\n{diff}",
                run_dir.display()
            );
            ok = false;
        }
    }

    let fired = collect_fired_invariants(&replayed);
    if let Some(prior) = &loaded.prior_report {
        if !prior.ok {
            let prior_invs: BTreeSet<String> = prior
                .violations
                .iter()
                .map(|v| v.invariant.clone())
                .collect();
            let reproduced = !replayed.report.ok && prior_invs.is_subset(&fired);
            if !reproduced {
                eprintln!(
                    "replay failed to reproduce prior failure in `{}`: expected {:?}, got {:?}",
                    run_dir.display(),
                    prior_invs,
                    fired
                );
                ok = false;
            }
        } else if !is_clean_pass(&replayed) {
            eprintln!(
                "replay diverged from prior passing run `{}`: fired {:?}",
                run_dir.display(),
                fired
            );
            ok = false;
        }
    } else if !loaded.schedule.expected_violations.is_empty() {
        let verdict =
            evaluate_bundle_verdict(&fired, &loaded.schedule.expected_violations, &[], false);
        if replayed.meta.timed_out || !verdict.passed {
            eprintln!(
                "replay failed to reproduce expected violations in `{}`: missing {:?}",
                run_dir.display(),
                verdict.missing_required
            );
            ok = false;
        }
    } else if !is_clean_pass(&replayed) {
        ok = false;
    }

    print_run_summary(&format!("replay {}", run_dir.display()), &replayed, ok);
    Ok(ok)
}

fn cmd_verify_determinism(
    paths: &RunnerPaths,
    profile_name: &str,
    seed_a: u64,
    seed_b: u64,
    io_threads_list: &[u32],
    timeout: Duration,
) -> Result<ExitCode, String> {
    let bins = paths.validate_for_shadow()?;
    let profile = paths.load_profile(profile_name)?;
    let mut all_ok = true;

    for &threads in io_threads_list {
        let gen_a = generate_run(&GenOptions {
            seed: seed_a,
            profile: profile.clone(),
            io_threads_override: Some(threads),
            duration_ms_override: None,
        })?;
        let gen_b = generate_run(&GenOptions {
            seed: seed_b,
            profile: profile.clone(),
            io_threads_override: Some(threads),
            duration_ms_override: None,
        })?;

        let run_a1 = execute_shadow_run(
            paths,
            &bins,
            &RunRequest {
                workload: gen_a.workload.clone(),
                schedule: gen_a.schedule.clone(),
                plugins: gen_a.plugins.clone(),
                planted_bug: gen_a.planted_bug.clone(),
                timeout,
                out_dir: None,
                only_persist_on_failure: false,
                compute_digest: true,
            },
        )?;
        let run_a2 = execute_shadow_run(
            paths,
            &bins,
            &RunRequest {
                workload: gen_a.workload,
                schedule: gen_a.schedule,
                plugins: gen_a.plugins,
                planted_bug: gen_a.planted_bug,
                timeout,
                out_dir: None,
                only_persist_on_failure: false,
                compute_digest: true,
            },
        )?;
        let run_b = execute_shadow_run(
            paths,
            &bins,
            &RunRequest {
                workload: gen_b.workload,
                schedule: gen_b.schedule,
                plugins: gen_b.plugins,
                planted_bug: gen_b.planted_bug,
                timeout,
                out_dir: None,
                only_persist_on_failure: false,
                compute_digest: true,
            },
        )?;

        let clean = is_clean_pass(&run_a1) && is_clean_pass(&run_a2) && is_clean_pass(&run_b);
        let d_a1 = run_a1
            .tree_digest
            .as_ref()
            .ok_or("missing tree digest for run_a1")?;
        let d_a2 = run_a2
            .tree_digest
            .as_ref()
            .ok_or("missing tree digest for run_a2")?;
        let d_b = run_b
            .tree_digest
            .as_ref()
            .ok_or("missing tree digest for run_b")?;

        match verify_determinism_digests(d_a1, d_a2, d_b) {
            Ok(()) if clean => {
                println!(
                    "PASS verify-determinism profile={profile_name} io-threads={threads} \
                     seed_a={seed_a} seed_b={seed_b} files_hashed={}",
                    d_a1.files.len()
                );
            }
            Ok(()) => {
                eprintln!(
                    "FAIL verify-determinism profile={profile_name} io-threads={threads}: \
                     runs were deterministic but did not pass oracle cleanly \
                     (a1_ok={}, a2_ok={}, b_ok={})",
                    is_clean_pass(&run_a1),
                    is_clean_pass(&run_a2),
                    is_clean_pass(&run_b)
                );
                all_ok = false;
            }
            Err(failure) => {
                eprintln!(
                    "FAIL verify-determinism profile={profile_name} io-threads={threads}: {failure}"
                );
                all_ok = false;
            }
        }
    }

    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_neg_controls(
    paths: &RunnerPaths,
    only: Option<&str>,
    timeout: Duration,
) -> Result<ExitCode, String> {
    let bins = paths.validate_for_shadow()?;
    let bundle_paths = resolve_suite_bundles(paths.list_negative_control_bundles()?, only)?;

    let mut all_ok = true;
    for path in bundle_paths {
        let bundle = load_scenario_bundle(&path)?;
        let req = RunRequest {
            workload: bundle.workload.clone(),
            schedule: bundle.schedule.clone(),
            plugins: bundle.plugins.clone(),
            planted_bug: bundle.planted_bug.clone(),
            timeout,
            out_dir: None,
            only_persist_on_failure: false,
            compute_digest: false,
        };
        let out = execute_shadow_run(paths, &bins, &req)?;
        let fired = collect_fired_invariants(&out);
        let verdict = evaluate_bundle_verdict(
            &fired,
            &bundle.required_violations,
            &bundle.allowed_extra_violations,
            true,
        );
        let passed = !out.meta.timed_out && verdict.passed;
        let status = if passed { "PASS" } else { "FAIL" };
        println!(
            "{status} neg-control `{}`: fired={:?} missing={:?} unexpected={:?} wall_ms={}",
            bundle.id,
            verdict.fired,
            verdict.missing_required,
            verdict.unexpected,
            out.meta.wall_ms
        );
        if !passed {
            all_ok = false;
        }
    }

    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_regressions(
    paths: &RunnerPaths,
    only: Option<&str>,
    expect_violations: &[String],
    timeout: Duration,
) -> Result<ExitCode, String> {
    let bins = paths.validate_for_shadow()?;
    let bundle_paths = resolve_suite_bundles(paths.list_regression_bundles()?, only)?;

    let mut all_ok = true;
    for path in bundle_paths {
        let bundle = load_scenario_bundle(&path)?;
        let req = RunRequest {
            workload: bundle.workload.clone(),
            schedule: bundle.schedule.clone(),
            plugins: bundle.plugins.clone(),
            planted_bug: bundle.planted_bug.clone(),
            timeout,
            out_dir: None,
            only_persist_on_failure: false,
            compute_digest: false,
        };
        let out = execute_shadow_run(paths, &bins, &req)?;
        let fired = collect_fired_invariants(&out);
        let required = if expect_violations.is_empty() {
            bundle.required_violations.as_slice()
        } else {
            expect_violations
        };
        let verdict =
            evaluate_bundle_verdict(&fired, required, &bundle.allowed_extra_violations, false);
        let passed = !out.meta.timed_out && verdict.passed;
        let status = if passed { "PASS" } else { "FAIL" };
        println!(
            "{status} regression `{}`: fired={:?} missing={:?} wall_ms={}",
            bundle.id, verdict.fired, verdict.missing_required, out.meta.wall_ms
        );
        if !passed {
            all_ok = false;
        }
    }

    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_cluster_suite(
    paths: &RunnerPaths,
    mode: ClusterSuiteMode,
    only: Option<&str>,
    out_dir: Option<&Path>,
    timeout: Duration,
) -> Result<ExitCode, String> {
    let bins = paths.validate_for_shadow()?;

    let mut total = 0usize;
    let mut passed_count = 0usize;
    let mut failed_count = 0usize;

    let mut run_section = |label: &str,
                           files: Vec<PathBuf>,
                           enforce_allowed_set: bool,
                           conformance_mode: bool|
     -> Result<(), String> {
        let selected = if mode == ClusterSuiteMode::All && only.is_some() {
            match resolve_suite_bundles(files, only) {
                Ok(v) => v,
                Err(_) => return Ok(()),
            }
        } else {
            resolve_suite_bundles(files, only)?
        };

        for path in selected {
            let bundle = load_scenario_bundle(&path)?;
            let run_out = out_dir.map(|base| base.join(&bundle.id));
            let req = RunRequest {
                workload: bundle.workload.clone(),
                schedule: bundle.schedule.clone(),
                plugins: bundle.plugins.clone(),
                planted_bug: bundle.planted_bug.clone(),
                timeout,
                out_dir: run_out,
                only_persist_on_failure: false,
                compute_digest: false,
            };
            let out = execute_shadow_run(paths, &bins, &req)?;
            let fired = collect_fired_invariants(&out);
            let verdict = if conformance_mode {
                evaluate_bundle_verdict(&fired, &[], &[], true)
            } else {
                evaluate_bundle_verdict(
                    &fired,
                    &bundle.required_violations,
                    &bundle.allowed_extra_violations,
                    enforce_allowed_set,
                )
            };
            let passed = if conformance_mode {
                is_clean_pass(&out) && verdict.passed
            } else {
                !out.meta.timed_out && verdict.passed
            };
            total += 1;
            if passed {
                passed_count += 1;
            } else {
                failed_count += 1;
            }
            let status = if passed { "PASS" } else { "FAIL" };
            if conformance_mode {
                println!(
                    "{status} {label} `{}`: fired={:?} violations={} timed_out={} shadow_exit={:?} wall_ms={}",
                    bundle.id,
                    verdict.fired,
                    out.report.violations.len(),
                    out.meta.timed_out,
                    out.meta.shadow_exit_code,
                    out.meta.wall_ms
                );
                if !passed {
                    for v in out.report.violations.iter().take(6) {
                        println!("  - [{}] {}", v.invariant, v.message);
                    }
                    if out.report.violations.len() > 6 {
                        println!(
                            "  - ... and {} more violation(s)",
                            out.report.violations.len() - 6
                        );
                    }
                }
            } else {
                println!(
                    "{status} {label} `{}`: fired={:?} missing={:?} unexpected={:?} wall_ms={}",
                    bundle.id,
                    verdict.fired,
                    verdict.missing_required,
                    verdict.unexpected,
                    out.meta.wall_ms
                );
            }
        }
        Ok(())
    };

    match mode {
        ClusterSuiteMode::Conformance => {
            run_section(
                "cluster-conformance",
                paths.list_cluster_conformance_bundles()?,
                true,
                true,
            )?;
        }
        ClusterSuiteMode::NegControls => {
            run_section(
                "cluster-neg-control",
                paths.list_cluster_negative_control_bundles()?,
                true,
                false,
            )?;
        }
        ClusterSuiteMode::Regressions => {
            run_section(
                "cluster-regression",
                paths.list_cluster_regression_bundles()?,
                false,
                false,
            )?;
        }
        ClusterSuiteMode::All => {
            run_section(
                "cluster-conformance",
                paths.list_cluster_conformance_bundles()?,
                true,
                true,
            )?;
            run_section(
                "cluster-neg-control",
                paths.list_cluster_negative_control_bundles()?,
                true,
                false,
            )?;
            run_section(
                "cluster-regression",
                paths.list_cluster_regression_bundles()?,
                false,
                false,
            )?;
            if total == 0 {
                if let Some(filter) = only {
                    return Err(format!(
                        "no cluster suite bundle matched `{filter}` across conformance/neg-controls/regressions"
                    ));
                }
            }
        }
    }

    let mode_name = match mode {
        ClusterSuiteMode::Conformance => "conformance",
        ClusterSuiteMode::NegControls => "neg-controls",
        ClusterSuiteMode::Regressions => "regressions",
        ClusterSuiteMode::All => "all",
    };
    println!("cluster-suite ({mode_name}): {passed_count}/{total} passed, {failed_count} failed");

    Ok(if failed_count == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_minimise(
    paths: &RunnerPaths,
    source: &MinimiseSource,
    out_dir: &Path,
    jobs: usize,
    shrink_ops: bool,
    max_evals: usize,
    timeout: Duration,
) -> Result<ExitCode, String> {
    let bins = paths.validate_for_shadow()?;

    let (workload, schedule, plugins, planted_bug, base_id, base_desc) = match source {
        MinimiseSource::RunDir(dir) => {
            let loaded = load_run_inputs_from_dir(dir)?;
            let (plugins, planted_bug) = loaded
                .meta
                .map(|m| (m.plugins, m.planted_bug))
                .unwrap_or_default();
            let id = format!("minimised_{}", loaded.schedule.scenario);
            let desc = format!("Minimised failure from {}", dir.display());
            (
                loaded.workload,
                loaded.schedule,
                plugins,
                planted_bug,
                id,
                desc,
            )
        }
        MinimiseSource::Bundle(path) => {
            let bundle = load_scenario_bundle(path)?;
            (
                bundle.workload,
                bundle.schedule,
                bundle.plugins,
                bundle.planted_bug,
                format!("minimised_{}", bundle.id),
                format!("Minimised from bundle `{}`", bundle.id),
            )
        }
    };

    let evaluator = ShadowEvaluator {
        paths: paths.clone(),
        bins,
        plugins: plugins.clone(),
        planted_bug: planted_bug.clone(),
        timeout,
    };

    let cfg = MinimiseConfig {
        jobs: jobs.max(1),
        shrink_ops,
        max_evals: max_evals.max(1),
        ..MinimiseConfig::default()
    };

    let result = minimise(&workload, &schedule, &evaluator, &cfg)?;

    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create `{}`: {e}", out_dir.display()))?;
    write_pretty_json(&out_dir.join("workload.json"), &result.workload)?;
    write_pretty_json(&out_dir.join("fault_schedule.json"), &result.schedule)?;
    write_pretty_json(&out_dir.join("minimise_summary.json"), &result.summary)?;

    let minimised_bundle = ScenarioBundle {
        schema_version: SCHEMA_VERSION_V1,
        id: base_id,
        description: base_desc,
        plugins,
        planted_bug,
        required_violations: vec![result.summary.signature.invariant.clone()],
        allowed_extra_violations: Vec::new(),
        workload: result.workload,
        schedule: result.schedule,
    };
    write_pretty_json(&out_dir.join("minimised_bundle.json"), &minimised_bundle)?;

    println!(
        "minimise complete: invariant={} atoms={}->{} stop_time_ms={}->{} evals={} cache_hits={} confirmed={}",
        result.summary.signature.invariant,
        result.summary.initial_atoms,
        result.summary.final_atoms,
        result.summary.initial_stop_time_ms,
        result.summary.final_stop_time_ms,
        result.summary.evals_run,
        result.summary.cache_hits,
        result.summary.deterministic_confirmed
    );

    Ok(ExitCode::SUCCESS)
}

fn cmd_matrix_report(
    paths: &RunnerPaths,
    profile_name: &str,
    seeds: &[u64],
    json: bool,
) -> Result<ExitCode, String> {
    let profile = paths.load_profile(profile_name)?;
    let report = compute_pairwise_matrix(&profile, seeds)?;

    if json {
        let encoded = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize matrix report: {e}"))?;
        println!("{encoded}");
    } else {
        println!(
            "matrix-report profile=`{}` seeds={} covered={}/{} uncovered={}",
            report.profile_id,
            report.seed_count,
            report.covered_pairs,
            report.total_pairs,
            report.uncovered_pairs.len()
        );
        for pair in &report.uncovered_pairs {
            println!("  uncovered: {pair}");
        }
    }

    Ok(if report.uncovered_pairs.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn resolve_suite_bundles(
    all_files: Vec<PathBuf>,
    only: Option<&str>,
) -> Result<Vec<PathBuf>, String> {
    let Some(filter) = only else {
        if all_files.is_empty() {
            return Err("no scenario bundle `.json` files found in suite directory".to_owned());
        }
        return Ok(all_files);
    };

    let direct = Path::new(filter);
    if direct.is_file() {
        return Ok(vec![direct.to_path_buf()]);
    }

    let mut matched = Vec::new();
    for path in all_files {
        let file_match = path.file_name().and_then(|s| s.to_str()) == Some(filter)
            || path.file_stem().and_then(|s| s.to_str()) == Some(filter);
        if file_match {
            matched.push(path);
            continue;
        }
        if let Ok(bundle) = load_scenario_bundle(&path) {
            if bundle.id == filter {
                matched.push(path);
            }
        }
    }

    if matched.is_empty() {
        return Err(format!("no scenario bundle matched `{filter}`"));
    }
    Ok(matched)
}

fn apply_io_threads_override(schedule: &mut FaultSchedule, io_threads: u32) {
    for node in &mut schedule.topology.nodes {
        node.valkey_config
            .insert("io-threads".to_owned(), vec![io_threads.to_string()]);
    }
}

fn collect_fired_invariants(out: &RunOutput) -> BTreeSet<String> {
    out.report
        .violations
        .iter()
        .map(|v| v.invariant.to_owned())
        .collect()
}

fn is_clean_pass(out: &RunOutput) -> bool {
    !out.meta.timed_out && out.meta.shadow_exit_code == Some(0) && out.report.ok
}

fn print_run_summary(label: &str, out: &RunOutput, passed: bool) {
    let status = if passed { "PASS" } else { "FAIL" };
    let invs: Vec<String> = collect_fired_invariants(out).into_iter().collect();
    println!(
        "{status} {label}: shadow_exit={:?} timed_out={} ops={} snapshots={} violations={:?} wall_ms={}",
        out.meta.shadow_exit_code,
        out.meta.timed_out,
        out.report.stats.client_ops,
        out.report.stats.snapshots_verified,
        invs,
        out.meta.wall_ms
    );
}

fn read_sweep_results(path: &Path) -> Result<Vec<SweepResultEntry>, String> {
    let file = File::open(path).map_err(|e| format!("failed to open `{}`: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut line_no = 0usize;
    let mut entries = Vec::new();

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
        let entry: SweepResultEntry = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSONL in `{}` line {line_no}: {e}", path.display()))?;
        entries.push(entry);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_subcommands_and_global_flags() {
        let p = parse_args(&os_args(&[
            "--repo-root",
            "/tmp/repo",
            "--timeout-secs",
            "120",
            "run",
            "--profile",
            "smoke",
            "--seed",
            "42",
            "--io-threads",
            "2",
            "--expect-violation",
            "AckedDurable",
            "--expect-violation=Linearizable",
        ]))
        .unwrap();
        assert_eq!(p.overrides.repo_root, Some(PathBuf::from("/tmp/repo")));
        assert_eq!(p.timeout_secs, 120);
        assert_eq!(
            p.command,
            CliCommand::Run {
                source: RunSource::ProfileSeed {
                    profile: "smoke".to_owned(),
                    seed: 42
                },
                io_threads: Some(2),
                out_dir: None,
                expect_violations: vec!["AckedDurable".to_owned(), "Linearizable".to_owned()],
            }
        );

        let u = parse_args(&os_args(&["unit"])).unwrap();
        assert_eq!(u.command, CliCommand::Unit);

        let sm = parse_args(&os_args(&["smoke"])).unwrap();
        assert_eq!(
            sm.command,
            CliCommand::Smoke {
                io_threads: None,
                out_dir: None
            }
        );

        let min = parse_args(&os_args(&[
            "minimise",
            "--bundle",
            "suites/regressions/bug.json",
            "--out-dir",
            "/tmp/min",
            "--jobs",
            "8",
            "--no-shrink-ops",
            "--max-evals",
            "75",
        ]))
        .unwrap();
        assert_eq!(
            min.command,
            CliCommand::Minimise {
                source: MinimiseSource::Bundle(PathBuf::from("suites/regressions/bug.json")),
                out_dir: PathBuf::from("/tmp/min"),
                jobs: 8,
                shrink_ops: false,
                max_evals: 75,
            }
        );

        let mat = parse_args(&os_args(&[
            "matrix-report",
            "--profile",
            "persistence_single",
            "--seeds",
            "10..15",
            "--json",
        ]))
        .unwrap();
        assert_eq!(
            mat.command,
            CliCommand::MatrixReport {
                profile: "persistence_single".to_owned(),
                seeds: vec![10, 11, 12, 13, 14],
                json: true,
            }
        );
    }

    #[test]
    fn parses_flag_aliases_equivalently_to_subcommands() {
        let det = parse_args(&os_args(&[
            "--verify-determinism",
            "--profile",
            "aof_crash",
            "--seed-a",
            "2001",
            "--seed-b",
            "2002",
            "--io-threads",
            "1,4",
        ]))
        .unwrap();
        assert_eq!(
            det.command,
            CliCommand::VerifyDeterminism {
                profile: "aof_crash".to_owned(),
                seed_a: 2001,
                seed_b: 2002,
                io_threads: vec![1, 4],
            }
        );

        let det_default = parse_args(&os_args(&["--verify-determinism"])).unwrap();
        assert_eq!(
            det_default.command,
            CliCommand::VerifyDeterminism {
                profile: "smoke".to_owned(),
                seed_a: 1001,
                seed_b: 1002,
                io_threads: vec![1, 2, 4],
            }
        );

        let nc = parse_args(&os_args(&[
            "--neg-controls",
            "--only",
            "negctl_permanent_stall",
        ]))
        .unwrap();
        assert_eq!(
            nc.command,
            CliCommand::NegControls {
                only: Some("negctl_permanent_stall".to_owned()),
            }
        );

        let reg_all = parse_args(&os_args(&["--regressions"])).unwrap();
        assert_eq!(
            reg_all.command,
            CliCommand::Regressions {
                only: None,
                expect_violations: Vec::new(),
            }
        );

        let reg_one = parse_args(&os_args(&[
            "--regression",
            "stock_bug2_manifest_fsync_dir_eio",
            "--expect-violation",
            "PersistenceIntegrity",
        ]))
        .unwrap();
        assert_eq!(
            reg_one.command,
            CliCommand::Regressions {
                only: Some("stock_bug2_manifest_fsync_dir_eio".to_owned()),
                expect_violations: vec!["PersistenceIntegrity".to_owned()],
            }
        );

        let sw = parse_args(&os_args(&[
            "--profile",
            "persistence_single",
            "--seeds",
            "5",
            "--jobs",
            "4",
            "--clean-passing",
        ]))
        .unwrap();
        assert_eq!(
            sw.command,
            CliCommand::Sweep {
                profile: "persistence_single".to_owned(),
                seeds: vec![1, 2, 3, 4, 5],
                jobs: 4,
                out_dir: None,
                clean_passing: true,
                io_threads: None,
            }
        );

        let rep_dir = parse_args(&os_args(&[
            "--replay",
            "/tmp/failed-run",
            "--verify-byte-identical",
        ]))
        .unwrap();
        assert_eq!(
            rep_dir.command,
            CliCommand::Replay {
                source: ReplaySource::RunDir(PathBuf::from("/tmp/failed-run")),
                verify_byte_identical: true,
                out_dir: None,
            }
        );

        let rep_jsonl = parse_args(&os_args(&["--replay=/tmp/sweep/results.jsonl"])).unwrap();
        assert_eq!(
            rep_jsonl.command,
            CliCommand::Replay {
                source: ReplaySource::ResultsFile(PathBuf::from("/tmp/sweep/results.jsonl")),
                verify_byte_identical: false,
                out_dir: None,
            }
        );

        let cs_default = parse_args(&os_args(&["cluster-suite"])).unwrap();
        assert_eq!(
            cs_default.command,
            CliCommand::ClusterSuite {
                mode: ClusterSuiteMode::Conformance,
                only: None,
                out_dir: None,
            }
        );

        let cs_alias = parse_args(&os_args(&[
            "--cluster-suite",
            "--mode=all",
            "--only",
            "cv2_no_partitioned_reboot_writes",
            "--out-dir",
            "/tmp/cv2-out",
        ]))
        .unwrap();
        assert_eq!(
            cs_alias.command,
            CliCommand::ClusterSuite {
                mode: ClusterSuiteMode::All,
                only: Some("cv2_no_partitioned_reboot_writes".to_owned()),
                out_dir: Some(PathBuf::from("/tmp/cv2-out")),
            }
        );
    }

    #[test]
    fn evaluate_bundle_verdict_enforces_required_and_allowed_extra() {
        let required = vec!["AckedDurable".to_owned()];
        let allowed = vec!["Linearizable".to_owned(), "NoLostVisibility".to_owned()];

        let ok_fired: BTreeSet<String> = ["AckedDurable", "Linearizable"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let v_ok = evaluate_bundle_verdict(&ok_fired, &required, &allowed, true);
        assert!(v_ok.passed);

        let unexpected_fired: BTreeSet<String> = ["AckedDurable", "HistoryIntegrity"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let v_unexp = evaluate_bundle_verdict(&unexpected_fired, &required, &allowed, true);
        assert!(!v_unexp.passed);
        assert_eq!(v_unexp.unexpected, vec!["HistoryIntegrity".to_owned()]);

        let missing_fired: BTreeSet<String> =
            ["Linearizable"].into_iter().map(str::to_owned).collect();
        let v_miss = evaluate_bundle_verdict(&missing_fired, &required, &allowed, true);
        assert!(!v_miss.passed);
        assert_eq!(v_miss.missing_required, vec!["AckedDurable".to_owned()]);
    }

    #[test]
    fn seed_spec_parser_handles_count_and_ranges() {
        assert_eq!(parse_seed_spec("3").unwrap(), vec![1, 2, 3]);
        assert_eq!(parse_seed_spec("100..103").unwrap(), vec![100, 101, 102]);
        assert_eq!(parse_seed_spec("100..=102").unwrap(), vec![100, 101, 102]);
        assert!(parse_seed_spec("0").is_err());
        assert!(parse_seed_spec("10..10").is_err());
        assert!(parse_seed_spec("10..5").is_err());
    }
}
