// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! CLI binary `dst-oracle`: offline post-run correctness checker for Valkey DST runs.

use dst_oracle::{
    check_run_dir_with_projection, default_plugin_registry, emit_protocol_events, CheckReport,
    OracleConfig, OracleError,
};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
Usage:
  dst-oracle check <run_dir> \\
    --valkey-bin-dir <path/to/src> \\
    [--preload-shim-dir <path/to/c/build>] \\
    [--plugin <plugin_id>]* \\
    [--emit-protocol-events <out.jsonl>] \\
    [--json]

  dst-oracle project-lean --run-dir <run_dir> --out <out.jsonl>

Exit codes:
  0  Run passed with zero invariant violations
  1  One or more safety or liveness invariant violations detected
  2  Invocation or infrastructure error (missing binaries, unknown plugin, unreadable run dir)";

enum Command {
    Check {
        run_dir: PathBuf,
        config: OracleConfig,
        emit_protocol_events: Option<PathBuf>,
        json: bool,
    },
    ProjectLean {
        run_dir: PathBuf,
        out_path: PathBuf,
    },
    Help,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("dst-oracle error: {err}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, OracleError> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match parse_args(&args)? {
        Command::Help => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        Command::ProjectLean { run_dir, out_path } => {
            let count = emit_protocol_events(&run_dir, &out_path)?;
            println!(
                "projected {count} protocol events to {}",
                out_path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Check {
            run_dir,
            config,
            emit_protocol_events,
            json,
        } => {
            let registry = default_plugin_registry();
            let (report, _) = check_run_dir_with_projection(
                &run_dir,
                &config,
                &registry,
                emit_protocol_events.as_deref(),
            )?;

            if json {
                let encoded = serde_json::to_string_pretty(&report)
                    .map_err(|err| OracleError::CliUsage(err.to_string()))?;
                println!("{encoded}");
            } else {
                print_human_report(&report);
            }

            if report.ok {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
    }
}

fn parse_args(args: &[OsString]) -> Result<Command, OracleError> {
    let Some(first) = args.first().and_then(|s| s.to_str()) else {
        return Err(OracleError::CliUsage(format!(
            "missing subcommand\n\n{USAGE}"
        )));
    };

    match first {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "check" => parse_check_args(&args[1..]),
        "project-lean" => parse_project_lean_args(&args[1..]),
        other => Err(OracleError::CliUsage(format!(
            "unknown subcommand `{other}`\n\n{USAGE}"
        ))),
    }
}

fn take_flag_value(
    args: &[OsString],
    idx: &mut usize,
    flag: &str,
) -> Result<OsString, OracleError> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| OracleError::CliUsage(format!("missing value for `{flag}`")))
}

fn parse_check_args(args: &[OsString]) -> Result<Command, OracleError> {
    let mut run_dir: Option<PathBuf> = None;
    let mut valkey_bin_dir: Option<PathBuf> = None;
    let mut preload_shim_dir: Option<PathBuf> = None;
    let mut enabled_plugins: Vec<String> = Vec::new();
    let mut emit_protocol_events: Option<PathBuf> = None;
    let mut json = false;

    let mut i = 0usize;
    while i < args.len() {
        let raw = &args[i];
        let as_str = raw.to_str();
        match as_str {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("--json") => {
                json = true;
            }
            Some("--valkey-bin-dir") => {
                valkey_bin_dir = Some(PathBuf::from(take_flag_value(
                    args,
                    &mut i,
                    "--valkey-bin-dir",
                )?));
            }
            Some("--preload-shim-dir") => {
                preload_shim_dir = Some(PathBuf::from(take_flag_value(
                    args,
                    &mut i,
                    "--preload-shim-dir",
                )?));
            }
            Some("--plugin") => {
                let val = take_flag_value(args, &mut i, "--plugin")?;
                let s = val.into_string().map_err(|_| {
                    OracleError::CliUsage("--plugin value must be valid UTF-8".to_owned())
                })?;
                enabled_plugins.push(s);
            }
            Some("--emit-protocol-events") => {
                emit_protocol_events = Some(PathBuf::from(take_flag_value(
                    args,
                    &mut i,
                    "--emit-protocol-events",
                )?));
            }
            Some(s) if s.starts_with("--valkey-bin-dir=") => {
                valkey_bin_dir = Some(PathBuf::from(&s["--valkey-bin-dir=".len()..]));
            }
            Some(s) if s.starts_with("--preload-shim-dir=") => {
                preload_shim_dir = Some(PathBuf::from(&s["--preload-shim-dir=".len()..]));
            }
            Some(s) if s.starts_with("--plugin=") => {
                enabled_plugins.push(s["--plugin=".len()..].to_owned());
            }
            Some(s) if s.starts_with("--emit-protocol-events=") => {
                emit_protocol_events = Some(PathBuf::from(&s["--emit-protocol-events=".len()..]));
            }
            Some(s) if s.starts_with('-') => {
                return Err(OracleError::CliUsage(format!("unknown flag `{s}`")));
            }
            _ => {
                if run_dir.is_none() {
                    run_dir = Some(PathBuf::from(raw));
                } else {
                    return Err(OracleError::CliUsage(format!(
                        "unexpected extra positional argument `{}`",
                        raw.to_string_lossy()
                    )));
                }
            }
        }
        i += 1;
    }

    let run_dir = run_dir
        .ok_or_else(|| OracleError::CliUsage(format!("missing required <run_dir>\n\n{USAGE}")))?;
    let valkey_bin_dir = valkey_bin_dir.ok_or_else(|| {
        OracleError::CliUsage(format!(
            "missing required --valkey-bin-dir <path/to/src>\n\n{USAGE}"
        ))
    })?;

    Ok(Command::Check {
        run_dir,
        config: OracleConfig {
            valkey_bin_dir: Some(valkey_bin_dir),
            preload_shim_dir,
            verify_snapshots: true,
            enabled_plugins,
        },
        emit_protocol_events,
        json,
    })
}

fn parse_project_lean_args(args: &[OsString]) -> Result<Command, OracleError> {
    let mut run_dir: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let raw = &args[i];
        match raw.to_str() {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("--run-dir") => {
                run_dir = Some(PathBuf::from(take_flag_value(args, &mut i, "--run-dir")?));
            }
            Some("--out") => {
                out_path = Some(PathBuf::from(take_flag_value(args, &mut i, "--out")?));
            }
            Some(s) if s.starts_with("--run-dir=") => {
                run_dir = Some(PathBuf::from(&s["--run-dir=".len()..]));
            }
            Some(s) if s.starts_with("--out=") => {
                out_path = Some(PathBuf::from(&s["--out=".len()..]));
            }
            Some(s) => {
                return Err(OracleError::CliUsage(format!(
                    "unexpected argument `{s}` for project-lean"
                )));
            }
            None => {
                return Err(OracleError::CliUsage(
                    "non-UTF-8 argument for project-lean".to_owned(),
                ));
            }
        }
        i += 1;
    }

    let run_dir = run_dir
        .ok_or_else(|| OracleError::CliUsage("project-lean requires --run-dir <dir>".to_owned()))?;
    let out_path = out_path
        .ok_or_else(|| OracleError::CliUsage("project-lean requires --out <path>".to_owned()))?;

    Ok(Command::ProjectLean { run_dir, out_path })
}

fn print_human_report(report: &CheckReport) {
    let status = if report.ok { "PASS" } else { "FAIL" };
    println!(
        "dst-oracle {status}: {} (ops={}, nodes={}, eus={}, snapshots={}, safety_violations={}, liveness_violations={})",
        report.run_dir.display(),
        report.stats.client_ops,
        report.stats.node_count,
        report.stats.execution_units,
        report.stats.snapshots_verified,
        report.stats.safety_violations,
        report.stats.liveness_violations,
    );
    for (idx, v) in report.violations.iter().enumerate() {
        println!(
            "  [{idx}] [{:?}] {}: {} (node={:?}, op_id={:?}, eu={:?})",
            v.category, v.invariant, v.message, v.node_id, v.op_id, v.eu_id
        );
    }
}
