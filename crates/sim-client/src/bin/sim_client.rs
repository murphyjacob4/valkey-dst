// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Thin CLI entrypoint for the deterministic Valkey DST simulation client (`sim_client`).

use sim_client::engine::{run_sim_client, OriginMode, SimClientConfig};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> &'static str {
    "usage: sim_client --workload <path> --out-dir <dir> --ctl-dir <dir> \
     [--schedule <path>] [--simdisk-ctrl <ip:port|none>] [--origin-ns <ns|now>]"
}

fn parse_args() -> Result<SimClientConfig, String> {
    let mut args = env::args().skip(1);
    let mut workload_path: Option<PathBuf> = None;
    let mut schedule_path: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut ctl_dir: Option<PathBuf> = None;
    let mut simdisk_ctrl_override: Option<Option<SocketAddr>> = None;
    let mut origin_override = OriginMode::Auto;

    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--help" | "-h" => return Err(usage().to_owned()),
            "--workload" => {
                let v = args.next().ok_or("--workload requires a path")?;
                workload_path = Some(PathBuf::from(v));
            }
            "--schedule" => {
                let v = args.next().ok_or("--schedule requires a path")?;
                schedule_path = Some(PathBuf::from(v));
            }
            "--out-dir" => {
                let v = args.next().ok_or("--out-dir requires a directory")?;
                out_dir = Some(PathBuf::from(v));
            }
            "--ctl-dir" => {
                let v = args.next().ok_or("--ctl-dir requires a directory")?;
                ctl_dir = Some(PathBuf::from(v));
            }
            "--simdisk-ctrl" => {
                let v = args
                    .next()
                    .ok_or("--simdisk-ctrl requires <ip:port|none>")?;
                if v.eq_ignore_ascii_case("none") {
                    simdisk_ctrl_override = Some(None);
                } else {
                    let addr: SocketAddr = v
                        .parse()
                        .map_err(|e| format!("invalid --simdisk-ctrl `{v}`: {e}"))?;
                    simdisk_ctrl_override = Some(Some(addr));
                }
            }
            "--origin-ns" => {
                let v = args.next().ok_or("--origin-ns requires <ns|now>")?;
                if v.eq_ignore_ascii_case("now") {
                    origin_override = OriginMode::Now;
                } else {
                    let ns: i64 = v
                        .parse()
                        .map_err(|e| format!("invalid --origin-ns `{v}`: {e}"))?;
                    origin_override = OriginMode::FixedNs(ns);
                }
            }
            other => return Err(format!("unknown argument `{other}`\n{}", usage())),
        }
    }

    let workload_path = workload_path.ok_or_else(|| format!("missing --workload\n{}", usage()))?;
    let out_dir = out_dir.ok_or_else(|| format!("missing --out-dir\n{}", usage()))?;
    let ctl_dir = ctl_dir.unwrap_or_else(|| out_dir.join("ctl"));

    Ok(SimClientConfig {
        workload_path,
        schedule_path,
        out_dir,
        ctl_dir,
        simdisk_ctrl_override,
        origin_override,
    })
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("sim_client: {msg}");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = run_sim_client(&cfg) {
        eprintln!("sim_client error: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
