// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Standalone `simdisk_server` binary serving binary POSIX RPCs (`:19001`) and JSONL
//! control/subscription commands (`:19002`).

use simdisk::server::{SimDiskServer, SimDiskServerConfig};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() {
    // SAFETY: handle_shutdown_signal performs only an async-signal-safe atomic store.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

fn parse_args() -> Result<SimDiskServerConfig, String> {
    let mut data_addr: SocketAddr = "127.0.0.1:19001"
        .parse()
        .map_err(|e| format!("invalid default data_addr: {e}"))?;
    let mut ctrl_addr: SocketAddr = "127.0.0.1:19002"
        .parse()
        .map_err(|e| format!("invalid default ctrl_addr: {e}"))?;
    let mut history_file: Option<PathBuf> = None;
    let mut snapshots_dir = PathBuf::from("snapshots");
    let mut seed: u64 = 1;
    let mut ready_file: Option<PathBuf> = None;
    let mut seed_dir: Option<PathBuf> = None;

    let mut args = env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--data-addr" => {
                let val = args.next().ok_or("--data-addr requires an argument")?;
                data_addr = val
                    .parse()
                    .map_err(|e| format!("invalid --data-addr '{val}': {e}"))?;
            }
            "--ctrl-addr" => {
                let val = args.next().ok_or("--ctrl-addr requires an argument")?;
                ctrl_addr = val
                    .parse()
                    .map_err(|e| format!("invalid --ctrl-addr '{val}': {e}"))?;
            }
            "--history-file" => {
                let val = args.next().ok_or("--history-file requires an argument")?;
                history_file = Some(PathBuf::from(val));
            }
            "--snapshots-dir" => {
                let val = args.next().ok_or("--snapshots-dir requires an argument")?;
                snapshots_dir = PathBuf::from(val);
            }
            "--seed" => {
                let val = args.next().ok_or("--seed requires an argument")?;
                seed = val
                    .parse()
                    .map_err(|e| format!("invalid --seed '{val}': {e}"))?;
            }
            "--ready-file" => {
                let val = args.next().ok_or("--ready-file requires an argument")?;
                ready_file = Some(PathBuf::from(val));
            }
            "--seed-dir" => {
                let val = args.next().ok_or("--seed-dir requires an argument")?;
                seed_dir = Some(PathBuf::from(val));
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: simdisk_server [--data-addr IP:PORT] [--ctrl-addr IP:PORT] \
                     [--history-file PATH] [--snapshots-dir DIR] [--seed U64] \
                     [--ready-file PATH] [--seed-dir DIR]"
                );
                process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(SimDiskServerConfig {
        data_addr,
        ctrl_addr,
        history_file,
        snapshots_dir,
        seed,
        ready_file,
        seed_dir,
    })
}

fn main() {
    install_signal_handlers();
    let config = match parse_args() {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("simdisk_server: {msg}");
            process::exit(2);
        }
    };

    let mut server = match SimDiskServer::bind(config) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("simdisk_server: bind failed: {e}");
            process::exit(1);
        }
    };

    // Run loop polling shutdown flag on EINTR (zero idle wakeups under Shadow).
    if let Err(e) = server.run_until(&SHUTDOWN_REQUESTED, -1) {
        eprintln!("simdisk_server: fatal poll error: {e}");
        process::exit(1);
    }
}
