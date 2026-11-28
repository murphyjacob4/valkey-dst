// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `ProcessCrash` safety invariant (Finding #8): detects unexpected signals, uncorroborated
//! non-zero self-exits, and sanitizer/assertion/crash markers in server stderr logs.

use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use dst_schema::{SimDiskPhase, SupervisorEventKind, SupervisorEventRecord};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};

const ERRNO_EIO: i32 = 5;
const ERRNO_ENOSPC: i32 = 28;

const CRASH_STDERR_MARKERS: &[&str] = &[
    "AddressSanitizer",
    "UndefinedBehaviorSanitizer",
    "=== ASSERTION FAILED ===",
    "SIGSEGV",
    "SIGABRT",
    "PANIC",
];

/// Audits supervisor lifecycle events and server stderr logs for unexpected crashes.
pub struct ProcessCrash;

impl Invariant for ProcessCrash {
    fn name(&self) -> &'static str {
        "ProcessCrash"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        for (node_id, events) in &ctx.run.supervisor_events {
            let mut spawn_t_by_boot: BTreeMap<u32, u64> = BTreeMap::new();
            for ev in events {
                if ev.event == SupervisorEventKind::BootSpawn {
                    spawn_t_by_boot
                        .entry(ev.boot_id)
                        .and_modify(|t| *t = (*t).min(ev.t_us))
                        .or_insert(ev.t_us);
                }
            }

            for ev in events {
                match ev.event {
                    SupervisorEventKind::UnexpectedSignal => {
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "node `{node_id}` boot_id={} pid={} terminated by unexpected signal {:?}",
                                ev.boot_id, ev.pid, ev.signal
                            ),
                            node_id: Some(node_id.clone()),
                            op_id: None,
                            eu_id: None,
                            evidence: serde_json::json!({
                                "boot_id": ev.boot_id,
                                "pid": ev.pid,
                                "t_us": ev.t_us,
                                "signal": ev.signal,
                                "expected": ev.expected,
                            }),
                        });
                    }
                    SupervisorEventKind::SelfExit => {
                        if ev.exit_code == Some(0) || ev.expected {
                            continue;
                        }
                        if is_corroborated_disk_error_exit(ctx, node_id, ev, &spawn_t_by_boot) {
                            continue;
                        }
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "node `{node_id}` boot_id={} pid={} exited abnormally with code {:?} without corroborating EIO/ENOSPC on same boot",
                                ev.boot_id, ev.pid, ev.exit_code
                            ),
                            node_id: Some(node_id.clone()),
                            op_id: None,
                            eu_id: None,
                            evidence: serde_json::json!({
                                "boot_id": ev.boot_id,
                                "pid": ev.pid,
                                "t_us": ev.t_us,
                                "exit_code": ev.exit_code,
                                "expected": ev.expected,
                            }),
                        });
                    }
                    SupervisorEventKind::BootSpawn | SupervisorEventKind::ScheduledCrash => {}
                }
            }
        }

        for (node_id, paths) in &ctx.run.server_stderr_paths {
            for path in paths {
                let Ok(file) = File::open(path) else {
                    continue;
                };
                let mut reader = BufReader::new(file);
                let mut buf = Vec::new();
                let mut line_no = 0usize;
                loop {
                    buf.clear();
                    let Ok(n) = reader.read_until(b'\n', &mut buf) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    line_no += 1;
                    let line = String::from_utf8_lossy(&buf);
                    if let Some(&marker) = CRASH_STDERR_MARKERS.iter().find(|&&m| line.contains(m))
                    {
                        let snippet: String = line.trim().chars().take(240).collect();
                        let rel = path
                            .strip_prefix(&ctx.run.run_dir)
                            .unwrap_or(path)
                            .to_string_lossy()
                            .into_owned();
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "node `{node_id}` log `{rel}:{line_no}` contains crash marker `{marker}`"
                            ),
                            node_id: Some(node_id.clone()),
                            op_id: None,
                            eu_id: None,
                            evidence: serde_json::json!({
                                "file": rel,
                                "line": line_no,
                                "marker": marker,
                                "snippet": snippet,
                            }),
                        });
                        break;
                    }
                }
            }
        }
    }
}

fn is_fatal_disk_errno(errno: i32) -> bool {
    errno == ERRNO_EIO || errno == ERRNO_ENOSPC
}

fn is_corroborated_disk_error_exit(
    ctx: &CheckContext<'_>,
    node_id: &str,
    ev: &SupervisorEventRecord,
    spawn_t_by_boot: &BTreeMap<u32, u64>,
) -> bool {
    if let Some(timeline) = ctx.nodes.get(node_id) {
        if timeline.disk_errors.iter().any(|&(bid, err_t, _, errno)| {
            bid == ev.boot_id && err_t <= ev.t_us && is_fatal_disk_errno(errno)
        }) {
            return true;
        }
    }

    // Fallback for startup EIO/ENOSPC before Valkey reaches DST_TRACE_BOOT: match any
    // simdisk EIO/ENOSPC strictly within [boot_spawn_t_us, self_exit_t_us].
    if let Some(&spawn_t) = spawn_t_by_boot.get(&ev.boot_id) {
        return ctx.disk_events.iter().any(|de| {
            de.node_id == node_id
                && de.phase == SimDiskPhase::Complete
                && de.t_us >= spawn_t
                && de.t_us <= ev.t_us
                && is_fatal_disk_errno(de.errno)
        });
    }

    false
}
