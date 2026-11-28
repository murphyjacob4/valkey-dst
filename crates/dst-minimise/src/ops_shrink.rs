// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Bracket-preserving `ExplicitWorkerScript` materialization and shrinking (Phase C2).

use crate::reducer::{ddmin_vec, EvalSession};
use crate::CandidateEvaluator;
use dst_schema::{
    ByteStr, ClientHistoryRecord, ClientTrackingMode, DisconnectMechanism, ExplicitOpStep,
    ExplicitWorkerScript, FaultSchedule, RespProtocolVersion, WorkloadSpec,
};
use std::collections::{BTreeMap, BTreeSet};

/// Non-`SelectDb` explicit script step annotated with its effective logical database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotatedStep {
    pub effective_db: u32,
    pub step: ExplicitOpStep,
}

/// Counts the total number of [`ExplicitOpStep`] entries across all worker scripts.
pub fn count_script_steps(scripts: &[ExplicitWorkerScript]) -> usize {
    scripts.iter().map(|s| s.steps.len()).sum()
}

/// Decomposes a worker's step list into non-`SelectDb` steps tagged with their effective DB.
///
/// `SelectDb` steps are folded during [`reemit_steps`] so preceding DB selections are always
/// preserved for surviving commands in non-zero DBs and orphaned `SelectDb` steps are dropped.
pub fn annotate_steps(steps: &[ExplicitOpStep]) -> Vec<AnnotatedStep> {
    let mut out = Vec::with_capacity(steps.len());
    let mut current_db = 0u32;
    for step in steps {
        match step {
            ExplicitOpStep::SelectDb { db } => {
                current_db = *db;
            }
            ExplicitOpStep::WaitUntilUs { .. }
            | ExplicitOpStep::Single { .. }
            | ExplicitOpStep::Pipeline { .. }
            | ExplicitOpStep::MultiExec { .. } => {
                out.push(AnnotatedStep {
                    effective_db: current_db,
                    step: step.clone(),
                });
            }
        }
    }
    out
}

/// Re-emits a valid [`ExplicitOpStep`] sequence from surviving [`AnnotatedStep`] items.
///
/// Tracks the connection's current DB starting at `0`, inserting `SelectDb { db }` immediately
/// before any command-executing step (`Single`, `Pipeline`, `MultiExec`) whose `effective_db`
/// differs from the active DB, and never emitting orphaned `SelectDb` steps.
pub fn reemit_steps(items: &[AnnotatedStep]) -> Vec<ExplicitOpStep> {
    let mut out = Vec::with_capacity(items.len());
    let mut current_db = 0u32;
    for item in items {
        match &item.step {
            ExplicitOpStep::WaitUntilUs { .. } => {
                out.push(item.step.clone());
            }
            ExplicitOpStep::Single { .. }
            | ExplicitOpStep::Pipeline { .. }
            | ExplicitOpStep::MultiExec { .. } => {
                if item.effective_db != current_db {
                    out.push(ExplicitOpStep::SelectDb {
                        db: item.effective_db,
                    });
                    current_db = item.effective_db;
                }
                out.push(item.step.clone());
            }
            ExplicitOpStep::SelectDb { .. } => {}
        }
    }
    out
}

/// Heuristic mutation hint used when reconstructing `ExplicitOpStep`s from recorded history.
fn cmd_mutates_hint(cmd: &str) -> bool {
    const READ_ONLY_CMDS: &[&str] = &[
        "GET",
        "MGET",
        "EXISTS",
        "STRLEN",
        "GETRANGE",
        "SUBSTR",
        "TTL",
        "PTTL",
        "EXPIRETIME",
        "PEXPIRETIME",
        "TYPE",
        "LLEN",
        "LRANGE",
        "LINDEX",
        "LPOS",
        "HGET",
        "HMGET",
        "HGETALL",
        "HLEN",
        "HEXISTS",
        "HKEYS",
        "HVALS",
        "HSTRLEN",
        "SMEMBERS",
        "SISMEMBER",
        "SMISMEMBER",
        "SCARD",
        "ZSCORE",
        "ZMSCORE",
        "ZRANGE",
        "ZREVRANGE",
        "ZCARD",
        "ZCOUNT",
        "ZRANK",
        "ZREVRANK",
        "XRANGE",
        "XREVRANGE",
        "XLEN",
        "XINFO",
        "XPENDING",
        "PING",
        "ECHO",
        "INFO",
        "DBSIZE",
        "SCAN",
        "HSCAN",
        "SSCAN",
        "ZSCAN",
        "KEYS",
        "SELECT",
        "CLIENT",
        "WAIT",
        "WAITAOF",
        "CLUSTER",
        "ROLE",
        "TIME",
    ];
    !READ_ONLY_CMDS
        .iter()
        .any(|&ro| cmd.eq_ignore_ascii_case(ro))
}

/// Resolves `(protocol, tracking)` for `worker_id` using the generative worker pool layout.
fn resolve_worker_conn_settings(
    workload: &WorkloadSpec,
    worker_id: u32,
) -> (RespProtocolVersion, ClientTrackingMode) {
    let mut cursor = 0u32;
    for pool in &workload.worker_pools {
        let end = cursor.saturating_add(pool.count);
        if worker_id >= cursor && worker_id < end {
            let tracking = if pool.protocol == RespProtocolVersion::Resp3 {
                pool.tracking
            } else {
                ClientTrackingMode::Off
            };
            return (pool.protocol, tracking);
        }
        cursor = end;
    }
    if let Some(pool) = workload.worker_pools.first() {
        let tracking = if pool.protocol == RespProtocolVersion::Resp3 {
            pool.tracking
        } else {
            ClientTrackingMode::Off
        };
        (pool.protocol, tracking)
    } else {
        (RespProtocolVersion::Resp2, ClientTrackingMode::Off)
    }
}

/// Converts a recorded command + args into a `Vec<String>` argv.
fn build_argv(cmd: &ByteStr, args: &[ByteStr]) -> Vec<String> {
    let mut argv = Vec::with_capacity(1 + args.len());
    argv.push(cmd.to_lossy_string());
    for a in args {
        argv.push(a.to_lossy_string());
    }
    argv
}

/// Materializes deterministic [`ExplicitWorkerScript`]s from recorded `client_history.jsonl` ops.
///
/// Reconstructs `WaitUntilUs`, `SelectDb`, `Single`, `Pipeline` (for consecutive ops sharing
/// `pipe_id`), and indivisible `MultiExec { watch_keys, sub_commands }` (for `cmd == "MULTI"`
/// with `sub_ops`).
pub fn materialize_scripts(
    workload: &WorkloadSpec,
    client_ops: &[ClientHistoryRecord],
) -> Vec<ExplicitWorkerScript> {
    if client_ops.is_empty() || workload.nodes.is_empty() {
        return Vec::new();
    }

    let valid_nodes: BTreeSet<&str> = workload.nodes.iter().map(|n| n.node_id.as_str()).collect();
    let default_node = workload.nodes[0].node_id.clone();

    // Deduplicate retried attempts for the same (worker_id, op_id) by retaining the highest attempt.
    let mut max_attempt: BTreeMap<(u32, u64), u32> = BTreeMap::new();
    for op in client_ops {
        max_attempt
            .entry((op.worker_id, op.op_id))
            .and_modify(|a| *a = (*a).max(op.attempt))
            .or_insert(op.attempt);
    }

    let mut by_worker: BTreeMap<u32, Vec<(usize, &ClientHistoryRecord)>> = BTreeMap::new();
    for (idx, op) in client_ops.iter().enumerate() {
        if max_attempt.get(&(op.worker_id, op.op_id)) == Some(&op.attempt) {
            by_worker.entry(op.worker_id).or_default().push((idx, op));
        }
    }

    let mut scripts = Vec::new();
    for (worker_id, mut ops) in by_worker {
        ops.sort_by_key(|&(orig_idx, op)| (op.invoke_us, op.op_id, orig_idx));

        let target_node = ops
            .iter()
            .map(|&(_, op)| op.target_node.as_str())
            .find(|nid| valid_nodes.contains(nid))
            .map(str::to_owned)
            .unwrap_or_else(|| default_node.clone());
        let (protocol, tracking) = resolve_worker_conn_settings(workload, worker_id);

        let mut raw_steps: Vec<ExplicitOpStep> = Vec::new();
        let mut current_db = 0u32;
        let mut last_wait_us = 0u64;

        let mut i = 0usize;
        while i < ops.len() {
            let op = ops[i].1;

            // Group consecutive operations sharing a pipeline ID and logical DB.
            if let Some(pid) = op
                .pipe_id
                .filter(|_| !op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI"))
            {
                let mut j = i + 1;
                while j < ops.len()
                    && ops[j].1.pipe_id == Some(pid)
                    && ops[j].1.db == op.db
                    && !ops[j].1.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI")
                {
                    j += 1;
                }
                let mut commands = Vec::with_capacity(j - i);
                let mut mutates_hints = Vec::with_capacity(j - i);
                let mut abrupt_close = None;
                for &(_, pop) in &ops[i..j] {
                    let argv = build_argv(&pop.cmd, &pop.args);
                    if argv[0].is_empty() {
                        continue;
                    }
                    mutates_hints.push(cmd_mutates_hint(&argv[0]));
                    commands.push(argv);
                    if pop
                        .error
                        .as_deref()
                        .is_some_and(|e| e.to_ascii_lowercase().contains("abrupt"))
                    {
                        abrupt_close = Some(DisconnectMechanism::CloseFin);
                    }
                }
                if !commands.is_empty() {
                    if op.invoke_us > last_wait_us {
                        raw_steps.push(ExplicitOpStep::WaitUntilUs { t_us: op.invoke_us });
                        last_wait_us = op.invoke_us;
                    }
                    if op.db != current_db {
                        raw_steps.push(ExplicitOpStep::SelectDb { db: op.db });
                        current_db = op.db;
                    }
                    raw_steps.push(ExplicitOpStep::Pipeline {
                        commands,
                        mutates_hints,
                        abrupt_close,
                    });
                }
                i = j;
                continue;
            }

            // Reconstruct indivisible MultiExec transaction blocks.
            if op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI") {
                if let Some(sub_ops) = &op.sub_ops {
                    let sub_commands: Vec<Vec<String>> = sub_ops
                        .iter()
                        .map(|sub| build_argv(&sub.cmd, &sub.args))
                        .filter(|argv| !argv.is_empty() && !argv[0].is_empty())
                        .collect();
                    if !sub_commands.is_empty() {
                        let watch_keys: Vec<String> = op
                            .args
                            .iter()
                            .map(ByteStr::to_lossy_string)
                            .filter(|s| !s.is_empty())
                            .collect();
                        if op.invoke_us > last_wait_us {
                            raw_steps.push(ExplicitOpStep::WaitUntilUs { t_us: op.invoke_us });
                            last_wait_us = op.invoke_us;
                        }
                        if op.db != current_db {
                            raw_steps.push(ExplicitOpStep::SelectDb { db: op.db });
                            current_db = op.db;
                        }
                        raw_steps.push(ExplicitOpStep::MultiExec {
                            watch_keys,
                            sub_commands,
                        });
                    }
                }
                i += 1;
                continue;
            }

            // Fold explicit SELECT <db> history records into logical DB state.
            if op.cmd.as_bytes().eq_ignore_ascii_case(b"SELECT") && op.args.len() == 1 {
                if let Ok(target_db) = op.args[0].to_lossy_string().parse::<u32>() {
                    if target_db != current_db {
                        raw_steps.push(ExplicitOpStep::SelectDb { db: target_db });
                        current_db = target_db;
                    }
                    i += 1;
                    continue;
                }
            }

            // Reconstruct single command.
            let argv = build_argv(&op.cmd, &op.args);
            if !argv.is_empty() && !argv[0].is_empty() {
                let mutates_hint = cmd_mutates_hint(&argv[0]);
                if op.invoke_us > last_wait_us {
                    raw_steps.push(ExplicitOpStep::WaitUntilUs { t_us: op.invoke_us });
                    last_wait_us = op.invoke_us;
                }
                if op.db != current_db {
                    raw_steps.push(ExplicitOpStep::SelectDb { db: op.db });
                    current_db = op.db;
                }
                raw_steps.push(ExplicitOpStep::Single { argv, mutates_hint });
            }
            i += 1;
        }

        // Canonicalize DB transitions and drop any trailing orphaned SelectDb.
        let steps = reemit_steps(&annotate_steps(&raw_steps));
        if !steps.is_empty() {
            scripts.push(ExplicitWorkerScript {
                worker_id,
                target_node,
                protocol,
                tracking,
                steps,
            });
        }
    }

    scripts
}

/// Executes Phase C2: freezes recorded client ops into `explicit_worker_ops` (if not already
/// explicit), then shrinks workers, outer steps (with DB folding and indivisible `MultiExec`),
/// and inner `MultiExec` / `Pipeline` contents.
///
/// Returns `Ok(Some((initial_steps, final_steps)))` when explicit scripts are active in the
/// resulting `best_workload`, or `Ok(None)` if freezing did not reproduce or was skipped.
pub(crate) fn shrink_explicit_ops<E: CandidateEvaluator>(
    session: &mut EvalSession<'_, E>,
    best_workload: &mut WorkloadSpec,
    best_schedule: &FaultSchedule,
    best_client_ops: &[ClientHistoryRecord],
    phase_log: &mut Vec<String>,
) -> Result<Option<(usize, usize)>, String> {
    let initial_steps = if let Some(existing) = &best_workload.explicit_worker_ops {
        let count = count_script_steps(existing);
        phase_log.push(format!(
            "phase_c2: starting from existing explicit_worker_ops ({} workers, {} steps)",
            existing.len(),
            count
        ));
        count
    } else {
        if best_client_ops.is_empty() {
            phase_log.push("phase_c2: skipped (no recorded client_ops)".to_owned());
            return Ok(None);
        }
        let scripts = materialize_scripts(best_workload, best_client_ops);
        if scripts.is_empty() {
            phase_log.push("phase_c2: skipped (materialized 0 explicit scripts)".to_owned());
            return Ok(None);
        }
        let frozen_steps = count_script_steps(&scripts);
        let mut frozen_workload = best_workload.clone();
        frozen_workload.explicit_worker_ops = Some(scripts);

        let matched = session.evaluate_single(&frozen_workload, best_schedule)?;
        if !matched {
            phase_log.push(
                "phase_c2: freezing explicit_worker_ops did not reproduce signature; kept generative workload"
                    .to_owned(),
            );
            return Ok(None);
        }
        *best_workload = frozen_workload;
        phase_log.push(format!(
            "phase_c2: froze explicit_worker_ops ({} steps)",
            frozen_steps
        ));
        frozen_steps
    };

    let Some(mut scripts) = best_workload.explicit_worker_ops.clone() else {
        return Ok(None);
    };

    // 1. Worker-level reduction: drop entire unneeded worker scripts when > 1 worker exists.
    if scripts.len() > 1 && session.has_budget() {
        let base_w = best_workload.clone();
        scripts = ddmin_vec(scripts, 1, session, |cand| {
            let mut w = base_w.clone();
            w.explicit_worker_ops = Some(cand.to_vec());
            (w, best_schedule.clone())
        })?;
        best_workload.explicit_worker_ops = Some(scripts.clone());
    }

    // 2. Per-worker outer step ddmin (DB-folding + indivisible MultiExec).
    for w_idx in 0..scripts.len() {
        if !session.has_budget() {
            break;
        }
        let annotated = annotate_steps(&scripts[w_idx].steps);

        // First drop any orphaned or redundant SelectDb steps without removing commands.
        let cleaned = reemit_steps(&annotated);
        if cleaned != scripts[w_idx].steps {
            let mut cand_w = best_workload.clone();
            let mut cand_scripts = scripts.clone();
            cand_scripts[w_idx].steps = cleaned.clone();
            cand_w.explicit_worker_ops = Some(cand_scripts.clone());
            if session.evaluate_single(&cand_w, best_schedule)? {
                scripts = cand_scripts;
                *best_workload = cand_w;
            }
        }

        if annotated.is_empty() {
            continue;
        }

        let before_len = annotated.len();
        let base_w = best_workload.clone();
        let base_scripts = scripts.clone();
        let reduced_annotated = ddmin_vec(annotated, 0, session, |cand_items| {
            let mut w = base_w.clone();
            let mut sc = base_scripts.clone();
            sc[w_idx].steps = reemit_steps(cand_items);
            w.explicit_worker_ops = Some(sc);
            (w, best_schedule.clone())
        })?;
        if reduced_annotated.len() < before_len {
            scripts[w_idx].steps = reemit_steps(&reduced_annotated);
            best_workload.explicit_worker_ops = Some(scripts.clone());
        }
    }

    // Prune any workers that became empty if at least one non-empty worker remains.
    if scripts.len() > 1 && scripts.iter().any(|s| s.steps.is_empty()) && session.has_budget() {
        let non_empty: Vec<ExplicitWorkerScript> = scripts
            .iter()
            .filter(|s| !s.steps.is_empty())
            .cloned()
            .collect();
        if !non_empty.is_empty() && non_empty.len() < scripts.len() {
            let mut cand_w = best_workload.clone();
            cand_w.explicit_worker_ops = Some(non_empty.clone());
            if session.evaluate_single(&cand_w, best_schedule)? {
                scripts = non_empty;
                *best_workload = cand_w;
            }
        }
    }

    // 3. Inner pass: shrink MultiExec (watch_keys + sub_commands >= 1) and Pipeline (commands >= 1).
    for w_idx in 0..scripts.len() {
        let step_count = scripts[w_idx].steps.len();
        for s_idx in 0..step_count {
            if !session.has_budget() {
                break;
            }
            match scripts[w_idx].steps[s_idx].clone() {
                ExplicitOpStep::MultiExec {
                    mut watch_keys,
                    mut sub_commands,
                } => {
                    // First test clearing watch_keys entirely, else shrink watch_keys to >= 1.
                    if !watch_keys.is_empty() && session.has_budget() {
                        let mut cand_w = best_workload.clone();
                        let mut cand_scripts = scripts.clone();
                        cand_scripts[w_idx].steps[s_idx] = ExplicitOpStep::MultiExec {
                            watch_keys: Vec::new(),
                            sub_commands: sub_commands.clone(),
                        };
                        cand_w.explicit_worker_ops = Some(cand_scripts.clone());
                        if session.evaluate_single(&cand_w, best_schedule)? {
                            watch_keys.clear();
                            scripts = cand_scripts;
                            *best_workload = cand_w;
                        } else if watch_keys.len() > 1 {
                            let base_w = best_workload.clone();
                            let base_scripts = scripts.clone();
                            let subs_snapshot = sub_commands.clone();
                            watch_keys = ddmin_vec(watch_keys, 1, session, |cand_wk| {
                                let mut w = base_w.clone();
                                let mut sc = base_scripts.clone();
                                sc[w_idx].steps[s_idx] = ExplicitOpStep::MultiExec {
                                    watch_keys: cand_wk.to_vec(),
                                    sub_commands: subs_snapshot.clone(),
                                };
                                w.explicit_worker_ops = Some(sc);
                                (w, best_schedule.clone())
                            })?;
                            scripts[w_idx].steps[s_idx] = ExplicitOpStep::MultiExec {
                                watch_keys: watch_keys.clone(),
                                sub_commands: sub_commands.clone(),
                            };
                            best_workload.explicit_worker_ops = Some(scripts.clone());
                        }
                    }

                    // Shrink sub_commands inside MultiExec while keeping >= 1 sub-command.
                    if sub_commands.len() > 1 && session.has_budget() {
                        let base_w = best_workload.clone();
                        let base_scripts = scripts.clone();
                        let wk_snapshot = watch_keys.clone();
                        sub_commands = ddmin_vec(sub_commands, 1, session, |cand_subs| {
                            let mut w = base_w.clone();
                            let mut sc = base_scripts.clone();
                            sc[w_idx].steps[s_idx] = ExplicitOpStep::MultiExec {
                                watch_keys: wk_snapshot.clone(),
                                sub_commands: cand_subs.to_vec(),
                            };
                            w.explicit_worker_ops = Some(sc);
                            (w, best_schedule.clone())
                        })?;
                        scripts[w_idx].steps[s_idx] = ExplicitOpStep::MultiExec {
                            watch_keys,
                            sub_commands,
                        };
                        best_workload.explicit_worker_ops = Some(scripts.clone());
                    }
                }
                ExplicitOpStep::Pipeline {
                    commands,
                    mutates_hints,
                    mut abrupt_close,
                } => {
                    // First test removing abrupt_close if set.
                    if abrupt_close.is_some() && session.has_budget() {
                        let mut cand_w = best_workload.clone();
                        let mut cand_scripts = scripts.clone();
                        cand_scripts[w_idx].steps[s_idx] = ExplicitOpStep::Pipeline {
                            commands: commands.clone(),
                            mutates_hints: mutates_hints.clone(),
                            abrupt_close: None,
                        };
                        cand_w.explicit_worker_ops = Some(cand_scripts.clone());
                        if session.evaluate_single(&cand_w, best_schedule)? {
                            abrupt_close = None;
                            scripts = cand_scripts;
                            *best_workload = cand_w;
                        }
                    }

                    // Shrink paired (commands, mutates_hints) keeping >= 1 command.
                    if commands.len() > 1 && commands.len() == mutates_hints.len() {
                        let pairs: Vec<(Vec<String>, bool)> =
                            commands.into_iter().zip(mutates_hints).collect();
                        let base_w = best_workload.clone();
                        let base_scripts = scripts.clone();
                        let reduced_pairs = ddmin_vec(pairs, 1, session, |cand_pairs| {
                            let (c_cmds, c_hints): (Vec<Vec<String>>, Vec<bool>) =
                                cand_pairs.iter().cloned().unzip();
                            let mut w = base_w.clone();
                            let mut sc = base_scripts.clone();
                            sc[w_idx].steps[s_idx] = ExplicitOpStep::Pipeline {
                                commands: c_cmds,
                                mutates_hints: c_hints,
                                abrupt_close,
                            };
                            w.explicit_worker_ops = Some(sc);
                            (w, best_schedule.clone())
                        })?;
                        let (final_cmds, final_hints): (Vec<Vec<String>>, Vec<bool>) =
                            reduced_pairs.into_iter().unzip();
                        scripts[w_idx].steps[s_idx] = ExplicitOpStep::Pipeline {
                            commands: final_cmds,
                            mutates_hints: final_hints,
                            abrupt_close,
                        };
                        best_workload.explicit_worker_ops = Some(scripts.clone());
                    }
                }
                ExplicitOpStep::WaitUntilUs { .. }
                | ExplicitOpStep::SelectDb { .. }
                | ExplicitOpStep::Single { .. } => {}
            }
        }
    }

    let final_steps = count_script_steps(&scripts);
    phase_log.push(format!(
        "phase_c2: explicit_worker_ops reduced {} -> {} steps ({} workers)",
        initial_steps,
        final_steps,
        scripts.len()
    ));

    Ok(Some((initial_steps, final_steps)))
}
