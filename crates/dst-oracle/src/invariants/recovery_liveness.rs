// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `RecoveryLiveness` liveness invariant: verifies post-fault node reachability,
//! client throughput recovery, and director quiesce completion.

use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use dst_schema::{ClientOutcome, DirectorEventKind, TopologyMode};

/// Verifies that nodes recover reachability and clients resume completing operations
/// after `fault_stop_ms + liveness_bound_ms`.
pub struct RecoveryLiveness;

impl Invariant for RecoveryLiveness {
    fn name(&self) -> &'static str {
        "RecoveryLiveness"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Liveness
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        let q = &ctx.schedule.quiesce;
        let recover_by_us = q
            .fault_stop_ms
            .saturating_add(q.liveness_bound_ms)
            .saturating_mul(1_000);
        let stop_us = q.stop_time_ms.saturating_mul(1_000);
        stop_us > recover_by_us
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        let q = &ctx.schedule.quiesce;
        let recover_by_us = q
            .fault_stop_ms
            .saturating_add(q.liveness_bound_ms)
            .saturating_mul(1_000);
        let stop_us = q.stop_time_ms.saturating_mul(1_000);

        // 1. Every server node with samples in [recover_by_us, stop_us] must become reachable
        //    and sustain reachability across `quiesce.liveness_sustain_ms` (Finding #9).
        let sustain_us = q.liveness_sustain_ms.saturating_mul(1_000);
        for node_spec in &ctx.schedule.topology.nodes {
            let Some(samples) = ctx.node_samples.get(&node_spec.node_id) else {
                continue;
            };
            let window_samples: Vec<_> = samples
                .iter()
                .filter(|s| s.t_us >= recover_by_us && s.t_us <= stop_us)
                .collect();
            if window_samples.is_empty() {
                continue;
            }
            let first_ok = window_samples.iter().position(|s| s.reachable);
            let sustained_ok = match first_ok {
                None => false,
                Some(idx) => {
                    if sustain_us == 0 {
                        true
                    } else {
                        // Every sample after recovery (or at least a continuous reachable run
                        // spanning `sustain_us`) must remain reachable — catching a node that
                        // responds once at `recover_by_us` and subsequently hangs or crashes.
                        let trailing_all_ok = window_samples[idx..].iter().all(|s| s.reachable);
                        let mut best_run_us = 0u64;
                        let mut run_start: Option<u64> = None;
                        for s in &window_samples {
                            if s.reachable {
                                let st = *run_start.get_or_insert(s.t_us);
                                best_run_us = best_run_us.max(s.t_us.saturating_sub(st));
                            } else {
                                run_start = None;
                            }
                        }
                        trailing_all_ok || best_run_us >= sustain_us
                    }
                }
            };
            if !sustained_ok {
                let last_error = window_samples.last().and_then(|s| s.error.clone());
                let reachable_count = window_samples.iter().filter(|s| s.reachable).count();
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "node `{}` failed sustained reachability across liveness window [{recover_by_us}us, {stop_us}us] (reachable {reachable_count}/{} samples, sustain_ms={})",
                        node_spec.node_id,
                        window_samples.len(),
                        q.liveness_sustain_ms
                    ),
                    node_id: Some(node_spec.node_id.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "recover_by_us": recover_by_us,
                        "stop_us": stop_us,
                        "liveness_sustain_ms": q.liveness_sustain_ms,
                        "sample_count": window_samples.len(),
                        "reachable_count": reachable_count,
                        "last_error": last_error,
                    }),
                });
            }

            // 1b. In Cluster mode, every node that reported `cluster_state` in the liveness window
            //     must converge to `cluster_state == "ok"` with all 16,384 slots OK.
            if ctx.schedule.topology.mode == TopologyMode::Cluster {
                let cluster_samples: Vec<_> = window_samples
                    .iter()
                    .filter(|s| s.reachable && s.fields.contains_key("cluster_state"))
                    .collect();
                if !cluster_samples.is_empty() {
                    let is_cluster_healthy = |s: &&&dst_schema::NodeSampleRecord| {
                        s.fields.get("cluster_state").map(String::as_str) == Some("ok")
                            && s.fields
                                .get("cluster_slots_ok")
                                .is_none_or(|v| v == "16384")
                    };
                    let first_ok_idx = cluster_samples.iter().position(is_cluster_healthy);
                    let cluster_ok = match first_ok_idx {
                        None => false,
                        Some(idx) => {
                            if sustain_us == 0 {
                                true
                            } else {
                                let trailing_ok =
                                    cluster_samples[idx..].iter().all(is_cluster_healthy);
                                let mut best_run_us = 0u64;
                                let mut run_start: Option<u64> = None;
                                for s in &cluster_samples {
                                    if is_cluster_healthy(s) {
                                        let st = *run_start.get_or_insert(s.t_us);
                                        best_run_us = best_run_us.max(s.t_us.saturating_sub(st));
                                    } else {
                                        run_start = None;
                                    }
                                }
                                trailing_ok || best_run_us >= sustain_us
                            }
                        }
                    };
                    if !cluster_ok {
                        let last_state = cluster_samples
                            .last()
                            .and_then(|s| s.fields.get("cluster_state"))
                            .cloned();
                        let last_slots_ok = cluster_samples
                            .last()
                            .and_then(|s| s.fields.get("cluster_slots_ok"))
                            .cloned();
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "cluster node `{}` did not recover sustained cluster_state=ok & cluster_slots_ok=16384 in [{recover_by_us}us, {stop_us}us] (last state={last_state:?}, slots_ok={last_slots_ok:?})",
                                node_spec.node_id
                            ),
                            node_id: Some(node_spec.node_id.clone()),
                            op_id: None,
                            eu_id: None,
                            evidence: serde_json::json!({
                                "recover_by_us": recover_by_us,
                                "stop_us": stop_us,
                                "last_cluster_state": last_state,
                                "last_cluster_slots_ok": last_slots_ok,
                                "sample_count": cluster_samples.len(),
                            }),
                        });
                    }
                }
            }
        }

        // 2. When worker pools are active, at least one Ok client op must complete after
        //    recovery. Workers stop submitting new commands at `drain_start_us =
        //    (stop_time_ms - drain_lead_ms) * 1000`, so when `drain_start_us <= recover_by_us`
        //    we check the post-fault window starting at `fault_stop_us` instead.
        if !ctx.workload.worker_pools.is_empty() {
            let fault_stop_us = q.fault_stop_ms.saturating_mul(1_000);
            let drain_start_us = ctx
                .workload
                .timing
                .stop_time_ms
                .saturating_sub(ctx.workload.timing.drain_lead_ms)
                .saturating_mul(1_000);
            let client_check_start_us = if drain_start_us > recover_by_us {
                recover_by_us
            } else {
                fault_stop_us
            };
            let has_post_recovery_ok = ctx.client_ops.iter().any(|op| {
                op.outcome == ClientOutcome::Ok
                    && op.complete_us.is_some_and(|c| c >= client_check_start_us)
            });
            if !has_post_recovery_ok {
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "no Ok client operation completed after {client_check_start_us}us (recover_by_us={recover_by_us}us, drain_start_us={drain_start_us}us, stop_us={stop_us}us)"
                    ),
                    node_id: None,
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "client_check_start_us": client_check_start_us,
                        "recover_by_us": recover_by_us,
                        "drain_start_us": drain_start_us,
                        "stop_us": stop_us,
                        "total_client_ops": ctx.client_ops.len(),
                        "no_quiesce": q.no_quiesce,
                    }),
                });
            }
        }

        // 3. Unless no_quiesce is enabled, verify director quiesce completed when atoms were scheduled.
        if !q.no_quiesce
            && !ctx.run.director_trace.is_empty()
            && !ctx.schedule.atoms.is_empty()
            && !ctx
                .run
                .director_trace
                .iter()
                .any(|ev| ev.event == DirectorEventKind::QuiesceComplete)
        {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message:
                    "director_trace did not record QuiesceComplete despite scheduled fault atoms"
                        .to_owned(),
                node_id: None,
                op_id: None,
                eu_id: None,
                evidence: serde_json::json!({
                    "atom_count": ctx.schedule.atoms.len(),
                    "director_events": ctx.run.director_trace.len(),
                    "fault_stop_ms": q.fault_stop_ms,
                }),
            });
        }
    }
}
