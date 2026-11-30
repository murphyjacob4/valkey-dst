// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `WaitDurability` safety invariant (Finding #16):
//!
//! Tracks each connection's latest matched write `ExecutionUnit` (mirroring Valkey's per-client
//! `c->woff`), and verifies every `Ok` `WAITAOF` and `WAIT` completion against:
//! - local fsync/snapshot durability (`durable_us <= complete_us` and `lineage.is_offset_durable_on`),
//! - crash/final snapshot survival of the waited-on write EU, and
//! - replica durable/in-memory offset quorums (`lineage.count_replicas_durable_at`).

use crate::kv_model::ExecutionUnitId;
use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use dst_schema::{ClientHistoryRecord, ClientOutcome, RespValue};
use std::collections::{BTreeMap, BTreeSet};

/// Verifies local and replica durability guarantees returned by `WAITAOF` and `WAIT`.
pub struct WaitDurability;

impl Invariant for WaitDurability {
    fn name(&self) -> &'static str {
        "WaitDurability"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        let nodes_with_simdisk: BTreeSet<&str> = ctx
            .disk_events
            .iter()
            .map(|ev| ev.node_id.as_str())
            .collect();

        // Group client ops by `(target_node, conn_id)` and sort in wire/invocation order.
        let mut by_conn: BTreeMap<(&str, &str), Vec<&ClientHistoryRecord>> = BTreeMap::new();
        for op in ctx.client_ops {
            by_conn
                .entry((op.target_node.as_str(), op.conn_id.as_str()))
                .or_default()
                .push(op);
        }

        for ((node_id, _conn_id), mut ops) in by_conn {
            ops.sort_by_key(|op| {
                (
                    op.wire_seq.unwrap_or(u64::MAX),
                    op.invoke_us,
                    op.op_id,
                    op.attempt,
                )
            });

            let has_simdisk = nodes_with_simdisk.contains(node_id);
            let mut last_write_eu: Option<ExecutionUnitId> = None;
            let mut last_aof_write_eu: Option<ExecutionUnitId> = None;

            for op in ops {
                if let Some(eu_id) = ctx
                    .matched_eu_for_attempt(op.op_id, op.attempt)
                    .or_else(|| ctx.matched_eu(op.op_id))
                {
                    if eu_id.node_id == node_id {
                        let is_pubsub_only = ctx
                            .nodes
                            .get(node_id)
                            .and_then(|tl| tl.unit(&eu_id))
                            .is_some_and(crate::durability::is_pubsub_only_eu);
                        if !is_pubsub_only {
                            last_aof_write_eu = Some(eu_id.clone());
                        }
                        last_write_eu = Some(eu_id);
                    }
                    continue;
                }

                if op.outcome != ClientOutcome::Ok {
                    continue;
                }
                let Some(reply) = &op.reply else {
                    continue;
                };
                let cmd_upper = op.cmd.to_lossy_string().to_ascii_uppercase();
                let comp_us = op.complete_us.unwrap_or(op.invoke_us);

                if cmd_upper == "WAITAOF" {
                    let Some((got_local, got_replicas)) = parse_waitaof_reply(reply) else {
                        continue;
                    };
                    if got_local <= 0 && got_replicas <= 0 {
                        continue;
                    }
                    let Some(eu_id) = last_aof_write_eu.as_ref() else {
                        continue;
                    };
                    check_waitaof(
                        ctx,
                        node_id,
                        has_simdisk,
                        op,
                        comp_us,
                        eu_id,
                        got_local,
                        got_replicas,
                        out,
                    );
                } else if cmd_upper == "WAIT" {
                    let Some(got_replicas) = reply.as_int() else {
                        continue;
                    };
                    if got_replicas <= 0 {
                        continue;
                    }
                    let Some(eu_id) = last_write_eu.as_ref() else {
                        continue;
                    };
                    check_wait(ctx, node_id, op, comp_us, eu_id, got_replicas, out);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_waitaof(
    ctx: &CheckContext<'_>,
    node_id: &str,
    has_simdisk: bool,
    op: &ClientHistoryRecord,
    comp_us: u64,
    eu_id: &ExecutionUnitId,
    got_local: i64,
    got_replicas: i64,
    out: &mut ViolationSink,
) {
    let Some(timeline) = ctx.nodes.get(node_id) else {
        return;
    };
    let Some(eu) = timeline.unit(eu_id) else {
        return;
    };
    let repl_coord = ctx.lineage.primary_offset_for_eu(eu_id);

    if got_local >= 1 {
        if has_simdisk {
            let eu_dur_ok = eu.durable_us.is_some_and(|d| d <= comp_us);
            let lineage_dur_ok = match &repl_coord {
                Some((replid, off)) => ctx
                    .lineage
                    .is_offset_durable_on(node_id, replid, *off, comp_us),
                None => eu_dur_ok,
            };
            if !eu_dur_ok || !lineage_dur_ok {
                out.emit(Violation {
                    invariant: "WaitDurability",
                    category: InvariantCategory::Safety,
                    message: format!(
                        "WAITAOF op_id={} returned [{got_local}, {got_replicas}] at {}us before prior write {:?} became locally durable (durable_us={:?})",
                        op.op_id, comp_us, eu_id, eu.durable_us
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu_id.clone()),
                    evidence: serde_json::json!({
                        "complete_us": comp_us,
                        "got_local": got_local,
                        "got_replicas": got_replicas,
                        "durable_us": eu.durable_us,
                        "repl_coord": repl_coord,
                        "lineage_dur_ok": lineage_dur_ok,
                    }),
                });
            }
        }

        for snap in &timeline.snapshots {
            if snap.t_us < eu.t_us {
                continue;
            }
            if !snap.surviving_eus.contains(&eu.id) {
                out.emit(Violation {
                    invariant: "WaitDurability",
                    category: InvariantCategory::Safety,
                    message: format!(
                        "WAITAOF op_id={} returned [{got_local}, {got_replicas}] at {}us, but prior write {:?} was lost in snapshot `{}`",
                        op.op_id, comp_us, eu_id, snap.snap_id
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu_id.clone()),
                    evidence: serde_json::json!({
                        "complete_us": comp_us,
                        "got_local": got_local,
                        "got_replicas": got_replicas,
                        "snap_id": snap.snap_id,
                        "snap_t_us": snap.t_us,
                        "crash_policy": snap.crash_policy,
                    }),
                });
                break;
            }
        }
    }

    if got_replicas >= 1 {
        if let Some((replid, off)) = &repl_coord {
            let (durable_at_ack, surviving_replicas) = ctx
                .lineage
                .count_replicas_durable_and_surviving(ctx.nodes, node_id, replid, *off, comp_us);
            if durable_at_ack < got_replicas as usize {
                out.emit(Violation {
                    invariant: "WaitDurability",
                    category: InvariantCategory::Safety,
                    message: format!(
                        "WAITAOF op_id={} claimed {got_replicas} durable replica(s) for ({replid}, {off}) at {}us, but only {durable_at_ack} were durable",
                        op.op_id, comp_us
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu_id.clone()),
                    evidence: serde_json::json!({
                        "complete_us": comp_us,
                        "got_local": got_local,
                        "got_replicas": got_replicas,
                        "durable_replicas": durable_at_ack,
                        "replid": replid,
                        "offset": off,
                    }),
                });
            } else if surviving_replicas < got_replicas as usize {
                out.emit(Violation {
                    invariant: "WaitDurability",
                    category: InvariantCategory::Safety,
                    message: format!(
                        "WAITAOF op_id={} claimed {got_replicas} durable replica(s) for ({replid}, {off}) at {}us, but only {surviving_replicas} preserved it across subsequent snapshots",
                        op.op_id, comp_us
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu_id.clone()),
                    evidence: serde_json::json!({
                        "complete_us": comp_us,
                        "got_local": got_local,
                        "got_replicas": got_replicas,
                        "durable_replicas": durable_at_ack,
                        "surviving_replicas": surviving_replicas,
                        "replid": replid,
                        "offset": off,
                    }),
                });
            }
        } else if ctx.nodes.len() <= 1 {
            out.emit(Violation {
                invariant: "WaitDurability",
                category: InvariantCategory::Safety,
                message: format!(
                    "WAITAOF op_id={} claimed {got_replicas} durable replica(s) in a single-node run",
                    op.op_id
                ),
                node_id: Some(node_id.to_owned()),
                op_id: Some(op.op_id),
                eu_id: Some(eu_id.clone()),
                evidence: serde_json::json!({
                    "complete_us": comp_us,
                    "got_local": got_local,
                    "got_replicas": got_replicas,
                    "node_count": ctx.nodes.len(),
                }),
            });
        }
    }
}

fn check_wait(
    ctx: &CheckContext<'_>,
    node_id: &str,
    op: &ClientHistoryRecord,
    comp_us: u64,
    eu_id: &ExecutionUnitId,
    got_replicas: i64,
    out: &mut ViolationSink,
) {
    if let Some((replid, off)) = ctx.lineage.primary_offset_for_eu(eu_id) {
        let actual = ctx
            .lineage
            .count_replicas_in_memory_at(node_id, &replid, off, comp_us);
        if actual < got_replicas as usize {
            out.emit(Violation {
                invariant: "WaitDurability",
                category: InvariantCategory::Safety,
                message: format!(
                    "WAIT op_id={} claimed {got_replicas} acknowledged replica(s) for ({replid}, {off}) at {}us, but only {actual} had reached that offset",
                    op.op_id, comp_us
                ),
                node_id: Some(node_id.to_owned()),
                op_id: Some(op.op_id),
                eu_id: Some(eu_id.clone()),
                evidence: serde_json::json!({
                    "complete_us": comp_us,
                    "got_replicas": got_replicas,
                    "reached_replicas": actual,
                    "replid": replid,
                    "offset": off,
                }),
            });
        }
    } else if ctx.nodes.len() <= 1 {
        out.emit(Violation {
            invariant: "WaitDurability",
            category: InvariantCategory::Safety,
            message: format!(
                "WAIT op_id={} claimed {got_replicas} replica(s) in a single-node run",
                op.op_id
            ),
            node_id: Some(node_id.to_owned()),
            op_id: Some(op.op_id),
            eu_id: Some(eu_id.clone()),
            evidence: serde_json::json!({
                "complete_us": comp_us,
                "got_replicas": got_replicas,
                "node_count": ctx.nodes.len(),
            }),
        });
    }
}

fn parse_waitaof_reply(reply: &RespValue) -> Option<(i64, i64)> {
    let RespValue::Array { elements } = reply else {
        return None;
    };
    if elements.len() != 2 {
        return None;
    }
    Some((elements[0].as_int()?, elements[1].as_int()?))
}
