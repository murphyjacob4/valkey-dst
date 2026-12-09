// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `ReplicaLineage` safety invariant (Series 2):
//!
//! Enforces stock Valkey primary/replica lineage integrity across `FULLRESYNC`, `+CONTINUE`
//! partial resynchronization, and multi-hop `shiftReplicationId` failovers:
//! 1. **No phantom replica writes:** every `cause=repl` `ExecutionUnit` must originate from an
//!    actual primary lineage segment and match a real primary `ExecutionUnit` at `(replid, end_off)`.
//! 2. **Intra-boot prefix monotonicity:** within a single `boot_id`, replica offsets must never
//!    regress along a `replid` (neither on `cause=repl` writes, `+CONTINUE`, nor same-`replid`
//!    `FULLRESYNC`), and replica `replid` must not jump without a `ReplSync` or `RoleChange`.
//! 3. **Legal `+CONTINUE` & failover lineage:** every `+CONTINUE` (`full_sync=false`) must anchor
//!    onto a valid primary lineage at an offset `<= max_known_primary_offset`, preserving ancestral
//!    comparability with the replica's prior prefix; every promoted `RoleChange` with `replid2`
//!    must reference an existing parent primary lineage without truncating already-applied offsets.
//! 4. **Monotonic replica client reads within `boot_id`:** without a crash or intervening
//!    `FULLRESYNC`, sequential `Ok` reads on a replica must never regress to an earlier state.

use crate::durability::{BootRecord, ExecutionUnit, MutateSubOp, NodeTimeline};
use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use dst_schema::{
    ClientOutcome, ForkPurpose, ForklessTarget, LifecycleEvent, MutateCause, NodeRole,
    NodeTracePayload,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

const ZERO_REPLID: &str = "0000000000000000000000000000000000000000";

/// Non-mutating replication stream control frames emitted directly by Valkey primaries
/// without triggering `DST_TRACE_MUTATE`:
/// - `replicationCron()` periodic heartbeat (`src/replication.c:6018`):
///   `*1\r\n$4\r\nPING\r\n` = 14 bytes.
/// - `sendGetackToReplicas()` on `WAIT`/`WAITAOF` (`src/server.c:2037`):
///   `*3\r\n$8\r\nREPLCONF\r\n$6\r\nGETACK\r\n$1\r\n*\r\n` = 37 bytes.
const REPL_PING_FRAME_BYTES: i64 = 14;
const REPL_GETACK_FRAME_BYTES: i64 = 37;
const MAX_NON_MUTATING_CONTROL_SLACK_BYTES: i64 = 148;

fn is_non_mutating_repl_control_delta(delta: i64) -> bool {
    if delta <= 0 || delta > MAX_NON_MUTATING_CONTROL_SLACK_BYTES {
        return false;
    }
    let mut getacks = 0i64;
    while getacks * REPL_GETACK_FRAME_BYTES <= delta {
        let rem = delta - getacks * REPL_GETACK_FRAME_BYTES;
        if rem % REPL_PING_FRAME_BYTES == 0 {
            return true;
        }
        getacks += 1;
    }
    false
}

/// Verifies replication lineage monotonicity, `+CONTINUE` validity, failover parent integrity,
/// and absence of phantom replica mutations.
pub struct ReplicaLineage;

impl Invariant for ReplicaLineage {
    fn name(&self) -> &'static str {
        "ReplicaLineage"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        for (node_id, timeline) in ctx.nodes {
            check_node_lineage(ctx, node_id, timeline, out);
            check_replica_read_monotonicity(ctx, node_id, timeline, out);
        }
    }
}

#[derive(Clone, Copy)]
enum BootEvent {
    RoleChange(usize),
    ReplSync(usize),
    Eu(usize),
}

fn check_node_lineage(
    ctx: &CheckContext<'_>,
    node_id: &str,
    timeline: &NodeTimeline,
    out: &mut ViolationSink,
) {
    for boot in &timeline.boots {
        let mut cur_state: Option<(String, i64)> = if is_nonempty_replid(&boot.replid) {
            Some((boot.replid.clone(), boot.repl_offset))
        } else {
            None
        };

        let mut events: Vec<(u64, u8, BootEvent)> = Vec::new();
        for (i, rc) in timeline.role_changes.iter().enumerate() {
            if rc.boot_id == boot.boot_id {
                events.push((rc.seq, 0, BootEvent::RoleChange(i)));
            }
        }
        for (i, rs) in timeline.repl_syncs.iter().enumerate() {
            if rs.boot_id == boot.boot_id {
                events.push((rs.seq, 1, BootEvent::ReplSync(i)));
            }
        }
        for (i, eu) in timeline.units.iter().enumerate() {
            if eu.id.boot_id == boot.boot_id {
                events.push((eu.first_seq, 2, BootEvent::Eu(i)));
            }
        }
        events.sort_by_key(|&(seq, ord, _)| (seq, ord));

        for (_, _, ev) in events {
            match ev {
                BootEvent::RoleChange(idx) => {
                    let rc = &timeline.role_changes[idx];
                    if rc.role == NodeRole::Primary {
                        if let Some((parent_r, base_off)) =
                            parse_parent(&rc.replid2, rc.second_replid_offset)
                        {
                            if !ctx.lineage.is_valid_primary_replid(&parent_r) {
                                // Valkey Quirk Q8: `shiftReplicationId()` shifts a replica's own
                                // freshly-booted (or demoted-at-offset-0) `replid` into `replid2`
                                // with `second_replid_offset = 1` (`base_off == 0`) when promoted
                                // via `REPLICAOF NO ONE` before receiving any primary writes.
                                // Only excuse unknown `parent_r` when `base_off == 0` AND it
                                // equals this node's exact prior `cur_state` at offset 0.
                                let own_zero_replid = base_off == 0
                                    && cur_state.as_ref().is_some_and(|(cur_r, cur_off)| {
                                        cur_r == &parent_r && *cur_off == 0
                                    });
                                if !own_zero_replid {
                                    out.emit(Violation {
                                        invariant: "ReplicaLineage",
                                        category: InvariantCategory::Safety,
                                        message: format!(
                                            "node `{node_id}` boot {} promoted to `{}` referencing unknown parent replid2 `{parent_r}`",
                                            boot.boot_id, rc.replid
                                        ),
                                        node_id: Some(node_id.to_owned()),
                                        op_id: None,
                                        eu_id: None,
                                        evidence: serde_json::json!({
                                            "boot_id": boot.boot_id,
                                            "seq": rc.seq,
                                            "replid": rc.replid,
                                            "replid2": parent_r,
                                            "second_replid_offset": rc.second_replid_offset,
                                        }),
                                    });
                                }
                            } else if let Some(max_parent) =
                                ctx.lineage.max_known_primary_offset(&parent_r)
                            {
                                let control_frame_slack = base_off > max_parent
                                    && base_off == rc.repl_offset
                                    && cur_state
                                        .as_ref()
                                        .is_some_and(|(cur_r, _)| cur_r == &parent_r)
                                    && is_non_mutating_repl_control_delta(base_off - max_parent);
                                if base_off > max_parent && !control_frame_slack {
                                    out.emit(Violation {
                                        invariant: "ReplicaLineage",
                                        category: InvariantCategory::Safety,
                                        message: format!(
                                            "node `{node_id}` boot {} promotion base offset {base_off} exceeds parent `{parent_r}` max offset {max_parent}",
                                            boot.boot_id
                                        ),
                                        node_id: Some(node_id.to_owned()),
                                        op_id: None,
                                        eu_id: None,
                                        evidence: serde_json::json!({
                                            "boot_id": boot.boot_id,
                                            "seq": rc.seq,
                                            "replid": rc.replid,
                                            "replid2": parent_r,
                                            "base_off": base_off,
                                            "parent_max_offset": max_parent,
                                        }),
                                    });
                                }
                            }
                        }

                        if let Some((cur_r, cur_off)) = &cur_state {
                            if *cur_off > 0
                                && is_nonempty_replid(&rc.replid)
                                && !ctx.lineage.is_ancestor(
                                    cur_r,
                                    *cur_off,
                                    &rc.replid,
                                    rc.repl_offset,
                                )
                            {
                                out.emit(Violation {
                                    invariant: "ReplicaLineage",
                                    category: InvariantCategory::Safety,
                                    message: format!(
                                        "node `{node_id}` boot {} promotion to ({}, {}) failed to preserve prior applied prefix ({cur_r}, {cur_off})",
                                        boot.boot_id, rc.replid, rc.repl_offset
                                    ),
                                    node_id: Some(node_id.to_owned()),
                                    op_id: None,
                                    eu_id: None,
                                    evidence: serde_json::json!({
                                        "boot_id": boot.boot_id,
                                        "seq": rc.seq,
                                        "prev_replid": cur_r,
                                        "prev_offset": cur_off,
                                        "new_replid": rc.replid,
                                        "new_offset": rc.repl_offset,
                                        "replid2": rc.replid2,
                                        "second_replid_offset": rc.second_replid_offset,
                                    }),
                                });
                            }
                        }
                    }

                    if is_nonempty_replid(&rc.replid) {
                        cur_state = Some((rc.replid.clone(), rc.repl_offset));
                    }
                }
                BootEvent::ReplSync(idx) => {
                    let rs = &timeline.repl_syncs[idx];
                    if !is_nonempty_replid(&rs.primary_replid) {
                        continue;
                    }

                    if rs.full_sync {
                        if rs.primary_initial_offset > 0
                            && !ctx.lineage.is_valid_primary_replid(&rs.primary_replid)
                            && !corroborated_by_quiet_primary_sync_replid_change(
                                ctx,
                                node_id,
                                rs.t_us,
                                rs.primary_initial_offset,
                            )
                        {
                            out.emit(Violation {
                                invariant: "ReplicaLineage",
                                category: InvariantCategory::Safety,
                                message: format!(
                                    "replica `{node_id}` boot {} executed FULLRESYNC from unknown primary replid `{}` at offset {}",
                                    boot.boot_id, rs.primary_replid, rs.primary_initial_offset
                                ),
                                node_id: Some(node_id.to_owned()),
                                op_id: None,
                                eu_id: None,
                                evidence: serde_json::json!({
                                    "boot_id": boot.boot_id,
                                    "seq": rs.seq,
                                    "primary_replid": rs.primary_replid,
                                    "primary_initial_offset": rs.primary_initial_offset,
                                }),
                            });
                        }
                        if let Some((cur_r, cur_off)) = &cur_state {
                            if cur_r == &rs.primary_replid && rs.primary_initial_offset < *cur_off {
                                out.emit(Violation {
                                    invariant: "ReplicaLineage",
                                    category: InvariantCategory::Safety,
                                    message: format!(
                                        "replica `{node_id}` boot {} regressed offset on same replid `{cur_r}` from {cur_off} to {} via intra-boot FULLRESYNC",
                                        boot.boot_id, rs.primary_initial_offset
                                    ),
                                    node_id: Some(node_id.to_owned()),
                                    op_id: None,
                                    eu_id: None,
                                    evidence: serde_json::json!({
                                        "boot_id": boot.boot_id,
                                        "seq": rs.seq,
                                        "replid": cur_r,
                                        "prev_offset": cur_off,
                                        "new_offset": rs.primary_initial_offset,
                                    }),
                                });
                            }
                        }
                        cur_state = Some((rs.primary_replid.clone(), rs.primary_initial_offset));
                    } else {
                        // `+CONTINUE` partial resynchronization checks.
                        if !ctx.lineage.is_valid_primary_replid(&rs.primary_replid) {
                            out.emit(Violation {
                                invariant: "ReplicaLineage",
                                category: InvariantCategory::Safety,
                                message: format!(
                                    "replica `{node_id}` boot {} executed illegal +CONTINUE against unknown primary replid `{}` (offset {})",
                                    boot.boot_id, rs.primary_replid, rs.primary_initial_offset
                                ),
                                node_id: Some(node_id.to_owned()),
                                op_id: None,
                                eu_id: None,
                                evidence: serde_json::json!({
                                    "boot_id": boot.boot_id,
                                    "seq": rs.seq,
                                    "primary_replid": rs.primary_replid,
                                    "primary_initial_offset": rs.primary_initial_offset,
                                }),
                            });
                        } else if let Some(max_off) =
                            ctx.lineage.max_known_primary_offset(&rs.primary_replid)
                        {
                            let control_frame_slack = rs.primary_initial_offset > max_off
                                && cur_state
                                    .as_ref()
                                    .is_some_and(|(cur_r, _)| cur_r == &rs.primary_replid)
                                && is_non_mutating_repl_control_delta(
                                    rs.primary_initial_offset - max_off,
                                );
                            if rs.primary_initial_offset > max_off && !control_frame_slack {
                                out.emit(Violation {
                                    invariant: "ReplicaLineage",
                                    category: InvariantCategory::Safety,
                                    message: format!(
                                        "replica `{node_id}` boot {} executed illegal +CONTINUE at offset {} beyond primary `{}` max offset {max_off}",
                                        boot.boot_id, rs.primary_initial_offset, rs.primary_replid
                                    ),
                                    node_id: Some(node_id.to_owned()),
                                    op_id: None,
                                    eu_id: None,
                                    evidence: serde_json::json!({
                                        "boot_id": boot.boot_id,
                                        "seq": rs.seq,
                                        "primary_replid": rs.primary_replid,
                                        "primary_initial_offset": rs.primary_initial_offset,
                                        "primary_max_offset": max_off,
                                    }),
                                });
                            }
                        }

                        if let Some((cur_r, cur_off)) = &cur_state {
                            if *cur_off > 0 {
                                if cur_r == &rs.primary_replid {
                                    if rs.primary_initial_offset < *cur_off {
                                        out.emit(Violation {
                                            invariant: "ReplicaLineage",
                                            category: InvariantCategory::Safety,
                                            message: format!(
                                                "replica `{node_id}` boot {} +CONTINUE regressed offset on `{cur_r}` from {cur_off} to {}",
                                                boot.boot_id, rs.primary_initial_offset
                                            ),
                                            node_id: Some(node_id.to_owned()),
                                            op_id: None,
                                            eu_id: None,
                                            evidence: serde_json::json!({
                                                "boot_id": boot.boot_id,
                                                "seq": rs.seq,
                                                "replid": cur_r,
                                                "prev_offset": cur_off,
                                                "new_offset": rs.primary_initial_offset,
                                            }),
                                        });
                                    }
                                } else if !ctx.lineage.is_ancestor(
                                    cur_r,
                                    *cur_off,
                                    &rs.primary_replid,
                                    rs.primary_initial_offset,
                                ) {
                                    out.emit(Violation {
                                        invariant: "ReplicaLineage",
                                        category: InvariantCategory::Safety,
                                        message: format!(
                                            "replica `{node_id}` boot {} executed illegal +CONTINUE from ({cur_r}, {cur_off}) onto non-descendant lineage ({}, {})",
                                            boot.boot_id, rs.primary_replid, rs.primary_initial_offset
                                        ),
                                        node_id: Some(node_id.to_owned()),
                                        op_id: None,
                                        eu_id: None,
                                        evidence: serde_json::json!({
                                            "boot_id": boot.boot_id,
                                            "seq": rs.seq,
                                            "prev_replid": cur_r,
                                            "prev_offset": cur_off,
                                            "primary_replid": rs.primary_replid,
                                            "primary_initial_offset": rs.primary_initial_offset,
                                        }),
                                    });
                                }
                            }
                        }

                        let next_off = match &cur_state {
                            Some((cur_r, cur_off)) if cur_r == &rs.primary_replid => {
                                (*cur_off).max(rs.primary_initial_offset)
                            }
                            _ => rs.primary_initial_offset,
                        };
                        cur_state = Some((rs.primary_replid.clone(), next_off));
                    }
                }
                BootEvent::Eu(idx) => {
                    let eu = &timeline.units[idx];
                    let Some(repl) = &eu.repl else {
                        continue;
                    };
                    if !is_nonempty_replid(&repl.replid) {
                        continue;
                    }

                    if eu.cause == MutateCause::Repl {
                        // 1. Intra-boot prefix monotonicity & unannounced replid-jump checks.
                        if let Some((cur_r, cur_off)) = &cur_state {
                            if cur_r == &repl.replid {
                                if repl.end_off < *cur_off {
                                    out.emit(Violation {
                                        invariant: "ReplicaLineage",
                                        category: InvariantCategory::Safety,
                                        message: format!(
                                            "replica `{node_id}` boot {} stale-prefix regression on `{cur_r}`: EU {:?} offset {} < prior offset {cur_off}",
                                            boot.boot_id, eu.id, repl.end_off
                                        ),
                                        node_id: Some(node_id.to_owned()),
                                        op_id: None,
                                        eu_id: Some(eu.id.clone()),
                                        evidence: serde_json::json!({
                                            "boot_id": boot.boot_id,
                                            "replid": cur_r,
                                            "prev_offset": cur_off,
                                            "eu_end_off": repl.end_off,
                                        }),
                                    });
                                }
                            } else if *cur_off > 0 {
                                out.emit(Violation {
                                    invariant: "ReplicaLineage",
                                    category: InvariantCategory::Safety,
                                    message: format!(
                                        "replica `{node_id}` boot {} switched replid from `{cur_r}` to `{}` on EU {:?} without ReplSync/RoleChange",
                                        boot.boot_id, repl.replid, eu.id
                                    ),
                                    node_id: Some(node_id.to_owned()),
                                    op_id: None,
                                    eu_id: Some(eu.id.clone()),
                                    evidence: serde_json::json!({
                                        "boot_id": boot.boot_id,
                                        "prev_replid": cur_r,
                                        "prev_offset": cur_off,
                                        "eu_replid": repl.replid,
                                        "eu_end_off": repl.end_off,
                                    }),
                                });
                            }
                        }

                        // 2. Phantom replica write check against primary lineage.
                        check_replica_eu_provenance(
                            ctx,
                            node_id,
                            eu,
                            &repl.replid,
                            repl.end_off,
                            out,
                        );
                    }

                    let next_off = match &cur_state {
                        Some((cur_r, cur_off)) if cur_r == &repl.replid => {
                            (*cur_off).max(repl.end_off)
                        }
                        _ => repl.end_off,
                    };
                    cur_state = Some((repl.replid.clone(), next_off));
                }
            }
        }
    }
}

fn check_replica_eu_provenance(
    ctx: &CheckContext<'_>,
    node_id: &str,
    eu: &ExecutionUnit,
    replid: &str,
    end_off: i64,
    out: &mut ViolationSink,
) {
    if !ctx.lineage.is_valid_primary_replid(replid) {
        out.emit(Violation {
            invariant: "ReplicaLineage",
            category: InvariantCategory::Safety,
            message: format!(
                "phantom replica write on `{node_id}`: EU {:?} references unknown primary replid `{replid}` (offset {end_off})",
                eu.id
            ),
            node_id: Some(node_id.to_owned()),
            op_id: None,
            eu_id: Some(eu.id.clone()),
            evidence: serde_json::json!({
                "replid": replid,
                "end_off": end_off,
            }),
        });
        return;
    }

    let cand_ids = ctx.lineage.primary_eus_at_offset(replid, end_off);
    if cand_ids.is_empty() {
        out.emit(Violation {
            invariant: "ReplicaLineage",
            category: InvariantCategory::Safety,
            message: format!(
                "phantom replica write on `{node_id}`: EU {:?} at ({replid}, {end_off}) has no matching primary ExecutionUnit",
                eu.id
            ),
            node_id: Some(node_id.to_owned()),
            op_id: None,
            eu_id: Some(eu.id.clone()),
            evidence: serde_json::json!({
                "replid": replid,
                "end_off": end_off,
                "sub_op_count": eu.records.len(),
            }),
        });
        return;
    }

    let allow_crash_prefix = ctx.nodes.get(node_id).is_some_and(|tl| {
        let rebooted_later = tl.boots.iter().any(|b| b.boot_id > eu.id.boot_id);
        let is_last_boot_eu = tl
            .units
            .iter()
            .filter(|u| u.id.boot_id == eu.id.boot_id)
            .map(|u| u.id.eu_idx)
            .max()
            == Some(eu.id.eu_idx);
        let has_later_boot_lifecycle = tl
            .role_changes
            .iter()
            .any(|rc| rc.boot_id == eu.id.boot_id && rc.seq > eu.last_seq)
            || tl
                .repl_syncs
                .iter()
                .any(|rs| rs.boot_id == eu.id.boot_id && rs.seq > eu.last_seq);
        rebooted_later && is_last_boot_eu && !has_later_boot_lifecycle
    });

    let payload_matched = cand_ids.iter().any(|prim_id| {
        ctx.nodes
            .get(&prim_id.node_id)
            .and_then(|ptl| ptl.unit(prim_id))
            .is_some_and(|p_eu| {
                replicated_eu_payload_matches_inner(&eu.records, &p_eu.records, allow_crash_prefix)
            })
    });

    if !payload_matched {
        out.emit(Violation {
            invariant: "ReplicaLineage",
            category: InvariantCategory::Safety,
            message: format!(
                "phantom/divergent replica write on `{node_id}`: EU {:?} payload at ({replid}, {end_off}) does not match primary ExecutionUnit",
                eu.id
            ),
            node_id: Some(node_id.to_owned()),
            op_id: None,
            eu_id: Some(eu.id.clone()),
            evidence: serde_json::json!({
                "replid": replid,
                "end_off": end_off,
                "candidate_primary_eus": cand_ids,
                "replica_cmds": eu
                    .records
                    .iter()
                    .filter_map(|r| r.argv.first().map(|a| a.to_lossy_string()))
                    .collect::<Vec<_>>(),
            }),
        });
    }
}

fn is_redundant_empty_hash_del(hdel: &MutateSubOp, del: &MutateSubOp) -> bool {
    hdel.cause == MutateCause::Internal
        && del.cause == MutateCause::Internal
        && hdel.db == del.db
        && hdel.argv.len() >= 3
        && del.argv.len() == 2
        && hdel.argv[0].as_bytes().eq_ignore_ascii_case(b"HDEL")
        && (del.argv[0].as_bytes().eq_ignore_ascii_case(b"DEL")
            || del.argv[0].as_bytes().eq_ignore_ascii_case(b"UNLINK"))
        && hdel.argv[1] == del.argv[1]
}

fn is_single_key_pfcount(sub: &MutateSubOp) -> bool {
    sub.argv.len() == 2 && sub.argv[0].as_bytes().eq_ignore_ascii_case(b"PFCOUNT")
}

#[cfg(test)]
fn replicated_eu_payload_matches(repl_recs: &[MutateSubOp], prim_recs: &[MutateSubOp]) -> bool {
    replicated_eu_payload_matches_inner(repl_recs, prim_recs, false)
}

fn replicated_eu_payload_matches_inner(
    repl_recs: &[MutateSubOp],
    prim_recs: &[MutateSubOp],
    allow_crash_prefix: bool,
) -> bool {
    let mut ri = 0;
    let mut pi = 0;
    while ri < repl_recs.len() && pi < prim_recs.len() {
        if !replicated_subop_matches(&repl_recs[ri], &prim_recs[pi]) {
            // A replica whose HLL cached cardinality (`HLL_VALID_CACHE`) was already warmed by an
            // earlier local `PFCOUNT` read skips `server.dirty++` (`src/hyperloglog.c:1775`) and
            // omits the primary's cache-warming single-key `PFCOUNT <key>` sub-op.
            if is_single_key_pfcount(&prim_recs[pi]) {
                pi += 1;
                continue;
            }
            return false;
        }
        ri += 1;
        // Valkey's hash-field expiry (`src/db.c`, `dbReclaimExpiredFields` / `expireFieldIfNeeded`)
        // emits `[internal HDEL <key> <fields...>, internal DEL|UNLINK <key>]` in the same EU when
        // the last field expires. On the replica, `hdelCommand` (`src/t_hash.c`) already deletes
        // the now-empty hash key, so the trailing `DEL`/`UNLINK` deletes 0 keys (`server.dirty == 0`)
        // and emits no trace sub-op.
        if pi + 1 < prim_recs.len()
            && is_redundant_empty_hash_del(&prim_recs[pi], &prim_recs[pi + 1])
            && !repl_recs
                .get(ri)
                .is_some_and(|next_r| replicated_subop_matches(next_r, &prim_recs[pi + 1]))
        {
            pi += 2;
        } else {
            pi += 1;
        }
    }
    while pi < prim_recs.len() && is_single_key_pfcount(&prim_recs[pi]) {
        pi += 1;
    }
    if allow_crash_prefix && !repl_recs.is_empty() && ri == repl_recs.len() {
        return true;
    }
    ri == repl_recs.len() && pi == prim_recs.len()
}

fn replicated_subop_matches(repl: &MutateSubOp, prim: &MutateSubOp) -> bool {
    if repl.db != prim.db || repl.argv.len() != prim.argv.len() || repl.argv.is_empty() {
        return false;
    }
    let cmd_r = repl.argv[0].as_bytes();
    let cmd_p = prim.argv[0].as_bytes();
    if !cmd_r.eq_ignore_ascii_case(cmd_p) {
        return false;
    }
    // `XCLAIM` (propagated by `XREADGROUP` via `streamPropagateXCLAIM`) carries `TIME <mstime>`
    // and `LASTID <group->last_id>`, which Valkey re-stamps when re-propagating on the replica;
    // compare the identity prefix `[XCLAIM, key, group, consumer, min_idle, id]` exactly.
    if cmd_r.eq_ignore_ascii_case(b"XCLAIM") && repl.argv.len() >= 6 {
        return repl.argv[1..6] == prim.argv[1..6];
    }
    repl.argv[1..] == prim.argv[1..]
}

fn check_replica_read_monotonicity(
    ctx: &CheckContext<'_>,
    node_id: &str,
    timeline: &NodeTimeline,
    out: &mut ViolationSink,
) {
    for boot in &timeline.boots {
        // Collect `FULLRESYNC` cut timestamps in this boot that partition monotonic sub-epochs.
        let mut full_sync_cuts: Vec<u64> = timeline
            .repl_syncs
            .iter()
            .filter(|rs| rs.boot_id == boot.boot_id && rs.full_sync)
            .map(|rs| rs.t_us)
            .collect();
        full_sync_cuts.sort_unstable();
        full_sync_cuts.dedup();

        // Collect all `Ok` unpinned reads executed while `node_id` is in Replica role during `boot`.
        struct ReplicaRead {
            op_id: u64,
            attempt: u32,
            sub_epoch: usize,
            invoke_us: u64,
            complete_us: u64,
            min_idx: usize,
            max_idx: usize,
        }

        let mut reads: Vec<ReplicaRead> = Vec::new();
        for op in ctx.client_ops {
            if op.target_node != node_id || op.outcome != ClientOutcome::Ok {
                continue;
            }
            let Some(comp_us) = op.complete_us else {
                continue;
            };
            if op.invoke_us < boot.t_us || boot.end_t_us.is_some_and(|e| comp_us > e) {
                continue;
            }
            if role_at(timeline, boot, op.invoke_us) != NodeRole::Replica {
                continue;
            }
            let Some(&(min_idx, max_idx)) = ctx
                .lin
                .feasible_bounds_by_attempt
                .get(&(op.op_id, op.attempt))
            else {
                continue;
            };
            let sub_epoch_inv = full_sync_cuts.partition_point(|&t| t <= op.invoke_us);
            let sub_epoch_comp = full_sync_cuts.partition_point(|&t| t <= comp_us);
            if sub_epoch_inv != sub_epoch_comp {
                // Read straddled a FULLRESYNC boundary; skip cross-resync pairing.
                continue;
            }
            reads.push(ReplicaRead {
                op_id: op.op_id,
                attempt: op.attempt,
                sub_epoch: sub_epoch_inv,
                invoke_us: op.invoke_us,
                complete_us: comp_us,
                min_idx,
                max_idx,
            });
        }

        if reads.len() < 2 {
            continue;
        }
        reads.sort_by_key(|r| (r.sub_epoch, r.invoke_us, r.op_id, r.attempt));

        let mut cur_sub_epoch = reads[0].sub_epoch;
        let mut done_heap: BinaryHeap<Reverse<(u64, usize, u64)>> = BinaryHeap::new();
        let mut max_prior: Option<(usize, u64)> = None;

        for r in &reads {
            if r.sub_epoch != cur_sub_epoch {
                cur_sub_epoch = r.sub_epoch;
                done_heap.clear();
                max_prior = None;
            }
            while let Some(&Reverse((comp, prev_min_idx, prev_op_id))) = done_heap.peek() {
                if comp < r.invoke_us {
                    done_heap.pop();
                    if max_prior.is_none_or(|(best, _)| prev_min_idx > best) {
                        max_prior = Some((prev_min_idx, prev_op_id));
                    }
                } else {
                    break;
                }
            }
            if let Some((prior_min_idx, prior_op_id)) = max_prior {
                if prior_min_idx > r.max_idx {
                    out.emit(Violation {
                        invariant: "ReplicaLineage",
                        category: InvariantCategory::Safety,
                        message: format!(
                            "non-monotonic replica read on `{node_id}` boot {}: op_id={} observed state <= {} after completed read op_id={} observed state >= {}",
                            boot.boot_id, r.op_id, r.max_idx, prior_op_id, prior_min_idx
                        ),
                        node_id: Some(node_id.to_owned()),
                        op_id: Some(r.op_id),
                        eu_id: None,
                        evidence: serde_json::json!({
                            "boot_id": boot.boot_id,
                            "prior_op_id": prior_op_id,
                            "prior_min_state_idx": prior_min_idx,
                            "read_op_id": r.op_id,
                            "read_max_state_idx": r.max_idx,
                        }),
                    });
                }
            }
            done_heap.push(Reverse((r.complete_us, r.min_idx, r.op_id)));
        }
    }
}

fn role_at(timeline: &NodeTimeline, boot: &BootRecord, t_us: u64) -> NodeRole {
    let mut role = boot.role;
    for rc in &timeline.role_changes {
        if rc.boot_id == boot.boot_id && rc.t_us <= t_us {
            role = rc.role;
        }
    }
    role
}

fn is_nonempty_replid(replid: &str) -> bool {
    !replid.is_empty() && replid != ZERO_REPLID
}

fn parse_parent(replid2: &str, second_replid_offset: i64) -> Option<(String, i64)> {
    if !is_nonempty_replid(replid2) || second_replid_offset <= 0 {
        None
    } else {
        Some((replid2.to_owned(), second_replid_offset - 1))
    }
}

/// Returns `true` iff another node acting as Primary performed an RDB sync transfer
/// (`ForklessComplete { target: Socket, ok: true }` or `SnapshotFork { purpose: Rdb }`) at
/// `repl_offset == target_offset` before `sync_t_us` and emitted NO subsequent `Mutate` record
/// with a `repl` anchor in that boot.
///
/// When a Valkey primary boots without a replication backlog, executes writes/expirations that
/// advance `primary_repl_offset > 0` under its boot `replid`, and then accepts its first replica
/// `PSYNC`, `createReplicationBacklog()` calls `changeReplicationId()` — producing a fresh
/// `replid` at that non-zero `repl_offset`. If the primary crashes (or stays quiet) before any
/// subsequent mutation or `INFO replication` sample logs that new `replid`, `dst-oracle` only
/// observes the new `replid` on the replica's `ReplSync { full_sync: true }` record.
fn corroborated_by_quiet_primary_sync_replid_change(
    ctx: &CheckContext<'_>,
    replica_node_id: &str,
    sync_t_us: u64,
    target_offset: i64,
) -> bool {
    for (other_id, recs) in &ctx.run.node_traces {
        if other_id == replica_node_id {
            continue;
        }
        let mut role_by_boot: BTreeMap<u32, NodeRole> = BTreeMap::new();
        let mut candidate_syncs: Vec<(u32, u64)> = Vec::new();
        for rec in recs {
            match &rec.payload {
                NodeTracePayload::Lifecycle(LifecycleEvent::Boot { role, .. })
                | NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange { role, .. }) => {
                    role_by_boot.insert(rec.boot_id, *role);
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
                    target: ForklessTarget::Socket,
                    repl_offset,
                    ok: true,
                    ..
                }) if rec.t_us <= sync_t_us
                    && *repl_offset == target_offset
                    && role_by_boot.get(&rec.boot_id) == Some(&NodeRole::Primary) =>
                {
                    candidate_syncs.push((rec.boot_id, rec.seq));
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose: ForkPurpose::Rdb,
                    repl_offset,
                    ..
                }) if rec.t_us <= sync_t_us
                    && *repl_offset == target_offset
                    && role_by_boot.get(&rec.boot_id) == Some(&NodeRole::Primary) =>
                {
                    candidate_syncs.push((rec.boot_id, rec.seq));
                }
                _ => {}
            }
        }
        for (boot_id, sync_seq) in candidate_syncs {
            let had_post_sync_repl_mutate = recs.iter().any(|rec| {
                rec.boot_id == boot_id
                    && rec.seq > sync_seq
                    && matches!(
                        &rec.payload,
                        NodeTracePayload::Mutate(m) if m.repl.is_some()
                    )
            });
            if !had_post_sync_repl_mutate {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use dst_schema::ByteStr;

    fn mk_sub(cause: MutateCause, argv: &[&str]) -> MutateSubOp {
        MutateSubOp {
            seq: 1,
            tx_index: 0,
            cause,
            db: 0,
            slot: 0,
            argv: argv.iter().map(|s| ByteStr::from(*s)).collect(),
            aof: None,
            repl: None,
            migration_job: None,
        }
    }

    #[test]
    fn replicated_eu_payload_matches_allows_omitted_single_key_pfcount_on_warm_replica() {
        let pfcount = mk_sub(MutateCause::Client, &["PFCOUNT", "hll:0"]);
        let hdel = mk_sub(MutateCause::Client, &["HDEL", "h:2", "f6", "f4"]);
        let set_op = mk_sub(MutateCause::Client, &["SET", "k:1", "v1"]);

        // Warm replica omits primary's single-key cache-warming PFCOUNT (leading or trailing).
        assert!(replicated_eu_payload_matches(
            std::slice::from_ref(&hdel),
            &[pfcount.clone(), hdel.clone()]
        ));
        assert!(replicated_eu_payload_matches(
            std::slice::from_ref(&hdel),
            &[hdel.clone(), pfcount.clone()]
        ));
        // Negative controls: replica may NOT omit a real mutation, nor invent a PFCOUNT,
        // nor omit a multi-key PFCOUNT (arity 3).
        assert!(!replicated_eu_payload_matches(
            std::slice::from_ref(&hdel),
            &[set_op, hdel.clone()]
        ));
        assert!(!replicated_eu_payload_matches(
            &[pfcount.clone(), hdel.clone()],
            std::slice::from_ref(&hdel)
        ));
        let multi_pfcount = mk_sub(MutateCause::Client, &["PFCOUNT", "hll:0", "hll:1"]);
        assert!(!replicated_eu_payload_matches(
            std::slice::from_ref(&hdel),
            &[multi_pfcount, hdel.clone()]
        ));

        // Mid-EXEC SIGKILL prefix on the final EU of a crashed boot matches only when
        // `allow_crash_prefix` is true and every emitted sub-op matches in order.
        let set_a = mk_sub(MutateCause::Repl, &["SET", "s:15", "v1"]);
        let set_b = mk_sub(MutateCause::Repl, &["SET", "s:7", "v2"]);
        let set_wrong = mk_sub(MutateCause::Repl, &["SET", "s:99", "v9"]);
        assert!(!replicated_eu_payload_matches_inner(
            std::slice::from_ref(&set_a),
            &[set_a.clone(), set_b.clone()],
            false
        ));
        assert!(replicated_eu_payload_matches_inner(
            std::slice::from_ref(&set_a),
            &[set_a.clone(), set_b.clone()],
            true
        ));
        assert!(!replicated_eu_payload_matches_inner(
            std::slice::from_ref(&set_wrong),
            &[set_a, set_b],
            true
        ));
    }
}
