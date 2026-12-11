// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Batch (`MULTI..EXEC` and dynamic `EVAL`/`EVALSHA`) reply verification and aborted-script
//! matching against recorded [`ExecutionUnit`] mutation traces.

use super::command_matching::{
    consume_spop_extra_records, consume_xautoclaim_records, consume_xclaim_records,
    consume_xreadgroup_records, getex_allows_rec_cmd, hgetex_allows_rec_cmd, hsetex_abs_expire_ms,
    hsetex_allows_rec_cmd, is_control_or_admin_cmd, is_definitely_noop_write_reply,
    record_is_xgroup_createconsumer, record_mutated_keys, set_allows_del,
    xautoclaim_reply_is_empty, xclaim_requested_ids,
};
use super::internal_corroboration::{internal_rec_touches_sub, skip_internal_records};
use super::LinearizabilityViolation;
use crate::durability::{ExecutionUnit, NodeTimeline};
use crate::kv_model::command_meta::cmd_to_upper;
use crate::kv_model::script::{
    parse_lua_error_sub_idx, DynamicScriptMode, DynamicScriptPlan, DynamicSubCmd,
};
use crate::kv_model::stream::{extract_xread_reply_streams, parse_xread};
use crate::kv_model::{
    apply_propagated_argv, check_read_reply, check_semantic_error, check_write_reply,
    extract_geoadd_members, extract_hash_fields, extract_op_keys, extract_zadd_members,
    is_pure_read_cmd, is_script_cmd, is_valid_noop_write_reply, msetex_pairs_prefix,
    parse_hash_fields_tail, parse_valkey_i64, CustomCommandModel, DbId, KeyAccess, KvState,
    ReplyMatch,
};
use crate::loader::LoadedRun;
use dst_schema::{ByteStr, ClientHistoryRecord, MutateCause, RespValue};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BatchKind {
    Multi,
    DynamicEval(DynamicScriptMode),
}

impl BatchKind {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Multi => "MULTI",
            Self::DynamicEval(DynamicScriptMode::Pcall) => "EVAL(--dst_dyn:pcall)",
            Self::DynamicEval(DynamicScriptMode::Call) => "EVAL(--dst_dyn:call)",
            Self::DynamicEval(DynamicScriptMode::Ro) => "EVAL_RO(--dst_dyn:ro)",
        }
    }

    pub(super) fn allows_inline_errors(self) -> bool {
        !matches!(self, Self::DynamicEval(DynamicScriptMode::Call))
    }

    pub(super) fn is_eval(self) -> bool {
        matches!(self, Self::DynamicEval(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BatchFaultCtx {
    pub(super) maxmemory: u64,
    pub(super) has_min_replicas: bool,
    pub(super) has_disk_errors: bool,
}

impl BatchFaultCtx {
    pub(super) fn for_node(run: &LoadedRun, node_id: &str, timeline: &NodeTimeline) -> Self {
        let has_min_replicas = run
            .schedule
            .topology
            .nodes
            .iter()
            .find(|n| n.node_id == node_id)
            .is_some_and(|spec| {
                spec.valkey_config.iter().any(|(k, vals)| {
                    (k.eq_ignore_ascii_case("min-replicas-to-write")
                        || k.eq_ignore_ascii_case("min-slaves-to-write"))
                        && vals
                            .iter()
                            .any(|v| v.trim().parse::<u64>().is_ok_and(|n| n > 0))
                })
            })
            || run.schedule.atoms.iter().any(|atom| {
                if let dst_schema::FaultAction::ValkeyAdmin { pipeline, .. } = &atom.action {
                    pipeline.iter().any(|cmd| {
                        cmd.len() >= 4
                            && cmd[0].eq_ignore_ascii_case("CONFIG")
                            && cmd[1].eq_ignore_ascii_case("SET")
                            && (cmd[2].eq_ignore_ascii_case("min-replicas-to-write")
                                || cmd[2].eq_ignore_ascii_case("min-slaves-to-write"))
                            && cmd[3].trim().parse::<u64>().is_ok_and(|n| n > 0)
                    })
                } else {
                    false
                }
            });
        let has_disk_errors = !timeline.disk_errors.is_empty();
        Self {
            maxmemory: timeline.maxmemory,
            has_min_replicas,
            has_disk_errors,
        }
    }
}

pub(super) fn is_operational_inline_error(
    code: &str,
    msg: &str,
    fault_ctx: BatchFaultCtx,
    is_eval: bool,
) -> bool {
    if code.eq_ignore_ascii_case("NOPERM")
        || code.eq_ignore_ascii_case("READONLY")
        || code.eq_ignore_ascii_case("LOADING")
        || code.eq_ignore_ascii_case("BUSY")
        || code.eq_ignore_ascii_case("MASTERDOWN")
        || code.eq_ignore_ascii_case("NOSCRIPT")
    {
        return true;
    }
    if code.eq_ignore_ascii_case("NOREPLICAS") && fault_ctx.has_min_replicas {
        return true;
    }
    if code.eq_ignore_ascii_case("OOM") && fault_ctx.maxmemory > 0 {
        return true;
    }
    if code.eq_ignore_ascii_case("MISCONF") && fault_ctx.has_disk_errors {
        return true;
    }
    is_eval
        && code.eq_ignore_ascii_case("ERR")
        && (msg.contains("not allowed from")
            || msg.contains("Write commands are not allowed")
            || msg.contains("Script attempted")
            || msg.contains("unknown command")
            || msg.contains("Unknown command"))
}

#[allow(clippy::too_many_arguments)]
fn is_valid_script_abort_error(
    state: &KvState,
    db: DbId,
    sub_cmd: &str,
    sub_args: &[ByteStr],
    code: &str,
    msg: &str,
    wall_range: (i64, i64),
    fault_ctx: BatchFaultCtx,
) -> bool {
    if is_operational_inline_error(code, msg, fault_ctx, true) {
        return true;
    }
    match sub_cmd {
        "PUBLISH" | "SPUBLISH" => sub_args.len() != 2,
        "PING" => sub_args.len() > 1,
        "ECHO" => sub_args.len() != 1,
        _ => check_semantic_error(state, db, sub_cmd, sub_args, code, wall_range).is_match(),
    }
}

fn is_unconditional_writer(cmd_upper: &str, args: &[ByteStr]) -> bool {
    match cmd_upper {
        "SET" => {
            let has_cond_or_abs_ttl = args.get(2..).is_some_and(|rest| {
                rest.iter().any(|a| {
                    a.as_str().is_some_and(|s| {
                        s.eq_ignore_ascii_case("NX")
                            || s.eq_ignore_ascii_case("XX")
                            || s.eq_ignore_ascii_case("EXAT")
                            || s.eq_ignore_ascii_case("PXAT")
                    })
                })
            });
            !has_cond_or_abs_ttl
        }
        "SETEX" | "PSETEX" | "MSET" | "GETSET" | "INCR" | "DECR" | "INCRBY" | "DECRBY"
        | "INCRBYFLOAT" | "LPUSH" | "RPUSH" | "HINCRBY" | "HINCRBYFLOAT" | "PUBLISH"
        | "SPUBLISH" => true,
        "XADD" => !args.get(1..).is_some_and(|rest| {
            rest.iter()
                .any(|a| a.as_bytes().eq_ignore_ascii_case(b"NOMKSTREAM"))
        }),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_mutating_batch_reply(
    kind: BatchKind,
    op: &ClientHistoryRecord,
    subs: &[DynamicSubCmd],
    reply: &RespValue,
    eu: &ExecutionUnit,
    timeline: &NodeTimeline,
    wall_range: (i64, i64),
    fault_ctx: BatchFaultCtx,
    custom_models: &[&dyn CustomCommandModel],
    violations: &mut Vec<LinearizabilityViolation>,
) -> Vec<(DbId, Vec<u8>)> {
    let label = kind.label();
    let RespValue::Array { elements } = reply else {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(op.target_node.clone()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "executed {label} op_id={} expected Array reply, got {reply:?}",
                op.op_id
            ),
            evidence: serde_json::json!({ "reply": reply }),
        });
        return Vec::new();
    };
    if elements.len() != subs.len() {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(op.target_node.clone()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "executed {label} op_id={} reply len {} != sub_ops len {}",
                op.op_id,
                elements.len(),
                subs.len()
            ),
            evidence: serde_json::json!({
                "reply_len": elements.len(),
                "sub_ops_len": subs.len(),
            }),
        });
        return Vec::new();
    }

    let mut cur_state = timeline.states[eu.timeline_idx - 1].clone();
    let mut cur_db = op.db;
    let mut trace_pos = 0usize;
    let mut observed_pre_keys: Vec<(DbId, Vec<u8>)> = Vec::new();
    let mut mutated_keys: BTreeSet<(DbId, Vec<u8>)> = BTreeSet::new();
    let mut mutated_dbs: BTreeSet<DbId> = BTreeSet::new();
    let mut mutated_all_dbs = false;
    let mut had_opaque_sub_cmd = false;

    for (sub_idx, (sub, sub_reply)) in subs.iter().zip(elements.iter()).enumerate() {
        let sub_cmd = cmd_to_upper(sub.cmd.as_bytes()).unwrap_or_default();

        if let RespValue::Error { code, val } = sub_reply {
            if !kind.allows_inline_errors() {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) returned inline error {sub_reply:?} in call mode",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_reply": sub_reply,
                    }),
                });
                continue;
            }
            if is_operational_inline_error(code, &val.to_lossy_string(), fault_ctx, kind.is_eval())
            {
                continue;
            }
        }

        if sub_cmd == "SELECT" {
            if !matches!(sub_reply, RespValue::Error { .. }) {
                if let Some(d) = sub
                    .args
                    .first()
                    .and_then(|a| parse_valkey_i64(a.as_bytes()))
                    .and_then(|v| u32::try_from(v).ok())
                {
                    cur_db = d;
                }
            }
            continue;
        }

        if matches!(sub_cmd.as_str(), "PING" | "ECHO") {
            if let ReplyMatch::Mismatch(msg) = check_read_reply(
                &cur_state,
                cur_db,
                sub.cmd.as_bytes(),
                &sub.args,
                sub_reply,
                wall_range,
            ) {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) reply mismatch: {msg}",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_reply": sub_reply,
                    }),
                });
            }
            continue;
        }

        if matches!(sub_cmd.as_str(), "PUBLISH" | "SPUBLISH") {
            if matches!(sub_reply, RespValue::Error { .. }) {
                continue;
            }
            if sub_reply.as_int().is_none_or(|n| n < 0) {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) expected non-negative Int reply, got {sub_reply:?}",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_reply": sub_reply,
                    }),
                });
                continue;
            }
            while trace_pos < eu.records.len()
                && eu.records[trace_pos].cause == MutateCause::Internal
            {
                let rec = &eu.records[trace_pos];
                let _ = apply_propagated_argv(
                    &mut cur_state,
                    rec.db,
                    &rec.argv,
                    eu.wall_ms,
                    custom_models,
                );
                trace_pos += 1;
            }
            if trace_pos < eu.records.len()
                && sub_matches_trace_record(cur_db, &sub_cmd, &sub.args, &eu.records[trace_pos])
            {
                trace_pos += 1;
            } else {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) missing propagated trace record",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_args": sub.args,
                        "trace_pos": trace_pos,
                    }),
                });
            }
            continue;
        }

        if is_script_cmd(&sub_cmd) {
            had_opaque_sub_cmd = true;
            continue;
        }
        if is_control_or_admin_cmd(&sub_cmd) {
            continue;
        }

        // Consume any leading `cause=internal` lazy-expire records that specifically touch this
        // sub-command's key(s) so read and no-op checks see exact post-expiry state without
        // prematurely expiring keys for `DBSIZE`/`HLEN` or unrelated later sub-commands.
        while trace_pos < eu.records.len()
            && eu.records[trace_pos].cause == MutateCause::Internal
            && internal_rec_touches_sub(&eu.records[trace_pos], cur_db, &sub_cmd, &sub.args)
        {
            let rec = &eu.records[trace_pos];
            let _ =
                apply_propagated_argv(&mut cur_state, rec.db, &rec.argv, eu.wall_ms, custom_models);
            trace_pos += 1;
        }

        if is_pure_read_cmd(&sub_cmd, &sub.args) {
            if !mutated_all_dbs && !mutated_dbs.contains(&cur_db) {
                match extract_op_keys(sub.cmd.as_bytes(), &sub.args) {
                    KeyAccess::ReadKeys(ks) | KeyAccess::WriteKeys(ks) => {
                        for k in ks {
                            let dk = (cur_db, k);
                            if !mutated_keys.contains(&dk) {
                                observed_pre_keys.push(dk);
                            }
                        }
                    }
                    KeyAccess::AllKeysInDb | KeyAccess::AllDbs | KeyAccess::Keyless => {}
                }
            }
            if let ReplyMatch::Mismatch(msg) = check_read_reply(
                &cur_state,
                cur_db,
                sub.cmd.as_bytes(),
                &sub.args,
                sub_reply,
                wall_range,
            ) {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) read reply mismatch: {msg}",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_reply": sub_reply,
                    }),
                });
            }
            continue;
        }

        // Semantic error inside MULTI/pcall never propagates a mutation.
        if matches!(sub_reply, RespValue::Error { .. }) {
            if !is_valid_noop_write_reply(
                &cur_state,
                cur_db,
                sub.cmd.as_bytes(),
                &sub.args,
                sub_reply,
                wall_range,
            ) {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) error reply {sub_reply:?} invalid for state",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_reply": sub_reply,
                    }),
                });
            }
            continue;
        }

        // Guaranteed no-op write replies NEVER propagate a trace record; validate them directly
        // against `cur_state` without touching `trace_pos` so they cannot steal a later sub-op's
        // record on the same key.
        if is_definitely_noop_write_reply(&sub_cmd, &sub.args, sub_reply) {
            if !is_valid_noop_write_reply(
                &cur_state,
                cur_db,
                sub.cmd.as_bytes(),
                &sub.args,
                sub_reply,
                wall_range,
            ) {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) no-op reply {sub_reply:?} invalid for state",
                        op.op_id
                    ),
                    evidence: serde_json::json!({
                        "sub_idx": sub_idx,
                        "sub_cmd": sub_cmd,
                        "sub_reply": sub_reply,
                    }),
                });
            }
            continue;
        }

        // Peek past any remaining `cause=internal` records (e.g. `maxmemory` evictions or
        // `HSETEX KEEPTTL` expired-field `HDEL`s preceding a mutating sub-op).
        let mut next_non_internal = trace_pos;
        while next_non_internal < eu.records.len()
            && eu.records[next_non_internal].cause == MutateCause::Internal
        {
            next_non_internal += 1;
        }

        let has_matching_trace = next_non_internal < eu.records.len()
            && sub_matches_trace_record(
                cur_db,
                &sub_cmd,
                &sub.args,
                &eu.records[next_non_internal],
            )
            && !(sub_cmd == "XAUTOCLAIM"
                && xautoclaim_reply_is_empty(sub_reply)
                && !sub
                    .args
                    .first()
                    .zip(sub.args.get(1))
                    .zip(sub.args.get(2))
                    .is_some_and(|((k, g), c)| {
                        record_is_xgroup_createconsumer(
                            &eu.records[next_non_internal],
                            cur_db,
                            k.as_bytes(),
                            g.as_bytes(),
                            c.as_bytes(),
                        )
                    }))
            && !(sub_cmd == "XREADGROUP"
                && (sub_reply.is_nil()
                    || extract_xread_reply_streams(sub_reply)
                        .is_some_and(|st| st.iter().all(|(_, items)| items.is_empty())))
                && parse_xread("XREADGROUP", &sub.args).is_ok_and(|parsed| {
                    parsed.group_consumer.is_some_and(|(g, c)| {
                        !parsed.streams.iter().any(|(k, _)| {
                            record_is_xgroup_createconsumer(
                                &eu.records[next_non_internal],
                                cur_db,
                                k,
                                g,
                                c,
                            )
                        })
                    })
                }));

        if !has_matching_trace
            && is_valid_noop_write_reply(
                &cur_state,
                cur_db,
                sub.cmd.as_bytes(),
                &sub.args,
                sub_reply,
                wall_range,
            )
        {
            continue;
        }

        // Commit any leading `cause=internal` records that ran immediately before this write
        // (such as `maxmemory` evictions or `HSETEX KEEPTTL` expired-field `HDEL`s).
        while trace_pos < next_non_internal {
            let rec = &eu.records[trace_pos];
            record_mutated_keys(
                rec,
                &mut mutated_keys,
                &mut mutated_dbs,
                &mut mutated_all_dbs,
            );
            let _ =
                apply_propagated_argv(&mut cur_state, rec.db, &rec.argv, eu.wall_ms, custom_models);
            trace_pos += 1;
        }

        if trace_pos >= eu.records.len() {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(op.target_node.clone()),
                op_id: Some(op.op_id),
                eu_id: Some(eu.id.clone()),
                message: format!(
                    "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) mutated reply {sub_reply:?} has no remaining trace record",
                    op.op_id
                ),
                evidence: serde_json::json!({
                    "sub_idx": sub_idx,
                    "sub_cmd": sub_cmd,
                    "sub_reply": sub_reply,
                }),
            });
            continue;
        }

        let prev_state = cur_state.clone();
        if sub_cmd == "XREADGROUP" {
            let consumed = consume_xreadgroup_records(
                cur_db,
                &sub.args,
                sub_reply,
                &eu.records,
                &mut trace_pos,
                &mut cur_state,
                eu.wall_ms,
                custom_models,
                &mut mutated_keys,
                &mut mutated_dbs,
                &mut mutated_all_dbs,
            );
            if consumed == 0 {
                // Fallback: consume single matching record if reply shape was unexpected.
                let rec = &eu.records[trace_pos];
                record_mutated_keys(
                    rec,
                    &mut mutated_keys,
                    &mut mutated_dbs,
                    &mut mutated_all_dbs,
                );
                let _ = apply_propagated_argv(
                    &mut cur_state,
                    rec.db,
                    &rec.argv,
                    eu.wall_ms,
                    custom_models,
                );
                trace_pos += 1;
            }
        } else {
            let rec = &eu.records[trace_pos];
            record_mutated_keys(
                rec,
                &mut mutated_keys,
                &mut mutated_dbs,
                &mut mutated_all_dbs,
            );
            let _ =
                apply_propagated_argv(&mut cur_state, rec.db, &rec.argv, eu.wall_ms, custom_models);
            trace_pos += 1;

            if sub_cmd == "XCLAIM" {
                consume_xclaim_records(
                    cur_db,
                    &sub.args,
                    sub_reply,
                    &eu.records,
                    &mut trace_pos,
                    &mut cur_state,
                    eu.wall_ms,
                    custom_models,
                    &mut mutated_keys,
                    &mut mutated_dbs,
                    &mut mutated_all_dbs,
                );
            } else if sub_cmd == "XAUTOCLAIM" {
                consume_xautoclaim_records(
                    cur_db,
                    &sub.args,
                    sub_reply,
                    &eu.records,
                    &mut trace_pos,
                    &mut cur_state,
                    eu.wall_ms,
                    custom_models,
                    &mut mutated_keys,
                    &mut mutated_dbs,
                    &mut mutated_all_dbs,
                );
            } else if sub_cmd == "SPOP" {
                consume_spop_extra_records(
                    cur_db,
                    &sub.args,
                    sub_reply,
                    &rec.argv,
                    &eu.records,
                    &mut trace_pos,
                    &mut cur_state,
                    eu.wall_ms,
                    custom_models,
                    &mut mutated_keys,
                    &mut mutated_dbs,
                    &mut mutated_all_dbs,
                );
            } else if sub_can_emit_trailing_pexpireat(&sub_cmd, &sub.args, &rec.argv)
                && trace_pos < eu.records.len()
            {
                let next_rec = &eu.records[trace_pos];
                let next_cmd = next_rec
                    .argv
                    .first()
                    .and_then(|a| cmd_to_upper(a.as_bytes()))
                    .unwrap_or_default();
                if next_rec.db == cur_db
                    && next_cmd == "PEXPIREAT"
                    && next_rec.argv.get(1) == sub.args.first()
                {
                    record_mutated_keys(
                        next_rec,
                        &mut mutated_keys,
                        &mut mutated_dbs,
                        &mut mutated_all_dbs,
                    );
                    let _ = apply_propagated_argv(
                        &mut cur_state,
                        next_rec.db,
                        &next_rec.argv,
                        eu.wall_ms,
                        custom_models,
                    );
                    trace_pos += 1;
                }
            }
        }

        if let ReplyMatch::Mismatch(msg) = check_write_reply(
            &prev_state,
            &cur_state,
            cur_db,
            sub.cmd.as_bytes(),
            &sub.args,
            sub_reply,
            wall_range,
        ) {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(op.target_node.clone()),
                op_id: Some(op.op_id),
                eu_id: Some(eu.id.clone()),
                message: format!(
                    "{label} op_id={} sub_op[{sub_idx}] ({sub_cmd}) write reply mismatch: {msg}",
                    op.op_id
                ),
                evidence: serde_json::json!({
                    "sub_idx": sub_idx,
                    "sub_cmd": sub_cmd,
                    "sub_reply": sub_reply,
                }),
            });
        }
    }

    // Consume any trailing `cause=internal` records (e.g. final read lazy-expire or `PFCOUNT`).
    while trace_pos < eu.records.len() && eu.records[trace_pos].cause == MutateCause::Internal {
        trace_pos += 1;
    }
    if !had_opaque_sub_cmd && trace_pos < eu.records.len() {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(op.target_node.clone()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "{label} op_id={} left {} unconsumed non-internal trace record(s) starting at index {trace_pos}",
                op.op_id,
                eu.records.len() - trace_pos
            ),
            evidence: serde_json::json!({
                "trace_pos": trace_pos,
                "total_records": eu.records.len(),
                "first_unconsumed_argv": eu.records[trace_pos].argv,
            }),
        });
    }

    observed_pre_keys
}

/// Computes candidate post-consumption trace indices for a single mutating sub-command inside an
/// aborted `server.call` script (where individual sub-replies are not returned to the client).
fn aborted_sub_match_end_positions(
    cur_db: DbId,
    sub_cmd: &str,
    sub_args: &[ByteStr],
    records: &[crate::durability::MutateSubOp],
    start: usize,
) -> Vec<usize> {
    if start >= records.len()
        || !sub_matches_trace_record(cur_db, sub_cmd, sub_args, &records[start])
    {
        return Vec::new();
    }
    let mut ends = Vec::new();
    match sub_cmd {
        "XREADGROUP" => {
            let Ok(parsed) = parse_xread("XREADGROUP", sub_args) else {
                ends.push(start + 1);
                return ends;
            };
            let Some((group, consumer)) = parsed.group_consumer else {
                ends.push(start + 1);
                return ends;
            };
            let stream_set: BTreeSet<&[u8]> = parsed.streams.iter().map(|(k, _)| *k).collect();
            let mut p = start;
            while p < records.len() {
                let r = &records[p];
                if r.db != cur_db || r.cause == MutateCause::Internal {
                    break;
                }
                let rcmd = r
                    .argv
                    .first()
                    .and_then(|a| cmd_to_upper(a.as_bytes()))
                    .unwrap_or_default();
                let ok = match rcmd.as_str() {
                    "XCLAIM" => {
                        !parsed.noack
                            && r.argv
                                .get(1)
                                .map(ByteStr::as_bytes)
                                .is_some_and(|k| stream_set.contains(k))
                            && r.argv.get(2).map(ByteStr::as_bytes) == Some(group)
                            && r.argv.get(3).map(ByteStr::as_bytes) == Some(consumer)
                    }
                    "XGROUP" => {
                        let sub_op = r.argv.get(1).and_then(ByteStr::as_str).unwrap_or("");
                        let k_ok = r
                            .argv
                            .get(2)
                            .map(ByteStr::as_bytes)
                            .is_some_and(|k| stream_set.contains(k));
                        let g_ok = r.argv.get(3).map(ByteStr::as_bytes) == Some(group);
                        k_ok && g_ok
                            && (sub_op.eq_ignore_ascii_case("SETID")
                                || (sub_op.eq_ignore_ascii_case("CREATECONSUMER")
                                    && r.argv.get(4).map(ByteStr::as_bytes) == Some(consumer)))
                    }
                    "XREADGROUP" if p == start => true,
                    _ => false,
                };
                if !ok {
                    break;
                }
                p += 1;
                ends.push(p);
                if rcmd == "XREADGROUP" {
                    break;
                }
            }
        }
        "XCLAIM" => {
            let req_ids = xclaim_requested_ids(sub_args);
            let mut p = start;
            let first_cmd = records[start]
                .argv
                .first()
                .and_then(|a| cmd_to_upper(a.as_bytes()))
                .unwrap_or_default();
            let (key_b, grp_b, cons_b) = (
                sub_args.first().map(ByteStr::as_bytes),
                sub_args.get(1).map(ByteStr::as_bytes),
                sub_args.get(2).map(ByteStr::as_bytes),
            );
            if first_cmd != "XCLAIM" {
                ends.push(start + 1);
                let first_is_setid = first_cmd == "XGROUP"
                    && records[start]
                        .argv
                        .get(1)
                        .and_then(ByteStr::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("SETID"));
                if first_is_setid {
                    if let (Some(k), Some(g), Some(c), Some(next_r)) =
                        (key_b, grp_b, cons_b, records.get(start + 1))
                    {
                        if record_is_xgroup_createconsumer(next_r, cur_db, k, g, c) {
                            ends.push(start + 2);
                        }
                    }
                }
            } else {
                let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
                while p < records.len() {
                    let r = &records[p];
                    if r.db != cur_db || r.cause == MutateCause::Internal {
                        break;
                    }
                    let rcmd = r
                        .argv
                        .first()
                        .and_then(|a| cmd_to_upper(a.as_bytes()))
                        .unwrap_or_default();
                    if rcmd != "XCLAIM"
                        || r.argv.get(1) != sub_args.first()
                        || r.argv.get(2) != sub_args.get(1)
                    {
                        break;
                    }
                    let Some(id_b) = r.argv.get(5).map(ByteStr::as_bytes) else {
                        break;
                    };
                    if !req_ids.contains(id_b) || !seen.insert(id_b) {
                        break;
                    }
                    p += 1;
                    ends.push(p);
                }
                if let (Some(k), Some(g), Some(c), Some(next_r)) =
                    (key_b, grp_b, cons_b, records.get(p))
                {
                    if record_is_xgroup_createconsumer(next_r, cur_db, k, g, c) {
                        ends.push(p + 1);
                    }
                }
            }
        }
        "XAUTOCLAIM" => {
            let mut p = start;
            let first_cmd = records[start]
                .argv
                .first()
                .and_then(|a| cmd_to_upper(a.as_bytes()))
                .unwrap_or_default();
            if first_cmd != "XCLAIM" {
                ends.push(start + 1);
            } else {
                while p < records.len() {
                    let r = &records[p];
                    if r.db != cur_db || r.cause == MutateCause::Internal {
                        break;
                    }
                    let rcmd = r
                        .argv
                        .first()
                        .and_then(|a| cmd_to_upper(a.as_bytes()))
                        .unwrap_or_default();
                    // Dangling PEL deletions propagate with the old owner consumer (`t_stream.c:3618`).
                    if rcmd != "XCLAIM"
                        || r.argv.get(1) != sub_args.first()
                        || r.argv.get(2) != sub_args.get(1)
                    {
                        break;
                    }
                    p += 1;
                    ends.push(p);
                }
                if let (Some(k), Some(g), Some(c), Some(next_r)) = (
                    sub_args.first().map(ByteStr::as_bytes),
                    sub_args.get(1).map(ByteStr::as_bytes),
                    sub_args.get(2).map(ByteStr::as_bytes),
                    records.get(p),
                ) {
                    if record_is_xgroup_createconsumer(next_r, cur_db, k, g, c) {
                        ends.push(p + 1);
                    }
                }
            }
        }
        "SPOP" => {
            let first_cmd = records[start]
                .argv
                .first()
                .and_then(|a| cmd_to_upper(a.as_bytes()))
                .unwrap_or_default();
            if first_cmd != "SREM" {
                ends.push(start + 1);
            } else {
                let mut p = start;
                while p < records.len() {
                    let r = &records[p];
                    if r.db != cur_db || r.cause == MutateCause::Internal {
                        break;
                    }
                    let rcmd = r
                        .argv
                        .first()
                        .and_then(|a| cmd_to_upper(a.as_bytes()))
                        .unwrap_or_default();
                    if rcmd != "SREM" || r.argv.get(1) != sub_args.first() {
                        break;
                    }
                    p += 1;
                    ends.push(p);
                }
            }
        }
        _ => {
            ends.push(start + 1);
            if sub_can_emit_trailing_pexpireat(sub_cmd, sub_args, &records[start].argv)
                && start + 1 < records.len()
            {
                let next_rec = &records[start + 1];
                let next_cmd = next_rec
                    .argv
                    .first()
                    .and_then(|a| cmd_to_upper(a.as_bytes()))
                    .unwrap_or_default();
                if next_rec.db == cur_db
                    && next_cmd == "PEXPIREAT"
                    && next_rec.argv.get(1) == sub_args.first()
                {
                    ends.push(start + 2);
                }
            }
        }
    }
    ends
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_aborted_dynamic_eval_with_eu(
    op: &ClientHistoryRecord,
    plan: &DynamicScriptPlan,
    code: &str,
    val: &ByteStr,
    eu: &ExecutionUnit,
    timeline: &NodeTimeline,
    wall_range: (i64, i64),
    fault_ctx: BatchFaultCtx,
    custom_models: &[&dyn CustomCommandModel],
    violations: &mut Vec<LinearizabilityViolation>,
) {
    let err_msg = val.to_lossy_string();
    // Operational script-level errors (e.g. OOM/BUSY/NOREPLICAS) can abort even pcall scripts mid-flight.
    if plan.mode != DynamicScriptMode::Call
        && !is_operational_inline_error(code, &err_msg, fault_ctx, true)
    {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(op.target_node.clone()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "dynamic EVAL op_id={} ({:?}) emitted EU yet returned non-operational script error -{code} {err_msg}",
                op.op_id, plan.mode
            ),
            evidence: serde_json::json!({
                "mode": format!("{:?}", plan.mode),
                "code": code,
                "error": err_msg,
            }),
        });
        return;
    }

    let err_hint_idx = parse_lua_error_sub_idx(&err_msg);
    if let Some(hint) = err_hint_idx {
        if hint >= plan.commands.len() {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(op.target_node.clone()),
                op_id: Some(op.op_id),
                eu_id: Some(eu.id.clone()),
                message: format!(
                    "aborted dynamic EVAL op_id={} error line references sub_op[{hint}] >= len {}",
                    op.op_id,
                    plan.commands.len()
                ),
                evidence: serde_json::json!({ "hint_idx": hint, "error": err_msg }),
            });
            return;
        }
    }

    // Precompute every intermediate KvState across `eu.records[0..=N]` once (zero clones in DFS).
    let mut prefix_states: Vec<KvState> = Vec::with_capacity(eu.records.len() + 1);
    let mut cur = timeline.states[eu.timeline_idx - 1].clone();
    prefix_states.push(cur.clone());
    for rec in &eu.records {
        let _ = apply_propagated_argv(&mut cur, rec.db, &rec.argv, eu.wall_ms, custom_models);
        prefix_states.push(cur.clone());
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        cmd_idx: usize,
        trace_pos: usize,
        cur_db: DbId,
        plan: &DynamicScriptPlan,
        eu: &ExecutionUnit,
        prefix_states: &[KvState],
        err_hint_idx: Option<usize>,
        code: &str,
        err_msg: &str,
        wall_range: (i64, i64),
        fault_ctx: BatchFaultCtx,
        memo: &mut BTreeMap<(usize, usize, DbId), bool>,
    ) -> bool {
        if let Some(&cached) = memo.get(&(cmd_idx, trace_pos, cur_db)) {
            return cached;
        }
        if cmd_idx >= plan.commands.len() {
            memo.insert((cmd_idx, trace_pos, cur_db), false);
            return false;
        }

        let sub = &plan.commands[cmd_idx];
        let sub_cmd = cmd_to_upper(sub.cmd.as_bytes()).unwrap_or_default();

        // Option 1: script aborted on `plan.commands[cmd_idx]`, after emitting all non-internal EU records.
        let tail_pos = skip_internal_records(&eu.records, trace_pos);
        if tail_pos == eu.records.len() && err_hint_idx.is_none_or(|h| h == cmd_idx) {
            let err_ok = is_valid_script_abort_error(
                &prefix_states[trace_pos],
                cur_db,
                &sub_cmd,
                &sub.args,
                code,
                err_msg,
                wall_range,
                fault_ctx,
            ) || (tail_pos != trace_pos
                && is_valid_script_abort_error(
                    &prefix_states[tail_pos],
                    cur_db,
                    &sub_cmd,
                    &sub.args,
                    code,
                    err_msg,
                    wall_range,
                    fault_ctx,
                ));
            if err_ok {
                memo.insert((cmd_idx, trace_pos, cur_db), true);
                return true;
            }
        }

        // Option 2: `plan.commands[cmd_idx]` succeeded as part of the committed prefix `0..k`.
        if err_hint_idx.is_some_and(|h| cmd_idx >= h) {
            memo.insert((cmd_idx, trace_pos, cur_db), false);
            return false;
        }

        let mut ok = false;
        let next_non_int = skip_internal_records(&eu.records, trace_pos);
        if sub_cmd == "SELECT" {
            let next_db = sub
                .args
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(cur_db);
            ok = dfs(
                cmd_idx + 1,
                trace_pos,
                next_db,
                plan,
                eu,
                prefix_states,
                err_hint_idx,
                code,
                err_msg,
                wall_range,
                fault_ctx,
                memo,
            );
        } else if matches!(sub_cmd.as_str(), "PUBLISH" | "SPUBLISH") {
            if next_non_int < eu.records.len()
                && sub_matches_trace_record(cur_db, &sub_cmd, &sub.args, &eu.records[next_non_int])
            {
                ok = dfs(
                    cmd_idx + 1,
                    next_non_int + 1,
                    cur_db,
                    plan,
                    eu,
                    prefix_states,
                    err_hint_idx,
                    code,
                    err_msg,
                    wall_range,
                    fault_ctx,
                    memo,
                );
            }
        } else if is_control_or_admin_cmd(&sub_cmd) || is_pure_read_cmd(&sub_cmd, &sub.args) {
            // Reads/control cmds emit 0 non-internal records (may emit leading lazy-expire internals).
            let mut int_end = trace_pos;
            while int_end < eu.records.len()
                && eu.records[int_end].cause == MutateCause::Internal
                && internal_rec_touches_sub(&eu.records[int_end], cur_db, &sub_cmd, &sub.args)
            {
                int_end += 1;
            }
            for p in trace_pos..=int_end {
                if dfs(
                    cmd_idx + 1,
                    p,
                    cur_db,
                    plan,
                    eu,
                    prefix_states,
                    err_hint_idx,
                    code,
                    err_msg,
                    wall_range,
                    fault_ctx,
                    memo,
                ) {
                    ok = true;
                    break;
                }
            }
        } else {
            // Mutating sub-op: try matching 1..=k trace records at `next_non_int`.
            for end_pos in aborted_sub_match_end_positions(
                cur_db,
                &sub_cmd,
                &sub.args,
                &eu.records,
                next_non_int,
            ) {
                if dfs(
                    cmd_idx + 1,
                    end_pos,
                    cur_db,
                    plan,
                    eu,
                    prefix_states,
                    err_hint_idx,
                    code,
                    err_msg,
                    wall_range,
                    fault_ctx,
                    memo,
                ) {
                    ok = true;
                    break;
                }
            }
            // Or succeeded as a no-op (only when not an unconditional writer).
            if !ok && !is_unconditional_writer(&sub_cmd, &sub.args) {
                ok = dfs(
                    cmd_idx + 1,
                    trace_pos,
                    cur_db,
                    plan,
                    eu,
                    prefix_states,
                    err_hint_idx,
                    code,
                    err_msg,
                    wall_range,
                    fault_ctx,
                    memo,
                );
            }
        }

        memo.insert((cmd_idx, trace_pos, cur_db), ok);
        ok
    }

    let mut memo = BTreeMap::new();
    let matched = dfs(
        0,
        0,
        op.db,
        plan,
        eu,
        &prefix_states,
        err_hint_idx,
        code,
        &err_msg,
        wall_range,
        fault_ctx,
        &mut memo,
    );

    if !matched {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(op.target_node.clone()),
            op_id: Some(op.op_id),
            eu_id: Some(eu.id.clone()),
            message: format!(
                "aborted dynamic EVAL op_id={} error -{code} {err_msg} inconsistent with committed EU records ({} records)",
                op.op_id,
                eu.records.len()
            ),
            evidence: serde_json::json!({
                "code": code,
                "error": err_msg,
                "hint_idx": err_hint_idx,
                "eu_record_count": eu.records.len(),
            }),
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_aborted_dynamic_eval_without_eu(
    node_id: &str,
    op: &ClientHistoryRecord,
    plan: &DynamicScriptPlan,
    code: &str,
    val: &ByteStr,
    comp_us: u64,
    timeline: &NodeTimeline,
    wall_range: (i64, i64),
    fault_ctx: BatchFaultCtx,
    violations: &mut Vec<LinearizabilityViolation>,
) {
    let err_msg = val.to_lossy_string();
    if is_operational_inline_error(code, &err_msg, fault_ctx, true) {
        return;
    }

    let err_hint_idx = parse_lua_error_sub_idx(&err_msg);
    if let Some(hint) = err_hint_idx {
        if hint >= plan.commands.len() {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(node_id.to_owned()),
                op_id: Some(op.op_id),
                eu_id: None,
                message: format!(
                    "aborted dynamic EVAL op_id={} (no EU) error line references sub_op[{hint}] >= len {}",
                    op.op_id,
                    plan.commands.len()
                ),
                evidence: serde_json::json!({ "hint_idx": hint, "error": err_msg }),
            });
            return;
        }
    }

    // Determine which sub-command indices `k` are reachable with zero propagated mutations.
    let mut candidates: Vec<(usize, DbId)> = Vec::new();
    let mut cur_db = op.db;
    for (idx, sub) in plan.commands.iter().enumerate() {
        let sub_cmd = cmd_to_upper(sub.cmd.as_bytes()).unwrap_or_default();
        if err_hint_idx.is_none_or(|h| h == idx) {
            candidates.push((idx, cur_db));
        }
        if err_hint_idx == Some(idx) {
            break;
        }
        if sub_cmd == "SELECT" {
            if let Some(d) = sub
                .args
                .first()
                .and_then(|a| parse_valkey_i64(a.as_bytes()))
                .and_then(|v| u32::try_from(v).ok())
            {
                cur_db = d;
            }
        } else if is_unconditional_writer(&sub_cmd, &sub.args) {
            // Cannot execute past an unconditional writer without emitting an EU.
            break;
        }
    }

    if candidates.is_empty() {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(node_id.to_owned()),
            op_id: Some(op.op_id),
            eu_id: None,
            message: format!(
                "aborted dynamic EVAL op_id={} failed at sub_op {:?} after unconditional writer, yet emitted no EU",
                op.op_id, err_hint_idx
            ),
            evidence: serde_json::json!({
                "code": code,
                "error": err_msg,
                "hint_idx": err_hint_idx,
            }),
        });
        return;
    }

    // Collect every timeline state index in boots active during `[op.invoke_us, comp_us]`.
    let mut candidate_state_indices: Vec<usize> = Vec::new();
    for boot in &timeline.boots {
        if boot.t_us > comp_us {
            continue;
        }
        if boot.end_t_us.is_some_and(|end| end < op.invoke_us) {
            continue;
        }
        let Some(&boot_start_idx) = timeline.boot_start_state_idx.get(&boot.boot_id) else {
            continue;
        };
        let next_boot_start = timeline
            .boots
            .iter()
            .find(|b| b.boot_id > boot.boot_id)
            .and_then(|b| timeline.boot_start_state_idx.get(&b.boot_id).copied())
            .unwrap_or(timeline.states.len());
        let boot_units: Vec<&ExecutionUnit> = timeline
            .units
            .iter()
            .filter(|u| u.id.boot_id == boot.boot_id)
            .collect();

        // Initial boot state is live in `[boot.t_us, first_unit.t_us]`.
        let first_end = boot_units
            .first()
            .map_or(boot.end_t_us.unwrap_or(u64::MAX), |u| u.t_us);
        if boot.t_us <= comp_us && first_end >= op.invoke_us {
            candidate_state_indices.push(boot_start_idx);
        }
        for (i, u) in boot_units.iter().enumerate() {
            if u.timeline_idx >= next_boot_start {
                continue;
            }
            let st_start = u.t_us;
            let st_end = boot_units
                .get(i + 1)
                .map_or(boot.end_t_us.unwrap_or(u64::MAX), |nu| nu.t_us);
            if st_start <= comp_us && st_end >= op.invoke_us {
                candidate_state_indices.push(u.timeline_idx);
            }
        }
    }
    if candidate_state_indices.is_empty() && !timeline.states.is_empty() {
        candidate_state_indices.push(0);
    }

    let valid = candidates.iter().any(|&(idx, db)| {
        let sub = &plan.commands[idx];
        let sub_cmd = cmd_to_upper(sub.cmd.as_bytes()).unwrap_or_default();
        candidate_state_indices.iter().any(|&s_idx| {
            is_valid_script_abort_error(
                &timeline.states[s_idx],
                db,
                &sub_cmd,
                &sub.args,
                code,
                &err_msg,
                wall_range,
                fault_ctx,
            )
        })
    });

    if !valid {
        violations.push(LinearizabilityViolation {
            invariant: "Linearizable",
            node_id: Some(node_id.to_owned()),
            op_id: Some(op.op_id),
            eu_id: None,
            message: format!(
                "aborted dynamic EVAL op_id={} (no EU) returned error -{code} {err_msg} invalid across [{}, {}]us",
                op.op_id, op.invoke_us, comp_us
            ),
            evidence: serde_json::json!({
                "code": code,
                "error": err_msg,
                "hint_idx": err_hint_idx,
                "invoke_us": op.invoke_us,
                "complete_us": comp_us,
            }),
        });
    }
}

fn sub_can_emit_trailing_pexpireat(
    sub_cmd: &str,
    sub_args: &[ByteStr],
    rec_argv: &[ByteStr],
) -> bool {
    let rec_has_inline_ttl = rec_argv.iter().skip(3).any(|a| {
        let b = a.as_bytes();
        b.eq_ignore_ascii_case(b"EX")
            || b.eq_ignore_ascii_case(b"PX")
            || b.eq_ignore_ascii_case(b"EXAT")
            || b.eq_ignore_ascii_case(b"PXAT")
    });
    if rec_has_inline_ttl {
        return false;
    }
    match sub_cmd {
        "SETEX" | "PSETEX" => true,
        "SET" => sub_args.iter().skip(2).any(|a| {
            let b = a.as_bytes();
            b.eq_ignore_ascii_case(b"EX")
                || b.eq_ignore_ascii_case(b"PX")
                || b.eq_ignore_ascii_case(b"EXAT")
                || b.eq_ignore_ascii_case(b"PXAT")
        }),
        "GETEX" => sub_args.iter().skip(1).any(|a| {
            let b = a.as_bytes();
            b.eq_ignore_ascii_case(b"EX")
                || b.eq_ignore_ascii_case(b"PX")
                || b.eq_ignore_ascii_case(b"EXAT")
                || b.eq_ignore_ascii_case(b"PXAT")
        }),
        _ => false,
    }
}

fn has_set_ttl_option(args: &[ByteStr]) -> bool {
    args.iter().any(|a| {
        let b = a.as_bytes();
        b.eq_ignore_ascii_case(b"EX")
            || b.eq_ignore_ascii_case(b"PX")
            || b.eq_ignore_ascii_case(b"EXAT")
            || b.eq_ignore_ascii_case(b"PXAT")
    })
}

fn sub_matches_trace_record(
    cur_db: DbId,
    sub_cmd: &str,
    sub_args: &[ByteStr],
    rec: &crate::durability::MutateSubOp,
) -> bool {
    if rec.db != cur_db {
        return false;
    }
    let rec_cmd = rec
        .argv
        .first()
        .and_then(|a| cmd_to_upper(a.as_bytes()))
        .unwrap_or_default();
    let cmd_compat = match sub_cmd {
        "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" => {
            matches!(rec_cmd.as_str(), "PEXPIREAT" | "DEL" | "UNLINK")
        }
        "SET" => {
            rec_cmd == "SET"
                || (matches!(rec_cmd.as_str(), "DEL" | "UNLINK") && set_allows_del(sub_args))
        }
        "SETEX" | "PSETEX" | "GETSET" => rec_cmd == "SET",
        "GETDEL" => matches!(rec_cmd.as_str(), "DEL" | "UNLINK"),
        "GETEX" => getex_allows_rec_cmd(sub_args, &rec_cmd),
        "INCR" | "DECR" | "INCRBY" | "DECRBY" => {
            matches!(
                rec_cmd.as_str(),
                "INCR" | "DECR" | "INCRBY" | "DECRBY" | "SET"
            )
        }
        "INCRBYFLOAT" => matches!(rec_cmd.as_str(), "SET" | "INCRBYFLOAT"),
        "HMSET" => matches!(rec_cmd.as_str(), "HMSET" | "HSET"),
        "HSETNX" => matches!(rec_cmd.as_str(), "HSETNX" | "HSET"),
        "HSETEX" => hsetex_allows_rec_cmd(sub_args, &rec_cmd, rec.argv.get(1..).unwrap_or(&[])),
        "HGETEX" => hgetex_allows_rec_cmd(sub_args, &rec_cmd),
        "HGETDEL" => matches!(rec_cmd.as_str(), "HGETDEL" | "HDEL"),
        "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" => {
            matches!(rec_cmd.as_str(), "HPEXPIREAT" | "HDEL")
        }
        "HINCRBY" | "HINCRBYFLOAT" => {
            matches!(
                rec_cmd.as_str(),
                "HINCRBY" | "HINCRBYFLOAT" | "HSET" | "HSETEX"
            )
        }
        "BLPOP" => rec_cmd == "LPOP",
        "BRPOP" => rec_cmd == "RPOP",
        "LMPOP" | "BLMPOP" => matches!(rec_cmd.as_str(), "LPOP" | "RPOP"),
        "BLMOVE" => rec_cmd == "LMOVE",
        "BRPOPLPUSH" => rec_cmd == "RPOPLPUSH",
        "BZPOPMIN" => rec_cmd == "ZPOPMIN",
        "BZPOPMAX" => rec_cmd == "ZPOPMAX",
        "ZMPOP" | "BZMPOP" => matches!(rec_cmd.as_str(), "ZPOPMIN" | "ZPOPMAX"),
        "GEOADD" => matches!(rec_cmd.as_str(), "ZADD" | "GEOADD"),
        "RESTORE" => matches!(rec_cmd.as_str(), "RESTORE" | "DEL" | "UNLINK"),
        "SPOP" => matches!(rec_cmd.as_str(), "SREM" | "DEL" | "UNLINK"),
        "MSETEX" => matches!(rec_cmd.as_str(), "MSETEX" | "MSET" | "DEL" | "UNLINK"),
        "XCLAIM" => matches!(rec_cmd.as_str(), "XCLAIM" | "XGROUP"),
        "XAUTOCLAIM" => matches!(rec_cmd.as_str(), "XCLAIM" | "XGROUP" | "XAUTOCLAIM"),
        "XREADGROUP" => matches!(rec_cmd.as_str(), "XCLAIM" | "XGROUP" | "XREADGROUP"),
        _ => rec_cmd == sub_cmd,
    };
    if !cmd_compat {
        return false;
    }

    match sub_cmd {
        "SET" => {
            if rec.argv.get(1) != sub_args.first() {
                return false;
            }
            if rec_cmd == "SET" {
                if rec.argv.get(2) != sub_args.get(1) {
                    return false;
                }
                let sub_ttl = has_set_ttl_option(sub_args.get(2..).unwrap_or(&[]));
                let rec_ttl = has_set_ttl_option(rec.argv.get(3..).unwrap_or(&[]));
                // Plain `SET k v` without TTL never propagates a TTL option.
                if !sub_ttl && rec_ttl {
                    return false;
                }
            }
            true
        }
        "HSETEX" => {
            if rec.argv.get(1) != sub_args.first() {
                return false;
            }
            if rec_cmd == "HSETEX" {
                let Some(sub_tail) = parse_hash_fields_tail(sub_args) else {
                    return false;
                };
                let Some(rec_tail) = parse_hash_fields_tail(&rec.argv[1..]) else {
                    return false;
                };
                if sub_tail != rec_tail {
                    return false;
                }
                if let Some(sub_abs_ms) = hsetex_abs_expire_ms(sub_args) {
                    if hsetex_abs_expire_ms(&rec.argv[1..]) != Some(sub_abs_ms) {
                        return false;
                    }
                }
                return true;
            }
            if rec_cmd == "HSET" {
                let Some(sub_tail) = parse_hash_fields_tail(sub_args) else {
                    return false;
                };
                // `sub_tail` is `[count, f1, v1, ...]`, whereas `HSET` has `[key, f1, v1, ...]`.
                return sub_tail.get(1..) == rec.argv.get(2..);
            }
            let sub_fields = extract_hash_fields("HSETEX", sub_args);
            let rec_fields = extract_hash_fields(&rec_cmd, &rec.argv[1..]);
            !rec_fields.is_empty() && rec_fields.is_subset(&sub_fields)
        }
        "HGETEX" | "HGETDEL" | "HDEL" | "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT"
        | "HPERSIST" | "HINCRBY" | "HINCRBYFLOAT" | "HSETNX" | "HMSET" | "HSET" => {
            if rec.argv.get(1) != sub_args.first() {
                return false;
            }
            let sub_fields = extract_hash_fields(sub_cmd, sub_args);
            let rec_fields = extract_hash_fields(&rec_cmd, &rec.argv[1..]);
            !rec_fields.is_empty() && rec_fields.is_subset(&sub_fields)
        }
        "GEOADD" => {
            if rec.argv.get(1) != sub_args.first() {
                return false;
            }
            let sub_members = extract_geoadd_members(sub_args);
            let rec_members = if rec_cmd == "ZADD" {
                extract_zadd_members(&rec.argv[1..])
            } else {
                extract_geoadd_members(&rec.argv[1..])
            };
            !rec_members.is_empty() && rec_members.is_subset(&sub_members)
        }
        "BLPOP" | "BRPOP" | "LMPOP" | "BLMPOP" | "BZPOPMIN" | "BZPOPMAX" | "ZMPOP" | "BZMPOP" => {
            let Some(rec_key) = rec.argv.get(1) else {
                return false;
            };
            match extract_op_keys(sub_cmd.as_bytes(), sub_args) {
                KeyAccess::WriteKeys(keys) => {
                    keys.iter().any(|k| k.as_slice() == rec_key.as_bytes())
                }
                _ => false,
            }
        }
        "BLMOVE" | "BRPOPLPUSH" => {
            rec.argv.get(1) == sub_args.first() && rec.argv.get(2) == sub_args.get(1)
        }
        "XREADGROUP" => {
            let Ok(parsed) = parse_xread("XREADGROUP", sub_args) else {
                return false;
            };
            let Some((group, consumer)) = parsed.group_consumer else {
                return false;
            };
            match rec_cmd.as_str() {
                "XCLAIM" => {
                    !parsed.noack
                        && rec.argv.get(1).map(ByteStr::as_bytes).is_some_and(|k| {
                            parsed
                                .streams
                                .iter()
                                .any(|(sk, id)| *sk == k && *id == b">")
                        })
                        && rec.argv.get(2).map(ByteStr::as_bytes) == Some(group)
                        && rec.argv.get(3).map(ByteStr::as_bytes) == Some(consumer)
                }
                "XGROUP" => {
                    let sub_op = rec.argv.get(1).and_then(ByteStr::as_str).unwrap_or("");
                    let Some(rec_k) = rec.argv.get(2).map(ByteStr::as_bytes) else {
                        return false;
                    };
                    let g_ok = rec.argv.get(3).map(ByteStr::as_bytes) == Some(group);
                    g_ok && ((sub_op.eq_ignore_ascii_case("SETID")
                        && parsed
                            .streams
                            .iter()
                            .any(|(sk, id)| *sk == rec_k && *id == b">"))
                        || (sub_op.eq_ignore_ascii_case("CREATECONSUMER")
                            && parsed.streams.iter().any(|(sk, _)| *sk == rec_k)
                            && rec.argv.get(4).map(ByteStr::as_bytes) == Some(consumer)))
                }
                "XREADGROUP" => true,
                _ => false,
            }
        }
        "XCLAIM" => match rec_cmd.as_str() {
            "XCLAIM" => {
                rec.argv.get(1) == sub_args.first()
                    && rec.argv.get(2) == sub_args.get(1)
                    && (rec.argv.get(3) == sub_args.get(2)
                        || rec.argv.get(5).is_some_and(|id| {
                            xclaim_requested_ids(sub_args).contains(id.as_bytes())
                        }))
            }
            "XGROUP" => {
                let sub_op = rec.argv.get(1).and_then(ByteStr::as_str).unwrap_or("");
                rec.argv.get(2) == sub_args.first()
                    && rec.argv.get(3) == sub_args.get(1)
                    && (sub_op.eq_ignore_ascii_case("SETID")
                        || (sub_op.eq_ignore_ascii_case("CREATECONSUMER")
                            && rec.argv.get(4) == sub_args.get(2)))
            }
            _ => false,
        },
        "XAUTOCLAIM" => match rec_cmd.as_str() {
            // Dangling PEL deletions propagate `XCLAIM` carrying the previous consumer (`t_stream.c:3618`).
            "XCLAIM" | "XAUTOCLAIM" => {
                rec.argv.get(1) == sub_args.first() && rec.argv.get(2) == sub_args.get(1)
            }
            "XGROUP" => {
                rec.argv
                    .get(1)
                    .and_then(ByteStr::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("CREATECONSUMER"))
                    && rec.argv.get(2) == sub_args.first()
                    && rec.argv.get(3) == sub_args.get(1)
                    && rec.argv.get(4) == sub_args.get(2)
            }
            _ => false,
        },
        "XGROUP" => {
            rec.argv
                .get(1)
                .and_then(ByteStr::as_str)
                .zip(sub_args.first().and_then(ByteStr::as_str))
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                && rec.argv.get(2) == sub_args.get(1)
                && (sub_args.get(2).is_none() || rec.argv.get(3) == sub_args.get(2))
        }
        "BITOP" => {
            rec.argv
                .get(1)
                .and_then(ByteStr::as_str)
                .zip(sub_args.first().and_then(ByteStr::as_str))
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                && rec.argv.get(2..) == sub_args.get(1..)
        }
        "MSETEX" => match rec_cmd.as_str() {
            "MSETEX" => match (
                msetex_pairs_prefix(sub_args),
                msetex_pairs_prefix(&rec.argv[1..]),
            ) {
                (Some(sp), Some(rp)) => sp == rp,
                _ => rec.argv.get(1) == sub_args.first() && rec.argv.get(2) == sub_args.get(1),
            },
            "MSET" => rec.argv.get(1) == sub_args.get(1),
            "DEL" | "UNLINK" => rec.argv.get(1) == sub_args.get(1),
            _ => false,
        },
        // Non-rewritten commands propagate verbatim arguments; comparing exact args prevents
        // same-key misattribution when a no-op precedes a mutating command on the same key.
        "PUBLISH" | "SPUBLISH" | "SETBIT" | "BITFIELD" | "ZADD" | "ZREM" | "SADD" | "SREM"
        | "DEL" | "UNLINK" | "LSET" | "LTRIM" | "COPY" | "MOVE" | "RENAME" | "RENAMENX"
        | "PFMERGE" | "GEOSEARCHSTORE" | "SORT" | "XDEL" | "XACK" | "ZREMRANGEBYRANK"
        | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" | "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE"
        | "ZUNIONSTORE" | "ZINTERSTORE" | "ZDIFFSTORE" => rec.argv.get(1..) == Some(sub_args),
        "SWAPDB" => rec.argv.get(1..) == Some(sub_args),
        _ => match (sub_args.first(), rec.argv.get(1)) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        },
    }
}
