// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Corroboration of `cause=internal` mutations (active/lazy key expiration, hash-field expiration,
//! maxmemory eviction, and read-only `PFCOUNT` HLL cache warming).

use super::LinearizabilityViolation;
use crate::durability::ExecutionUnit;
use crate::kv_model::command_meta::cmd_to_upper;
use crate::kv_model::script::parse_dynamic_script;
use crate::kv_model::{
    extract_touched_db_keys, is_script_cmd, parse_valkey_i64, DbId, KvEntry, KvState, KvValue,
    TouchedDbKeys,
};
use dst_schema::{ByteStr, ClientHistoryRecord, ClientOutcome, MutateCause};
use std::collections::BTreeSet;

pub(super) fn internal_rec_touches_sub(
    rec: &crate::durability::MutateSubOp,
    cur_db: DbId,
    sub_cmd: &str,
    sub_args: &[ByteStr],
) -> bool {
    // `DBSIZE` never triggers lazy expiration (`src/db.c`).
    if sub_cmd == "DBSIZE" {
        return false;
    }
    let rec_cmd = rec
        .argv
        .first()
        .and_then(|a| cmd_to_upper(a.as_bytes()))
        .unwrap_or_default();
    // `HLEN` may lazily expire the hash key (`DEL`/`UNLINK`) via `lookupKeyRead`,
    // but does not lazily reclaim individual hash fields (`HDEL`).
    if sub_cmd == "HLEN" && rec_cmd == "HDEL" {
        return false;
    }
    let Some(rec_key) = rec.argv.get(1).map(ByteStr::as_bytes) else {
        return false;
    };
    match extract_touched_db_keys(cur_db, sub_cmd, sub_args) {
        TouchedDbKeys::Keys(ks) => ks
            .iter()
            .any(|(db, k)| *db == rec.db && k.as_slice() == rec_key),
        TouchedDbKeys::AllKeysInDb(db) => rec.db == db,
        TouchedDbKeys::AllDbs => true,
        TouchedDbKeys::None | TouchedDbKeys::Unknown => false,
    }
}

pub(super) fn skip_internal_records(
    records: &[crate::durability::MutateSubOp],
    mut pos: usize,
) -> usize {
    while pos < records.len() && records[pos].cause == MutateCause::Internal {
        pos += 1;
    }
    pos
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_internal_sub_op_corroboration(
    node_id: &str,
    maxmemory: u64,
    client_ops: &[ClientHistoryRecord],
    eu: &ExecutionUnit,
    sub: &crate::durability::MutateSubOp,
    prev_state: &KvState,
    wall_hi: i64,
    emptied_hash_keys: &BTreeSet<(DbId, Vec<u8>)>,
    violations: &mut Vec<LinearizabilityViolation>,
) -> bool {
    let cmd = sub
        .argv
        .first()
        .and_then(|a| cmd_to_upper(a.as_bytes()))
        .unwrap_or_default();

    match cmd.as_str() {
        "DEL" | "UNLINK" => {
            if maxmemory > 0 {
                return false;
            }
            for k in sub.argv.iter().skip(1) {
                let entry = prev_state.get(sub.db, k.as_bytes());
                let key_expired_ok =
                    entry.is_some_and(|e| e.expire_at_ms.is_some_and(|exp| exp <= wall_hi));
                let all_hash_fields_expired_ok = entry.is_some_and(|e| match &e.value {
                    KvValue::Hash(h) => {
                        !h.is_empty()
                            && h.fields()
                                .values()
                                .all(|fe| fe.expire_at_ms.is_some_and(|exp| exp <= wall_hi))
                    }
                    _ => false,
                });
                let emptied_by_prior_hdel =
                    emptied_hash_keys.contains(&(sub.db, k.as_bytes().to_vec()));
                let expired_ok =
                    key_expired_ok || all_hash_fields_expired_ok || emptied_by_prior_hdel;
                if !expired_ok {
                    violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(node_id.to_owned()),
                        op_id: None,
                        eu_id: Some(eu.id.clone()),
                        message: format!(
                            "uncorroborated cause=internal {cmd} on key {:?} (maxmemory=0, expire_at_ms={:?}, wall_hi={wall_hi})",
                            k,
                            entry.and_then(|e| e.expire_at_ms)
                        ),
                        evidence: serde_json::json!({
                            "eu_id": eu.id,
                            "seq": sub.seq,
                            "cmd": cmd,
                            "key": k,
                            "wall_hi": wall_hi,
                            "maxmemory": maxmemory,
                        }),
                    });
                }
            }
            false
        }
        "HDEL" => {
            // Hash-field expiration (`propagateFieldsDeletion` at src/db.c:2126, called from both
            // `dbReclaimExpiredFields` and `hsetexCommand` KEEPTTL overwrite). Maxmemory eviction
            // never emits `HDEL`, so every targeted field must be plausibly expired at `wall_hi`.
            let Some(key_arg) = sub.argv.get(1) else {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal HDEL missing key at seq={}",
                        sub.seq
                    ),
                    evidence: serde_json::json!({ "eu_id": eu.id, "seq": sub.seq }),
                });
                return false;
            };
            let Some(KvEntry {
                value: KvValue::Hash(h),
                ..
            }) = prev_state.get(sub.db, key_arg.as_bytes())
            else {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal HDEL on missing/non-hash key {:?} at seq={}",
                        key_arg, sub.seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "seq": sub.seq,
                        "key": key_arg,
                    }),
                });
                return false;
            };
            if sub.argv.len() < 3 {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal HDEL with no fields at seq={}",
                        sub.seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "seq": sub.seq,
                        "key": key_arg,
                    }),
                });
                return false;
            }
            let mut all_ok = true;
            for field in &sub.argv[2..] {
                let field_exp = h.get(field.as_bytes()).and_then(|fe| fe.expire_at_ms);
                let field_expired_ok = field_exp.is_some_and(|exp| exp <= wall_hi);
                if !field_expired_ok {
                    all_ok = false;
                    violations.push(LinearizabilityViolation {
                        invariant: "Linearizable",
                        node_id: Some(node_id.to_owned()),
                        op_id: None,
                        eu_id: Some(eu.id.clone()),
                        message: format!(
                            "uncorroborated cause=internal HDEL on key {:?} field {:?} (field_expire_at_ms={field_exp:?}, wall_hi={wall_hi})",
                            key_arg, field
                        ),
                        evidence: serde_json::json!({
                            "eu_id": eu.id,
                            "seq": sub.seq,
                            "cmd": cmd,
                            "key": key_arg,
                            "field": field,
                            "field_expire_at_ms": field_exp,
                            "wall_hi": wall_hi,
                        }),
                    });
                }
            }
            all_ok
        }
        "PFCOUNT" => {
            // Single-key `PFCOUNT` (`src/hyperloglog.c:1805`, `CMD_READONLY | CMD_MAY_REPLICATE`)
            // warms the 8-byte cached cardinality header in an existing valid `HYLL` String key and
            // propagates `PFCOUNT <key>`. Because `PFCOUNT` carries `CMD_READONLY`, `src/dst_trace.c`
            // tags its standalone (and `EVAL_RO`/`FCALL_RO`) propagation as `cause: "internal"`.
            if sub.argv.len() != 2 {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal PFCOUNT with arity {} (expected 2) at seq={}",
                        sub.argv.len(),
                        sub.seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "seq": sub.seq,
                        "argc": sub.argv.len(),
                    }),
                });
                return false;
            }
            let key_arg = &sub.argv[1];
            let valid_hll = matches!(
                prev_state.get(sub.db, key_arg.as_bytes()),
                Some(KvEntry {
                    value: KvValue::String(bytes),
                    ..
                }) if crate::kv_model::hll::decode_registers(bytes).is_some()
            );
            if !valid_hll {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal PFCOUNT on missing/non-HLL key {:?} at seq={}",
                        key_arg, sub.seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "seq": sub.seq,
                        "db": sub.db,
                        "key": key_arg,
                    }),
                });
                return false;
            }
            let corroborated_by_client = client_ops.iter().any(|op| {
                if op.target_node != node_id || op.outcome == ClientOutcome::Failed {
                    return false;
                }
                if op.invoke_us > eu.t_us {
                    return false;
                }
                if op.outcome != ClientOutcome::Unknown
                    && op.complete_us.is_some_and(|c| eu.t_us > c)
                {
                    return false;
                }
                let Some(op_cmd) = cmd_to_upper(op.cmd.as_bytes()) else {
                    return false;
                };
                if op_cmd == "PFCOUNT" {
                    return op.db == sub.db
                        && op.args.len() == 1
                        && op.args[0].as_bytes() == key_arg.as_bytes();
                }
                if is_script_cmd(&op_cmd) {
                    if let Some(plan) = parse_dynamic_script(&op_cmd, &op.args) {
                        let mut cur_db = op.db;
                        for sc in &plan.commands {
                            let Some(sc_cmd) = cmd_to_upper(sc.cmd.as_bytes()) else {
                                continue;
                            };
                            if sc_cmd == "SELECT" {
                                if let Some(d) = sc
                                    .args
                                    .first()
                                    .and_then(|a| parse_valkey_i64(a.as_bytes()))
                                    .and_then(|v| u32::try_from(v).ok())
                                {
                                    cur_db = d;
                                }
                            } else if sc_cmd == "PFCOUNT"
                                && cur_db == sub.db
                                && sc.args.len() == 1
                                && sc.args[0].as_bytes() == key_arg.as_bytes()
                            {
                                return true;
                            }
                        }
                        return false;
                    }
                    return op.db == sub.db;
                }
                if op_cmd == "MULTI" {
                    let mut cur_db = op.db;
                    if let Some(subs) = op.sub_ops.as_deref() {
                        for sc in subs {
                            let Some(sc_cmd) = cmd_to_upper(sc.cmd.as_bytes()) else {
                                continue;
                            };
                            if sc_cmd == "SELECT" {
                                if let Some(d) = sc
                                    .args
                                    .first()
                                    .and_then(|a| parse_valkey_i64(a.as_bytes()))
                                    .and_then(|v| u32::try_from(v).ok())
                                {
                                    cur_db = d;
                                }
                            } else if sc_cmd == "PFCOUNT"
                                && cur_db == sub.db
                                && sc.args.len() == 1
                                && sc.args[0].as_bytes() == key_arg.as_bytes()
                            {
                                return true;
                            }
                        }
                    }
                }
                false
            });
            if !corroborated_by_client {
                violations.push(LinearizabilityViolation {
                    invariant: "Linearizable",
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    message: format!(
                        "uncorroborated cause=internal PFCOUNT on key {:?} at seq={} (no overlapping PFCOUNT/script client op)",
                        key_arg, sub.seq
                    ),
                    evidence: serde_json::json!({
                        "eu_id": eu.id,
                        "seq": sub.seq,
                        "db": sub.db,
                        "key": key_arg,
                        "t_us": eu.t_us,
                    }),
                });
            }
            false
        }
        _ => {
            violations.push(LinearizabilityViolation {
                invariant: "Linearizable",
                node_id: Some(node_id.to_owned()),
                op_id: None,
                eu_id: Some(eu.id.clone()),
                message: format!(
                    "uncorroborated cause=internal mutation `{cmd}` at seq={}",
                    sub.seq
                ),
                evidence: serde_json::json!({ "eu_id": eu.id, "seq": sub.seq, "cmd": cmd }),
            });
            false
        }
    }
}
