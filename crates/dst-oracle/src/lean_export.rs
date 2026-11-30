// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Deterministic abstract protocol-event projection (`protocol_events.jsonl`) for Lean 4
//! trace checking (`valkey#5586`).
//!
//! Projects reconstructed multi-node timelines, client operations, durability timestamps,
//! replication sync/apply transitions, failovers, and crashes into a canonically ordered
//! NDJSON stream of [`dst_schema::ProtocolEvent`] records.

use crate::durability::{is_aof_wait_rewrite_eu, NodeTimeline};
use crate::kv_model::ExecutionUnitId;
use crate::linearizability::LinearizabilitySolution;
use crate::loader::{LoadedRun, OracleError};
use dst_schema::{DurableMechanism, MutateCause, ProtocolEvent, SimDiskPhase};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

/// Projects a loaded and reconstructed run into canonically ordered [`ProtocolEvent`]s.
pub fn project_protocol_events(
    loaded: &LoadedRun,
    nodes: &BTreeMap<String, NodeTimeline>,
    lin: &LinearizabilitySolution,
) -> Vec<ProtocolEvent> {
    let mut op_by_eu: BTreeMap<ExecutionUnitId, u64> = BTreeMap::new();
    for (&op_id, eu_id) in &lin.matched_eu_by_op {
        op_by_eu.insert(eu_id.clone(), op_id);
    }

    // Sort key: `(t_us, kind_rank, node_id, primary_id, secondary_id)` for byte-identical output.
    type SortKey = (u64, u8, String, u64, u64);
    let mut keyed: Vec<(SortKey, ProtocolEvent)> = Vec::new();

    for (node_id, tl) in nodes {
        for boot in &tl.boots {
            keyed.push((
                (boot.t_us, 0, node_id.clone(), u64::from(boot.boot_id), 0),
                ProtocolEvent::NodeBoot {
                    t_us: boot.t_us,
                    node_id: node_id.clone(),
                    boot_id: boot.boot_id,
                    role: boot.role,
                    replid: boot.replid.clone(),
                    repl_off: boot.repl_offset,
                },
            ));
        }

        for rc in &tl.role_changes {
            keyed.push((
                (rc.t_us, 1, node_id.clone(), u64::from(rc.boot_id), rc.seq),
                ProtocolEvent::RoleChange {
                    t_us: rc.t_us,
                    node_id: node_id.clone(),
                    boot_id: rc.boot_id,
                    new_role: rc.role,
                    replid: rc.replid.clone(),
                    replid2: rc.replid2.clone(),
                    second_replid_off: rc.second_replid_offset,
                },
            ));
        }

        for rs in &tl.repl_syncs {
            keyed.push((
                (rs.t_us, 2, node_id.clone(), u64::from(rs.boot_id), rs.seq),
                ProtocolEvent::ReplicaSync {
                    t_us: rs.t_us,
                    node_id: node_id.clone(),
                    boot_id: rs.boot_id,
                    primary_replid: rs.primary_replid.clone(),
                    initial_off: rs.primary_initial_offset,
                    full_sync: rs.full_sync,
                },
            ));
            if rs.full_sync {
                if let Some(dur_us) = rs.durable_us {
                    let mechanism = if tl.appendonly {
                        DurableMechanism::AofManifestCommit
                    } else {
                        DurableMechanism::RdbSnapshot
                    };
                    keyed.push((
                        (dur_us, 6, node_id.clone(), u64::from(rs.boot_id), rs.seq),
                        ProtocolEvent::LocalDurable {
                            t_us: dur_us,
                            node_id: node_id.clone(),
                            mechanism,
                            up_to_seq: rs.seq,
                            replid: Some(rs.primary_replid.clone()),
                            up_to_repl_off: Some(rs.primary_initial_offset),
                        },
                    ));
                }
            }
        }

        for eu in &tl.units {
            let (replid, repl_off) = eu
                .repl
                .as_ref()
                .map(|r| (r.replid.clone(), r.end_off))
                .unwrap_or_default();

            if eu.cause == MutateCause::Repl {
                keyed.push((
                    (
                        eu.t_us,
                        5,
                        node_id.clone(),
                        u64::from(eu.id.boot_id),
                        eu.last_seq,
                    ),
                    ProtocolEvent::ReplicaApply {
                        t_us: eu.t_us,
                        node_id: node_id.clone(),
                        boot_id: eu.id.boot_id,
                        seq: eu.last_seq,
                        replid: replid.clone(),
                        repl_off,
                    },
                ));
            } else {
                let first_sub = eu.records.first();
                keyed.push((
                    (
                        eu.t_us,
                        4,
                        node_id.clone(),
                        u64::from(eu.id.boot_id),
                        eu.last_seq,
                    ),
                    ProtocolEvent::PrimaryMutate {
                        t_us: eu.t_us,
                        node_id: node_id.clone(),
                        boot_id: eu.id.boot_id,
                        seq: eu.last_seq,
                        op_id: op_by_eu.get(&eu.id).copied(),
                        replid: replid.clone(),
                        repl_off,
                        db: first_sub.map_or(0, |s| s.db as i32),
                        argv: first_sub.map(|s| s.argv.clone()).unwrap_or_default(),
                    },
                ));
            }

            if let Some(dur_us) = eu.durable_us {
                let mechanism = if is_aof_wait_rewrite_eu(eu) {
                    DurableMechanism::AofManifestCommit
                } else if eu.aof.is_some() {
                    DurableMechanism::AofFdatasync
                } else {
                    DurableMechanism::RdbSnapshot
                };
                keyed.push((
                    (
                        dur_us,
                        6,
                        node_id.clone(),
                        u64::from(eu.id.boot_id),
                        eu.last_seq,
                    ),
                    ProtocolEvent::LocalDurable {
                        t_us: dur_us,
                        node_id: node_id.clone(),
                        mechanism,
                        up_to_seq: eu.last_seq,
                        replid: eu.repl.as_ref().map(|r| r.replid.clone()),
                        up_to_repl_off: eu.repl.as_ref().map(|r| r.end_off),
                    },
                ));
            }
        }
    }

    for ev in &loaded.simdisk_events {
        if ev.phase == SimDiskPhase::Crash {
            if let (Some(crash_id), Some(policy)) = (ev.crash_id, ev.crash_policy) {
                let durable_seq = nodes
                    .get(&ev.node_id)
                    .and_then(|tl| tl.crash_snapshot(crash_id))
                    .map(|snap| {
                        snap.surviving_eus
                            .iter()
                            .filter_map(|id| nodes.get(&ev.node_id)?.unit(id).map(|u| u.last_seq))
                            .max()
                            .unwrap_or(0)
                    })
                    .unwrap_or(0);
                keyed.push((
                    (ev.t_us, 8, ev.node_id.clone(), u64::from(crash_id), 0),
                    ProtocolEvent::NodeCrash {
                        t_us: ev.t_us,
                        node_id: ev.node_id.clone(),
                        crash_id,
                        policy,
                        durable_seq,
                    },
                ));
            }
        }
    }

    for op in &loaded.client_ops {
        keyed.push((
            (
                op.invoke_us,
                3,
                op.target_node.clone(),
                op.op_id,
                u64::from(op.attempt),
            ),
            ProtocolEvent::ClientInvoke {
                t_us: op.invoke_us,
                op_id: op.op_id,
                attempt: op.attempt,
                node_id: op.target_node.clone(),
                cmd: op.cmd.to_lossy_string(),
                keys: op.args.first().cloned().into_iter().collect(),
            },
        ));
        if let Some(comp_us) = op.complete_us {
            keyed.push((
                (
                    comp_us,
                    7,
                    op.target_node.clone(),
                    op.op_id,
                    u64::from(op.attempt),
                ),
                ProtocolEvent::ClientComplete {
                    t_us: comp_us,
                    op_id: op.op_id,
                    attempt: op.attempt,
                    node_id: op.target_node.clone(),
                    outcome: op.outcome,
                    reply: op.reply.clone(),
                },
            ));
        }
    }

    keyed.sort_by(|(ka, _), (kb, _)| ka.cmp(kb));
    keyed.into_iter().map(|(_, ev)| ev).collect()
}

/// Projects and writes `protocol_events.jsonl` to `out_path`, returning the event count written.
pub fn write_protocol_events(
    loaded: &LoadedRun,
    nodes: &BTreeMap<String, NodeTimeline>,
    lin: &LinearizabilitySolution,
    out_path: &Path,
) -> Result<usize, OracleError> {
    let events = project_protocol_events(loaded, nodes, lin);

    let file = File::create(out_path).map_err(|source| OracleError::Io {
        path: out_path.to_path_buf(),
        source,
    })?;
    let mut writer = BufWriter::new(file);
    for ev in &events {
        let line = serde_json::to_string(ev).map_err(|err| OracleError::InvalidJsonFile {
            path: out_path.to_path_buf(),
            message: err.to_string(),
        })?;
        writer
            .write_all(line.as_bytes())
            .and_then(|()| writer.write_all(b"\n"))
            .map_err(|source| OracleError::Io {
                path: out_path.to_path_buf(),
                source,
            })?;
    }
    writer.flush().map_err(|source| OracleError::Io {
        path: out_path.to_path_buf(),
        source,
    })?;

    Ok(events.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::durability::{
        BootRecord, ExecutionUnit, MutateSubOp, NodeTimeline, ReplSyncRecord, RoleChangeRecord,
    };
    use crate::kv_model::KvState;
    use dst_schema::{
        AofAnchor, BootMode, ByteStr, ClientHistoryRecord, ClientOutcome, CrashPolicy, NodeRole,
        ReplAnchor, RespValue, SimDiskEventRecord, SimDiskOp, TraceAofState,
    };
    use std::collections::BTreeSet;
    use std::fs;
    use tempfile::TempDir;

    fn empty_loaded() -> LoadedRun {
        let workload = serde_json::from_str(
            r#"{
              "schema_version":1,"seed":1,"suite":"lean_test",
              "timing":{"start_ms":100,"fault_start_ms":200,"fault_stop_ms":300,"stop_time_ms":500,"drain_lead_ms":50,"op_timeout_ms":100,"no_quiesce":false},
              "nodes":[{"node_id":"n1","ip":"11.0.0.1","port":6379,"role_hint":"primary"}],
              "bootstrap":{"ready_timeout_ms":1000,"wait_repl_connected":false,"wait_cluster_ok":false,"init_commands":[]},
              "preload":{"enabled":false,"target_node":"n1","db":0,"key_prefix":"p:","key_count":0,"hash_tag_mode":{"mode":"none"},"value_bytes":8,"stop_on_oom":false},
              "redirect_policy":{"mode":"none","max_hops":0,"update_slot_table_on_moved":false,"send_readonly_on_replica":false},
              "preexec_error_rules":{"process_command_codes":[],"single_command_codes":[]},
              "keyspaces":[],"value_generators":{},"command_templates":[],"worker_pools":[],"observer_pools":[],"explicit_worker_ops":[]
            }"#,
        )
        .unwrap();
        let schedule = serde_json::from_str(
            r#"{
              "schema_version":1,"seed":1,"scenario":"lean_test",
              "topology":{"mode":"standalone","switch_latency_us":1000,"simdisk":{"ip":"11.0.0.100","data_port":19001,"ctrl_port":19002},"client_ip":"11.0.0.10",
                "nodes":[{"node_id":"n1","ip":"11.0.0.1","port":6379,"bandwidth_mbps":1000,"initial_role":"primary","simdisk_enabled":true,"auto_restart_ms":100,"valkey_config":{}}]},
              "quiesce":{"fault_start_ms":200,"fault_stop_ms":300,"settle_ms":50,"quiesce_lead_ms":50,"liveness_bound_ms":100,"liveness_sustain_ms":50,"stop_time_ms":500,"no_quiesce":false},
              "expected_violations":[],"sometimes_assertions":[],"atoms":[]
            }"#,
        )
        .unwrap();
        LoadedRun {
            run_dir: std::path::PathBuf::from("/tmp/lean_test"),
            workload,
            schedule,
            client_ops: vec![ClientHistoryRecord {
                op_id: 1,
                attempt: 1,
                worker_id: 0,
                pipe_id: None,
                target_node: "n1".into(),
                conn_id: "c1".into(),
                wire_seq: Some(1),
                db: 0,
                slot: None,
                cmd: ByteStr::from("SET"),
                args: vec![ByteStr::from("k:1"), ByteStr::from("v1")],
                sub_ops: None,
                outcome: ClientOutcome::Ok,
                reply: Some(RespValue::Status {
                    val: ByteStr::from("OK"),
                }),
                error: None,
                invoke_us: 100,
                complete_us: Some(150),
                disconnect_us: None,
            }],
            node_traces: BTreeMap::new(),
            simdisk_events: vec![SimDiskEventRecord {
                seq: 1,
                node_id: "n2".into(),
                t_us: 300,
                submit_us: 300,
                phase: SimDiskPhase::Crash,
                op: SimDiskOp::Crash,
                inode: None,
                dir_inode: None,
                path: None,
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: None,
                durable_size: None,
                errno: 0,
                crash_id: Some(1),
                crash_policy: Some(CrashPolicy::Drop),
                durable_files: None,
            }],
            side_effects: Vec::new(),
            node_samples: BTreeMap::new(),
            supervisor_events: BTreeMap::new(),
            simfaults_traces: BTreeMap::new(),
            director_trace: Vec::new(),
            snapshots: BTreeMap::new(),
            server_stderr_paths: BTreeMap::new(),
            history_issues: Vec::new(),
        }
    }

    #[test]
    fn projects_primary_mutate_replica_apply_sync_role_change_and_roundtrips_ndjson() {
        let loaded = empty_loaded();

        let n1_eu_id = ExecutionUnitId {
            node_id: "n1".into(),
            boot_id: 1,
            eu_idx: 0,
        };
        let n1_eu = ExecutionUnit {
            id: n1_eu_id.clone(),
            timeline_idx: 1,
            first_seq: 2,
            last_seq: 2,
            t_us: 110,
            wall_ms: 1_000_110,
            cause: MutateCause::Client,
            conn_id: Some("c1".into()),
            wire_seq: Some(1),
            aof: Some(AofAnchor {
                file: "appendonlydir/appendonly.aof.1.incr.aof".into(),
                end_off: 40,
            }),
            repl: Some(ReplAnchor {
                replid: "repl-1".into(),
                end_off: 40,
            }),
            aof_inode: Some(10),
            records: vec![MutateSubOp {
                seq: 2,
                tx_index: 0,
                cause: MutateCause::Client,
                db: 0,
                slot: 0,
                argv: vec![
                    ByteStr::from("SET"),
                    ByteStr::from("k:1"),
                    ByteStr::from("v1"),
                ],
                aof: None,
                repl: None,
                migration_job: None,
            }],
            touched_keys: Vec::new(),
            touched_all_in_db: Vec::new(),
            touched_all_dbs: false,
            durable_us: Some(130),
            appendonly_on: true,
            appendfsync_mode: "always".into(),
        };

        let n2_eu_id = ExecutionUnitId {
            node_id: "n2".into(),
            boot_id: 1,
            eu_idx: 0,
        };
        let n2_eu = ExecutionUnit {
            id: n2_eu_id.clone(),
            timeline_idx: 1,
            first_seq: 3,
            last_seq: 3,
            t_us: 120,
            wall_ms: 1_000_120,
            cause: MutateCause::Repl,
            conn_id: None,
            wire_seq: None,
            aof: Some(AofAnchor {
                file: "appendonlydir/appendonly.aof.1.incr.aof".into(),
                end_off: 40,
            }),
            repl: Some(ReplAnchor {
                replid: "repl-1".into(),
                end_off: 40,
            }),
            aof_inode: Some(11),
            records: Vec::new(),
            touched_keys: Vec::new(),
            touched_all_in_db: Vec::new(),
            touched_all_dbs: false,
            durable_us: Some(140),
            appendonly_on: true,
            appendfsync_mode: "always".into(),
        };

        let mut nodes = BTreeMap::new();
        nodes.insert(
            "n1".into(),
            NodeTimeline {
                node_id: "n1".into(),
                dbnum: 16,
                appendonly: true,
                aof_dirname: "appendonlydir".into(),
                rdb_filename: "dump.rdb".into(),
                maxmemory: 0,
                boots: vec![BootRecord {
                    boot_id: 1,
                    t_us: 10,
                    wall_ms: 1_000_010,
                    mode: BootMode::Empty,
                    run_id: "r1".into(),
                    role: NodeRole::Primary,
                    aof_state: TraceAofState::On,
                    replid: "repl-1".into(),
                    repl_offset: 0,
                    replid2: "0000000000000000000000000000000000000000".into(),
                    second_replid_offset: -1,
                    aof_base_file: None,
                    aof_incr_files: vec![],
                    crash_before: None,
                    end_t_us: None,
                    start_state: KvState::empty(),
                }],
                role_changes: vec![],
                repl_syncs: vec![],
                cluster_configs: vec![],
                eventloop_states: vec![],
                units: vec![n1_eu],
                eu_by_id: BTreeMap::from([(n1_eu_id.clone(), 0)]),
                states: vec![KvState::empty()],
                boot_start_state_idx: BTreeMap::from([(1, 0)]),
                full_sync_state_indices: BTreeMap::new(),
                snapshots: vec![],
                disk_errors: vec![],
            },
        );
        nodes.insert(
            "n2".into(),
            NodeTimeline {
                node_id: "n2".into(),
                dbnum: 16,
                appendonly: true,
                aof_dirname: "appendonlydir".into(),
                rdb_filename: "dump.rdb".into(),
                maxmemory: 0,
                boots: vec![BootRecord {
                    boot_id: 1,
                    t_us: 20,
                    wall_ms: 1_000_020,
                    mode: BootMode::Empty,
                    run_id: "r2".into(),
                    role: NodeRole::Replica,
                    aof_state: TraceAofState::On,
                    replid: "init-2".into(),
                    repl_offset: 0,
                    replid2: "0000000000000000000000000000000000000000".into(),
                    second_replid_offset: -1,
                    aof_base_file: None,
                    aof_incr_files: vec![],
                    crash_before: None,
                    end_t_us: None,
                    start_state: KvState::empty(),
                }],
                role_changes: vec![RoleChangeRecord {
                    boot_id: 1,
                    seq: 4,
                    t_us: 250,
                    wall_ms: 1_000_250,
                    role: NodeRole::Primary,
                    replid: "repl-2".into(),
                    repl_offset: 40,
                    replid2: "repl-1".into(),
                    second_replid_offset: 41,
                    primary_host: None,
                    primary_port: None,
                }],
                repl_syncs: vec![ReplSyncRecord {
                    boot_id: 1,
                    seq: 2,
                    t_us: 50,
                    wall_ms: 1_000_050,
                    primary_replid: "repl-1".into(),
                    primary_initial_offset: 0,
                    full_sync: true,
                    durable_us: Some(60),
                }],
                cluster_configs: vec![],
                eventloop_states: vec![],
                units: vec![n2_eu],
                eu_by_id: BTreeMap::from([(n2_eu_id, 0)]),
                states: vec![KvState::empty()],
                boot_start_state_idx: BTreeMap::from([(1, 0)]),
                full_sync_state_indices: BTreeMap::new(),
                snapshots: vec![],
                disk_errors: vec![],
            },
        );

        let mut lin = LinearizabilitySolution::default();
        lin.matched_eu_by_op.insert(1, n1_eu_id);

        let dir = TempDir::new().unwrap();
        let out_a = dir.path().join("events_a.jsonl");
        let out_b = dir.path().join("events_b.jsonl");
        let count_a = write_protocol_events(&loaded, &nodes, &lin, &out_a).unwrap();
        let count_b = write_protocol_events(&loaded, &nodes, &lin, &out_b).unwrap();
        assert_eq!(count_a, count_b);

        let bytes_a = fs::read(&out_a).unwrap();
        let bytes_b = fs::read(&out_b).unwrap();
        assert_eq!(bytes_a, bytes_b, "projection must be byte-identical");

        let parsed: Vec<ProtocolEvent> = String::from_utf8(bytes_a)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid ProtocolEvent JSON"))
            .collect();
        assert_eq!(parsed.len(), count_a);

        // Verify all 9 ProtocolEvent variants are emitted accurately (including ReplicaApply).
        let mut saw = BTreeSet::new();
        for ev in &parsed {
            let tag = match ev {
                ProtocolEvent::NodeBoot { .. } => "node_boot",
                ProtocolEvent::RoleChange { .. } => "role_change",
                ProtocolEvent::ReplicaSync { .. } => "replica_sync",
                ProtocolEvent::ClientInvoke { .. } => "client_invoke",
                ProtocolEvent::PrimaryMutate { op_id, .. } => {
                    assert_eq!(*op_id, Some(1));
                    "primary_mutate"
                }
                ProtocolEvent::ReplicaApply { node_id, .. } => {
                    assert_eq!(node_id, "n2");
                    "replica_apply"
                }
                ProtocolEvent::LocalDurable { .. } => "local_durable",
                ProtocolEvent::ClientComplete { .. } => "client_complete",
                ProtocolEvent::NodeCrash { .. } => "node_crash",
            };
            saw.insert(tag);
        }
        assert_eq!(saw.len(), 9, "expected all 9 ProtocolEvent kinds: {saw:?}");
    }
}
