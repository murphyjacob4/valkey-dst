// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Independent deterministic multi-node replication reference simulator (`RefReplSim`)
//! for Series 2 `proptest` soundness/completeness and `ReplicaLineage`/`WaitDurability` guardrails.

use super::{
    bs, build_minimal_rdb, bulk, resp_array, resp_cmd, resp_int, sha256_hex, status_ok,
    SyntheticRunBuilder, AOF_DIR, AOF_MANIFEST, RDB_FILE, SHADOW_EPOCH_MS, ZERO_REPLID,
};
use dst_schema::{
    AofAnchor, BootMode, ClientHistoryRecord, ClientNodeEndpoint, ClientOutcome, CrashPolicy,
    DurableFileEntry, InitialRole, LifecycleEvent, MutateCause, MutateRecord, NodeRole,
    NodeRoleHint, NodeSampleRecord, NodeTracePayload, NodeTraceRecord, ReplAnchor, RespValue,
    ServerNodeSpec, SimDiskEventRecord, SimDiskOp, SimDiskPhase, SupervisorEventKind,
    SupervisorEventRecord, TopologyMode, TraceAofState, SCHEMA_VERSION_V1,
};
use proptest::prelude::*;
use std::collections::BTreeMap;

const ROOT_INO: u64 = 1;
const AOF_DIR_INO: u64 = 2;

/// Single logical action in a multi-node replication scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplAction {
    PrimarySet {
        key: u8,
        val: u16,
        fsync_primary: bool,
    },
    PrimaryFsync,
    ReplicaApplyNext {
        replica: u8,
        fsync: bool,
    },
    ReplicaFsync {
        replica: u8,
    },
    ReplicaRead {
        replica: u8,
        key: u8,
    },
    ReplicaContinue {
        replica: u8,
    },
    ReplicaFullResync {
        replica: u8,
    },
    Wait {
        min_replicas: u8,
    },
    WaitAof {
        local: bool,
        min_replicas: u8,
    },
    Failover {
        new_primary: u8,
    },
    ReplicaCrash {
        replica: u8,
    },
}

/// Complete randomized multi-node replication scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplScenario {
    pub node_count: u8, // 2 or 3
    pub appendfsync_always: bool,
    pub actions: Vec<ReplAction>,
}

/// Result of running [`simulate_repl`] along with key indices for fault-mutation tests.
pub struct SimulatedReplRun {
    pub builder: SyntheticRunBuilder,
    pub primary_node_at_end: String,
    pub waitaof_op_indices: Vec<usize>,
    pub replica_eu_trace_indices: Vec<(String, usize)>,
    pub continue_trace_indices: Vec<(String, usize)>,
}

#[derive(Clone, Debug)]
struct ReplLogEntry {
    replid: String,
    end_off: i64,
    key: String,
    val: String,
    raw: Vec<u8>,
}

#[derive(Clone, Debug)]
struct DiskFile {
    inode: u64,
    dir_inode: u64,
    staged: Vec<u8>,
    durable: Vec<u8>,
    dir_durable: bool,
}

#[derive(Clone, Debug)]
struct NodeSim {
    node_id: String,
    ip: String,
    role: NodeRole,
    boot_id: u32,
    pid: u32,
    trace_seq: u64,
    crash_count: u32,
    aof_seq: u64,
    next_inode: u64,
    replid: String,
    repl_offset: i64,
    replid2: String,
    second_replid_offset: i64,
    base_offset: i64,
    base_durable: bool,
    durable_offset: i64,
    durable_replid: String,
    durable_kv: BTreeMap<String, String>,
    kv: BTreeMap<String, String>,
    active_base: String,
    active_incr: String,
    files: BTreeMap<String, DiskFile>,
    applied_log_len: usize,
    needs_resync: bool,
}

impl NodeSim {
    fn new(idx: u8, role: NodeRole, replid: String) -> Self {
        let node_id = format!("n{}", idx + 1);
        let ip = format!("11.0.0.{}", idx + 1);
        Self {
            node_id,
            ip,
            role,
            boot_id: 1,
            pid: 1001 + u32::from(idx) * 100,
            trace_seq: 0,
            crash_count: 0,
            aof_seq: 1,
            next_inode: 3,
            replid: replid.clone(),
            repl_offset: 0,
            replid2: ZERO_REPLID.into(),
            second_replid_offset: -1,
            base_offset: 0,
            base_durable: true,
            durable_offset: 0,
            durable_replid: replid,
            durable_kv: BTreeMap::new(),
            kv: BTreeMap::new(),
            active_base: String::new(),
            active_incr: String::new(),
            files: BTreeMap::new(),
            applied_log_len: 0,
            needs_resync: false,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.trace_seq += 1;
        self.trace_seq
    }

    fn alloc_ino(&mut self) -> u64 {
        let ino = self.next_inode;
        self.next_inode += 1;
        ino
    }
}

/// Strategy generating valid 2- and 3-node replication scenarios for `proptest`.
pub fn arb_repl_scenario() -> impl Strategy<Value = ReplScenario> {
    let action_strat = prop_oneof![
        6 => (0u8..4, 1u16..500, any::<bool>()).prop_map(|(key, val, fsync_primary)| {
            ReplAction::PrimarySet { key, val, fsync_primary }
        }),
        2 => Just(ReplAction::PrimaryFsync),
        6 => (0u8..3, any::<bool>()).prop_map(|(replica, fsync)| {
            ReplAction::ReplicaApplyNext { replica, fsync }
        }),
        2 => (0u8..3).prop_map(|replica| ReplAction::ReplicaFsync { replica }),
        4 => (0u8..3, 0u8..4).prop_map(|(replica, key)| ReplAction::ReplicaRead { replica, key }),
        2 => (0u8..3).prop_map(|replica| ReplAction::ReplicaContinue { replica }),
        2 => (0u8..3).prop_map(|replica| ReplAction::ReplicaFullResync { replica }),
        2 => (1u8..=2).prop_map(|min_replicas| ReplAction::Wait { min_replicas }),
        3 => (any::<bool>(), 1u8..=2).prop_map(|(local, min_replicas)| {
            ReplAction::WaitAof { local, min_replicas }
        }),
        1 => (0u8..3).prop_map(|new_primary| ReplAction::Failover { new_primary }),
        1 => (0u8..3).prop_map(|replica| ReplAction::ReplicaCrash { replica }),
    ];

    (
        prop_oneof![Just(2u8), Just(3u8)],
        any::<bool>(),
        prop::collection::vec(action_strat, 4..28),
    )
        .prop_map(|(node_count, appendfsync_always, actions)| ReplScenario {
            node_count,
            appendfsync_always,
            actions,
        })
}

/// Executes `scenario` on an independent reference replication model and builds a complete
/// schema-valid multi-node [`SyntheticRunBuilder`] run directory.
pub fn simulate_repl(scenario: &ReplScenario) -> SimulatedReplRun {
    let node_count = scenario.node_count.clamp(2, 3);
    let appendfsync_str = if scenario.appendfsync_always {
        "always"
    } else {
        "everysec"
    };

    let mut b = if scenario.appendfsync_always {
        SyntheticRunBuilder::new_aof_always()
    } else {
        SyntheticRunBuilder::new_aof_everysec()
    };
    b.workload.suite = "ref_repl_sim".into();
    b.schedule.scenario = "ref_repl_sim".into();
    b.schedule.topology.mode = TopologyMode::Replication;
    b.workload.nodes.clear();
    b.schedule.topology.nodes.clear();

    let mut next_replid_num = 1u32;
    let mut alloc_replid = || {
        let s = format!("{:040x}", next_replid_num);
        next_replid_num += 1;
        s
    };

    let initial_prim_replid = alloc_replid();
    let mut nodes: Vec<NodeSim> = Vec::new();
    for i in 0..node_count {
        let role = if i == 0 {
            NodeRole::Primary
        } else {
            NodeRole::Replica
        };
        let rid = if i == 0 {
            initial_prim_replid.clone()
        } else {
            alloc_replid()
        };
        let node = NodeSim::new(i, role, rid);
        let init_role = if role == NodeRole::Primary {
            InitialRole::Primary
        } else {
            InitialRole::Replica
        };
        let role_hint = if role == NodeRole::Primary {
            NodeRoleHint::Primary
        } else {
            NodeRoleHint::Replica
        };
        b.workload.nodes.push(ClientNodeEndpoint {
            node_id: node.node_id.clone(),
            ip: node.ip.clone(),
            port: 6379,
            tls_port: None,
            role_hint,
        });
        let mut cfg = BTreeMap::new();
        cfg.insert("appendonly".into(), vec!["yes".into()]);
        cfg.insert("appendfsync".into(), vec![appendfsync_str.into()]);
        cfg.insert("databases".into(), vec!["16".into()]);
        cfg.insert("save".into(), vec![String::new()]);
        b.schedule.topology.nodes.push(ServerNodeSpec {
            node_id: node.node_id.clone(),
            ip: node.ip.clone(),
            port: 6379,
            cluster_bus_port: None,
            bandwidth_mbps: 1000,
            initial_role: init_role,
            initial_primary_node: if i == 0 { None } else { Some("n1".into()) },
            initial_slots: None,
            simdisk_enabled: true,
            auto_restart_ms: Some(100),
            valkey_config: cfg,
        });
        nodes.push(node);
    }

    let mut clock_us: u64 = 1_100_000;
    let mut disk_seq: u64 = 0;
    let mut next_op_id: u64 = 1;
    let mut wire_seq_by_conn: BTreeMap<String, u64> = BTreeMap::new();
    let mut prim_idx: usize = 0;
    let mut repl_log: Vec<ReplLogEntry> = Vec::new();
    // Lineage ancestry map for our reference model: `replid -> (parent_replid, base_off)`.
    let mut lineage_parent: BTreeMap<String, (String, i64)> = BTreeMap::new();
    // Per-primary-node last client write offset on connection `c_w_<node_id>`.
    let mut last_write_coord_by_node: BTreeMap<String, (String, i64)> = BTreeMap::new();

    let mut waitaof_op_indices = Vec::new();
    let mut replica_eu_trace_indices = Vec::new();
    let mut continue_trace_indices = Vec::new();

    // Boot all nodes and perform initial replica FULLRESYNC at offset 0.
    for node in &mut nodes {
        clock_us += 10_000;
        let t_boot = clock_us;
        boot_empty_aof_node(&mut b, node, &mut disk_seq, t_boot);
    }
    for i in 1..nodes.len() {
        clock_us += 10_000;
        let t_sync = clock_us;
        let p_rid = nodes[prim_idx].replid.clone();
        let p_off = nodes[prim_idx].repl_offset;
        let p_kv = nodes[prim_idx].kv.clone();
        do_replica_full_resync(
            &mut b,
            &mut nodes[i],
            &mut disk_seq,
            t_sync,
            &p_rid,
            p_off,
            &p_kv,
            repl_log.len(),
            true,
        );
    }

    // Execute scenario actions.
    for action in &scenario.actions {
        clock_us += 25_000;
        match *action {
            ReplAction::PrimarySet {
                key,
                val,
                fsync_primary,
            } => {
                let k = format!("k:{key}");
                let v = format!("v{val}");
                let raw = resp_cmd(&["SET", &k, &v]);
                let p = &mut nodes[prim_idx];
                let conn_id = format!("c_w_{}", p.node_id);
                let wseq = {
                    let e = wire_seq_by_conn.entry(conn_id.clone()).or_insert(0);
                    *e += 1;
                    *e
                };
                let op_id = next_op_id;
                next_op_id += 1;

                let inv_us = clock_us;
                let mut_us = inv_us + 2_000;
                let incr_path = p.active_incr.clone();
                let (end_off, ino) = {
                    let f = p.files.get_mut(&incr_path).expect("primary incr file");
                    let prev_len = f.staged.len() as u64;
                    f.staged.extend_from_slice(&raw);
                    (prev_len + raw.len() as u64, f.inode)
                };
                p.repl_offset += raw.len() as i64;
                let cur_rid = p.replid.clone();
                let cur_off = p.repl_offset;
                p.kv.insert(k.clone(), v.clone());

                let seq = p.next_seq();
                b.node_traces.push(NodeTraceRecord {
                    node_id: p.node_id.clone(),
                    boot_id: p.boot_id,
                    seq,
                    t_us: mut_us,
                    wall_ms: SHADOW_EPOCH_MS + (mut_us / 1_000) as i64,
                    payload: NodeTracePayload::Mutate(MutateRecord {
                        conn_id: Some(conn_id.clone()),
                        wire_seq: Some(wseq),
                        tx_index: 0,
                        cause: MutateCause::Client,
                        db: 0,
                        slot: 0,
                        argv: vec![bs("SET"), bs(&k), bs(&v)],
                        aof: Some(AofAnchor {
                            file: incr_path.clone(),
                            end_off,
                        }),
                        repl: Some(ReplAnchor {
                            replid: cur_rid.clone(),
                            end_off: cur_off,
                        }),
                        migration_job: None,
                    }),
                });

                push_disk_write(
                    &mut b,
                    &mut disk_seq,
                    &p.node_id,
                    mut_us + 1_000,
                    ino,
                    &incr_path,
                    end_off - raw.len() as u64,
                    raw.len() as u64,
                    end_off,
                    p.files[&incr_path].durable.len() as u64,
                );

                let do_fsync = scenario.appendfsync_always || fsync_primary;
                let comp_us = if do_fsync {
                    let fs_us = mut_us + 3_000;
                    fsync_active_incr(&mut b, p, &mut disk_seq, fs_us);
                    fs_us + 1_000
                } else {
                    mut_us + 3_000
                };

                b.client_ops.push(ClientHistoryRecord {
                    op_id,
                    attempt: 1,
                    worker_id: 0,
                    pipe_id: None,
                    target_node: p.node_id.clone(),
                    conn_id,
                    wire_seq: Some(wseq),
                    db: 0,
                    slot: None,
                    cmd: bs("SET"),
                    args: vec![bs(&k), bs(&v)],
                    sub_ops: None,
                    outcome: ClientOutcome::Ok,
                    reply: Some(status_ok()),
                    error: None,
                    invoke_us: inv_us,
                    complete_us: Some(comp_us),
                    disconnect_us: None,
                });

                last_write_coord_by_node.insert(p.node_id.clone(), (cur_rid.clone(), cur_off));
                repl_log.push(ReplLogEntry {
                    replid: cur_rid,
                    end_off: cur_off,
                    key: k,
                    val: v,
                    raw,
                });
                p.applied_log_len = repl_log.len();
                clock_us = comp_us;
            }
            ReplAction::PrimaryFsync => {
                let p = &mut nodes[prim_idx];
                fsync_active_incr(&mut b, p, &mut disk_seq, clock_us);
            }
            ReplAction::ReplicaApplyNext { replica, fsync } => {
                let r_idx = usize::from(replica) % nodes.len();
                if r_idx == prim_idx {
                    continue;
                }
                let r = &mut nodes[r_idx];
                if r.needs_resync || r.applied_log_len >= repl_log.len() {
                    continue;
                }
                let entry = &repl_log[r.applied_log_len];
                if entry.replid != r.replid {
                    continue;
                }
                let incr_path = r.active_incr.clone();
                let (end_off, ino) = {
                    let f = r.files.get_mut(&incr_path).expect("replica incr file");
                    let prev_len = f.staged.len() as u64;
                    f.staged.extend_from_slice(&entry.raw);
                    (prev_len + entry.raw.len() as u64, f.inode)
                };
                r.repl_offset = entry.end_off;
                r.kv.insert(entry.key.clone(), entry.val.clone());
                r.applied_log_len += 1;

                let seq = r.next_seq();
                let trace_idx = b.node_traces.len();
                b.node_traces.push(NodeTraceRecord {
                    node_id: r.node_id.clone(),
                    boot_id: r.boot_id,
                    seq,
                    t_us: clock_us,
                    wall_ms: SHADOW_EPOCH_MS + (clock_us / 1_000) as i64,
                    payload: NodeTracePayload::Mutate(MutateRecord {
                        conn_id: None,
                        wire_seq: None,
                        tx_index: 0,
                        cause: MutateCause::Repl,
                        db: 0,
                        slot: 0,
                        argv: vec![bs("SET"), bs(&entry.key), bs(&entry.val)],
                        aof: Some(AofAnchor {
                            file: incr_path.clone(),
                            end_off,
                        }),
                        repl: Some(ReplAnchor {
                            replid: entry.replid.clone(),
                            end_off: entry.end_off,
                        }),
                        migration_job: None,
                    }),
                });
                replica_eu_trace_indices.push((r.node_id.clone(), trace_idx));

                push_disk_write(
                    &mut b,
                    &mut disk_seq,
                    &r.node_id,
                    clock_us + 1_000,
                    ino,
                    &incr_path,
                    end_off - entry.raw.len() as u64,
                    entry.raw.len() as u64,
                    end_off,
                    r.files[&incr_path].durable.len() as u64,
                );
                if scenario.appendfsync_always || fsync {
                    fsync_active_incr(&mut b, r, &mut disk_seq, clock_us + 2_000);
                    clock_us += 2_000;
                }
            }
            ReplAction::ReplicaFsync { replica } => {
                let r_idx = usize::from(replica) % nodes.len();
                if r_idx == prim_idx {
                    continue;
                }
                fsync_active_incr(&mut b, &mut nodes[r_idx], &mut disk_seq, clock_us);
            }
            ReplAction::ReplicaRead { replica, key } => {
                let r_idx = usize::from(replica) % nodes.len();
                if r_idx == prim_idx {
                    continue;
                }
                let r = &nodes[r_idx];
                let k = format!("k:{key}");
                let reply = match r.kv.get(&k) {
                    Some(v) => bulk(v),
                    None => RespValue::Nil,
                };
                let conn_id = format!("c_r_{}", r.node_id);
                let wseq = {
                    let e = wire_seq_by_conn.entry(conn_id.clone()).or_insert(0);
                    *e += 1;
                    *e
                };
                let op_id = next_op_id;
                next_op_id += 1;
                b.client_ops.push(ClientHistoryRecord {
                    op_id,
                    attempt: 1,
                    worker_id: 1,
                    pipe_id: None,
                    target_node: r.node_id.clone(),
                    conn_id,
                    wire_seq: Some(wseq),
                    db: 0,
                    slot: None,
                    cmd: bs("GET"),
                    args: vec![bs(&k)],
                    sub_ops: None,
                    outcome: ClientOutcome::Ok,
                    reply: Some(reply),
                    error: None,
                    invoke_us: clock_us,
                    complete_us: Some(clock_us + 2_000),
                    disconnect_us: None,
                });
                clock_us += 2_000;
            }
            ReplAction::ReplicaContinue { replica } => {
                let r_idx = usize::from(replica) % nodes.len();
                if r_idx == prim_idx {
                    continue;
                }
                let p_rid = nodes[prim_idx].replid.clone();
                let p_off = nodes[prim_idx].repl_offset;
                let r_rid = nodes[r_idx].replid.clone();
                let r_off = nodes[r_idx].repl_offset;
                if !is_ref_ancestor(&lineage_parent, &r_rid, r_off, &p_rid, p_off) {
                    continue;
                }
                let r = &mut nodes[r_idx];
                r.replid = p_rid.clone();
                r.needs_resync = false;
                let seq = r.next_seq();
                let trace_idx = b.node_traces.len();
                b.node_traces.push(NodeTraceRecord {
                    node_id: r.node_id.clone(),
                    boot_id: r.boot_id,
                    seq,
                    t_us: clock_us,
                    wall_ms: SHADOW_EPOCH_MS + (clock_us / 1_000) as i64,
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                        primary_replid: p_rid,
                        primary_initial_offset: r_off,
                        full_sync: false,
                    }),
                });
                continue_trace_indices.push((r.node_id.clone(), trace_idx));
            }
            ReplAction::ReplicaFullResync { replica } => {
                let r_idx = usize::from(replica) % nodes.len();
                if r_idx == prim_idx {
                    continue;
                }
                let p_rid = nodes[prim_idx].replid.clone();
                let p_off = nodes[prim_idx].repl_offset;
                let p_kv = nodes[prim_idx].kv.clone();
                if nodes[r_idx].replid == p_rid && p_off < nodes[r_idx].repl_offset {
                    continue;
                }
                do_replica_full_resync(
                    &mut b,
                    &mut nodes[r_idx],
                    &mut disk_seq,
                    clock_us,
                    &p_rid,
                    p_off,
                    &p_kv,
                    repl_log.len(),
                    true,
                );
                clock_us += 10_000;
            }
            ReplAction::Wait { min_replicas } => {
                let p_id = nodes[prim_idx].node_id.clone();
                let Some((req_rid, req_off)) = last_write_coord_by_node.get(&p_id).cloned() else {
                    continue;
                };
                let reached: i64 = nodes
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i != prim_idx)
                    .filter(|(_, r)| {
                        is_ref_ancestor(
                            &lineage_parent,
                            &req_rid,
                            req_off,
                            &r.replid,
                            r.repl_offset,
                        )
                    })
                    .count() as i64;
                let conn_id = format!("c_w_{p_id}");
                let wseq = {
                    let e = wire_seq_by_conn.entry(conn_id.clone()).or_insert(0);
                    *e += 1;
                    *e
                };
                let op_id = next_op_id;
                next_op_id += 1;
                b.client_ops.push(ClientHistoryRecord {
                    op_id,
                    attempt: 1,
                    worker_id: 0,
                    pipe_id: None,
                    target_node: p_id,
                    conn_id,
                    wire_seq: Some(wseq),
                    db: 0,
                    slot: None,
                    cmd: bs("WAIT"),
                    args: vec![bs(&min_replicas.to_string()), bs("100")],
                    sub_ops: None,
                    outcome: ClientOutcome::Ok,
                    reply: Some(resp_int(reached)),
                    error: None,
                    invoke_us: clock_us,
                    complete_us: Some(clock_us + 2_000),
                    disconnect_us: None,
                });
                clock_us += 2_000;
            }
            ReplAction::WaitAof {
                local,
                min_replicas,
            } => {
                let p_id = nodes[prim_idx].node_id.clone();
                let Some((req_rid, req_off)) = last_write_coord_by_node.get(&p_id).cloned() else {
                    continue;
                };
                let p_dur = is_ref_ancestor(
                    &lineage_parent,
                    &req_rid,
                    req_off,
                    &nodes[prim_idx].durable_replid,
                    nodes[prim_idx].durable_offset,
                ) && nodes[prim_idx].base_durable;
                let got_local = i64::from(p_dur);
                let got_replicas: i64 = nodes
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i != prim_idx)
                    .filter(|(_, r)| {
                        r.base_durable
                            && is_ref_ancestor(
                                &lineage_parent,
                                &req_rid,
                                req_off,
                                &r.durable_replid,
                                r.durable_offset,
                            )
                    })
                    .count() as i64;
                let conn_id = format!("c_w_{p_id}");
                let wseq = {
                    let e = wire_seq_by_conn.entry(conn_id.clone()).or_insert(0);
                    *e += 1;
                    *e
                };
                let op_id = next_op_id;
                next_op_id += 1;
                let op_idx = b.client_ops.len();
                b.client_ops.push(ClientHistoryRecord {
                    op_id,
                    attempt: 1,
                    worker_id: 0,
                    pipe_id: None,
                    target_node: p_id,
                    conn_id,
                    wire_seq: Some(wseq),
                    db: 0,
                    slot: None,
                    cmd: bs("WAITAOF"),
                    args: vec![
                        bs(if local { "1" } else { "0" }),
                        bs(&min_replicas.to_string()),
                        bs("100"),
                    ],
                    sub_ops: None,
                    outcome: ClientOutcome::Ok,
                    reply: Some(resp_array(vec![
                        resp_int(got_local),
                        resp_int(got_replicas),
                    ])),
                    error: None,
                    invoke_us: clock_us,
                    complete_us: Some(clock_us + 2_000),
                    disconnect_us: None,
                });
                if got_replicas > 0 {
                    waitaof_op_indices.push(op_idx);
                }
                clock_us += 2_000;
            }
            ReplAction::Failover { new_primary } => {
                let target = usize::from(new_primary) % nodes.len();
                if target == prim_idx {
                    continue;
                }
                // Coordinated lossless failover: only promote a caught-up replica.
                if nodes[target].needs_resync
                    || nodes[target].replid != nodes[prim_idx].replid
                    || nodes[target].repl_offset != nodes[prim_idx].repl_offset
                {
                    continue;
                }
                let old_rid = nodes[prim_idx].replid.clone();
                let old_off = nodes[prim_idx].repl_offset;
                let new_rid = alloc_replid();
                lineage_parent.insert(new_rid.clone(), (old_rid.clone(), old_off));

                let old_p = &mut nodes[prim_idx];
                old_p.role = NodeRole::Replica;
                let old_seq = old_p.next_seq();
                b.node_traces.push(NodeTraceRecord {
                    node_id: old_p.node_id.clone(),
                    boot_id: old_p.boot_id,
                    seq: old_seq,
                    t_us: clock_us,
                    wall_ms: SHADOW_EPOCH_MS + (clock_us / 1_000) as i64,
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                        role: NodeRole::Replica,
                        replid: old_rid.clone(),
                        repl_offset: old_off,
                        replid2: old_p.replid2.clone(),
                        second_replid_offset: old_p.second_replid_offset,
                        primary_host: Some(nodes[target].ip.clone()),
                        primary_port: Some(6379),
                    }),
                });

                let new_p = &mut nodes[target];
                new_p.role = NodeRole::Primary;
                new_p.replid2 = old_rid.clone();
                new_p.second_replid_offset = old_off + 1;
                new_p.replid = new_rid.clone();
                if new_p.durable_offset == old_off && new_p.durable_replid == old_rid {
                    new_p.durable_replid = new_rid.clone();
                }
                let new_seq = new_p.next_seq();
                b.node_traces.push(NodeTraceRecord {
                    node_id: new_p.node_id.clone(),
                    boot_id: new_p.boot_id,
                    seq: new_seq,
                    t_us: clock_us + 1_000,
                    wall_ms: SHADOW_EPOCH_MS + ((clock_us + 1_000) / 1_000) as i64,
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                        role: NodeRole::Primary,
                        replid: new_rid.clone(),
                        repl_offset: old_off,
                        replid2: old_rid,
                        second_replid_offset: old_off + 1,
                        primary_host: None,
                        primary_port: None,
                    }),
                });
                prim_idx = target;
                clock_us += 2_000;
            }
            ReplAction::ReplicaCrash { replica } => {
                let r_idx = usize::from(replica) % nodes.len();
                if r_idx == prim_idx {
                    continue;
                }
                let r = &mut nodes[r_idx];
                r.crash_count += 1;
                let crash_id = r.crash_count;
                let snap_id = format!("crash_{crash_id}");
                let crash_t = clock_us;

                let mut drop_keys = Vec::new();
                for (path, f) in &mut r.files {
                    if !f.dir_durable {
                        drop_keys.push(path.clone());
                    } else {
                        f.staged = f.durable.clone();
                    }
                }
                for dk in drop_keys {
                    r.files.remove(&dk);
                }
                r.kv = r.durable_kv.clone();
                r.repl_offset = r.durable_offset;
                r.replid = r.durable_replid.clone();

                let durable_entries = save_node_snapshot(&mut b, r, &snap_id);
                disk_seq += 1;
                b.simdisk_events.push(SimDiskEventRecord {
                    seq: disk_seq,
                    node_id: r.node_id.clone(),
                    t_us: crash_t,
                    submit_us: crash_t,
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
                    crash_id: Some(crash_id),
                    crash_policy: Some(CrashPolicy::Drop),
                    durable_files: Some(durable_entries),
                });
                b.supervisor_events.push(SupervisorEventRecord {
                    t_us: crash_t,
                    node_id: r.node_id.clone(),
                    boot_id: r.boot_id,
                    event: SupervisorEventKind::ScheduledCrash,
                    pid: r.pid,
                    expected: true,
                    exit_code: None,
                    signal: Some(9),
                    crash_id: Some(crash_id),
                });

                let reboot_t = crash_t + 30_000;
                r.boot_id += 1;
                r.pid += 1;
                r.trace_seq = 0;
                r.needs_resync = true;
                b.supervisor_events.push(SupervisorEventRecord {
                    t_us: reboot_t.saturating_sub(2_000),
                    node_id: r.node_id.clone(),
                    boot_id: r.boot_id,
                    event: SupervisorEventKind::BootSpawn,
                    pid: r.pid,
                    expected: true,
                    exit_code: None,
                    signal: None,
                    crash_id: None,
                });
                let seq = r.next_seq();
                b.node_traces.push(NodeTraceRecord {
                    node_id: r.node_id.clone(),
                    boot_id: r.boot_id,
                    seq,
                    t_us: reboot_t,
                    wall_ms: SHADOW_EPOCH_MS + (reboot_t / 1_000) as i64,
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                        schema_version: Some(SCHEMA_VERSION_V1),
                        mode: BootMode::Aof,
                        run_id: format!("run-{}-{}", r.node_id, r.boot_id),
                        role: NodeRole::Replica,
                        aof_state: TraceAofState::On,
                        replid: r.replid.clone(),
                        repl_offset: r.repl_offset,
                        replid2: ZERO_REPLID.into(),
                        second_replid_offset: -1,
                        aof_base_file: Some(r.active_base.clone()),
                        aof_incr_files: vec![r.active_incr.clone()],
                    }),
                });
                clock_us = reboot_t + 5_000;
            }
        }
    }

    // Post-quiesce convergence: drain any lagging or crashed replicas onto the final primary
    // before finalizing snapshots and healthy liveness samples (matching real Valkey quiesce).
    let final_p_rid = nodes[prim_idx].replid.clone();
    let final_p_off = nodes[prim_idx].repl_offset;
    let final_p_kv = nodes[prim_idx].kv.clone();
    let final_p_ip = nodes[prim_idx].ip.clone();
    for (i, node) in nodes.iter_mut().enumerate() {
        if i == prim_idx {
            continue;
        }
        let needs_catchup = node.needs_resync
            || node.replid != final_p_rid
            || node.repl_offset != final_p_off
            || node.kv != final_p_kv;
        if needs_catchup && !(node.replid == final_p_rid && final_p_off < node.repl_offset) {
            clock_us += 15_000;
            do_replica_full_resync(
                &mut b,
                node,
                &mut disk_seq,
                clock_us,
                &final_p_rid,
                final_p_off,
                &final_p_kv,
                repl_log.len(),
                true,
            );
            clock_us += 10_000;
        }
    }

    // Finalize run timing, final snapshots, healthy liveness samples, and director quiesce.
    let end_us = clock_us.max(6_500_000) + 100_000;
    let fault_stop_ms = (end_us / 1_000).saturating_sub(1_600).max(2_500);
    let stop_ms = fault_stop_ms + 2_200;
    b.workload.timing.fault_stop_ms = fault_stop_ms;
    b.workload.timing.stop_time_ms = stop_ms;
    b.schedule.quiesce.fault_stop_ms = fault_stop_ms;
    b.schedule.quiesce.liveness_bound_ms = 500;
    b.schedule.quiesce.liveness_sustain_ms = 400;
    b.schedule.quiesce.stop_time_ms = stop_ms;

    let sample_t1 = (fault_stop_ms + 600) * 1_000;
    let sample_t2 = (fault_stop_ms + 1_300) * 1_000;
    let final_t = (stop_ms - 50) * 1_000;

    for n in &nodes {
        for &st in &[sample_t1, sample_t2] {
            let seq = b.node_samples.len() as u64 + 1;
            let mut fields = BTreeMap::new();
            fields.insert(
                "role".into(),
                if n.role == NodeRole::Primary {
                    "master".into()
                } else {
                    "slave".into()
                },
            );
            if n.role == NodeRole::Replica {
                fields.insert("master_host".into(), final_p_ip.clone());
                fields.insert("master_port".into(), "6379".into());
                fields.insert("master_link_status".into(), "up".into());
            }
            fields.insert("master_replid".into(), n.replid.clone());
            fields.insert("master_repl_offset".into(), n.repl_offset.to_string());
            b.node_samples.push(NodeSampleRecord {
                seq,
                node_id: n.node_id.clone(),
                invoke_us: st - 1_000,
                t_us: st,
                reachable: true,
                error: None,
                fields,
            });
        }

        let durable_entries = save_node_snapshot(&mut b, n, "final");
        disk_seq += 1;
        b.simdisk_events.push(SimDiskEventRecord {
            seq: disk_seq,
            node_id: n.node_id.clone(),
            t_us: final_t,
            submit_us: final_t,
            phase: SimDiskPhase::FinalSnapshot,
            op: SimDiskOp::FinalSnapshot,
            inode: None,
            dir_inode: None,
            path: None,
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: None,
            durable_size: None,
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: Some(durable_entries),
        });
    }
    b.add_director_quiesce((fault_stop_ms + 200) * 1_000);

    SimulatedReplRun {
        builder: b,
        primary_node_at_end: nodes[prim_idx].node_id.clone(),
        waitaof_op_indices,
        replica_eu_trace_indices,
        continue_trace_indices,
    }
}

fn is_ref_ancestor(
    parents: &BTreeMap<String, (String, i64)>,
    r1: &str,
    o1: i64,
    r2: &str,
    o2: i64,
) -> bool {
    let mut cur_r = r2;
    let mut cur_o = o2;
    for _ in 0..32 {
        if cur_r == r1 {
            return o1 <= cur_o;
        }
        let Some((pr, po)) = parents.get(cur_r) else {
            return false;
        };
        cur_r = pr.as_str();
        cur_o = (*po).min(cur_o);
    }
    false
}

fn boot_empty_aof_node(
    b: &mut SyntheticRunBuilder,
    node: &mut NodeSim,
    disk_seq: &mut u64,
    t_us: u64,
) {
    let base_name = format!("{AOF_DIR}/appendonly.aof.{}.base.rdb", node.aof_seq);
    let incr_name = format!("{AOF_DIR}/appendonly.aof.{}.incr.aof", node.aof_seq);
    let manifest_bytes = format!(
        "file appendonly.aof.{s}.base.rdb seq {s} type b\nfile appendonly.aof.{s}.incr.aof seq {s} type i\n",
        s = node.aof_seq
    )
    .into_bytes();
    let rdb_bytes = build_minimal_rdb(&[]);

    b.supervisor_events.push(SupervisorEventRecord {
        t_us: t_us.saturating_sub(5_000),
        node_id: node.node_id.clone(),
        boot_id: node.boot_id,
        event: SupervisorEventKind::BootSpawn,
        pid: node.pid,
        expected: true,
        exit_code: None,
        signal: None,
        crash_id: None,
    });

    push_disk_ev(
        b,
        disk_seq,
        &node.node_id,
        t_us - 4_000,
        SimDiskOp::Mkdir,
        Some(AOF_DIR_INO),
        Some(ROOT_INO),
        Some(AOF_DIR),
        None,
        None,
        None,
        None,
        None,
    );
    push_disk_ev(
        b,
        disk_seq,
        &node.node_id,
        t_us - 3_500,
        SimDiskOp::FsyncDir,
        Some(ROOT_INO),
        None,
        Some("."),
        None,
        None,
        None,
        None,
        None,
    );

    create_and_fsync_file(
        b,
        node,
        disk_seq,
        t_us - 3_000,
        AOF_DIR_INO,
        &base_name,
        &rdb_bytes,
    );
    create_and_fsync_file(
        b,
        node,
        disk_seq,
        t_us - 2_500,
        AOF_DIR_INO,
        &incr_name,
        &[],
    );
    create_and_fsync_file(
        b,
        node,
        disk_seq,
        t_us - 2_000,
        AOF_DIR_INO,
        AOF_MANIFEST,
        &manifest_bytes,
    );
    push_disk_ev(
        b,
        disk_seq,
        &node.node_id,
        t_us - 1_500,
        SimDiskOp::FsyncDir,
        Some(AOF_DIR_INO),
        None,
        Some(AOF_DIR),
        None,
        None,
        None,
        None,
        None,
    );
    for f in node.files.values_mut() {
        if f.dir_inode == AOF_DIR_INO {
            f.dir_durable = true;
        }
    }

    node.active_base = base_name.clone();
    node.active_incr = incr_name.clone();

    let seq = node.next_seq();
    b.node_traces.push(NodeTraceRecord {
        node_id: node.node_id.clone(),
        boot_id: node.boot_id,
        seq,
        t_us,
        wall_ms: SHADOW_EPOCH_MS + (t_us / 1_000) as i64,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            schema_version: Some(SCHEMA_VERSION_V1),
            mode: BootMode::Empty,
            run_id: format!("run-{}-{}", node.node_id, node.boot_id),
            role: node.role,
            aof_state: TraceAofState::On,
            replid: node.replid.clone(),
            repl_offset: 0,
            replid2: ZERO_REPLID.into(),
            second_replid_offset: -1,
            aof_base_file: Some(base_name),
            aof_incr_files: vec![incr_name],
        }),
    });
}

#[allow(clippy::too_many_arguments)]
fn do_replica_full_resync(
    b: &mut SyntheticRunBuilder,
    node: &mut NodeSim,
    disk_seq: &mut u64,
    t_us: u64,
    primary_replid: &str,
    primary_offset: i64,
    primary_kv: &BTreeMap<String, String>,
    log_len: usize,
    commit_manifest: bool,
) {
    let entries: Vec<_> = primary_kv
        .iter()
        .map(|(k, v)| (0u32, k.as_bytes(), v.as_bytes(), None))
        .collect();
    let rdb_bytes = build_minimal_rdb(&entries);

    let temp_rdb = format!("temp-{t_us}.{}.rdb", node.pid);
    let rdb_ino = create_and_fsync_file(
        b,
        node,
        disk_seq,
        t_us - 4_000,
        ROOT_INO,
        &temp_rdb,
        &rdb_bytes,
    );
    push_disk_ev(
        b,
        disk_seq,
        &node.node_id,
        t_us - 3_000,
        SimDiskOp::Rename,
        Some(rdb_ino),
        Some(ROOT_INO),
        Some(RDB_FILE),
        Some(&temp_rdb),
        None,
        None,
        None,
        None,
    );
    if let Some(f) = node.files.remove(&temp_rdb) {
        node.files.insert(RDB_FILE.into(), f);
    }
    push_disk_ev(
        b,
        disk_seq,
        &node.node_id,
        t_us - 2_000,
        SimDiskOp::FsyncDir,
        Some(ROOT_INO),
        None,
        Some("."),
        None,
        None,
        None,
        None,
        None,
    );
    if let Some(f) = node.files.get_mut(RDB_FILE) {
        f.dir_durable = true;
    }

    let seq = node.next_seq();
    b.node_traces.push(NodeTraceRecord {
        node_id: node.node_id.clone(),
        boot_id: node.boot_id,
        seq,
        t_us,
        wall_ms: SHADOW_EPOCH_MS + (t_us / 1_000) as i64,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
            primary_replid: primary_replid.to_owned(),
            primary_initial_offset: primary_offset,
            full_sync: true,
        }),
    });

    node.aof_seq += 1;
    let new_base = format!("{AOF_DIR}/appendonly.aof.{}.base.rdb", node.aof_seq);
    let new_incr = format!("{AOF_DIR}/appendonly.aof.{}.incr.aof", node.aof_seq);
    let manifest_bytes = format!(
        "file appendonly.aof.{s}.base.rdb seq {s} type b\nfile appendonly.aof.{s}.incr.aof seq {s} type i\n",
        s = node.aof_seq
    )
    .into_bytes();

    push_disk_ev(
        b,
        disk_seq,
        &node.node_id,
        t_us + 1_000,
        SimDiskOp::Rename,
        Some(rdb_ino),
        Some(AOF_DIR_INO),
        Some(&new_base),
        Some(RDB_FILE),
        None,
        None,
        None,
        None,
    );
    if let Some(mut f) = node.files.remove(RDB_FILE) {
        f.dir_inode = AOF_DIR_INO;
        f.dir_durable = false;
        node.files.insert(new_base.clone(), f);
    }

    create_and_fsync_file(b, node, disk_seq, t_us + 2_000, AOF_DIR_INO, &new_incr, &[]);
    let temp_manifest = format!("{AOF_DIR}/temp-appendonly.aof.manifest");
    let m_ino = create_and_fsync_file(
        b,
        node,
        disk_seq,
        t_us + 3_000,
        AOF_DIR_INO,
        &temp_manifest,
        &manifest_bytes,
    );
    push_disk_ev(
        b,
        disk_seq,
        &node.node_id,
        t_us + 4_000,
        SimDiskOp::Rename,
        Some(m_ino),
        Some(AOF_DIR_INO),
        Some(AOF_MANIFEST),
        Some(&temp_manifest),
        None,
        None,
        None,
        None,
    );
    if let Some(mut mf) = node.files.remove(&temp_manifest) {
        mf.dir_durable = false;
        node.files.insert(AOF_MANIFEST.into(), mf);
    }

    for old_path in [node.active_base.clone(), node.active_incr.clone()] {
        if let Some(old_f) = node.files.remove(&old_path) {
            push_disk_ev(
                b,
                disk_seq,
                &node.node_id,
                t_us + 4_500,
                SimDiskOp::Unlink,
                Some(old_f.inode),
                Some(AOF_DIR_INO),
                Some(&old_path),
                None,
                None,
                None,
                None,
                None,
            );
        }
    }

    node.active_base = new_base;
    node.active_incr = new_incr;
    node.replid = primary_replid.to_owned();
    node.repl_offset = primary_offset;
    node.base_offset = primary_offset;
    node.kv = primary_kv.clone();
    node.applied_log_len = log_len;
    node.needs_resync = false;

    if commit_manifest {
        push_disk_ev(
            b,
            disk_seq,
            &node.node_id,
            t_us + 5_000,
            SimDiskOp::FsyncDir,
            Some(AOF_DIR_INO),
            None,
            Some(AOF_DIR),
            None,
            None,
            None,
            None,
            None,
        );
        push_disk_ev(
            b,
            disk_seq,
            &node.node_id,
            t_us + 5_500,
            SimDiskOp::FsyncDir,
            Some(ROOT_INO),
            None,
            Some("."),
            None,
            None,
            None,
            None,
            None,
        );
        for f in node.files.values_mut() {
            f.dir_durable = true;
        }
        node.base_durable = true;
        node.durable_replid = primary_replid.to_owned();
        node.durable_offset = primary_offset;
        node.durable_kv = primary_kv.clone();
    } else {
        node.base_durable = false;
    }
}

fn fsync_active_incr(
    b: &mut SyntheticRunBuilder,
    node: &mut NodeSim,
    disk_seq: &mut u64,
    t_us: u64,
) {
    let incr_path = node.active_incr.clone();
    let Some(f) = node.files.get_mut(&incr_path) else {
        return;
    };
    f.durable = f.staged.clone();
    let sz = f.durable.len() as u64;
    let ino = f.inode;
    push_disk_ev(
        b,
        disk_seq,
        &node.node_id,
        t_us,
        SimDiskOp::Fdatasync,
        Some(ino),
        None,
        Some(&incr_path),
        None,
        None,
        None,
        Some(sz),
        Some(sz),
    );
    if node.base_durable {
        node.durable_replid = node.replid.clone();
        node.durable_offset = node.repl_offset;
        node.durable_kv = node.kv.clone();
    }
}

fn create_and_fsync_file(
    b: &mut SyntheticRunBuilder,
    node: &mut NodeSim,
    disk_seq: &mut u64,
    t_us: u64,
    dir_ino: u64,
    path: &str,
    bytes: &[u8],
) -> u64 {
    let ino = node.alloc_ino();
    push_disk_ev(
        b,
        disk_seq,
        &node.node_id,
        t_us,
        SimDiskOp::Open,
        Some(ino),
        Some(dir_ino),
        Some(path),
        None,
        None,
        None,
        Some(0),
        Some(0),
    );
    let sz = bytes.len() as u64;
    if !bytes.is_empty() {
        push_disk_write(
            b,
            disk_seq,
            &node.node_id,
            t_us + 100,
            ino,
            path,
            0,
            sz,
            sz,
            0,
        );
    }
    push_disk_ev(
        b,
        disk_seq,
        &node.node_id,
        t_us + 200,
        SimDiskOp::Fsync,
        Some(ino),
        None,
        Some(path),
        None,
        None,
        None,
        Some(sz),
        Some(sz),
    );
    node.files.insert(
        path.to_owned(),
        DiskFile {
            inode: ino,
            dir_inode: dir_ino,
            staged: bytes.to_vec(),
            durable: bytes.to_vec(),
            dir_durable: false,
        },
    );
    ino
}

#[allow(clippy::too_many_arguments)]
fn push_disk_write(
    b: &mut SyntheticRunBuilder,
    disk_seq: &mut u64,
    node_id: &str,
    t_us: u64,
    inode: u64,
    path: &str,
    off: u64,
    len: u64,
    staged: u64,
    durable: u64,
) {
    push_disk_ev(
        b,
        disk_seq,
        node_id,
        t_us,
        SimDiskOp::Write,
        Some(inode),
        None,
        Some(path),
        None,
        Some(off),
        Some(len),
        Some(staged),
        Some(durable),
    );
}

#[allow(clippy::too_many_arguments)]
fn push_disk_ev(
    b: &mut SyntheticRunBuilder,
    disk_seq: &mut u64,
    node_id: &str,
    t_us: u64,
    op: SimDiskOp,
    inode: Option<u64>,
    dir_inode: Option<u64>,
    path: Option<&str>,
    old_path: Option<&str>,
    write_off: Option<u64>,
    write_len: Option<u64>,
    staged_size: Option<u64>,
    durable_size: Option<u64>,
) {
    *disk_seq += 1;
    b.simdisk_events.push(SimDiskEventRecord {
        seq: *disk_seq,
        node_id: node_id.to_owned(),
        t_us,
        submit_us: t_us,
        phase: SimDiskPhase::Complete,
        op,
        inode,
        dir_inode,
        path: path.map(str::to_owned),
        old_path: old_path.map(str::to_owned),
        write_off,
        write_len,
        staged_size,
        durable_size,
        errno: 0,
        crash_id: None,
        crash_policy: None,
        durable_files: None,
    });
}

fn save_node_snapshot(
    b: &mut SyntheticRunBuilder,
    node: &NodeSim,
    snap_id: &str,
) -> Vec<DurableFileEntry> {
    let mut snap_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut entries: Vec<DurableFileEntry> = Vec::new();
    for (path, f) in &node.files {
        if !f.dir_durable {
            continue;
        }
        snap_files.insert(path.clone(), f.durable.clone());
        entries.push(DurableFileEntry {
            path: path.clone(),
            inode: f.inode,
            size: f.durable.len() as u64,
            sha256: sha256_hex(&f.durable),
        });
    }
    if node.node_id == "n1" {
        b.snapshots.insert(snap_id.to_owned(), snap_files);
    } else {
        b.extra_snapshots
            .insert((node.node_id.clone(), snap_id.to_owned()), snap_files);
    }
    entries
}
