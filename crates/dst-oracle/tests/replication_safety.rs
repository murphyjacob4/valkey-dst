// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Unit and guardrail tests for M1 `TopologyMode::Replication` invariants
//! (`ReplicationReplicaConvergence`, `ReplicationReadMonotonicity`) and
//! `-OOM` / `-NOREPLICAS` oracle compatibility.

use dst_oracle::invariants::stock_invariants;
use dst_oracle::{check_run_dir, OracleConfig, PluginRegistry};
use dst_schema::{
    BootMode, BootstrapSpec, ByteStr, ClientHistoryRecord, ClientNodeEndpoint, ClientOutcome,
    ClientTrackingMode, ExplicitOpStep, ExplicitWorkerScript, FaultAction, FaultAtom, FaultNodeRef,
    FaultSchedule, ForkPurpose, ForklessTarget, InitialRole, LifecycleEvent, MutateCause,
    MutateRecord, NodeRole, NodeRoleHint, NodeSampleRecord, NodeTracePayload, NodeTraceRecord,
    PreExecErrorRules, PreloadHashTagMode, PreloadSpec, QuiesceEnvelope, RedirectMode,
    RedirectPolicy, ReplAnchor, RespProtocolVersion, RespValue, ServerNodeSpec, SideEffectKind,
    SideEffectRecord, SimDiskEndpointSpec, SubOpRecord, TopologyMode, TopologySpec, TraceAofState,
    WorkloadSpec, WorkloadTiming,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

const ZERO_REPLID: &str = "0000000000000000000000000000000000000000";
const REPLID_1: &str = "1111111111111111111111111111111111111111";
const REPLID_2: &str = "2222222222222222222222222222222222222222";
const SHADOW_EPOCH_MS: i64 = 946_684_800_000;

fn write_jsonl<T: Serialize>(path: &Path, rows: &[T]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut f = File::create(path).unwrap();
    for r in rows {
        serde_json::to_writer(&mut f, r).unwrap();
        f.write_all(b"\n").unwrap();
    }
}

fn stock_cfg() -> OracleConfig {
    OracleConfig {
        valkey_bin_dir: None,
        preload_shim_dir: None,
        verify_snapshots: false,
        enabled_plugins: vec![],
    }
}

fn bulk(s: &str) -> RespValue {
    RespValue::Bulk {
        val: ByteStr::from(s),
    }
}

fn status_ok() -> RespValue {
    RespValue::Status {
        val: ByteStr::from("OK"),
    }
}

fn resp_int(val: i64) -> RespValue {
    RespValue::Int { val }
}

fn resp_array(elements: Vec<RespValue>) -> RespValue {
    RespValue::Array { elements }
}

fn resp_err(code: &str, msg: &str) -> RespValue {
    RespValue::Error {
        code: code.to_owned(),
        val: ByteStr::from(msg),
    }
}

fn wall_ms(t_us: u64) -> i64 {
    SHADOW_EPOCH_MS + (t_us / 1_000) as i64
}

fn build_repl_skeleton(
    dir: &Path,
    nodes: &[(&str, InitialRole, Option<&str>, Option<&str>)],
    extra_conf: &[(&str, &str, &str)],
    atoms: Vec<FaultAtom>,
    no_quiesce: bool,
) {
    let mut wl_nodes = Vec::new();
    let mut topo_nodes = Vec::new();
    for (idx, &(nid, role, init_primary, replicaof_override)) in nodes.iter().enumerate() {
        let ip = format!("11.0.0.{}", idx + 1);
        wl_nodes.push(ClientNodeEndpoint {
            node_id: nid.to_owned(),
            ip: ip.clone(),
            port: 6379,
            tls_port: None,
            role_hint: match role {
                InitialRole::Primary => NodeRoleHint::Primary,
                InitialRole::Replica => NodeRoleHint::Replica,
            },
        });
        let mut cfg = BTreeMap::new();
        cfg.insert("appendonly".to_owned(), vec!["no".to_owned()]);
        cfg.insert("save".to_owned(), vec![String::new()]);
        cfg.insert("databases".to_owned(), vec!["16".to_owned()]);
        if let Some(ro) = replicaof_override {
            cfg.insert("replicaof".to_owned(), vec![ro.to_owned()]);
        }
        for &(target_nid, k, v) in extra_conf {
            if target_nid == nid || target_nid == "*" {
                cfg.insert(k.to_owned(), vec![v.to_owned()]);
            }
        }
        topo_nodes.push(ServerNodeSpec {
            node_id: nid.to_owned(),
            ip,
            port: 6379,
            cluster_bus_port: None,
            bandwidth_mbps: 1000,
            initial_role: role,
            initial_primary_node: init_primary.map(ToOwned::to_owned),
            initial_slots: None,
            simdisk_enabled: false,
            auto_restart_ms: Some(200),
            valkey_config: cfg,
        });
    }

    let workload = WorkloadSpec {
        schema_version: 1,
        seed: 8101,
        suite: "repl_safety_unit".to_owned(),
        timing: WorkloadTiming {
            start_ms: 1000,
            fault_start_ms: 2500,
            fault_stop_ms: 6000,
            stop_time_ms: 9000,
            drain_lead_ms: 200,
            op_timeout_ms: 1000,
            no_quiesce,
        },
        nodes: wl_nodes,
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 1000,
            wait_repl_connected: true,
            wait_cluster_ok: false,
            init_commands: vec![],
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "n1".to_owned(),
            db: 0,
            key_prefix: "p:".to_owned(),
            key_count: 0,
            hash_tag_mode: PreloadHashTagMode::None,
            value_bytes: 8,
            trigger_bgrewriteaof_min_bytes: None,
            stop_on_oom: false,
        },
        redirect_policy: RedirectPolicy {
            mode: RedirectMode::None,
            max_hops: 0,
            update_slot_table_on_moved: false,
            send_readonly_on_replica: false,
        },
        preexec_error_rules: PreExecErrorRules::default_v1(),
        keyspaces: vec![],
        value_generators: BTreeMap::new(),
        command_templates: vec![],
        worker_pools: vec![],
        observer_pools: vec![],
        tls: None,
        tls_fault_pools: vec![],
        explicit_worker_ops: Some(vec![ExplicitWorkerScript {
            worker_id: 0,
            target_node: nodes[0].0.to_owned(),
            protocol: RespProtocolVersion::Resp2,
            tracking: ClientTrackingMode::Off,
            steps: vec![ExplicitOpStep::WaitUntilUs { t_us: 100 }],
        }]),
    };

    let schedule = FaultSchedule {
        schema_version: 1,
        seed: 8101,
        scenario: "repl_safety_unit".to_owned(),
        topology: TopologySpec {
            mode: TopologyMode::Replication,
            switch_latency_us: 1000,
            simdisk: SimDiskEndpointSpec {
                ip: "11.0.0.100".to_owned(),
                data_port: 19001,
                ctrl_port: 19002,
            },
            client_ip: "11.0.0.10".to_owned(),
            nodes: topo_nodes,
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: 2500,
            fault_stop_ms: 6000,
            settle_ms: 400,
            quiesce_lead_ms: 300,
            liveness_bound_ms: 1000,
            liveness_sustain_ms: 500,
            stop_time_ms: 9000,
            no_quiesce,
        },
        expected_violations: vec![],
        sometimes_assertions: vec![],
        atoms,
    };

    fs::write(
        dir.join("workload.json"),
        serde_json::to_vec_pretty(&workload).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("fault_schedule.json"),
        serde_json::to_vec_pretty(&schedule).unwrap(),
    )
    .unwrap();
}

fn boot_rec(
    node_id: &str,
    boot_id: u32,
    seq: u64,
    t_us: u64,
    role: NodeRole,
    replid: &str,
    repl_offset: i64,
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq,
        t_us,
        wall_ms: wall_ms(t_us),
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            schema_version: Some(1),
            mode: BootMode::Empty,
            run_id: format!("run-{node_id}-{boot_id}"),
            role,
            aof_state: TraceAofState::Off,
            replid: replid.to_owned(),
            repl_offset,
            replid2: ZERO_REPLID.to_owned(),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![],
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn role_change_rec(
    node_id: &str,
    boot_id: u32,
    seq: u64,
    t_us: u64,
    role: NodeRole,
    replid: &str,
    repl_offset: i64,
    replid2: &str,
    second_replid_offset: i64,
    primary_host: Option<&str>,
    primary_port: Option<u16>,
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq,
        t_us,
        wall_ms: wall_ms(t_us),
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
            role,
            replid: replid.to_owned(),
            repl_offset,
            replid2: replid2.to_owned(),
            second_replid_offset,
            primary_host: primary_host.map(ToOwned::to_owned),
            primary_port,
        }),
    }
}

fn repl_sync_rec(
    node_id: &str,
    boot_id: u32,
    seq: u64,
    t_us: u64,
    primary_replid: &str,
    primary_initial_offset: i64,
    full_sync: bool,
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq,
        t_us,
        wall_ms: wall_ms(t_us),
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
            primary_replid: primary_replid.to_owned(),
            primary_initial_offset,
            full_sync,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn mutate_rec_tx(
    node_id: &str,
    boot_id: u32,
    seq: u64,
    t_us: u64,
    tx_index: u32,
    cause: MutateCause,
    conn_id: Option<&str>,
    wire_seq: Option<u64>,
    db: u32,
    argv: &[&str],
    repl: Option<(&str, i64)>,
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq,
        t_us,
        wall_ms: wall_ms(t_us),
        payload: NodeTracePayload::Mutate(MutateRecord {
            conn_id: conn_id.map(ToOwned::to_owned),
            wire_seq,
            tx_index,
            cause,
            db: db as i32,
            slot: -1,
            argv: argv.iter().map(|s| ByteStr::from(*s)).collect(),
            aof: None,
            repl: repl.map(|(rid, off)| ReplAnchor {
                replid: rid.to_owned(),
                end_off: off,
            }),
            migration_job: None,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn mutate_rec(
    node_id: &str,
    boot_id: u32,
    seq: u64,
    t_us: u64,
    cause: MutateCause,
    conn_id: Option<&str>,
    wire_seq: Option<u64>,
    db: u32,
    argv: &[&str],
    repl: Option<(&str, i64)>,
) -> NodeTraceRecord {
    mutate_rec_tx(
        node_id, boot_id, seq, t_us, 0, cause, conn_id, wire_seq, db, argv, repl,
    )
}

#[allow(clippy::too_many_arguments)]
fn ok_op(
    op_id: u64,
    node_id: &str,
    conn_id: &str,
    wire_seq: u64,
    db: u32,
    invoke_us: u64,
    complete_us: u64,
    argv: &[&str],
    reply: RespValue,
) -> ClientHistoryRecord {
    ClientHistoryRecord {
        op_id,
        attempt: 1,
        worker_id: 0,
        pipe_id: None,
        conn_id: conn_id.to_owned(),
        wire_seq: Some(wire_seq),
        slot: None,
        target_node: node_id.to_owned(),
        db,
        cmd: ByteStr::from(argv[0]),
        args: argv.iter().skip(1).map(|s| ByteStr::from(*s)).collect(),
        sub_ops: None,
        invoke_us,
        complete_us: Some(complete_us),
        disconnect_us: None,
        outcome: ClientOutcome::Ok,
        reply: Some(reply),
        error: None,
    }
}

fn info_sample(
    seq: u64,
    node_id: &str,
    t_us: u64,
    role: &str,
    upstream: Option<(&str, u16, &str)>,
    replid: &str,
    offset: i64,
) -> NodeSampleRecord {
    let mut fields = BTreeMap::new();
    fields.insert("role".to_owned(), role.to_owned());
    fields.insert("master_replid".to_owned(), replid.to_owned());
    fields.insert("master_repl_offset".to_owned(), offset.to_string());
    if let Some((host, port, link_status)) = upstream {
        fields.insert("master_host".to_owned(), host.to_owned());
        fields.insert("master_port".to_owned(), port.to_string());
        fields.insert("master_link_status".to_owned(), link_status.to_owned());
    }
    NodeSampleRecord {
        seq,
        node_id: node_id.to_owned(),
        invoke_us: t_us.saturating_sub(500),
        t_us,
        reachable: true,
        error: None,
        fields,
    }
}

#[test]
fn stock_invariants_include_replication_and_cluster_invariants() {
    let names: Vec<&str> = stock_invariants().into_iter().map(|i| i.name()).collect();
    for expected in [
        "ReplicationReadMonotonicity",
        "ReplicationReplicaConvergence",
        "ClusterReadMonotonicity",
        "ClusterReplicaConvergence",
    ] {
        assert!(
            names.contains(&expected),
            "missing `{expected}` in stock_invariants(): {names:?}"
        );
    }
}

#[test]
fn replication_replica_convergence_passes_multidb_chained_stream_q9_and_ttl_margin() {
    let dir = TempDir::new().unwrap();
    // 3-node chained replication `n1 -> n2 -> n3`: `n3.initial_primary_node` remains "n1"
    // while `valkey_config["replicaof"]` routes `n3` through `n2` (11.0.0.2:6379).
    build_repl_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None, None),
            ("n2", InitialRole::Replica, Some("n1"), None),
            (
                "n3",
                InitialRole::Replica,
                Some("n1"),
                Some("11.0.0.2 6379"),
            ),
        ],
        &[],
        vec![],
        false,
    );

    let far_exp = (SHADOW_EPOCH_MS + 60_000).to_string();
    let near_exp = (SHADOW_EPOCH_MS + 9_500).to_string(); // within TTL_EXPIRY_MARGIN_MS (5000ms) of stop_time 9000ms
    let p_xclaim_time = (SHADOW_EPOCH_MS + 3_000).to_string();
    let r_xclaim_time = (SHADOW_EPOCH_MS + 2_500).to_string(); // Quirk Q9 clamped clock-skew timestamp

    let mut n1_trace = vec![
        boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
        mutate_rec(
            "n1",
            1,
            2,
            1_000_000,
            MutateCause::Client,
            Some("c1"),
            Some(1),
            0,
            &["SET", "k:db0", "v0"],
            Some((REPLID_1, 30)),
        ),
        mutate_rec(
            "n1",
            1,
            3,
            1_050_000,
            MutateCause::Client,
            Some("c1"),
            Some(2),
            0,
            &["PEXPIREAT", "k:db0", &far_exp],
            Some((REPLID_1, 60)),
        ),
        // Near-expiry key only present on n1 (within TTL_EXPIRY_MARGIN_MS) must not false-positive.
        mutate_rec(
            "n1",
            1,
            4,
            1_100_000,
            MutateCause::Client,
            Some("c1"),
            Some(3),
            0,
            &["SET", "k:expiring", "ephemeral", "PXAT", &near_exp],
            Some((REPLID_1, 90)),
        ),
        mutate_rec(
            "n1",
            1,
            5,
            1_200_000,
            MutateCause::Client,
            Some("c1"),
            Some(4),
            1,
            &["HSET", "h:db1", "f1", "val1"],
            Some((REPLID_1, 120)),
        ),
        mutate_rec(
            "n1",
            1,
            6,
            1_300_000,
            MutateCause::Client,
            Some("c1"),
            Some(5),
            1,
            &["XADD", "st:1", "1000-0", "a", "1"],
            Some((REPLID_1, 150)),
        ),
        mutate_rec(
            "n1",
            1,
            7,
            1_350_000,
            MutateCause::Client,
            Some("c1"),
            Some(6),
            1,
            &["XGROUP", "CREATE", "st:1", "g0", "0"],
            Some((REPLID_1, 180)),
        ),
        mutate_rec(
            "n1",
            1,
            8,
            1_400_000,
            MutateCause::Client,
            Some("c1"),
            Some(7),
            1,
            &[
                "XCLAIM",
                "st:1",
                "g0",
                "c0",
                "0",
                "1000-0",
                "TIME",
                &p_xclaim_time,
                "RETRYCOUNT",
                "1",
                "FORCE",
                "JUSTID",
                "LASTID",
                "1000-0",
            ],
            Some((REPLID_1, 240)),
        ),
    ];
    // 0-PEL consumer created on n1 via XGROUP CREATECONSUMER (or empty XREADGROUP post-#4961)
    // must replicate to n2 and n3; verify divergence is caught when missing on replicas, and
    // convergence passes once replicated.
    n1_trace.push(mutate_rec(
        "n1",
        1,
        9,
        1_450_000,
        MutateCause::Client,
        Some("c1"),
        Some(8),
        1,
        &["XGROUP", "CREATECONSUMER", "st:1", "g0", "lazy_zero"],
        Some((REPLID_1, 270)),
    ));

    let make_replica_trace = |nid: &str, lag_us: u64, include_zero_pel_consumer: bool| {
        let mut recs = vec![
            boot_rec(nid, 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec(nid, 1, 2, 200_000, REPLID_1, 0, true),
            mutate_rec(
                nid,
                1,
                3,
                1_000_000 + lag_us,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SET", "k:db0", "v0"],
                Some((REPLID_1, 30)),
            ),
            mutate_rec(
                nid,
                1,
                4,
                1_050_000 + lag_us,
                MutateCause::Repl,
                None,
                None,
                0,
                &["PEXPIREAT", "k:db0", &far_exp],
                Some((REPLID_1, 60)),
            ),
            mutate_rec(
                nid,
                1,
                5,
                1_200_000 + lag_us,
                MutateCause::Repl,
                None,
                None,
                1,
                &["HSET", "h:db1", "f1", "val1"],
                Some((REPLID_1, 120)),
            ),
            mutate_rec(
                nid,
                1,
                6,
                1_300_000 + lag_us,
                MutateCause::Repl,
                None,
                None,
                1,
                &["XADD", "st:1", "1000-0", "a", "1"],
                Some((REPLID_1, 150)),
            ),
            mutate_rec(
                nid,
                1,
                7,
                1_350_000 + lag_us,
                MutateCause::Repl,
                None,
                None,
                1,
                &["XGROUP", "CREATE", "st:1", "g0", "0"],
                Some((REPLID_1, 180)),
            ),
            mutate_rec(
                nid,
                1,
                8,
                1_400_000 + lag_us,
                MutateCause::Repl,
                None,
                None,
                1,
                &[
                    "XCLAIM",
                    "st:1",
                    "g0",
                    "c0",
                    "0",
                    "1000-0",
                    "TIME",
                    &r_xclaim_time,
                    "RETRYCOUNT",
                    "1",
                    "FORCE",
                    "JUSTID",
                    "LASTID",
                    "1000-0",
                ],
                Some((REPLID_1, 240)),
            ),
        ];
        if include_zero_pel_consumer {
            recs.push(mutate_rec(
                nid,
                1,
                9,
                1_450_000 + lag_us,
                MutateCause::Repl,
                None,
                None,
                1,
                &["XGROUP", "CREATECONSUMER", "st:1", "g0", "lazy_zero"],
                Some((REPLID_1, 270)),
            ));
        }
        recs
    };

    write_jsonl(&dir.path().join("traces/n1/node_trace.jsonl"), &n1_trace);
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &make_replica_trace("n2", 10_000, false),
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &make_replica_trace("n3", 25_000, false),
    );

    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_op(
                1,
                "n1",
                "c1",
                1,
                0,
                990_000,
                1_005_000,
                &["SET", "k:db0", "v0"],
                status_ok(),
            ),
            ok_op(
                2,
                "n1",
                "c1",
                2,
                0,
                1_040_000,
                1_055_000,
                &["PEXPIREAT", "k:db0", &far_exp],
                resp_int(1),
            ),
            ok_op(
                3,
                "n1",
                "c1",
                3,
                0,
                1_090_000,
                1_105_000,
                &["SET", "k:expiring", "ephemeral", "PXAT", &near_exp],
                status_ok(),
            ),
            ok_op(
                4,
                "n1",
                "c1",
                4,
                1,
                1_190_000,
                1_205_000,
                &["HSET", "h:db1", "f1", "val1"],
                resp_int(1),
            ),
            ok_op(
                5,
                "n1",
                "c1",
                5,
                1,
                1_290_000,
                1_305_000,
                &["XADD", "st:1", "1000-0", "a", "1"],
                bulk("1000-0"),
            ),
            ok_op(
                6,
                "n1",
                "c1",
                6,
                1,
                1_340_000,
                1_355_000,
                &["XGROUP", "CREATE", "st:1", "g0", "0"],
                status_ok(),
            ),
            ok_op(
                7,
                "n1",
                "c1",
                7,
                1,
                1_390_000,
                1_405_000,
                &[
                    "XCLAIM",
                    "st:1",
                    "g0",
                    "c0",
                    "0",
                    "1000-0",
                    "TIME",
                    &p_xclaim_time,
                    "RETRYCOUNT",
                    "1",
                    "FORCE",
                    "JUSTID",
                ],
                RespValue::Array {
                    elements: vec![bulk("1000-0")],
                },
            ),
            ok_op(
                8,
                "n1",
                "c1",
                8,
                1,
                1_440_000,
                1_455_000,
                &["XGROUP", "CREATECONSUMER", "st:1", "g0", "lazy_zero"],
                resp_int(1),
            ),
            // Post-recovery liveness read.
            ok_op(
                9,
                "n1",
                "c1",
                9,
                0,
                7_500_000,
                7_505_000,
                &["GET", "k:db0"],
                bulk("v0"),
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 270),
            info_sample(
                2,
                "n2",
                8_500_000,
                "slave",
                Some(("11.0.0.1", 6379, "up")),
                REPLID_1,
                240,
            ),
            info_sample(
                3,
                "n3",
                8_500_000,
                "slave",
                Some(("11.0.0.2", 6379, "up")),
                REPLID_1,
                240,
            ),
        ],
    );

    // 1. Missing 0-PEL consumer on replicas must fail ReplicationReplicaConvergence post-#4961.
    let diverged = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        diverged
            .violations
            .iter()
            .any(|v| v.invariant == "ReplicationReplicaConvergence"),
        "missing 0-PEL consumer on replicas must trigger ReplicationReplicaConvergence post-#4961, got: {:?}",
        diverged.violations
    );

    // 2. Once replicas receive the propagated `XGROUP CREATECONSUMER`, convergence passes.
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &make_replica_trace("n2", 10_000, true),
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &make_replica_trace("n3", 25_000, true),
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 270),
            info_sample(
                2,
                "n2",
                8_500_000,
                "slave",
                Some(("11.0.0.1", 6379, "up")),
                REPLID_1,
                270,
            ),
            info_sample(
                3,
                "n3",
                8_500_000,
                "slave",
                Some(("11.0.0.2", 6379, "up")),
                REPLID_1,
                270,
            ),
        ],
    );
    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.ok,
        "chained multi-DB convergence with Q9 stream & TTL margin must pass, got: {:?}",
        report.violations
    );
}

#[test]
fn replication_replica_convergence_passes_post_failover_dynamic_chain() {
    let dir = TempDir::new().unwrap();
    // Flat initial topology `n2 -> n1`, `n3 -> n1`; after `FAILOVER TO n2`, `n1` demotes to
    // follow `n2` while `n3` stays attached to `n1`, forming dynamic chain `n2 <- n1 <- n3`.
    build_repl_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None, None),
            ("n2", InitialRole::Replica, Some("n1"), None),
            ("n3", InitialRole::Replica, Some("n1"), None),
        ],
        &[],
        vec![],
        false,
    );

    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["SET", "k:0", "v1"],
                Some((REPLID_1, 30)),
            ),
            role_change_rec(
                "n1",
                1,
                3,
                3_000_000,
                NodeRole::Replica,
                REPLID_1,
                30,
                ZERO_REPLID,
                -1,
                Some("11.0.0.2"),
                Some(6379),
            ),
            repl_sync_rec("n1", 1, 4, 3_050_000, REPLID_2, 30, false),
            mutate_rec(
                "n1",
                1,
                5,
                4_010_000,
                MutateCause::Repl,
                None,
                None,
                1,
                &["SET", "k:db1", "post_fo"],
                Some((REPLID_2, 65)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            mutate_rec(
                "n2",
                1,
                3,
                1_010_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SET", "k:0", "v1"],
                Some((REPLID_1, 30)),
            ),
            role_change_rec(
                "n2",
                1,
                4,
                3_005_000,
                NodeRole::Primary,
                REPLID_2,
                30,
                REPLID_1,
                31,
                None,
                None,
            ),
            mutate_rec(
                "n2",
                1,
                5,
                4_000_000,
                MutateCause::Client,
                Some("c2"),
                Some(1),
                1,
                &["SET", "k:db1", "post_fo"],
                Some((REPLID_2, 65)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n3", 1, 2, 200_000, REPLID_1, 0, true),
            mutate_rec(
                "n3",
                1,
                3,
                1_020_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SET", "k:0", "v1"],
                Some((REPLID_1, 30)),
            ),
            repl_sync_rec("n3", 1, 4, 3_100_000, REPLID_2, 30, false),
            mutate_rec(
                "n3",
                1,
                5,
                4_025_000,
                MutateCause::Repl,
                None,
                None,
                1,
                &["SET", "k:db1", "post_fo"],
                Some((REPLID_2, 65)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_op(
                1,
                "n1",
                "c1",
                1,
                0,
                990_000,
                1_005_000,
                &["SET", "k:0", "v1"],
                status_ok(),
            ),
            ok_op(
                2,
                "n2",
                "c2",
                1,
                1,
                3_990_000,
                4_005_000,
                &["SET", "k:db1", "post_fo"],
                status_ok(),
            ),
            ok_op(
                3,
                "n2",
                "c2",
                2,
                0,
                7_500_000,
                7_505_000,
                &["GET", "k:0"],
                bulk("v1"),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            info_sample(
                1,
                "n1",
                8_500_000,
                "slave",
                Some(("11.0.0.2", 6379, "up")),
                REPLID_2,
                65,
            ),
            info_sample(2, "n2", 8_500_000, "master", None, REPLID_2, 65),
            info_sample(
                3,
                "n3",
                8_500_000,
                "slave",
                Some(("11.0.0.1", 6379, "up")),
                REPLID_2,
                65,
            ),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.ok,
        "post-failover dynamic chain n2 <- n1 <- n3 must converge cleanly, got: {:?}",
        report.violations
    );
}

#[test]
fn replication_replica_convergence_catches_db0_db1_chained_link_cycle_and_split_primary() {
    // 1. DB 0 divergence (`missing` on n2).
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "k:0", "v0"],
                    Some((REPLID_1, 30)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[ok_op(
                1,
                "n1",
                "c1",
                1,
                0,
                990_000,
                1_005_000,
                &["SET", "k:0", "v0"],
                status_ok(),
            )],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 30),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    0,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        let v = report
            .violations
            .iter()
            .find(|v| v.invariant == "ReplicationReplicaConvergence")
            .expect("DB 0 divergence must fire ReplicationReplicaConvergence");
        assert_eq!(v.node_id.as_deref(), Some("n2"));
        assert_eq!(
            v.evidence.get("kind").and_then(|x| x.as_str()),
            Some("replica_state_divergence")
        );
        assert_eq!(
            v.evidence.get("divergent_dbs"),
            Some(&serde_json::json!([0]))
        );
    }

    // 2. DB 0 converged, DB 1 diverged on chained replica `n3` (`n1 -> n2 -> n3`).
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
                (
                    "n3",
                    InitialRole::Replica,
                    Some("n1"),
                    Some("11.0.0.2 6379"),
                ),
            ],
            &[],
            vec![],
            false,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "k:0", "v0"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    1_100_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    1,
                    &["SET", "k:db1", "secret"],
                    Some((REPLID_1, 60)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v0"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    1_110_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["SET", "k:db1", "secret"],
                    Some((REPLID_1, 60)),
                ),
            ],
        );
        // n3 replicated DB 0, missed DB 1!
        write_jsonl(
            &dir.path().join("traces/n3/node_trace.jsonl"),
            &[
                boot_rec("n3", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n3", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n3",
                    1,
                    3,
                    1_020_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v0"],
                    Some((REPLID_1, 30)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    990_000,
                    1_005_000,
                    &["SET", "k:0", "v0"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    1,
                    1_090_000,
                    1_105_000,
                    &["SET", "k:db1", "secret"],
                    status_ok(),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 60),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    60,
                ),
                info_sample(
                    3,
                    "n3",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.2", 6379, "up")),
                    REPLID_1,
                    30,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        let conv: Vec<_> = report
            .violations
            .iter()
            .filter(|v| v.invariant == "ReplicationReplicaConvergence")
            .collect();
        assert_eq!(conv.len(), 1, "only n3 should diverge, got: {:?}", conv);
        assert_eq!(conv[0].node_id.as_deref(), Some("n3"));
        assert_eq!(
            conv[0].evidence.get("divergent_dbs"),
            Some(&serde_json::json!([1]))
        );
        assert_eq!(
            conv[0].evidence.get("upstream_chain"),
            Some(&serde_json::json!(["n3", "n2", "n1"]))
        );
    }

    // 3. Disconnected replica (`master_link_status: down`) and dangling upstream.
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[boot_rec(
                "n1",
                1,
                1,
                100_000,
                NodeRole::Primary,
                REPLID_1,
                0,
            )],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[boot_rec(
                "n2",
                1,
                1,
                100_000,
                NodeRole::Replica,
                ZERO_REPLID,
                0,
            )],
        );
        write_jsonl::<ClientHistoryRecord>(&dir.path().join("client_history.jsonl"), &[]);
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 0),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.99", 6379, "down")),
                    ZERO_REPLID,
                    0,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        let kinds: Vec<&str> = report
            .violations
            .iter()
            .filter(|v| v.invariant == "ReplicationReplicaConvergence")
            .filter_map(|v| v.evidence.get("kind").and_then(|k| k.as_str()))
            .collect();
        assert!(kinds.contains(&"replica_link_down"), "got {kinds:?}");
        assert!(
            kinds.contains(&"replica_dangling_upstream"),
            "got {kinds:?}"
        );
    }

    // 4. Upstream cycle (`n2 -> n3 -> n2`) and split primaries (`multiple_live_primaries`).
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
                ("n3", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[boot_rec(
                "n1",
                1,
                1,
                100_000,
                NodeRole::Primary,
                REPLID_1,
                0,
            )],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[boot_rec(
                "n2",
                1,
                1,
                100_000,
                NodeRole::Replica,
                ZERO_REPLID,
                0,
            )],
        );
        write_jsonl(
            &dir.path().join("traces/n3/node_trace.jsonl"),
            &[boot_rec(
                "n3",
                1,
                1,
                100_000,
                NodeRole::Replica,
                ZERO_REPLID,
                0,
            )],
        );
        write_jsonl::<ClientHistoryRecord>(&dir.path().join("client_history.jsonl"), &[]);
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 0),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.3", 6379, "up")),
                    REPLID_1,
                    0,
                ),
                info_sample(
                    3,
                    "n3",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.2", 6379, "up")),
                    REPLID_1,
                    0,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report.violations.iter().any(|v| {
                v.invariant == "ReplicationReplicaConvergence"
                    && v.evidence.get("kind").and_then(|k| k.as_str())
                        == Some("replica_upstream_cycle")
            }),
            "expected replica_upstream_cycle, got {:?}",
            report.violations
        );

        // Now flip n2 to master alongside n1 -> multiple_live_primaries.
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 0),
                info_sample(2, "n2", 8_500_000, "master", None, REPLID_2, 0),
                info_sample(
                    3,
                    "n3",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    0,
                ),
            ],
        );
        let report2 = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report2.violations.iter().any(|v| {
                v.invariant == "ReplicationReplicaConvergence"
                    && v.evidence.get("kind").and_then(|k| k.as_str())
                        == Some("multiple_live_primaries")
            }),
            "expected multiple_live_primaries, got {:?}",
            report2.violations
        );
    }
}

#[test]
fn replication_read_monotonicity_allows_async_lag_and_passes_clean_failover_and_swapdb() {
    let dir = TempDir::new().unwrap();
    build_repl_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None, None),
            ("n2", InitialRole::Replica, Some("n1"), None),
        ],
        &[],
        vec![],
        false,
    );

    // n1 writes k:0=v1 (db0) & k:1=db1_v1 (db1), replicated to n2.
    // Then n1 writes k:0=v2 (db0) WITHOUT WAIT; lagging replica n2 reads k:0 -> v1 (allowed!).
    // Then n2 catches up to v2, planned FAILOVER promotes n2, primary read on n2 observes v2,
    // then SWAPDB 0 1 runs and primary read on db0 observes db1_v1 -> all clean!
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["SET", "k:0", "v1"],
                Some((REPLID_1, 30)),
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_100_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                1,
                &["SET", "k:0", "db1_v1"],
                Some((REPLID_1, 60)),
            ),
            mutate_rec(
                "n1",
                1,
                4,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                0,
                &["SET", "k:0", "v2"],
                Some((REPLID_1, 90)),
            ),
            role_change_rec(
                "n1",
                1,
                5,
                3_000_000,
                NodeRole::Replica,
                REPLID_1,
                90,
                ZERO_REPLID,
                -1,
                Some("11.0.0.2"),
                Some(6379),
            ),
            repl_sync_rec("n1", 1, 6, 3_050_000, REPLID_2, 90, false),
            mutate_rec(
                "n1",
                1,
                7,
                4_010_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SWAPDB", "0", "1"],
                Some((REPLID_2, 115)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            mutate_rec(
                "n2",
                1,
                3,
                1_010_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SET", "k:0", "v1"],
                Some((REPLID_1, 30)),
            ),
            mutate_rec(
                "n2",
                1,
                4,
                1_110_000,
                MutateCause::Repl,
                None,
                None,
                1,
                &["SET", "k:0", "db1_v1"],
                Some((REPLID_1, 60)),
            ),
            // Replica catches up to v2 at 2_500_000 (AFTER lagging replica read at 2_000_000!).
            mutate_rec(
                "n2",
                1,
                5,
                2_500_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SET", "k:0", "v2"],
                Some((REPLID_1, 90)),
            ),
            role_change_rec(
                "n2",
                1,
                6,
                3_005_000,
                NodeRole::Primary,
                REPLID_2,
                90,
                REPLID_1,
                91,
                None,
                None,
            ),
            mutate_rec(
                "n2",
                1,
                7,
                4_000_000,
                MutateCause::Client,
                Some("c2"),
                Some(2),
                0,
                &["SWAPDB", "0", "1"],
                Some((REPLID_2, 115)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_op(
                1,
                "n1",
                "c1",
                1,
                0,
                990_000,
                1_005_000,
                &["SET", "k:0", "v1"],
                status_ok(),
            ),
            ok_op(
                2,
                "n1",
                "c1",
                2,
                1,
                1_090_000,
                1_105_000,
                &["SET", "k:0", "db1_v1"],
                status_ok(),
            ),
            ok_op(
                3,
                "n1",
                "c1",
                3,
                0,
                1_490_000,
                1_505_000,
                &["SET", "k:0", "v2"],
                status_ok(),
            ),
            // Lagging async replica read sees v1 (no WAIT): MUST PASS!
            ok_op(
                4,
                "n2",
                "cr2",
                1,
                0,
                2_000_000,
                2_005_000,
                &["GET", "k:0"],
                bulk("v1"),
            ),
            // Replica catches up to v2 and reads v2 (forward progress on lagging write): MUST PASS!
            ok_op(
                5,
                "n2",
                "cr2",
                2,
                0,
                2_600_000,
                2_605_000,
                &["GET", "k:0"],
                bulk("v2"),
            ),
            // Post-failover primary read on n2 observes v2: MUST PASS!
            ok_op(
                6,
                "n2",
                "c2",
                1,
                0,
                3_200_000,
                3_205_000,
                &["GET", "k:0"],
                bulk("v2"),
            ),
            // SWAPDB 0 1 on n2 followed by primary read on db0 seeing db1_v1: MUST PASS!
            ok_op(
                7,
                "n2",
                "c2",
                2,
                0,
                3_990_000,
                4_005_000,
                &["SWAPDB", "0", "1"],
                status_ok(),
            ),
            ok_op(
                8,
                "n2",
                "c2",
                3,
                0,
                4_100_000,
                4_105_000,
                &["GET", "k:0"],
                bulk("db1_v1"),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            info_sample(
                1,
                "n1",
                8_500_000,
                "slave",
                Some(("11.0.0.2", 6379, "up")),
                REPLID_2,
                115,
            ),
            info_sample(2, "n2", 8_500_000, "master", None, REPLID_2, 115),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.ok,
        "async replica lag, clean failover, and SWAPDB must pass cleanly, got: {:?}",
        report.violations
    );
}

#[test]
fn replication_read_monotonicity_catches_cross_failover_stale_primary_read_and_rollback() {
    let dir = TempDir::new().unwrap();
    build_repl_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None, None),
            ("n2", InitialRole::Replica, Some("n1"), None),
        ],
        &[],
        vec![],
        true,
    );

    // n1 writes k:0=v1 -> v2 (db0) and d1:0=w1 -> w2 (db1), and serves primary read k:0 -> v2.
    // n2 only replicated v1 and w1, yet promotes to Primary and serves stale v1 & w1!
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["SET", "k:0", "v1"],
                Some((REPLID_1, 30)),
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_100_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                1,
                &["SET", "d1:0", "w1"],
                Some((REPLID_1, 60)),
            ),
            mutate_rec(
                "n1",
                1,
                4,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                0,
                &["SET", "k:0", "v2"],
                Some((REPLID_1, 90)),
            ),
            mutate_rec(
                "n1",
                1,
                5,
                1_600_000,
                MutateCause::Client,
                Some("c1"),
                Some(4),
                1,
                &["SET", "d1:0", "w2"],
                Some((REPLID_1, 120)),
            ),
            role_change_rec(
                "n1",
                1,
                6,
                3_000_000,
                NodeRole::Replica,
                REPLID_1,
                120,
                ZERO_REPLID,
                -1,
                Some("11.0.0.2"),
                Some(6379),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            mutate_rec(
                "n2",
                1,
                3,
                1_010_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SET", "k:0", "v1"],
                Some((REPLID_1, 30)),
            ),
            mutate_rec(
                "n2",
                1,
                4,
                1_110_000,
                MutateCause::Repl,
                None,
                None,
                1,
                &["SET", "d1:0", "w1"],
                Some((REPLID_1, 60)),
            ),
            role_change_rec(
                "n2",
                1,
                5,
                3_005_000,
                NodeRole::Primary,
                REPLID_2,
                60,
                REPLID_1,
                61,
                None,
                None,
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_op(
                1,
                "n1",
                "c1",
                1,
                0,
                990_000,
                1_005_000,
                &["SET", "k:0", "v1"],
                status_ok(),
            ),
            ok_op(
                2,
                "n1",
                "c1",
                2,
                1,
                1_090_000,
                1_105_000,
                &["SET", "d1:0", "w1"],
                status_ok(),
            ),
            ok_op(
                3,
                "n1",
                "c1",
                3,
                0,
                1_490_000,
                1_505_000,
                &["SET", "k:0", "v2"],
                status_ok(),
            ),
            ok_op(
                4,
                "n1",
                "c1",
                4,
                1,
                1_590_000,
                1_605_000,
                &["SET", "d1:0", "w2"],
                status_ok(),
            ),
            // Primary read on n1 observes v2 before failover.
            ok_op(
                5,
                "n1",
                "c1",
                5,
                0,
                2_000_000,
                2_005_000,
                &["GET", "k:0"],
                bulk("v2"),
            ),
            // Post-failover primary reads on n2 roll back to v1 (DB 0) and w1 (DB 1)!
            ok_op(
                6,
                "n2",
                "c2",
                1,
                0,
                3_200_000,
                3_205_000,
                &["GET", "k:0"],
                bulk("v1"),
            ),
            ok_op(
                7,
                "n2",
                "c2",
                2,
                1,
                3_250_000,
                3_255_000,
                &["GET", "d1:0"],
                bulk("w1"),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            info_sample(
                1,
                "n1",
                8_500_000,
                "slave",
                Some(("11.0.0.2", 6379, "up")),
                REPLID_2,
                60,
            ),
            info_sample(2, "n2", 8_500_000, "master", None, REPLID_2, 60),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    let kinds: Vec<&str> = report
        .violations
        .iter()
        .filter(|v| v.invariant == "ReplicationReadMonotonicity")
        .filter_map(|v| v.evidence.get("kind").and_then(|k| k.as_str()))
        .collect();
    assert!(
        kinds.contains(&"cross_failover_stale_read_after_write"),
        "expected cross_failover_stale_read_after_write, got {kinds:?}"
    );
    assert!(
        kinds.contains(&"cross_failover_non_monotonic_read"),
        "expected cross_failover_non_monotonic_read, got {kinds:?}"
    );
    let ryw = report
        .violations
        .iter()
        .find(|v| {
            v.invariant == "ReplicationReadMonotonicity"
                && v.evidence.get("kind").and_then(|k| k.as_str())
                    == Some("cross_failover_stale_read_after_write")
        })
        .unwrap();
    assert_eq!(
        ryw.evidence
            .get("affected_key_count")
            .and_then(|n| n.as_u64()),
        Some(2),
        "expected both DB 0 and DB 1 stale failover reads counted"
    );
}

#[test]
fn replication_read_monotonicity_enforces_wait_and_waitaof_synced_replica_ryw() {
    for is_waitaof in [false, true] {
        // Negative: WAIT/WAITAOF returns 1 replica acked, yet replica read after WAIT returns stale v1!
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            true,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    1_500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
            ],
        );
        // Replica n2 only has v1 when WAIT completes at 1_605_000 (buggy early ack!) and serves v1 at 1_700_000.
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
            ],
        );
        let wait_op = if is_waitaof {
            ok_op(
                3,
                "n1",
                "c1",
                3,
                0,
                1_600_000,
                1_605_000,
                &["WAITAOF", "0", "1", "500"],
                RespValue::Array {
                    elements: vec![resp_int(0), resp_int(1)],
                },
            )
        } else {
            ok_op(
                3,
                "n1",
                "c1",
                3,
                0,
                1_600_000,
                1_605_000,
                &["WAIT", "1", "500"],
                resp_int(1),
            )
        };
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    990_000,
                    1_005_000,
                    &["SET", "k:0", "v1"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    1_490_000,
                    1_505_000,
                    &["SET", "k:0", "v2"],
                    status_ok(),
                ),
                wait_op,
                ok_op(
                    4,
                    "n2",
                    "cr2",
                    1,
                    0,
                    1_700_000,
                    1_705_000,
                    &["GET", "k:0"],
                    bulk("v1"),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 60),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    30,
                ),
            ],
        );

        let expected_kind = if is_waitaof {
            "waitaof_synced_stale_replica_read"
        } else {
            "wait_synced_stale_replica_read"
        };
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report.violations.iter().any(|v| {
                v.invariant == "ReplicationReadMonotonicity"
                    && v.evidence.get("kind").and_then(|k| k.as_str()) == Some(expected_kind)
            }),
            "expected {expected_kind}, got {:?}",
            report.violations
        );
    }
}

#[test]
fn replication_read_monotonicity_allows_divergent_truncation_but_catches_replica_rollback() {
    // 1. Positive: primary crashes (non-durable) and reboots on REPLID_2 with v1; replica
    //    legitimately truncates via divergent FULLRESYNC from (REPLID_1, 60) -> (REPLID_2, 30)
    //    and subsequently reads v1 after earlier reading v2 -> PASSES ReplicationReadMonotonicity!
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    1_200_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
                // Primary crashes and reboots on a fresh non-descendant lineage REPLID_2 with only v1.
                boot_rec("n1", 2, 1, 2_500_000, NodeRole::Primary, REPLID_2, 0),
                mutate_rec(
                    "n1",
                    2,
                    2,
                    2_600_000,
                    MutateCause::Client,
                    Some("c1_b2"),
                    Some(1),
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_2, 30)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    1_210_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
                // Legitimate divergent FULLRESYNC onto new primary lineage REPLID_2 at offset 30.
                repl_sync_rec("n2", 1, 5, 2_700_000, REPLID_2, 30, true),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    990_000,
                    1_005_000,
                    &["SET", "k:0", "v1"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    1_190_000,
                    1_205_000,
                    &["SET", "k:0", "v2"],
                    status_ok(),
                ),
                ok_op(
                    3,
                    "n2",
                    "cr2",
                    1,
                    0,
                    1_500_000,
                    1_505_000,
                    &["GET", "k:0"],
                    bulk("v2"),
                ),
                ok_op(
                    4,
                    "n1",
                    "c1_b2",
                    1,
                    0,
                    2_590_000,
                    2_605_000,
                    &["SET", "k:0", "v1"],
                    status_ok(),
                ),
                // Post-truncation replica read returns v1 -> legitimate!
                ok_op(
                    5,
                    "n2",
                    "cr2",
                    2,
                    0,
                    3_000_000,
                    3_005_000,
                    &["GET", "k:0"],
                    bulk("v1"),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_2, 30),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_2,
                    30,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            !report
                .violations
                .iter()
                .any(|v| v.invariant == "ReplicationReadMonotonicity"),
            "legitimate divergent FULLRESYNC truncation must not trigger ReplicationReadMonotonicity, got: {:?}",
            report.violations
        );
    }

    // 2. Negative: illegal same-replid intra-boot FULLRESYNC regression rolls replica n2 back
    //    from v2 (offset 60) to v1 (offset 30) -> MUST FAIL ReplicationReadMonotonicity!
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            true,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    1_200_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    1_210_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
                // Illegal same-replid rollback to offset 30 (v1)!
                repl_sync_rec("n2", 1, 5, 2_000_000, REPLID_1, 30, true),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    990_000,
                    1_005_000,
                    &["SET", "k:0", "v1"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    1_190_000,
                    1_205_000,
                    &["SET", "k:0", "v2"],
                    status_ok(),
                ),
                ok_op(
                    3,
                    "n2",
                    "cr2",
                    1,
                    0,
                    1_500_000,
                    1_505_000,
                    &["GET", "k:0"],
                    bulk("v2"),
                ),
                ok_op(
                    4,
                    "n2",
                    "cr2",
                    2,
                    0,
                    2_200_000,
                    2_205_000,
                    &["GET", "k:0"],
                    bulk("v1"),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 60),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    30,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report.violations.iter().any(|v| {
                v.invariant == "ReplicationReadMonotonicity"
                    && v.evidence.get("kind").and_then(|k| k.as_str())
                        == Some("replica_non_monotonic_read")
            }),
            "expected replica_non_monotonic_read, got {:?}",
            report.violations
        );
    }
}

#[test]
fn oom_and_noreplicas_preexec_rules_and_monitor_corroboration() {
    // Verify PreExecErrorRules default_v1 classification directly.
    let rules = PreExecErrorRules::default_v1();
    assert!(rules.is_preexec_rejection(b"SET", "OOM"));
    assert!(!rules.is_preexec_rejection(b"MULTI", "OOM"));
    assert!(rules.is_preexec_rejection(b"SET", "NOREPLICAS"));
    assert!(rules.is_preexec_rejection(b"MULTI", "NOREPLICAS"));
    assert!(rules.is_preexec_rejection(b"MULTI", "EXECABORT"));

    let sub_set = SubOpRecord {
        wire_seq: 1,
        cmd: ByteStr::from("SET"),
        args: vec![ByteStr::from("k:oom"), ByteStr::from("v")],
        slot: None,
        queue_reply: Some(RespValue::Status {
            val: ByteStr::from("QUEUED"),
        }),
    };

    // 1. Positive: single -OOM & -NOREPLICAS Failed ops (no EU, no MONITOR), Failed -EXECABORT
    //    MULTI with MONITOR EXEC, Unknown aborted EXEC under maxmemory/min-replicas-to-write,
    //    and unmatched Ok MULTI returning Error("OOM") under maxmemory > 0 -> all clean!
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[
                ("n1", "maxmemory", "4mb"),
                ("n1", "maxmemory-policy", "noeviction"),
                ("n1", "min-replicas-to-write", "1"),
                ("n1", "min-replicas-max-lag", "2"),
            ],
            vec![],
            false,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "k:ok", "v1"],
                    Some((REPLID_1, 30)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:ok", "v1"],
                    Some((REPLID_1, 30)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    990_000,
                    1_005_000,
                    &["SET", "k:ok", "v1"],
                    status_ok(),
                ),
                // Failed single -OOM rejection (zero EU, zero MONITOR).
                ClientHistoryRecord {
                    op_id: 2,
                    attempt: 1,
                    worker_id: 0,
                    pipe_id: None,
                    conn_id: "c1".to_owned(),
                    wire_seq: Some(2),
                    slot: None,
                    target_node: "n1".to_owned(),
                    db: 0,
                    cmd: ByteStr::from("SET"),
                    args: vec![ByteStr::from("k:oom"), ByteStr::from("v2")],
                    sub_ops: None,
                    invoke_us: 1_200_000,
                    complete_us: Some(1_205_000),
                    disconnect_us: None,
                    outcome: ClientOutcome::Failed,
                    reply: Some(resp_err("OOM", "OOM command not allowed")),
                    error: Some("preexec:OOM".to_owned()),
                },
                // Failed single -NOREPLICAS rejection (zero EU, zero MONITOR).
                ClientHistoryRecord {
                    op_id: 3,
                    attempt: 1,
                    worker_id: 0,
                    pipe_id: None,
                    conn_id: "c1".to_owned(),
                    wire_seq: Some(3),
                    slot: None,
                    target_node: "n1".to_owned(),
                    db: 0,
                    cmd: ByteStr::from("SET"),
                    args: vec![ByteStr::from("k:nr"), ByteStr::from("v3")],
                    sub_ops: None,
                    invoke_us: 1_300_000,
                    complete_us: Some(1_305_000),
                    disconnect_us: None,
                    outcome: ClientOutcome::Failed,
                    reply: Some(resp_err(
                        "NOREPLICAS",
                        "NOREPLICAS Not enough good replicas",
                    )),
                    error: Some("preexec:NOREPLICAS".to_owned()),
                },
                // Failed MULTI -EXECABORT (Valkey feeds EXEC to MONITOR).
                ClientHistoryRecord {
                    op_id: 4,
                    attempt: 1,
                    worker_id: 0,
                    pipe_id: None,
                    conn_id: "c1".to_owned(),
                    wire_seq: Some(4),
                    slot: None,
                    target_node: "n1".to_owned(),
                    db: 0,
                    cmd: ByteStr::from("MULTI"),
                    args: vec![],
                    sub_ops: Some(vec![sub_set.clone()]),
                    invoke_us: 1_400_000,
                    complete_us: Some(1_405_000),
                    disconnect_us: None,
                    outcome: ClientOutcome::Failed,
                    reply: Some(resp_err(
                        "EXECABORT",
                        "EXECABORT Transaction discarded because of: OOM",
                    )),
                    error: Some("preexec:EXECABORT".to_owned()),
                },
                // Unknown MULTI (client disconnected before reading -EXECABORT under OOM/NOREPLICAS).
                ClientHistoryRecord {
                    op_id: 5,
                    attempt: 1,
                    worker_id: 0,
                    pipe_id: None,
                    conn_id: "c2".to_owned(),
                    wire_seq: Some(1),
                    slot: None,
                    target_node: "n1".to_owned(),
                    db: 0,
                    cmd: ByteStr::from("MULTI"),
                    args: vec![],
                    sub_ops: Some(vec![sub_set.clone()]),
                    invoke_us: 1_500_000,
                    complete_us: None,
                    disconnect_us: Some(1_506_000),
                    outcome: ClientOutcome::Unknown,
                    reply: None,
                    error: Some("abrupt_disconnect".to_owned()),
                },
                // Unmatched Ok MULTI returning direct Error("OOM") under maxmemory > 0.
                ClientHistoryRecord {
                    op_id: 6,
                    attempt: 1,
                    worker_id: 0,
                    pipe_id: None,
                    conn_id: "c3".to_owned(),
                    wire_seq: Some(1),
                    slot: None,
                    target_node: "n1".to_owned(),
                    db: 0,
                    cmd: ByteStr::from("MULTI"),
                    args: vec![],
                    sub_ops: Some(vec![sub_set]),
                    invoke_us: 1_600_000,
                    complete_us: Some(1_605_000),
                    disconnect_us: None,
                    outcome: ClientOutcome::Ok,
                    reply: Some(resp_err("OOM", "OOM command not allowed")),
                    error: None,
                },
                ok_op(
                    7,
                    "n1",
                    "c1",
                    5,
                    0,
                    7_500_000,
                    7_505_000,
                    &["GET", "k:ok"],
                    bulk("v1"),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                SideEffectRecord {
                    seq: 1,
                    recv_us: 1_404_000,
                    observer_id: "mon0".to_owned(),
                    node_id: "n1".to_owned(),
                    conn_id: "obs1".to_owned(),
                    kind: SideEffectKind::Monitor {
                        server_ts_raw: "946684801.404000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:40001".to_owned(),
                        argv: vec![ByteStr::from("EXEC")],
                    },
                },
                SideEffectRecord {
                    seq: 2,
                    recv_us: 1_504_000,
                    observer_id: "mon0".to_owned(),
                    node_id: "n1".to_owned(),
                    conn_id: "obs1".to_owned(),
                    kind: SideEffectKind::Monitor {
                        server_ts_raw: "946684801.504000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:40002".to_owned(),
                        argv: vec![ByteStr::from("EXEC")],
                    },
                },
                SideEffectRecord {
                    seq: 3,
                    recv_us: 1_604_000,
                    observer_id: "mon0".to_owned(),
                    node_id: "n1".to_owned(),
                    conn_id: "obs1".to_owned(),
                    kind: SideEffectKind::Monitor {
                        server_ts_raw: "946684801.604000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:40003".to_owned(),
                        argv: vec![ByteStr::from("EXEC")],
                    },
                },
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 30),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    30,
                ),
            ],
        );

        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report.ok,
            "-OOM and -NOREPLICAS pre-exec rejections and aborted EXEC MONITOR frames must pass cleanly, got: {:?}",
            report.violations
        );
    }

    // 2. Negative: MONITOR observes a Failed `-NOREPLICAS` single command -> MUST FAIL NoLostVisibility!
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[("n1", "min-replicas-to-write", "1")],
            vec![],
            true,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[boot_rec(
                "n1",
                1,
                1,
                100_000,
                NodeRole::Primary,
                REPLID_1,
                0,
            )],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[boot_rec(
                "n2",
                1,
                1,
                100_000,
                NodeRole::Replica,
                ZERO_REPLID,
                0,
            )],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[ClientHistoryRecord {
                op_id: 1,
                attempt: 1,
                worker_id: 0,
                pipe_id: None,
                conn_id: "c1".to_owned(),
                wire_seq: Some(1),
                slot: None,
                target_node: "n1".to_owned(),
                db: 0,
                cmd: ByteStr::from("SET"),
                args: vec![ByteStr::from("k:nr"), ByteStr::from("bad")],
                sub_ops: None,
                invoke_us: 1_300_000,
                complete_us: Some(1_305_000),
                disconnect_us: None,
                outcome: ClientOutcome::Failed,
                reply: Some(resp_err(
                    "NOREPLICAS",
                    "NOREPLICAS Not enough good replicas",
                )),
                error: Some("preexec:NOREPLICAS".to_owned()),
            }],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[SideEffectRecord {
                seq: 1,
                recv_us: 1_304_000,
                observer_id: "mon0".to_owned(),
                node_id: "n1".to_owned(),
                conn_id: "obs1".to_owned(),
                kind: SideEffectKind::Monitor {
                    server_ts_raw: "946684801.304000".to_owned(),
                    db: 0,
                    client_addr: "11.0.0.10:40001".to_owned(),
                    argv: vec![
                        ByteStr::from("SET"),
                        ByteStr::from("k:nr"),
                        ByteStr::from("bad"),
                    ],
                },
            }],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.invariant == "NoLostVisibility" && v.op_id == Some(1)),
            "MONITOR frame for Failed -NOREPLICAS op must fail NoLostVisibility, got: {:?}",
            report.violations
        );
    }

    // 3. Verify ValkeyAdmin `CONFIG SET min-replicas-to-write 1` also enables Unknown EXEC abort
    //    corroboration even when not in static valkey_config.
    {
        let dir = TempDir::new().unwrap();
        let admin_atom = FaultAtom {
            id: 1,
            rng_seed: 1,
            trigger: dst_schema::AtomTrigger::Time { at_ms: 2_600 },
            window: dst_schema::AtomWindow {
                after_ms: 2_500,
                until_ms: 3_000,
                delay_ms: 0,
            },
            action: FaultAction::ValkeyAdmin {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![vec![
                    "CONFIG".to_owned(),
                    "SET".to_owned(),
                    "min-replicas-to-write".to_owned(),
                    "1".to_owned(),
                ]],
                undo_after_ms: None,
                quiesce_undo: Some(vec![vec![
                    "CONFIG".to_owned(),
                    "SET".to_owned(),
                    "min-replicas-to-write".to_owned(),
                    "0".to_owned(),
                ]]),
            },
        };
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![admin_atom],
            true,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[boot_rec(
                "n1",
                1,
                1,
                100_000,
                NodeRole::Primary,
                REPLID_1,
                0,
            )],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[boot_rec(
                "n2",
                1,
                1,
                100_000,
                NodeRole::Replica,
                ZERO_REPLID,
                0,
            )],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[ClientHistoryRecord {
                op_id: 1,
                attempt: 1,
                worker_id: 0,
                pipe_id: None,
                conn_id: "c2".to_owned(),
                wire_seq: Some(1),
                slot: None,
                target_node: "n1".to_owned(),
                db: 0,
                cmd: ByteStr::from("MULTI"),
                args: vec![],
                sub_ops: Some(vec![SubOpRecord {
                    wire_seq: 1,
                    cmd: ByteStr::from("SET"),
                    args: vec![ByteStr::from("k:nr"), ByteStr::from("v")],
                    slot: None,
                    queue_reply: None,
                }]),
                invoke_us: 2_700_000,
                complete_us: None,
                disconnect_us: Some(2_705_000),
                outcome: ClientOutcome::Unknown,
                reply: None,
                error: Some("abrupt_disconnect".to_owned()),
            }],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[SideEffectRecord {
                seq: 1,
                recv_us: 2_704_000,
                observer_id: "mon0".to_owned(),
                node_id: "n1".to_owned(),
                conn_id: "obs1".to_owned(),
                kind: SideEffectKind::Monitor {
                    server_ts_raw: "946684802.704000".to_owned(),
                    db: 0,
                    client_addr: "11.0.0.10:40009".to_owned(),
                    argv: vec![ByteStr::from("EXEC")],
                },
            }],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            !report
                .violations
                .iter()
                .any(|v| v.invariant == "NoLostVisibility"),
            "dynamic min-replicas-to-write Unknown EXEC abort must pass NoLostVisibility, got: {:?}",
            report.violations
        );
    }
}

#[test]
fn negative_control_bundles_validate_against_schema() {
    let negctl_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../suites/negative_controls");
    let mut checked = 0usize;
    for entry in fs::read_dir(&negctl_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read_to_string(&path).unwrap();
        let val: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let wl: WorkloadSpec = serde_json::from_value(val["workload"].clone())
            .unwrap_or_else(|e| panic!("invalid workload in {}: {e}", path.display()));
        let sc: FaultSchedule = serde_json::from_value(val["schedule"].clone())
            .unwrap_or_else(|e| panic!("invalid schedule in {}: {e}", path.display()));
        dst_schema::validate_pair(&wl, &sc).unwrap_or_else(|e| {
            panic!("schema pair validation failed for {}: {e}", path.display())
        });
        checked += 1;
    }
    assert!(
        checked >= 8,
        "expected at least 8 negative control bundles including negctl_replica_db_divergence, got {checked}"
    );
}

#[test]
fn full_sync_state_resolution_prefers_highest_offset_primary_over_lagging_lower_id_replica() {
    let dir = TempDir::new().unwrap();
    build_repl_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None, None),
            ("n2", InitialRole::Replica, Some("n1"), None),
            ("n3", InitialRole::Replica, Some("n1"), None),
        ],
        &[],
        vec![],
        false,
    );

    // n2 promotes to Primary (REPLID_2), writes k:0=v1 (off=30) then k:0=v2 (off=60).
    // Lagging lower-ID replica n1 only applied k:0=v1 (off=30) before FULLRESYNCing to off=60.
    // n3 FULLRESYNCs to (REPLID_2, 60): durability.rs must resolve n2's state at off=60 (v2),
    // NOT lagging n1's state at off=30 (v1)!
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            role_change_rec(
                "n1",
                1,
                2,
                1_000_000,
                NodeRole::Replica,
                REPLID_1,
                0,
                ZERO_REPLID,
                -1,
                Some("11.0.0.2"),
                Some(6379),
            ),
            repl_sync_rec("n1", 1, 3, 1_050_000, REPLID_2, 0, true),
            mutate_rec(
                "n1",
                1,
                4,
                1_210_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SET", "k:0", "v1"],
                Some((REPLID_2, 30)),
            ),
            repl_sync_rec("n1", 1, 5, 2_000_000, REPLID_2, 60, true),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            role_change_rec(
                "n2",
                1,
                3,
                1_005_000,
                NodeRole::Primary,
                REPLID_2,
                0,
                REPLID_1,
                1,
                None,
                None,
            ),
            mutate_rec(
                "n2",
                1,
                4,
                1_200_000,
                MutateCause::Client,
                Some("c2"),
                Some(1),
                0,
                &["SET", "k:0", "v1"],
                Some((REPLID_2, 30)),
            ),
            mutate_rec(
                "n2",
                1,
                5,
                1_300_000,
                MutateCause::Client,
                Some("c2"),
                Some(2),
                0,
                &["SET", "k:0", "v2"],
                Some((REPLID_2, 60)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n3", 1, 2, 200_000, REPLID_1, 0, true),
            repl_sync_rec("n3", 1, 3, 2_100_000, REPLID_2, 60, true),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_op(
                1,
                "n2",
                "c2",
                1,
                0,
                1_190_000,
                1_205_000,
                &["SET", "k:0", "v1"],
                status_ok(),
            ),
            ok_op(
                2,
                "n2",
                "c2",
                2,
                0,
                1_290_000,
                1_305_000,
                &["SET", "k:0", "v2"],
                status_ok(),
            ),
            ok_op(
                3,
                "n3",
                "cr3",
                1,
                0,
                2_200_000,
                2_205_000,
                &["GET", "k:0"],
                bulk("v2"),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            info_sample(
                1,
                "n1",
                8_500_000,
                "slave",
                Some(("11.0.0.2", 6379, "up")),
                REPLID_2,
                60,
            ),
            info_sample(2, "n2", 8_500_000, "master", None, REPLID_2, 60),
            info_sample(
                3,
                "n3",
                8_500_000,
                "slave",
                Some(("11.0.0.2", 6379, "up")),
                REPLID_2,
                60,
            ),
        ],
    );
    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.ok,
        "n3 FULLRESYNC must resolve promoted primary n2 state at offset 60, got: {:?}",
        report.violations
    );
}

#[test]
fn valkey_admin_adm_conn_id_excuses_declared_mutation_but_rejects_undeclared() {
    let admin_atom = FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: dst_schema::AtomTrigger::Time { at_ms: 3_200 },
        window: dst_schema::AtomWindow {
            after_ms: 2_500,
            until_ms: 4_500,
            delay_ms: 0,
        },
        action: FaultAction::ValkeyAdmin {
            target: FaultNodeRef::Node {
                node_id: "n2".to_owned(),
            },
            settle_sensitive: false,
            bind_to_current_run_id: false,
            pipeline: vec![
                vec!["SELECT".to_owned(), "1".to_owned()],
                vec![
                    "SET".to_owned(),
                    "div:db1".to_owned(),
                    "replica_only".to_owned(),
                ],
            ],
            undo_after_ms: None,
            quiesce_undo: None,
        },
    };

    let dir = TempDir::new().unwrap();
    build_repl_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None, None),
            ("n2", InitialRole::Replica, Some("n1"), None),
        ],
        &[("n2", "replica-read-only", "no")],
        vec![admin_atom],
        false,
    );
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[boot_rec(
            "n1",
            1,
            1,
            100_000,
            NodeRole::Primary,
            REPLID_1,
            0,
        )],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            mutate_rec(
                "n2",
                1,
                3,
                3_205_000,
                MutateCause::Client,
                Some("adm1"),
                Some(3),
                1,
                &["SET", "div:db1", "replica_only"],
                None,
            ),
        ],
    );
    write_jsonl::<ClientHistoryRecord>(&dir.path().join("client_history.jsonl"), &[]);
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 0),
            info_sample(
                2,
                "n2",
                8_500_000,
                "slave",
                Some(("11.0.0.1", 6379, "up")),
                REPLID_1,
                0,
            ),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    let invs: Vec<&str> = report.violations.iter().map(|v| v.invariant).collect();
    assert_eq!(
        invs,
        vec!["ReplicationReplicaConvergence"],
        "declared adm1 ValkeyAdmin SET must fire ONLY ReplicationReplicaConvergence, got: {:?}",
        report.violations
    );

    // Undeclared mutation on adm1 must still fail Linearizable.
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            mutate_rec(
                "n2",
                1,
                3,
                3_205_000,
                MutateCause::Client,
                Some("adm1"),
                Some(3),
                1,
                &["SET", "undeclared:key", "evil"],
                None,
            ),
        ],
    );
    let report2 = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report2
            .violations
            .iter()
            .any(|v| v.invariant == "Linearizable"),
        "undeclared adm1 mutation must still fail Linearizable, got: {:?}",
        report2.violations
    );
}

#[test]
fn replication_read_monotonicity_allows_wait_synced_read_straddling_divergent_fullresync() {
    let dir = TempDir::new().unwrap();
    build_repl_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None, None),
            ("n2", InitialRole::Replica, Some("n1"), None),
        ],
        &[],
        vec![],
        false,
    );

    // n1 writes k:0=v1 (un-fsynced) and acks WAIT 1 -> 1 after n2 applies v1.
    // Then n1 crashes and reboots empty on REPLID_2.
    // A pipelined replica read `GET k:0` on n2 is invoked at 3_000_000 and completes at 3_200_000,
    // straddling n2's legitimate divergent FULLRESYNC (REPLID_2, 0) at 3_100_000 -> replies Nil!
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["SET", "k:0", "v1"],
                Some((REPLID_1, 30)),
            ),
            boot_rec("n1", 2, 1, 2_500_000, NodeRole::Primary, REPLID_2, 0),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            mutate_rec(
                "n2",
                1,
                3,
                1_010_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SET", "k:0", "v1"],
                Some((REPLID_1, 30)),
            ),
            // Divergent FULLRESYNC lands strictly inside (r.invoke_us=3_000_000, r.complete_us=3_200_000].
            repl_sync_rec("n2", 1, 4, 3_100_000, REPLID_2, 0, true),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_op(
                1,
                "n1",
                "c1",
                1,
                0,
                990_000,
                1_005_000,
                &["SET", "k:0", "v1"],
                status_ok(),
            ),
            ok_op(
                2,
                "n1",
                "c1",
                2,
                0,
                1_100_000,
                1_110_000,
                &["WAIT", "1", "500"],
                resp_int(1),
            ),
            ok_op(
                3,
                "n2",
                "cr2",
                1,
                0,
                3_000_000,
                3_200_000,
                &["GET", "k:0"],
                RespValue::Nil,
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            info_sample(1, "n1", 8_500_000, "master", None, REPLID_2, 0),
            info_sample(
                2,
                "n2",
                8_500_000,
                "slave",
                Some(("11.0.0.1", 6379, "up")),
                REPLID_2,
                0,
            ),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.ok,
        "replica read straddling legitimate divergent FULLRESYNC after WAIT must pass cleanly, got: {:?}",
        report.violations
    );
}

#[test]
fn replication_replica_convergence_hash_field_expiry_passes_and_catches_ttl_divergence() {
    let far_exp = (SHADOW_EPOCH_MS + 120_000).to_string();
    let altered_exp = (SHADOW_EPOCH_MS + 125_000).to_string();
    let near_exp = (SHADOW_EPOCH_MS + 5_000).to_string(); // within TTL_EXPIRY_MARGIN_MS of stop_time_ms=9000

    // Case 1: Primary and replica converge on persistent + far-future TTL fields; a short-TTL
    // field within `TTL_EXPIRY_MARGIN_MS` missing on replica is tolerated.
    let dir_ok = TempDir::new().unwrap();
    build_repl_skeleton(
        dir_ok.path(),
        &[
            ("n1", InitialRole::Primary, None, None),
            ("n2", InitialRole::Replica, Some("n1"), None),
        ],
        &[],
        vec![],
        false,
    );
    write_jsonl(
        &dir_ok.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &[
                    "HSETEX", "h:conv", "PXAT", &far_exp, "FIELDS", "1", "f_far", "v1",
                ],
                Some((REPLID_1, 40)),
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_100_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                0,
                &["HSET", "h:conv", "f_perm", "v2"],
                Some((REPLID_1, 80)),
            ),
            mutate_rec(
                "n1",
                1,
                4,
                1_200_000,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                0,
                &[
                    "HSETEX", "h:conv", "PXAT", &near_exp, "FIELDS", "1", "f_near", "v3",
                ],
                Some((REPLID_1, 120)),
            ),
        ],
    );
    write_jsonl(
        &dir_ok.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            mutate_rec(
                "n2",
                1,
                3,
                1_050_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &[
                    "HSETEX", "h:conv", "PXAT", &far_exp, "FIELDS", "1", "f_far", "v1",
                ],
                Some((REPLID_1, 40)),
            ),
            mutate_rec(
                "n2",
                1,
                4,
                1_150_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["HSET", "h:conv", "f_perm", "v2"],
                Some((REPLID_1, 80)),
            ),
        ],
    );
    write_jsonl(
        &dir_ok.path().join("client_history.jsonl"),
        &[
            ok_op(
                1,
                "n1",
                "c1",
                1,
                0,
                990_000,
                1_010_000,
                &[
                    "HSETEX", "h:conv", "PXAT", &far_exp, "FIELDS", "1", "f_far", "v1",
                ],
                resp_int(1),
            ),
            ok_op(
                2,
                "n1",
                "c1",
                2,
                0,
                1_090_000,
                1_110_000,
                &["HSET", "h:conv", "f_perm", "v2"],
                resp_int(1),
            ),
            ok_op(
                3,
                "n1",
                "c1",
                3,
                0,
                1_190_000,
                1_210_000,
                &[
                    "HSETEX", "h:conv", "PXAT", &near_exp, "FIELDS", "1", "f_near", "v3",
                ],
                resp_int(1),
            ),
        ],
    );
    write_jsonl(
        &dir_ok.path().join("node_samples.jsonl"),
        &[
            info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 120),
            info_sample(
                2,
                "n2",
                8_500_000,
                "slave",
                Some(("11.0.0.1", 6379, "up")),
                REPLID_1,
                80,
            ),
        ],
    );
    let report_ok = check_run_dir(dir_ok.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report_ok.ok,
        "converged hash field TTLs (ignoring short-TTL margin field) must pass, got: {:?}",
        report_ok.violations
    );

    // Case 2: Replica drops `f_far` field TTL (stored as plain HSET) OR alters `f_far` expiry ->
    // MUST fail `ReplicationReplicaConvergence`!
    for &(label, repl_argv) in &[
        ("dropped_field_ttl", &["HSET", "h:conv", "f_far", "v1"][..]),
        (
            "altered_field_ttl",
            &[
                "HSETEX",
                "h:conv",
                "PXAT",
                &altered_exp,
                "FIELDS",
                "1",
                "f_far",
                "v1",
            ][..],
        ),
    ] {
        let dir_bad = TempDir::new().unwrap();
        build_repl_skeleton(
            dir_bad.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        write_jsonl(
            &dir_bad.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &[
                        "HSETEX", "h:conv", "PXAT", &far_exp, "FIELDS", "1", "f_far", "v1",
                    ],
                    Some((REPLID_1, 40)),
                ),
            ],
        );
        write_jsonl(
            &dir_bad.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_050_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    repl_argv,
                    Some((REPLID_1, 40)),
                ),
            ],
        );
        write_jsonl(
            &dir_bad.path().join("client_history.jsonl"),
            &[ok_op(
                1,
                "n1",
                "c1",
                1,
                0,
                990_000,
                1_010_000,
                &[
                    "HSETEX", "h:conv", "PXAT", &far_exp, "FIELDS", "1", "f_far", "v1",
                ],
                resp_int(1),
            )],
        );
        write_jsonl(
            &dir_bad.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 40),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    40,
                ),
            ],
        );
        let report_bad =
            check_run_dir(dir_bad.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report_bad
                .violations
                .iter()
                .any(|v| v.invariant == "ReplicationReplicaConvergence"),
            "{label}: replica hash field TTL divergence must fail ReplicationReplicaConvergence, got: {:?}",
            report_bad.violations
        );
    }
}

#[test]
fn replica_lineage_empty_hash_active_expiry_trailing_del_and_negative_controls() {
    let exp_ms = (SHADOW_EPOCH_MS + 1_500).to_string();

    // Positive 1: Primary emits `[internal HDEL h:0 f0, internal DEL h:0]` AND
    // `[internal HDEL h:1 f1, internal UNLINK h:1]` (and a multi-op EU with trailing `SET`);
    // replica emits only `[repl HDEL ...]` (since `hdelCommand` already deletes the empty hash).
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["HSETEX", "h:0", "PXAT", &exp_ms, "FIELDS", "1", "f0", "v0"],
                    Some((REPLID_1, 40)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    1_100_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    1,
                    &["HSETEX", "h:1", "PXAT", &exp_ms, "FIELDS", "1", "f1", "v1"],
                    Some((REPLID_1, 80)),
                ),
                // Active expiry EU with trailing DEL on DB 0:
                mutate_rec_tx(
                    "n1",
                    1,
                    4,
                    2_000_000,
                    0,
                    MutateCause::Internal,
                    None,
                    None,
                    0,
                    &["HDEL", "h:0", "f0"],
                    Some((REPLID_1, 120)),
                ),
                mutate_rec_tx(
                    "n1",
                    1,
                    5,
                    2_000_000,
                    1,
                    MutateCause::Internal,
                    None,
                    None,
                    0,
                    &["DEL", "h:0"],
                    Some((REPLID_1, 120)),
                ),
                // Active expiry EU with trailing UNLINK on DB 1:
                mutate_rec_tx(
                    "n1",
                    1,
                    6,
                    2_100_000,
                    0,
                    MutateCause::Internal,
                    None,
                    None,
                    1,
                    &["HDEL", "h:1", "f1"],
                    Some((REPLID_1, 160)),
                ),
                mutate_rec_tx(
                    "n1",
                    1,
                    7,
                    2_100_000,
                    1,
                    MutateCause::Internal,
                    None,
                    None,
                    1,
                    &["UNLINK", "h:1"],
                    Some((REPLID_1, 160)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_020_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["HSETEX", "h:0", "PXAT", &exp_ms, "FIELDS", "1", "f0", "v0"],
                    Some((REPLID_1, 40)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    1_120_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["HSETEX", "h:1", "PXAT", &exp_ms, "FIELDS", "1", "f1", "v1"],
                    Some((REPLID_1, 80)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    5,
                    2_020_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["HDEL", "h:0", "f0"],
                    Some((REPLID_1, 120)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    6,
                    2_120_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["HDEL", "h:1", "f1"],
                    Some((REPLID_1, 160)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    990_000,
                    1_010_000,
                    &["HSETEX", "h:0", "PXAT", &exp_ms, "FIELDS", "1", "f0", "v0"],
                    resp_int(1),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    1,
                    1_090_000,
                    1_110_000,
                    &["HSETEX", "h:1", "PXAT", &exp_ms, "FIELDS", "1", "f1", "v1"],
                    resp_int(1),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 160),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    160,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report.ok,
            "replica `[repl HDEL]` matching primary `[internal HDEL, internal DEL|UNLINK]` must pass, got: {:?}",
            report.violations
        );
    }

    // Negative controls: mismatched trailing DEL key, mismatched HDEL field, or non-internal
    // client trailing DEL must STILL fail `ReplicaLineage`.
    for &(label, prim_cause, prim_del_key, repl_field) in &[
        ("mismatched_del_key", MutateCause::Internal, "h:other", "f0"),
        (
            "mismatched_hdel_field",
            MutateCause::Internal,
            "h:0",
            "f_bad",
        ),
        ("client_trailing_del", MutateCause::Client, "h:0", "f0"),
    ] {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        let (conn, ws) = if prim_cause == MutateCause::Client {
            (Some("c1"), Some(2))
        } else {
            (None, None)
        };
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["HSETEX", "h:0", "PXAT", &exp_ms, "FIELDS", "1", "f0", "v0"],
                    Some((REPLID_1, 40)),
                ),
                mutate_rec_tx(
                    "n1",
                    1,
                    3,
                    2_000_000,
                    0,
                    prim_cause,
                    conn,
                    ws,
                    0,
                    &["HDEL", "h:0", "f0"],
                    Some((REPLID_1, 80)),
                ),
                mutate_rec_tx(
                    "n1",
                    1,
                    4,
                    2_000_000,
                    1,
                    prim_cause,
                    conn,
                    ws,
                    0,
                    &["DEL", prim_del_key],
                    Some((REPLID_1, 80)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_020_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["HSETEX", "h:0", "PXAT", &exp_ms, "FIELDS", "1", "f0", "v0"],
                    Some((REPLID_1, 40)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    2_020_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["HDEL", "h:0", repl_field],
                    Some((REPLID_1, 80)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[ok_op(
                1,
                "n1",
                "c1",
                1,
                0,
                990_000,
                1_010_000,
                &["HSETEX", "h:0", "PXAT", &exp_ms, "FIELDS", "1", "f0", "v0"],
                resp_int(1),
            )],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 80),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    80,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.invariant == "ReplicaLineage"),
            "{label}: must fail ReplicaLineage, got: {:?}",
            report.violations
        );
    }
}

#[test]
fn replication_read_monotonicity_allows_post_wait_internal_hdel_and_rejects_stale_hash_read() {
    let short_exp = (SHADOW_EPOCH_MS + 2_500).to_string();

    // Positive: Primary sets `h:2 = {f1(exp=2500), f4(exp=2500), f6(perm)}`, client executes
    // `WAIT 1 1000 -> 1`, primary later emits partial `cause=internal HDEL h:2 f1 f4` (leaving
    // `{f6: v6}`), replica applies `cause=repl HDEL h:2 f1 f4`, and a post-WAIT replica read
    // (`HPEXPIRETIME` & `HGETALL`) observes `{f6: v6}` -> MUST PASS `ReplicationReadMonotonicity`.
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    1,
                    &[
                        "HSETEX", "h:2", "PXAT", &short_exp, "FIELDS", "2", "f1", "v1", "f4", "v4",
                    ],
                    Some((REPLID_1, 60)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    1_200_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    1,
                    &["HSET", "h:2", "f6", "v6"],
                    Some((REPLID_1, 90)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    4,
                    2_600_000,
                    MutateCause::Internal,
                    None,
                    None,
                    1,
                    &["HDEL", "h:2", "f1", "f4"],
                    Some((REPLID_1, 120)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_020_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &[
                        "HSETEX", "h:2", "PXAT", &short_exp, "FIELDS", "2", "f1", "v1", "f4", "v4",
                    ],
                    Some((REPLID_1, 60)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    1_220_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["HSET", "h:2", "f6", "v6"],
                    Some((REPLID_1, 90)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    5,
                    2_620_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["HDEL", "h:2", "f1", "f4"],
                    Some((REPLID_1, 120)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    1,
                    990_000,
                    1_010_000,
                    &[
                        "HSETEX", "h:2", "PXAT", &short_exp, "FIELDS", "2", "f1", "v1", "f4", "v4",
                    ],
                    resp_int(1),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    1,
                    1_190_000,
                    1_210_000,
                    &["HSET", "h:2", "f6", "v6"],
                    resp_int(1),
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    1,
                    1_220_000,
                    1_260_000,
                    &["WAIT", "1", "1000"],
                    resp_int(1),
                ),
                ok_op(
                    4,
                    "n2",
                    "c2",
                    1,
                    1,
                    2_700_000,
                    2_720_000,
                    &["HPEXPIRETIME", "h:2", "FIELDS", "2", "f6", "f1"],
                    resp_array(vec![resp_int(-1), resp_int(-2)]),
                ),
                ok_op(
                    5,
                    "n2",
                    "c2",
                    2,
                    1,
                    2_740_000,
                    2_760_000,
                    &["HGETALL", "h:2"],
                    resp_array(vec![bulk("f6"), bulk("v6")]),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 120),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    120,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report.ok,
            "post-WAIT replica read observing partial internal HDEL state must pass, got: {:?}",
            report.violations
        );
    }

    // Negative control: Replica misses `op 2` (`HSET h:2 f6 v6`) despite `WAIT 1 1000 -> 1` and
    // returns `[-2, -2]` (missing `f6`, i.e. stale pre-`op 2` state) -> MUST FAIL
    // `ReplicationReadMonotonicity` (`wait_synced_stale_replica_read`).
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    1,
                    &[
                        "HSETEX", "h:2", "PXAT", &short_exp, "FIELDS", "2", "f1", "v1", "f4", "v4",
                    ],
                    Some((REPLID_1, 60)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    1_200_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    1,
                    &["HSET", "h:2", "f6", "v6"],
                    Some((REPLID_1, 90)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    4,
                    2_600_000,
                    MutateCause::Internal,
                    None,
                    None,
                    1,
                    &["HDEL", "h:2", "f1", "f4"],
                    Some((REPLID_1, 120)),
                ),
            ],
        );
        // Replica applied op 1 and a stale earlier read sees only op 1 (before op 2 arrived at 3s).
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_020_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &[
                        "HSETEX", "h:2", "PXAT", &short_exp, "FIELDS", "2", "f1", "v1", "f4", "v4",
                    ],
                    Some((REPLID_1, 60)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    3_500_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["HSET", "h:2", "f6", "v6"],
                    Some((REPLID_1, 90)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    5,
                    3_600_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["HDEL", "h:2", "f1", "f4"],
                    Some((REPLID_1, 120)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    1,
                    990_000,
                    1_010_000,
                    &[
                        "HSETEX", "h:2", "PXAT", &short_exp, "FIELDS", "2", "f1", "v1", "f4", "v4",
                    ],
                    resp_int(1),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    1,
                    1_190_000,
                    1_210_000,
                    &["HSET", "h:2", "f6", "v6"],
                    resp_int(1),
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    1,
                    1_220_000,
                    1_260_000,
                    &["WAIT", "1", "1000"],
                    resp_int(1),
                ),
                // Stale replica read at 2.7s before op 2 arrived at 3.5s: sees f6 missing (-2)!
                ok_op(
                    4,
                    "n2",
                    "c2",
                    1,
                    1,
                    2_700_000,
                    2_720_000,
                    &["HPEXPIRETIME", "h:2", "FIELDS", "2", "f6", "f1"],
                    resp_array(vec![resp_int(-2), resp_int(-2)]),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 120),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    120,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        let v = report
            .violations
            .iter()
            .find(|v| v.invariant == "ReplicationReadMonotonicity")
            .expect("stale pre-write replica hash read after WAIT must fail ReplicationReadMonotonicity");
        assert_eq!(
            v.evidence.get("kind").and_then(|x| x.as_str()),
            Some("wait_synced_stale_replica_read")
        );
    }
}

#[test]
fn replication_replica_convergence_catches_missing_stale_and_extra_function_libraries() {
    const DSTLIB: &str = "#!lua name=dstlib\nserver.register_function{function_name='dst_ro_get2', callback=function(KEYS, ARGV) return {server.call('GET', KEYS[1]), server.call('GET', KEYS[2])} end, flags={'no-writes'}}";
    const DSTTMP_V1: &str = "#!lua name=dsttmp\nserver.register_function{function_name='dst_tmp_read', callback=function(KEYS, ARGV) return {'v1', server.call('GET', KEYS[1])} end, flags={'no-writes'}}";
    const DSTTMP_V2: &str = "#!lua name=dsttmp\nserver.register_function{function_name='dst_tmp_read', callback=function(KEYS, ARGV) return {'v2', server.call('GET', KEYS[1])} end, flags={'no-writes'}}";

    // Positive: Primary loads `dstlib` + `dsttmp` v2 and sets `s:0=val0`; replica replicates all
    // three, `WAIT 1 1000 -> 1`, and replica executes `FCALL_RO dst_tmp_read` -> ["v2", "val0"]
    // and `FCALL_RO dst_ro_get2` -> ["val0", Nil] -> MUST PASS!
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["FUNCTION", "LOAD", DSTLIB],
                    Some((REPLID_1, 100)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    1_100_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["FUNCTION", "LOAD", "REPLACE", DSTTMP_V2],
                    Some((REPLID_1, 200)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    4,
                    1_200_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    0,
                    &["SET", "s:0", "val0"],
                    Some((REPLID_1, 240)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_020_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["FUNCTION", "LOAD", DSTLIB],
                    Some((REPLID_1, 100)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    1_120_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["FUNCTION", "LOAD", "REPLACE", DSTTMP_V2],
                    Some((REPLID_1, 200)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    5,
                    1_220_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "s:0", "val0"],
                    Some((REPLID_1, 240)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    990_000,
                    1_010_000,
                    &["FUNCTION", "LOAD", DSTLIB],
                    bulk("dstlib"),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    1_090_000,
                    1_110_000,
                    &["FUNCTION", "LOAD", "REPLACE", DSTTMP_V2],
                    bulk("dsttmp"),
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    0,
                    1_190_000,
                    1_210_000,
                    &["SET", "s:0", "val0"],
                    status_ok(),
                ),
                ok_op(
                    4,
                    "n1",
                    "c1",
                    4,
                    0,
                    1_220_000,
                    1_250_000,
                    &["WAIT", "1", "1000"],
                    resp_int(1),
                ),
                ok_op(
                    5,
                    "n2",
                    "c2",
                    1,
                    0,
                    1_300_000,
                    1_320_000,
                    &["FCALL_RO", "dst_tmp_read", "1", "s:0"],
                    resp_array(vec![bulk("v2"), bulk("val0")]),
                ),
                ok_op(
                    6,
                    "n2",
                    "c2",
                    2,
                    0,
                    1_340_000,
                    1_360_000,
                    &["FCALL_RO", "dst_ro_get2", "2", "s:0", "s:missing"],
                    resp_array(vec![bulk("val0"), RespValue::Nil]),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 240),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    240,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report.ok,
            "converged function libraries + WAIT-synced FCALL_RO on replica must pass, got: {:?}",
            report.violations
        );
    }

    // Negative controls: identical DB keys, but replica diverges on Valkey Functions
    // (missing `dstlib`, stale `dsttmp` v1 vs v2, or extra undeleted `dsttmp`).
    for &(label, mode) in &[
        ("missing_function_lib", 0u8),
        ("stale_function_code", 1u8),
        ("extra_undeleted_function_lib", 2u8),
    ] {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        let mut p_recs = vec![
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["FUNCTION", "LOAD", "REPLACE", DSTTMP_V1],
                Some((REPLID_1, 100)),
            ),
        ];
        let mut r_recs = vec![
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
        ];
        let mut ops = vec![ok_op(
            1,
            "n1",
            "c1",
            1,
            0,
            990_000,
            1_010_000,
            &["FUNCTION", "LOAD", "REPLACE", DSTTMP_V1],
            bulk("dsttmp"),
        )];
        let final_off = match mode {
            0 => {
                // Replica misses `dsttmp` entirely (0 replicated ops).
                100
            }
            1 => {
                // Primary replaces with v2, replica stays on v1.
                p_recs.push(mutate_rec(
                    "n1",
                    1,
                    3,
                    1_200_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["FUNCTION", "LOAD", "REPLACE", DSTTMP_V2],
                    Some((REPLID_1, 200)),
                ));
                r_recs.push(mutate_rec(
                    "n2",
                    1,
                    3,
                    1_020_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["FUNCTION", "LOAD", "REPLACE", DSTTMP_V1],
                    Some((REPLID_1, 100)),
                ));
                ops.push(ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    1_190_000,
                    1_210_000,
                    &["FUNCTION", "LOAD", "REPLACE", DSTTMP_V2],
                    bulk("dsttmp"),
                ));
                200
            }
            _ => {
                // Primary deletes `dsttmp`, replica still has `dsttmp` v1.
                p_recs.push(mutate_rec(
                    "n1",
                    1,
                    3,
                    1_200_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["FUNCTION", "DELETE", "dsttmp"],
                    Some((REPLID_1, 140)),
                ));
                r_recs.push(mutate_rec(
                    "n2",
                    1,
                    3,
                    1_020_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["FUNCTION", "LOAD", "REPLACE", DSTTMP_V1],
                    Some((REPLID_1, 100)),
                ));
                ops.push(ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    1_190_000,
                    1_210_000,
                    &["FUNCTION", "DELETE", "dsttmp"],
                    status_ok(),
                ));
                140
            }
        };
        write_jsonl(&dir.path().join("traces/n1/node_trace.jsonl"), &p_recs);
        write_jsonl(&dir.path().join("traces/n2/node_trace.jsonl"), &r_recs);
        write_jsonl(&dir.path().join("client_history.jsonl"), &ops);
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, final_off),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    100,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        let v = report
            .violations
            .iter()
            .find(|v| v.invariant == "ReplicationReplicaConvergence")
            .unwrap_or_else(|| {
                panic!(
                    "{label}: function divergence must fail ReplicationReplicaConvergence, got: {:?}",
                    report.violations
                )
            });
        let expected_field = match mode {
            0 => "function_missing_count",
            1 => "function_mismatch_count",
            _ => "function_extra_count",
        };
        assert_eq!(
            v.evidence.get(expected_field).and_then(|x| x.as_u64()),
            Some(1),
            "{label}: expected {expected_field} == 1 in evidence {:?}",
            v.evidence
        );
    }
}

#[test]
fn replication_read_monotonicity_ignores_pre_wait_and_mid_wait_crashed_replica_boots() {
    // 1. Positive (exact M5 seed_1022 pattern): 3-node replication (`n1` primary, `n2` + `n3`
    //    replicas). `n2` applies write `v2` in `boot_id=1`, crashes & reboots into `boot_id=2`
    //    WITHOUT un-fsynced `v2` (still holding `v1`), BEFORE `WAIT 1 250 -> 1` runs (satisfied
    //    by `n3`). A subsequent read on `n2` returning `v1` is legitimate and MUST pass!
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
                ("n3", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            true,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    4_500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
            ],
        );
        // `n2` applies `v1` and `v2` in boot 1, crashes before `WAIT 1`, reboots into boot 2
        // empty (not yet resynced with `n1`), then resyncs later at 7_162_000us.
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    4_502_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
                boot_rec("n2", 2, 1, 5_172_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 2, 2, 7_162_000, REPLID_1, 60, true),
            ],
        );
        // `n3` is alive and holds `v2` in boot 1, legitimately satisfying `WAIT 1 250 -> 1`.
        write_jsonl(
            &dir.path().join("traces/n3/node_trace.jsonl"),
            &[
                boot_rec("n3", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n3", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n3",
                    1,
                    3,
                    1_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n3",
                    1,
                    4,
                    4_505_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    990_000,
                    1_005_000,
                    &["SET", "k:0", "v1"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    4_495_000,
                    4_505_000,
                    &["SET", "k:0", "v2"],
                    status_ok(),
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    0,
                    5_427_000,
                    5_438_000,
                    &["WAIT", "1", "250"],
                    resp_int(1),
                ),
                ok_op(
                    4,
                    "n2",
                    "c2",
                    1,
                    0,
                    5_820_000,
                    5_825_000,
                    &["GET", "k:0"],
                    RespValue::Nil,
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 60),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    60,
                ),
                info_sample(
                    3,
                    "n3",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    60,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        let mono_viols: Vec<_> = report
            .violations
            .iter()
            .filter(|v| v.invariant == "ReplicationReadMonotonicity")
            .collect();
        assert!(
            mono_viols.is_empty(),
            "pre-WAIT crashed replica boot must not bind partial WAIT satisfied by n3: {mono_viols:?}"
        );
    }

    // 2. Positive (mid-WAIT crash/reboot): `WAIT 2 250 -> 2` covers all replicas during
    //    `[5_000_000, 5_500_000]`, and `n2` acks in-memory then crashes & reboots at `5_200_000`
    //    (inside `(wait_invoke_us, wait_comp_us]`) without un-fsynced `v2`. Reading `v1` on `n2`
    //    before resync MUST pass!
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
                ("n3", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            true,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    4_500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    4_502_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
                // Mid-WAIT reboot inside (wait_invoke_us=5_000_000, wait_comp_us=5_500_000].
                boot_rec("n2", 2, 1, 5_200_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 2, 2, 7_000_000, REPLID_1, 60, true),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n3/node_trace.jsonl"),
            &[
                boot_rec("n3", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n3", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n3",
                    1,
                    3,
                    1_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n3",
                    1,
                    4,
                    4_505_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    990_000,
                    1_005_000,
                    &["SET", "k:0", "v1"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    4_495_000,
                    4_505_000,
                    &["SET", "k:0", "v2"],
                    status_ok(),
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    0,
                    5_000_000,
                    5_500_000,
                    &["WAIT", "2", "250"],
                    resp_int(2),
                ),
                ok_op(
                    4,
                    "n2",
                    "c2",
                    1,
                    0,
                    5_820_000,
                    5_825_000,
                    &["GET", "k:0"],
                    RespValue::Nil,
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 60),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    60,
                ),
                info_sample(
                    3,
                    "n3",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    60,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        let mono_viols: Vec<_> = report
            .violations
            .iter()
            .filter(|v| v.invariant == "ReplicationReadMonotonicity")
            .collect();
        assert!(
            mono_viols.is_empty(),
            "mid-WAIT crashed replica boot must exempt non-durable WAIT: {mono_viols:?}"
        );
    }

    // 3. Negative control: when `n2` did NOT crash (same active `boot_id=1` holds `v2` at
    //    `wait_comp_us`) and `WAIT 1 250 -> 1` completes, a stale read of `v1` on `n2` MUST
    //    still fail `ReplicationReadMonotonicity`!
    {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
                ("n3", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            true,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    4_500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    1_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    4_502_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v2"],
                    Some((REPLID_1, 60)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n3/node_trace.jsonl"),
            &[
                boot_rec("n3", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n3", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n3",
                    1,
                    3,
                    1_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "k:0", "v1"],
                    Some((REPLID_1, 30)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    990_000,
                    1_005_000,
                    &["SET", "k:0", "v1"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    4_495_000,
                    4_505_000,
                    &["SET", "k:0", "v2"],
                    status_ok(),
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    0,
                    5_427_000,
                    5_438_000,
                    &["WAIT", "1", "250"],
                    resp_int(1),
                ),
                ok_op(
                    4,
                    "n2",
                    "c2",
                    1,
                    0,
                    5_820_000,
                    5_825_000,
                    &["GET", "k:0"],
                    bulk("v1"),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 60),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    60,
                ),
                info_sample(
                    3,
                    "n3",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    30,
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.invariant == "ReplicationReadMonotonicity"),
            "active-boot WAIT-synced replica returning stale read must still fail: {:?}",
            report.violations
        );
    }
}

#[test]
fn replication_read_monotonicity_allows_subsequent_expiring_write_silent_rdb_expiry_and_rejects_unexpired_nil(
) {
    // Regression for `build_allowed_values_for_ref`:
    // 1. Primary `n1` executes `SET s:7 v0` (no TTL), synced to `n2` via `WAIT 1`.
    // 2. Subsequent write `u2`: `SET s:7 v1 PXAT <4.8s>` gives `s:7` a TTL expiring before the read.
    // 3. `n1` crashes and reboots (`boot 2`) from an RDB that captured `u2`, silently expiring `s:7`
    //    inside `rdbLoad()` (no `cause=internal DEL s:7`), and `n2` FULLRESYNCs from `n1` `boot 2`.
    // 4. At `t=6.4s`, `n2` reads `GET s:7 -> nil`: MUST PASS when `u2` had `PXAT <= wall_limit`,
    //    and MUST FAIL (`wait_synced_stale_replica_read`) when `u2` had NO TTL!
    let pxat_4_8s = (SHADOW_EPOCH_MS + 4_800).to_string();

    let run_case = |subsequent_write_has_ttl: bool| {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );

        let u2_argv: Vec<&str> = if subsequent_write_has_ttl {
            vec!["SET", "s:7", "v1", "PXAT", &pxat_4_8s]
        } else {
            vec!["SET", "s:7", "v1"]
        };

        // `n1`: boot 1 writes `s:7 = v0` (off 30) and `u2` (off 70), then reboots cleanly as boot 2
        // at 5.3s from RDB where `s:7` was silently expired on load (boot 2 starts empty at off 70).
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    2_890_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "s:7", "v0"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    3_345_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    0,
                    &u2_argv,
                    Some((REPLID_1, 70)),
                ),
                boot_rec("n1", 2, 1, 5_312_000, NodeRole::Primary, REPLID_1, 70),
            ],
        );
        // `n2`: replicates `v0` (for WAIT at 3.09s) and `u2`, then FULLRESYNCs from `n1` boot 2
        // at 6.438s (advancing onto empty post-rdbLoad state at offset 70).
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, REPLID_1, 0),
                mutate_rec(
                    "n2",
                    1,
                    2,
                    2_950_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "s:7", "v0"],
                    Some((REPLID_1, 30)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    3_400_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &u2_argv,
                    Some((REPLID_1, 70)),
                ),
                repl_sync_rec("n2", 1, 4, 6_438_000, REPLID_1, 70, true),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    2_885_000,
                    2_895_000,
                    &["SET", "s:7", "v0"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    3_080_000,
                    3_090_000,
                    &["WAIT", "1", "250"],
                    resp_int(1),
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    0,
                    3_340_000,
                    3_350_000,
                    &u2_argv,
                    status_ok(),
                ),
                ok_op(
                    4,
                    "n2",
                    "c2",
                    1,
                    0,
                    6_445_000,
                    6_451_000,
                    &["GET", "s:7"],
                    RespValue::Nil,
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("node_samples.jsonl"),
            &[
                info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 70),
                info_sample(
                    2,
                    "n2",
                    8_500_000,
                    "slave",
                    Some(("11.0.0.1", 6379, "up")),
                    REPLID_1,
                    70,
                ),
            ],
        );
        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    let with_ttl = run_case(true);
    let with_ttl_mono: Vec<_> = with_ttl
        .violations
        .iter()
        .filter(|v| v.invariant == "ReplicationReadMonotonicity")
        .collect();
    assert!(
        with_ttl_mono.is_empty(),
        "subsequent expiring write silently expired on RDB load must allow nil read, got: {with_ttl_mono:?}"
    );

    let without_ttl = run_case(false);
    assert!(
        without_ttl.violations.iter().any(|v| {
            v.invariant == "ReplicationReadMonotonicity"
                && v.evidence.get("kind").and_then(|k| k.as_str())
                    == Some("wait_synced_stale_replica_read")
        }),
        "without subsequent TTL write, nil read on WAIT-synced replica must still fail: {:?}",
        without_ttl.violations
    );
}

#[test]
fn replication_read_monotonicity_allows_promoted_primary_non_durable_crash_rollback() {
    // Regression for wave3c replication_blocking_and_pause seed_450065:
    // After FAILOVER promotes RDB-only `n2` to primary, crashing `n2` legitimately rolls back
    // non-locally-durable keys written on `n1` before failover; without an `n2` crash, the same
    // stale read on `n2` MUST still fail `cross_failover_stale_read_after_write` and
    // `cross_failover_non_monotonic_read`.
    let run_case = |crash_n2: bool| {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    2_600_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "s:2", "v1"],
                    Some((REPLID_1, 100)),
                ),
                role_change_rec(
                    "n1",
                    1,
                    3,
                    3_220_000,
                    NodeRole::Replica,
                    REPLID_1,
                    100,
                    ZERO_REPLID,
                    -1,
                    Some("11.0.0.2"),
                    Some(6379),
                ),
            ],
        );
        let mut n2_recs = vec![
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 236_000, REPLID_1, 0, true),
            mutate_rec(
                "n2",
                1,
                3,
                2_610_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SET", "s:2", "v1"],
                Some((REPLID_1, 100)),
            ),
            role_change_rec(
                "n2",
                1,
                4,
                3_236_000,
                NodeRole::Primary,
                REPLID_2,
                100,
                REPLID_1,
                101,
                None,
                None,
            ),
        ];
        if crash_n2 {
            // `n2` crashes (RDB-only) and reboots empty at 5_574_000, losing non-durable `s:2`.
            n2_recs.push(boot_rec(
                "n2",
                2,
                1,
                5_574_000,
                NodeRole::Primary,
                "3333333333333333333333333333333333333333",
                0,
            ));
        }
        write_jsonl(&dir.path().join("traces/n2/node_trace.jsonl"), &n2_recs);
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    2_590_000,
                    2_610_000,
                    &["SET", "s:2", "v1"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    2_770_000,
                    2_780_000,
                    &["GET", "s:2"],
                    bulk("v1"),
                ),
                ok_op(
                    3,
                    "n2",
                    "c2",
                    1,
                    0,
                    6_776_000,
                    6_780_000,
                    &["GET", "s:2"],
                    RespValue::Nil,
                ),
            ],
        );
        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    let crashed = run_case(true);
    let crashed_mono: Vec<_> = crashed
        .violations
        .iter()
        .filter(|v| v.invariant == "ReplicationReadMonotonicity")
        .collect();
    assert!(
        crashed_mono.is_empty(),
        "promoted RDB-only primary crash rollback must not fail ReplicationReadMonotonicity: {crashed_mono:?}"
    );

    let uncrashed = run_case(false);
    let kinds: Vec<&str> = uncrashed
        .violations
        .iter()
        .filter(|v| v.invariant == "ReplicationReadMonotonicity")
        .filter_map(|v| v.evidence.get("kind").and_then(|k| k.as_str()))
        .collect();
    assert!(
        kinds.contains(&"cross_failover_stale_read_after_write")
            && kinds.contains(&"cross_failover_non_monotonic_read"),
        "without promoted-primary crash, stale read must still fail both checks: {kinds:?}"
    );
}

#[test]
fn replica_lineage_allows_quiet_primary_backlog_init_replid_change_full_sync() {
    // Regression for wave3c replication_blocking_and_pause seed_450099:
    // Primary `n1` boots at offset 0 (`REPLID_1`), runs 2 internal expirations advancing offset
    // to 2, then accepts its first replica `PSYNC` (calling `createReplicationBacklog()` ->
    // `changeReplicationId()` to fresh `REPLID_FRESH`), finishes forkless socket RDB at offset 2,
    // and crashes 6ms later before any mutation/INFO sample logs `REPLID_FRESH`.
    const REPLID_FRESH: &str = "4444444444444444444444444444444444444444";

    let run_case = |include_forkless: bool, add_post_sync_mutate: bool| {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            false,
        );
        let mut n1_recs = vec![
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                200_000,
                MutateCause::Internal,
                None,
                None,
                0,
                &["DEL", "s:1"],
                Some((REPLID_1, 1)),
            ),
            mutate_rec(
                "n1",
                1,
                3,
                300_000,
                MutateCause::Internal,
                None,
                None,
                0,
                &["DEL", "s:2"],
                Some((REPLID_1, 2)),
            ),
        ];
        if include_forkless {
            n1_recs.push(NodeTraceRecord {
                node_id: "n1".to_owned(),
                boot_id: 1,
                seq: 4,
                t_us: 7_140_000,
                wall_ms: SHADOW_EPOCH_MS + 7_140,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
                    target: ForklessTarget::Socket,
                    cut_seq: 3,
                    temp_file: None,
                    final_file: None,
                    repl_offset: 2,
                    ok: true,
                }),
            });
        }
        if add_post_sync_mutate {
            n1_recs.push(mutate_rec(
                "n1",
                1,
                5,
                7_150_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["SET", "k:post", "v"],
                Some((REPLID_2, 40)),
            ));
        }
        write_jsonl(&dir.path().join("traces/n1/node_trace.jsonl"), &n1_recs);
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 8_013_000, REPLID_FRESH, 2, true),
            ],
        );
        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    // Positive: primary completed forkless socket RDB at offset 2 and had no post-sync mutations.
    let quiet = run_case(true, false);
    let quiet_lin: Vec<_> = quiet
        .violations
        .iter()
        .filter(|v| v.invariant == "ReplicaLineage")
        .collect();
    assert!(
        quiet_lin.is_empty(),
        "quiet primary backlog-init replid change during FULLRESYNC must pass: {quiet_lin:?}"
    );

    // Negative control 1: no matching primary sync transfer -> unknown primary replid MUST fail!
    let forged_no_sync = run_case(false, false);
    assert!(
        forged_no_sync.violations.iter().any(
            |v| v.invariant == "ReplicaLineage" && v.message.contains("unknown primary replid")
        ),
        "FULLRESYNC from unknown replid without matching primary sync must fail: {:?}",
        forged_no_sync.violations
    );

    // Negative control 2: primary continued mutating under a different replid (`REPLID_2`) after
    // the sync -> unknown `REPLID_FRESH` MUST fail!
    let forged_with_post_mut = run_case(true, true);
    assert!(
        forged_with_post_mut.violations.iter().any(
            |v| v.invariant == "ReplicaLineage" && v.message.contains("unknown primary replid")
        ),
        "unknown replid when primary mutated afterwards under another replid must fail: {:?}",
        forged_with_post_mut.violations
    );
}

#[test]
fn dual_channel_early_post_swap_read_classifies_into_post_sync_epoch() {
    // Regression for Stage A replication_side_effects_completeness seed=6:
    // Under dual-channel replication with `repl-diskless-load swapdb`, `n2` finishes loading/swapping
    // the new primary lineage (`REPLID_2`) and serves `op_id=2` (`v_new`) BEFORE `DST_TRACE_REPL_SYNC`
    // fires on the main PSYNC channel (~6ms later). `ReplicationReadMonotonicity` must classify
    // `op_id=2` into the post-sync sub-epoch instead of flagging it as regressing behind pre-sync
    // `op_id=1` (`v_old`).
    let dir = TempDir::new().unwrap();
    build_repl_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None, None),
            ("n2", InitialRole::Replica, Some("n1"), None),
        ],
        &[],
        vec![],
        true,
    );
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                500_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["SET", "s:0", "v_old"],
                Some((REPLID_1, 40)),
            ),
            // n1 crashes and reboots with divergent REPLID_2, writing `v_new`.
            boot_rec("n1", 2, 1, 2_000_000, NodeRole::Primary, REPLID_2, 0),
            mutate_rec(
                "n1",
                2,
                2,
                2_200_000,
                MutateCause::Client,
                Some("c2"),
                Some(1),
                0,
                &["SET", "s:0", "v_new"],
                Some((REPLID_2, 40)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            mutate_rec(
                "n2",
                1,
                3,
                550_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SET", "s:0", "v_old"],
                Some((REPLID_1, 40)),
            ),
            // Divergent full sync lands in trace at 2_500_000us, 10ms after RDB swap served op_id=2.
            repl_sync_rec("n2", 1, 4, 2_500_000, REPLID_2, 40, true),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            // Pre-sync read on n2 observes v_old.
            ok_op(
                1,
                "n2",
                "c_r",
                1,
                0,
                1_000_000,
                1_010_000,
                &["GET", "s:0"],
                RespValue::Bulk {
                    val: ByteStr::from("v_old"),
                },
            ),
            // Early post-swap dual-channel read completes at 2_490_000us (< 2_500_000us) observing v_new.
            ok_op(
                2,
                "n2",
                "c_r",
                2,
                0,
                2_480_000,
                2_490_000,
                &["GET", "s:0"],
                RespValue::Bulk {
                    val: ByteStr::from("v_new"),
                },
            ),
            // Post-sync read confirms v_new.
            ok_op(
                3,
                "n2",
                "c_r",
                3,
                0,
                2_600_000,
                2_610_000,
                &["GET", "s:0"],
                RespValue::Bulk {
                    val: ByteStr::from("v_new"),
                },
            ),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    let mono_viols: Vec<_> = report
        .violations
        .iter()
        .filter(|v| v.invariant == "ReplicationReadMonotonicity")
        .collect();
    assert!(
        mono_viols.is_empty(),
        "dual-channel early post-swap read must classify into post-sync sub-epoch without false positive: {mono_viols:?}"
    );
}

#[test]
fn monitor_replicated_pfcount_cache_warm_corroborated_by_peer_passes_and_phantom_fails() {
    // Regression for Stage B replication_dynamic_tx_lua seed=106:
    // Primary `n2` propagates `PFCOUNT hll:0` (`cause=internal`) when recomputing a stale HLL
    // cached cardinality. Replica `n1` already has a warm cache so `pfcountCommand()` feeds
    // `MONITOR` from the peer link (`11.0.0.2:6379`) without emitting a `cause=repl` EU.
    let run_case = |peer_has_pfcount: bool| {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Replica, Some("n2"), None),
                ("n2", InitialRole::Primary, None, None),
            ],
            &[],
            vec![],
            true,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n1", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    310_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["PFADD", "hll:0", "a"],
                    Some((REPLID_1, 40)),
                ),
            ],
        );
        let mut n2_recs = vec![
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n2",
                1,
                2,
                300_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                1,
                &["PFADD", "hll:0", "a"],
                Some((REPLID_1, 40)),
            ),
        ];
        if peer_has_pfcount {
            n2_recs.push(mutate_rec(
                "n2",
                1,
                3,
                500_000,
                MutateCause::Internal,
                None,
                None,
                1,
                &["PFCOUNT", "hll:0"],
                Some((REPLID_1, 70)),
            ));
        }
        write_jsonl(&dir.path().join("traces/n2/node_trace.jsonl"), &n2_recs);
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[ok_op(
                1,
                "n2",
                "c1",
                1,
                1,
                290_000,
                310_000,
                &["PFADD", "hll:0", "a"],
                RespValue::Int { val: 1 },
            )],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[SideEffectRecord {
                seq: 1,
                recv_us: 520_000,
                observer_id: "obs_monitor".to_owned(),
                node_id: "n1".to_owned(),
                conn_id: "obs1".to_owned(),
                kind: SideEffectKind::Monitor {
                    server_ts_raw: "946684800.515000".to_owned(),
                    db: 1,
                    client_addr: "11.0.0.2:6379".to_owned(),
                    argv: vec![ByteStr::from("PFCOUNT"), ByteStr::from("hll:0")],
                },
            }],
        );
        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    let ok_rep = run_case(true);
    let ok_nlv: Vec<_> = ok_rep
        .violations
        .iter()
        .filter(|v| v.invariant == "NoLostVisibility")
        .collect();
    assert!(
        ok_nlv.is_empty(),
        "peer-corroborated replicated PFCOUNT on MONITOR must pass: {ok_nlv:?}"
    );

    let phantom_rep = run_case(false);
    assert!(
        phantom_rep
            .violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility" && v.message.contains("PFCOUNT")),
        "uncorroborated phantom PFCOUNT on MONITOR must still fail: {:?}",
        phantom_rep.violations
    );
}

#[test]
fn acked_durable_preload_reanchors_cur_db_across_full_sync_swapdb() {
    // Regression for Stage B replication_side_effects_completeness seed=106:
    // `n1` preloads `p:0` in DB 0, runs `SWAPDB 0 1` (p:0 -> DB 1), demotes to replica of `n2`,
    // crashes while `n2` runs another `SWAPDB 0 1` (p:0 -> DB 0), then `n1` reboots and completes
    // a `FULLRESYNC` from `n2` followed by one more `SWAPDB 0 1` (p:0 -> DB 1).
    // `AckedDurable` must re-anchor `cur_db` from the covered `FULLRESYNC` state instead of
    // counting only local `SWAPDB` EUs on `n1` (which sees 2 local swaps instead of 3 total).
    let dir = TempDir::new().unwrap();
    build_repl_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None, None),
            ("n2", InitialRole::Replica, Some("n1"), None),
        ],
        &[],
        vec![],
        true,
    );
    // Enable preload specification matching `p:0`.
    let wl_path = dir.path().join("workload.json");
    let mut wl: WorkloadSpec =
        serde_json::from_str(&fs::read_to_string(&wl_path).unwrap()).unwrap();
    wl.preload = PreloadSpec {
        enabled: true,
        target_node: "n1".to_owned(),
        db: 0,
        key_prefix: "p:".to_owned(),
        key_count: 1,
        hash_tag_mode: PreloadHashTagMode::None,
        value_bytes: 12,
        stop_on_oom: false,
        trigger_bgrewriteaof_min_bytes: None,
    };
    fs::write(&wl_path, serde_json::to_vec_pretty(&wl).unwrap()).unwrap();

    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                500_000,
                MutateCause::Client,
                Some("c_pre"),
                Some(1),
                0,
                &["SET", "p:0", "pre:0:abcdef"],
                Some((REPLID_1, 40)),
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["SWAPDB", "0", "1"],
                Some((REPLID_1, 70)),
            ),
            // n1 crashes and reboots as replica of n2, full-syncing AFTER n2's SWAPDB #2.
            boot_rec("n1", 2, 1, 3_000_000, NodeRole::Replica, REPLID_1, 70),
            repl_sync_rec("n1", 2, 2, 3_200_000, REPLID_2, 100, true),
            // Post-sync SWAPDB #3 moves p:0 from DB 0 -> DB 1.
            mutate_rec(
                "n1",
                2,
                3,
                3_500_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SWAPDB", "0", "1"],
                Some((REPLID_2, 130)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            mutate_rec(
                "n2",
                1,
                3,
                510_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SET", "p:0", "pre:0:abcdef"],
                Some((REPLID_1, 40)),
            ),
            mutate_rec(
                "n2",
                1,
                4,
                1_010_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SWAPDB", "0", "1"],
                Some((REPLID_1, 70)),
            ),
            role_change_rec(
                "n2",
                1,
                5,
                2_000_000,
                NodeRole::Primary,
                REPLID_2,
                70,
                REPLID_1,
                71,
                None,
                None,
            ),
            // SWAPDB #2 while n1 is crashed moves p:0 from DB 1 -> DB 0.
            mutate_rec(
                "n2",
                1,
                6,
                2_500_000,
                MutateCause::Client,
                Some("c2"),
                Some(1),
                0,
                &["SWAPDB", "0", "1"],
                Some((REPLID_2, 100)),
            ),
            // SWAPDB #3 moves p:0 from DB 0 -> DB 1.
            mutate_rec(
                "n2",
                1,
                7,
                3_490_000,
                MutateCause::Client,
                Some("c2"),
                Some(2),
                0,
                &["SWAPDB", "0", "1"],
                Some((REPLID_2, 130)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_op(
                1,
                "n1",
                "c_pre",
                1,
                0,
                490_000,
                510_000,
                &["SET", "p:0", "pre:0:abcdef"],
                RespValue::Status {
                    val: ByteStr::from("OK"),
                },
            ),
            ok_op(
                2,
                "n1",
                "c1",
                1,
                0,
                990_000,
                1_010_000,
                &["SWAPDB", "0", "1"],
                RespValue::Status {
                    val: ByteStr::from("OK"),
                },
            ),
            ok_op(
                3,
                "n2",
                "c2",
                1,
                0,
                2_490_000,
                2_510_000,
                &["SWAPDB", "0", "1"],
                RespValue::Status {
                    val: ByteStr::from("OK"),
                },
            ),
            ok_op(
                4,
                "n2",
                "c2",
                2,
                0,
                3_480_000,
                3_500_000,
                &["SWAPDB", "0", "1"],
                RespValue::Status {
                    val: ByteStr::from("OK"),
                },
            ),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    let ack_viols: Vec<_> = report
        .violations
        .iter()
        .filter(|v| v.invariant == "AckedDurable")
        .collect();
    assert!(
        ack_viols.is_empty(),
        "AckedDurable must re-anchor preload cur_db across FULLRESYNC + SWAPDB: {ack_viols:?}"
    );
}

#[test]
fn dual_channel_aba_early_post_swap_read_passes_and_pre_lineage_rollback_fails() {
    // Regression for Series 5 Batch 1 `replication_async` seed=10015:
    // Under dual-channel replication (`repl-diskless-load swapdb`), primary `n1` crashes and
    // loses a trailing `SET s:0 v_b`, reverting `s:0` to `nil` (an ABA state that previously
    // existed after `UNLINK s:0` in `n2`'s pre-sync timeline). When `n2` serves `op_id=2`
    // (`MGET s:2 s:0 -> ["v_keep", nil]`) after `swapMainDbWithTempDb` and before
    // `DST_TRACE_REPL_SYNC` lands on the main PSYNC channel, `min_match_idx` points to the
    // pre-sync ABA state while `lin_idx` advances to the post-sync state.
    // - Positive: `op_id=2` completes after `n1`'s divergent lineage origin -> classified into
    //   post-sync sub-epoch (`0` violations).
    // - Negative: `op_id=2` completes BEFORE `n1` even produced the divergent lineage -> real
    //   pre-sync rollback must still fail `ReplicationReadMonotonicity`.
    let run_case = |read_after_primary_origin: bool| {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            true,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    300_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "s:2", "v_keep"],
                    Some((REPLID_1, 40)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    400_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["SET", "s:0", "v_a"],
                    Some((REPLID_1, 80)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    4,
                    500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    0,
                    &["UNLINK", "s:0"],
                    Some((REPLID_1, 110)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    5,
                    600_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(4),
                    0,
                    &["SET", "s:0", "v_b"],
                    Some((REPLID_1, 150)),
                ),
                // n1 crashes and reboots with divergent REPLID_2 where s:2=v_keep and s:0=nil.
                boot_rec("n1", 2, 1, 2_000_000, NodeRole::Primary, REPLID_2, 0),
                mutate_rec(
                    "n1",
                    2,
                    2,
                    2_200_000,
                    MutateCause::Client,
                    Some("c2"),
                    Some(1),
                    0,
                    &["SET", "s:2", "v_keep"],
                    Some((REPLID_2, 40)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    350_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "s:2", "v_keep"],
                    Some((REPLID_1, 40)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    450_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "s:0", "v_a"],
                    Some((REPLID_1, 80)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    5,
                    550_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["UNLINK", "s:0"],
                    Some((REPLID_1, 110)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    6,
                    650_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["SET", "s:0", "v_b"],
                    Some((REPLID_1, 150)),
                ),
                // Divergent dual-channel full sync lands in trace at 2_500_000us.
                repl_sync_rec("n2", 1, 7, 2_500_000, REPLID_2, 40, true),
            ],
        );
        let (r2_inv, r2_comp) = if read_after_primary_origin {
            (2_480_000, 2_490_000)
        } else {
            (1_500_000, 1_510_000)
        };
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n2",
                    "c_r",
                    1,
                    0,
                    1_000_000,
                    1_010_000,
                    &["GET", "s:0"],
                    RespValue::Bulk {
                        val: ByteStr::from("v_b"),
                    },
                ),
                ok_op(
                    2,
                    "n2",
                    "c_r",
                    2,
                    0,
                    r2_inv,
                    r2_comp,
                    &["MGET", "s:2", "s:0"],
                    RespValue::Array {
                        elements: vec![
                            RespValue::Bulk {
                                val: ByteStr::from("v_keep"),
                            },
                            RespValue::Nil,
                        ],
                    },
                ),
            ],
        );

        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        report
            .violations
            .into_iter()
            .filter(|v| v.invariant == "ReplicationReadMonotonicity")
            .collect::<Vec<_>>()
    };

    let pos_viols = run_case(true);
    assert!(
        pos_viols.is_empty(),
        "post-swap ABA dual-channel read after primary lineage origin must classify into post-sync sub-epoch: {pos_viols:?}"
    );

    let neg_viols = run_case(false);
    assert!(
        neg_viols
            .iter()
            .any(|v| v.evidence["kind"] == "replica_non_monotonic_read"),
        "pre-lineage ABA rollback strictly before divergent primary existed must still trip ReplicationReadMonotonicity: {neg_viols:?}"
    );
}

#[test]
fn dual_channel_wait_synced_post_swap_aba_read_passes_and_negatives_fail() {
    // Regression for Series 5 Batch 6 `replication_acl_durability` seed=10015:
    // Under dual-channel replication (`dual-channel-replication-enabled yes` +
    // `repl-diskless-load swapdb`), primary `n1` writes `v0 -> DEL (nil) -> v2`, acks `WAIT 1`,
    // then crashes losing `v2` and reboots on divergent `REPLID_2` with `s:6 = nil` (ABA, without
    // any new write to `s:6` in boot 2). Replica `n2` swaps its active DB to `n1`'s RDB before
    // `DST_TRACE_REPL_SYNC` lands on the main PSYNC channel and serves `GET s:6 -> nil` in that
    // post-swap window (`r.complete_us < rs.t_us`).
    // - Positive: dual-channel enabled, read completes after `n1`'s divergent lineage origin and
    //   matches `tl.states[s_idx]` (`nil`) -> `0` `ReplicationReadMonotonicity` violations.
    // - Negative 1 (pre-lineage): dual-channel enabled, read completes BEFORE `n1` boot 2 origin
    //   -> must fail `wait_synced_stale_replica_read`.
    // - Negative 2 (single-channel): `dual-channel-replication-enabled` off, same post-lineage
    //   timing before `DST_TRACE_REPL_SYNC` -> must fail `wait_synced_stale_replica_read`.
    // - Negative 3 (non-s_idx stale value): dual-channel enabled, post-lineage read before
    //   `DST_TRACE_REPL_SYNC` returns `v0` (not in `tl.states[s_idx]`, only re-written later
    //   after `rs.t_us`) -> must fail `wait_synced_stale_replica_read`.
    let run_case = |dual_channel: bool, read_inv: u64, read_comp: u64, read_reply: RespValue| {
        let dir = TempDir::new().unwrap();
        let extra_conf: Vec<(&str, &str, &str)> = if dual_channel {
            vec![("*", "dual-channel-replication-enabled", "yes")]
        } else {
            vec![]
        };
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &extra_conf,
            vec![],
            true,
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    200_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    1,
                    &["SET", "s:6", "v0"],
                    Some((REPLID_1, 40)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    300_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    1,
                    &["DEL", "s:6"],
                    Some((REPLID_1, 80)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    4,
                    400_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    1,
                    &["SET", "s:6", "v2"],
                    Some((REPLID_1, 120)),
                ),
                // n1 crashes losing v2, reboots empty on divergent REPLID_2 (s:6 = nil).
                boot_rec("n1", 2, 1, 2_000_000, NodeRole::Primary, REPLID_2, 0),
                // Post-sync write later re-introduces v0 at 3_000_000us (after rs.t_us=2_500_000).
                mutate_rec(
                    "n1",
                    2,
                    2,
                    3_000_000,
                    MutateCause::Client,
                    Some("c2"),
                    Some(1),
                    1,
                    &["SET", "s:6", "v0"],
                    Some((REPLID_2, 40)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 150_000, REPLID_1, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    3,
                    210_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["SET", "s:6", "v0"],
                    Some((REPLID_1, 40)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    4,
                    310_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["DEL", "s:6"],
                    Some((REPLID_1, 80)),
                ),
                mutate_rec(
                    "n2",
                    1,
                    5,
                    410_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["SET", "s:6", "v2"],
                    Some((REPLID_1, 120)),
                ),
                // Divergent FULLRESYNC lands on main PSYNC channel at 2_500_000us with s:6 = nil.
                repl_sync_rec("n2", 1, 6, 2_500_000, REPLID_2, 0, true),
                mutate_rec(
                    "n2",
                    1,
                    7,
                    3_010_000,
                    MutateCause::Repl,
                    None,
                    None,
                    1,
                    &["SET", "s:6", "v0"],
                    Some((REPLID_2, 40)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    1,
                    195_000,
                    205_000,
                    &["SET", "s:6", "v0"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    1,
                    295_000,
                    305_000,
                    &["DEL", "s:6"],
                    resp_int(1),
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    1,
                    395_000,
                    405_000,
                    &["SET", "s:6", "v2"],
                    status_ok(),
                ),
                ok_op(
                    4,
                    "n1",
                    "c1",
                    4,
                    1,
                    420_000,
                    430_000,
                    &["WAIT", "1", "250"],
                    resp_int(1),
                ),
                ok_op(
                    5,
                    "n2",
                    "c_r",
                    1,
                    1,
                    read_inv,
                    read_comp,
                    &["GET", "s:6"],
                    read_reply,
                ),
            ],
        );

        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        report
            .violations
            .into_iter()
            .filter(|v| v.invariant == "ReplicationReadMonotonicity")
            .collect::<Vec<_>>()
    };

    // Positive: dual-channel post-swap ABA read matching `s_idx` after `min_swap_t_us` passes.
    let pos_viols = run_case(true, 2_480_000, 2_490_000, RespValue::Nil);
    assert!(
        pos_viols.is_empty(),
        "dual-channel post-swap ABA read after WAIT must pass: {pos_viols:?}"
    );

    // Negative 1: pre-lineage stale read strictly before divergent primary origin must fail.
    let pre_lineage_viols = run_case(true, 1_500_000, 1_510_000, RespValue::Nil);
    assert!(
        pre_lineage_viols
            .iter()
            .any(|v| v.evidence["kind"] == "wait_synced_stale_replica_read"),
        "pre-lineage stale read before divergent primary existed must trip wait_synced_stale_replica_read: {pre_lineage_viols:?}"
    );

    // Negative 2: single-channel stale read before DST_TRACE_REPL_SYNC must fail.
    let single_channel_viols = run_case(false, 2_480_000, 2_490_000, RespValue::Nil);
    assert!(
        single_channel_viols
            .iter()
            .any(|v| v.evidence["kind"] == "wait_synced_stale_replica_read"),
        "non-dual-channel stale read before DST_TRACE_REPL_SYNC must trip wait_synced_stale_replica_read: {single_channel_viols:?}"
    );

    // Negative 3: dual-channel stale read returning `v0` (not in `tl.states[s_idx]`) must fail.
    let wrong_val_viols = run_case(
        true,
        2_480_000,
        2_490_000,
        RespValue::Bulk {
            val: ByteStr::from("v0"),
        },
    );
    assert!(
        wrong_val_viols
            .iter()
            .any(|v| v.evidence["kind"] == "wait_synced_stale_replica_read"),
        "dual-channel read before DST_TRACE_REPL_SYNC whose value does not match s_idx must trip wait_synced_stale_replica_read: {wrong_val_viols:?}"
    );
}

#[test]
fn dual_channel_aborted_post_swap_rdb_reconstructs_atomic_eval_ro_state() {
    // Regression for Series 5 Batch 11 replication_adversarial_load/seed_10128:
    // Under `dual-channel-replication-enabled yes`, replica `n2` finishes loading & swapping the
    // primary's RDB at `(REPLID_2, 100)` (`replicaLoadPrimaryRDBFromSocket` +
    // `replicaSetupAfterRdbLoad`), forks `BGREWRITEAOF` (`SnapshotFork { purpose: Aof,
    // repl_offset: 100 }`), and then aborts main-channel `PSYNC` (`PSYNC_TRY_LATER`) WITHOUT
    // emitting `DST_TRACE_REPL_SYNC(true)`. While disconnected, `n2` serves atomic read-only
    // `EVAL_RO` queries from `(REPLID_2, 100)` until a later dual-channel sync completes at
    // `(REPLID_2, 200)`.
    //
    // Positive cases:
    //  1. AOF-on (`SnapshotFork(Aof)` + `node_samples`): passes with 0 violations.
    //  2. AOF-off (`node_samples` only): passes with 0 violations.
    //  3. Short window missed by `node_samples` (`SnapshotFork(Aof)` only): passes with 0 violations.
    // Negative controls:
    //  4. Torn `EVAL_RO` mixing pre-swap (`old`) and post-swap (`mid`) keys MUST fail `MultiAtomic`.
    //  5. Non-dual-channel replica (`dual-channel-replication-enabled no`) MUST NOT synthesize.
    //  6. Missing peer RDB sync (`SnapshotFork(Rdb, 100)`) MUST NOT synthesize.
    #[derive(Clone, Copy)]
    enum Mode {
        AofAndSamples,
        SamplesOnlyAofOff,
        AofOnlyNoSamples,
        NegativeTornEvalRo,
        NegativeSingleChannel,
        NegativeNoPeerRdbFork,
    }

    let run_case = |mode: Mode| {
        let dir = TempDir::new().unwrap();
        build_repl_skeleton(
            dir.path(),
            &[
                ("n1", InitialRole::Primary, None, None),
                ("n2", InitialRole::Replica, Some("n1"), None),
            ],
            &[],
            vec![],
            true,
        );
        if !matches!(mode, Mode::NegativeSingleChannel) {
            let fs_path = dir.path().join("fault_schedule.json");
            let mut fs_spec: FaultSchedule =
                serde_json::from_str(&fs::read_to_string(&fs_path).unwrap()).unwrap();
            for node in &mut fs_spec.topology.nodes {
                node.valkey_config.insert(
                    "dual-channel-replication-enabled".to_owned(),
                    vec!["yes".to_owned()],
                );
            }
            fs::write(&fs_path, serde_json::to_string_pretty(&fs_spec).unwrap()).unwrap();
        }

        // Primary `n1`:
        //  - boot 1 (REPLID_1): sets a="old", b="old" (off=40), then crashes.
        //  - boot 2 (REPLID_2): sets a="mid", b="mid" (off=100), forks RDB at off=100,
        //    then sets a="late", b="late" (off=200) and forks RDB at off=200.
        let mut n1_recs = vec![
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                200_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                1,
                &["MSET", "a", "old", "b", "old"],
                Some((REPLID_1, 40)),
            ),
            boot_rec("n1", 2, 1, 1_000_000, NodeRole::Primary, REPLID_2, 0),
            mutate_rec(
                "n1",
                2,
                2,
                1_200_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                1,
                &["MSET", "a", "mid", "b", "mid"],
                Some((REPLID_2, 100)),
            ),
        ];
        if !matches!(mode, Mode::NegativeNoPeerRdbFork) {
            n1_recs.push(NodeTraceRecord {
                node_id: "n1".to_owned(),
                boot_id: 2,
                seq: 3,
                t_us: 1_500_000,
                wall_ms: 946_684_801_500,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose: ForkPurpose::Rdb,
                    child_pid: 1025,
                    cut_seq: 2,
                    repl_offset: 100,
                    temp_file: Some("temp-1025.rdb".to_owned()),
                    final_file: None,
                }),
            });
        }
        n1_recs.push(mutate_rec(
            "n1",
            2,
            4,
            1_800_000,
            MutateCause::Client,
            Some("c1"),
            Some(3),
            1,
            &["MSET", "a", "late", "b", "late"],
            Some((REPLID_2, 200)),
        ));
        n1_recs.push(NodeTraceRecord {
            node_id: "n1".to_owned(),
            boot_id: 2,
            seq: 5,
            t_us: 1_900_000,
            wall_ms: 946_684_801_900,
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                purpose: ForkPurpose::Rdb,
                child_pid: 1027,
                cut_seq: 4,
                repl_offset: 200,
                temp_file: Some("temp-1027.rdb".to_owned()),
                final_file: None,
            }),
        });
        write_jsonl(&dir.path().join("traces/n1/node_trace.jsonl"), &n1_recs);

        // Replica `n2`: synced to boot 1 (a="old", b="old"), then swapped DB to boot 2 off=100
        // without `ReplSync`, then later completed full sync at boot 2 off=200.
        let mut n2_recs = vec![
            boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
            repl_sync_rec("n2", 1, 2, 150_000, REPLID_1, 0, true),
            mutate_rec(
                "n2",
                1,
                3,
                210_000,
                MutateCause::Repl,
                None,
                None,
                1,
                &["MSET", "a", "old", "b", "old"],
                Some((REPLID_1, 40)),
            ),
        ];
        if !matches!(mode, Mode::SamplesOnlyAofOff) {
            n2_recs.push(NodeTraceRecord {
                node_id: "n2".to_owned(),
                boot_id: 1,
                seq: 5,
                t_us: 1_550_000,
                wall_ms: 946_684_801_550,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose: ForkPurpose::Aof,
                    child_pid: 1011,
                    cut_seq: 4,
                    repl_offset: 100,
                    temp_file: Some("temp-rewriteaof-1011.aof".to_owned()),
                    final_file: None,
                }),
            });
        }
        n2_recs.push(repl_sync_rec("n2", 1, 8, 2_000_000, REPLID_2, 200, true));
        write_jsonl(&dir.path().join("traces/n2/node_trace.jsonl"), &n2_recs);

        if !matches!(mode, Mode::AofOnlyNoSamples) {
            let mut fields = BTreeMap::new();
            fields.insert("role".to_owned(), "slave".to_owned());
            fields.insert("master_replid".to_owned(), REPLID_2.to_owned());
            fields.insert("master_repl_offset".to_owned(), "100".to_owned());
            fields.insert("master_link_status".to_owned(), "down".to_owned());
            write_jsonl(
                &dir.path().join("node_samples.jsonl"),
                &[NodeSampleRecord {
                    seq: 1,
                    node_id: "n2".to_owned(),
                    invoke_us: 1_600_000,
                    t_us: 1_605_000,
                    reachable: true,
                    error: None,
                    fields,
                }],
            );
        }

        // Dynamic read-only `EVAL_RO` reading both `a` and `b` in DB 1 during the aborted-sync window.
        let eval_reply = if matches!(mode, Mode::NegativeTornEvalRo) {
            RespValue::Array {
                elements: vec![
                    RespValue::Bulk {
                        val: ByteStr::from("old"),
                    },
                    RespValue::Bulk {
                        val: ByteStr::from("mid"),
                    },
                ],
            }
        } else {
            RespValue::Array {
                elements: vec![
                    RespValue::Bulk {
                        val: ByteStr::from("mid"),
                    },
                    RespValue::Bulk {
                        val: ByteStr::from("mid"),
                    },
                ],
            }
        };
        let script = "--dst_dyn:ro\nlocal out = {}\nout[1] = server.pcall('GET', KEYS[1])\nout[2] = server.pcall('GET', KEYS[2])\nreturn out";
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    1,
                    195_000,
                    205_000,
                    &["MSET", "a", "old", "b", "old"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    1,
                    1_195_000,
                    1_205_000,
                    &["MSET", "a", "mid", "b", "mid"],
                    status_ok(),
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    1,
                    1_795_000,
                    1_805_000,
                    &["MSET", "a", "late", "b", "late"],
                    status_ok(),
                ),
                ok_op(
                    4,
                    "n2",
                    "c_r",
                    1,
                    1,
                    1_560_000,
                    1_570_000,
                    &["EVAL_RO", script, "2", "a", "b"],
                    eval_reply,
                ),
            ],
        );

        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    for (label, mode) in [
        ("AOF fork + node_samples", Mode::AofAndSamples),
        ("AOF off (node_samples only)", Mode::SamplesOnlyAofOff),
        ("short window (AOF fork only)", Mode::AofOnlyNoSamples),
    ] {
        let rep = run_case(mode);
        assert!(
            rep.violations.is_empty(),
            "{label} aborted dual-channel post-swap EVAL_RO must pass with 0 violations: {:?}",
            rep.violations
        );
    }

    let torn = run_case(Mode::NegativeTornEvalRo);
    assert!(
        torn.violations.iter().any(|v| v.invariant == "MultiAtomic"),
        "torn EVAL_RO mixing pre-swap (old) and post-swap (mid) keys must still fail MultiAtomic: {:?}",
        torn.violations
    );

    let single_ch = run_case(Mode::NegativeSingleChannel);
    assert!(
        single_ch
            .violations
            .iter()
            .any(|v| matches!(v.invariant, "Linearizable" | "MultiAtomic")),
        "single-channel replica must not synthesize unlogged dual-channel swap: {:?}",
        single_ch.violations
    );

    let no_peer_fork = run_case(Mode::NegativeNoPeerRdbFork);
    assert!(
        no_peer_fork
            .violations
            .iter()
            .any(|v| matches!(v.invariant, "Linearizable" | "MultiAtomic")),
        "uncorroborated swap without peer RDB SnapshotFork must not synthesize: {:?}",
        no_peer_fork.violations
    );
}
