// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Unit and adversarial guardrail tests for the built-in safe Valkey Cluster invariants
//! (`NoPartitionedRebootWrites`, `NoSplitBrainWrites`, `CrossFailoverDurability`,
//! `ClusterReadMonotonicity`, `ClusterReplicaConvergence`, `ClusterGossipConvergence`) and
//! Cluster oracle edge-case fixes.

use dst_oracle::durability::reconstruct_nodes;
use dst_oracle::invariants::stock_invariants;
use dst_oracle::lineage::ReplicationLineageDag;
use dst_oracle::{check_run_dir, OracleConfig, PluginRegistry};
use dst_schema::{
    BootMode, BootstrapSpec, ByteStr, ClientHistoryRecord, ClientNodeEndpoint, ClientOutcome,
    ClientTrackingMode, ExplicitOpStep, ExplicitWorkerScript, FaultSchedule, InitialRole,
    LifecycleEvent, MutateCause, MutateRecord, NodeRole, NodeRoleHint, NodeSampleRecord,
    NodeTracePayload, NodeTraceRecord, PreExecErrorRules, PreloadHashTagMode, PreloadSpec,
    QuiesceEnvelope, RedirectMode, RedirectPolicy, ReplAnchor, RespProtocolVersion, RespValue,
    ServerNodeSpec, SimDiskEndpointSpec, SimFaultsEventKind, SimFaultsTraceRecord, TopologyMode,
    TopologySpec, TraceAofState, WorkloadSpec, WorkloadTiming,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

const CID_1: &str = "1111111111111111111111111111111111111111";
const CID_2: &str = "2222222222222222222222222222222222222222";
const CID_3: &str = "3333333333333333333333333333333333333333";
const CID_4: &str = "4444444444444444444444444444444444444444";
const ZERO_REPLID: &str = "0000000000000000000000000000000000000000";
const REPLID_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REPLID_4: &str = "dddddddddddddddddddddddddddddddddddddddd";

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

#[allow(clippy::too_many_arguments)]
fn ok_read_op(
    op_id: u64,
    node_id: &str,
    conn_id: &str,
    wire_seq: u64,
    invoke_us: u64,
    complete_us: u64,
    argv: &[&str],
    reply: RespValue,
) -> ClientHistoryRecord {
    let slot = argv
        .get(1)
        .map(|k| dst_oracle::kv_model::key_hash_slot(k.as_bytes()));
    ClientHistoryRecord {
        op_id,
        attempt: 1,
        worker_id: 0,
        pipe_id: None,
        conn_id: conn_id.to_owned(),
        wire_seq: Some(wire_seq),
        slot,
        target_node: node_id.to_owned(),
        db: 0,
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

#[allow(clippy::too_many_arguments)]
fn unknown_write_op(
    op_id: u64,
    node_id: &str,
    conn_id: &str,
    wire_seq: u64,
    invoke_us: u64,
    disconnect_us: u64,
    argv: &[&str],
) -> ClientHistoryRecord {
    let slot = argv
        .get(1)
        .map(|k| dst_oracle::kv_model::key_hash_slot(k.as_bytes()));
    ClientHistoryRecord {
        op_id,
        attempt: 1,
        worker_id: 0,
        pipe_id: None,
        conn_id: conn_id.to_owned(),
        wire_seq: Some(wire_seq),
        slot,
        target_node: node_id.to_owned(),
        db: 0,
        cmd: ByteStr::from(argv[0]),
        args: argv.iter().skip(1).map(|s| ByteStr::from(*s)).collect(),
        sub_ops: None,
        invoke_us,
        complete_us: None,
        disconnect_us: Some(disconnect_us),
        outcome: ClientOutcome::Unknown,
        reply: None,
        error: Some("timeout".to_owned()),
    }
}

fn build_cluster_skeleton(dir: &Path, nodes: &[(&str, InitialRole, Option<&str>)]) {
    let mut wl_nodes = Vec::new();
    let mut topo_nodes = Vec::new();
    for (idx, &(nid, role, primary)) in nodes.iter().enumerate() {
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
        cfg.insert("cluster-enabled".to_owned(), vec!["yes".to_owned()]);
        cfg.insert("appendonly".to_owned(), vec!["no".to_owned()]);
        cfg.insert("save".to_owned(), vec!["".to_owned()]);
        topo_nodes.push(ServerNodeSpec {
            node_id: nid.to_owned(),
            ip,
            port: 6379,
            cluster_bus_port: Some(16379),
            bandwidth_mbps: 1000,
            initial_role: role,
            initial_primary_node: primary.map(ToOwned::to_owned),
            initial_slots: None,
            simdisk_enabled: false,
            auto_restart_ms: Some(200),
            valkey_config: cfg,
        });
    }

    let workload = WorkloadSpec {
        schema_version: 1,
        seed: 7001,
        suite: "cluster_v2_unit".to_owned(),
        timing: WorkloadTiming {
            start_ms: 1000,
            fault_start_ms: 2500,
            fault_stop_ms: 6000,
            stop_time_ms: 9000,
            drain_lead_ms: 200,
            op_timeout_ms: 1000,
            no_quiesce: false,
        },
        nodes: wl_nodes,
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 1000,
            wait_repl_connected: false,
            wait_cluster_ok: true,
            init_commands: vec![],
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "by_slot".to_owned(),
            db: 0,
            key_prefix: "p:".to_owned(),
            key_count: 0,
            hash_tag_mode: PreloadHashTagMode::None,
            value_bytes: 8,
            trigger_bgrewriteaof_min_bytes: None,
            stop_on_oom: false,
        },
        redirect_policy: RedirectPolicy {
            mode: RedirectMode::FollowMovedAsk,
            max_hops: 4,
            update_slot_table_on_moved: true,
            send_readonly_on_replica: false,
        },
        preexec_error_rules: PreExecErrorRules {
            process_command_codes: vec!["MOVED".into(), "ASK".into(), "CLUSTERDOWN".into()],
            single_command_codes: vec![],
        },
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
        seed: 7001,
        scenario: "cluster_v2_unit".to_owned(),
        topology: TopologySpec {
            mode: TopologyMode::Cluster,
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
            no_quiesce: false,
        },
        expected_violations: vec![],
        sometimes_assertions: vec![],
        atoms: vec![],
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
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq,
        t_us,
        wall_ms: 1_000_000 + (t_us / 1_000) as i64,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            schema_version: (seq == 1).then_some(1),
            mode: BootMode::Empty,
            run_id: format!("run_{node_id}_{boot_id}"),
            role,
            aof_state: TraceAofState::Off,
            replid: replid.to_owned(),
            repl_offset: 0,
            replid2: ZERO_REPLID.to_owned(),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![],
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn cc_rec(
    node_id: &str,
    boot_id: u32,
    seq: u64,
    t_us: u64,
    myself_id: &str,
    role: NodeRole,
    primary_id: Option<&str>,
    cur_ep: u64,
    cfg_ep: u64,
    owned_slots: Vec<(u16, u16)>,
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq,
        t_us,
        wall_ms: 1_000_000 + (t_us / 1_000) as i64,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::ClusterConfig {
            current_epoch: cur_ep,
            config_epoch: cfg_ep,
            myself_id: myself_id.to_owned(),
            role,
            primary_id: primary_id.map(ToOwned::to_owned),
            owned_slots,
            importing_slots: vec![],
            exporting_slots: vec![],
            use_bio: false,
            do_fsync: true,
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
    argv: &[&str],
    repl: Option<(&str, i64)>,
) -> NodeTraceRecord {
    let slot = argv
        .get(1)
        .map(|k| dst_oracle::kv_model::key_hash_slot(k.as_bytes()) as i32)
        .unwrap_or(-1);
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq,
        t_us,
        wall_ms: 1_000_000 + (t_us / 1_000) as i64,
        payload: NodeTracePayload::Mutate(MutateRecord {
            cause,
            tx_index: 0,
            conn_id: conn_id.map(ToOwned::to_owned),
            wire_seq,
            db: 0,
            slot,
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
fn ok_client_op(
    op_id: u64,
    node_id: &str,
    conn_id: &str,
    wire_seq: u64,
    invoke_us: u64,
    complete_us: u64,
    argv: &[&str],
) -> ClientHistoryRecord {
    let slot = argv
        .get(1)
        .map(|k| dst_oracle::kv_model::key_hash_slot(k.as_bytes()));
    ClientHistoryRecord {
        op_id,
        attempt: 1,
        worker_id: 0,
        pipe_id: None,
        conn_id: conn_id.to_owned(),
        wire_seq: Some(wire_seq),
        slot,
        target_node: node_id.to_owned(),
        db: 0,
        cmd: ByteStr::from(argv[0]),
        args: argv.iter().skip(1).map(|s| ByteStr::from(*s)).collect(),
        sub_ops: None,
        invoke_us,
        complete_us: Some(complete_us),
        disconnect_us: None,
        outcome: ClientOutcome::Ok,
        reply: Some(RespValue::Status {
            val: ByteStr::from("OK"),
        }),
        error: None,
    }
}

fn cluster_sample(
    seq: u64,
    node_id: &str,
    t_us: u64,
    state: &str,
    cur_epoch: &str,
    slots_ok: &str,
    nodes_fail: &str,
) -> NodeSampleRecord {
    let mut fields = BTreeMap::new();
    fields.insert("cluster_state".to_owned(), state.to_owned());
    fields.insert("cluster_current_epoch".to_owned(), cur_epoch.to_owned());
    fields.insert("cluster_slots_ok".to_owned(), slots_ok.to_owned());
    fields.insert("cluster_slots_fail".to_owned(), "0".to_owned());
    fields.insert("cluster_nodes_fail".to_owned(), nodes_fail.to_owned());
    NodeSampleRecord {
        seq,
        node_id: node_id.to_owned(),
        invoke_us: t_us.saturating_sub(1_000),
        t_us,
        reachable: true,
        error: None,
        fields,
    }
}

fn partition_apply(
    t_us: u64,
    node_id: &str,
    src: &str,
    dst: &str,
    end_ms: u64,
    port: Option<u16>,
) -> SimFaultsTraceRecord {
    SimFaultsTraceRecord {
        t_us,
        node_id: node_id.to_owned(),
        event: SimFaultsEventKind::PartitionApply,
        clock: None,
        wall_ms: None,
        delta_us: None,
        ppm: None,
        start_ms: Some(t_us / 1_000),
        end_ms: Some(end_ms),
        freeze_monotonic: None,
        duration_us: None,
        src: Some(src.to_owned()),
        dst: Some(dst.to_owned()),
        port,
        mode: Some("blackhole".to_owned()),
        direction: Some("symmetric".to_owned()),
        fd: None,
        open_accepted_tcp_fds: None,
        open_connect_tcp_fds: None,
        epoll_registered_fds: None,
        total_accepts: None,
        total_closes: None,
        close_while_in_epoll_count: None,
    }
}

fn partition_heal(
    t_us: u64,
    node_id: &str,
    src: &str,
    dst: &str,
    port: Option<u16>,
) -> SimFaultsTraceRecord {
    SimFaultsTraceRecord {
        t_us,
        node_id: node_id.to_owned(),
        event: SimFaultsEventKind::PartitionHeal,
        clock: None,
        wall_ms: None,
        delta_us: None,
        ppm: None,
        start_ms: None,
        end_ms: None,
        freeze_monotonic: None,
        duration_us: None,
        src: Some(src.to_owned()),
        dst: Some(dst.to_owned()),
        port,
        mode: Some("blackhole".to_owned()),
        direction: Some("symmetric".to_owned()),
        fd: None,
        open_accepted_tcp_fds: None,
        open_connect_tcp_fds: None,
        epoll_registered_fds: None,
        total_accepts: None,
        total_closes: None,
        close_while_in_epoll_count: None,
    }
}

#[test]
fn stock_invariants_include_all_nine_safe_cluster_invariants() {
    let inv_names: Vec<&str> = stock_invariants().into_iter().map(|i| i.name()).collect();
    for expected in [
        "ClusterConfigDurability",
        "ClusterSlotConsistency",
        "SlotMigrationIntegrity",
        "NoPartitionedRebootWrites",
        "NoSplitBrainWrites",
        "CrossFailoverDurability",
        "ClusterReadMonotonicity",
        "ClusterReplicaConvergence",
        "ClusterGossipConvergence",
    ] {
        assert!(
            inv_names.contains(&expected),
            "missing built-in safe-cluster invariant `{expected}` in stock_invariants()"
        );
    }
}

const KEY_N1_A: &str = "{b}:k1"; // "b" hashes to slot 3300 (in [0, 5460])
const KEY_N1_B: &str = "{b}:k2"; // same hash tag -> slot 3300 (in [0, 5460])

#[test]
fn cluster_v2_clean_run_passes_all_five_invariants() {
    let dir = TempDir::new().unwrap();
    build_cluster_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Primary, None),
            ("n3", InitialRole::Primary, None),
            ("n4", InitialRole::Replica, Some("n1")),
        ],
    );

    let key = KEY_N1_A;
    assert!(dst_oracle::kv_model::key_hash_slot(key.as_bytes()) <= 5460);

    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                1,
                2,
                110_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", key, "v1"],
                Some((REPLID_1, 100)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n2",
                1,
                2,
                110_000,
                CID_2,
                NodeRole::Primary,
                None,
                3,
                2,
                vec![(5461, 10922)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n3",
                1,
                2,
                110_000,
                CID_3,
                NodeRole::Primary,
                None,
                3,
                3,
                vec![(10923, 16383)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n4/node_trace.jsonl"),
        &[
            boot_rec("n4", 1, 1, 100_000, NodeRole::Replica, REPLID_1),
            cc_rec(
                "n4",
                1,
                2,
                110_000,
                CID_4,
                NodeRole::Replica,
                Some(CID_1),
                3,
                0,
                vec![],
            ),
            mutate_rec(
                "n4",
                1,
                3,
                1_510_000,
                MutateCause::Repl,
                None,
                None,
                &["SET", key, "v1"],
                Some((REPLID_1, 100)),
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[ok_client_op(
            1,
            "n1",
            "c1",
            1,
            1_490_000,
            1_505_000,
            &["SET", key, "v1"],
        )],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            cluster_sample(1, "n1", 8_500_000, "ok", "3", "16384", "0"),
            cluster_sample(2, "n2", 8_500_000, "ok", "3", "16384", "0"),
            cluster_sample(3, "n3", 8_500_000, "ok", "3", "16384", "0"),
            cluster_sample(4, "n4", 8_500_000, "ok", "3", "16384", "0"),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.ok,
        "clean Cluster v2 run must pass, got: {:?}",
        report.violations
    );
}

#[test]
fn no_partitioned_reboot_writes_flags_isolated_cluster_state_ok_and_acked_write() {
    let dir = TempDir::new().unwrap();
    build_cluster_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Primary, None),
            ("n3", InitialRole::Primary, None),
        ],
    );

    let key = KEY_N1_A;
    // n1 is isolated from n2 and n3 on cluster bus [1000ms, 6000ms].
    // n1 crashes and reboots (boot_id=2) at 1500ms while isolated, reports cluster_state:ok at
    // 3600ms (after CLUSTER_WRITABLE_DELAY), and accepts SET k0 v_bad at 3700ms!
    write_jsonl(
        &dir.path().join("traces/n1/simfaults_trace.jsonl"),
        &[
            partition_apply(1_000_000, "n1", "n1", "n2", 6_000, Some(16379)),
            partition_apply(1_000_000, "n1", "n1", "n3", 6_000, Some(16379)),
            partition_heal(6_000_000, "n1", "n1", "n2", Some(16379)),
            partition_heal(6_000_000, "n1", "n1", "n3", Some(16379)),
        ],
    );

    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                1,
                2,
                110_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            boot_rec("n1", 2, 1, 1_500_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                2,
                2,
                1_510_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            mutate_rec(
                "n1",
                2,
                3,
                3_700_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", key, "v_bad"],
                Some((REPLID_1, 50)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n2",
                1,
                2,
                110_000,
                CID_2,
                NodeRole::Primary,
                None,
                3,
                2,
                vec![(5461, 10922)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n3",
                1,
                2,
                110_000,
                CID_3,
                NodeRole::Primary,
                None,
                3,
                3,
                vec![(10923, 16383)],
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[ok_client_op(
            10,
            "n1",
            "c1",
            1,
            3_690_000,
            3_710_000,
            &["SET", key, "v_bad"],
        )],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            cluster_sample(1, "n1", 3_600_000, "ok", "3", "16384", "0"),
            cluster_sample(2, "n1", 8_500_000, "ok", "3", "16384", "0"),
            cluster_sample(3, "n2", 8_500_000, "ok", "3", "16384", "0"),
            cluster_sample(4, "n3", 8_500_000, "ok", "3", "16384", "0"),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    let v: Vec<_> = report
        .violations
        .iter()
        .filter(|v| v.invariant == "NoPartitionedRebootWrites")
        .collect();
    assert_eq!(
        v.len(),
        2,
        "expected both cluster_state_ok_while_isolated and acked_write_while_isolated, got: {:?}",
        report.violations
    );
    assert_eq!(
        report.reachability.get("cluster_partitioned_reboots"),
        Some(&1)
    );
}

#[test]
fn no_partitioned_reboot_writes_allows_writes_after_heal() {
    let dir = TempDir::new().unwrap();
    build_cluster_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Primary, None),
            ("n3", InitialRole::Primary, None),
        ],
    );

    let key = KEY_N1_A;
    write_jsonl(
        &dir.path().join("traces/n1/simfaults_trace.jsonl"),
        &[
            partition_apply(1_000_000, "n1", "n1", "n2", 5_000, None),
            partition_apply(1_000_000, "n1", "n1", "n3", 5_000, None),
            partition_heal(5_000_000, "n1", "n1", "n2", None),
            partition_heal(5_000_000, "n1", "n1", "n3", None),
        ],
    );

    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                1,
                2,
                110_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            boot_rec("n1", 2, 1, 1_500_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                2,
                2,
                1_510_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            mutate_rec(
                "n1",
                2,
                3,
                5_200_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", key, "v_after_heal"],
                Some((REPLID_1, 50)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n2",
                1,
                2,
                110_000,
                CID_2,
                NodeRole::Primary,
                None,
                3,
                2,
                vec![(5461, 10922)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n3",
                1,
                2,
                110_000,
                CID_3,
                NodeRole::Primary,
                None,
                3,
                3,
                vec![(10923, 16383)],
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[ok_client_op(
            11,
            "n1",
            "c1",
            1,
            5_190_000,
            5_210_000,
            &["SET", key, "v_after_heal"],
        )],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            cluster_sample(1, "n1", 3_600_000, "fail", "3", "0", "2"),
            cluster_sample(2, "n1", 8_500_000, "ok", "3", "16384", "0"),
            cluster_sample(3, "n2", 8_500_000, "ok", "3", "16384", "0"),
            cluster_sample(4, "n3", 8_500_000, "ok", "3", "16384", "0"),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.ok,
        "properly fenced reboot that waits for heal must pass, got: {:?}",
        report.violations
    );
}

#[test]
fn no_split_brain_and_cross_failover_durability_catch_dual_primary_and_lost_writes() {
    let dir = TempDir::new().unwrap();
    build_cluster_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Primary, None),
            ("n3", InitialRole::Primary, None),
            ("n4", InitialRole::Replica, Some("n1")),
        ],
    );

    // Key "k0" and "k_del" both hash into [0, 5460]. Let's pick two keys in [0, 5460].
    let k_lost = KEY_N1_A;
    let k_del = KEY_N1_B;
    assert!(dst_oracle::kv_model::key_hash_slot(k_lost.as_bytes()) <= 5460);
    assert!(dst_oracle::kv_model::key_hash_slot(k_del.as_bytes()) <= 5460);

    // Partition n1 from n2, n3, n4 over [2000ms, 6000ms].
    write_jsonl(
        &dir.path().join("traces/n1/simfaults_trace.jsonl"),
        &[
            partition_apply(2_000_000, "n1", "n1", "n2", 6_000, None),
            partition_apply(2_000_000, "n1", "n1", "n3", 6_000, None),
            partition_apply(2_000_000, "n1", "n1", "n4", 6_000, None),
            partition_heal(6_000_000, "n1", "n1", "n2", None),
            partition_heal(6_000_000, "n1", "n1", "n3", None),
            partition_heal(6_000_000, "n1", "n1", "n4", None),
        ],
    );

    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                1,
                2,
                110_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            // Seed k_del BEFORE partition (replicated to n4 at offset 50).
            mutate_rec(
                "n1",
                1,
                3,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", k_del, "alive"],
                Some((REPLID_1, 50)),
            ),
            // During partition: n1 accepts SET k_lost (offset 120) AND DEL k_del (offset 160),
            // AFTER n4 promoted at 2_500_000 (epoch 4) and accepted SET k_lost on n4 at 2_600_000!
            mutate_rec(
                "n1",
                1,
                4,
                2_650_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["SET", k_lost, "from_old_primary"],
                Some((REPLID_1, 120)),
            ),
            mutate_rec(
                "n1",
                1,
                5,
                2_700_000,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &["DEL", k_del],
                Some((REPLID_1, 160)),
            ),
            // After heal, n1 demotes to replica of n4 (and its writes are wiped).
            cc_rec(
                "n1",
                1,
                6,
                6_500_000,
                CID_1,
                NodeRole::Replica,
                Some(CID_4),
                4,
                0,
                vec![],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n2",
                1,
                2,
                110_000,
                CID_2,
                NodeRole::Primary,
                None,
                3,
                2,
                vec![(5461, 10922)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n3",
                1,
                2,
                110_000,
                CID_3,
                NodeRole::Primary,
                None,
                3,
                3,
                vec![(10923, 16383)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n4/node_trace.jsonl"),
        &[
            boot_rec("n4", 1, 1, 100_000, NodeRole::Replica, REPLID_1),
            cc_rec(
                "n4",
                1,
                2,
                110_000,
                CID_4,
                NodeRole::Replica,
                Some(CID_1),
                3,
                0,
                vec![],
            ),
            mutate_rec(
                "n4",
                1,
                3,
                1_010_000,
                MutateCause::Repl,
                None,
                None,
                &["SET", k_del, "alive"],
                Some((REPLID_1, 50)),
            ),
            // n4 promotes to Primary at 2_500_000 shifting off REPLID_1 at offset 50 (second_replid_offset = 51)!
            NodeTraceRecord {
                node_id: "n4".to_owned(),
                boot_id: 1,
                seq: 4,
                t_us: 2_500_000,
                wall_ms: 1_002_500,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                    role: NodeRole::Primary,
                    replid: REPLID_4.to_owned(),
                    repl_offset: 50,
                    replid2: REPLID_1.to_owned(),
                    second_replid_offset: 51,
                    primary_host: None,
                    primary_port: None,
                }),
            },
            cc_rec(
                "n4",
                1,
                5,
                2_510_000,
                CID_4,
                NodeRole::Primary,
                None,
                4,
                4,
                vec![(0, 5460)],
            ),
            mutate_rec(
                "n4",
                1,
                6,
                2_600_000,
                MutateCause::Client,
                Some("c4"),
                Some(1),
                &["SET", k_lost, "from_new_primary"],
                Some((REPLID_4, 100)),
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_client_op(
                1,
                "n1",
                "c1",
                1,
                990_000,
                1_005_000,
                &["SET", k_del, "alive"],
            ),
            ok_client_op(
                2,
                "n4",
                "c4",
                1,
                2_590_000,
                2_660_000,
                &["SET", k_lost, "from_new_primary"],
            ),
            ok_client_op(
                3,
                "n1",
                "c1",
                2,
                2_640_000,
                2_665_000,
                &["SET", k_lost, "from_old_primary"],
            ),
            ok_client_op(4, "n1", "c1", 3, 2_690_000, 2_710_000, &["DEL", k_del]),
        ],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            cluster_sample(1, "n1", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(2, "n2", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(3, "n3", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(4, "n4", 8_500_000, "ok", "4", "16384", "0"),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    let split_reasons: Vec<&str> = report
        .violations
        .iter()
        .filter(|v| v.invariant == "NoSplitBrainWrites")
        .filter_map(|v| v.evidence.get("reason").and_then(|r| r.as_str()))
        .collect();
    assert!(
        split_reasons.contains(&"concurrent_overlap"),
        "expected concurrent_overlap, got {split_reasons:?}"
    );
    assert!(
        split_reasons.contains(&"disconnected_partition"),
        "expected disconnected_partition, got {split_reasons:?}"
    );
    assert!(
        split_reasons.contains(&"stale_epoch_after_handover"),
        "expected stale_epoch_after_handover, got {split_reasons:?}"
    );

    let dur_kinds: Vec<&str> = report
        .violations
        .iter()
        .filter(|v| v.invariant == "CrossFailoverDurability")
        .filter_map(|v| v.evidence.get("kind").and_then(|r| r.as_str()))
        .collect();
    assert!(
        dur_kinds.contains(&"lineage_failover_loss"),
        "expected lineage_failover_loss, got {dur_kinds:?}"
    );
    assert!(
        dur_kinds.contains(&"deleted_key_resurrected"),
        "expected deleted_key_resurrected for k_del, got {dur_kinds:?}"
    );
}

#[test]
fn replica_and_gossip_convergence_flag_post_quiesce_divergence() {
    let dir = TempDir::new().unwrap();
    build_cluster_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Primary, None),
            ("n3", InitialRole::Primary, None),
            ("n4", InitialRole::Replica, Some("n1")),
        ],
    );

    let key = KEY_N1_A;
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                1,
                2,
                110_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", key, "only_on_primary"],
                Some((REPLID_1, 80)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n2",
                1,
                2,
                110_000,
                CID_2,
                NodeRole::Primary,
                None,
                3,
                2,
                vec![(5461, 10922)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n3",
                1,
                2,
                110_000,
                CID_3,
                NodeRole::Primary,
                None,
                3,
                3,
                vec![(10923, 16383)],
            ),
        ],
    );
    // Replica n4 never received SET k0 -> diverged from primary n1!
    write_jsonl(
        &dir.path().join("traces/n4/node_trace.jsonl"),
        &[
            boot_rec("n4", 1, 1, 100_000, NodeRole::Replica, REPLID_1),
            cc_rec(
                "n4",
                1,
                2,
                110_000,
                CID_4,
                NodeRole::Replica,
                Some(CID_1),
                3,
                0,
                vec![],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[ok_client_op(
            1,
            "n1",
            "c1",
            1,
            1_490_000,
            1_505_000,
            &["SET", key, "only_on_primary"],
        )],
    );
    // Gossip non-convergence: n3 still reports cluster_state=fail and epoch=2 vs 3!
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            cluster_sample(1, "n1", 8_500_000, "ok", "3", "16384", "0"),
            cluster_sample(2, "n2", 8_500_000, "ok", "3", "16384", "0"),
            cluster_sample(3, "n3", 8_500_000, "fail", "2", "10922", "1"),
            cluster_sample(4, "n4", 8_500_000, "ok", "3", "16384", "0"),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.invariant == "ClusterReplicaConvergence"),
        "expected ClusterReplicaConvergence, got: {:?}",
        report.violations
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.invariant == "ClusterGossipConvergence"),
        "expected ClusterGossipConvergence, got: {:?}",
        report.violations
    );
}

#[test]
fn edge_case_fixes_replica_config_epoch_and_peer_corroborated_unlink_and_quiet_lineage() {
    // 1. Quiet-Q1 primary replid seen only via INFO samples resolves to Some(0) in lineage DAG.
    let mut samples: BTreeMap<String, Vec<NodeSampleRecord>> = BTreeMap::new();
    let mut f = BTreeMap::new();
    f.insert("role".to_owned(), "master".to_owned());
    f.insert("master_replid".to_owned(), REPLID_1.to_owned());
    f.insert("master_repl_offset".to_owned(), "70".to_owned());
    samples.insert(
        "n1".to_owned(),
        vec![NodeSampleRecord {
            seq: 1,
            node_id: "n1".to_owned(),
            invoke_us: 100_000,
            t_us: 101_000,
            reachable: true,
            error: None,
            fields: f,
        }],
    );
    let dag = ReplicationLineageDag::build_with_samples(&BTreeMap::new(), &samples);
    assert_eq!(dag.max_primary_mut_offset_le(REPLID_1, 70), Some(0));
    assert_eq!(dag.max_primary_mut_offset_le(REPLID_4, 70), None);

    // 2. Replica reboot with configEpoch=0 after prior Primary configEpoch=3 is valid, AND
    //    source `delKeysInSlot()` UNLINK before source's `beforeSleep()` cluster_config is
    //    corroborated when a peer node imported/took ownership of the slot!
    let dir = TempDir::new().unwrap();
    build_cluster_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Primary, None),
            ("n3", InitialRole::Primary, None),
        ],
    );

    let k_mig = KEY_N1_A;
    let slot_k = dst_oracle::kv_model::key_hash_slot(k_mig.as_bytes());
    assert!(slot_k <= 5460);

    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                1,
                2,
                110_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                3,
                vec![(0, 5460)],
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", k_mig, "v_mig"],
                Some((REPLID_1, 50)),
            ),
            // Source delKeysInSlot() UNLINK fires BEFORE source logs updated cluster_config!
            mutate_rec(
                "n1",
                1,
                4,
                2_000_000,
                MutateCause::Internal,
                None,
                None,
                &["UNLINK", k_mig],
                None,
            ),
            // n1 demotes to replica of n2 and reboots with configEpoch=0 (Valkey cluster_legacy.c:992).
            boot_rec("n1", 2, 1, 3_000_000, NodeRole::Replica, ZERO_REPLID),
            cc_rec(
                "n1",
                2,
                2,
                3_010_000,
                CID_1,
                NodeRole::Replica,
                Some(CID_2),
                4,
                0,
                vec![],
            ),
            // Replica n1 converges to primary n2's state after reboot.
            mutate_rec(
                "n1",
                2,
                3,
                3_050_000,
                MutateCause::Repl,
                None,
                None,
                &["SET", k_mig, "v_mig"],
                None,
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n2",
                1,
                2,
                110_000,
                CID_2,
                NodeRole::Primary,
                None,
                3,
                2,
                vec![(5461, 10922)],
            ),
            mutate_rec(
                "n2",
                1,
                3,
                1_900_000,
                MutateCause::SlotImport,
                None,
                None,
                &["SET", k_mig, "v_mig"],
                None,
            ),
            cc_rec(
                "n2",
                1,
                4,
                1_990_000,
                CID_2,
                NodeRole::Primary,
                None,
                4,
                4,
                vec![(0, 10922)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n3",
                1,
                2,
                110_000,
                CID_3,
                NodeRole::Primary,
                None,
                3,
                3,
                vec![(10923, 16383)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[ok_client_op(
            1,
            "n1",
            "c1",
            1,
            990_000,
            1_005_000,
            &["SET", k_mig, "v_mig"],
        )],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            cluster_sample(1, "n1", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(2, "n2", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(3, "n3", 8_500_000, "ok", "4", "16384", "0"),
        ],
    );

    // Silence unused import warning by verifying reconstruct_nodes builds cleanly on this run.
    let loaded = dst_oracle::loader::load_run_dir(dir.path()).unwrap();
    let _ = reconstruct_nodes(&loaded, &dst_oracle::clock::ClockModel::default(), &[]);

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.ok,
        "replica configEpoch=0 reboot and peer-corroborated UNLINK must pass cleanly, got: {:?}",
        report.violations
    );
}

const KEY_N1_C: &str = "{b}:k3"; // same hash tag -> slot 3300 (in [0, 5460])

#[test]
fn cluster_read_monotonicity_catches_stale_failover_ryw_and_non_monotonic_read() {
    let dir = TempDir::new().unwrap();
    build_cluster_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Primary, None),
            ("n3", InitialRole::Primary, None),
            ("n4", InitialRole::Replica, Some("n1")),
        ],
    );

    // 1. Before failover, n1 seeds KEY_N1_A="v0", KEY_N1_B="alive", KEY_N1_C="old" (all replicated to n4).
    // 2. Before failover, n1 executes:
    //    - Acked SET KEY_N1_A "v1" (missed by n4!) -> Part A stale read on n4
    //    - Acked DEL KEY_N1_B (missed by n4!) -> Part A delete resurrection read on n4
    //    - Unknown-outcome SET KEY_N1_C "fresh", then GET KEY_N1_C -> "fresh" on n1 (R1)
    // 3. n4 promotes at t=3_000_000 WITHOUT those 3 writes.
    // 4. Client reads KEY_N1_A -> "v0", KEY_N1_B -> "alive", and KEY_N1_C -> "old" (R2) on n4!
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                1,
                2,
                110_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", KEY_N1_A, "v0"],
                Some((REPLID_1, 30)),
            ),
            mutate_rec(
                "n1",
                1,
                4,
                1_050_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["SET", KEY_N1_B, "alive"],
                Some((REPLID_1, 60)),
            ),
            mutate_rec(
                "n1",
                1,
                5,
                1_100_000,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &["SET", KEY_N1_C, "old"],
                Some((REPLID_1, 90)),
            ),
            // Unreplicated writes on n1 before failover:
            mutate_rec(
                "n1",
                1,
                6,
                2_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(4),
                &["SET", KEY_N1_A, "v1"],
                Some((REPLID_1, 130)),
            ),
            mutate_rec(
                "n1",
                1,
                7,
                2_100_000,
                MutateCause::Client,
                Some("c1"),
                Some(5),
                &["DEL", KEY_N1_B],
                Some((REPLID_1, 160)),
            ),
            mutate_rec(
                "n1",
                1,
                8,
                2_200_000,
                MutateCause::Client,
                Some("c1"),
                Some(6),
                &["SET", KEY_N1_C, "fresh"],
                Some((REPLID_1, 200)),
            ),
            // Later n1 demotes to replica of n4.
            cc_rec(
                "n1",
                1,
                9,
                6_000_000,
                CID_1,
                NodeRole::Replica,
                Some(CID_4),
                4,
                0,
                vec![],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n2",
                1,
                2,
                110_000,
                CID_2,
                NodeRole::Primary,
                None,
                3,
                2,
                vec![(5461, 10922)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n3",
                1,
                2,
                110_000,
                CID_3,
                NodeRole::Primary,
                None,
                3,
                3,
                vec![(10923, 16383)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n4/node_trace.jsonl"),
        &[
            boot_rec("n4", 1, 1, 100_000, NodeRole::Replica, REPLID_1),
            cc_rec(
                "n4",
                1,
                2,
                110_000,
                CID_4,
                NodeRole::Replica,
                Some(CID_1),
                3,
                0,
                vec![],
            ),
            mutate_rec(
                "n4",
                1,
                3,
                1_010_000,
                MutateCause::Repl,
                None,
                None,
                &["SET", KEY_N1_A, "v0"],
                Some((REPLID_1, 30)),
            ),
            mutate_rec(
                "n4",
                1,
                4,
                1_060_000,
                MutateCause::Repl,
                None,
                None,
                &["SET", KEY_N1_B, "alive"],
                Some((REPLID_1, 60)),
            ),
            mutate_rec(
                "n4",
                1,
                5,
                1_110_000,
                MutateCause::Repl,
                None,
                None,
                &["SET", KEY_N1_C, "old"],
                Some((REPLID_1, 90)),
            ),
            NodeTraceRecord {
                node_id: "n4".to_owned(),
                boot_id: 1,
                seq: 6,
                t_us: 3_000_000,
                wall_ms: 1_003_000,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                    role: NodeRole::Primary,
                    replid: REPLID_4.to_owned(),
                    repl_offset: 90,
                    replid2: REPLID_1.to_owned(),
                    second_replid_offset: 91,
                    primary_host: None,
                    primary_port: None,
                }),
            },
            cc_rec(
                "n4",
                1,
                7,
                3_010_000,
                CID_4,
                NodeRole::Primary,
                None,
                4,
                4,
                vec![(0, 5460)],
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_client_op(
                1,
                "n1",
                "c1",
                1,
                990_000,
                1_005_000,
                &["SET", KEY_N1_A, "v0"],
            ),
            ok_client_op(
                2,
                "n1",
                "c1",
                2,
                1_040_000,
                1_055_000,
                &["SET", KEY_N1_B, "alive"],
            ),
            ok_client_op(
                3,
                "n1",
                "c1",
                3,
                1_090_000,
                1_105_000,
                &["SET", KEY_N1_C, "old"],
            ),
            ok_client_op(
                4,
                "n1",
                "c1",
                4,
                1_990_000,
                2_005_000,
                &["SET", KEY_N1_A, "v1"],
            ),
            ok_client_op(5, "n1", "c1", 5, 2_090_000, 2_105_000, &["DEL", KEY_N1_B]),
            // Unknown write on KEY_N1_C (timed out at 2_220_000), followed by R1 reading "fresh" on n1!
            unknown_write_op(
                6,
                "n1",
                "c1",
                6,
                2_190_000,
                2_220_000,
                &["SET", KEY_N1_C, "fresh"],
            ),
            ok_read_op(
                7,
                "n1",
                "c1_r",
                1,
                2_300_000,
                2_310_000,
                &["GET", KEY_N1_C],
                RespValue::Bulk {
                    val: ByteStr::from("fresh"),
                },
            ),
            // Post-failover stale reads on promoted primary n4:
            ok_read_op(
                8,
                "n4",
                "c4",
                1,
                3_200_000,
                3_210_000,
                &["GET", KEY_N1_A],
                RespValue::Bulk {
                    val: ByteStr::from("v0"),
                },
            ),
            ok_read_op(
                9,
                "n4",
                "c4",
                2,
                3_250_000,
                3_260_000,
                &["GET", KEY_N1_B],
                RespValue::Bulk {
                    val: ByteStr::from("alive"),
                },
            ),
            ok_read_op(
                10,
                "n4",
                "c4",
                3,
                3_300_000,
                3_310_000,
                &["GET", KEY_N1_C],
                RespValue::Bulk {
                    val: ByteStr::from("old"),
                },
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            cluster_sample(1, "n1", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(2, "n2", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(3, "n3", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(4, "n4", 8_500_000, "ok", "4", "16384", "0"),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    let mono_kinds: Vec<&str> = report
        .violations
        .iter()
        .filter(|v| v.invariant == "ClusterReadMonotonicity")
        .filter_map(|v| v.evidence.get("kind").and_then(|k| k.as_str()))
        .collect();
    assert!(
        mono_kinds.contains(&"cross_node_stale_read_after_write"),
        "expected cross_node_stale_read_after_write, got {mono_kinds:?}"
    );
    assert!(
        mono_kinds.contains(&"cross_node_non_monotonic_read"),
        "expected cross_node_non_monotonic_read, got {mono_kinds:?}"
    );
    let ryw_v = report
        .violations
        .iter()
        .find(|v| {
            v.invariant == "ClusterReadMonotonicity"
                && v.evidence.get("kind").and_then(|k| k.as_str())
                    == Some("cross_node_stale_read_after_write")
        })
        .unwrap();
    assert_eq!(
        ryw_v
            .evidence
            .get("stale_read_count")
            .and_then(|n| n.as_u64()),
        Some(2),
        "expected both stale GET KEY_N1_A and resurrected GET KEY_N1_B counted"
    );
}

#[test]
fn cluster_read_monotonicity_passes_clean_failover_and_overlapping_exists() {
    let dir = TempDir::new().unwrap();
    build_cluster_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Primary, None),
            ("n3", InitialRole::Primary, None),
            ("n4", InitialRole::Replica, Some("n1")),
        ],
    );

    // Clean quorum failover: n1 writes KEY_N1_A="v0" then "v1"; n4 replicates BOTH before
    // promoting; post-failover GET returns "v1" and EXISTS overlapping repl returns 1 -> PASS!
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                1,
                2,
                110_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", KEY_N1_A, "v0"],
                Some((REPLID_1, 40)),
            ),
            mutate_rec(
                "n1",
                1,
                4,
                2_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["SET", KEY_N1_A, "v1"],
                Some((REPLID_1, 80)),
            ),
            cc_rec(
                "n1",
                1,
                5,
                6_000_000,
                CID_1,
                NodeRole::Replica,
                Some(CID_4),
                4,
                0,
                vec![],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n2",
                1,
                2,
                110_000,
                CID_2,
                NodeRole::Primary,
                None,
                3,
                2,
                vec![(5461, 10922)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n3",
                1,
                2,
                110_000,
                CID_3,
                NodeRole::Primary,
                None,
                3,
                3,
                vec![(10923, 16383)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n4/node_trace.jsonl"),
        &[
            boot_rec("n4", 1, 1, 100_000, NodeRole::Replica, REPLID_1),
            cc_rec(
                "n4",
                1,
                2,
                110_000,
                CID_4,
                NodeRole::Replica,
                Some(CID_1),
                3,
                0,
                vec![],
            ),
            mutate_rec(
                "n4",
                1,
                3,
                1_010_000,
                MutateCause::Repl,
                None,
                None,
                &["SET", KEY_N1_A, "v0"],
                Some((REPLID_1, 40)),
            ),
            mutate_rec(
                "n4",
                1,
                4,
                2_020_000,
                MutateCause::Repl,
                None,
                None,
                &["SET", KEY_N1_A, "v1"],
                Some((REPLID_1, 80)),
            ),
            NodeTraceRecord {
                node_id: "n4".to_owned(),
                boot_id: 1,
                seq: 5,
                t_us: 3_000_000,
                wall_ms: 1_003_000,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                    role: NodeRole::Primary,
                    replid: REPLID_4.to_owned(),
                    repl_offset: 80,
                    replid2: REPLID_1.to_owned(),
                    second_replid_offset: 81,
                    primary_host: None,
                    primary_port: None,
                }),
            },
            cc_rec(
                "n4",
                1,
                6,
                3_010_000,
                CID_4,
                NodeRole::Primary,
                None,
                4,
                4,
                vec![(0, 5460)],
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_client_op(
                1,
                "n1",
                "c1",
                1,
                990_000,
                1_005_000,
                &["SET", KEY_N1_A, "v0"],
            ),
            ok_client_op(
                2,
                "n1",
                "c1",
                2,
                1_990_000,
                2_005_000,
                &["SET", KEY_N1_A, "v1"],
            ),
            ok_read_op(
                3,
                "n1",
                "c1_r",
                1,
                2_010_000,
                2_015_000,
                &["GET", KEY_N1_A],
                RespValue::Bulk {
                    val: ByteStr::from("v1"),
                },
            ),
            // EXISTS overlapping n4's replication of "v1" at 2_020_000 must NOT false-positive!
            ok_read_op(
                4,
                "n4",
                "c4",
                1,
                2_016_000,
                2_030_000,
                &["EXISTS", KEY_N1_A],
                RespValue::Int { val: 1 },
            ),
            // Post-failover GET on n4 returns "v1" -> clean!
            ok_read_op(
                5,
                "n4",
                "c4",
                2,
                3_200_000,
                3_210_000,
                &["GET", KEY_N1_A],
                RespValue::Bulk {
                    val: ByteStr::from("v1"),
                },
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            cluster_sample(1, "n1", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(2, "n2", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(3, "n3", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(4, "n4", 8_500_000, "ok", "4", "16384", "0"),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.ok,
        "clean failover and overlapping EXISTS must pass all 9 cluster invariants, got: {:?}",
        report.violations
    );
}

#[test]
fn cluster_read_monotonicity_allows_partial_internal_hdel() {
    let dir = TempDir::new().unwrap();
    build_cluster_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Primary, None),
            ("n3", InitialRole::Primary, None),
            ("n4", InitialRole::Replica, Some("n1")),
        ],
    );

    let short_exp = "1002500";
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                1,
                2,
                110_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &[
                    "HSETEX", KEY_N1_A, "PXAT", short_exp, "FIELDS", "1", "f1", "v1",
                ],
                Some((REPLID_1, 40)),
            ),
            mutate_rec(
                "n1",
                1,
                4,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["HSET", KEY_N1_A, "f2", "v2"],
                Some((REPLID_1, 80)),
            ),
            mutate_rec(
                "n1",
                1,
                5,
                2_600_000,
                MutateCause::Internal,
                None,
                None,
                &["HDEL", KEY_N1_A, "f1"],
                Some((REPLID_1, 110)),
            ),
            cc_rec(
                "n1",
                1,
                6,
                6_000_000,
                CID_1,
                NodeRole::Replica,
                Some(CID_4),
                4,
                0,
                vec![],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n2",
                1,
                2,
                110_000,
                CID_2,
                NodeRole::Primary,
                None,
                3,
                2,
                vec![(5461, 10922)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n3",
                1,
                2,
                110_000,
                CID_3,
                NodeRole::Primary,
                None,
                3,
                3,
                vec![(10923, 16383)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n4/node_trace.jsonl"),
        &[
            boot_rec("n4", 1, 1, 100_000, NodeRole::Replica, REPLID_1),
            cc_rec(
                "n4",
                1,
                2,
                110_000,
                CID_4,
                NodeRole::Replica,
                Some(CID_1),
                3,
                0,
                vec![],
            ),
            mutate_rec(
                "n4",
                1,
                3,
                1_020_000,
                MutateCause::Repl,
                None,
                None,
                &[
                    "HSETEX", KEY_N1_A, "PXAT", short_exp, "FIELDS", "1", "f1", "v1",
                ],
                Some((REPLID_1, 40)),
            ),
            mutate_rec(
                "n4",
                1,
                4,
                1_520_000,
                MutateCause::Repl,
                None,
                None,
                &["HSET", KEY_N1_A, "f2", "v2"],
                Some((REPLID_1, 80)),
            ),
            mutate_rec(
                "n4",
                1,
                5,
                2_620_000,
                MutateCause::Repl,
                None,
                None,
                &["HDEL", KEY_N1_A, "f1"],
                Some((REPLID_1, 110)),
            ),
            NodeTraceRecord {
                node_id: "n4".to_owned(),
                boot_id: 1,
                seq: 6,
                t_us: 3_000_000,
                wall_ms: 1_003_000,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                    role: NodeRole::Primary,
                    replid: REPLID_4.to_owned(),
                    repl_offset: 110,
                    replid2: REPLID_1.to_owned(),
                    second_replid_offset: 111,
                    primary_host: None,
                    primary_port: None,
                }),
            },
            cc_rec(
                "n4",
                1,
                7,
                3_010_000,
                CID_4,
                NodeRole::Primary,
                None,
                4,
                4,
                vec![(0, 5460)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_read_op(
                1,
                "n1",
                "c1",
                1,
                990_000,
                1_010_000,
                &[
                    "HSETEX", KEY_N1_A, "PXAT", short_exp, "FIELDS", "1", "f1", "v1",
                ],
                RespValue::Int { val: 1 },
            ),
            ok_read_op(
                2,
                "n1",
                "c1",
                2,
                1_490_000,
                1_510_000,
                &["HSET", KEY_N1_A, "f2", "v2"],
                RespValue::Int { val: 1 },
            ),
            // Pre-expiry read on n1 observes both f1 and f2.
            ok_read_op(
                3,
                "n1",
                "c1_r",
                1,
                1_600_000,
                1_620_000,
                &["HPEXPIRETIME", KEY_N1_A, "FIELDS", "2", "f2", "f1"],
                RespValue::Array {
                    elements: vec![
                        RespValue::Int { val: -1 },
                        RespValue::Int { val: 1_002_500 },
                    ],
                },
            ),
            // Post-failover read on n4 after partial `internal HDEL` observes f2 only -> MUST PASS!
            ok_read_op(
                4,
                "n4",
                "c4",
                1,
                3_200_000,
                3_220_000,
                &["HPEXPIRETIME", KEY_N1_A, "FIELDS", "2", "f2", "f1"],
                RespValue::Array {
                    elements: vec![RespValue::Int { val: -1 }, RespValue::Int { val: -2 }],
                },
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            cluster_sample(1, "n1", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(2, "n2", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(3, "n3", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(4, "n4", 8_500_000, "ok", "4", "16384", "0"),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.ok,
        "post-failover cluster read after partial internal HDEL must pass ClusterReadMonotonicity, got: {:?}",
        report.violations
    );
}

#[test]
fn cluster_replica_convergence_catches_stuck_empty_primary_after_failover() {
    // Regression test for Valkey #5419: after failover promotes replica `n4` to own slots
    // `0..=5460`, stale primary `n1` fails to demote and remains an empty 0-slot primary.
    // Even if `n1` cleared its dirty keys, `ClusterReplicaConvergence` must flag it because
    // live primaries (4) now exceed initial primaries (3) with an empty 0-slot primary.
    let dir = TempDir::new().unwrap();
    build_cluster_skeleton(
        dir.path(),
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Primary, None),
            ("n3", InitialRole::Primary, None),
            ("n4", InitialRole::Replica, Some("n1")),
        ],
    );
    write_jsonl::<serde_json::Value>(&dir.path().join("client_history.jsonl"), &[]);

    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                1,
                2,
                110_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            // After n4 takes over slots 0..=5460, n1 clears its slots but stays Primary (#5419).
            cc_rec(
                "n1",
                1,
                3,
                3_100_000,
                CID_1,
                NodeRole::Primary,
                None,
                4,
                1,
                vec![],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n2",
                1,
                2,
                110_000,
                CID_2,
                NodeRole::Primary,
                None,
                4,
                2,
                vec![(5461, 10922)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n3",
                1,
                2,
                110_000,
                CID_3,
                NodeRole::Primary,
                None,
                4,
                3,
                vec![(10923, 16383)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n4/node_trace.jsonl"),
        &[
            boot_rec("n4", 1, 1, 100_000, NodeRole::Replica, REPLID_1),
            cc_rec(
                "n4",
                1,
                2,
                110_000,
                CID_4,
                NodeRole::Replica,
                Some(CID_1),
                3,
                0,
                vec![],
            ),
            cc_rec(
                "n4",
                1,
                3,
                3_000_000,
                CID_4,
                NodeRole::Primary,
                None,
                4,
                4,
                vec![(0, 5460)],
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            cluster_sample(1, "n1", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(2, "n2", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(3, "n3", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(4, "n4", 8_500_000, "ok", "4", "16384", "0"),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        !report.ok,
        "expected ClusterReplicaConvergence to catch stuck empty primary n1"
    );
    assert!(
        report.violations.iter().any(|v| {
            v.invariant == "ClusterReplicaConvergence"
                && v.node_id.as_deref() == Some("n1")
                && v.evidence.get("kind").and_then(|k| k.as_str()) == Some("stuck_empty_primary")
        }),
        "expected stuck_empty_primary violation for n1, got: {:?}",
        report.violations
    );

    // Negative control: when n1 legitimately migrated all its slots to n2 (no extra primary:
    // n4 still replicates n1, total primaries == initial_primary_count == 3), must NOT flag
    // `stuck_empty_primary`.
    let dir_ok = TempDir::new().unwrap();
    build_cluster_skeleton(
        dir_ok.path(),
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Primary, None),
            ("n3", InitialRole::Primary, None),
            ("n4", InitialRole::Replica, Some("n1")),
        ],
    );
    write_jsonl::<serde_json::Value>(&dir_ok.path().join("client_history.jsonl"), &[]);
    write_jsonl(
        &dir_ok.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1),
            cc_rec(
                "n1",
                1,
                2,
                110_000,
                CID_1,
                NodeRole::Primary,
                None,
                3,
                1,
                vec![(0, 5460)],
            ),
            cc_rec(
                "n1",
                1,
                3,
                3_100_000,
                CID_1,
                NodeRole::Primary,
                None,
                4,
                1,
                vec![],
            ),
        ],
    );
    write_jsonl(
        &dir_ok.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n2",
                1,
                2,
                110_000,
                CID_2,
                NodeRole::Primary,
                None,
                4,
                2,
                vec![(0, 10922)],
            ),
        ],
    );
    write_jsonl(
        &dir_ok.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100_000, NodeRole::Primary, ZERO_REPLID),
            cc_rec(
                "n3",
                1,
                2,
                110_000,
                CID_3,
                NodeRole::Primary,
                None,
                4,
                3,
                vec![(10923, 16383)],
            ),
        ],
    );
    write_jsonl(
        &dir_ok.path().join("traces/n4/node_trace.jsonl"),
        &[
            boot_rec("n4", 1, 1, 100_000, NodeRole::Replica, REPLID_1),
            cc_rec(
                "n4",
                1,
                2,
                110_000,
                CID_4,
                NodeRole::Replica,
                Some(CID_1),
                4,
                0,
                vec![],
            ),
        ],
    );
    write_jsonl(
        &dir_ok.path().join("node_samples.jsonl"),
        &[
            cluster_sample(1, "n1", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(2, "n2", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(3, "n3", 8_500_000, "ok", "4", "16384", "0"),
            cluster_sample(4, "n4", 8_500_000, "ok", "4", "16384", "0"),
        ],
    );

    let report_ok = check_run_dir(dir_ok.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report_ok.ok,
        "legitimately emptied shard primary (no excess primary count) must pass, got: {:?}",
        report_ok.violations
    );
}
