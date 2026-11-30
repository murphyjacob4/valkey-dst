// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Unit tests and negative controls for M8 `NoFdOrEventLoopLeak` and TLS-port compatibility
//! (`tls-replication` address resolution in `ReplicationReplicaConvergence` and `MONITOR`
//! peer address matching in `NoLostVisibility`).

use dst_oracle::invariants::stock_invariants;
use dst_oracle::{check_run_dir, InvariantCategory, OracleConfig, PluginRegistry};
use dst_schema::{
    AbruptDisconnectSpec, ArgExpr, BootMode, BootstrapSpec, ByteStr, ClientHistoryRecord,
    ClientNodeEndpoint, ClientOutcome, ClientTlsSpec, ClientTrackingMode, CommandTemplate,
    DisconnectMechanism, EndpointSelector, ExplicitOpStep, ExplicitWorkerScript, FaultSchedule,
    InitialRole, KeyDataType, KeySlotSpec, KeyspaceSpec, LifecycleEvent, MutateCause, MutateRecord,
    NodeRole, NodeRoleHint, NodeSampleRecord, NodeTracePayload, NodeTraceRecord, ObserverPoolSpec,
    PipelineSpec, PreExecErrorRules, PreloadHashTagMode, PreloadSpec, QuiesceEnvelope, RangeU64,
    RedirectMode, RedirectPolicy, ReplAnchor, RespProtocolVersion, RespValue, ServerNodeSpec,
    SideEffectKind, SideEffectRecord, SimDiskEndpointSpec, SimFaultsEventKind,
    SimFaultsTraceRecord, SupervisorEventKind, SupervisorEventRecord, TemplateMode, TemplateWeight,
    TlsFaultKind, TlsFaultPoolSpec, TopologyMode, TopologySpec, TraceAofState, ValueGenSpec,
    WorkerPoolSpec, WorkerTargetPolicy, WorkloadSpec, WorkloadTiming, SCHEMA_VERSION_V1,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

const BASE_WALL_MS: i64 = 946_684_800_000;
const REPL_ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ZERO_REPLID: &str = "0000000000000000000000000000000000000000";

fn write_jsonl<T: Serialize>(path: &Path, items: &[T]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut f = File::create(path).unwrap();
    for item in items {
        serde_json::to_writer(&mut f, item).unwrap();
        f.write_all(b"\n").unwrap();
    }
}

fn run_check(dir: &Path) -> dst_oracle::CheckReport {
    check_run_dir(dir, &oracle_cfg(), &PluginRegistry::new()).unwrap()
}

fn oracle_cfg() -> OracleConfig {
    OracleConfig {
        verify_snapshots: false,
        ..OracleConfig::default()
    }
}

fn mk_boot(
    node_id: &str,
    boot_id: u32,
    t_us: u64,
    role: NodeRole,
    replid: &str,
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq: 1,
        t_us,
        wall_ms: BASE_WALL_MS + (t_us / 1_000) as i64,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            schema_version: Some(SCHEMA_VERSION_V1),
            mode: BootMode::Empty,
            run_id: format!("run-{node_id}-{boot_id}"),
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
fn mk_el_state(
    node_id: &str,
    boot_id: u32,
    seq: u64,
    t_us: u64,
    ae_registered_fds: u32,
    ae_high_priority_fds: u32,
    ae_poll_wakeups: u64,
    clients_count: u32,
    clients_to_close: u32,
    blocked_clients: u32,
    tls_pending_list_len: u32,
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq,
        t_us,
        wall_ms: BASE_WALL_MS + (t_us / 1_000) as i64,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::EventLoopState {
            ae_registered_fds,
            ae_high_priority_fds,
            ae_maxfd: ae_registered_fds.saturating_add(8) as i32,
            ae_poll_wakeups,
            clients_count,
            clients_to_close,
            clients_pending_read: 0,
            clients_pending_write: 0,
            blocked_clients,
            tls_pending_list_len,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn mk_fd_summary(
    node_id: &str,
    t_us: u64,
    open_accepted_tcp_fds: u32,
    open_connect_tcp_fds: u32,
    epoll_registered_fds: u32,
    total_accepts: u64,
    total_closes: u64,
    close_while_in_epoll_count: u64,
) -> SimFaultsTraceRecord {
    SimFaultsTraceRecord {
        t_us,
        node_id: node_id.to_owned(),
        event: SimFaultsEventKind::FdEpollSummary,
        clock: None,
        wall_ms: None,
        delta_us: None,
        ppm: None,
        start_ms: None,
        end_ms: None,
        freeze_monotonic: None,
        duration_us: None,
        src: None,
        dst: None,
        port: None,
        mode: None,
        direction: None,
        fd: None,
        open_accepted_tcp_fds: Some(open_accepted_tcp_fds),
        open_connect_tcp_fds: Some(open_connect_tcp_fds),
        epoll_registered_fds: Some(epoll_registered_fds),
        total_accepts: Some(total_accepts),
        total_closes: Some(total_closes),
        close_while_in_epoll_count: Some(close_while_in_epoll_count),
    }
}

fn mk_fd_close_while_in_epoll(
    node_id: &str,
    t_us: u64,
    fd: i32,
    epoll_registered_fds: u32,
    count: u64,
) -> SimFaultsTraceRecord {
    SimFaultsTraceRecord {
        t_us,
        node_id: node_id.to_owned(),
        event: SimFaultsEventKind::FdCloseWhileInEpoll,
        clock: None,
        wall_ms: None,
        delta_us: None,
        ppm: None,
        start_ms: None,
        end_ms: None,
        freeze_monotonic: None,
        duration_us: None,
        src: None,
        dst: None,
        port: None,
        mode: None,
        direction: None,
        fd: Some(fd),
        open_accepted_tcp_fds: None,
        open_connect_tcp_fds: None,
        epoll_registered_fds: Some(epoll_registered_fds),
        total_accepts: None,
        total_closes: None,
        close_while_in_epoll_count: Some(count),
    }
}

fn write_standalone_tls_skeleton(dir: &Path, worker_count: u32, no_quiesce: bool) {
    let mut cfg = BTreeMap::new();
    cfg.insert("appendonly".into(), vec!["no".into()]);
    cfg.insert("save".into(), vec![String::new()]);
    cfg.insert("tls-port".into(), vec!["6380".into()]);
    cfg.insert("tls-cert-file".into(), vec!["server.crt".into()]);
    cfg.insert("tls-key-file".into(), vec!["server.key".into()]);
    cfg.insert("tls-ca-cert-file".into(), vec!["ca.crt".into()]);

    let schedule = FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 8801,
        scenario: "m8_tls_unit".into(),
        topology: TopologySpec {
            mode: TopologyMode::Standalone,
            switch_latency_us: 1000,
            simdisk: SimDiskEndpointSpec {
                ip: "11.0.0.100".into(),
                data_port: 19001,
                ctrl_port: 19002,
            },
            client_ip: "11.0.0.10".into(),
            nodes: vec![ServerNodeSpec {
                node_id: "n1".into(),
                ip: "11.0.0.1".into(),
                port: 6379,
                cluster_bus_port: None,
                bandwidth_mbps: 1000,
                initial_role: InitialRole::Primary,
                initial_primary_node: None,
                initial_slots: None,
                simdisk_enabled: false,
                auto_restart_ms: Some(200),
                valkey_config: cfg,
            }],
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
        atoms: vec![],
    };

    let worker_pools = if worker_count > 0 {
        vec![WorkerPoolSpec {
            pool_id: "tls_workers".into(),
            count: worker_count,
            target: WorkerTargetPolicy::FixedNode {
                node_id: "n1".into(),
            },
            protocol: RespProtocolVersion::Resp3,
            tracking: ClientTrackingMode::Off,
            dbs: vec![0],
            db_switch_prob_pct: 0,
            pacing_us: RangeU64 {
                min: 1000,
                max: 2000,
            },
            pipeline: PipelineSpec {
                prob_pct: 0,
                min_depth: 0,
                max_depth: 0,
            },
            abrupt_disconnect: AbruptDisconnectSpec {
                prob_pct: 10,
                mechanism: DisconnectMechanism::CloseFin,
                delay_after_send_us: RangeU64 { min: 50, max: 200 },
            },
            op_timeout_ms: None,
            auth: None,
            use_tls: true,
            dynamic_multi: None,
            dynamic_eval: None,
            wire_framing: None,
            slow_reader: None,
            traffic_phases: Vec::new(),
            stateful_workflow: None,
            weights: vec![TemplateWeight {
                template_id: "get_k".into(),
                weight: 1,
            }],
        }]
    } else {
        vec![]
    };

    let explicit_worker_ops = if worker_count == 0 {
        Some(vec![ExplicitWorkerScript {
            worker_id: 0,
            target_node: "n1".into(),
            protocol: RespProtocolVersion::Resp2,
            tracking: ClientTrackingMode::Off,
            steps: vec![ExplicitOpStep::WaitUntilUs { t_us: 100 }],
        }])
    } else {
        None
    };

    let workload = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 8801,
        suite: "m8_tls_unit".into(),
        timing: WorkloadTiming {
            start_ms: 1000,
            fault_start_ms: 2500,
            fault_stop_ms: 6000,
            stop_time_ms: 9000,
            drain_lead_ms: 500,
            op_timeout_ms: 1000,
            no_quiesce,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "11.0.0.1".into(),
            port: 6379,
            tls_port: Some(6380),
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 1000,
            wait_repl_connected: false,
            wait_cluster_ok: false,
            init_commands: vec![],
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "n1".into(),
            db: 0,
            key_prefix: "p:".into(),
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
        keyspaces: vec![KeyspaceSpec {
            id: "ks".into(),
            data_type: KeyDataType::String,
            prefix: "k:".into(),
            count: 8,
            hot_key_bias_pct: 0,
            slot_spec: KeySlotSpec::Untagged,
        }],
        value_generators: BTreeMap::from([(
            "val".into(),
            ValueGenSpec::TaggedAscii {
                min_bytes: 8,
                max_bytes: 16,
            },
        )]),
        command_templates: vec![CommandTemplate {
            id: "get_k".into(),
            mode: TemplateMode::Single,
            mutates_state_hint: false,
            pipeline_eligible: true,
            argv: vec![
                ArgExpr::Lit { val: "GET".into() },
                ArgExpr::Key {
                    keyspace: "ks".into(),
                    bind: None,
                    same_slot_as: None,
                    distinct_from: None,
                },
            ],
            watch_keys: vec![],
            sub_commands: vec![],
        }],
        worker_pools,
        observer_pools: vec![],
        tls: Some(ClientTlsSpec {
            ca_cert_path: "certs/ca.crt".into(),
            client_cert_path: None,
            client_key_path: None,
            server_name: None,
        }),
        tls_fault_pools: vec![TlsFaultPoolSpec {
            pool_id: "handshake_churn".into(),
            count: 4,
            target: EndpointSelector::AllNodes,
            pacing_us: RangeU64 {
                min: 2000,
                max: 5000,
            },
            modes: vec![
                TlsFaultKind::ImmediateFin,
                TlsFaultKind::PartialClientHelloFin,
                TlsFaultKind::CorruptRecord,
                TlsFaultKind::PlaintextOnTlsPort,
                TlsFaultKind::FatalAlertMidHandshake,
            ],
            stall_ms: None,
        }],
        explicit_worker_ops,
    };

    fs::write(
        dir.join("fault_schedule.json"),
        serde_json::to_vec_pretty(&schedule).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("workload.json"),
        serde_json::to_vec_pretty(&workload).unwrap(),
    )
    .unwrap();
    write_jsonl::<ClientHistoryRecord>(
        &dir.join("client_history.jsonl"),
        &[ClientHistoryRecord {
            op_id: 100,
            attempt: 1,
            worker_id: 0,
            pipe_id: None,
            conn_id: "c_post_recovery".into(),
            wire_seq: Some(1),
            slot: None,
            target_node: "n1".into(),
            db: 0,
            invoke_us: 7_500_000,
            complete_us: Some(7_505_000),
            disconnect_us: None,
            cmd: ByteStr::from("GET"),
            args: vec![ByteStr::from("k:0")],
            sub_ops: None,
            outcome: ClientOutcome::Ok,
            reply: Some(RespValue::Nil),
            error: None,
        }],
    );
    write_jsonl::<SideEffectRecord>(&dir.join("side_effects.jsonl"), &[]);
    write_jsonl::<NodeSampleRecord>(&dir.join("node_samples.jsonl"), &[]);
}

fn leak_violation_kinds(report: &dst_oracle::CheckReport) -> Vec<String> {
    report
        .violations
        .iter()
        .filter(|v| v.invariant == "NoFdOrEventLoopLeak")
        .filter_map(|v| {
            v.evidence
                .get("kind")
                .and_then(|k| k.as_str())
                .map(ToOwned::to_owned)
        })
        .collect()
}

#[test]
fn stock_invariants_includes_no_fd_or_eventloop_leak() {
    let inv = stock_invariants()
        .into_iter()
        .find(|i| i.name() == "NoFdOrEventLoopLeak")
        .expect("NoFdOrEventLoopLeak must be registered in stock_invariants()");
    assert_eq!(inv.category(), InvariantCategory::Safety);
}

#[test]
fn clean_standalone_high_churn_tls_passes_post_shutdown_and_drain_window() {
    // Regime 1: Post-shutdown (t_us >= stop_time_us + 50ms = 9_050_000): all 500 accepts closed.
    let dir1 = TempDir::new().unwrap();
    write_standalone_tls_skeleton(dir1.path(), 4, false);
    write_jsonl(
        &dir1.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            mk_el_state("n1", 1, 3, 8_600_000, 7, 0, 4200, 4, 0, 0, 0),
            mk_el_state("n1", 1, 4, 8_850_000, 7, 0, 4212, 4, 0, 0, 0),
            mk_el_state("n1", 1, 5, 9_150_000, 3, 0, 4225, 0, 0, 0, 0),
        ],
    );
    write_jsonl(
        &dir1.path().join("traces/n1/simfaults_trace.jsonl"),
        &[
            mk_fd_summary("n1", 150_000, 0, 0, 3, 0, 0, 0),
            mk_fd_summary("n1", 9_150_000, 0, 0, 3, 500, 500, 0),
        ],
    );
    let rep1 = run_check(dir1.path());
    assert!(
        rep1.violations.is_empty(),
        "clean post-shutdown TLS run should have zero violations, got: {:?}",
        rep1.violations
    );

    // Regime 2: Final sample falls in drain window (8_500_000 <= t_us < 9_050_000) while 4
    // persistent TLS workers remain open; all 496 churned attacker FDs are closed.
    let dir2 = TempDir::new().unwrap();
    write_standalone_tls_skeleton(dir2.path(), 4, false);
    write_jsonl(
        &dir2.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            mk_el_state("n1", 1, 3, 8_600_000, 7, 0, 4200, 4, 0, 0, 0),
            mk_el_state("n1", 1, 4, 8_950_000, 7, 0, 4215, 4, 0, 0, 0),
        ],
    );
    write_jsonl(
        &dir2.path().join("traces/n1/simfaults_trace.jsonl"),
        &[
            mk_fd_summary("n1", 150_000, 0, 0, 3, 0, 0, 0),
            mk_fd_summary("n1", 8_950_000, 4, 0, 7, 500, 496, 0),
        ],
    );
    let rep2 = run_check(dir2.path());
    assert!(
        rep2.violations.is_empty(),
        "clean drain-window TLS run should have zero violations, got: {:?}",
        rep2.violations
    );
}

#[test]
fn drain_window_active_blocking_op_does_not_false_positive_blocked_clients() {
    let dir = TempDir::new().unwrap();
    write_standalone_tls_skeleton(dir.path(), 2, false);
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            mk_el_state("n1", 1, 3, 8_900_000, 5, 0, 300, 2, 0, 1, 0),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[ClientHistoryRecord {
            op_id: 1,
            attempt: 1,
            worker_id: 0,
            pipe_id: None,
            conn_id: "c0".into(),
            wire_seq: Some(1),
            slot: None,
            target_node: "n1".into(),
            db: 0,
            invoke_us: 8_400_000,
            complete_us: Some(9_000_000),
            disconnect_us: None,
            cmd: ByteStr::from("BLPOP"),
            args: vec![ByteStr::from("list:1"), ByteStr::from("2")],
            sub_ops: None,
            outcome: ClientOutcome::Ok,
            reply: Some(RespValue::Nil),
            error: None,
        }],
    );

    let rep = run_check(dir.path());
    assert!(
        leak_violation_kinds(&rep).is_empty(),
        "active BLPOP in drain window must not trigger stuck_blocked_clients, got: {:?}",
        rep.violations
    );
}

#[test]
fn negctl_fd_close_while_in_epoll_immediate_and_summary_fallback() {
    // Case A: Explicit `FdCloseWhileInEpoll` event (even on `no_quiesce = true` run!).
    let dir_a = TempDir::new().unwrap();
    write_standalone_tls_skeleton(dir_a.path(), 2, true);
    write_jsonl(
        &dir_a.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            // Intentionally elevated open FDs on `no_quiesce=true`: Part B must be skipped!
            mk_el_state("n1", 1, 3, 8_950_000, 40, 0, 500, 30, 0, 0, 0),
        ],
    );
    write_jsonl(
        &dir_a.path().join("traces/n1/simfaults_trace.jsonl"),
        &[
            mk_fd_summary("n1", 150_000, 0, 0, 3, 0, 0, 0),
            mk_fd_close_while_in_epoll("n1", 3_500_000, 17, 6, 1),
            mk_fd_summary("n1", 8_950_000, 30, 0, 33, 500, 470, 1),
        ],
    );
    let rep_a = run_check(dir_a.path());
    let kinds_a = leak_violation_kinds(&rep_a);
    assert_eq!(
        kinds_a,
        vec!["fd_close_while_in_epoll".to_owned()],
        "no_quiesce run must catch fd_close_while_in_epoll and skip Part B/C, got: {:?}",
        rep_a.violations
    );

    // Case B: Non-zero `close_while_in_epoll_count` in `FdEpollSummary` without explicit event.
    let dir_b = TempDir::new().unwrap();
    write_standalone_tls_skeleton(dir_b.path(), 2, false);
    write_jsonl(
        &dir_b.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            mk_el_state("n1", 1, 3, 9_150_000, 3, 0, 100, 0, 0, 0, 0),
        ],
    );
    write_jsonl(
        &dir_b.path().join("traces/n1/simfaults_trace.jsonl"),
        &[
            mk_fd_summary("n1", 150_000, 0, 0, 3, 0, 0, 0),
            mk_fd_summary("n1", 9_150_000, 0, 0, 3, 500, 500, 2),
        ],
    );
    let rep_b = run_check(dir_b.path());
    assert_eq!(
        leak_violation_kinds(&rep_b),
        vec!["fd_close_while_in_epoll".to_owned()],
        "summary fallback must still catch close_while_in_epoll_count > 0, got: {:?}",
        rep_b.violations
    );
}

#[test]
fn negctl_leaked_accepted_tcp_fds_and_clients() {
    let dir = TempDir::new().unwrap();
    write_standalone_tls_skeleton(dir.path(), 2, false);
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            // Post-shutdown: 15 leaked clients still present (`expected_max = 2`).
            mk_el_state("n1", 1, 3, 9_150_000, 3, 0, 500, 15, 0, 0, 0),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n1/simfaults_trace.jsonl"),
        &[
            mk_fd_summary("n1", 150_000, 0, 0, 3, 0, 0, 0),
            // 500 accepts, only 485 closes -> 15 leaked accepted TCP FDs (`expected_max = 2`).
            mk_fd_summary("n1", 9_150_000, 15, 0, 3, 500, 485, 0),
        ],
    );
    let rep = run_check(dir.path());
    let kinds = leak_violation_kinds(&rep);
    assert!(
        kinds.contains(&"leaked_accepted_tcp_fds".to_owned()),
        "expected leaked_accepted_tcp_fds, got: {kinds:?}"
    );
    assert!(
        kinds.contains(&"leaked_clients".to_owned()),
        "expected leaked_clients, got: {kinds:?}"
    );
}

#[test]
fn negctl_leaked_ae_epoll_and_high_priority_fds() {
    let dir = TempDir::new().unwrap();
    write_standalone_tls_skeleton(dir.path(), 2, false);
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            // Leaked ae_registered_fds=25 (baseline=3, max=9) and ae_high_priority_fds=6 (max=2).
            mk_el_state("n1", 1, 3, 9_150_000, 25, 6, 400, 0, 0, 0, 0),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n1/simfaults_trace.jsonl"),
        &[
            mk_fd_summary("n1", 150_000, 0, 0, 3, 0, 0, 0),
            // Kernel epoll still has 25 registered FDs (baseline=3, max=9).
            mk_fd_summary("n1", 9_150_000, 0, 0, 25, 200, 200, 0),
        ],
    );
    let rep = run_check(dir.path());
    let kinds = leak_violation_kinds(&rep);
    assert!(
        kinds.contains(&"leaked_ae_registered_fds".to_owned()),
        "expected leaked_ae_registered_fds, got: {kinds:?}"
    );
    assert!(
        kinds.contains(&"leaked_ae_high_priority_fds".to_owned()),
        "expected leaked_ae_high_priority_fds, got: {kinds:?}"
    );
    assert!(
        kinds.contains(&"leaked_epoll_registered_fds".to_owned()),
        "expected leaked_epoll_registered_fds, got: {kinds:?}"
    );
}

#[test]
fn negctl_stuck_tls_pending_list_clients_to_close_and_blocked_clients() {
    let dir = TempDir::new().unwrap();
    write_standalone_tls_skeleton(dir.path(), 2, false);
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            // Post-shutdown: clients_to_close=1, blocked_clients=1, tls_pending_list_len=2.
            mk_el_state("n1", 1, 3, 9_150_000, 3, 0, 300, 0, 1, 1, 2),
        ],
    );
    let rep = run_check(dir.path());
    let kinds = leak_violation_kinds(&rep);
    assert!(
        kinds.contains(&"stuck_clients_to_close".to_owned()),
        "expected stuck_clients_to_close, got: {kinds:?}"
    );
    assert!(
        kinds.contains(&"stuck_tls_pending_list".to_owned()),
        "expected stuck_tls_pending_list, got: {kinds:?}"
    );
    assert!(
        kinds.contains(&"stuck_blocked_clients".to_owned()),
        "expected stuck_blocked_clients, got: {kinds:?}"
    );
}

#[test]
fn negctl_post_quiesce_eventloop_busy_spin_and_active_op_exemption() {
    // Busy-spin during idle quiesce: delta=3500 over 250ms => 14,000 wakeups/s (> 2000/s).
    let dir_spin = TempDir::new().unwrap();
    write_standalone_tls_skeleton(dir_spin.path(), 2, false);
    write_jsonl(
        &dir_spin.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            mk_el_state("n1", 1, 3, 8_600_000, 5, 0, 1_000, 2, 0, 0, 0),
            mk_el_state("n1", 1, 4, 8_850_000, 5, 0, 4_500, 2, 0, 0, 0),
            mk_el_state("n1", 1, 5, 9_100_000, 3, 0, 4_510, 0, 0, 0, 0),
        ],
    );
    let rep_spin = run_check(dir_spin.path());
    assert_eq!(
        leak_violation_kinds(&rep_spin),
        vec!["eventloop_busy_spin".to_owned()],
        "expected single eventloop_busy_spin violation, got: {:?}",
        rep_spin.violations
    );

    // Same wakeup delta when a client op overlaps the window must NOT false-positive.
    let dir_busy_ok = TempDir::new().unwrap();
    write_standalone_tls_skeleton(dir_busy_ok.path(), 2, false);
    write_jsonl(
        &dir_busy_ok.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            mk_el_state("n1", 1, 3, 8_600_000, 5, 0, 1_000, 2, 0, 0, 0),
            mk_el_state("n1", 1, 4, 8_850_000, 5, 0, 4_500, 2, 0, 0, 0),
            mk_el_state("n1", 1, 5, 9_100_000, 3, 0, 4_510, 0, 0, 0, 0),
        ],
    );
    write_jsonl(
        &dir_busy_ok.path().join("client_history.jsonl"),
        &[ClientHistoryRecord {
            op_id: 1,
            attempt: 1,
            worker_id: 0,
            pipe_id: None,
            conn_id: "c0".into(),
            wire_seq: Some(1),
            slot: None,
            target_node: "n1".into(),
            db: 0,
            invoke_us: 8_650_000,
            complete_us: Some(8_700_000),
            disconnect_us: None,
            cmd: ByteStr::from("GET"),
            args: vec![ByteStr::from("k:1")],
            sub_ops: None,
            outcome: ClientOutcome::Ok,
            reply: Some(RespValue::Nil),
            error: None,
        }],
    );
    let rep_ok = run_check(dir_busy_ok.path());
    assert!(
        leak_violation_kinds(&rep_ok).is_empty(),
        "overlapping client op should exempt wakeup window, got: {:?}",
        rep_ok.violations
    );
}

#[test]
fn rebooted_node_uses_final_boot_baseline_and_ignores_pre_crash_summary() {
    let dir = TempDir::new().unwrap();
    write_standalone_tls_skeleton(dir.path(), 2, false);
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            // Boot 1 had high counts right before scheduled crash at 4_000_000.
            mk_el_state("n1", 1, 3, 3_900_000, 50, 0, 90_000, 40, 2, 0, 3),
            // Boot 2 starts clean at 4_200_000 and converges post-shutdown.
            mk_boot("n1", 2, 4_200_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 2, 2, 4_200_100, 3, 0, 1, 0, 0, 0, 0),
            mk_el_state("n1", 2, 3, 9_150_000, 3, 0, 200, 0, 0, 0, 0),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n1/supervisor_events.jsonl"),
        &[
            SupervisorEventRecord {
                t_us: 90_000,
                node_id: "n1".into(),
                boot_id: 1,
                event: SupervisorEventKind::BootSpawn,
                pid: 1001,
                expected: true,
                exit_code: None,
                signal: None,
                crash_id: None,
            },
            SupervisorEventRecord {
                t_us: 4_000_000,
                node_id: "n1".into(),
                boot_id: 1,
                event: SupervisorEventKind::ScheduledCrash,
                pid: 1001,
                expected: true,
                exit_code: None,
                signal: Some(9),
                crash_id: Some(1),
            },
            SupervisorEventRecord {
                t_us: 4_190_000,
                node_id: "n1".into(),
                boot_id: 2,
                event: SupervisorEventKind::BootSpawn,
                pid: 1002,
                expected: true,
                exit_code: None,
                signal: None,
                crash_id: None,
            },
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n1/simfaults_trace.jsonl"),
        &[
            // Pre-crash boot 1 summary (must be ignored by Part B for boot 2).
            mk_fd_summary("n1", 3_900_000, 40, 0, 43, 100, 60, 0),
            // Clean boot 2 summaries.
            mk_fd_summary("n1", 4_250_000, 0, 0, 3, 0, 0, 0),
            mk_fd_summary("n1", 9_150_000, 0, 0, 3, 80, 80, 0),
        ],
    );
    let rep = run_check(dir.path());
    assert!(
        rep.violations.is_empty(),
        "rebooted clean boot_id=2 must ignore pre-crash boot_id=1 counts, got: {:?}",
        rep.violations
    );
}

#[test]
fn tls_replication_port_6380_converges_and_matches_monitor_peer_addr() {
    let dir = TempDir::new().unwrap();
    let mut cfg_p = BTreeMap::new();
    cfg_p.insert("appendonly".into(), vec!["no".into()]);
    cfg_p.insert("save".into(), vec![String::new()]);
    cfg_p.insert("tls-port".into(), vec!["6380".into()]);
    cfg_p.insert("tls-replication".into(), vec!["yes".into()]);

    let mut cfg_r = cfg_p.clone();
    cfg_r.insert("replicaof".into(), vec!["11.0.0.1 6380".into()]);

    let schedule = FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 8802,
        scenario: "m8_tls_repl_unit".into(),
        topology: TopologySpec {
            mode: TopologyMode::Replication,
            switch_latency_us: 1000,
            simdisk: SimDiskEndpointSpec {
                ip: "11.0.0.100".into(),
                data_port: 19001,
                ctrl_port: 19002,
            },
            client_ip: "11.0.0.10".into(),
            nodes: vec![
                ServerNodeSpec {
                    node_id: "n1".into(),
                    ip: "11.0.0.1".into(),
                    port: 6379,
                    cluster_bus_port: None,
                    bandwidth_mbps: 1000,
                    initial_role: InitialRole::Primary,
                    initial_primary_node: None,
                    initial_slots: None,
                    simdisk_enabled: false,
                    auto_restart_ms: Some(200),
                    valkey_config: cfg_p,
                },
                ServerNodeSpec {
                    node_id: "n2".into(),
                    ip: "11.0.0.2".into(),
                    port: 6379,
                    cluster_bus_port: None,
                    bandwidth_mbps: 1000,
                    initial_role: InitialRole::Replica,
                    initial_primary_node: Some("n1".into()),
                    initial_slots: None,
                    simdisk_enabled: false,
                    auto_restart_ms: Some(200),
                    valkey_config: cfg_r,
                },
            ],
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

    let workload = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 8802,
        suite: "m8_tls_repl_unit".into(),
        timing: WorkloadTiming {
            start_ms: 1000,
            fault_start_ms: 2500,
            fault_stop_ms: 6000,
            stop_time_ms: 9000,
            drain_lead_ms: 200,
            op_timeout_ms: 1000,
            no_quiesce: false,
        },
        nodes: vec![
            ClientNodeEndpoint {
                node_id: "n1".into(),
                ip: "11.0.0.1".into(),
                port: 6379,
                tls_port: Some(6380),
                role_hint: NodeRoleHint::Primary,
            },
            ClientNodeEndpoint {
                node_id: "n2".into(),
                ip: "11.0.0.2".into(),
                port: 6379,
                tls_port: Some(6380),
                role_hint: NodeRoleHint::Replica,
            },
        ],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 1000,
            wait_repl_connected: true,
            wait_cluster_ok: false,
            init_commands: vec![],
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "n1".into(),
            db: 0,
            key_prefix: "p:".into(),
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
        observer_pools: vec![ObserverPoolSpec::Monitor {
            observer_id: "mon_n2".into(),
            target: EndpointSelector::Node {
                node_id: "n2".into(),
            },
        }],
        tls: Some(ClientTlsSpec {
            ca_cert_path: "certs/ca.crt".into(),
            client_cert_path: None,
            client_key_path: None,
            server_name: None,
        }),
        tls_fault_pools: vec![],
        explicit_worker_ops: Some(vec![ExplicitWorkerScript {
            worker_id: 0,
            target_node: "n1".into(),
            protocol: RespProtocolVersion::Resp2,
            tracking: ClientTrackingMode::Off,
            steps: vec![ExplicitOpStep::Single {
                argv: vec!["SET".into(), "k:tls".into(), "v1".into()],
                mutates_hint: true,
            }],
        }]),
    };

    fs::write(
        dir.path().join("fault_schedule.json"),
        serde_json::to_vec_pretty(&schedule).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.path().join("workload.json"),
        serde_json::to_vec_pretty(&workload).unwrap(),
    )
    .unwrap();

    // Primary n1 executes SET k:tls v1; replica n2 applies it via TLS replication (port 6380).
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            mk_boot("n1", 1, 100_000, NodeRole::Primary, REPL_ID_A),
            mk_el_state("n1", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            NodeTraceRecord {
                node_id: "n1".into(),
                boot_id: 1,
                seq: 3,
                t_us: 2_000_000,
                wall_ms: BASE_WALL_MS + 2_000,
                payload: NodeTracePayload::Mutate(MutateRecord {
                    conn_id: Some("c0".into()),
                    wire_seq: Some(1),
                    tx_index: 0,
                    cause: MutateCause::Client,
                    db: 0,
                    slot: -1,
                    argv: vec![
                        ByteStr::from("SET"),
                        ByteStr::from("k:tls"),
                        ByteStr::from("v1"),
                    ],
                    aof: None,
                    repl: Some(ReplAnchor {
                        replid: REPL_ID_A.into(),
                        end_off: 40,
                    }),
                    migration_job: None,
                }),
            },
            // Post-shutdown: 1 replica link (AE_HIGH_PRIORITY = 1).
            mk_el_state("n1", 1, 4, 9_150_000, 4, 1, 400, 1, 0, 0, 0),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            mk_boot("n2", 1, 100_000, NodeRole::Replica, REPL_ID_A),
            mk_el_state("n2", 1, 2, 100_100, 3, 0, 1, 0, 0, 0, 0),
            NodeTraceRecord {
                node_id: "n2".into(),
                boot_id: 1,
                seq: 3,
                t_us: 2_005_000,
                wall_ms: BASE_WALL_MS + 2_005,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                    primary_replid: REPL_ID_A.into(),
                    primary_initial_offset: 0,
                    full_sync: true,
                }),
            },
            NodeTraceRecord {
                node_id: "n2".into(),
                boot_id: 1,
                seq: 4,
                t_us: 2_010_000,
                wall_ms: BASE_WALL_MS + 2_010,
                payload: NodeTracePayload::Mutate(MutateRecord {
                    conn_id: None,
                    wire_seq: None,
                    tx_index: 0,
                    cause: MutateCause::Repl,
                    db: 0,
                    slot: -1,
                    argv: vec![
                        ByteStr::from("SET"),
                        ByteStr::from("k:tls"),
                        ByteStr::from("v1"),
                    ],
                    aof: None,
                    repl: Some(ReplAnchor {
                        replid: REPL_ID_A.into(),
                        end_off: 40,
                    }),
                    migration_job: None,
                }),
            },
            mk_el_state("n2", 1, 5, 9_150_000, 4, 1, 400, 1, 0, 0, 0),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n1/simfaults_trace.jsonl"),
        &[
            mk_fd_summary("n1", 150_000, 0, 0, 3, 0, 0, 0),
            mk_fd_summary("n1", 9_150_000, 1, 0, 4, 120, 119, 0),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/simfaults_trace.jsonl"),
        &[
            mk_fd_summary("n2", 150_000, 0, 0, 3, 0, 0, 0),
            mk_fd_summary("n2", 9_150_000, 0, 1, 4, 20, 20, 0),
        ],
    );
    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[ClientHistoryRecord {
            op_id: 1,
            attempt: 1,
            worker_id: 0,
            pipe_id: None,
            conn_id: "c0".into(),
            wire_seq: Some(1),
            slot: None,
            target_node: "n1".into(),
            db: 0,
            invoke_us: 1_995_000,
            complete_us: Some(2_002_000),
            disconnect_us: None,
            cmd: ByteStr::from("SET"),
            args: vec![ByteStr::from("k:tls"), ByteStr::from("v1")],
            sub_ops: None,
            outcome: ClientOutcome::Ok,
            reply: Some(RespValue::Status {
                val: ByteStr::from("OK"),
            }),
            error: None,
        }],
    );
    // MONITOR on n2 reports peer replication from primary's TLS port 11.0.0.1:6380.
    write_jsonl(
        &dir.path().join("side_effects.jsonl"),
        &[SideEffectRecord {
            seq: 1,
            recv_us: 2_012_000,
            observer_id: "mon_n2".into(),
            node_id: "n2".into(),
            conn_id: "obs_n2".into(),
            kind: SideEffectKind::Monitor {
                server_ts_raw: "946684802.010000".into(),
                db: 0,
                client_addr: "11.0.0.1:6380".into(),
                argv: vec![
                    ByteStr::from("SET"),
                    ByteStr::from("k:tls"),
                    ByteStr::from("v1"),
                ],
            },
        }],
    );
    // INFO samples report n2 connected to n1's TLS port 6380.
    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            NodeSampleRecord {
                seq: 1,
                node_id: "n1".into(),
                invoke_us: 8_900_000,
                t_us: 8_901_000,
                reachable: true,
                error: None,
                fields: BTreeMap::from([
                    ("role".into(), "master".into()),
                    ("connected_slaves".into(), "1".into()),
                    ("master_repl_offset".into(), "40".into()),
                ]),
            },
            NodeSampleRecord {
                seq: 2,
                node_id: "n2".into(),
                invoke_us: 8_900_000,
                t_us: 8_901_000,
                reachable: true,
                error: None,
                fields: BTreeMap::from([
                    ("role".into(), "slave".into()),
                    ("master_host".into(), "11.0.0.1".into()),
                    ("master_port".into(), "6380".into()),
                    ("master_link_status".into(), "up".into()),
                    ("slave_repl_offset".into(), "40".into()),
                ]),
            },
        ],
    );

    let rep = run_check(dir.path());
    assert!(
        rep.violations.is_empty(),
        "tls-replication port 6380 run must pass all invariants cleanly, got: {:?}",
        rep.violations
    );
}
