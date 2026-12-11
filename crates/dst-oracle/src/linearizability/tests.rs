// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

use super::*;
use crate::clock::{ClockModel, SHADOW_EPOCH_MS};
use crate::durability::reconstruct_nodes;
use dst_schema::{
    BootMode, BootstrapSpec, ClientNodeEndpoint, FaultSchedule, InitialRole, LifecycleEvent,
    MutateRecord, NodeRole, NodeRoleHint, NodeTracePayload, NodeTraceRecord, PreExecErrorRules,
    PreloadSpec, QuiesceEnvelope, ServerNodeSpec, SimDiskEndpointSpec, SubOpRecord, TopologyMode,
    TopologySpec, TraceAofState, WorkloadSpec, WorkloadTiming,
};
use std::path::PathBuf;

fn mk_run(maxmemory: Option<&str>) -> LoadedRun {
    let mut valkey_config = BTreeMap::new();
    valkey_config.insert("appendonly".into(), vec!["no".into()]);
    if let Some(mm) = maxmemory {
        valkey_config.insert("maxmemory".into(), vec![mm.to_owned()]);
    }
    let workload = WorkloadSpec {
        schema_version: 1,
        seed: 1,
        suite: "unit".into(),
        timing: WorkloadTiming {
            start_ms: 0,
            fault_start_ms: 100,
            fault_stop_ms: 500,
            stop_time_ms: 1000,
            drain_lead_ms: 100,
            op_timeout_ms: 500,
            no_quiesce: false,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "11.0.0.1".into(),
            port: 6379,
            tls_port: None,
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 5000,
            wait_repl_connected: false,
            init_commands: vec![],
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "n1".into(),
            db: 0,
            key_prefix: "p:".into(),
            key_count: 0,
            value_bytes: 16,
            trigger_bgrewriteaof_min_bytes: None,
            stop_on_oom: false,
        },
        preexec_error_rules: PreExecErrorRules::default_v1(),
        keyspaces: vec![],
        value_generators: BTreeMap::new(),
        command_templates: vec![],
        worker_pools: vec![],
        observer_pools: vec![],
        tls: None,
        tls_fault_pools: vec![],
        explicit_worker_ops: None,
    };
    let schedule = FaultSchedule {
        schema_version: 1,
        seed: 1,
        scenario: "unit".into(),
        topology: TopologySpec {
            mode: TopologyMode::Standalone,
            switch_latency_us: 1000,
            simdisk: SimDiskEndpointSpec {
                ip: "11.0.0.100".into(),
                data_port: 19001,
                ctrl_port: 19002,
            },
            client_ip: "11.0.0.200".into(),
            nodes: vec![ServerNodeSpec {
                node_id: "n1".into(),
                ip: "11.0.0.1".into(),
                port: 6379,
                bandwidth_mbps: 1000,
                initial_role: InitialRole::Primary,
                initial_primary_node: None,
                simdisk_enabled: false,
                auto_restart_ms: None,
                valkey_config,
            }],
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: 100,
            fault_stop_ms: 500,
            settle_ms: 100,
            quiesce_lead_ms: 100,
            liveness_bound_ms: 500,
            liveness_sustain_ms: 100,
            stop_time_ms: 1000,
            no_quiesce: false,
        },
        expected_violations: vec![],
        sometimes_assertions: vec![],
        atoms: vec![],
    };
    LoadedRun {
        run_dir: PathBuf::from("/tmp/lin-unit"),
        workload,
        schedule,
        client_ops: vec![],
        node_traces: BTreeMap::new(),
        simdisk_events: vec![],
        side_effects: vec![],
        node_samples: BTreeMap::new(),
        supervisor_events: BTreeMap::new(),
        simfaults_traces: BTreeMap::new(),
        director_trace: vec![],
        snapshots: BTreeMap::new(),
        server_stderr_paths: BTreeMap::new(),
        history_issues: vec![],
    }
}

fn mk_boot(t_us: u64) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: "n1".into(),
        boot_id: 1,
        seq: 1,
        t_us,
        wall_ms: SHADOW_EPOCH_MS + (t_us / 1000) as i64,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            schema_version: Some(1),
            mode: BootMode::Empty,
            run_id: "run1".into(),
            role: NodeRole::Primary,
            aof_state: TraceAofState::Off,
            replid: "repl-1".into(),
            repl_offset: 0,
            replid2: "0".repeat(40),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![],
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn mk_trace_mutate(
    seq: u64,
    t_us: u64,
    tx_index: u32,
    cause: MutateCause,
    conn_id: Option<&str>,
    wire_seq: Option<u64>,
    argv: &[&str],
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: "n1".into(),
        boot_id: 1,
        seq,
        t_us,
        wall_ms: SHADOW_EPOCH_MS + (t_us / 1000) as i64,
        payload: NodeTracePayload::Mutate(MutateRecord {
            conn_id: conn_id.map(str::to_owned),
            wire_seq,
            tx_index,
            cause,
            db: 0,
            slot: 0,
            argv: argv.iter().map(|&s| ByteStr::from(s)).collect(),
            aof: None,
            repl: None,
            migration_job: None,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn mk_op(
    op_id: u64,
    conn_id: &str,
    wire_seq: u64,
    cmd: &str,
    args: &[&str],
    outcome: ClientOutcome,
    reply: Option<RespValue>,
    invoke_us: u64,
    complete_us: Option<u64>,
) -> ClientHistoryRecord {
    ClientHistoryRecord {
        op_id,
        attempt: 1,
        worker_id: 0,
        pipe_id: None,
        target_node: "n1".into(),
        conn_id: conn_id.to_owned(),
        wire_seq: Some(wire_seq),
        db: 0,
        cmd: ByteStr::from(cmd),
        args: args.iter().map(|&s| ByteStr::from(s)).collect(),
        sub_ops: None,
        outcome,
        error: None,
        reply,
        invoke_us,
        complete_us,
        disconnect_us: None,
    }
}

fn ok_status() -> RespValue {
    RespValue::Status {
        val: ByteStr::from("OK"),
    }
}

fn bulk(s: &str) -> RespValue {
    RespValue::Bulk {
        val: ByteStr::from(s),
    }
}

fn run_solver(run: &LoadedRun) -> LinearizabilitySolution {
    let clock = ClockModel::empty();
    let dur = reconstruct_nodes(run, &clock, &[]);
    solve_linearizability(run, &clock, &dur.nodes, &[])
}

#[test]
fn exact_wire_match_aba_cycle_and_stale_read_detection() {
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "k", "v1"],
            ),
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["SET", "k", "v2"],
            ),
            mk_trace_mutate(
                4,
                300,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &["SET", "k", "v1"],
            ),
        ],
    );
    run.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "SET",
            &["k", "v1"],
            ClientOutcome::Ok,
            Some(ok_status()),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c1",
            2,
            "SET",
            &["k", "v2"],
            ClientOutcome::Ok,
            Some(ok_status()),
            190,
            Some(210),
        ),
        mk_op(
            3,
            "c1",
            3,
            "SET",
            &["k", "v1"],
            ClientOutcome::Ok,
            Some(ok_status()),
            290,
            Some(310),
        ),
        // ABA read: started after SET v2 completed (210), saw v1 -> cleanly linearizes at state 3!
        mk_op(
            4,
            "c2",
            1,
            "GET",
            &["k"],
            ClientOutcome::Ok,
            Some(bulk("v1")),
            220,
            Some(320),
        ),
    ];
    let sol = run_solver(&run);
    assert!(sol.violations.is_empty(), "{:?}", sol.violations);
    assert_eq!(sol.lin_point_by_attempt.get(&(4, 1)), Some(&3));
    assert_eq!(
        sol.read_source_eu_by_op.get(&4),
        Some(&ExecutionUnitId {
            node_id: "n1".into(),
            boot_id: 1,
            eu_idx: 2,
        })
    );

    // Now add a stale read returning "v2" strictly AFTER SET k v1 completed (310 < 350).
    run.client_ops.push(mk_op(
        5,
        "c2",
        2,
        "GET",
        &["k"],
        ClientOutcome::Ok,
        Some(bulk("v2")),
        350,
        Some(360),
    ));
    let sol2 = run_solver(&run);
    assert!(
        sol2.violations
            .iter()
            .any(|v| v.invariant == "Linearizable" && v.op_id == Some(5)),
        "expected stale read violation on op 5, got {:?}",
        sol2.violations
    );
}

#[test]
fn failed_op_executed_and_acked_write_missing_fail() {
    // Case 1: Failed op present in node_trace.
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "k", "v1"],
            ),
        ],
    );
    run.client_ops = vec![mk_op(
        1,
        "c1",
        1,
        "SET",
        &["k", "v1"],
        ClientOutcome::Failed,
        None,
        90,
        Some(110),
    )];
    let sol = run_solver(&run);
    assert!(sol
        .violations
        .iter()
        .any(|v| v.invariant == "Linearizable" && v.op_id == Some(1)));

    // Case 2: Ok write missing from node_trace.
    let mut run2 = mk_run(None);
    run2.node_traces.insert("n1".into(), vec![mk_boot(0)]);
    run2.client_ops = vec![mk_op(
        7,
        "c1",
        1,
        "SET",
        &["k", "v1"],
        ClientOutcome::Ok,
        Some(ok_status()),
        90,
        Some(110),
    )];
    let sol2 = run_solver(&run2);
    assert!(sol2
        .violations
        .iter()
        .any(|v| v.invariant == "Linearizable" && v.op_id == Some(7)));
}

#[test]
fn blind_spot5_phantom_client_del_under_maxmemory_vs_valid_internal_del() {
    // Phantom cause=client DEL under maxmemory > 0 MUST fail Linearizable (Blind Spot #5)!
    let mut run = mk_run(Some("1048576"));
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "k", "v1"],
            ),
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Client,
                Some("c_phantom"),
                Some(99),
                &["DEL", "k"],
            ),
        ],
    );
    run.client_ops = vec![mk_op(
        1,
        "c1",
        1,
        "SET",
        &["k", "v1"],
        ClientOutcome::Ok,
        Some(ok_status()),
        90,
        Some(110),
    )];
    let sol = run_solver(&run);
    assert!(
        sol.violations.iter().any(|v| {
            v.invariant == "Linearizable"
                && v.eu_id
                    == Some(ExecutionUnitId {
                        node_id: "n1".into(),
                        boot_id: 1,
                        eu_idx: 1,
                    })
        }),
        "phantom cause=client DEL must fail even with maxmemory > 0: {:?}",
        sol.violations
    );

    // Valid cause=internal maxmemory eviction passes!
    let mut run_evict = mk_run(Some("1048576"));
    run_evict.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "k", "v1"],
            ),
            mk_trace_mutate(3, 200, 0, MutateCause::Internal, None, None, &["DEL", "k"]),
        ],
    );
    run_evict.client_ops = vec![mk_op(
        1,
        "c1",
        1,
        "SET",
        &["k", "v1"],
        ClientOutcome::Ok,
        Some(ok_status()),
        90,
        Some(110),
    )];
    let sol_evict = run_solver(&run_evict);
    assert!(
        sol_evict.violations.is_empty(),
        "{:?}",
        sol_evict.violations
    );

    // Valid cause=internal TTL expiry passes even when maxmemory == 0!
    let exp_ms = (SHADOW_EPOCH_MS + 150).to_string();
    let mut run_ttl = mk_run(None);
    run_ttl.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100_000,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "k", "v1", "PXAT", &exp_ms],
            ),
            mk_trace_mutate(
                3,
                200_000,
                0,
                MutateCause::Internal,
                None,
                None,
                &["DEL", "k"],
            ),
        ],
    );
    run_ttl.client_ops = vec![mk_op(
        1,
        "c1",
        1,
        "SET",
        &["k", "v1", "PXAT", &exp_ms],
        ClientOutcome::Ok,
        Some(ok_status()),
        90_000,
        Some(110_000),
    )];
    let sol_ttl = run_solver(&run_ttl);
    assert!(sol_ttl.violations.is_empty(), "{:?}", sol_ttl.violations);

    // Uncorroborated cause=internal DEL on persistent key with maxmemory == 0 MUST fail!
    let mut run_bad_int = mk_run(None);
    run_bad_int.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "k", "v1"],
            ),
            mk_trace_mutate(3, 200, 0, MutateCause::Internal, None, None, &["DEL", "k"]),
        ],
    );
    run_bad_int.client_ops = vec![mk_op(
        1,
        "c1",
        1,
        "SET",
        &["k", "v1"],
        ClientOutcome::Ok,
        Some(ok_status()),
        90,
        Some(110),
    )];
    let sol_bad_int = run_solver(&run_bad_int);
    assert!(
        sol_bad_int
            .violations
            .iter()
            .any(|v| v.invariant == "Linearizable"),
        "uncorroborated internal DEL must fail"
    );
}

#[test]
fn torn_mget_emits_multi_atomic() {
    // Atomic MULTI updates both k1 and k2 from ("a", "a") to ("b", "b") in one EU.
    // An MGET returning ["b", "a"] matches k1="b" at state 2 and k2="a" at state 1,
    // but NO single state has both -> must emit MultiAtomic!
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["MSET", "k1", "a", "k2", "a"],
            ),
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["MSET", "k1", "b", "k2", "b"],
            ),
        ],
    );
    run.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "MSET",
            &["k1", "a", "k2", "a"],
            ClientOutcome::Ok,
            Some(ok_status()),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c1",
            2,
            "MSET",
            &["k1", "b", "k2", "b"],
            ClientOutcome::Ok,
            Some(ok_status()),
            190,
            Some(210),
        ),
        mk_op(
            3,
            "c2",
            1,
            "MGET",
            &["k1", "k2"],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![bulk("b"), bulk("a")],
            }),
            150,
            Some(250),
        ),
    ];
    let sol = run_solver(&run);
    assert!(
        sol.violations
            .iter()
            .any(|v| v.invariant == "MultiAtomic" && v.op_id == Some(3)),
        "expected MultiAtomic violation for torn MGET, got {:?}",
        sol.violations
    );
}

#[test]
fn mixed_multi_set_and_get_verifies_both_replies() {
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "k2", "v2"],
            ),
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(4),
                &["SET", "k1", "v1"],
            ),
        ],
    );
    let mut multi_op = mk_op(
        2,
        "c1",
        4,
        "MULTI",
        &[],
        ClientOutcome::Ok,
        Some(RespValue::Array {
            elements: vec![ok_status(), bulk("v2")],
        }),
        190,
        Some(210),
    );
    multi_op.sub_ops = Some(vec![
        SubOpRecord {
            wire_seq: 2,
            cmd: ByteStr::from("SET"),
            args: vec![ByteStr::from("k1"), ByteStr::from("v1")],
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        },
        SubOpRecord {
            wire_seq: 3,
            cmd: ByteStr::from("GET"),
            args: vec![ByteStr::from("k2")],
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        },
    ]);
    run.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "SET",
            &["k2", "v2"],
            ClientOutcome::Ok,
            Some(ok_status()),
            90,
            Some(110),
        ),
        multi_op.clone(),
    ];
    let sol = run_solver(&run);
    assert!(sol.violations.is_empty(), "{:?}", sol.violations);

    // Corrupt the GET k2 sub-op reply inside MULTI -> MUST fail Linearizable!
    let mut bad_multi = multi_op;
    bad_multi.reply = Some(RespValue::Array {
        elements: vec![ok_status(), bulk("STALE")],
    });
    run.client_ops[1] = bad_multi;
    let sol2 = run_solver(&run);
    assert!(
        sol2.violations
            .iter()
            .any(|v| v.invariant == "Linearizable" && v.op_id == Some(2)),
        "corrupted GET inside mixed MULTI must fail: {:?}",
        sol2.violations
    );
}

#[test]
fn blind_spot1_out_of_bounds_numeric_pttl_fails_linearizable() {
    // Key expires at SHADOW_EPOCH_MS + 1000ms; PTTL at t=100ms is ~900ms.
    // Returning PTTL=999999999 MUST fail Linearizable!
    let exp_ms = (SHADOW_EPOCH_MS + 1_000).to_string();
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                50_000,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "tk", "val", "PXAT", &exp_ms],
            ),
        ],
    );
    run.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "SET",
            &["tk", "val", "PXAT", &exp_ms],
            ClientOutcome::Ok,
            Some(ok_status()),
            40_000,
            Some(60_000),
        ),
        mk_op(
            2,
            "c2",
            1,
            "PTTL",
            &["tk"],
            ClientOutcome::Ok,
            Some(RespValue::Int { val: 900 }),
            95_000,
            Some(105_000),
        ),
    ];
    let sol_ok = run_solver(&run);
    assert!(sol_ok.violations.is_empty(), "{:?}", sol_ok.violations);

    // Now corrupt PTTL to bogus 999_999_999.
    run.client_ops[1].reply = Some(RespValue::Int { val: 999_999_999 });
    let sol_bad = run_solver(&run);
    assert!(
        sol_bad
            .violations
            .iter()
            .any(|v| v.invariant == "Linearizable" && v.op_id == Some(2)),
        "out-of-bounds PTTL must fail Linearizable: {:?}",
        sol_bad.violations
    );
}

#[test]
fn future_read_monotonic_read_and_semantic_wrongtype_checks() {
    // 1. Future read (backward upper-bound sweep): read completes BEFORE SET invokes yet sees SET's value!
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "k", "future"],
            ),
        ],
    );
    run.client_ops = vec![
        mk_op(
            1,
            "c2",
            1,
            "GET",
            &["k"],
            ClientOutcome::Ok,
            Some(bulk("future")),
            10,
            Some(50),
        ),
        mk_op(
            2,
            "c1",
            1,
            "SET",
            &["k", "future"],
            ClientOutcome::Ok,
            Some(ok_status()),
            190,
            Some(210),
        ),
    ];
    let sol = run_solver(&run);
    assert!(
        sol.violations
            .iter()
            .any(|v| v.invariant == "Linearizable" && v.op_id == Some(1)),
        "future read must fail backward sweep: {:?}",
        sol.violations
    );

    // 2. Semantic -WRONGTYPE (Finding #12): valid on string key for LPUSH, invalid for GET!
    let mut run2 = mk_run(None);
    run2.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "s", "hello"],
            ),
        ],
    );
    let wt = RespValue::Error {
        code: "WRONGTYPE".into(),
        val: ByteStr::from("WRONGTYPE Operation against a key holding the wrong kind of value"),
    };
    run2.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "SET",
            &["s", "hello"],
            ClientOutcome::Ok,
            Some(ok_status()),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c2",
            1,
            "LPUSH",
            &["s", "x"],
            ClientOutcome::Ok,
            Some(wt.clone()),
            120,
            Some(130),
        ),
    ];
    let sol_wt_ok = run_solver(&run2);
    assert!(
        sol_wt_ok.violations.is_empty(),
        "{:?}",
        sol_wt_ok.violations
    );

    // Bogus -WRONGTYPE on GET of a string key MUST fail Linearizable!
    run2.client_ops.push(mk_op(
        3,
        "c2",
        2,
        "GET",
        &["s"],
        ClientOutcome::Ok,
        Some(wt),
        140,
        Some(150),
    ));
    let sol_wt_bad = run_solver(&run2);
    assert!(
        sol_wt_bad
            .violations
            .iter()
            .any(|v| v.invariant == "Linearizable" && v.op_id == Some(3)),
        "bogus -WRONGTYPE on string GET must fail: {:?}",
        sol_wt_bad.violations
    );
}

#[test]
fn mixed_internal_and_client_multi_eu_and_read_only_torn_multi() {
    // 1. MULTI containing lazy-expire cause=internal DEL + cause=client INCR in one EU.
    let exp_ms = (SHADOW_EPOCH_MS + 100).to_string();
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                50_000,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "cnt", "99", "PXAT", &exp_ms],
            ),
            // tx_index=0 internal lazy expire DEL, tx_index=1 client INCR.
            mk_trace_mutate(
                3,
                200_000,
                0,
                MutateCause::Internal,
                None,
                None,
                &["DEL", "cnt"],
            ),
            mk_trace_mutate(
                4,
                200_000,
                1,
                MutateCause::Client,
                Some("c1"),
                Some(4),
                &["INCR", "cnt"],
            ),
        ],
    );
    let mut multi_op = mk_op(
        2,
        "c1",
        4,
        "MULTI",
        &[],
        ClientOutcome::Ok,
        Some(RespValue::Array {
            elements: vec![RespValue::Int { val: 1 }],
        }),
        190_000,
        Some(210_000),
    );
    multi_op.sub_ops = Some(vec![SubOpRecord {
        wire_seq: 3,
        cmd: ByteStr::from("INCR"),
        args: vec![ByteStr::from("cnt")],
        queue_reply: Some(RespValue::Status {
            val: ByteStr::from("QUEUED"),
        }),
    }]);
    run.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "SET",
            &["cnt", "99", "PXAT", &exp_ms],
            ClientOutcome::Ok,
            Some(ok_status()),
            40_000,
            Some(60_000),
        ),
        multi_op,
    ];
    let sol = run_solver(&run);
    assert!(sol.violations.is_empty(), "{:?}", sol.violations);

    // 2. Torn read-only MULTI { GET k1; GET k2 } emits MultiAtomic.
    let mut run2 = mk_run(None);
    run2.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["MSET", "k1", "1", "k2", "1"],
            ),
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["MSET", "k1", "2", "k2", "2"],
            ),
        ],
    );
    let mut ro_multi = mk_op(
        3,
        "c2",
        4,
        "MULTI",
        &[],
        ClientOutcome::Ok,
        Some(RespValue::Array {
            elements: vec![bulk("2"), bulk("1")],
        }),
        150,
        Some(250),
    );
    ro_multi.sub_ops = Some(vec![
        SubOpRecord {
            wire_seq: 2,
            cmd: ByteStr::from("GET"),
            args: vec![ByteStr::from("k1")],
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        },
        SubOpRecord {
            wire_seq: 3,
            cmd: ByteStr::from("GET"),
            args: vec![ByteStr::from("k2")],
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        },
    ]);
    run2.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "MSET",
            &["k1", "1", "k2", "1"],
            ClientOutcome::Ok,
            Some(ok_status()),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c1",
            2,
            "MSET",
            &["k1", "2", "k2", "2"],
            ClientOutcome::Ok,
            Some(ok_status()),
            190,
            Some(210),
        ),
        ro_multi,
    ];
    let sol2 = run_solver(&run2);
    assert!(
        sol2.violations
            .iter()
            .any(|v| v.invariant == "MultiAtomic" && v.op_id == Some(3)),
        "torn read-only MULTI must emit MultiAtomic: {:?}",
        sol2.violations
    );
}

#[test]
fn sabotage_drop_durable_bytes_trips_linearizable_while_everysec_drop_passes() {
    use crate::loader::DiscoveredSnapshot;
    use dst_schema::{
        AofAnchor, CrashPolicy, DurableFileEntry, SimDiskEventRecord, SimDiskOp, SimDiskPhase,
    };
    use tempfile::TempDir;

    let manifest = "file appendonly.aof.1.incr.aof seq 1 type i\n";
    let cmd_set = b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$2\r\nv1\r\n";
    let m_sz = manifest.len() as u64;
    let c_sz = cmd_set.len() as u64;

    let snap = TempDir::new().unwrap();
    let aof_dir = snap.path().join("appendonlydir");
    std::fs::create_dir_all(&aof_dir).unwrap();
    std::fs::write(aof_dir.join("appendonly.aof.manifest"), manifest).unwrap();
    // Post-crash file is empty (0 bytes) so k is lost across crash_1!
    std::fs::write(aof_dir.join("appendonly.aof.1.incr.aof"), b"").unwrap();

    let mk_disk = |seq, t_us, op, ino, dir_ino, path: Option<&str>, st, dur| SimDiskEventRecord {
        seq,
        node_id: "n1".into(),
        t_us,
        submit_us: t_us,
        phase: SimDiskPhase::Complete,
        op,
        inode: ino,
        dir_inode: dir_ino,
        path: path.map(str::to_owned),
        old_path: None,
        write_off: None,
        write_len: None,
        staged_size: st,
        durable_size: dur,
        errno: 0,
        crash_id: None,
        crash_policy: None,
        durable_files: None,
    };

    // Build base 2-boot run: Boot 1 writes SET k v1 (Ok), Crash 1 loses k, Boot 2 runs GET k -> Nil.
    let build_case = |appendfsync: &str, do_fsync: bool, policy: CrashPolicy| -> LoadedRun {
        let mut run = mk_run(None);
        run.schedule.topology.nodes[0]
            .valkey_config
            .insert("appendonly".into(), vec!["yes".into()]);
        run.schedule.topology.nodes[0]
            .valkey_config
            .insert("appendfsync".into(), vec![appendfsync.to_owned()]);
        run.snapshots.insert(
            ("n1".into(), "crash_1".into()),
            DiscoveredSnapshot {
                node_id: "n1".into(),
                snap_id: "crash_1".into(),
                crash_id: Some(1),
                dir: snap.path().to_path_buf(),
            },
        );
        run.node_traces.insert(
            "n1".into(),
            vec![
                NodeTraceRecord {
                    node_id: "n1".into(),
                    boot_id: 1,
                    seq: 1,
                    t_us: 50,
                    wall_ms: SHADOW_EPOCH_MS,
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                        schema_version: Some(1),
                        mode: BootMode::Empty,
                        run_id: "r1".into(),
                        role: NodeRole::Primary,
                        aof_state: TraceAofState::On,
                        replid: "repl-1".into(),
                        repl_offset: 0,
                        replid2: "0".repeat(40),
                        second_replid_offset: -1,
                        aof_base_file: None,
                        aof_incr_files: vec!["appendonlydir/appendonly.aof.1.incr.aof".into()],
                    }),
                },
                NodeTraceRecord {
                    node_id: "n1".into(),
                    boot_id: 1,
                    seq: 2,
                    t_us: 100,
                    wall_ms: SHADOW_EPOCH_MS,
                    payload: NodeTracePayload::Mutate(MutateRecord {
                        conn_id: Some("c1".into()),
                        wire_seq: Some(1),
                        tx_index: 0,
                        cause: MutateCause::Client,
                        db: 0,
                        slot: 0,
                        argv: vec![
                            ByteStr::from("SET"),
                            ByteStr::from("k"),
                            ByteStr::from("v1"),
                        ],
                        aof: Some(AofAnchor {
                            file: "appendonlydir/appendonly.aof.1.incr.aof".into(),
                            end_off: c_sz,
                        }),
                        repl: None,
                        migration_job: None,
                    }),
                },
                NodeTraceRecord {
                    node_id: "n1".into(),
                    boot_id: 2,
                    seq: 1,
                    t_us: 400,
                    wall_ms: SHADOW_EPOCH_MS + 1,
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                        schema_version: Some(1),
                        mode: BootMode::Aof,
                        run_id: "r2".into(),
                        role: NodeRole::Primary,
                        aof_state: TraceAofState::On,
                        replid: "repl-2".into(),
                        repl_offset: 0,
                        replid2: "0".repeat(40),
                        second_replid_offset: -1,
                        aof_base_file: None,
                        aof_incr_files: vec!["appendonlydir/appendonly.aof.1.incr.aof".into()],
                    }),
                },
            ],
        );
        let mut evs = vec![
            mk_disk(
                1,
                10,
                SimDiskOp::Mkdir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
            ),
            mk_disk(
                2,
                15,
                SimDiskOp::Open,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                Some(0),
                Some(0),
            ),
            mk_disk(
                3,
                20,
                SimDiskOp::Open,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                Some(0),
                Some(0),
            ),
            mk_disk(
                4,
                25,
                SimDiskOp::Write,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                Some(m_sz),
                Some(0),
            ),
            mk_disk(
                5,
                30,
                SimDiskOp::Fsync,
                Some(5),
                Some(2),
                Some("appendonlydir/appendonly.aof.manifest"),
                Some(m_sz),
                Some(m_sz),
            ),
            mk_disk(
                6,
                35,
                SimDiskOp::FsyncDir,
                Some(2),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
            ),
            mk_disk(
                7,
                40,
                SimDiskOp::FsyncDir,
                Some(1),
                Some(1),
                Some(""),
                None,
                None,
            ),
            mk_disk(
                8,
                105,
                SimDiskOp::Write,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                Some(c_sz),
                Some(0),
            ),
        ];
        if do_fsync {
            evs.push(mk_disk(
                9,
                108,
                SimDiskOp::Fdatasync,
                Some(4),
                Some(2),
                Some("appendonlydir/appendonly.aof.1.incr.aof"),
                Some(c_sz),
                Some(c_sz),
            ));
        }
        evs.push(SimDiskEventRecord {
            seq: 10,
            node_id: "n1".into(),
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
            crash_policy: Some(policy),
            durable_files: Some(vec![
                DurableFileEntry {
                    path: "appendonlydir/appendonly.aof.1.incr.aof".into(),
                    inode: 4,
                    size: 0,
                    sha256: "0".repeat(64),
                },
                DurableFileEntry {
                    path: "appendonlydir/appendonly.aof.manifest".into(),
                    inode: 5,
                    size: m_sz,
                    sha256: "0".repeat(64),
                },
            ]),
        });
        run.simdisk_events = evs;
        run.client_ops = vec![
            mk_op(
                1,
                "c1",
                1,
                "SET",
                &["k", "v1"],
                ClientOutcome::Ok,
                Some(ok_status()),
                90,
                Some(110),
            ),
            mk_op(
                2,
                "c2",
                1,
                "GET",
                &["k"],
                ClientOutcome::Ok,
                Some(RespValue::Nil),
                450,
                Some(460),
            ),
        ];
        run
    };

    // 1. appendfsync always + SabotageDropDurableBytes MUST trip Linearizable on post-crash GET!
    let run_sab = build_case(
        "always",
        true,
        CrashPolicy::SabotageDropDurableBytes { max_bytes: 64 },
    );
    let sol_sab = run_solver(&run_sab);
    assert!(
        sol_sab
            .violations
            .iter()
            .any(|v| v.invariant == "Linearizable" && v.op_id == Some(2)),
        "SabotageDropDurableBytes dropping durable write must trip Linearizable: {:?}",
        sol_sab.violations
    );

    // 2. Stock Valkey appendfsync everysec (un-fsynced) + CrashPolicy::Drop MUST pass with 0 FPs!
    let run_everysec = build_case("everysec", false, CrashPolicy::Drop);
    let sol_everysec = run_solver(&run_everysec);
    assert!(
        sol_everysec.violations.is_empty(),
        "legitimate un-fsynced everysec drop must not false-positive: {:?}",
        sol_everysec.violations
    );
}

#[test]
fn cause_internal_pfcount_corroboration_positive_and_negative_cases() {
    // 1. Valid cause=internal single-key PFCOUNT on an existing HYLL key corroborated by an
    // overlapping PFCOUNT client op MUST pass with 0 violations.
    let mut run_ok = mk_run(None);
    run_ok.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["PFADD", "hll:1", "a", "b"],
            ),
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Internal,
                None,
                None,
                &["PFCOUNT", "hll:1"],
            ),
        ],
    );
    run_ok.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "PFADD",
            &["hll:1", "a", "b"],
            ClientOutcome::Ok,
            Some(RespValue::Int { val: 1 }),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c2",
            1,
            "PFCOUNT",
            &["hll:1"],
            ClientOutcome::Ok,
            Some(RespValue::Int { val: 2 }),
            190,
            Some(210),
        ),
    ];
    let sol_ok = run_solver(&run_ok);
    assert!(
        sol_ok.violations.is_empty(),
        "corroborated cause=internal PFCOUNT must pass: {:?}",
        sol_ok.violations
    );

    // 2. Phantom cause=internal PFCOUNT with NO overlapping client PFCOUNT op MUST fail.
    let mut run_phantom = run_ok.clone();
    run_phantom.client_ops.pop();
    let sol_phantom = run_solver(&run_phantom);
    assert!(
        sol_phantom.violations.iter().any(|v| v
            .message
            .contains("no overlapping PFCOUNT/script client op")),
        "phantom cause=internal PFCOUNT must fail: {:?}",
        sol_phantom.violations
    );

    // 3. cause=internal PFCOUNT on a non-HLL String key MUST fail even with a client op.
    let mut run_non_hll = mk_run(None);
    run_non_hll.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "plain:1", "not-an-hll"],
            ),
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Internal,
                None,
                None,
                &["PFCOUNT", "plain:1"],
            ),
        ],
    );
    run_non_hll.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "SET",
            &["plain:1", "not-an-hll"],
            ClientOutcome::Ok,
            Some(ok_status()),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c2",
            1,
            "PFCOUNT",
            &["plain:1"],
            ClientOutcome::Unknown,
            None,
            190,
            None,
        ),
    ];
    let sol_non_hll = run_solver(&run_non_hll);
    assert!(
        sol_non_hll
            .violations
            .iter()
            .any(|v| v.message.contains("missing/non-HLL key")),
        "cause=internal PFCOUNT on non-HLL key must fail: {:?}",
        sol_non_hll.violations
    );

    // 4. Multi-key cause=internal PFCOUNT (arity 3) MUST fail.
    let mut run_multi = run_ok.clone();
    run_multi.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["PFADD", "hll:1", "a", "b"],
            ),
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Internal,
                None,
                None,
                &["PFCOUNT", "hll:1", "hll:2"],
            ),
        ],
    );
    let sol_multi = run_solver(&run_multi);
    assert!(
        sol_multi
            .violations
            .iter()
            .any(|v| v.message.contains("arity 3")),
        "multi-key cause=internal PFCOUNT must fail: {:?}",
        sol_multi.violations
    );
}

#[test]
fn multi_hardening_publish_noop_same_key_incrbyfloat_and_extra_record() {
    // 1. MULTI mixing PUBLISH (PROPAGATE_REPL), SET NX -> Nil (noop), SET on SAME key,
    //    INCRBYFLOAT (rewritten to SET KEEPTTL), and GET must pass with 0 violations.
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "k", "10"],
            ),
            // MULTI EU (wire_seq=2): sub_index 0..=2.
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["PUBLISH", "ch:1", "hello"],
            ),
            mk_trace_mutate(
                4,
                200,
                1,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["SET", "k", "20"],
            ),
            mk_trace_mutate(
                5,
                200,
                2,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["SET", "k", "22.5", "KEEPTTL"],
            ),
        ],
    );
    let mut multi_op = mk_op(
        2,
        "c1",
        2,
        "MULTI",
        &[],
        ClientOutcome::Ok,
        Some(RespValue::Array {
            elements: vec![
                RespValue::Int { val: 0 },
                RespValue::Nil,
                ok_status(),
                bulk("22.5"),
                bulk("22.5"),
            ],
        }),
        190,
        Some(210),
    );
    multi_op.sub_ops = Some(vec![
        SubOpRecord {
            cmd: ByteStr::from("PUBLISH"),
            args: vec![ByteStr::from("ch:1"), ByteStr::from("hello")],
            wire_seq: 2,
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        },
        SubOpRecord {
            cmd: ByteStr::from("SET"),
            args: vec![ByteStr::from("k"), ByteStr::from("99"), ByteStr::from("NX")],
            wire_seq: 3,
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        },
        SubOpRecord {
            cmd: ByteStr::from("SET"),
            args: vec![ByteStr::from("k"), ByteStr::from("20")],
            wire_seq: 4,
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        },
        SubOpRecord {
            cmd: ByteStr::from("INCRBYFLOAT"),
            args: vec![ByteStr::from("k"), ByteStr::from("2.5")],
            wire_seq: 5,
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        },
        SubOpRecord {
            cmd: ByteStr::from("GET"),
            args: vec![ByteStr::from("k")],
            wire_seq: 6,
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        },
    ]);
    run.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "SET",
            &["k", "10"],
            ClientOutcome::Ok,
            Some(ok_status()),
            90,
            Some(110),
        ),
        multi_op,
    ];
    let sol = run_solver(&run);
    assert!(
        sol.violations.is_empty(),
        "hardened MULTI with PUBLISH + SET NX noop + SET + INCRBYFLOAT must pass: {:?}",
        sol.violations
    );

    // 2. Extra unconsumed non-internal trace record at end of MULTI EU MUST fail.
    let mut run_extra = run.clone();
    run_extra
        .node_traces
        .get_mut("n1")
        .unwrap()
        .push(mk_trace_mutate(
            6,
            200,
            3,
            MutateCause::Client,
            Some("c1"),
            Some(2),
            &["SET", "phantom", "1"],
        ));
    let sol_extra = run_solver(&run_extra);
    assert!(
        sol_extra
            .violations
            .iter()
            .any(|v| v.message.contains("unconsumed non-internal trace record")),
        "extra unconsumed trace record must fail: {:?}",
        sol_extra.violations
    );
}

#[test]
fn dynamic_eval_pcall_call_abort_and_torn_ro_verification() {
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            // Atomic 2-key write via dynamic EVAL pcall: SET a 1, SET b 1, HGET a f (-> WRONGTYPE), GET a.
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "a", "1"],
            ),
            mk_trace_mutate(
                3,
                100,
                1,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["SET", "b", "1"],
            ),
            // Aborted dynamic EVAL call: SET c 99 (commits), then INCR a_str -> ERR (aborts at @user_script:4).
            mk_trace_mutate(
                4,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["SET", "c", "99"],
            ),
        ],
    );

    let pcall_script = "--dst_dyn:pcall\nlocal out = {}\nout[1] = server.pcall('SET', KEYS[1], ARGV[1])\nout[2] = server.pcall('SET', KEYS[2], ARGV[2])\nout[3] = server.pcall('HGET', KEYS[1], ARGV[3])\nout[4] = server.pcall('GET', KEYS[1])\nreturn out";
    let call_abort_script = "--dst_dyn:call\nlocal out = {}\nout[1] = server.call('SET', KEYS[1], ARGV[1])\nout[2] = server.call('HGET', KEYS[2], ARGV[2])\nreturn out";
    let ro_script = "--dst_dyn:ro\nlocal out = {}\nout[1] = server.pcall('GET', KEYS[1])\nout[2] = server.pcall('GET', KEYS[2])\nreturn out";

    run.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "EVAL",
            &[pcall_script, "2", "a", "b", "1", "1", "f"],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![
                    ok_status(),
                    ok_status(),
                    RespValue::Error {
                        code: "WRONGTYPE".into(),
                        val: ByteStr::from(
                            "Operation against a key holding the wrong kind of value",
                        ),
                    },
                    bulk("1"),
                ],
            }),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c1",
            2,
            "EVAL",
            &[call_abort_script, "2", "c", "a", "99", "f"],
            ClientOutcome::Unknown,
            Some(RespValue::Error {
                code: "WRONGTYPE".into(),
                val: ByteStr::from(
                    "Operation against a key holding the wrong kind of value script: on @user_script:4.",
                ),
            }),
            190,
            Some(210),
        ),
        // Valid atomic EVAL_RO reading (a=1, b=1).
        mk_op(
            3,
            "c2",
            1,
            "EVAL_RO",
            &[ro_script, "2", "a", "b"],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![bulk("1"), bulk("1")],
            }),
            120,
            Some(150),
        ),
    ];

    let sol = run_solver(&run);
    assert!(
        sol.violations.is_empty(),
        "valid dynamic EVAL pcall, call mid-script abort, and atomic EVAL_RO must pass: {:?}",
        sol.violations
    );

    // Negative control 1: Torn dynamic EVAL_RO seeing (a=Nil, b=1) MUST fail MultiAtomic.
    let mut run_torn = run.clone();
    run_torn.client_ops[2].reply = Some(RespValue::Array {
        elements: vec![RespValue::Nil, bulk("1")],
    });
    let sol_torn = run_solver(&run_torn);
    assert!(
        sol_torn
            .violations
            .iter()
            .any(|v| v.invariant == "MultiAtomic"),
        "torn dynamic EVAL_RO must fail MultiAtomic: {:?}",
        sol_torn.violations
    );

    // Negative control 2: Bogus call abort claiming WRONGTYPE on SET (line 3) MUST fail.
    let mut run_bad_abort = run.clone();
    run_bad_abort.client_ops[1].reply = Some(RespValue::Error {
        code: "WRONGTYPE".into(),
        val: ByteStr::from("bogus error script: on @user_script:3."),
    });
    let sol_bad_abort = run_solver(&run_bad_abort);
    assert!(
        !sol_bad_abort.violations.is_empty(),
        "bogus mid-script call abort must fail"
    );
}

#[test]
fn sweep_regressions_noreplicas_hsetex_past_exat_and_geoadd_ch_noop() {
    // 1. `-NOREPLICAS` inside unpinned `EVAL(--dst_dyn:pcall)` passes when
    //    `min-replicas-to-write > 0` is configured, and FAILS when not configured.
    let mut run_nr = mk_run(None);
    run_nr.node_traces.insert("n1".into(), vec![mk_boot(0)]);
    let xadd_script = "--dst_dyn:pcall\nlocal out = {}\nout[1] = server.pcall('SET', KEYS[1], ARGV[1])\nreturn out";
    run_nr.client_ops = vec![mk_op(
        1,
        "c1",
        1,
        "EVAL",
        &[xadd_script, "1", "k:1", "v1"],
        ClientOutcome::Ok,
        Some(RespValue::Array {
            elements: vec![RespValue::Error {
                code: "NOREPLICAS".into(),
                val: ByteStr::from("NOREPLICAS Not enough good replicas to write."),
            }],
        }),
        100,
        Some(120),
    )];
    let sol_no_cfg = run_solver(&run_nr);
    assert!(
        !sol_no_cfg.violations.is_empty(),
        "unconfigured NOREPLICAS inside pcall must fail"
    );
    run_nr.schedule.topology.nodes[0]
        .valkey_config
        .insert("min-replicas-to-write".into(), vec!["1".into()]);
    let sol_with_cfg = run_solver(&run_nr);
    assert!(
        sol_with_cfg.violations.is_empty(),
        "NOREPLICAS inside pcall with min-replicas-to-write=1 must pass: {:?}",
        sol_with_cfg.violations
    );

    // 2. MULTI with `HSETEX h:0 EXAT <past> FIELDS 1 f6 v -> 1` (0 trace records!) followed
    //    by `HSETEX h:0 KEEPTTL FIELDS 2 f1 v f6 v -> 1` (emits HSETEX KEEPTTL) must NOT steal.
    let mut run_hsetex = mk_run(None);
    run_hsetex.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &[
                    "HSETEX", "h:0", "KEEPTTL", "FIELDS", "2", "f1", "v1", "f6", "v2",
                ],
            ),
        ],
    );
    let mut m_op = mk_op(
        1,
        "c1",
        2,
        "MULTI",
        &[],
        ClientOutcome::Ok,
        Some(RespValue::Array {
            elements: vec![RespValue::Int { val: 1 }, RespValue::Int { val: 1 }],
        }),
        190,
        Some(210),
    );
    m_op.sub_ops = Some(vec![
        SubOpRecord {
            cmd: ByteStr::from("HSETEX"),
            args: vec![
                ByteStr::from("h:0"),
                ByteStr::from("EXAT"),
                ByteStr::from("1000"),
                ByteStr::from("FIELDS"),
                ByteStr::from("1"),
                ByteStr::from("f6"),
                ByteStr::from("v0"),
            ],
            wire_seq: 0,
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        },
        SubOpRecord {
            cmd: ByteStr::from("HSETEX"),
            args: vec![
                ByteStr::from("h:0"),
                ByteStr::from("KEEPTTL"),
                ByteStr::from("FIELDS"),
                ByteStr::from("2"),
                ByteStr::from("f1"),
                ByteStr::from("v1"),
                ByteStr::from("f6"),
                ByteStr::from("v2"),
            ],
            wire_seq: 1,
            queue_reply: Some(RespValue::Status {
                val: ByteStr::from("QUEUED"),
            }),
        },
    ]);
    run_hsetex.client_ops = vec![m_op];
    let sol_hsetex = run_solver(&run_hsetex);
    assert!(
        sol_hsetex.violations.is_empty(),
        "HSETEX past EXAT noop before HSETEX KEEPTTL must pass: {:?}",
        sol_hsetex.violations
    );

    // 3. Dynamic EVAL pcall with `GEOADD geo:0 XX CH ... m7 -> 0` (guaranteed noop!)
    //    followed by `GEOADD geo:0 ... m1 -> 1` (emits ZADD geo:0 score m1) must NOT steal.
    let mut run_geo = mk_run(None);
    run_geo.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["ZADD", "geo:0", "3479099956230698", "m1"],
            ),
        ],
    );
    let geo_script = "--dst_dyn:pcall\nlocal out = {}\nout[1] = server.pcall('GEOADD', KEYS[1], ARGV[1], ARGV[2], ARGV[3], ARGV[4], ARGV[5])\nout[2] = server.pcall('GEOADD', KEYS[2], ARGV[6], ARGV[7], ARGV[8])\nreturn out";
    run_geo.client_ops = vec![mk_op(
        1,
        "c1",
        1,
        "EVAL",
        &[
            geo_script,
            "2",
            "geo:0",
            "geo:0",
            "XX",
            "CH",
            "-0.1276",
            "0.0",
            "m7",
            "-122.4194",
            "37.7749",
            "m1",
        ],
        ClientOutcome::Ok,
        Some(RespValue::Array {
            elements: vec![RespValue::Int { val: 0 }, RespValue::Int { val: 1 }],
        }),
        190,
        Some(210),
    )];
    let sol_geo = run_solver(&run_geo);
    assert!(
        sol_geo.violations.is_empty(),
        "GEOADD XX CH -> 0 noop before GEOADD on same key must pass: {:?}",
        sol_geo.violations
    );
}

#[test]
fn l2_hgetex_getex_hsetex_set_ttl_option_rewrite_matching() {
    let bs = |xs: &[&str]| -> Vec<ByteStr> { xs.iter().map(|&s| ByteStr::from(s)).collect() };

    // HGETEX option-specific propagation rules (Valkey src/t_hash.c:2042-2185).
    assert!(hgetex_allows_rec_cmd(
        &bs(&["h:0", "PERSIST", "FIELDS", "1", "f1"]),
        "HPERSIST"
    ));
    assert!(!hgetex_allows_rec_cmd(
        &bs(&["h:0", "PERSIST", "FIELDS", "1", "f1"]),
        "HDEL"
    ));
    assert!(!hgetex_allows_rec_cmd(
        &bs(&["h:0", "PERSIST", "FIELDS", "1", "f1"]),
        "HPEXPIREAT"
    ));
    assert!(hgetex_allows_rec_cmd(
        &bs(&["h:0", "EX", "60", "FIELDS", "1", "f1"]),
        "HPEXPIREAT"
    ));
    assert!(!hgetex_allows_rec_cmd(
        &bs(&["h:0", "EX", "60", "FIELDS", "1", "f1"]),
        "HDEL"
    ));
    assert!(hgetex_allows_rec_cmd(
        &bs(&["h:0", "EXAT", "1", "FIELDS", "1", "f1"]),
        "HDEL"
    ));
    assert!(hgetex_allows_rec_cmd(
        &bs(&["h:0", "PXAT", "1", "FIELDS", "1", "f1"]),
        "HPEXPIREAT"
    ));
    assert!(!hgetex_allows_rec_cmd(
        &bs(&["h:0", "FIELDS", "1", "f1"]),
        "HDEL"
    ));

    // GETEX option-specific propagation rules (Valkey src/t_string.c:380-433).
    assert!(getex_allows_rec_cmd(&bs(&["k:0", "PERSIST"]), "PERSIST"));
    assert!(!getex_allows_rec_cmd(&bs(&["k:0", "PERSIST"]), "DEL"));
    assert!(!getex_allows_rec_cmd(&bs(&["k:0", "PERSIST"]), "PEXPIREAT"));
    assert!(getex_allows_rec_cmd(
        &bs(&["k:0", "PX", "500"]),
        "PEXPIREAT"
    ));
    assert!(!getex_allows_rec_cmd(&bs(&["k:0", "PX", "500"]), "DEL"));
    assert!(getex_allows_rec_cmd(&bs(&["k:0", "EXAT", "1"]), "DEL"));
    assert!(getex_allows_rec_cmd(
        &bs(&["k:0", "EXAT", "1"]),
        "PEXPIREAT"
    ));
    assert!(!getex_allows_rec_cmd(&bs(&["k:0"]), "DEL"));

    // HSETEX option-specific propagation rules (Valkey src/t_hash.c:1870-1976).
    let rec_pxat = bs(&["h:0", "PXAT", "9999999", "FIELDS", "1", "f1", "v1"]);
    let rec_keep = bs(&["h:0", "KEEPTTL", "FIELDS", "1", "f1", "v1"]);
    let rec_plain = bs(&["h:0", "FIELDS", "1", "f1", "v1"]);
    let rec_hdel = bs(&["h:0", "f1"]);
    assert!(!hsetex_allows_rec_cmd(
        &bs(&["h:0", "KEEPTTL", "FIELDS", "1", "f1", "v1"]),
        "HDEL",
        &rec_hdel
    ));
    assert!(hsetex_allows_rec_cmd(
        &bs(&["h:0", "KEEPTTL", "FIELDS", "1", "f1", "v1"]),
        "HSETEX",
        &rec_keep
    ));
    assert!(!hsetex_allows_rec_cmd(
        &bs(&["h:0", "EX", "60", "FIELDS", "1", "f1", "v1"]),
        "HDEL",
        &rec_hdel
    ));
    assert!(hsetex_allows_rec_cmd(
        &bs(&["h:0", "EX", "60", "FIELDS", "1", "f1", "v1"]),
        "HSETEX",
        &rec_pxat
    ));
    assert!(hsetex_allows_rec_cmd(
        &bs(&["h:0", "EXAT", "1", "FIELDS", "1", "f1", "v1"]),
        "HDEL",
        &rec_hdel
    ));
    assert!(!hsetex_allows_rec_cmd(
        &bs(&["h:0", "FIELDS", "1", "f1", "v1"]),
        "HDEL",
        &rec_hdel
    ));
    assert!(hsetex_allows_rec_cmd(
        &bs(&["h:0", "FIELDS", "1", "f1", "v1"]),
        "HSETEX",
        &rec_plain
    ));

    // SET option-specific DEL rule.
    assert!(!set_allows_del(&bs(&["k:0", "v"])));
    assert!(!set_allows_del(&bs(&["k:0", "v", "EX", "10"])));
    assert!(set_allows_del(&bs(&["k:0", "v", "EXAT", "1"])));
    assert!(set_allows_del(&bs(&["k:0", "v", "PXAT", "1"])));

    // End-to-end seed_17 regression: dynamic EVAL pcall where `HGETEX h:0 PERSIST FIELDS 2 f1 f0`
    // is a non-mutating read (`f1` has no TTL) followed by `HDEL h:0 f1 f1` emitting `HDEL h:0 f1`.
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["HSET", "h:0", "f1", "v1"],
            ),
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["HDEL", "h:0", "f1"],
            ),
        ],
    );
    let script = "--dst_dyn:pcall\nlocal out = {}\nout[1] = server.pcall('HGETEX', KEYS[1], ARGV[1], ARGV[2], ARGV[3], ARGV[4], ARGV[5])\nout[2] = server.pcall('HDEL', KEYS[2], ARGV[6], ARGV[7])\nreturn out";
    run.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "HSET",
            &["h:0", "f1", "v1"],
            ClientOutcome::Ok,
            Some(RespValue::Int { val: 1 }),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c1",
            2,
            "EVAL",
            &[
                script, "2", "h:0", "h:0", "PERSIST", "FIELDS", "2", "f1", "f0", "f1", "f1",
            ],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![
                    RespValue::Array {
                        elements: vec![
                            RespValue::Bulk {
                                val: ByteStr::from("v1"),
                            },
                            RespValue::Nil,
                        ],
                    },
                    RespValue::Int { val: 1 },
                ],
            }),
            190,
            Some(210),
        ),
    ];
    let sol = run_solver(&run);
    assert!(
        sol.violations.is_empty(),
        "HGETEX PERSIST noop before HDEL on same hash key must not steal HDEL trace record: {:?}",
        sol.violations
    );

    // End-to-end seed_3032/3178 regression: MULTI containing an already-expired `HSETEX`
    // (`EXAT <past>`, `changes == 0`, 0 trace records, returns `1`) followed by a live
    // `HSETEX` on the same key and field (`PX 5000`, emits `HSETEX ... PXAT ...`).
    // The already-expired sub-op must NOT steal the live sub-op's trace record!
    let mut run_hsetex = mk_run(None);
    let past_exat_s = ((SHADOW_EPOCH_MS - 1_000) / 1_000).to_string();
    let future_pxat_ms = (SHADOW_EPOCH_MS + 5_200).to_string();
    run_hsetex.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                200_000,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &[
                    "HSETEX",
                    "h:0",
                    "PXAT",
                    &future_pxat_ms,
                    "FIELDS",
                    "1",
                    "f0",
                    "live_v",
                ],
            ),
        ],
    );
    run_hsetex.client_ops = vec![ClientHistoryRecord {
        op_id: 1,
        attempt: 1,
        worker_id: 1,
        pipe_id: None,
        target_node: "n1".into(),
        conn_id: "c1".into(),
        wire_seq: Some(3),
        db: 0,
        cmd: ByteStr::from("MULTI"),
        args: vec![],
        sub_ops: Some(vec![
            SubOpRecord {
                wire_seq: 1,
                cmd: ByteStr::from("HSETEX"),
                args: bs(&["h:0", "EXAT", &past_exat_s, "FIELDS", "1", "f0", "dead_v"]),
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
            SubOpRecord {
                wire_seq: 2,
                cmd: ByteStr::from("HSETEX"),
                args: bs(&["h:0", "PX", "5000", "FIELDS", "1", "f0", "live_v"]),
                queue_reply: Some(RespValue::Status {
                    val: ByteStr::from("QUEUED"),
                }),
            },
        ]),
        outcome: ClientOutcome::Ok,
        error: None,
        reply: Some(RespValue::Array {
            elements: vec![RespValue::Int { val: 1 }, RespValue::Int { val: 1 }],
        }),
        invoke_us: 190_000,
        complete_us: Some(210_000),
        disconnect_us: None,
    }];
    let sol_hsetex = run_solver(&run_hsetex);
    assert!(
        sol_hsetex.violations.is_empty(),
        "already-expired HSETEX (changes==0) must not steal subsequent live HSETEX trace record: {:?}",
        sol_hsetex.violations
    );
}

#[test]
fn bootstrap_xreadgroup_matches_propagated_xclaim_and_xgroup_setid_only() {
    let mut run = mk_run(None);
    run.workload
        .bootstrap
        .init_commands
        .push(dst_schema::InitCmdSpec {
            target: dst_schema::EndpointSelector::Node {
                node_id: "n1".into(),
            },
            argv: vec![
                "XREADGROUP",
                "GROUP",
                "g0",
                "c0",
                "COUNT",
                "2",
                "STREAMS",
                "st:0",
                ">",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            reapply_on_run_id_change: false,
        });
    let mut xgroup_rec = mk_trace_mutate(
        3,
        100,
        0,
        MutateCause::Client,
        Some("boot1"),
        Some(7),
        &["XGROUP", "SETID", "st:0", "g0", "1-0", "ENTRIESREAD", "1"],
    );
    if let NodeTracePayload::Mutate(m) = &mut xgroup_rec.payload {
        m.tx_index = 1;
    }
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("boot1"),
                Some(7),
                &[
                    "XCLAIM",
                    "st:0",
                    "g0",
                    "c0",
                    "0",
                    "1-0",
                    "TIME",
                    "100",
                    "RETRYCOUNT",
                    "1",
                    "FORCE",
                    "JUSTID",
                ],
            ),
            xgroup_rec,
        ],
    );
    let sol_ok = run_solver(&run);
    assert!(
        sol_ok.violations.is_empty(),
        "declared bootstrap XREADGROUP should match propagated XCLAIM + XGROUP SETID: {:?}",
        sol_ok.violations
    );

    // An undeclared stream key on boot1 must still be flagged as unmatched cause=client.
    let mut run_bad = run.clone();
    run_bad
        .node_traces
        .get_mut("n1")
        .unwrap()
        .push(mk_trace_mutate(
            4,
            110,
            0,
            MutateCause::Client,
            Some("boot1"),
            Some(8),
            &[
                "XCLAIM",
                "st:other",
                "g0",
                "c0",
                "0",
                "1-0",
                "TIME",
                "110",
                "RETRYCOUNT",
                "1",
                "FORCE",
                "JUSTID",
            ],
        ));
    let sol_bad = run_solver(&run_bad);
    assert!(
        sol_bad
            .violations
            .iter()
            .any(|v| v.invariant == "Linearizable" && v.message.contains("unmatched cause=client")),
        "undeclared stream key must still trigger unmatched cause=client: {:?}",
        sol_bad.violations
    );
}

#[test]
fn pr4961_stream_createconsumer_propagation_order_multi_and_blocking_wakeup() {
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            // Setup: create stream `s1` with 1 entry and group `g1`.
            mk_trace_mutate(
                1,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["XADD", "s1", "1-0", "f", "v"],
            ),
            mk_trace_mutate(
                2,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["XGROUP", "CREATE", "s1", "g1", "0"],
            ),
            // MULTI (wire_seq=3) covering all new Valkey #4961 propagation shapes:
            // 0. XREADGROUP NOACK delivering 1-0 on new consumer `c_noack`:
            //    `XGROUP SETID` FIRST, then `XGROUP CREATECONSUMER`!
            mk_trace_mutate(
                3,
                300,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &["XGROUP", "SETID", "s1", "g1", "1-0", "ENTRIESREAD", "1"],
            ),
            mk_trace_mutate(
                4,
                300,
                1,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_noack"],
            ),
            // 1. Non-NOACK XREADGROUP `>` returning Nil on new consumer `c_nil`:
            //    `XGROUP CREATECONSUMER`.
            mk_trace_mutate(
                5,
                300,
                2,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_nil"],
            ),
            // 2. Non-NOACK XREADGROUP `0-0` history read on new consumer `c_hist`:
            //    `XGROUP CREATECONSUMER`.
            mk_trace_mutate(
                6,
                300,
                3,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_hist"],
            ),
            // 3. Empty XCLAIM on new consumer `c_claim` -> `XGROUP CREATECONSUMER`.
            mk_trace_mutate(
                7,
                300,
                4,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_claim"],
            ),
            // 4. Empty XCLAIM with LASTID on new consumer `c_claim2` -> `SETID` then `CREATECONSUMER`.
            mk_trace_mutate(
                8,
                300,
                5,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &["XGROUP", "SETID", "s1", "g1", "1-0", "ENTRIESREAD", "1"],
            ),
            mk_trace_mutate(
                9,
                300,
                6,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_claim2"],
            ),
            // 5. Standalone non-NOACK empty XREADGROUP -> Nil on new consumer `c_solo`.
            mk_trace_mutate(
                10,
                400,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(4),
                &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_solo"],
            ),
            // 6. Blocking XREADGROUP BLOCK 500 on new consumer `c_blk` (c2, wire_seq=1):
            //    EU #1 at block-entry emits `XGROUP CREATECONSUMER`, then c1 runs XADD 2-0,
            //    then EU #2 at unblock re-execution emits `XCLAIM` + `XGROUP SETID` at the
            //    SAME `(c2, wire_seq=1)`!
            mk_trace_mutate(
                11,
                510,
                0,
                MutateCause::Client,
                Some("c2"),
                Some(1),
                &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_blk"],
            ),
            mk_trace_mutate(
                12,
                550,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(5),
                &["XADD", "s1", "2-0", "k", "w"],
            ),
            mk_trace_mutate(
                13,
                560,
                0,
                MutateCause::Client,
                Some("c2"),
                Some(1),
                &[
                    "XCLAIM",
                    "s1",
                    "g1",
                    "c_blk",
                    "0",
                    "2-0",
                    "TIME",
                    "1700000000560",
                    "RETRYCOUNT",
                    "1",
                    "FORCE",
                    "JUSTID",
                    "LASTID",
                    "2-0",
                ],
            ),
            mk_trace_mutate(
                14,
                560,
                1,
                MutateCause::Client,
                Some("c2"),
                Some(1),
                &["XGROUP", "SETID", "s1", "g1", "2-0", "ENTRIESREAD", "2"],
            ),
        ],
    );

    let mk_sub = |cmd: &str, args: &[&str]| dst_schema::SubOpRecord {
        wire_seq: 0,
        cmd: ByteStr::from(cmd),
        args: args.iter().map(|&s| ByteStr::from(s)).collect(),
        queue_reply: None,
    };
    let entry_arr = |id: &str, f: &str, v: &str| RespValue::Array {
        elements: vec![
            RespValue::Bulk {
                val: ByteStr::from(id),
            },
            RespValue::Array {
                elements: vec![
                    RespValue::Bulk {
                        val: ByteStr::from(f),
                    },
                    RespValue::Bulk {
                        val: ByteStr::from(v),
                    },
                ],
            },
        ],
    };
    let xread_stream_reply = |key: &str, entries: Vec<RespValue>| RespValue::Array {
        elements: vec![RespValue::Array {
            elements: vec![
                RespValue::Bulk {
                    val: ByteStr::from(key),
                },
                RespValue::Array { elements: entries },
            ],
        }],
    };

    let mut multi_op = mk_op(
        3,
        "c1",
        3,
        "MULTI",
        &[],
        ClientOutcome::Ok,
        Some(RespValue::Array {
            elements: vec![
                xread_stream_reply("s1", vec![entry_arr("1-0", "f", "v")]),
                RespValue::Nil,
                xread_stream_reply("s1", vec![]),
                RespValue::Array { elements: vec![] },
                RespValue::Array { elements: vec![] },
            ],
        }),
        290,
        Some(310),
    );
    multi_op.sub_ops = Some(vec![
        mk_sub(
            "XREADGROUP",
            &["GROUP", "g1", "c_noack", "NOACK", "STREAMS", "s1", ">"],
        ),
        mk_sub(
            "XREADGROUP",
            &["GROUP", "g1", "c_nil", "STREAMS", "s1", ">"],
        ),
        mk_sub(
            "XREADGROUP",
            &["GROUP", "g1", "c_hist", "STREAMS", "s1", "0-0"],
        ),
        mk_sub("XCLAIM", &["s1", "g1", "c_claim", "0", "9-0"]),
        mk_sub(
            "XCLAIM",
            &["s1", "g1", "c_claim2", "0", "9-0", "LASTID", "1-0"],
        ),
    ]);

    run.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "XADD",
            &["s1", "1-0", "f", "v"],
            ClientOutcome::Ok,
            Some(RespValue::Bulk {
                val: ByteStr::from("1-0"),
            }),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c1",
            2,
            "XGROUP",
            &["CREATE", "s1", "g1", "0"],
            ClientOutcome::Ok,
            Some(ok_status()),
            190,
            Some(210),
        ),
        multi_op,
        mk_op(
            4,
            "c1",
            4,
            "XREADGROUP",
            &["GROUP", "g1", "c_solo", "STREAMS", "s1", ">"],
            ClientOutcome::Ok,
            Some(RespValue::Nil),
            390,
            Some(410),
        ),
        mk_op(
            5,
            "c2",
            1,
            "XREADGROUP",
            &["GROUP", "g1", "c_blk", "BLOCK", "500", "STREAMS", "s1", ">"],
            ClientOutcome::Ok,
            Some(xread_stream_reply("s1", vec![entry_arr("2-0", "k", "w")])),
            500,
            Some(570),
        ),
        mk_op(
            6,
            "c1",
            5,
            "XADD",
            &["s1", "2-0", "k", "w"],
            ClientOutcome::Ok,
            Some(RespValue::Bulk {
                val: ByteStr::from("2-0"),
            }),
            540,
            Some(555),
        ),
    ];

    let sol = run_solver(&run);
    assert!(
        sol.violations.is_empty(),
        "Valkey #4961 propagation orders (SETID->CREATECONSUMER, empty XREADGROUP/XCLAIM, and blocking preamble+wakeup) must pass: {:?}",
        sol.violations
    );
}

#[test]
fn blocking_xreadgroup_swapdb_double_createconsumer_preamble_passes() {
    // Regression for Stage B replication_dynamic_tx_lua seeds 121 & 124:
    // A blocking `XREADGROUP GROUP g1 c_blk COUNT 1 BLOCK 300 STREAMS s1 >` creates `c_blk`
    // before blocking on DB 0, then `SWAPDB 0 1` wakes blocked stream clients to re-probe on
    // the swapped DB 0 (emitting a second `XGROUP CREATECONSUMER` EU with the same wire_seq),
    // and then times out returning Nil.
    let mut run = mk_run(None);
    let mut db1_xadd = mk_trace_mutate(
        3,
        250,
        0,
        MutateCause::Client,
        Some("c1"),
        Some(3),
        &["XADD", "s1", "1-0", "f", "v"],
    );
    if let NodeTracePayload::Mutate(m) = &mut db1_xadd.payload {
        m.db = 1;
    }
    let mut db1_xgroup = mk_trace_mutate(
        4,
        260,
        0,
        MutateCause::Client,
        Some("c1"),
        Some(4),
        &["XGROUP", "CREATE", "s1", "g1", "$"],
    );
    if let NodeTracePayload::Mutate(m) = &mut db1_xgroup.payload {
        m.db = 1;
    }
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                1,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["XADD", "s1", "1-0", "f", "v"],
            ),
            mk_trace_mutate(
                2,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["XGROUP", "CREATE", "s1", "g1", "$"],
            ),
            db1_xadd,
            db1_xgroup,
            // First CREATECONSUMER on DB 0 before blocking.
            mk_trace_mutate(
                5,
                350,
                0,
                MutateCause::Client,
                Some("c2"),
                Some(1),
                &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_blk"],
            ),
            // SWAPDB wakes blocked stream client c2 on the swapped DB 0.
            mk_trace_mutate(
                6,
                400,
                0,
                MutateCause::Client,
                Some("c3"),
                Some(1),
                &["SWAPDB", "0", "1"],
            ),
            // Second CREATECONSUMER on the swapped DB 0 under the exact same (c2, wire_seq=1).
            mk_trace_mutate(
                7,
                410,
                0,
                MutateCause::Client,
                Some("c2"),
                Some(1),
                &["XGROUP", "CREATECONSUMER", "s1", "g1", "c_blk"],
            ),
        ],
    );

    let mut op3 = mk_op(
        3,
        "c1",
        3,
        "XADD",
        &["s1", "1-0", "f", "v"],
        ClientOutcome::Ok,
        Some(RespValue::Bulk {
            val: ByteStr::from("1-0"),
        }),
        245,
        Some(255),
    );
    op3.db = 1;
    let mut op4 = mk_op(
        4,
        "c1",
        4,
        "XGROUP",
        &["CREATE", "s1", "g1", "$"],
        ClientOutcome::Ok,
        Some(ok_status()),
        258,
        Some(265),
    );
    op4.db = 1;

    run.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "XADD",
            &["s1", "1-0", "f", "v"],
            ClientOutcome::Ok,
            Some(RespValue::Bulk {
                val: ByteStr::from("1-0"),
            }),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c1",
            2,
            "XGROUP",
            &["CREATE", "s1", "g1", "$"],
            ClientOutcome::Ok,
            Some(ok_status()),
            190,
            Some(210),
        ),
        op3,
        op4,
        mk_op(
            5,
            "c2",
            1,
            "XREADGROUP",
            &[
                "GROUP", "g1", "c_blk", "COUNT", "1", "BLOCK", "300", "STREAMS", "s1", ">",
            ],
            ClientOutcome::Ok,
            Some(RespValue::Nil),
            340,
            Some(660),
        ),
        mk_op(
            6,
            "c3",
            1,
            "SWAPDB",
            &["0", "1"],
            ClientOutcome::Ok,
            Some(ok_status()),
            395,
            Some(405),
        ),
    ];

    let sol = run_solver(&run);
    assert!(
        sol.violations.is_empty(),
        "double CREATECONSUMER from blocking XREADGROUP woken by SWAPDB must pass: {:?}",
        sol.violations
    );

    // Negative control: if a non-XREADGROUP op carries duplicate CREATECONSUMER wire coords,
    // it must STILL fail.
    let mut bad_run = run;
    bad_run.client_ops[4].cmd = ByteStr::from("SET");
    bad_run.client_ops[4].args = vec![ByteStr::from("k"), ByteStr::from("v")];
    let bad_sol = run_solver(&bad_run);
    assert!(
        bad_sol
            .violations
            .iter()
            .any(|v| v.message.contains("non-XREADGROUP")),
        "duplicate wire coords on non-XREADGROUP op must still fail: {:?}",
        bad_sol.violations
    );
}

#[test]
fn xautoclaim_dangling_pel_cross_consumer_with_createconsumer_linearizes() {
    // Exercises Valkey t_stream.c:3618 + #4961:
    // c1 reads 1000-0 into PEL -> XDEL removes 1000-0 -> new consumer c2 calls XAUTOCLAIM.
    // Valkey propagates:
    //   1. XCLAIM st:0 g0 c1 0 1000-0 ... (carries OLD consumer c1!)
    //   2. XGROUP CREATECONSUMER st:0 g0 c2 (since arraylen == 0 && consumer_created!)
    let mut run = mk_run(None);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["XADD", "st:0", "1000-0", "f", "v1"],
            ),
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["XGROUP", "CREATE", "st:0", "g0", "0"],
            ),
            mk_trace_mutate(
                4,
                300,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &[
                    "XCLAIM",
                    "st:0",
                    "g0",
                    "c1",
                    "0",
                    "1000-0",
                    "TIME",
                    "1000",
                    "RETRYCOUNT",
                    "1",
                    "FORCE",
                    "JUSTID",
                    "LASTID",
                    "1000-0",
                ],
            ),
            mk_trace_mutate(
                5,
                400,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(4),
                &["XDEL", "st:0", "1000-0"],
            ),
            mk_trace_mutate(
                6,
                500,
                0,
                MutateCause::Client,
                Some("c2"),
                Some(1),
                &[
                    "XCLAIM",
                    "st:0",
                    "g0",
                    "c1",
                    "0",
                    "1000-0",
                    "TIME",
                    "1000",
                    "RETRYCOUNT",
                    "1",
                    "FORCE",
                    "JUSTID",
                    "LASTID",
                    "1000-0",
                ],
            ),
            mk_trace_mutate(
                7,
                500,
                1,
                MutateCause::Client,
                Some("c2"),
                Some(1),
                &["XGROUP", "CREATECONSUMER", "st:0", "g0", "c2"],
            ),
        ],
    );
    run.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "XADD",
            &["st:0", "1000-0", "f", "v1"],
            ClientOutcome::Ok,
            Some(bulk("1000-0")),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c1",
            2,
            "XGROUP",
            &["CREATE", "st:0", "g0", "0"],
            ClientOutcome::Ok,
            Some(ok_status()),
            190,
            Some(210),
        ),
        mk_op(
            3,
            "c1",
            3,
            "XREADGROUP",
            &["GROUP", "g0", "c1", "STREAMS", "st:0", ">"],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![RespValue::Array {
                    elements: vec![
                        bulk("st:0"),
                        RespValue::Array {
                            elements: vec![RespValue::Array {
                                elements: vec![
                                    bulk("1000-0"),
                                    RespValue::Array {
                                        elements: vec![bulk("f"), bulk("v1")],
                                    },
                                ],
                            }],
                        },
                    ],
                }],
            }),
            290,
            Some(310),
        ),
        mk_op(
            4,
            "c1",
            4,
            "XDEL",
            &["st:0", "1000-0"],
            ClientOutcome::Ok,
            Some(RespValue::Int { val: 1 }),
            390,
            Some(410),
        ),
        mk_op(
            5,
            "c2",
            1,
            "XAUTOCLAIM",
            &["st:0", "g0", "c2", "0", "0-0", "COUNT", "2"],
            ClientOutcome::Ok,
            Some(RespValue::Array {
                elements: vec![
                    bulk("0-0"),
                    RespValue::Array { elements: vec![] },
                    RespValue::Array {
                        elements: vec![bulk("1000-0")],
                    },
                ],
            }),
            490,
            Some(510),
        ),
    ];
    let sol = run_solver(&run);
    assert!(
        sol.violations.is_empty(),
        "cross-consumer dangling PEL XAUTOCLAIM + #4961 CREATECONSUMER must linearize: {:?}",
        sol.violations
    );

    // Regression for Stage A (seed_1 / seed_10 op=264):
    // 1. Standalone no-op XAUTOCLAIM returning `["0-0", [], []]` for an existing consumer
    //    propagates 0 trace records and must NOT trigger "acked write missing from node_trace".
    // 2. Inside MULTI, a no-op XAUTOCLAIM followed by XREADGROUP on the same (key, group)
    //    must NOT steal XREADGROUP's propagated `XCLAIM` trace record.
    let mut run2 = mk_run(None);
    run2.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(0),
            mk_trace_mutate(
                2,
                100,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                &["XADD", "st:0", "1000-0", "f", "v1"],
            ),
            mk_trace_mutate(
                3,
                200,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                &["XGROUP", "CREATE", "st:0", "g1", "0"],
            ),
            mk_trace_mutate(
                4,
                250,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                &["XGROUP", "CREATECONSUMER", "st:0", "g1", "c1"],
            ),
            // MULTI op 5 emits ONLY XREADGROUP's XCLAIM (XAUTOCLAIM before it was a no-op).
            mk_trace_mutate(
                5,
                400,
                0,
                MutateCause::Client,
                Some("c1"),
                Some(5),
                &[
                    "XCLAIM",
                    "st:0",
                    "g1",
                    "c1",
                    "0",
                    "1000-0",
                    "TIME",
                    "1000",
                    "RETRYCOUNT",
                    "1",
                    "FORCE",
                    "JUSTID",
                    "LASTID",
                    "1000-0",
                ],
            ),
        ],
    );
    let empty_ac_reply = RespValue::Array {
        elements: vec![
            bulk("0-0"),
            RespValue::Array { elements: vec![] },
            RespValue::Array { elements: vec![] },
        ],
    };
    let xrg_reply = RespValue::Array {
        elements: vec![RespValue::Array {
            elements: vec![
                bulk("st:0"),
                RespValue::Array {
                    elements: vec![RespValue::Array {
                        elements: vec![
                            bulk("1000-0"),
                            RespValue::Array {
                                elements: vec![bulk("f"), bulk("v1")],
                            },
                        ],
                    }],
                },
            ],
        }],
    };
    run2.client_ops = vec![
        mk_op(
            1,
            "c1",
            1,
            "XADD",
            &["st:0", "1000-0", "f", "v1"],
            ClientOutcome::Ok,
            Some(bulk("1000-0")),
            90,
            Some(110),
        ),
        mk_op(
            2,
            "c1",
            2,
            "XGROUP",
            &["CREATE", "st:0", "g1", "0"],
            ClientOutcome::Ok,
            Some(ok_status()),
            190,
            Some(210),
        ),
        mk_op(
            3,
            "c1",
            3,
            "XGROUP",
            &["CREATECONSUMER", "st:0", "g1", "c1"],
            ClientOutcome::Ok,
            Some(RespValue::Int { val: 1 }),
            240,
            Some(260),
        ),
        // Standalone no-op XAUTOCLAIM (0 trace records).
        mk_op(
            4,
            "c1",
            4,
            "XAUTOCLAIM",
            &["st:0", "g1", "c1", "0", "0-0", "COUNT", "2"],
            ClientOutcome::Ok,
            Some(empty_ac_reply.clone()),
            290,
            Some(310),
        ),
        // MULTI: no-op XAUTOCLAIM followed by mutating XREADGROUP.
        {
            let mut multi_op = mk_op(
                5,
                "c1",
                5,
                "MULTI",
                &[],
                ClientOutcome::Ok,
                Some(RespValue::Array {
                    elements: vec![empty_ac_reply, xrg_reply],
                }),
                390,
                Some(410),
            );
            multi_op.sub_ops = Some(vec![
                SubOpRecord {
                    wire_seq: 6,
                    cmd: ByteStr::from("XAUTOCLAIM"),
                    args: ["st:0", "g1", "c1", "0", "0-0", "COUNT", "2"]
                        .into_iter()
                        .map(ByteStr::from)
                        .collect(),
                    queue_reply: Some(RespValue::Status {
                        val: ByteStr::from("QUEUED"),
                    }),
                },
                SubOpRecord {
                    wire_seq: 7,
                    cmd: ByteStr::from("XREADGROUP"),
                    args: ["GROUP", "g1", "c1", "COUNT", "2", "STREAMS", "st:0", ">"]
                        .into_iter()
                        .map(ByteStr::from)
                        .collect(),
                    queue_reply: Some(RespValue::Status {
                        val: ByteStr::from("QUEUED"),
                    }),
                },
            ]);
            multi_op
        },
    ];
    let sol2 = run_solver(&run2);
    assert!(
        sol2.violations.is_empty(),
        "no-op XAUTOCLAIM standalone and inside MULTI before XREADGROUP must pass: {:?}",
        sol2.violations
    );
}
