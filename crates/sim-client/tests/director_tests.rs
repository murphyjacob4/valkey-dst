// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

use dst_schema::{
    AtomTrigger, AtomWindow, ChainPoint, ClientDirectiveSpec, ClockTarget, CrashPolicy,
    DirectorEventKind, DirectorTraceRecord, DisconnectMechanism, DiskEventPhase, DiskOpKind,
    ErrorDirtyBehavior, FaultAction, FaultAtom, FaultNodeRef, FaultSchedule, InitialRole,
    InjectedErrno, LifecycleTransition, LinkDirection, PartitionDropMode, PartitionEndpoint,
    PartitionLinkRule, PortFilter, QuiesceEnvelope, ReleaseOrder, ServerNodeSpec, SimDiskCtrlCmd,
    SimDiskCtrlResp, SimDiskEndpointSpec, SimDiskEventRecord, SimDiskOp, SimDiskPhase,
    SocketIoFaultMode, TopologyMode, TopologySpec, SCHEMA_VERSION_V1,
};
use sim_client::director::{DirectorEnv, SimDirector};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
enum MockAction {
    SimDisk(SimDiskCtrlCmd),
    SimFaults(String, String),
    Supervisor(String, String),
    Admin {
        req_id: u32,
        node_id: String,
        bound_run_id: Option<String>,
        pipeline: Vec<Vec<String>>,
    },
    ClientDir(ClientDirectiveSpec),
}

struct MockEnv {
    now_us: u64,
    actions: Vec<MockAction>,
    traces: Vec<DirectorTraceRecord>,
    simdisk_result: Result<SimDiskCtrlResp, String>,
    simfaults_err: Option<String>,
    supervisor_err: Option<String>,
}

impl MockEnv {
    fn new(now_ms: u64) -> Self {
        Self {
            now_us: now_ms * 1000,
            actions: Vec::new(),
            traces: Vec::new(),
            simdisk_result: Ok(SimDiskCtrlResp {
                ok: true,
                crash_id: None,
                error: None,
            }),
            simfaults_err: None,
            supervisor_err: None,
        }
    }

    fn set_ms(&mut self, ms: u64) {
        self.now_us = ms * 1000;
    }
}

impl DirectorEnv for MockEnv {
    fn now_us(&self) -> u64 {
        self.now_us
    }

    fn simdisk_ctrl_rpc(&mut self, cmd: &SimDiskCtrlCmd) -> Result<SimDiskCtrlResp, String> {
        self.actions.push(MockAction::SimDisk(cmd.clone()));
        self.simdisk_result.clone()
    }

    fn emit_simfaults_cmd(&mut self, node_id: &str, line: &str) -> Result<(), String> {
        self.actions
            .push(MockAction::SimFaults(node_id.into(), line.into()));
        self.simfaults_err.clone().map_or(Ok(()), Err)
    }

    fn emit_supervisor_cmd(&mut self, node_id: &str, line: &str) -> Result<(), String> {
        self.actions
            .push(MockAction::Supervisor(node_id.into(), line.into()));
        self.supervisor_err.clone().map_or(Ok(()), Err)
    }

    fn dispatch_valkey_admin(
        &mut self,
        req_id: u32,
        node_id: &str,
        bound_run_id: Option<&str>,
        pipeline: &[Vec<String>],
    ) -> Result<(), String> {
        self.actions.push(MockAction::Admin {
            req_id,
            node_id: node_id.into(),
            bound_run_id: bound_run_id.map(ToOwned::to_owned),
            pipeline: pipeline.to_vec(),
        });
        Ok(())
    }

    fn emit_client_directive(&mut self, dir: &ClientDirectiveSpec) {
        self.actions.push(MockAction::ClientDir(dir.clone()));
    }

    fn write_trace(&mut self, rec: &DirectorTraceRecord) {
        self.traces.push(rec.clone());
    }
}

fn node_ref(id: &str) -> FaultNodeRef {
    FaultNodeRef::Node { node_id: id.into() }
}

fn cmd(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|&s| s.to_owned()).collect()
}

fn atom_w(
    id: u32,
    rng_seed: u64,
    trigger: AtomTrigger,
    after_ms: u64,
    until_ms: u64,
    delay_ms: u64,
    action: FaultAction,
) -> FaultAtom {
    FaultAtom {
        id,
        rng_seed,
        trigger,
        window: AtomWindow {
            after_ms,
            until_ms,
            delay_ms,
        },
        action,
    }
}

fn atom(id: u32, rng_seed: u64, trigger: AtomTrigger, action: FaultAction) -> FaultAtom {
    atom_w(id, rng_seed, trigger, 1000, 6000, 0, action)
}

fn node_spec(
    id: &str,
    ip: &str,
    role: InitialRole,
    simdisk: bool,
    bus: Option<u16>,
) -> ServerNodeSpec {
    ServerNodeSpec {
        node_id: id.into(),
        ip: ip.into(),
        port: 6379,
        cluster_bus_port: bus,
        bandwidth_mbps: 1000,
        initial_role: role,
        initial_primary_node: (role == InitialRole::Replica).then(|| "n1".into()),
        initial_slots: None,
        simdisk_enabled: simdisk,
        auto_restart_ms: Some(500),
        valkey_config: BTreeMap::new(),
    }
}

fn make_schedule(nodes: Vec<ServerNodeSpec>, atoms: Vec<FaultAtom>) -> FaultSchedule {
    let mode = if nodes.iter().any(|n| n.cluster_bus_port.is_some()) {
        TopologyMode::Cluster
    } else if nodes.len() > 1 {
        TopologyMode::Replication
    } else {
        TopologyMode::Standalone
    };
    FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 7,
        scenario: "unit".into(),
        topology: TopologySpec {
            mode,
            switch_latency_us: 1000,
            simdisk: SimDiskEndpointSpec {
                ip: "11.0.0.100".into(),
                data_port: 19001,
                ctrl_port: 19002,
            },
            client_ip: "11.0.0.10".into(),
            nodes,
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: 1000,
            fault_stop_ms: 10_000,
            settle_ms: 1500,
            quiesce_lead_ms: 300,
            liveness_bound_ms: 3000,
            liveness_sustain_ms: 1000,
            stop_time_ms: 16_000,
            no_quiesce: false,
        },
        expected_violations: vec![],
        sometimes_assertions: vec![],
        atoms,
    }
}

fn disk_event(
    node_id: &str,
    phase: SimDiskPhase,
    op: SimDiskOp,
    path: &str,
    errno: i32,
) -> SimDiskEventRecord {
    SimDiskEventRecord {
        seq: 1,
        node_id: node_id.into(),
        t_us: 2_000_000,
        submit_us: 2_000_000,
        phase,
        op,
        inode: Some(7),
        dir_inode: Some(2),
        path: Some(path.into()),
        old_path: None,
        write_off: Some(0),
        write_len: Some(16),
        staged_size: Some(16),
        durable_size: Some(0),
        errno,
        crash_id: None,
        crash_policy: None,
        durable_files: None,
    }
}

#[test]
fn rejects_unsupported_schema_version() {
    let mut sched = make_schedule(
        vec![node_spec(
            "n1",
            "11.0.0.1",
            InitialRole::Primary,
            true,
            None,
        )],
        vec![],
    );
    sched.schema_version = 99;
    assert!(SimDirector::new(sched).is_err());
}

#[test]
fn r7_bug5_crash_sets_policy_synchronously_before_supervisor_and_aborts_on_failure() {
    let sched = make_schedule(
        vec![
            node_spec("n1", "11.0.0.1", InitialRole::Primary, true, None),
            node_spec("n2", "11.0.0.2", InitialRole::Replica, false, None),
        ],
        vec![
            atom(
                1,
                12345,
                AtomTrigger::Time { at_ms: 2000 },
                FaultAction::Crash {
                    target: node_ref("n1"),
                    crash_policy: CrashPolicy::SabotageDropDurableBytes { max_bytes: 64 },
                    restart_after_ms: Some(400),
                },
            ),
            atom(
                2,
                67890,
                AtomTrigger::Time { at_ms: 2500 },
                FaultAction::Crash {
                    target: node_ref("n2"),
                    crash_policy: CrashPolicy::Drop,
                    restart_after_ms: None,
                },
            ),
            atom(
                3,
                11111,
                AtomTrigger::Time { at_ms: 3000 },
                FaultAction::Restart {
                    target: FaultNodeRef::SameAsAtom { ref_id: 2 },
                },
            ),
        ],
    );

    let mut env = MockEnv::new(2000);
    let mut dir = SimDirector::new_with_env(sched, &mut env).unwrap();
    dir.on_tick(&mut env);
    assert_eq!(
        env.actions,
        vec![
            MockAction::SimDisk(SimDiskCtrlCmd::SetCrashPolicy {
                node_id: "n1".into(),
                policy: CrashPolicy::SabotageDropDurableBytes { max_bytes: 64 },
                seed: Some(12345),
            }),
            MockAction::Supervisor("n1".into(), "CRASH 2000 0 400".into()),
        ]
    );

    env.actions.clear();
    env.set_ms(2500);
    dir.on_tick(&mut env);
    assert_eq!(
        env.actions,
        vec![MockAction::Supervisor("n2".into(), "CRASH 2500 0".into())]
    );

    env.actions.clear();
    env.set_ms(3000);
    dir.on_tick(&mut env);
    assert_eq!(
        env.actions,
        vec![MockAction::Supervisor("n2".into(), "RESTART 3000".into())]
    );

    // Failure path: ok=false or RPC error MUST abort CRASH and expire atom.
    for fail_res in [
        Ok(SimDiskCtrlResp {
            ok: false,
            crash_id: None,
            error: Some("denied".into()),
        }),
        Err("connection refused".into()),
    ] {
        let sched = make_schedule(
            vec![node_spec(
                "n1",
                "11.0.0.1",
                InitialRole::Primary,
                true,
                None,
            )],
            vec![atom(
                1,
                99,
                AtomTrigger::Time { at_ms: 2000 },
                FaultAction::Crash {
                    target: node_ref("n1"),
                    crash_policy: CrashPolicy::UnsyncedPrefix,
                    restart_after_ms: Some(300),
                },
            )],
        );
        let mut env = MockEnv::new(2000);
        env.simdisk_result = fail_res;
        let mut dir = SimDirector::new_with_env(sched, &mut env).unwrap();
        dir.on_tick(&mut env);

        assert_eq!(env.actions.len(), 1);
        assert!(matches!(
            env.actions[0],
            MockAction::SimDisk(SimDiskCtrlCmd::SetCrashPolicy { .. })
        ));
        assert!(env
            .traces
            .iter()
            .any(|t| t.event == DirectorEventKind::AtomExpired && t.atom_id == Some(1)));
        assert!(!env
            .traces
            .iter()
            .any(|t| t.event == DirectorEventKind::AtomFired));
    }
}

#[test]
fn r7_bug6_valkey_admin_run_id_binding_sent_bytes_gating_and_quiesce_complete_ordering() {
    let undo_pipe = vec![cmd(&["CONFIG", "SET", "appendfsync", "always"])];
    let mk_admin = |id, at_ms, val: &str| {
        atom(
            id,
            id as u64,
            AtomTrigger::Time { at_ms },
            FaultAction::ValkeyAdmin {
                target: node_ref("n1"),
                settle_sensitive: true,
                bind_to_current_run_id: true,
                pipeline: vec![cmd(&["CONFIG", "SET", "appendfsync", val])],
                undo_after_ms: None,
                quiesce_undo: Some(undo_pipe.clone()),
            },
        )
    };
    let sched = make_schedule(
        vec![node_spec(
            "n1",
            "11.0.0.1",
            InitialRole::Primary,
            true,
            None,
        )],
        vec![
            mk_admin(1, 1500, "no"),
            mk_admin(2, 2000, "no"),
            mk_admin(3, 2500, "everysec"),
        ],
    );

    let mut env = MockEnv::new(1500);
    let mut dir = SimDirector::new_with_env(sched, &mut env).unwrap();

    // Atom 1 expires cleanly when run_id is unknown.
    dir.on_tick(&mut env);
    assert!(env.actions.is_empty());
    assert!(env
        .traces
        .iter()
        .any(|t| t.atom_id == Some(1) && t.event == DirectorEventKind::AtomExpired));

    // INFO reports run_id -> atoms 2 & 3 bind to it.
    let fields = BTreeMap::from([
        ("run_id".into(), "run_abc_123".into()),
        ("role".into(), "master".into()),
    ]);
    dir.on_info_sample("n1", true, &fields, &mut env);

    env.set_ms(2000);
    dir.on_tick(&mut env);
    let MockAction::Admin {
        req_id: req2,
        ref bound_run_id,
        ..
    } = env.actions[0]
    else {
        panic!("expected admin");
    };
    assert_eq!(bound_run_id.as_deref(), Some("run_abc_123"));
    dir.on_admin_done(req2, false, false, &mut env); // sent_any_bytes=false -> NO undo!

    env.set_ms(2500);
    dir.on_tick(&mut env);
    let MockAction::Admin {
        req_id: req3,
        ref bound_run_id,
        ..
    } = env.actions[1]
    else {
        panic!("expected admin");
    };
    assert_eq!(bound_run_id.as_deref(), Some("run_abc_123"));
    dir.on_admin_done(req3, true, false, &mut env); // sent_any_bytes=true -> MUST undo!

    // Auto-quiesce at fault_stop_ms - quiesce_lead_ms = 9700ms dispatches undo with bound_run_id=None.
    env.actions.clear();
    env.set_ms(9700);
    dir.on_tick(&mut env);
    assert_eq!(env.actions.len(), 1);
    let MockAction::Admin {
        req_id: undo_req,
        ref node_id,
        ref bound_run_id,
        ref pipeline,
    } = env.actions[0]
    else {
        panic!("expected undo");
    };
    assert_eq!(
        (node_id.as_str(), bound_run_id, pipeline),
        ("n1", &None, &undo_pipe)
    );
    assert!(!dir.is_quiesced());
    assert!(env
        .traces
        .iter()
        .any(|t| t.event == DirectorEventKind::QuiesceStart));
    assert!(!env
        .traces
        .iter()
        .any(|t| t.event == DirectorEventKind::QuiesceComplete));

    // Completing undo emits AdminReply strictly before QuiesceComplete.
    env.set_ms(9710);
    dir.on_admin_done(undo_req, true, true, &mut env);
    assert!(dir.is_quiesced());
    let n = env.traces.len();
    assert_eq!(env.traces[n - 2].event, DirectorEventKind::AdminReply);
    assert_eq!(env.traces[n - 1].event, DirectorEventKind::QuiesceComplete);
}

#[test]
fn short_write_bytes_and_sibling_disk_rule_preservation() {
    let sched = make_schedule(
        vec![node_spec(
            "n1",
            "11.0.0.1",
            InitialRole::Primary,
            true,
            None,
        )],
        vec![
            atom(
                1,
                11,
                AtomTrigger::Time { at_ms: 2000 },
                FaultAction::DiskDelay {
                    target: node_ref("n1"),
                    ops: vec![DiskOpKind::Fsync],
                    path_glob: "*.aof".into(),
                    min_us: 1000,
                    max_us: 2000,
                    duration_ms: 500,
                },
            ),
            atom(
                2,
                22,
                AtomTrigger::Time { at_ms: 2050 },
                FaultAction::DiskErrno {
                    target: node_ref("n1"),
                    ops: vec![DiskOpKind::Write],
                    path_glob: "*.aof".into(),
                    errno: InjectedErrno::Enospc,
                    count: 2,
                    skip_hits: 0,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: Some(16),
                },
            ),
            atom(
                3,
                33,
                AtomTrigger::Time { at_ms: 2100 },
                FaultAction::DiskStall {
                    target: node_ref("n1"),
                    ops: vec![DiskOpKind::Rename],
                    path_glob: "*.manifest".into(),
                    release_ms: 600,
                    release_order: ReleaseOrder::Lifo,
                    permanent: false,
                },
            ),
            atom(
                4,
                44,
                AtomTrigger::Time { at_ms: 2150 },
                FaultAction::DiskErrno {
                    target: node_ref("n1"),
                    ops: vec![DiskOpKind::Fdatasync],
                    path_glob: "*.aof".into(),
                    errno: InjectedErrno::Eio,
                    count: 3,
                    skip_hits: 0,
                    error_dirty_behavior: ErrorDirtyBehavior::DiscardDirtyPages,
                    short_write_bytes: None,
                },
            ),
        ],
    );

    let mut env = MockEnv::new(2000);
    let mut dir = SimDirector::new_with_env(sched, &mut env).unwrap();
    dir.on_tick(&mut env);

    // Bug B2 fix: short_write_bytes sets fail_errno = None and short_write_bytes = Some(16).
    env.actions.clear();
    env.set_ms(2050);
    dir.on_tick(&mut env);
    let MockAction::SimDisk(SimDiskCtrlCmd::SetFault { ref rule, .. }) = env.actions[0] else {
        panic!("expected SetFault");
    };
    assert_eq!(
        (
            rule.rule_id,
            rule.fail_errno,
            rule.short_write_bytes,
            rule.max_hits
        ),
        (2, None, Some(16), Some(2))
    );

    env.set_ms(2100);
    dir.on_tick(&mut env);
    env.set_ms(2150);
    dir.on_tick(&mut env);

    // 1 short-write (errno=0) consumes atom 2 (2->1); 1 EIO consumes atom 4 (3->2).
    let sw_ev = disk_event("n1", SimDiskPhase::Complete, SimDiskOp::Write, "a.aof", 0);
    dir.on_disk_event(&sw_ev, &mut env);
    dir.on_disk_event(
        &disk_event(
            "n1",
            SimDiskPhase::Complete,
            SimDiskOp::Fdatasync,
            "a.aof",
            libc::EIO,
        ),
        &mut env,
    );

    // Atom 1 (DiskDelay) ends at 2500ms -> ClearFaults + re-install siblings 2(rem=1), 3(hold), 4(rem=2).
    env.actions.clear();
    env.set_ms(2500);
    dir.on_tick(&mut env);
    assert_eq!(env.actions.len(), 4);
    assert_eq!(
        env.actions[0],
        MockAction::SimDisk(SimDiskCtrlCmd::ClearFaults {
            node_id: "n1".into()
        })
    );
    assert!(
        matches!(&env.actions[1], MockAction::SimDisk(SimDiskCtrlCmd::SetFault { rule, .. })
        if rule.rule_id == 2 && rule.max_hits == Some(1) && rule.fail_errno.is_none() && rule.short_write_bytes == Some(16))
    );
    assert!(
        matches!(&env.actions[2], MockAction::SimDisk(SimDiskCtrlCmd::SetFault { rule, .. })
        if rule.rule_id == 3 && rule.hold)
    );
    assert!(
        matches!(&env.actions[3], MockAction::SimDisk(SimDiskCtrlCmd::SetFault { rule, .. })
        if rule.rule_id == 4 && rule.max_hits == Some(2) && rule.fail_errno == Some(InjectedErrno::Eio))
    );

    // Exhaust atom 2 (1->0); when atom 3 (DiskStall) ends at 2700ms, ClearFaults + re-install sibling 4
    // MUST happen strictly BEFORE ReleaseHolds so unblocked ops cannot re-match the expiring hold rule.
    dir.on_disk_event(&sw_ev, &mut env);
    env.actions.clear();
    env.set_ms(2700);
    dir.on_tick(&mut env);
    assert_eq!(env.actions.len(), 3);
    assert_eq!(
        env.actions[0],
        MockAction::SimDisk(SimDiskCtrlCmd::ClearFaults {
            node_id: "n1".into()
        })
    );
    assert!(
        matches!(&env.actions[1], MockAction::SimDisk(SimDiskCtrlCmd::SetFault { rule, .. })
        if rule.rule_id == 4 && rule.max_hits == Some(2))
    );
    assert_eq!(
        env.actions[2],
        MockAction::SimDisk(SimDiskCtrlCmd::ReleaseHolds {
            node_id: "n1".into(),
            rule_id: Some(3),
            order: ReleaseOrder::Lifo,
            seed: Some(33),
        })
    );
}

#[test]
fn triggers_selectors_simfaults_formats_and_error_handling() {
    let sched = make_schedule(
        vec![
            node_spec("n1", "11.0.0.1", InitialRole::Primary, true, Some(16379)),
            node_spec("n2", "11.0.0.2", InitialRole::Replica, true, Some(16379)),
        ],
        vec![
            atom(
                1,
                10,
                AtomTrigger::DiskEvent {
                    node: FaultNodeRef::AnyServer,
                    ops: vec![DiskOpKind::Truncate],
                    path_glob: "*.aof".into(),
                    phase: DiskEventPhase::Completed,
                },
                FaultAction::ProcessPause {
                    target: FaultNodeRef::SameAsTrigger,
                    duration_ms: 200,
                    freeze_monotonic: true,
                },
            ),
            atom_w(
                2,
                3,
                AtomTrigger::AtomChain {
                    ref_id: 1,
                    on: ChainPoint::End,
                },
                1000,
                6000,
                50,
                FaultAction::ClockJump {
                    target: FaultNodeRef::AnyServer,
                    clock: ClockTarget::Realtime,
                    delta_us: -500_000,
                },
            ),
            atom(
                3,
                5,
                AtomTrigger::InfoEdge {
                    node: FaultNodeRef::CurrentRole {
                        role: InitialRole::Primary,
                    },
                    field: "aof_rewrite_in_progress".into(),
                    equals: "1".into(),
                },
                FaultAction::ClockSkew {
                    target: FaultNodeRef::CurrentRole {
                        role: InitialRole::Primary,
                    },
                    clock: ClockTarget::Both,
                    ppm: 2500,
                    duration_ms: 1000,
                },
            ),
            atom(
                4,
                7,
                AtomTrigger::NodeLifecycle {
                    node: node_ref("n1"),
                    transition: LifecycleTransition::Down,
                },
                FaultAction::NetworkPartition {
                    links: vec![PartitionLinkRule {
                        src: PartitionEndpoint::Node {
                            node_id: "n1".into(),
                        },
                        dst: PartitionEndpoint::Node {
                            node_id: "n2".into(),
                        },
                        direction: LinkDirection::Symmetric,
                        port_filter: PortFilter::ClusterBusPort,
                        mode: PartitionDropMode::RejectEconnreset,
                    }],
                    duration_ms: 300,
                },
            ),
            atom(
                5,
                9,
                AtomTrigger::AtomChain {
                    ref_id: 4,
                    on: ChainPoint::Fire,
                },
                FaultAction::ClientDirective {
                    directive: ClientDirectiveSpec::AbruptDisconnect {
                        pool_id: Some("rw".into()),
                        mechanism: DisconnectMechanism::CloseFin,
                        count: 2,
                    },
                },
            ),
        ],
    );

    let mut env = MockEnv::new(2000);
    let mut dir = SimDirector::new_with_env(sched, &mut env).unwrap();

    // Ftruncate -> Truncate matches atom 1 on n2 (SameAsTrigger).
    dir.on_disk_event(
        &disk_event(
            "n2",
            SimDiskPhase::Complete,
            SimDiskOp::Ftruncate,
            "x.aof",
            0,
        ),
        &mut env,
    );
    assert_eq!(
        env.actions,
        vec![MockAction::SimFaults(
            "n2".into(),
            "PAUSE 2000 2200 1".into()
        )]
    );

    // Atom 1 ends at 2200 -> triggers atom 2 (delay 50ms -> fires at 2250 on n2 via seed 3 % 2).
    env.actions.clear();
    env.set_ms(2200);
    dir.on_tick(&mut env);
    assert!(env.actions.is_empty());
    env.set_ms(2250);
    dir.on_tick(&mut env);
    assert_eq!(
        env.actions,
        vec![MockAction::SimFaults(
            "n2".into(),
            "CLOCK_STEP 2250 -500000 realtime".into()
        )]
    );

    // Role swap via INFO: n1->slave, n2->master, rising edge 0->1 fires ClockSkew on n2.
    env.actions.clear();
    env.set_ms(2400);
    dir.on_info_sample(
        "n1",
        true,
        &BTreeMap::from([
            ("role".into(), "slave".into()),
            ("aof_rewrite_in_progress".into(), "1".into()),
        ]),
        &mut env,
    );
    dir.on_info_sample(
        "n2",
        true,
        &BTreeMap::from([
            ("role".into(), "master".into()),
            ("aof_rewrite_in_progress".into(), "0".into()),
        ]),
        &mut env,
    );
    assert!(env.actions.is_empty());
    env.set_ms(2500);
    dir.on_info_sample(
        "n2",
        true,
        &BTreeMap::from([
            ("role".into(), "master".into()),
            ("aof_rewrite_in_progress".into(), "1".into()),
        ]),
        &mut env,
    );
    assert_eq!(
        env.actions,
        vec![MockAction::SimFaults(
            "n2".into(),
            "CLOCK_SKEW 2500 3500 2500 both".into()
        )]
    );

    // NodeLifecycle Down on n1 fires partition (atom 4) + chained ClientDirective (atom 5), then heals at 3300ms.
    env.actions.clear();
    env.set_ms(3000);
    dir.on_info_sample("n1", false, &BTreeMap::new(), &mut env);
    assert_eq!(
        env.actions,
        vec![
            MockAction::SimFaults(
                "n1".into(),
                "PARTITION 3000 3300 n1 n2:16379 symmetric reject_econnreset".into()
            ),
            MockAction::SimFaults(
                "n2".into(),
                "PARTITION 3000 3300 n1 n2:16379 symmetric reject_econnreset".into()
            ),
            MockAction::ClientDir(ClientDirectiveSpec::AbruptDisconnect {
                pool_id: Some("rw".into()),
                mechanism: DisconnectMechanism::CloseFin,
                count: 2,
            }),
        ]
    );
    env.actions.clear();
    env.set_ms(3300);
    dir.on_tick(&mut env);
    assert_eq!(
        env.actions,
        vec![
            MockAction::SimFaults("n1".into(), "HEAL 3300 n1 n2:16379".into()),
            MockAction::SimFaults("n2".into(), "HEAL 3300 n1 n2:16379".into()),
        ]
    );

    // emit_simfaults_cmd error expires atom cleanly.
    let err_sched = make_schedule(
        vec![node_spec(
            "n1",
            "11.0.0.1",
            InitialRole::Primary,
            true,
            None,
        )],
        vec![atom(
            1,
            1,
            AtomTrigger::Time { at_ms: 1500 },
            FaultAction::ClockJump {
                target: node_ref("n1"),
                clock: ClockTarget::Monotonic,
                delta_us: 1000,
            },
        )],
    );
    let mut err_env = MockEnv::new(1500);
    err_env.simfaults_err = Some("pipe closed".into());
    let mut err_dir = SimDirector::new_with_env(err_sched, &mut err_env).unwrap();
    err_dir.on_tick(&mut err_env);
    assert!(err_env
        .traces
        .iter()
        .any(|t| t.atom_id == Some(1) && t.event == DirectorEventKind::AtomExpired));
    assert!(!err_env
        .traces
        .iter()
        .any(|t| t.event == DirectorEventKind::AtomFired));
}

#[test]
fn quiesce_with_zero_undos_completes_immediately_and_heals_active_partition() {
    let sched = make_schedule(
        vec![
            node_spec("n1", "11.0.0.1", InitialRole::Primary, true, None),
            node_spec("n2", "11.0.0.2", InitialRole::Replica, true, None),
        ],
        vec![
            atom(
                1,
                1,
                AtomTrigger::Time { at_ms: 2000 },
                FaultAction::NetworkPartition {
                    links: vec![PartitionLinkRule {
                        src: PartitionEndpoint::Node {
                            node_id: "n1".into(),
                        },
                        dst: PartitionEndpoint::Node {
                            node_id: "n2".into(),
                        },
                        direction: LinkDirection::OutboundOnly,
                        port_filter: PortFilter::DataPort,
                        mode: PartitionDropMode::Blackhole,
                    }],
                    duration_ms: 5000,
                },
            ),
            atom_w(
                2,
                2,
                AtomTrigger::Time { at_ms: 8000 },
                7000,
                9000,
                0,
                FaultAction::ClockJump {
                    target: node_ref("n1"),
                    clock: ClockTarget::Realtime,
                    delta_us: 10_000,
                },
            ),
        ],
    );

    let mut env = MockEnv::new(2000);
    let mut dir = SimDirector::new_with_env(sched, &mut env).unwrap();
    dir.on_tick(&mut env);
    assert_eq!(
        env.actions,
        vec![MockAction::SimFaults(
            "n1".into(),
            "PARTITION 2000 7000 n1 n2:6379 oneway blackhole".into()
        )]
    );

    env.actions.clear();
    env.set_ms(4000);
    dir.quiesce(&mut env);
    assert!(dir.is_quiesced());
    assert_eq!(
        env.actions,
        vec![MockAction::SimFaults(
            "n1".into(),
            "HEAL 4000 n1 n2:6379".into()
        )]
    );
    assert!(env
        .traces
        .iter()
        .any(|t| t.atom_id == Some(2) && t.event == DirectorEventKind::AtomExpired));
    assert_eq!(
        env.traces.last().unwrap().event,
        DirectorEventKind::QuiesceComplete
    );
}

#[test]
fn disk_event_held_failed_node_up_and_inflight_admin_quiesce_race() {
    let undo_pipe = vec![cmd(&["CONFIG", "SET", "save", ""])];
    let sched = make_schedule(
        vec![node_spec(
            "n1",
            "11.0.0.1",
            InitialRole::Primary,
            true,
            None,
        )],
        vec![
            atom(
                1,
                101,
                AtomTrigger::DiskEvent {
                    node: node_ref("n1"),
                    ops: vec![DiskOpKind::Fsync],
                    path_glob: "*.incr.aof".into(),
                    phase: DiskEventPhase::Held,
                },
                FaultAction::ValkeyAdmin {
                    target: FaultNodeRef::SameAsTrigger,
                    settle_sensitive: false,
                    bind_to_current_run_id: false,
                    pipeline: vec![cmd(&["BGREWRITEAOF"])],
                    undo_after_ms: None,
                    quiesce_undo: Some(undo_pipe.clone()),
                },
            ),
            atom(
                2,
                202,
                AtomTrigger::DiskEvent {
                    node: node_ref("n1"),
                    ops: vec![DiskOpKind::Write],
                    path_glob: "*".into(),
                    phase: DiskEventPhase::Failed,
                },
                FaultAction::Crash {
                    target: FaultNodeRef::SameAsTrigger,
                    crash_policy: CrashPolicy::Land,
                    restart_after_ms: Some(250),
                },
            ),
            atom(
                3,
                303,
                AtomTrigger::NodeLifecycle {
                    node: node_ref("n1"),
                    transition: LifecycleTransition::Up,
                },
                FaultAction::ClientDirective {
                    directive: ClientDirectiveSpec::LoadBurst {
                        pool_id: None,
                        duration_ms: 200,
                    },
                },
            ),
        ],
    );

    let mut env = MockEnv::new(2000);
    let mut dir = SimDirector::new_with_env(sched, &mut env).unwrap();

    // Initial reachable=true must NOT fire NodeLifecycle::Up; false -> true DOES.
    dir.on_info_sample("n1", true, &BTreeMap::new(), &mut env);
    dir.on_info_sample("n1", false, &BTreeMap::new(), &mut env);
    assert!(env.actions.is_empty());
    dir.on_info_sample("n1", true, &BTreeMap::new(), &mut env);
    assert_eq!(
        env.actions,
        vec![MockAction::ClientDir(ClientDirectiveSpec::LoadBurst {
            pool_id: None,
            duration_ms: 200,
        })]
    );

    // Failed write triggers atom 2; supervisor error expires atom cleanly.
    env.actions.clear();
    env.supervisor_err = Some("sup pipe broken".into());
    dir.on_disk_event(
        &disk_event(
            "n1",
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            "a.aof",
            libc::EIO,
        ),
        &mut env,
    );
    assert!(env
        .traces
        .iter()
        .any(|t| t.atom_id == Some(2) && t.event == DirectorEventKind::AtomExpired));
    assert!(!env
        .traces
        .iter()
        .any(|t| t.atom_id == Some(2) && t.event == DirectorEventKind::AtomFired));
    env.supervisor_err = None;

    // Held fsync triggers atom 1, still in flight when quiesce() runs -> waits for initial + undo.
    env.actions.clear();
    dir.on_disk_event(
        &disk_event(
            "n1",
            SimDiskPhase::Held,
            SimDiskOp::Fsync,
            "appendonlydir/a.1.incr.aof",
            0,
        ),
        &mut env,
    );
    let MockAction::Admin { req_id: req1, .. } = env.actions[0] else {
        panic!("expected admin");
    };
    env.actions.clear();
    env.set_ms(4500);
    dir.quiesce(&mut env);
    assert!(!dir.is_quiesced());
    assert!(env.actions.is_empty());

    env.set_ms(4510);
    dir.on_admin_done(req1, true, true, &mut env);
    assert!(!dir.is_quiesced());
    let MockAction::Admin {
        req_id: undo_req,
        ref bound_run_id,
        ref pipeline,
        ..
    } = env.actions[0]
    else {
        panic!("expected undo");
    };
    assert_eq!((bound_run_id, pipeline), (&None, &undo_pipe));

    env.set_ms(4520);
    dir.on_admin_done(undo_req, true, true, &mut env);
    assert!(dir.is_quiesced());
    assert_eq!(
        env.traces.last().unwrap().event,
        DirectorEventKind::QuiesceComplete
    );
}

#[test]
fn socket_io_fault_emits_wire_rule_chains_on_end_and_clears_on_quiesce() {
    let sched = make_schedule(
        vec![node_spec(
            "n1",
            "11.0.0.1",
            InitialRole::Primary,
            true,
            None,
        )],
        vec![
            atom(
                1,
                501,
                AtomTrigger::Time { at_ms: 2100 },
                FaultAction::SocketIoFault {
                    target: node_ref("n1"),
                    mode: SocketIoFaultMode::ShortWrite,
                    every_n: 3,
                    short_bytes: Some(17),
                    duration_ms: 400,
                },
            ),
            atom(
                2,
                502,
                AtomTrigger::AtomChain {
                    ref_id: 1,
                    on: ChainPoint::End,
                },
                FaultAction::SocketIoFault {
                    target: FaultNodeRef::SameAsAtom { ref_id: 1 },
                    mode: SocketIoFaultMode::Eagain,
                    every_n: 2,
                    short_bytes: None,
                    duration_ms: 3000,
                },
            ),
        ],
    );

    let mut env = MockEnv::new(2000);
    let mut dir = SimDirector::new_with_env(sched, &mut env).unwrap();

    // Atom 1 fires at 2100ms.
    env.set_ms(2100);
    dir.on_tick(&mut env);
    assert_eq!(
        env.actions,
        vec![MockAction::SimFaults(
            "n1".into(),
            "SOCK_IO_FAULT 2100 400 short_write 3 17".into(),
        )]
    );

    // Atom 1 ends at 2500ms -> chains atom 2 (Eagain, short_bytes=0).
    env.actions.clear();
    env.set_ms(2500);
    dir.on_tick(&mut env);
    assert_eq!(
        env.actions,
        vec![MockAction::SimFaults(
            "n1".into(),
            "SOCK_IO_FAULT 2500 3000 eagain 2 0".into(),
        )]
    );

    // Quiesce at 3000ms truncates active atom 2 via SOCK_IO_CLEAR.
    env.actions.clear();
    env.set_ms(3000);
    dir.quiesce(&mut env);
    assert_eq!(
        env.actions,
        vec![MockAction::SimFaults(
            "n1".into(),
            "SOCK_IO_CLEAR 3000".into(),
        )]
    );
    assert!(dir.is_quiesced());
}

#[test]
fn disk_errno_skip_hits_forwards_and_tracks_remaining_skips_across_sibling_resync() {
    let sched = make_schedule(
        vec![node_spec(
            "n1",
            "11.0.0.1",
            InitialRole::Primary,
            true,
            None,
        )],
        vec![
            atom(
                1,
                11,
                AtomTrigger::Time { at_ms: 2000 },
                FaultAction::DiskDelay {
                    target: node_ref("n1"),
                    ops: vec![DiskOpKind::Fsync],
                    path_glob: "other.rdb".into(),
                    min_us: 1000,
                    max_us: 2000,
                    duration_ms: 500,
                },
            ),
            atom(
                2,
                22,
                AtomTrigger::Time { at_ms: 2050 },
                FaultAction::DiskErrno {
                    target: node_ref("n1"),
                    ops: vec![DiskOpKind::Write],
                    path_glob: "temp-rewriteaof*".into(),
                    errno: InjectedErrno::Eio,
                    count: 2,
                    skip_hits: 3,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: None,
                },
            ),
        ],
    );

    let mut env = MockEnv::new(2000);
    let mut dir = SimDirector::new_with_env(sched, &mut env).unwrap();
    dir.on_tick(&mut env);

    // Atom 2 installs rule with skip_hits=3, max_hits=Some(2).
    env.actions.clear();
    env.set_ms(2050);
    dir.on_tick(&mut env);
    let MockAction::SimDisk(SimDiskCtrlCmd::SetFault { ref rule, .. }) = env.actions[0] else {
        panic!("expected SetFault");
    };
    assert_eq!(
        (rule.rule_id, rule.skip_hits, rule.max_hits, rule.fail_errno),
        (2, 3, Some(2), Some(InjectedErrno::Eio))
    );

    // Non-matching path does not consume skip_hits.
    dir.on_disk_event(
        &disk_event(
            "n1",
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            "other.aof",
            0,
        ),
        &mut env,
    );
    // 2 matching writes succeed -> skip_hits drops 3 -> 1, max_hits stays Some(2).
    for _ in 0..2 {
        dir.on_disk_event(
            &disk_event(
                "n1",
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                "temp-rewriteaof-42.aof",
                0,
            ),
            &mut env,
        );
    }

    // Sibling atom 1 (DiskDelay) ends at 2500ms -> ClearFaults + re-install atom 2 with skip_hits=1, max_hits=Some(2).
    env.actions.clear();
    env.set_ms(2500);
    dir.on_tick(&mut env);
    assert_eq!(env.actions.len(), 2);
    assert_eq!(
        env.actions[0],
        MockAction::SimDisk(SimDiskCtrlCmd::ClearFaults {
            node_id: "n1".into()
        })
    );
    let MockAction::SimDisk(SimDiskCtrlCmd::SetFault { ref rule, .. }) = env.actions[1] else {
        panic!("expected re-installed SetFault");
    };
    assert_eq!(
        (rule.rule_id, rule.skip_hits, rule.max_hits),
        (2, 1, Some(2))
    );

    // 3rd matching write consumes final skip_hit (1 -> 0); 4th and 5th return EIO (max_hits 2 -> 0).
    dir.on_disk_event(
        &disk_event(
            "n1",
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            "temp-rewriteaof-42.aof",
            0,
        ),
        &mut env,
    );
    for _ in 0..2 {
        dir.on_disk_event(
            &disk_event(
                "n1",
                SimDiskPhase::Complete,
                SimDiskOp::Write,
                "temp-rewriteaof-42.aof",
                libc::EIO,
            ),
            &mut env,
        );
    }

    // Rule 2 is now exhausted; quiesce clears cleanly with no active rules left to restore.
    env.actions.clear();
    env.set_ms(3000);
    dir.quiesce(&mut env);
    assert!(dir.is_quiesced());
}

#[test]
fn failed_early_and_quiesce_admin_undos_retry_until_ok() {
    let sched = make_schedule(
        vec![node_spec(
            "n1",
            "11.0.0.1",
            InitialRole::Primary,
            true,
            None,
        )],
        vec![atom(
            1,
            7,
            AtomTrigger::Time { at_ms: 1500 },
            FaultAction::ValkeyAdmin {
                target: node_ref("n1"),
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![vec![
                    "CONFIG".into(),
                    "SET".into(),
                    "maxmemory-clients".into(),
                    "256kb".into(),
                ]],
                undo_after_ms: Some(300),
                quiesce_undo: Some(vec![vec![
                    "CONFIG".into(),
                    "SET".into(),
                    "maxmemory-clients".into(),
                    "0".into(),
                ]]),
            },
        )],
    );
    let mut env = MockEnv::new(1500);
    let mut dir = SimDirector::new_with_env(sched, &mut env).unwrap();

    // 1. Fire initial CONFIG SET maxmemory-clients 256kb -> ok=true.
    dir.on_tick(&mut env);
    assert_eq!(env.actions.len(), 1);
    let MockAction::Admin { req_id: r1, .. } = env.actions[0] else {
        panic!("expected initial Admin");
    };
    dir.on_admin_done(r1, true, true, &mut env);

    // 2. Early undo_after_ms fires at 1800ms, but fails transiently (ok=false, e.g. client eviction).
    env.actions.clear();
    env.set_ms(1800);
    dir.on_tick(&mut env);
    assert_eq!(env.actions.len(), 1);
    let MockAction::Admin { req_id: r2, .. } = env.actions[0] else {
        panic!("expected early undo Admin");
    };
    dir.on_admin_done(r2, true, false, &mut env);

    // 3. Quiesce at 2500ms MUST re-dispatch quiesce_undo because early undo failed.
    env.actions.clear();
    env.set_ms(2500);
    dir.quiesce(&mut env);
    assert!(!dir.is_quiesced());
    assert_eq!(env.actions.len(), 1);
    let MockAction::Admin { req_id: r3, .. } = env.actions[0] else {
        panic!("expected quiesce retry Admin");
    };

    // 4. First quiesce retry also fails transiently -> schedules a delayed retry at +100ms.
    env.actions.clear();
    dir.on_admin_done(r3, true, false, &mut env);
    assert!(!dir.is_quiesced());

    env.set_ms(2600);
    dir.on_tick(&mut env);
    assert_eq!(env.actions.len(), 1);
    let MockAction::Admin { req_id: r4, .. } = env.actions[0] else {
        panic!("expected delayed quiesce retry Admin");
    };
    dir.on_admin_done(r4, true, true, &mut env);
    assert!(dir.is_quiesced());
}
