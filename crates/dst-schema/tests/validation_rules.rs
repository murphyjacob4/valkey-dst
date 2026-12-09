// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use dst_schema::*;
use proptest::prelude::*;
use std::collections::BTreeMap;

fn base_workload() -> WorkloadSpec {
    WorkloadSpec {
        schema_version: 1,
        seed: 42,
        suite: "unit_suite".into(),
        timing: WorkloadTiming {
            start_ms: 2000,
            fault_start_ms: 5000,
            fault_stop_ms: 15000,
            stop_time_ms: 23000,
            drain_lead_ms: 800,
            op_timeout_ms: 3000,
            no_quiesce: false,
        },
        nodes: vec![
            ClientNodeEndpoint {
                node_id: "n1".into(),
                ip: "11.0.0.1".into(),
                port: 6379,
                tls_port: None,
                role_hint: NodeRoleHint::Primary,
            },
            ClientNodeEndpoint {
                node_id: "n2".into(),
                ip: "11.0.0.2".into(),
                port: 6379,
                tls_port: None,
                role_hint: NodeRoleHint::Replica,
            },
        ],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 4000,
            wait_repl_connected: true,
            wait_cluster_ok: false,
            init_commands: vec![],
        },
        preload: PreloadSpec {
            enabled: true,
            target_node: "n1".into(),
            db: 0,
            key_prefix: "p:".into(),
            key_count: 64,
            hash_tag_mode: PreloadHashTagMode::None,
            value_bytes: 128,
            trigger_bgrewriteaof_min_bytes: None,
            stop_on_oom: true,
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
            hot_key_bias_pct: 25,
            slot_spec: KeySlotSpec::Untagged,
        }],
        value_generators: BTreeMap::from([(
            "vg".into(),
            ValueGenSpec::TaggedAscii {
                min_bytes: 16,
                max_bytes: 64,
            },
        )]),
        command_templates: vec![CommandTemplate {
            id: "set_k".into(),
            mode: TemplateMode::Single,
            mutates_state_hint: true,
            pipeline_eligible: true,
            argv: vec![
                ArgExpr::Lit { val: "SET".into() },
                ArgExpr::Key {
                    keyspace: "ks".into(),
                    bind: Some("k1".into()),
                    same_slot_as: None,
                    distinct_from: None,
                },
                ArgExpr::Val { gen: "vg".into() },
            ],
            watch_keys: vec![],
            sub_commands: vec![],
        }],
        worker_pools: vec![WorkerPoolSpec {
            pool_id: "p1".into(),
            count: 2,
            target: WorkerTargetPolicy::FixedNode {
                node_id: "n1".into(),
            },
            protocol: RespProtocolVersion::Resp3,
            tracking: ClientTrackingMode::Standard,
            dbs: vec![0, 1],
            db_switch_prob_pct: 10,
            pacing_us: RangeU64 {
                min: 1000,
                max: 2000,
            },
            pipeline: PipelineSpec {
                prob_pct: 20,
                min_depth: 2,
                max_depth: 4,
            },
            abrupt_disconnect: AbruptDisconnectSpec {
                prob_pct: 0,
                mechanism: DisconnectMechanism::CloseFin,
                delay_after_send_us: RangeU64 { min: 0, max: 0 },
            },
            op_timeout_ms: None,
            auth: None,
            use_tls: false,
            dynamic_multi: None,
            dynamic_eval: None,
            wire_framing: None,
            slow_reader: None,
            traffic_phases: Vec::new(),
            stateful_workflow: None,
            weights: vec![TemplateWeight {
                template_id: "set_k".into(),
                weight: 10,
            }],
        }],
        observer_pools: vec![],
        tls: None,
        tls_fault_pools: vec![],
        explicit_worker_ops: None,
    }
}

fn base_schedule() -> FaultSchedule {
    FaultSchedule {
        schema_version: 1,
        seed: 42,
        scenario: "unit_scenario".into(),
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
                    simdisk_enabled: true,
                    auto_restart_ms: Some(1000),
                    valkey_config: BTreeMap::from([("save".into(), vec![String::new()])]),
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
                    simdisk_enabled: true,
                    auto_restart_ms: Some(1000),
                    valkey_config: BTreeMap::from([("save".into(), vec![String::new()])]),
                },
            ],
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: 5000,
            fault_stop_ms: 15000,
            settle_ms: 1800,
            quiesce_lead_ms: 300,
            liveness_bound_ms: 5000,
            liveness_sustain_ms: 2000,
            stop_time_ms: 23000,
            no_quiesce: false,
        },
        expected_violations: vec![],
        sometimes_assertions: vec![],
        atoms: vec![],
    }
}

fn assert_workload_err(w: &WorkloadSpec, expected: ValidationErrorKind) {
    let err = validate_workload(w).expect_err("expected workload validation error");
    assert_eq!(err.kind, expected, "unexpected error: {err}");
}

fn assert_schedule_err(s: &FaultSchedule, expected: ValidationErrorKind) {
    let err = validate_schedule(s).expect_err("expected schedule validation error");
    assert_eq!(err.kind, expected, "unexpected error: {err}");
}

#[test]
fn base_pair_is_valid() {
    validate_pair(&base_workload(), &base_schedule()).unwrap();
}

#[test]
fn rejects_unsupported_schema_versions() {
    let mut w = base_workload();
    w.schema_version = 2;
    assert_workload_err(&w, ValidationErrorKind::UnsupportedSchemaVersion);

    let mut s = base_schedule();
    s.schema_version = 0;
    assert_schedule_err(&s, ValidationErrorKind::UnsupportedSchemaVersion);
}

#[test]
fn rejects_invalid_workload_timing_preload_and_redirect_bounds() {
    let mut w = base_workload();
    w.timing.fault_start_ms = 15000;
    assert_workload_err(&w, ValidationErrorKind::InvalidTimingBounds);

    let mut w = base_workload();
    w.timing.drain_lead_ms = 22000;
    assert_workload_err(&w, ValidationErrorKind::InvalidTimingBounds);

    let mut w = base_workload();
    w.preload.key_count = 5000;
    assert_workload_err(&w, ValidationErrorKind::InvalidPreloadConfig);

    let mut w = base_workload();
    w.preload.value_bytes = 8;
    assert_workload_err(&w, ValidationErrorKind::InvalidPreloadConfig);

    let mut w = base_workload();
    w.redirect_policy.max_hops = 3; // mode == None requires max_hops == 0
    assert_workload_err(&w, ValidationErrorKind::InvalidRedirectPolicy);

    let mut w = base_workload();
    w.redirect_policy.mode = RedirectMode::FollowMovedAsk;
    w.redirect_policy.max_hops = 0;
    assert_workload_err(&w, ValidationErrorKind::InvalidRedirectPolicy);
}

#[test]
fn rejects_invalid_keyspace_and_value_generators() {
    let mut w = base_workload();
    w.keyspaces[0].hot_key_bias_pct = 85;
    assert_workload_err(&w, ValidationErrorKind::InvalidKeyspaceConfig);

    let mut w = base_workload();
    w.keyspaces[0].slot_spec = KeySlotSpec::HashTaggedSlots { slots: vec![16384] };
    assert_workload_err(&w, ValidationErrorKind::InvalidKeyspaceConfig);

    let mut w = base_workload();
    w.value_generators.insert(
        "bad".into(),
        ValueGenSpec::TaggedAscii {
            min_bytes: 64,
            max_bytes: 16,
        },
    );
    assert_workload_err(&w, ValidationErrorKind::InvalidValueGeneratorConfig);
}

#[test]
fn rejects_unbound_key_references_and_single_key_distinct_from() {
    let mut w = base_workload();
    w.command_templates[0].argv.push(ArgExpr::Key {
        keyspace: "ks".into(),
        bind: None,
        same_slot_as: Some("missing_bind".into()),
        distinct_from: None,
    });
    assert_workload_err(&w, ValidationErrorKind::InvalidKeyBinding);

    let mut w = base_workload();
    w.keyspaces[0].count = 1;
    w.command_templates[0].argv.push(ArgExpr::Key {
        keyspace: "ks".into(),
        bind: None,
        same_slot_as: None,
        distinct_from: Some("k1".into()),
    });
    assert_workload_err(&w, ValidationErrorKind::InvalidKeyBinding);
}

#[test]
fn rejects_unknown_keyspace_value_generator_and_template_cross_refs() {
    let mut w = base_workload();
    w.command_templates[0].argv[1] = ArgExpr::Key {
        keyspace: "no_such_ks".into(),
        bind: None,
        same_slot_as: None,
        distinct_from: None,
    };
    assert_workload_err(&w, ValidationErrorKind::UnknownKeyspace);

    let mut w = base_workload();
    w.command_templates[0].argv[2] = ArgExpr::Val {
        gen: "no_such_gen".into(),
    };
    assert_workload_err(&w, ValidationErrorKind::UnknownValueGenerator);

    let mut w = base_workload();
    w.worker_pools[0].weights[0].template_id = "no_such_tpl".into();
    assert_workload_err(&w, ValidationErrorKind::UnknownTemplate);
}

#[test]
fn rejects_resp2_client_tracking_and_single_db_other_db_template() {
    let mut w = base_workload();
    w.worker_pools[0].protocol = RespProtocolVersion::Resp2;
    assert_workload_err(&w, ValidationErrorKind::InvalidWorkerPoolConfig);

    let mut w = base_workload();
    w.command_templates[0].argv.push(ArgExpr::OtherDb);
    w.worker_pools[0].dbs = vec![0];
    assert_workload_err(&w, ValidationErrorKind::InvalidWorkerPoolConfig);
}

#[test]
fn rejects_invalid_multi_exec_observer_and_explicit_scripts() {
    let mut w = base_workload();
    w.command_templates.push(CommandTemplate {
        id: "bad_tx".into(),
        mode: TemplateMode::MultiExec,
        mutates_state_hint: true,
        pipeline_eligible: true, // forbidden on MultiExec
        argv: vec![],
        watch_keys: vec![],
        sub_commands: vec![vec![ArgExpr::Lit { val: "PING".into() }]],
    });
    assert_workload_err(&w, ValidationErrorKind::InvalidTemplateConfig);

    let mut w = base_workload();
    w.observer_pools.push(ObserverPoolSpec::TrackingProbe {
        observer_id: "tp".into(),
        target: EndpointSelector::AllNodes,
        mode: ClientTrackingMode::Off,
        arm_interval_ms: 100,
        probe_keyspaces: vec!["ks".into()],
        prefixes: Vec::new(),
        noloop: false,
        optin: false,
    });
    assert_workload_err(&w, ValidationErrorKind::InvalidObserverConfig);

    // optin rejected in bcast mode; prefixes rejected in standard mode; empty prefix rejected.
    let mut w = base_workload();
    w.observer_pools.push(ObserverPoolSpec::TrackingProbe {
        observer_id: "tp_bad_optin".into(),
        target: EndpointSelector::AllNodes,
        mode: ClientTrackingMode::Bcast,
        arm_interval_ms: 100,
        probe_keyspaces: Vec::new(),
        prefixes: Vec::new(),
        noloop: false,
        optin: true,
    });
    assert_workload_err(&w, ValidationErrorKind::InvalidObserverConfig);

    let mut w = base_workload();
    let ks_id = w.keyspaces[0].id.clone();
    w.observer_pools.push(ObserverPoolSpec::TrackingProbe {
        observer_id: "tp_bad_pfx".into(),
        target: EndpointSelector::AllNodes,
        mode: ClientTrackingMode::Standard,
        arm_interval_ms: 100,
        probe_keyspaces: vec![ks_id.clone()],
        prefixes: vec!["s:".into()],
        noloop: false,
        optin: false,
    });
    assert_workload_err(&w, ValidationErrorKind::InvalidObserverConfig);

    let mut w = base_workload();
    w.observer_pools.push(ObserverPoolSpec::TrackingProbe {
        observer_id: "tp_empty_pfx".into(),
        target: EndpointSelector::AllNodes,
        mode: ClientTrackingMode::Bcast,
        arm_interval_ms: 100,
        probe_keyspaces: Vec::new(),
        prefixes: vec![String::new()],
        noloop: false,
        optin: false,
    });
    assert_workload_err(&w, ValidationErrorKind::InvalidObserverConfig);

    // Valid BCAST PREFIX + NOLOOP and Standard OPTIN + ArgExpr::Seq validate cleanly.
    let mut w = base_workload();
    w.observer_pools.push(ObserverPoolSpec::TrackingProbe {
        observer_id: "tp_bcast_ok".into(),
        target: EndpointSelector::AllNodes,
        mode: ClientTrackingMode::Bcast,
        arm_interval_ms: 0,
        probe_keyspaces: Vec::new(),
        prefixes: vec!["s:".into(), "h:".into()],
        noloop: true,
        optin: false,
    });
    w.observer_pools.push(ObserverPoolSpec::TrackingProbe {
        observer_id: "tp_optin_ok".into(),
        target: EndpointSelector::AllNodes,
        mode: ClientTrackingMode::Standard,
        arm_interval_ms: 200,
        probe_keyspaces: vec![ks_id],
        prefixes: Vec::new(),
        noloop: false,
        optin: true,
    });
    w.command_templates.push(CommandTemplate {
        id: "pub_seq".into(),
        mode: TemplateMode::Single,
        mutates_state_hint: false,
        pipeline_eligible: true,
        argv: vec![
            ArgExpr::Lit {
                val: "PUBLISH".into(),
            },
            ArgExpr::Lit { val: "ch:0".into() },
            ArgExpr::Seq {
                prefix: "ps".into(),
            },
        ],
        watch_keys: Vec::new(),
        sub_commands: Vec::new(),
    });
    validate_workload(&w).expect("valid M6 TrackingProbe and ArgExpr::Seq must validate");

    // Empty ArgExpr::Seq prefix rejected.
    w.command_templates.last_mut().unwrap().argv[2] = ArgExpr::Seq {
        prefix: "   ".into(),
    };
    assert_workload_err(&w, ValidationErrorKind::InvalidTemplateConfig);

    let mut w = base_workload();
    w.explicit_worker_ops = Some(vec![ExplicitWorkerScript {
        worker_id: 0,
        target_node: "n1".into(),
        protocol: RespProtocolVersion::Resp2,
        tracking: ClientTrackingMode::Off,
        steps: vec![ExplicitOpStep::Pipeline {
            commands: vec![vec!["PING".into()]],
            mutates_hints: vec![], // length mismatch
            abrupt_close: None,
        }],
    }]);
    assert_workload_err(&w, ValidationErrorKind::InvalidExplicitScript);
}

#[test]
fn enforces_dag_atom_ordering_and_allows_sparse_minimised_ids() {
    let mut s = base_schedule();
    s.atoms = vec![
        FaultAtom {
            id: 2,
            rng_seed: 1,
            trigger: AtomTrigger::Time { at_ms: 6000 },
            window: AtomWindow {
                after_ms: 5000,
                until_ms: 7000,
                delay_ms: 0,
            },
            action: FaultAction::ProcessPause {
                target: FaultNodeRef::Node {
                    node_id: "n1".into(),
                },
                duration_ms: 200,
                freeze_monotonic: false,
            },
        },
        FaultAtom {
            id: 4,
            rng_seed: 3,
            trigger: AtomTrigger::AtomChain {
                ref_id: 2,
                on: ChainPoint::End,
            },
            window: AtomWindow {
                after_ms: 6000,
                until_ms: 8000,
                delay_ms: 0,
            },
            action: FaultAction::ProcessPause {
                target: FaultNodeRef::SameAsAtom { ref_id: 2 },
                duration_ms: 200,
                freeze_monotonic: true,
            },
        },
    ];
    validate_schedule(&s).unwrap();

    // Out-of-order IDs fail.
    let mut bad = s.clone();
    bad.atoms[1].id = 1;
    assert_schedule_err(&bad, ValidationErrorKind::AtomOrderViolation);

    // Self-reference ref_id >= atom.id fails.
    let mut self_ref = s.clone();
    self_ref.atoms[0].trigger = AtomTrigger::AtomChain {
        ref_id: 2,
        on: ChainPoint::Fire,
    };
    assert_schedule_err(&self_ref, ValidationErrorKind::DagReferenceViolation);

    // Dangling reference to removed atom 1 fails.
    let mut dangling = s;
    dangling.atoms[1].trigger = AtomTrigger::AtomChain {
        ref_id: 1,
        on: ChainPoint::Fire,
    };
    assert_schedule_err(&dangling, ValidationErrorKind::DagReferenceViolation);
}

#[test]
fn rejects_chain_point_end_on_unbounded_actions() {
    let mut s = base_schedule();
    s.atoms = vec![
        FaultAtom {
            id: 1,
            rng_seed: 1,
            trigger: AtomTrigger::Time { at_ms: 6000 },
            window: AtomWindow {
                after_ms: 5000,
                until_ms: 7000,
                delay_ms: 0,
            },
            action: FaultAction::DiskErrno {
                target: FaultNodeRef::Node {
                    node_id: "n1".into(),
                },
                ops: vec![DiskOpKind::Fsync],
                path_glob: "*".into(),
                errno: InjectedErrno::Eio,
                count: 1,
                skip_hits: 0,
                error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                short_write_bytes: None,
            },
        },
        FaultAtom {
            id: 2,
            rng_seed: 3,
            trigger: AtomTrigger::AtomChain {
                ref_id: 1,
                on: ChainPoint::End,
            },
            window: AtomWindow {
                after_ms: 6000,
                until_ms: 8000,
                delay_ms: 0,
            },
            action: FaultAction::ProcessPause {
                target: FaultNodeRef::Node {
                    node_id: "n1".into(),
                },
                duration_ms: 100,
                freeze_monotonic: false,
            },
        },
    ];
    assert_schedule_err(&s, ValidationErrorKind::UnboundedChainEnd);
}

#[test]
fn enforces_monotonic_clock_jump_and_clock_skew_rules() {
    let mut s = base_schedule();
    s.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: AtomTrigger::Time { at_ms: 6000 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 7000,
            delay_ms: 0,
        },
        action: FaultAction::ClockJump {
            target: FaultNodeRef::Node {
                node_id: "n1".into(),
            },
            clock: ClockTarget::Monotonic,
            delta_us: -1000,
        },
    });
    assert_schedule_err(&s, ValidationErrorKind::NegativeMonotonicClockJump);

    // Negative jump on Realtime alone is valid (NTP step backward).
    s.atoms[0].action = FaultAction::ClockJump {
        target: FaultNodeRef::Node {
            node_id: "n1".into(),
        },
        clock: ClockTarget::Realtime,
        delta_us: -50_000,
    };
    validate_schedule(&s).unwrap();

    // ClockSkew on Monotonic is invalid.
    s.atoms[0].action = FaultAction::ClockSkew {
        target: FaultNodeRef::Node {
            node_id: "n1".into(),
        },
        clock: ClockTarget::Monotonic,
        ppm: 500,
        duration_ms: 1000,
    };
    assert_schedule_err(&s, ValidationErrorKind::InvalidClockSkew);
}

#[test]
fn enforces_simdisk_capability_and_short_write_constraints() {
    let mut s = base_schedule();
    s.topology.nodes[1].simdisk_enabled = false;
    s.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: AtomTrigger::Time { at_ms: 6000 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 7000,
            delay_ms: 0,
        },
        action: FaultAction::DiskStall {
            target: FaultNodeRef::Node {
                node_id: "n2".into(),
            },
            ops: vec![DiskOpKind::Fsync],
            path_glob: "*".into(),
            release_ms: 500,
            release_order: ReleaseOrder::Fifo,
            permanent: false,
        },
    });
    assert_schedule_err(&s, ValidationErrorKind::SimDiskRequired);

    // short_write_bytes on Fsync (instead of [Write]) is rejected.
    let mut s = base_schedule();
    s.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: AtomTrigger::Time { at_ms: 6000 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 7000,
            delay_ms: 0,
        },
        action: FaultAction::DiskErrno {
            target: FaultNodeRef::Node {
                node_id: "n1".into(),
            },
            ops: vec![DiskOpKind::Fsync],
            path_glob: "*".into(),
            errno: InjectedErrno::Eio,
            count: 1,
            skip_hits: 0,
            error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
            short_write_bytes: Some(16),
        },
    });
    assert_schedule_err(&s, ValidationErrorKind::InvalidFaultAction);
}

#[test]
fn enforces_quiesce_settle_bounds_and_crash_restart_pairing() {
    // Settle cutoff is 15000 - 1800 = 13200. Crash at until_ms=13200 + delay_ms=50 = 13250 fails.
    let mut s = base_schedule();
    s.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: AtomTrigger::Time { at_ms: 6000 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 13200,
            delay_ms: 50,
        },
        action: FaultAction::Crash {
            target: FaultNodeRef::Node {
                node_id: "n1".into(),
            },
            crash_policy: CrashPolicy::Drop,
            restart_after_ms: Some(500),
        },
    });
    assert_schedule_err(&s, ValidationErrorKind::QuiesceEnvelopeViolation);

    // Crash with restart_after_ms=None without paired Restart fails, and passes with paired Restart.
    s.atoms[0].window.until_ms = 12000;
    s.atoms[0].action = FaultAction::Crash {
        target: FaultNodeRef::Node {
            node_id: "n1".into(),
        },
        crash_policy: CrashPolicy::Drop,
        restart_after_ms: None,
    };
    assert_schedule_err(&s, ValidationErrorKind::UnrestartedCrash);

    s.atoms.push(FaultAtom {
        id: 2,
        rng_seed: 3,
        trigger: AtomTrigger::AtomChain {
            ref_id: 1,
            on: ChainPoint::Fire,
        },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 12500,
            delay_ms: 100,
        },
        action: FaultAction::Restart {
            target: FaultNodeRef::SameAsAtom { ref_id: 1 },
        },
    });
    validate_schedule(&s).unwrap();
}

#[test]
fn sabotage_drop_durable_bytes_forbidden_unless_expected_violations_non_empty() {
    let mut s = base_schedule();
    s.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: AtomTrigger::Time { at_ms: 6000 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 12000,
            delay_ms: 0,
        },
        action: FaultAction::Crash {
            target: FaultNodeRef::Node {
                node_id: "n1".into(),
            },
            crash_policy: CrashPolicy::SabotageDropDurableBytes { max_bytes: 64 },
            restart_after_ms: Some(500),
        },
    });
    assert_schedule_err(&s, ValidationErrorKind::SabotageRequiresExpectedViolations);

    s.expected_violations = vec!["AckedDurable".into()];
    validate_schedule(&s).unwrap();
}

#[test]
fn rejects_simdisk_partition_and_non_cluster_bus_port_filter() {
    let mut s = base_schedule();
    s.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: AtomTrigger::Time { at_ms: 6000 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 12000,
            delay_ms: 0,
        },
        action: FaultAction::NetworkPartition {
            links: vec![PartitionLinkRule {
                src: PartitionEndpoint::Node {
                    node_id: "n1".into(),
                },
                dst: PartitionEndpoint::SimDiskHost,
                direction: LinkDirection::Symmetric,
                port_filter: PortFilter::All,
                mode: PartitionDropMode::Blackhole,
            }],
            duration_ms: 500,
        },
    });
    assert_schedule_err(&s, ValidationErrorKind::InvalidFaultAction);

    s.atoms[0].action = FaultAction::NetworkPartition {
        links: vec![PartitionLinkRule {
            src: PartitionEndpoint::Node {
                node_id: "n1".into(),
            },
            dst: PartitionEndpoint::Node {
                node_id: "n2".into(),
            },
            direction: LinkDirection::Symmetric,
            port_filter: PortFilter::ClusterBusPort,
            mode: PartitionDropMode::Blackhole,
        }],
        duration_ms: 500,
    };
    assert_schedule_err(&s, ValidationErrorKind::ClusterModeRequired);
}

#[test]
fn validate_pair_checks_timing_endpoints_cluster_dbs_and_client_directive_pools() {
    // Timing mismatch.
    let mut w = base_workload();
    let s = base_schedule();
    w.timing.fault_stop_ms = 16000;
    assert_eq!(
        validate_pair(&w, &s).unwrap_err().kind,
        ValidationErrorKind::PairMismatch
    );

    // Endpoint IP mismatch.
    let mut w = base_workload();
    w.nodes[1].ip = "11.0.0.99".into();
    assert_eq!(
        validate_pair(&w, &s).unwrap_err().kind,
        ValidationErrorKind::PairMismatch
    );

    // ClientDirective referencing non-existent worker_pool.
    let w = base_workload();
    let mut s_dir = base_schedule();
    s_dir.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: AtomTrigger::Time { at_ms: 6000 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 12000,
            delay_ms: 0,
        },
        action: FaultAction::ClientDirective {
            directive: ClientDirectiveSpec::LoadBurst {
                pool_id: Some("missing_pool".into()),
                duration_ms: 500,
            },
        },
    });
    assert_eq!(
        validate_pair(&w, &s_dir).unwrap_err().kind,
        ValidationErrorKind::UnknownWorkerPool
    );

    // Cluster mode rejects non-[0] worker_pool dbs.
    let mut w_cl = base_workload();
    let mut s_cl = base_schedule();
    s_cl.topology.mode = TopologyMode::Cluster;
    s_cl.topology.nodes[0].cluster_bus_port = Some(16379);
    s_cl.topology.nodes[1].cluster_bus_port = Some(16379);
    w_cl.nodes[0].role_hint = NodeRoleHint::ClusterMember;
    w_cl.nodes[1].role_hint = NodeRoleHint::ClusterMember;
    assert_eq!(
        validate_pair(&w_cl, &s_cl).unwrap_err().kind,
        ValidationErrorKind::ClusterModeRequired
    );

    w_cl.worker_pools[0].dbs = vec![0];
    validate_pair(&w_cl, &s_cl).unwrap();
}

#[test]
fn rejects_standalone_multi_node_and_replica_parent_errors() {
    let mut s = base_schedule();
    s.topology.mode = TopologyMode::Standalone;
    assert_schedule_err(&s, ValidationErrorKind::InvalidTopology);

    let mut s = base_schedule();
    s.topology.nodes[1].initial_primary_node = None;
    assert_schedule_err(&s, ValidationErrorKind::InvalidTopology);

    let mut s = base_schedule();
    s.topology.nodes[1].initial_primary_node = Some("n2".into());
    assert_schedule_err(&s, ValidationErrorKind::InvalidTopology);

    let mut s = base_schedule();
    s.topology.mode = TopologyMode::Cluster;
    assert_schedule_err(&s, ValidationErrorKind::InvalidTopology);
}

#[test]
fn enforces_quiesce_liveness_tail_and_permanent_stall_rules() {
    let mut s = base_schedule();
    s.quiesce.fault_start_ms = 2000;
    assert_schedule_err(&s, ValidationErrorKind::QuiesceEnvelopeViolation);

    let mut s = base_schedule();
    s.quiesce.stop_time_ms = 22000; // 22000 - 15000 = 7000 < 5000 + 2000 + 800
    assert_schedule_err(&s, ValidationErrorKind::QuiesceEnvelopeViolation);

    let mut s = base_schedule();
    s.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: AtomTrigger::Time { at_ms: 6000 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 12000,
            delay_ms: 0,
        },
        action: FaultAction::DiskStall {
            target: FaultNodeRef::Node {
                node_id: "n1".into(),
            },
            ops: vec![DiskOpKind::Fdatasync],
            path_glob: "*".into(),
            release_ms: 0,
            release_order: ReleaseOrder::Fifo,
            permanent: true,
        },
    });
    assert_schedule_err(&s, ValidationErrorKind::QuiesceEnvelopeViolation);

    // Allowed when no_quiesce == true (permanent stall negative control).
    s.quiesce.no_quiesce = true;
    validate_schedule(&s).unwrap();

    // Non-settle action exceeding fault_stop_ms - quiesce_lead_ms - 100 (14600) fails.
    let mut s = base_schedule();
    s.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: AtomTrigger::Time { at_ms: 6000 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 14600,
            delay_ms: 50,
        },
        action: FaultAction::ProcessPause {
            target: FaultNodeRef::Node {
                node_id: "n1".into(),
            },
            duration_ms: 200,
            freeze_monotonic: false,
        },
    });
    assert_schedule_err(&s, ValidationErrorKind::QuiesceEnvelopeViolation);
}

#[test]
fn enforces_same_as_trigger_and_same_as_atom_node_constraints() {
    let mut s = base_schedule();
    s.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: AtomTrigger::Time { at_ms: 6000 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 12000,
            delay_ms: 0,
        },
        action: FaultAction::Restart {
            target: FaultNodeRef::SameAsTrigger,
        },
    });
    assert_schedule_err(&s, ValidationErrorKind::DagReferenceViolation);

    // Valid when trigger is DiskEvent (node-scoped).
    s.atoms[0].trigger = AtomTrigger::DiskEvent {
        node: FaultNodeRef::Node {
            node_id: "n1".into(),
        },
        ops: vec![DiskOpKind::Fsync],
        path_glob: "*".into(),
        phase: DiskEventPhase::Held,
    };
    s.atoms[0].action = FaultAction::Crash {
        target: FaultNodeRef::SameAsTrigger,
        crash_policy: CrashPolicy::Drop,
        restart_after_ms: Some(500),
    };
    validate_schedule(&s).unwrap();

    // SameAsAtom pointing to NetworkPartition (no single node target) fails.
    let mut s = base_schedule();
    s.atoms = vec![
        FaultAtom {
            id: 1,
            rng_seed: 1,
            trigger: AtomTrigger::Time { at_ms: 6000 },
            window: AtomWindow {
                after_ms: 5000,
                until_ms: 12000,
                delay_ms: 0,
            },
            action: FaultAction::NetworkPartition {
                links: vec![PartitionLinkRule {
                    src: PartitionEndpoint::Node {
                        node_id: "n1".into(),
                    },
                    dst: PartitionEndpoint::Node {
                        node_id: "n2".into(),
                    },
                    direction: LinkDirection::Symmetric,
                    port_filter: PortFilter::DataPort,
                    mode: PartitionDropMode::Blackhole,
                }],
                duration_ms: 500,
            },
        },
        FaultAtom {
            id: 2,
            rng_seed: 3,
            trigger: AtomTrigger::AtomChain {
                ref_id: 1,
                on: ChainPoint::End,
            },
            window: AtomWindow {
                after_ms: 6000,
                until_ms: 12000,
                delay_ms: 0,
            },
            action: FaultAction::ProcessPause {
                target: FaultNodeRef::SameAsAtom { ref_id: 1 },
                duration_ms: 100,
                freeze_monotonic: false,
            },
        },
    ];
    assert_schedule_err(&s, ValidationErrorKind::DagReferenceViolation);
}

#[test]
fn rejects_duplicate_ids_and_empty_fields() {
    let mut w = base_workload();
    w.suite = "   ".into();
    assert_workload_err(&w, ValidationErrorKind::EmptyField);

    let mut w = base_workload();
    w.nodes.push(w.nodes[0].clone());
    assert_workload_err(&w, ValidationErrorKind::DuplicateId);

    let mut w = base_workload();
    w.keyspaces.push(w.keyspaces[0].clone());
    assert_workload_err(&w, ValidationErrorKind::DuplicateId);

    let mut w = base_workload();
    w.command_templates.push(w.command_templates[0].clone());
    assert_workload_err(&w, ValidationErrorKind::DuplicateId);

    let mut w = base_workload();
    w.worker_pools.push(w.worker_pools[0].clone());
    assert_workload_err(&w, ValidationErrorKind::DuplicateId);
}

#[test]
fn rejects_invalid_valkey_admin_and_client_directives() {
    let mut s = base_schedule();
    s.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 1,
        trigger: AtomTrigger::Time { at_ms: 6000 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 12000,
            delay_ms: 0,
        },
        action: FaultAction::ValkeyAdmin {
            target: FaultNodeRef::Node {
                node_id: "n1".into(),
            },
            settle_sensitive: false,
            bind_to_current_run_id: true,
            pipeline: vec![],
            undo_after_ms: None,
            quiesce_undo: None,
        },
    });
    assert_schedule_err(&s, ValidationErrorKind::InvalidFaultAction);

    s.atoms[0].action = FaultAction::ClientDirective {
        directive: ClientDirectiveSpec::ForcePipeline {
            pool_id: None,
            depth: 64,
            count: 2,
        },
    };
    assert_schedule_err(&s, ValidationErrorKind::InvalidFaultAction);

    s.atoms[0].action = FaultAction::ClientDirective {
        directive: ClientDirectiveSpec::LoadBurst {
            pool_id: None,
            duration_ms: 0,
        },
    };
    assert_schedule_err(&s, ValidationErrorKind::InvalidFaultAction);
}

#[test]
fn worker_pool_op_timeout_ms_validation_and_serde() {
    let mut w = base_workload();
    w.worker_pools[0].op_timeout_ms = Some(4000);
    validate_workload(&w).expect("positive op_timeout_ms must validate");
    let json = serde_json::to_string(&w).expect("serialize");
    assert!(json.contains("\"op_timeout_ms\":4000"));
    let roundtrip: WorkloadSpec = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(roundtrip, w);

    w.worker_pools[0].op_timeout_ms = None;
    let json_none =
        serde_json::to_string(&w.worker_pools[0]).expect("serialize pool without op_timeout_ms");
    assert!(!json_none.contains("op_timeout_ms"));

    w.worker_pools[0].op_timeout_ms = Some(0);
    assert_workload_err(&w, ValidationErrorKind::InvalidWorkerPoolConfig);
}

#[test]
fn dump_restore_template_mode_validation_and_serde() {
    let mut w = base_workload();
    let ks_id = w.keyspaces[0].id.clone();
    let valid_tpl = CommandTemplate {
        id: "dr_str".into(),
        mode: TemplateMode::DumpRestore,
        mutates_state_hint: true,
        pipeline_eligible: false,
        argv: Vec::new(),
        watch_keys: Vec::new(),
        sub_commands: vec![
            vec![
                ArgExpr::Lit { val: "DUMP".into() },
                ArgExpr::Key {
                    keyspace: ks_id.clone(),
                    bind: Some("src".into()),
                    same_slot_as: None,
                    distinct_from: None,
                },
            ],
            vec![
                ArgExpr::Lit {
                    val: "RESTORE".into(),
                },
                ArgExpr::Key {
                    keyspace: ks_id,
                    bind: None,
                    same_slot_as: None,
                    distinct_from: Some("src".into()),
                },
                ArgExpr::Lit { val: "0".into() },
                ArgExpr::Lit {
                    val: dst_schema::DUMP_PAYLOAD_PLACEHOLDER.into(),
                },
                ArgExpr::Lit {
                    val: "REPLACE".into(),
                },
            ],
        ],
    };
    w.command_templates.push(valid_tpl.clone());
    w.worker_pools[0].weights.push(TemplateWeight {
        template_id: "dr_str".into(),
        weight: 10,
    });
    validate_workload(&w).expect("valid DumpRestore template must validate");
    let json = serde_json::to_string(&w).expect("serialize");
    assert!(json.contains("\"mode\":\"dump_restore\""));
    let roundtrip: WorkloadSpec = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(roundtrip, w);

    // pipeline_eligible rejected
    let idx = w.command_templates.len() - 1;
    w.command_templates[idx].pipeline_eligible = true;
    assert_workload_err(&w, ValidationErrorKind::InvalidTemplateConfig);
    w.command_templates[idx] = valid_tpl.clone();

    // non-empty argv rejected
    w.command_templates[idx].argv = vec![ArgExpr::Lit { val: "PING".into() }];
    assert_workload_err(&w, ValidationErrorKind::InvalidTemplateConfig);
    w.command_templates[idx] = valid_tpl.clone();

    // wrong sub_commands length rejected
    w.command_templates[idx].sub_commands.pop();
    assert_workload_err(&w, ValidationErrorKind::InvalidTemplateConfig);
    w.command_templates[idx] = valid_tpl.clone();

    // missing __DUMP_PAYLOAD__ placeholder rejected
    w.command_templates[idx].sub_commands[1][3] = ArgExpr::Lit { val: "raw".into() };
    assert_workload_err(&w, ValidationErrorKind::InvalidTemplateConfig);
    w.command_templates[idx] = valid_tpl;
}

#[test]
fn worker_pool_auth_validation_and_backward_compat_serde() {
    let mut w = base_workload();
    let s = base_schedule();

    // Omitting `auth` in JSON deserializes cleanly as `None` and omits the field on serialize.
    let raw = serde_json::to_string(&w).unwrap();
    assert!(!raw.contains("\"auth\""));
    let parsed: WorkloadSpec = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed.worker_pools[0].auth, None);
    validate_pair(&parsed, &s).unwrap();

    // Valid auth spec roundtrips and validates.
    w.worker_pools[0].auth = Some(WorkerAuthSpec {
        username: "ro_user".into(),
        password: "ropass".into(),
    });
    validate_pair(&w, &s).unwrap();
    let raw_auth = serde_json::to_string(&w).unwrap();
    assert!(raw_auth.contains("\"ro_user\""));
    let parsed_auth: WorkloadSpec = serde_json::from_str(&raw_auth).unwrap();
    assert_eq!(parsed_auth, w);

    // Empty or whitespace username fails validation.
    w.worker_pools[0].auth = Some(WorkerAuthSpec {
        username: "   ".into(),
        password: "pw".into(),
    });
    let err = validate_workload(&w).unwrap_err();
    assert_eq!(err.kind, ValidationErrorKind::EmptyField);

    w.worker_pools[0].auth = Some(WorkerAuthSpec {
        username: "bad user".into(),
        password: "pw".into(),
    });
    let err = validate_workload(&w).unwrap_err();
    assert_eq!(err.kind, ValidationErrorKind::EmptyField);
}

#[test]
fn m8_tls_and_socket_io_fault_validation() {
    let mut w = base_workload();
    let mut s = base_schedule();

    // Backward-compat: omitting TLS fields serializes cleanly without TLS keys.
    let raw_w = serde_json::to_string(&w).unwrap();
    assert!(!raw_w.contains("\"tls\""));
    assert!(!raw_w.contains("\"tls_port\""));
    assert!(!raw_w.contains("\"use_tls\""));
    assert!(!raw_w.contains("\"tls_fault_pools\""));

    // Enable TLS across pair.
    for n in &mut w.nodes {
        n.tls_port = Some(6380);
    }
    for n in &mut s.topology.nodes {
        n.valkey_config
            .insert("tls-port".into(), vec!["6380".into()]);
    }
    w.tls = Some(ClientTlsSpec {
        ca_cert_path: "suites/certs/ca.crt".into(),
        client_cert_path: Some("suites/certs/client.crt".into()),
        client_key_path: Some("suites/certs/client.key".into()),
        server_name: None,
    });
    w.worker_pools[0].use_tls = true;
    w.tls_fault_pools.push(TlsFaultPoolSpec {
        pool_id: "tls_atk".into(),
        count: 2,
        target: EndpointSelector::AllNodes,
        pacing_us: RangeU64 {
            min: 5000,
            max: 15000,
        },
        modes: vec![
            TlsFaultKind::ImmediateFin,
            TlsFaultKind::PartialClientHelloFin,
            TlsFaultKind::PartialClientHelloStall,
            TlsFaultKind::CorruptRecord,
            TlsFaultKind::PlaintextOnTlsPort,
            TlsFaultKind::FatalAlertMidHandshake,
        ],
        stall_ms: Some(RangeU64 { min: 50, max: 200 }),
    });
    s.atoms.push(FaultAtom {
        id: 1,
        rng_seed: 99,
        trigger: AtomTrigger::Time { at_ms: 5500 },
        window: AtomWindow {
            after_ms: 5000,
            until_ms: 10000,
            delay_ms: 0,
        },
        action: FaultAction::SocketIoFault {
            target: FaultNodeRef::Node {
                node_id: "n1".into(),
            },
            mode: SocketIoFaultMode::ShortWrite,
            every_n: 3,
            short_bytes: Some(17),
            duration_ms: 800,
        },
    });
    s.atoms.push(FaultAtom {
        id: 2,
        rng_seed: 100,
        trigger: AtomTrigger::AtomChain {
            ref_id: 1,
            on: ChainPoint::End,
        },
        window: AtomWindow {
            after_ms: 5500,
            until_ms: 12000,
            delay_ms: 0,
        },
        action: FaultAction::SocketIoFault {
            target: FaultNodeRef::SameAsAtom { ref_id: 1 },
            mode: SocketIoFaultMode::Eagain,
            every_n: 2,
            short_bytes: None,
            duration_ms: 500,
        },
    });
    validate_pair(&w, &s).expect("valid M8 TLS + SocketIoFault pair must pass");

    // Roundtrip check.
    let w2: WorkloadSpec = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
    let s2: FaultSchedule = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
    assert_eq!(w2, w);
    assert_eq!(s2, s);

    // Pair mismatch when valkey_config lacks tls-port.
    let mut s_bad = s.clone();
    s_bad.topology.nodes[0].valkey_config.remove("tls-port");
    assert_eq!(
        validate_pair(&w, &s_bad).unwrap_err().kind,
        ValidationErrorKind::PairMismatch
    );

    // use_tls without workload.tls rejected.
    let mut w_no_tls = w.clone();
    w_no_tls.tls = None;
    assert_workload_err(&w_no_tls, ValidationErrorKind::InvalidWorkerPoolConfig);

    // Unpaired client_cert_path without client_key_path rejected.
    let mut w_bad_mtls = w.clone();
    w_bad_mtls.tls.as_mut().unwrap().client_key_path = None;
    assert_workload_err(&w_bad_mtls, ValidationErrorKind::InvalidWorkerPoolConfig);

    // tls_fault_pool targeting node without tls_port rejected.
    let mut w_no_port = w.clone();
    w_no_port.nodes[1].tls_port = None;
    assert_workload_err(&w_no_port, ValidationErrorKind::InvalidWorkerPoolConfig);

    // ShortWrite without short_bytes rejected; Eagain with short_bytes rejected; every_n=0 rejected.
    let mut s_bad_sw = s.clone();
    s_bad_sw.atoms[0].action = FaultAction::SocketIoFault {
        target: FaultNodeRef::Node {
            node_id: "n1".into(),
        },
        mode: SocketIoFaultMode::ShortWrite,
        every_n: 2,
        short_bytes: None,
        duration_ms: 500,
    };
    assert_schedule_err(&s_bad_sw, ValidationErrorKind::InvalidFaultAction);

    s_bad_sw.atoms[0].action = FaultAction::SocketIoFault {
        target: FaultNodeRef::Node {
            node_id: "n1".into(),
        },
        mode: SocketIoFaultMode::Epipe,
        every_n: 2,
        short_bytes: Some(8),
        duration_ms: 500,
    };
    assert_schedule_err(&s_bad_sw, ValidationErrorKind::InvalidFaultAction);

    s_bad_sw.atoms[0].action = FaultAction::SocketIoFault {
        target: FaultNodeRef::Node {
            node_id: "n1".into(),
        },
        mode: SocketIoFaultMode::Econnreset,
        every_n: 0,
        short_bytes: None,
        duration_ms: 500,
    };
    assert_schedule_err(&s_bad_sw, ValidationErrorKind::InvalidFaultAction);
}

#[test]
fn l1_dynamic_multi_and_dynamic_eval_validation_and_backward_compat_serde() {
    let mut w = base_workload();
    let s = base_schedule();

    // Backward-compat: omitting dynamic_multi/dynamic_eval serializes without those keys
    // and deserializes cleanly to None.
    let raw = serde_json::to_string(&w).unwrap();
    assert!(!raw.contains("\"dynamic_multi\""));
    assert!(!raw.contains("\"dynamic_eval\""));
    let parsed: WorkloadSpec = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed.worker_pools[0].dynamic_multi, None);
    assert_eq!(parsed.worker_pools[0].dynamic_eval, None);
    validate_pair(&parsed, &s).unwrap();

    // allow_blocking_cmds defaults to false when omitted from JSON.
    let mut val: serde_json::Value = serde_json::from_str(&raw).unwrap();
    val["worker_pools"][0]["dynamic_multi"] = serde_json::json!({
        "prob_pct": 25,
        "min_cmds": 2,
        "max_cmds": 5,
        "watch_prob_pct": 30
    });
    val["worker_pools"][0]["dynamic_eval"] = serde_json::json!({
        "prob_pct": 25,
        "min_cmds": 1,
        "max_cmds": 4,
        "pcall_prob_pct": 60,
        "ro_prob_pct": 25
    });
    let from_json: WorkloadSpec = serde_json::from_value(val).unwrap();
    assert_eq!(
        from_json.worker_pools[0].dynamic_multi,
        Some(DynamicMultiSpec {
            prob_pct: 25,
            min_cmds: 2,
            max_cmds: 5,
            watch_prob_pct: 30,
            allow_blocking_cmds: false,
        })
    );
    assert_eq!(
        from_json.worker_pools[0].dynamic_eval,
        Some(DynamicEvalSpec {
            prob_pct: 25,
            min_cmds: 1,
            max_cmds: 4,
            pcall_prob_pct: 60,
            ro_prob_pct: 25,
            allow_blocking_cmds: false,
        })
    );
    validate_pair(&from_json, &s).unwrap();

    // Full explicit values roundtrip cleanly (including boundary values 0/100 and 1..=16).
    w.worker_pools[0].dynamic_multi = Some(DynamicMultiSpec {
        prob_pct: 100,
        min_cmds: 1,
        max_cmds: 16,
        watch_prob_pct: 100,
        allow_blocking_cmds: true,
    });
    w.worker_pools[0].dynamic_eval = Some(DynamicEvalSpec {
        prob_pct: 0,
        min_cmds: 16,
        max_cmds: 16,
        pcall_prob_pct: 100,
        ro_prob_pct: 100,
        allow_blocking_cmds: true,
    });
    validate_pair(&w, &s).unwrap();
    let rt: WorkloadSpec = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
    assert_eq!(rt, w);

    // Invalid DynamicMultiSpec bounds rejected.
    for bad_dm in [
        DynamicMultiSpec {
            prob_pct: 101,
            min_cmds: 1,
            max_cmds: 4,
            watch_prob_pct: 10,
            allow_blocking_cmds: false,
        },
        DynamicMultiSpec {
            prob_pct: 25,
            min_cmds: 0,
            max_cmds: 4,
            watch_prob_pct: 10,
            allow_blocking_cmds: false,
        },
        DynamicMultiSpec {
            prob_pct: 25,
            min_cmds: 5,
            max_cmds: 4,
            watch_prob_pct: 10,
            allow_blocking_cmds: false,
        },
        DynamicMultiSpec {
            prob_pct: 25,
            min_cmds: 1,
            max_cmds: 17,
            watch_prob_pct: 10,
            allow_blocking_cmds: false,
        },
        DynamicMultiSpec {
            prob_pct: 25,
            min_cmds: 1,
            max_cmds: 4,
            watch_prob_pct: 101,
            allow_blocking_cmds: false,
        },
    ] {
        let mut bad = base_workload();
        bad.worker_pools[0].dynamic_multi = Some(bad_dm);
        assert_workload_err(&bad, ValidationErrorKind::InvalidWorkerPoolConfig);
    }

    // Invalid DynamicEvalSpec bounds rejected.
    for bad_de in [
        DynamicEvalSpec {
            prob_pct: 101,
            min_cmds: 1,
            max_cmds: 4,
            pcall_prob_pct: 50,
            ro_prob_pct: 20,
            allow_blocking_cmds: false,
        },
        DynamicEvalSpec {
            prob_pct: 25,
            min_cmds: 0,
            max_cmds: 4,
            pcall_prob_pct: 50,
            ro_prob_pct: 20,
            allow_blocking_cmds: false,
        },
        DynamicEvalSpec {
            prob_pct: 25,
            min_cmds: 6,
            max_cmds: 4,
            pcall_prob_pct: 50,
            ro_prob_pct: 20,
            allow_blocking_cmds: false,
        },
        DynamicEvalSpec {
            prob_pct: 25,
            min_cmds: 1,
            max_cmds: 17,
            pcall_prob_pct: 50,
            ro_prob_pct: 20,
            allow_blocking_cmds: false,
        },
        DynamicEvalSpec {
            prob_pct: 25,
            min_cmds: 1,
            max_cmds: 4,
            pcall_prob_pct: 101,
            ro_prob_pct: 20,
            allow_blocking_cmds: false,
        },
        DynamicEvalSpec {
            prob_pct: 25,
            min_cmds: 1,
            max_cmds: 4,
            pcall_prob_pct: 50,
            ro_prob_pct: 101,
            allow_blocking_cmds: false,
        },
    ] {
        let mut bad = base_workload();
        bad.worker_pools[0].dynamic_eval = Some(bad_de);
        assert_workload_err(&bad, ValidationErrorKind::InvalidWorkerPoolConfig);
    }
}

#[test]
fn l2_adversarial_load_schema_validation_and_backward_compat_serde() {
    let mut w = base_workload();
    let s = base_schedule();

    // Backward-compat: omitting L2 fields serializes without those keys and deserializes cleanly.
    let raw = serde_json::to_string(&w).unwrap();
    for key in [
        "\"wire_framing\"",
        "\"slow_reader\"",
        "\"traffic_phases\"",
        "\"stateful_workflow\"",
    ] {
        assert!(
            !raw.contains(key),
            "omitted L2 field {key} leaked into JSON"
        );
    }
    let parsed: WorkloadSpec = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed.worker_pools[0].wire_framing, None);
    assert_eq!(parsed.worker_pools[0].slow_reader, None);
    assert!(parsed.worker_pools[0].traffic_phases.is_empty());
    assert_eq!(parsed.worker_pools[0].stateful_workflow, None);

    // Valid ValueGenSpec::{Binary, LargeBulk} and all 4 L2 pool specs roundtrip and validate.
    w.value_generators.insert(
        "v_bin".into(),
        ValueGenSpec::Binary {
            min_bytes: 0,
            max_bytes: 64,
        },
    );
    w.value_generators.insert(
        "v_huge".into(),
        ValueGenSpec::LargeBulk {
            min_bytes: 65_536,
            max_bytes: 131_072,
        },
    );
    w.worker_pools[0].wire_framing = Some(WireFramingSpec {
        fragment_prob_pct: 35,
        min_chunk_bytes: 1,
        max_chunk_bytes: 16,
        inter_chunk_delay_us: RangeU64 { min: 0, max: 2000 },
        inline_prob_pct: 15,
    });
    w.worker_pools[0].slow_reader = Some(SlowReaderSpec {
        pause_prob_pct: 40,
        pause_duration_us: RangeU64 {
            min: 50_000,
            max: 250_000,
        },
    });
    w.worker_pools[0].traffic_phases = vec![
        TrafficPhaseSpec {
            start_offset_ms: 0,
            end_offset_ms: 2000,
            pacing_us: RangeU64 {
                min: 10_000,
                max: 30_000,
            },
            pipeline: PipelineSpec {
                prob_pct: 20,
                min_depth: 2,
                max_depth: 4,
            },
        },
        TrafficPhaseSpec {
            start_offset_ms: 2000,
            end_offset_ms: 5000,
            pacing_us: RangeU64 {
                min: 1_000,
                max: 4_000,
            },
            pipeline: PipelineSpec {
                prob_pct: 80,
                min_depth: 12,
                max_depth: 24,
            },
        },
    ];
    w.worker_pools[0].stateful_workflow = Some(StatefulWorkflowSpec {
        scan_prob_pct: 60,
        stream_claim_prob_pct: 40,
    });
    validate_pair(&w, &s).expect("valid L2 adversarial load pair must pass");
    let rt: WorkloadSpec = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
    assert_eq!(rt, w);

    // Invalid Binary / LargeBulk bounds rejected.
    let mut bad = base_workload();
    bad.value_generators.insert(
        "bad_bin".into(),
        ValueGenSpec::Binary {
            min_bytes: 32,
            max_bytes: 16,
        },
    );
    assert_workload_err(&bad, ValidationErrorKind::InvalidValueGeneratorConfig);

    let mut bad = base_workload();
    bad.value_generators.insert(
        "bad_huge_zero".into(),
        ValueGenSpec::LargeBulk {
            min_bytes: 0,
            max_bytes: 1024,
        },
    );
    assert_workload_err(&bad, ValidationErrorKind::InvalidValueGeneratorConfig);

    let mut bad = base_workload();
    bad.value_generators.insert(
        "bad_huge_cap".into(),
        ValueGenSpec::LargeBulk {
            min_bytes: 1024,
            max_bytes: 8 * 1024 * 1024,
        },
    );
    assert_workload_err(&bad, ValidationErrorKind::InvalidValueGeneratorConfig);

    // Invalid WireFramingSpec bounds rejected.
    for bad_wf in [
        WireFramingSpec {
            fragment_prob_pct: 101,
            min_chunk_bytes: 1,
            max_chunk_bytes: 8,
            inter_chunk_delay_us: RangeU64 { min: 0, max: 100 },
            inline_prob_pct: 0,
        },
        WireFramingSpec {
            fragment_prob_pct: 10,
            min_chunk_bytes: 0,
            max_chunk_bytes: 8,
            inter_chunk_delay_us: RangeU64 { min: 0, max: 100 },
            inline_prob_pct: 0,
        },
        WireFramingSpec {
            fragment_prob_pct: 10,
            min_chunk_bytes: 16,
            max_chunk_bytes: 8,
            inter_chunk_delay_us: RangeU64 { min: 0, max: 100 },
            inline_prob_pct: 0,
        },
        WireFramingSpec {
            fragment_prob_pct: 10,
            min_chunk_bytes: 1,
            max_chunk_bytes: 8,
            inter_chunk_delay_us: RangeU64 { min: 500, max: 100 },
            inline_prob_pct: 0,
        },
        WireFramingSpec {
            fragment_prob_pct: 0,
            min_chunk_bytes: 0,
            max_chunk_bytes: 0,
            inter_chunk_delay_us: RangeU64 { min: 0, max: 0 },
            inline_prob_pct: 101,
        },
    ] {
        let mut bad = base_workload();
        bad.worker_pools[0].wire_framing = Some(bad_wf);
        assert_workload_err(&bad, ValidationErrorKind::InvalidWorkerPoolConfig);
    }

    // Invalid SlowReaderSpec bounds rejected.
    for bad_sr in [
        SlowReaderSpec {
            pause_prob_pct: 101,
            pause_duration_us: RangeU64 { min: 100, max: 200 },
        },
        SlowReaderSpec {
            pause_prob_pct: 20,
            pause_duration_us: RangeU64 { min: 500, max: 100 },
        },
        SlowReaderSpec {
            pause_prob_pct: 20,
            pause_duration_us: RangeU64 { min: 0, max: 0 },
        },
    ] {
        let mut bad = base_workload();
        bad.worker_pools[0].slow_reader = Some(bad_sr);
        assert_workload_err(&bad, ValidationErrorKind::InvalidWorkerPoolConfig);
    }

    // Invalid TrafficPhaseSpec (reversed range, overlapping phases, bad pipeline depth).
    let mut bad = base_workload();
    bad.worker_pools[0].traffic_phases = vec![TrafficPhaseSpec {
        start_offset_ms: 2000,
        end_offset_ms: 2000,
        pacing_us: RangeU64 { min: 100, max: 200 },
        pipeline: PipelineSpec {
            prob_pct: 0,
            min_depth: 2,
            max_depth: 2,
        },
    }];
    assert_workload_err(&bad, ValidationErrorKind::InvalidWorkerPoolConfig);

    let mut bad = base_workload();
    bad.worker_pools[0].traffic_phases = vec![
        TrafficPhaseSpec {
            start_offset_ms: 0,
            end_offset_ms: 3000,
            pacing_us: RangeU64 { min: 100, max: 200 },
            pipeline: PipelineSpec {
                prob_pct: 0,
                min_depth: 2,
                max_depth: 2,
            },
        },
        TrafficPhaseSpec {
            start_offset_ms: 2500,
            end_offset_ms: 4000,
            pacing_us: RangeU64 { min: 100, max: 200 },
            pipeline: PipelineSpec {
                prob_pct: 0,
                min_depth: 2,
                max_depth: 2,
            },
        },
    ];
    assert_workload_err(&bad, ValidationErrorKind::InvalidWorkerPoolConfig);

    let mut bad = base_workload();
    bad.worker_pools[0].traffic_phases = vec![TrafficPhaseSpec {
        start_offset_ms: 0,
        end_offset_ms: 2000,
        pacing_us: RangeU64 { min: 100, max: 200 },
        pipeline: PipelineSpec {
            prob_pct: 50,
            min_depth: 2,
            max_depth: 33,
        },
    }];
    assert_workload_err(&bad, ValidationErrorKind::InvalidWorkerPoolConfig);

    // Invalid StatefulWorkflowSpec (sum > 100).
    let mut bad = base_workload();
    bad.worker_pools[0].stateful_workflow = Some(StatefulWorkflowSpec {
        scan_prob_pct: 60,
        stream_claim_prob_pct: 41,
    });
    assert_workload_err(&bad, ValidationErrorKind::InvalidWorkerPoolConfig);
}

proptest! {
    #[test]
    fn prop_valid_pairs_roundtrip_and_validate(
        seed in any::<u64>(),
        shift_ms in 0u64..=5000,
        preload_keys in 1u32..=512,
        worker_count in 1u32..=8,
        pause_ms in 50u64..=1500,
    ) {
        let mut w = base_workload();
        let mut s = base_schedule();
        w.seed = seed;
        s.seed = seed;

        let f_start = 4500 + shift_ms;
        let f_stop = f_start + 10000;
        let stop = f_stop + 8000;
        w.timing.fault_start_ms = f_start;
        w.timing.fault_stop_ms = f_stop;
        w.timing.stop_time_ms = stop;
        s.quiesce.fault_start_ms = f_start;
        s.quiesce.fault_stop_ms = f_stop;
        s.quiesce.stop_time_ms = stop;

        w.preload.key_count = preload_keys;
        w.worker_pools[0].count = worker_count;

        s.atoms.push(FaultAtom {
            id: 1,
            rng_seed: seed | 1,
            trigger: AtomTrigger::Time { at_ms: f_start + 500 },
            window: AtomWindow {
                after_ms: f_start,
                until_ms: f_start + 4000,
                delay_ms: 25,
            },
            action: FaultAction::ProcessPause {
                target: FaultNodeRef::AnyServer,
                duration_ms: pause_ms,
                freeze_monotonic: true,
            },
        });

        validate_pair(&w, &s).unwrap();
        let w2: WorkloadSpec = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
        let s2: FaultSchedule = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        prop_assert_eq!(w2, w);
        prop_assert_eq!(s2, s);
    }
}
