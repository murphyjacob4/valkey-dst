// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

use dst_minimise::ops_shrink::{annotate_steps, materialize_scripts, reemit_steps};
use dst_minimise::reducer::remove_atoms_with_closure;
use dst_minimise::{
    extract_signature, matches_signature, minimise, CandidateEvaluator, EvalOutcome, MinimiseConfig,
};
use dst_oracle::{CheckReport, CheckStats, InvariantCategory, Violation};
use dst_schema::{
    validate_pair, AbruptDisconnectSpec, ArgExpr, AtomTrigger, AtomWindow, BootstrapSpec, ByteStr,
    ChainPoint, ClientDirectiveSpec, ClientHistoryRecord, ClientNodeEndpoint, ClientOutcome,
    ClientTrackingMode, ClockTarget, CommandTemplate, CrashPolicy, DisconnectMechanism,
    DiskEventPhase, DiskOpKind, EndpointSelector, ErrorDirtyBehavior, ExplicitOpStep, FaultAction,
    FaultAtom, FaultNodeRef, FaultSchedule, InitialRole, InjectedErrno, KeyDataType, KeySlotSpec,
    KeyspaceSpec, LinkDirection, NodeRoleHint, ObserverPoolSpec, PartitionDropMode,
    PartitionEndpoint, PartitionLinkRule, PipelineSpec, PortFilter, PreExecErrorRules,
    PreloadHashTagMode, PreloadSpec, QuiesceEnvelope, RangeU64, RedirectMode, RedirectPolicy,
    ReleaseOrder, RespProtocolVersion, ServerNodeSpec, SimDiskEndpointSpec, SubOpRecord,
    TemplateMode, TemplateWeight, TopologyMode, TopologySpec, ValueGenSpec, WorkerPoolSpec,
    WorkerTargetPolicy, WorkloadSpec, WorkloadTiming, SCHEMA_VERSION_V1,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

// ============================================================================
// Deterministic fixture builders
// ============================================================================

fn make_base_workload(fault_stop_ms: u64, stop_time_ms: u64) -> WorkloadSpec {
    let mut value_generators = BTreeMap::new();
    value_generators.insert(
        "ascii".to_owned(),
        ValueGenSpec::TaggedAscii {
            min_bytes: 8,
            max_bytes: 32,
        },
    );
    WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 42,
        suite: "minimise_unit".to_owned(),
        timing: WorkloadTiming {
            start_ms: 1_000,
            fault_start_ms: 2_500,
            fault_stop_ms,
            stop_time_ms,
            drain_lead_ms: 500,
            op_timeout_ms: 2_000,
            no_quiesce: false,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".to_owned(),
            ip: "11.0.0.1".to_owned(),
            port: 6379,
            tls_port: None,
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 5_000,
            wait_repl_connected: false,
            wait_cluster_ok: false,
            init_commands: Vec::new(),
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "n1".to_owned(),
            db: 0,
            key_prefix: "pre:".to_owned(),
            key_count: 0,
            hash_tag_mode: PreloadHashTagMode::None,
            value_bytes: 32,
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
            id: "ks".to_owned(),
            data_type: KeyDataType::String,
            prefix: "k:".to_owned(),
            count: 64,
            hot_key_bias_pct: 20,
            slot_spec: KeySlotSpec::Untagged,
        }],
        value_generators,
        command_templates: vec![CommandTemplate {
            id: "set_kv".to_owned(),
            mode: TemplateMode::Single,
            mutates_state_hint: true,
            pipeline_eligible: true,
            argv: vec![
                ArgExpr::Lit {
                    val: "SET".to_owned(),
                },
                ArgExpr::Key {
                    keyspace: "ks".to_owned(),
                    bind: None,
                    same_slot_as: None,
                    distinct_from: None,
                },
                ArgExpr::Val {
                    gen: "ascii".to_owned(),
                },
            ],
            watch_keys: Vec::new(),
            sub_commands: Vec::new(),
        }],
        worker_pools: vec![make_worker_pool("w0", 2)],
        observer_pools: Vec::new(),
        tls: None,
        tls_fault_pools: Vec::new(),
        explicit_worker_ops: None,
    }
}

fn make_worker_pool(pool_id: &str, count: u32) -> WorkerPoolSpec {
    WorkerPoolSpec {
        pool_id: pool_id.to_owned(),
        count,
        target: WorkerTargetPolicy::FixedNode {
            node_id: "n1".to_owned(),
        },
        protocol: RespProtocolVersion::Resp2,
        tracking: ClientTrackingMode::Off,
        dbs: vec![0, 1],
        db_switch_prob_pct: 10,
        pacing_us: RangeU64 {
            min: 500,
            max: 1_500,
        },
        pipeline: PipelineSpec {
            prob_pct: 0,
            min_depth: 0,
            max_depth: 0,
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
            template_id: "set_kv".to_owned(),
            weight: 10,
        }],
    }
}

fn make_base_schedule(
    fault_stop_ms: u64,
    stop_time_ms: u64,
    atoms: Vec<FaultAtom>,
) -> FaultSchedule {
    FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 42,
        scenario: "minimise_unit".to_owned(),
        topology: TopologySpec {
            mode: TopologyMode::Standalone,
            switch_latency_us: 100,
            simdisk: SimDiskEndpointSpec {
                ip: "11.0.0.250".to_owned(),
                data_port: 19001,
                ctrl_port: 19002,
            },
            client_ip: "11.0.0.200".to_owned(),
            nodes: vec![ServerNodeSpec {
                node_id: "n1".to_owned(),
                ip: "11.0.0.1".to_owned(),
                port: 6379,
                cluster_bus_port: None,
                bandwidth_mbps: 1_000,
                initial_role: InitialRole::Primary,
                initial_primary_node: None,
                initial_slots: None,
                simdisk_enabled: true,
                auto_restart_ms: None,
                valkey_config: BTreeMap::new(),
            }],
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: 2_500,
            fault_stop_ms,
            settle_ms: 1_000,
            quiesce_lead_ms: 500,
            liveness_bound_ms: 2_000,
            liveness_sustain_ms: 1_000,
            stop_time_ms,
            no_quiesce: false,
        },
        expected_violations: Vec::new(),
        sometimes_assertions: Vec::new(),
        atoms,
    }
}

fn make_pause_atom(id: u32, rng_seed: u64, at_ms: u64, duration_ms: u64) -> FaultAtom {
    FaultAtom {
        id,
        rng_seed,
        trigger: AtomTrigger::Time { at_ms },
        window: AtomWindow {
            after_ms: 2_500,
            until_ms: at_ms.max(10_000),
            delay_ms: 0,
        },
        action: FaultAction::ProcessPause {
            target: FaultNodeRef::Node {
                node_id: "n1".to_owned(),
            },
            duration_ms,
            freeze_monotonic: false,
        },
    }
}

fn make_violation(
    invariant: &'static str,
    category: InvariantCategory,
    node_id: Option<&str>,
    message: &str,
    evidence: serde_json::Value,
) -> Violation {
    Violation {
        invariant,
        category,
        message: message.to_owned(),
        node_id: node_id.map(str::to_owned),
        op_id: None,
        eu_id: None,
        evidence,
    }
}

fn make_outcome(
    violations: Vec<Violation>,
    had_injected_disk_errno: bool,
    latest_fired_atom_ms: Option<u64>,
    client_ops: Vec<ClientHistoryRecord>,
) -> EvalOutcome {
    EvalOutcome {
        report: CheckReport {
            ok: violations.is_empty(),
            run_dir: PathBuf::from("synthetic"),
            violations,
            stats: CheckStats::default(),
            reachability: BTreeMap::new(),
        },
        had_injected_disk_errno,
        latest_fired_atom_ms,
        client_ops,
    }
}

fn make_history_single(
    op_id: u64,
    worker_id: u32,
    db: u32,
    invoke_us: u64,
    cmd: &str,
    args: &[&str],
) -> ClientHistoryRecord {
    ClientHistoryRecord {
        op_id,
        attempt: 1,
        worker_id,
        pipe_id: None,
        target_node: "n1".to_owned(),
        conn_id: format!("c{worker_id}"),
        wire_seq: Some(op_id),
        slot: None,
        db,
        cmd: ByteStr::from(cmd),
        args: args.iter().map(|s| ByteStr::from(*s)).collect(),
        sub_ops: None,
        outcome: ClientOutcome::Ok,
        error: None,
        reply: None,
        invoke_us,
        complete_us: Some(invoke_us + 50),
        disconnect_us: None,
    }
}

fn make_history_pipe(
    op_id: u64,
    worker_id: u32,
    pipe_id: u64,
    db: u32,
    invoke_us: u64,
    cmd: &str,
    args: &[&str],
) -> ClientHistoryRecord {
    let mut rec = make_history_single(op_id, worker_id, db, invoke_us, cmd, args);
    rec.pipe_id = Some(pipe_id);
    rec
}

fn make_history_multi(
    op_id: u64,
    worker_id: u32,
    db: u32,
    invoke_us: u64,
    watch_keys: &[&str],
    sub_ops: Vec<SubOpRecord>,
) -> ClientHistoryRecord {
    let mut rec = make_history_single(op_id, worker_id, db, invoke_us, "MULTI", watch_keys);
    rec.sub_ops = Some(sub_ops);
    rec
}

fn make_sub_op(wire_seq: u64, cmd: &str, args: &[&str]) -> SubOpRecord {
    SubOpRecord {
        wire_seq,
        cmd: ByteStr::from(cmd),
        args: args.iter().map(|s| ByteStr::from(*s)).collect(),
        slot: None,
        queue_reply: None,
    }
}

struct FnEvaluator<F> {
    calls: AtomicUsize,
    func: F,
}

impl<F> FnEvaluator<F>
where
    F: Fn(&WorkloadSpec, &FaultSchedule, usize) -> Result<EvalOutcome, String> + Sync,
{
    fn new(func: F) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            func,
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl<F> CandidateEvaluator for FnEvaluator<F>
where
    F: Fn(&WorkloadSpec, &FaultSchedule, usize) -> Result<EvalOutcome, String> + Sync,
{
    fn evaluate(
        &self,
        workload: &WorkloadSpec,
        schedule: &FaultSchedule,
    ) -> Result<EvalOutcome, String> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        (self.func)(workload, schedule, idx)
    }
}

// ============================================================================
// 1. Signature priority, crash_locus & anti-slippage predicate unit tests
// ============================================================================

#[test]
fn signature_priority_and_crash_locus_extraction() {
    let empty = make_outcome(Vec::new(), false, None, Vec::new());
    assert!(extract_signature(&empty).is_none());

    // Priority: ProcessCrash > PersistenceIntegrity > AckedDurable > RecoveryLiveness > plugin
    let outcome = make_outcome(
        vec![
            make_violation(
                "CustomPluginInvariant",
                InvariantCategory::Safety,
                Some("n1"),
                "plugin failed",
                serde_json::json!({"subkind": "custom"}),
            ),
            make_violation(
                "RecoveryLiveness",
                InvariantCategory::Liveness,
                Some("n1"),
                "unreachable",
                serde_json::json!({}),
            ),
            make_violation(
                "PersistenceIntegrity",
                InvariantCategory::Safety,
                Some("n1"),
                "corrupt",
                serde_json::json!({"code": "dangling_manifest"}),
            ),
            make_violation(
                "ProcessCrash",
                InvariantCategory::Safety,
                Some("n1"),
                "asan crash",
                serde_json::json!({
                    "marker": "AddressSanitizer",
                    "file": "n1/stderr.log",
                    "snippet": "==100==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020000010"
                }),
            ),
        ],
        false,
        None,
        Vec::new(),
    );

    let sig = extract_signature(&outcome).expect("signature should exist");
    assert_eq!(sig.invariant, "ProcessCrash");
    assert_eq!(sig.subkind.as_deref(), Some("AddressSanitizer"));
    assert!(sig.crash_locus.is_some());
    assert!(!sig.baseline_had_disk_errno);

    // Same ASan bug with shifted PID and heap address MUST still match.
    let same_bug_shifted_addr = make_outcome(
        vec![make_violation(
            "ProcessCrash",
            InvariantCategory::Safety,
            Some("n1"),
            "asan crash",
            serde_json::json!({
                "marker": "AddressSanitizer",
                "file": "n1/stderr.log",
                "snippet": "==999==ERROR: AddressSanitizer: heap-use-after-free on address 0x60200000ff"
            }),
        )],
        false,
        None,
        Vec::new(),
    );
    assert!(matches_signature(&sig, &same_bug_shifted_addr));

    // Different ASan crash locus MUST NOT match.
    let diff_bug = make_outcome(
        vec![make_violation(
            "ProcessCrash",
            InvariantCategory::Safety,
            Some("n1"),
            "asan crash",
            serde_json::json!({
                "marker": "AddressSanitizer",
                "file": "n1/stderr.log",
                "snippet": "==100==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fff000010"
            }),
        )],
        false,
        None,
        Vec::new(),
    );
    assert!(!matches_signature(&sig, &diff_bug));

    // Signal vs exit_code loci on ProcessCrash.
    let sig_outcome = make_outcome(
        vec![make_violation(
            "ProcessCrash",
            InvariantCategory::Safety,
            Some("n1"),
            "sigsegv",
            serde_json::json!({"signal": 11}),
        )],
        false,
        None,
        Vec::new(),
    );
    let sig_segv = extract_signature(&sig_outcome).unwrap();
    assert_eq!(sig_segv.crash_locus.as_deref(), Some("signal:11"));

    let exit_outcome = make_outcome(
        vec![make_violation(
            "ProcessCrash",
            InvariantCategory::Safety,
            Some("n1"),
            "self exit",
            serde_json::json!({"exit_code": 1}),
        )],
        false,
        None,
        Vec::new(),
    );
    let sig_exit = extract_signature(&exit_outcome).unwrap();
    assert_eq!(sig_exit.crash_locus.as_deref(), Some("exit_code:1"));
    assert!(!matches_signature(&sig_segv, &exit_outcome));
}

// ============================================================================
// 2. DAG transitive closure & dense ref_id remapping test (AtomChain + SameAsAtom)
// ============================================================================

#[test]
fn dag_transitive_closure_and_dense_ref_id_remapping() {
    let workload = make_base_workload(20_000, 24_000);
    let atoms = vec![
        // Atom 1: distractor root (will be removed).
        FaultAtom {
            id: 1,
            rng_seed: 101,
            trigger: AtomTrigger::Time { at_ms: 3_000 },
            window: AtomWindow {
                after_ms: 2_500,
                until_ms: 10_000,
                delay_ms: 0,
            },
            action: FaultAction::DiskStall {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                ops: vec![DiskOpKind::Fsync],
                path_glob: "*.aof".to_owned(),
                release_ms: 500,
                release_order: ReleaseOrder::Fifo,
                permanent: false,
            },
        },
        // Atom 2: surviving root (will become ID 1).
        FaultAtom {
            id: 2,
            rng_seed: 202,
            trigger: AtomTrigger::Time { at_ms: 3_500 },
            window: AtomWindow {
                after_ms: 2_500,
                until_ms: 10_000,
                delay_ms: 0,
            },
            action: FaultAction::Crash {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                crash_policy: CrashPolicy::Drop,
                restart_after_ms: Some(500),
            },
        },
        // Atom 3: directly chained on atom 1 (must be transitively removed).
        FaultAtom {
            id: 3,
            rng_seed: 303,
            trigger: AtomTrigger::AtomChain {
                ref_id: 1,
                on: ChainPoint::Fire,
            },
            window: AtomWindow {
                after_ms: 2_500,
                until_ms: 10_000,
                delay_ms: 0,
            },
            action: FaultAction::ProcessPause {
                target: FaultNodeRef::SameAsAtom { ref_id: 1 },
                duration_ms: 300,
                freeze_monotonic: false,
            },
        },
        // Atom 4: references atom 2 via SameAsAtom in BOTH trigger and action (will become ID 2, refs -> 1).
        FaultAtom {
            id: 4,
            rng_seed: 404,
            trigger: AtomTrigger::DiskEvent {
                node: FaultNodeRef::SameAsAtom { ref_id: 2 },
                ops: vec![DiskOpKind::Write],
                path_glob: "*.aof".to_owned(),
                phase: DiskEventPhase::Completed,
            },
            window: AtomWindow {
                after_ms: 2_500,
                until_ms: 12_000,
                delay_ms: 0,
            },
            action: FaultAction::DiskDelay {
                target: FaultNodeRef::SameAsAtom { ref_id: 2 },
                ops: vec![DiskOpKind::Write],
                path_glob: "*.aof".to_owned(),
                min_us: 100,
                max_us: 500,
                duration_ms: 400,
            },
        },
        // Atom 5: transitively depends on atom 1 through atom 3 (must be transitively removed).
        FaultAtom {
            id: 5,
            rng_seed: 505,
            trigger: AtomTrigger::AtomChain {
                ref_id: 3,
                on: ChainPoint::End,
            },
            window: AtomWindow {
                after_ms: 2_500,
                until_ms: 12_000,
                delay_ms: 0,
            },
            action: FaultAction::ClockSkew {
                target: FaultNodeRef::SameAsAtom { ref_id: 3 },
                clock: ClockTarget::Realtime,
                ppm: 50_000,
                duration_ms: 500,
            },
        },
        // Atom 6: chains on atom 4 AND targets SameAsAtom(2) (will become ID 3, AtomChain -> 2, SameAsAtom -> 1).
        FaultAtom {
            id: 6,
            rng_seed: 606,
            trigger: AtomTrigger::AtomChain {
                ref_id: 4,
                on: ChainPoint::End,
            },
            window: AtomWindow {
                after_ms: 2_500,
                until_ms: 14_000,
                delay_ms: 0,
            },
            action: FaultAction::ValkeyAdmin {
                target: FaultNodeRef::SameAsAtom { ref_id: 2 },
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![vec!["PING".to_owned()]],
                undo_after_ms: None,
                quiesce_undo: None,
            },
        },
    ];

    let base_sched = make_base_schedule(20_000, 24_000, atoms.clone());
    validate_pair(&workload, &base_sched).expect("baseline DAG schedule must be valid");

    let mut remove = BTreeSet::new();
    remove.insert(1);
    let reduced_atoms = remove_atoms_with_closure(&atoms, &remove);

    assert_eq!(reduced_atoms.len(), 3);
    assert_eq!(
        reduced_atoms.iter().map(|a| a.id).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(
        reduced_atoms.iter().map(|a| a.rng_seed).collect::<Vec<_>>(),
        vec![202, 404, 606]
    );

    // Verify new atom 2 remapped both trigger and action SameAsAtom(2 -> 1).
    assert_eq!(
        reduced_atoms[1].trigger,
        AtomTrigger::DiskEvent {
            node: FaultNodeRef::SameAsAtom { ref_id: 1 },
            ops: vec![DiskOpKind::Write],
            path_glob: "*.aof".to_owned(),
            phase: DiskEventPhase::Completed,
        }
    );
    assert_eq!(
        reduced_atoms[1].action.target_node_ref(),
        Some(&FaultNodeRef::SameAsAtom { ref_id: 1 })
    );

    // Verify new atom 3 remapped AtomChain(4 -> 2) and SameAsAtom(2 -> 1).
    assert_eq!(
        reduced_atoms[2].trigger,
        AtomTrigger::AtomChain {
            ref_id: 2,
            on: ChainPoint::End,
        }
    );
    assert_eq!(
        reduced_atoms[2].action.target_node_ref(),
        Some(&FaultNodeRef::SameAsAtom { ref_id: 1 })
    );

    let reduced_sched = make_base_schedule(20_000, 24_000, reduced_atoms);
    validate_pair(&workload, &reduced_sched)
        .expect("reduced DAG schedule must remain schema-valid");
}

// ============================================================================
// 3. 16 distractors + 2 coupled failing atoms -> exact 2-atom fixpoint + cache hits
// ============================================================================

#[test]
fn sixteen_distractors_plus_two_coupled_atoms_shrinks_to_exact_two_with_cache_hits() {
    let workload = make_base_workload(20_000, 24_000);
    let mut atoms = Vec::new();
    // Place coupled failing atoms at non-adjacent indices 4 and 13 (1-based IDs 5 and 14).
    const COUPLED_A_SEED: u64 = 999_001;
    const COUPLED_B_SEED: u64 = 999_002;
    for idx in 0..18u32 {
        let seed = match idx {
            4 => COUPLED_A_SEED,
            13 => COUPLED_B_SEED,
            other => 10_000 + u64::from(other),
        };
        atoms.push(make_pause_atom(
            idx + 1,
            seed,
            3_000 + u64::from(idx) * 200,
            200,
        ));
    }
    let schedule = make_base_schedule(20_000, 24_000, atoms);
    validate_pair(&workload, &schedule).expect("baseline pair must be valid");

    let eval = FnEvaluator::new(|_w, s, _call_idx| {
        let has_a = s.atoms.iter().any(|a| a.rng_seed == COUPLED_A_SEED);
        let has_b = s.atoms.iter().any(|a| a.rng_seed == COUPLED_B_SEED);
        if has_a && has_b {
            Ok(make_outcome(
                vec![make_violation(
                    "AckedDurable",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "coupled acked write lost",
                    serde_json::json!({"code": "lost_acked_write"}),
                )],
                false,
                Some(6_000),
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 4,
        shrink_horizon: false,
        shrink_params: false,
        shrink_workers: false,
        shrink_ops: false,
        max_evals: 200,
        confirm_determinism: true,
    };

    let res = minimise(&workload, &schedule, &eval, &cfg).expect("minimise should succeed");
    assert_eq!(res.summary.initial_atoms, 18);
    assert_eq!(res.summary.final_atoms, 2);
    assert_eq!(
        res.schedule.atoms.iter().map(|a| a.id).collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(
        res.schedule
            .atoms
            .iter()
            .map(|a| a.rng_seed)
            .collect::<Vec<_>>(),
        vec![COUPLED_A_SEED, COUPLED_B_SEED]
    );
    assert!(
        res.summary.cache_hits > 0,
        "expected SHA-256 memoization cache hits, got 0"
    );
    assert!(res.summary.deterministic_confirmed);
    assert_eq!(res.summary.evals_run, eval.call_count());
    validate_pair(&res.workload, &res.schedule).expect("minimised output must pass validate_pair");
}

// ============================================================================
// 4. Anti-slippage test 1: Monotonic Fault-Surface Guard (disk errno guard)
// ============================================================================

#[test]
fn anti_slippage_monotonic_fault_surface_guard_rejects_new_disk_errno() {
    let workload = make_base_workload(20_000, 24_000);
    let atom1 = make_pause_atom(1, 1_111, 3_000, 400);
    let atom2 = FaultAtom {
        id: 2,
        rng_seed: 2_222,
        trigger: AtomTrigger::Time { at_ms: 4_000 },
        window: AtomWindow {
            after_ms: 2_500,
            until_ms: 10_000,
            delay_ms: 0,
        },
        action: FaultAction::DiskErrno {
            target: FaultNodeRef::Node {
                node_id: "n1".to_owned(),
            },
            ops: vec![DiskOpKind::Write],
            path_glob: "*.aof".to_owned(),
            errno: InjectedErrno::Eio,
            count: 2,
            skip_hits: 0,
            error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
            short_write_bytes: None,
        },
    };
    let schedule = make_base_schedule(20_000, 24_000, vec![atom1, atom2]);
    validate_pair(&workload, &schedule).expect("baseline pair must be valid");

    let eval = FnEvaluator::new(|_w, s, _| {
        let has_atom1 = s.atoms.iter().any(|a| a.rng_seed == 1_111);
        let has_atom2 = s.atoms.iter().any(|a| a.rng_seed == 2_222);
        if has_atom1 {
            // Baseline root cause: RecoveryLiveness WITHOUT injected disk errno.
            Ok(make_outcome(
                vec![make_violation(
                    "RecoveryLiveness",
                    InvariantCategory::Liveness,
                    Some("n1"),
                    "node failed recovery",
                    serde_json::json!({}),
                )],
                false,
                Some(3_000),
                Vec::new(),
            ))
        } else if has_atom2 {
            // Slippage trap: removing atom 1 exposes DiskErrno -> RecoveryLiveness WITH disk errno.
            Ok(make_outcome(
                vec![make_violation(
                    "RecoveryLiveness",
                    InvariantCategory::Liveness,
                    Some("n1"),
                    "node exited after injected EIO",
                    serde_json::json!({}),
                )],
                true,
                Some(4_000),
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 2,
        shrink_horizon: false,
        shrink_params: false,
        shrink_workers: false,
        shrink_ops: false,
        max_evals: 50,
        confirm_determinism: true,
    };

    let res = minimise(&workload, &schedule, &eval, &cfg).expect("minimise should succeed");
    assert!(!res.summary.signature.baseline_had_disk_errno);
    assert_eq!(res.schedule.atoms.len(), 1);
    assert_eq!(
        res.schedule.atoms[0].rng_seed, 1_111,
        "atom 1 MUST be preserved and disk-errno slippage candidate rejected"
    );
    assert_eq!(res.schedule.atoms[0].id, 1);
    validate_pair(&res.workload, &res.schedule).expect("output must pass validate_pair");
}

// ============================================================================
// 5. Anti-slippage test 2: Subkind guard (dangling_manifest vs rdb_crc_mismatch)
// ============================================================================

#[test]
fn anti_slippage_subkind_guard_rejects_different_persistence_subkind() {
    let workload = make_base_workload(20_000, 24_000);
    let schedule = make_base_schedule(
        20_000,
        24_000,
        vec![
            make_pause_atom(1, 3_333, 3_000, 300),
            make_pause_atom(2, 4_444, 4_000, 300),
        ],
    );
    validate_pair(&workload, &schedule).expect("baseline pair must be valid");

    let eval = FnEvaluator::new(|_w, s, _| {
        let has_atom1 = s.atoms.iter().any(|a| a.rng_seed == 3_333);
        let has_atom2 = s.atoms.iter().any(|a| a.rng_seed == 4_444);
        if has_atom1 {
            Ok(make_outcome(
                vec![make_violation(
                    "PersistenceIntegrity",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "manifest points to missing file",
                    serde_json::json!({"code": "dangling_manifest"}),
                )],
                false,
                Some(3_000),
                Vec::new(),
            ))
        } else if has_atom2 {
            // Different subkind under same invariant name -> MUST be rejected!
            Ok(make_outcome(
                vec![make_violation(
                    "PersistenceIntegrity",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "crc check failed",
                    serde_json::json!({"code": "rdb_crc_mismatch"}),
                )],
                false,
                Some(4_000),
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 2,
        shrink_horizon: false,
        shrink_params: false,
        shrink_workers: false,
        shrink_ops: false,
        max_evals: 50,
        confirm_determinism: true,
    };

    let res = minimise(&workload, &schedule, &eval, &cfg).expect("minimise should succeed");
    assert_eq!(res.summary.signature.invariant, "PersistenceIntegrity");
    assert_eq!(
        res.summary.signature.subkind.as_deref(),
        Some("dangling_manifest")
    );
    assert_eq!(res.schedule.atoms.len(), 1);
    assert_eq!(
        res.schedule.atoms[0].rng_seed, 3_333,
        "mutant failing rdb_crc_mismatch MUST be rejected"
    );
    validate_pair(&res.workload, &res.schedule).expect("output must pass validate_pair");
}

// ============================================================================
// 6. Horizon binary search & fault parameter halving (+ post-shrink sweep)
// ============================================================================

#[test]
fn horizon_binary_search_and_fault_parameter_halving() {
    let workload = make_base_workload(30_000, 34_000);
    let long_window = AtomWindow {
        after_ms: 2_500,
        until_ms: 28_000,
        delay_ms: 0,
    };
    let atoms = vec![
        FaultAtom {
            id: 1,
            rng_seed: 1,
            trigger: AtomTrigger::DiskEvent {
                node: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                ops: vec![DiskOpKind::Fsync],
                path_glob: "*.aof".to_owned(),
                phase: DiskEventPhase::Held,
            },
            window: AtomWindow {
                after_ms: 2_500,
                until_ms: 27_000,
                delay_ms: 1_200,
            },
            action: FaultAction::DiskStall {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                ops: vec![DiskOpKind::Fsync],
                path_glob: "*.aof".to_owned(),
                release_ms: 4_000,
                release_order: ReleaseOrder::Fifo,
                permanent: false,
            },
        },
        FaultAtom {
            id: 2,
            rng_seed: 2,
            trigger: AtomTrigger::Time { at_ms: 3_000 },
            window: long_window,
            action: FaultAction::DiskDelay {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                ops: vec![DiskOpKind::Write],
                path_glob: "*.aof".to_owned(),
                min_us: 2_000,
                max_us: 8_000,
                duration_ms: 3_200,
            },
        },
        FaultAtom {
            id: 3,
            rng_seed: 3,
            trigger: AtomTrigger::Time { at_ms: 3_200 },
            window: long_window,
            action: FaultAction::DiskErrno {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                ops: vec![DiskOpKind::Write],
                path_glob: "*.aof".to_owned(),
                errno: InjectedErrno::Eio,
                count: 8,
                skip_hits: 0,
                error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                short_write_bytes: None,
            },
        },
        FaultAtom {
            id: 4,
            rng_seed: 4,
            trigger: AtomTrigger::Time { at_ms: 3_400 },
            window: long_window,
            action: FaultAction::ProcessPause {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                duration_ms: 2_400,
                freeze_monotonic: false,
            },
        },
        FaultAtom {
            id: 5,
            rng_seed: 5,
            trigger: AtomTrigger::Time { at_ms: 3_600 },
            window: long_window,
            action: FaultAction::ClockSkew {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                clock: ClockTarget::Realtime,
                ppm: 50_000,
                duration_ms: 1_600,
            },
        },
        FaultAtom {
            id: 6,
            rng_seed: 6,
            trigger: AtomTrigger::Time { at_ms: 3_800 },
            window: long_window,
            action: FaultAction::NetworkPartition {
                links: vec![PartitionLinkRule {
                    src: PartitionEndpoint::ClientHost,
                    dst: PartitionEndpoint::Node {
                        node_id: "n1".to_owned(),
                    },
                    direction: LinkDirection::Symmetric,
                    port_filter: PortFilter::DataPort,
                    mode: PartitionDropMode::Blackhole,
                }],
                duration_ms: 2_000,
            },
        },
        FaultAtom {
            id: 7,
            rng_seed: 7,
            trigger: AtomTrigger::Time { at_ms: 4_000 },
            window: long_window,
            action: FaultAction::Crash {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                crash_policy: CrashPolicy::Drop,
                restart_after_ms: Some(2_000),
            },
        },
        FaultAtom {
            id: 8,
            rng_seed: 8,
            trigger: AtomTrigger::Time { at_ms: 4_200 },
            window: long_window,
            action: FaultAction::ValkeyAdmin {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![vec!["PING".to_owned()]],
                undo_after_ms: Some(1_600),
                quiesce_undo: None,
            },
        },
        FaultAtom {
            id: 9,
            rng_seed: 9,
            trigger: AtomTrigger::Time { at_ms: 4_400 },
            window: long_window,
            action: FaultAction::ClientDirective {
                directive: ClientDirectiveSpec::ForcePipeline {
                    pool_id: Some("w0".to_owned()),
                    depth: 16,
                    count: 8,
                },
            },
        },
        FaultAtom {
            id: 10,
            rng_seed: 10,
            trigger: AtomTrigger::Time { at_ms: 4_600 },
            window: long_window,
            action: FaultAction::ClientDirective {
                directive: ClientDirectiveSpec::LoadBurst {
                    pool_id: Some("w0".to_owned()),
                    duration_ms: 1_000,
                },
            },
        },
        FaultAtom {
            id: 11,
            rng_seed: 11,
            trigger: AtomTrigger::Time { at_ms: 4_800 },
            window: long_window,
            action: FaultAction::ClientDirective {
                directive: ClientDirectiveSpec::AbruptDisconnect {
                    pool_id: Some("w0".to_owned()),
                    mechanism: DisconnectMechanism::CloseFin,
                    count: 6,
                },
            },
        },
    ];

    let schedule = make_base_schedule(30_000, 34_000, atoms);
    validate_pair(&workload, &schedule).expect("baseline pair must be valid");

    let eval = FnEvaluator::new(|w, s, _| {
        assert_eq!(w.timing.fault_stop_ms, s.quiesce.fault_stop_ms);
        assert_eq!(w.timing.stop_time_ms, s.quiesce.stop_time_ms);

        // Require all 11 atoms AND horizon >= 9_000 AND specific parameter thresholds.
        if s.quiesce.fault_stop_ms < 9_000 || s.atoms.len() != 11 {
            return Ok(make_outcome(Vec::new(), false, None, Vec::new()));
        }
        let ok = s.atoms.iter().all(|a| match &a.action {
            FaultAction::DiskStall { release_ms, .. } => *release_ms >= 500,
            FaultAction::DiskDelay {
                min_us,
                max_us,
                duration_ms,
                ..
            } => *min_us >= 250 && *max_us >= 1_000 && *duration_ms >= 400,
            FaultAction::DiskErrno { count, .. } => *count >= 2,
            FaultAction::ProcessPause { duration_ms, .. } => *duration_ms >= 300,
            FaultAction::ClockSkew { duration_ms, .. } => *duration_ms >= 200,
            FaultAction::NetworkPartition { duration_ms, .. } => *duration_ms >= 250,
            FaultAction::Crash {
                restart_after_ms: Some(ms),
                ..
            } => *ms >= 250,
            FaultAction::ValkeyAdmin {
                undo_after_ms: Some(ms),
                ..
            } => *ms >= 200,
            FaultAction::ClientDirective { directive } => match directive {
                ClientDirectiveSpec::ForcePipeline { depth, count, .. } => {
                    *depth >= 4 && *count >= 2
                }
                ClientDirectiveSpec::LoadBurst { duration_ms, .. } => *duration_ms >= 1,
                ClientDirectiveSpec::AbruptDisconnect { count, .. } => *count >= 1,
            },
            _ => false,
        });

        if ok {
            Ok(make_outcome(
                vec![make_violation(
                    "Linearizable",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "stale read",
                    serde_json::json!({"kind": "stale_read"}),
                )],
                false,
                Some(6_000),
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 4,
        shrink_horizon: true,
        shrink_params: true,
        shrink_workers: false,
        shrink_ops: false,
        max_evals: 300,
        confirm_determinism: true,
    };

    let res = minimise(&workload, &schedule, &eval, &cfg).expect("minimise should succeed");
    validate_pair(&res.workload, &res.schedule).expect("reduced pair must pass validate_pair");

    // Verify horizon binary search converged tightly near 9_000 ms and preserved 4_000 ms tail.
    assert!(
        (9_000..=9_050).contains(&res.schedule.quiesce.fault_stop_ms),
        "expected fault_stop_ms in 9000..=9050, got {}",
        res.schedule.quiesce.fault_stop_ms
    );
    assert_eq!(
        res.schedule.quiesce.stop_time_ms,
        res.schedule.quiesce.fault_stop_ms + 4_000
    );
    assert_eq!(
        res.workload.timing.fault_stop_ms,
        res.schedule.quiesce.fault_stop_ms
    );
    assert_eq!(
        res.workload.timing.stop_time_ms,
        res.schedule.quiesce.stop_time_ms
    );
    assert_eq!(res.summary.initial_stop_time_ms, 34_000);
    assert_eq!(
        res.summary.final_stop_time_ms,
        res.schedule.quiesce.stop_time_ms
    );

    // Verify every surviving atom's numeric parameter shrunk down to its exact halved floor.
    assert_eq!(res.schedule.atoms[0].window.delay_ms, 0);
    match &res.schedule.atoms[0].action {
        FaultAction::DiskStall { release_ms, .. } => assert_eq!(*release_ms, 500),
        other => panic!("unexpected atom 0 action: {other:?}"),
    }
    match &res.schedule.atoms[1].action {
        FaultAction::DiskDelay {
            min_us,
            max_us,
            duration_ms,
            ..
        } => {
            assert_eq!(*min_us, 250);
            assert_eq!(*max_us, 1_000);
            assert_eq!(*duration_ms, 400);
        }
        other => panic!("unexpected atom 1 action: {other:?}"),
    }
    match &res.schedule.atoms[2].action {
        FaultAction::DiskErrno { count, .. } => assert_eq!(*count, 2),
        other => panic!("unexpected atom 2 action: {other:?}"),
    }
    match &res.schedule.atoms[3].action {
        FaultAction::ProcessPause { duration_ms, .. } => assert_eq!(*duration_ms, 300),
        other => panic!("unexpected atom 3 action: {other:?}"),
    }
    match &res.schedule.atoms[4].action {
        FaultAction::ClockSkew { duration_ms, .. } => assert_eq!(*duration_ms, 200),
        other => panic!("unexpected atom 4 action: {other:?}"),
    }
    match &res.schedule.atoms[5].action {
        FaultAction::NetworkPartition { duration_ms, .. } => assert_eq!(*duration_ms, 250),
        other => panic!("unexpected atom 5 action: {other:?}"),
    }
    match &res.schedule.atoms[6].action {
        FaultAction::Crash {
            restart_after_ms, ..
        } => assert_eq!(*restart_after_ms, Some(250)),
        other => panic!("unexpected atom 6 action: {other:?}"),
    }
    match &res.schedule.atoms[7].action {
        FaultAction::ValkeyAdmin { undo_after_ms, .. } => assert_eq!(*undo_after_ms, Some(200)),
        other => panic!("unexpected atom 7 action: {other:?}"),
    }
    match &res.schedule.atoms[8].action {
        FaultAction::ClientDirective {
            directive: ClientDirectiveSpec::ForcePipeline { depth, count, .. },
        } => {
            assert_eq!(*depth, 4);
            assert_eq!(*count, 2);
        }
        other => panic!("unexpected atom 8 action: {other:?}"),
    }
    match &res.schedule.atoms[9].action {
        FaultAction::ClientDirective {
            directive: ClientDirectiveSpec::LoadBurst { duration_ms, .. },
        } => assert_eq!(*duration_ms, 1),
        other => panic!("unexpected atom 9 action: {other:?}"),
    }
    match &res.schedule.atoms[10].action {
        FaultAction::ClientDirective {
            directive: ClientDirectiveSpec::AbruptDisconnect { count, .. },
        } => assert_eq!(*count, 1),
        other => panic!("unexpected atom 10 action: {other:?}"),
    }
}

// ============================================================================
// 7. Worker pool, observer & preload shrinking test
// ============================================================================

#[test]
fn worker_pool_observer_and_preload_shrinking() {
    // Subtest A: drop all observers, drop unused worker pools, halve pool count & preload.
    let mut workload = make_base_workload(15_000, 19_000);
    workload.worker_pools = vec![
        make_worker_pool("pool_a", 8),
        make_worker_pool("pool_b", 6),
        make_worker_pool("pool_c", 4),
    ];
    workload.observer_pools = vec![
        ObserverPoolSpec::Monitor {
            observer_id: "obs_mon".to_owned(),
            target: EndpointSelector::AllNodes,
        },
        ObserverPoolSpec::PubSub {
            observer_id: "obs_ps".to_owned(),
            target: EndpointSelector::AllNodes,
            protocol: RespProtocolVersion::Resp2,
            patterns: Vec::new(),
            channels: vec!["ch1".to_owned()],
            sharded_channels: Vec::new(),
        },
        ObserverPoolSpec::InfoSampler {
            observer_id: "obs_info".to_owned(),
            target: EndpointSelector::AllNodes,
            interval_ms: 200,
            sections: vec!["replication".to_owned()],
        },
    ];
    workload.preload.enabled = true;
    workload.preload.key_count = 256;

    let schedule = make_base_schedule(15_000, 19_000, Vec::new());
    validate_pair(&workload, &schedule).expect("baseline pair must be valid");

    let eval_a = FnEvaluator::new(|w, _s, _| {
        let has_pool_b_enough = w
            .worker_pools
            .iter()
            .any(|p| p.pool_id == "pool_b" && p.count >= 2);
        let has_preload_enough = w.preload.enabled && w.preload.key_count >= 32;
        if has_pool_b_enough && has_preload_enough {
            Ok(make_outcome(
                vec![make_violation(
                    "Linearizable",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "violation",
                    serde_json::json!({"kind": "mismatch"}),
                )],
                false,
                None,
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 2,
        shrink_horizon: false,
        shrink_params: false,
        shrink_workers: true,
        shrink_ops: false,
        max_evals: 100,
        confirm_determinism: true,
    };

    let res_a = minimise(&workload, &schedule, &eval_a, &cfg).expect("minimise A should succeed");
    validate_pair(&res_a.workload, &res_a.schedule).expect("output A must be valid");
    assert!(
        res_a.workload.observer_pools.is_empty(),
        "all unneeded observers should be dropped"
    );
    assert_eq!(res_a.workload.worker_pools.len(), 1);
    assert_eq!(res_a.workload.worker_pools[0].pool_id, "pool_b");
    assert_eq!(res_a.workload.worker_pools[0].count, 3);
    // Note: 6 -> try 1 (fail), try 3 (6/2 -> match), try 1 (3/2 -> fail) => 3 (halving behavior).
    assert!(res_a.workload.preload.enabled);
    assert_eq!(res_a.workload.preload.key_count, 32);

    // Subtest B: RecoveryLiveness MUST retain InfoSampler while dropping other observers
    // and disabling unused preload + halving worker count to 1.
    let eval_b = FnEvaluator::new(|_w, _s, _| {
        Ok(make_outcome(
            vec![make_violation(
                "RecoveryLiveness",
                InvariantCategory::Liveness,
                Some("n1"),
                "node stuck",
                serde_json::json!({}),
            )],
            false,
            None,
            Vec::new(),
        ))
    });

    let res_b = minimise(&workload, &schedule, &eval_b, &cfg).expect("minimise B should succeed");
    validate_pair(&res_b.workload, &res_b.schedule).expect("output B must be valid");
    assert_eq!(res_b.workload.observer_pools.len(), 1);
    assert!(matches!(
        res_b.workload.observer_pools[0],
        ObserverPoolSpec::InfoSampler { .. }
    ));
    assert_eq!(res_b.workload.worker_pools.len(), 1);
    assert_eq!(res_b.workload.worker_pools[0].count, 1);
    assert!(!res_b.workload.preload.enabled);

    // Subtest C: InfoEdge trigger on a surviving atom also retains InfoSampler for safety invariants.
    let info_atom = FaultAtom {
        id: 1,
        rng_seed: 777,
        trigger: AtomTrigger::InfoEdge {
            node: FaultNodeRef::Node {
                node_id: "n1".to_owned(),
            },
            field: "aof_rewrite_in_progress".to_owned(),
            equals: "1".to_owned(),
        },
        window: AtomWindow {
            after_ms: 2_500,
            until_ms: 10_000,
            delay_ms: 0,
        },
        action: FaultAction::ProcessPause {
            target: FaultNodeRef::Node {
                node_id: "n1".to_owned(),
            },
            duration_ms: 200,
            freeze_monotonic: false,
        },
    };
    let sched_c = make_base_schedule(15_000, 19_000, vec![info_atom]);
    let eval_c = FnEvaluator::new(|_w, s, _| {
        if !s.atoms.is_empty() {
            Ok(make_outcome(
                vec![make_violation(
                    "AckedDurable",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "lost",
                    serde_json::json!({}),
                )],
                false,
                Some(5_000),
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });
    let res_c = minimise(&workload, &sched_c, &eval_c, &cfg).expect("minimise C should succeed");
    validate_pair(&res_c.workload, &res_c.schedule).expect("output C must be valid");
    assert_eq!(res_c.workload.observer_pools.len(), 1);
    assert!(matches!(
        res_c.workload.observer_pools[0],
        ObserverPoolSpec::InfoSampler { .. }
    ));
}

// ============================================================================
// 8. Bracket-preserving ExplicitWorkerScript shrinking test
// ============================================================================

#[test]
fn bracket_preserving_explicit_worker_script_shrinking() {
    let workload = make_base_workload(15_000, 19_000);
    let schedule = make_base_schedule(15_000, 19_000, Vec::new());
    validate_pair(&workload, &schedule).expect("baseline pair must be valid");

    // Recorded client history across two workers:
    // - Worker 0: pure noise in DB 0.
    // - Worker 1:
    //   DB 0 noise -> DB 1 prep -> DB 0 intermediate noise ->
    //   DB 1 Pipeline (4 cmds, 1 needed) ->
    //   DB 1 MultiExec (watch_keys + 4 sub_ops, 1 sub_op needed) ->
    //   DB 2 trailing noise.
    let recorded_ops = vec![
        make_history_single(1, 0, 0, 1_100_000, "SET", &["w0_a", "1"]),
        make_history_single(2, 0, 0, 1_200_000, "GET", &["w0_a"]),
        make_history_single(3, 1, 0, 1_300_000, "SET", &["noise0", "v"]),
        make_history_single(4, 1, 1, 1_400_000, "SET", &["db1_prep", "v"]),
        make_history_single(5, 1, 0, 1_500_000, "SET", &["mid_db0_a", "1"]),
        make_history_single(6, 1, 0, 1_600_000, "SET", &["mid_db0_b", "2"]),
        // Pipeline with pipe_id = Some(99) in DB 1.
        make_history_pipe(7, 1, 99, 1, 1_700_000, "SET", &["p0", "a"]),
        make_history_pipe(8, 1, 99, 1, 1_700_000, "SET", &["pipe_key", "v2"]),
        make_history_pipe(9, 1, 99, 1, 1_700_000, "GET", &["p0"]),
        make_history_pipe(10, 1, 99, 1, 1_700_000, "SET", &["p3", "d"]),
        // Indivisible MultiExec in DB 1 with watch keys and 4 sub-commands.
        make_history_multi(
            11,
            1,
            1,
            1_800_000,
            &["watch_k1", "watch_k2"],
            vec![
                make_sub_op(101, "SET", &["tx_a", "1"]),
                make_sub_op(102, "SET", &["target_bug", "boom"]),
                make_sub_op(103, "SET", &["tx_c", "3"]),
                make_sub_op(104, "INCR", &["tx_ctr"]),
            ],
        ),
        // Trailing DB 2 noise.
        make_history_single(12, 1, 2, 1_900_000, "SET", &["trail_db2", "z"]),
    ];

    // Quick direct sanity check on materialize_scripts & DB folding.
    let preview = materialize_scripts(&workload, &recorded_ops);
    assert_eq!(preview.len(), 2);
    assert_eq!(preview[1].worker_id, 1);

    let ops_for_eval = recorded_ops.clone();
    let eval = FnEvaluator::new(move |w, _s, _| {
        let Some(scripts) = &w.explicit_worker_ops else {
            // Generative baseline run reproduces the bug and yields recorded ops.
            return Ok(make_outcome(
                vec![make_violation(
                    "MultiAtomic",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "multi atomicity broken",
                    serde_json::json!({"kind": "partial_exec"}),
                )],
                false,
                None,
                ops_for_eval.clone(),
            ));
        };

        // Explicit script mode: enforce that MULTI/EXEC is NEVER split into orphan raw commands.
        let mut saw_pipe_trigger = false;
        let mut saw_multi_trigger = false;
        for sc in scripts {
            let mut cur_db = 0u32;
            for step in &sc.steps {
                match step {
                    ExplicitOpStep::WaitUntilUs { .. } => {}
                    ExplicitOpStep::SelectDb { db } => cur_db = *db,
                    ExplicitOpStep::Single { argv, .. } => {
                        assert!(
                            !argv[0].eq_ignore_ascii_case("MULTI")
                                && !argv[0].eq_ignore_ascii_case("EXEC"),
                            "MULTI..EXEC must never split into orphan Single step: {argv:?}"
                        );
                    }
                    ExplicitOpStep::Pipeline { commands, .. } => {
                        for cmd in commands {
                            assert!(
                                !cmd[0].eq_ignore_ascii_case("MULTI")
                                    && !cmd[0].eq_ignore_ascii_case("EXEC"),
                                "MULTI..EXEC must never leak into Pipeline: {cmd:?}"
                            );
                        }
                        if cur_db == 1
                            && commands
                                .iter()
                                .any(|c| c.as_slice() == ["SET", "pipe_key", "v2"])
                        {
                            saw_pipe_trigger = true;
                        }
                    }
                    ExplicitOpStep::MultiExec { sub_commands, .. } => {
                        assert!(
                            !sub_commands.is_empty(),
                            "MultiExec must retain >= 1 sub_command"
                        );
                        if cur_db == 1
                            && sub_commands
                                .iter()
                                .any(|c| c.as_slice() == ["SET", "target_bug", "boom"])
                        {
                            saw_multi_trigger = true;
                        }
                    }
                }
            }
        }

        if saw_pipe_trigger && saw_multi_trigger {
            Ok(make_outcome(
                vec![make_violation(
                    "MultiAtomic",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "multi atomicity broken",
                    serde_json::json!({"kind": "partial_exec"}),
                )],
                false,
                None,
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 4,
        shrink_horizon: false,
        shrink_params: false,
        shrink_workers: false,
        shrink_ops: true,
        max_evals: 200,
        confirm_determinism: true,
    };

    let res = minimise(&workload, &schedule, &eval, &cfg).expect("minimise should succeed");
    validate_pair(&res.workload, &res.schedule).expect("output must pass validate_pair");
    assert!(res.summary.deterministic_confirmed);

    let scripts = res
        .workload
        .explicit_worker_ops
        .as_ref()
        .expect("explicit_worker_ops should be populated");
    assert_eq!(scripts.len(), 1, "distractor worker 0 should be dropped");
    assert_eq!(scripts[0].worker_id, 1);

    // Exact expected minimal step sequence for worker 1:
    //   [SelectDb(1), Pipeline([SET pipe_key v2]), MultiExec(watch=[], sub=[[SET target_bug boom]])]
    assert_eq!(
        scripts[0].steps,
        vec![
            ExplicitOpStep::SelectDb { db: 1 },
            ExplicitOpStep::Pipeline {
                commands: vec![vec![
                    "SET".to_owned(),
                    "pipe_key".to_owned(),
                    "v2".to_owned(),
                ]],
                mutates_hints: vec![true],
                abrupt_close: None,
            },
            ExplicitOpStep::MultiExec {
                watch_keys: Vec::new(),
                sub_commands: vec![vec![
                    "SET".to_owned(),
                    "target_bug".to_owned(),
                    "boom".to_owned(),
                ]],
            },
        ]
    );
    assert!(
        res.summary.initial_steps.unwrap() > res.summary.final_steps.unwrap(),
        "expected step count to shrink: {:?} -> {:?}",
        res.summary.initial_steps,
        res.summary.final_steps
    );
    assert_eq!(res.summary.final_steps, Some(3));

    // Also verify annotate_steps + reemit_steps drops orphaned SelectDb cleanly.
    let orphaned = vec![
        ExplicitOpStep::SelectDb { db: 1 },
        ExplicitOpStep::SelectDb { db: 2 },
        ExplicitOpStep::Single {
            argv: vec!["GET".to_owned(), "x".to_owned()],
            mutates_hint: false,
        },
        ExplicitOpStep::SelectDb { db: 3 },
    ];
    let reemitted = reemit_steps(&annotate_steps(&orphaned));
    assert_eq!(
        reemitted,
        vec![
            ExplicitOpStep::SelectDb { db: 2 },
            ExplicitOpStep::Single {
                argv: vec!["GET".to_owned(), "x".to_owned()],
                mutates_hint: false,
            },
        ]
    );
}

// ============================================================================
// 9. Freeze fallback, pre-flight schema filter, and budget/determinism checks
// ============================================================================

#[test]
fn freeze_fallback_keeps_generative_workload_cleanly() {
    let workload = make_base_workload(15_000, 19_000);
    let schedule = make_base_schedule(15_000, 19_000, Vec::new());

    let eval = FnEvaluator::new(|w, _s, _| {
        if w.explicit_worker_ops.is_none() {
            Ok(make_outcome(
                vec![make_violation(
                    "Linearizable",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "generative only",
                    serde_json::json!({}),
                )],
                false,
                None,
                vec![make_history_single(1, 0, 0, 1_100_000, "SET", &["k", "v"])],
            ))
        } else {
            // Freezing fails to reproduce -> reducer must fall back cleanly to generative workload.
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 2,
        shrink_horizon: false,
        shrink_params: false,
        shrink_workers: false,
        shrink_ops: true,
        max_evals: 50,
        confirm_determinism: true,
    };

    let res = minimise(&workload, &schedule, &eval, &cfg).expect("minimise should succeed");
    assert!(res.workload.explicit_worker_ops.is_none());
    assert!(res.summary.initial_steps.is_none());
    assert!(res.summary.final_steps.is_none());
    assert!(res.summary.deterministic_confirmed);
    validate_pair(&res.workload, &res.schedule).expect("fallback output must pass validate_pair");
}

#[test]
fn preflight_schema_filter_never_evaluates_unrestarted_crash_and_respects_max_evals() {
    let workload = make_base_workload(15_000, 19_000);
    // Atom 1: Crash without restart_after_ms. Atom 2: unconditional Time-triggered Restart.
    // Dropping only atom 2 produces an invalid schedule (UnrestartedCrash) -> MUST be skipped
    // by pre-flight validate_pair without ever calling eval!
    let crash = FaultAtom {
        id: 1,
        rng_seed: 10,
        trigger: AtomTrigger::Time { at_ms: 3_000 },
        window: AtomWindow {
            after_ms: 2_500,
            until_ms: 10_000,
            delay_ms: 0,
        },
        action: FaultAction::Crash {
            target: FaultNodeRef::Node {
                node_id: "n1".to_owned(),
            },
            crash_policy: CrashPolicy::Drop,
            restart_after_ms: None,
        },
    };
    let restart = FaultAtom {
        id: 2,
        rng_seed: 20,
        trigger: AtomTrigger::Time { at_ms: 4_000 },
        window: AtomWindow {
            after_ms: 2_500,
            until_ms: 10_000,
            delay_ms: 0,
        },
        action: FaultAction::Restart {
            target: FaultNodeRef::Node {
                node_id: "n1".to_owned(),
            },
        },
    };
    let schedule = make_base_schedule(15_000, 19_000, vec![crash, restart]);
    validate_pair(&workload, &schedule).expect("baseline pair must be valid");

    let eval = FnEvaluator::new(|w, s, _| {
        assert!(
            validate_pair(w, s).is_ok(),
            "evaluator must NEVER be invoked on schema-invalid candidates"
        );
        if s.atoms.len() == 2 {
            Ok(make_outcome(
                vec![make_violation(
                    "AckedDurable",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "lost on crash",
                    serde_json::json!({}),
                )],
                false,
                Some(4_000),
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 2,
        shrink_horizon: false,
        shrink_params: false,
        shrink_workers: false,
        shrink_ops: false,
        max_evals: 5,
        confirm_determinism: true,
    };

    let res = minimise(&workload, &schedule, &eval, &cfg).expect("minimise should succeed");
    assert_eq!(res.schedule.atoms.len(), 2);
    assert!(res.summary.evals_run <= cfg.max_evals);
    assert!(res.summary.deterministic_confirmed);
}

#[test]
fn non_deterministic_confirmation_sets_flag_false() {
    let workload = make_base_workload(15_000, 19_000);
    let schedule = make_base_schedule(15_000, 19_000, Vec::new());

    // Fails only on the first call (baseline), passes on the Phase D confirmation call.
    let eval = FnEvaluator::new(|_w, _s, call_idx| {
        if call_idx == 0 {
            Ok(make_outcome(
                vec![make_violation(
                    "Linearizable",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "flaky failure",
                    serde_json::json!({}),
                )],
                false,
                None,
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 1,
        shrink_horizon: false,
        shrink_params: false,
        shrink_workers: false,
        shrink_ops: false,
        max_evals: 10,
        confirm_determinism: true,
    };

    let res = minimise(&workload, &schedule, &eval, &cfg).expect("minimise should succeed");
    assert!(!res.summary.deterministic_confirmed);
    assert_eq!(eval.call_count(), 2);
}

#[test]
fn minimise_end_to_end_dag_atom_chain_and_same_as_atom() {
    let workload = make_base_workload(20_000, 24_000);
    let atoms = vec![
        make_pause_atom(1, 10, 3_000, 200),
        FaultAtom {
            id: 2,
            rng_seed: 20,
            trigger: AtomTrigger::AtomChain {
                ref_id: 1,
                on: ChainPoint::End,
            },
            window: AtomWindow {
                after_ms: 2_500,
                until_ms: 12_000,
                delay_ms: 0,
            },
            action: FaultAction::ProcessPause {
                target: FaultNodeRef::SameAsAtom { ref_id: 1 },
                duration_ms: 200,
                freeze_monotonic: false,
            },
        },
        // Surviving root (seed 700 -> becomes ID 1).
        FaultAtom {
            id: 3,
            rng_seed: 700,
            trigger: AtomTrigger::Time { at_ms: 4_000 },
            window: AtomWindow {
                after_ms: 2_500,
                until_ms: 12_000,
                delay_ms: 0,
            },
            action: FaultAction::DiskStall {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                ops: vec![DiskOpKind::Fsync],
                path_glob: "*.aof".to_owned(),
                release_ms: 500,
                release_order: ReleaseOrder::Fifo,
                permanent: false,
            },
        },
        make_pause_atom(4, 40, 4_500, 200),
        // Surviving child referencing atom 3 via BOTH AtomChain and SameAsAtom (seed 800 -> becomes ID 2, ref_id -> 1).
        FaultAtom {
            id: 5,
            rng_seed: 800,
            trigger: AtomTrigger::AtomChain {
                ref_id: 3,
                on: ChainPoint::Fire,
            },
            window: AtomWindow {
                after_ms: 2_500,
                until_ms: 12_000,
                delay_ms: 0,
            },
            action: FaultAction::Crash {
                target: FaultNodeRef::SameAsAtom { ref_id: 3 },
                crash_policy: CrashPolicy::Drop,
                restart_after_ms: Some(300),
            },
        },
    ];
    let schedule = make_base_schedule(20_000, 24_000, atoms);
    validate_pair(&workload, &schedule).expect("baseline DAG must be valid");

    let eval = FnEvaluator::new(|w, s, _| {
        assert!(validate_pair(w, s).is_ok());
        let has_root = s.atoms.iter().any(|a| a.rng_seed == 700);
        let has_child = s.atoms.iter().any(|a| a.rng_seed == 800);
        if has_root && has_child {
            Ok(make_outcome(
                vec![make_violation(
                    "AckedDurable",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "stall + crash lost acked write",
                    serde_json::json!({"code": "acked_lost"}),
                )],
                false,
                Some(5_000),
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 4,
        shrink_horizon: false,
        shrink_params: false,
        shrink_workers: false,
        shrink_ops: false,
        max_evals: 100,
        confirm_determinism: true,
    };

    let res = minimise(&workload, &schedule, &eval, &cfg).expect("minimise should succeed");
    validate_pair(&res.workload, &res.schedule).expect("reduced DAG must pass validate_pair");
    assert_eq!(res.schedule.atoms.len(), 2);
    assert_eq!(res.schedule.atoms[0].id, 1);
    assert_eq!(res.schedule.atoms[0].rng_seed, 700);
    assert_eq!(res.schedule.atoms[1].id, 2);
    assert_eq!(res.schedule.atoms[1].rng_seed, 800);
    assert_eq!(
        res.schedule.atoms[1].trigger,
        AtomTrigger::AtomChain {
            ref_id: 1,
            on: ChainPoint::Fire,
        }
    );
    assert_eq!(
        res.schedule.atoms[1].action.target_node_ref(),
        Some(&FaultNodeRef::SameAsAtom { ref_id: 1 })
    );
}

#[test]
fn phase_b_post_param_shrink_sweep_drops_newly_redundant_atom() {
    let workload = make_base_workload(20_000, 24_000);
    let schedule = make_base_schedule(
        20_000,
        24_000,
        vec![
            make_pause_atom(1, 501, 3_000, 1_000),
            make_pause_atom(2, 502, 4_000, 500),
        ],
    );
    validate_pair(&workload, &schedule).expect("baseline pair must be valid");

    // Bug fails when atom 501 has duration_ms <= 500 (even WITHOUT atom 502),
    // OR when BOTH atoms are present at initial duration_ms = 1_000.
    // Phase A keeps both atoms (since at duration=1000 atom 501 alone doesn't trigger),
    // Phase B shrinks atom 501's duration_ms down, and then the trailing 1-minimal sweep
    // drops atom 502!
    let eval = FnEvaluator::new(|_w, s, _| {
        let a1 = s.atoms.iter().find(|a| a.rng_seed == 501);
        let has_a2 = s.atoms.iter().any(|a| a.rng_seed == 502);
        let a1_dur = a1.and_then(|a| match a.action {
            FaultAction::ProcessPause { duration_ms, .. } => Some(duration_ms),
            _ => None,
        });
        let triggers = match a1_dur {
            Some(d) if d <= 500 => true,
            Some(_) if has_a2 => true,
            _ => false,
        };
        if triggers {
            Ok(make_outcome(
                vec![make_violation(
                    "Linearizable",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "race",
                    serde_json::json!({}),
                )],
                false,
                Some(3_000),
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 2,
        shrink_horizon: false,
        shrink_params: true,
        shrink_workers: false,
        shrink_ops: false,
        max_evals: 100,
        confirm_determinism: true,
    };

    let res = minimise(&workload, &schedule, &eval, &cfg).expect("minimise should succeed");
    validate_pair(&res.workload, &res.schedule).expect("output must be valid");
    assert_eq!(res.schedule.atoms.len(), 1);
    assert_eq!(res.schedule.atoms[0].rng_seed, 501);
}

#[test]
fn multi_exec_watch_keys_shrink_to_minimal_required_subset() {
    let workload = make_base_workload(15_000, 19_000);
    let schedule = make_base_schedule(15_000, 19_000, Vec::new());

    let recorded_ops = vec![make_history_multi(
        1,
        0,
        1,
        1_500_000,
        &["wk_a", "wk_required", "wk_c"],
        vec![
            make_sub_op(1, "SET", &["k1", "v1"]),
            make_sub_op(2, "SET", &["k2", "v2"]),
        ],
    )];

    let eval = FnEvaluator::new(move |w, _s, _| {
        let Some(scripts) = &w.explicit_worker_ops else {
            return Ok(make_outcome(
                vec![make_violation(
                    "MultiAtomic",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "watch race",
                    serde_json::json!({"kind": "watch_race"}),
                )],
                false,
                None,
                recorded_ops.clone(),
            ));
        };
        let has_req_watch = scripts.iter().any(|sc| {
            let mut db = 0u32;
            sc.steps.iter().any(|st| match st {
                ExplicitOpStep::SelectDb { db: d } => {
                    db = *d;
                    false
                }
                ExplicitOpStep::MultiExec {
                    watch_keys,
                    sub_commands,
                } => {
                    db == 1
                        && watch_keys.iter().any(|k| k == "wk_required")
                        && !sub_commands.is_empty()
                }
                _ => false,
            })
        });
        if has_req_watch {
            Ok(make_outcome(
                vec![make_violation(
                    "MultiAtomic",
                    InvariantCategory::Safety,
                    Some("n1"),
                    "watch race",
                    serde_json::json!({"kind": "watch_race"}),
                )],
                false,
                None,
                Vec::new(),
            ))
        } else {
            Ok(make_outcome(Vec::new(), false, None, Vec::new()))
        }
    });

    let cfg = MinimiseConfig {
        jobs: 2,
        shrink_horizon: false,
        shrink_params: false,
        shrink_workers: false,
        shrink_ops: true,
        max_evals: 100,
        confirm_determinism: true,
    };

    let res = minimise(&workload, &schedule, &eval, &cfg).expect("minimise should succeed");
    validate_pair(&res.workload, &res.schedule).expect("output must be valid");
    let scripts = res.workload.explicit_worker_ops.as_ref().unwrap();
    assert_eq!(scripts.len(), 1);
    assert_eq!(
        scripts[0].steps,
        vec![
            ExplicitOpStep::SelectDb { db: 1 },
            ExplicitOpStep::MultiExec {
                watch_keys: vec!["wk_required".to_owned()],
                sub_commands: vec![vec!["SET".to_owned(), "k2".to_owned(), "v2".to_owned()]],
            },
        ]
    );
}
