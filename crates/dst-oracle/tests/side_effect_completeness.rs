// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! M6 unit tests and negative controls for `TrackingCompleteness` (`Standard`, `OPTIN`, `BCAST
//! PREFIX`, `NOLOOP`, `SWAPDB`, `FLUSHDB`, hash-field expiration `HDEL`, multi-key copy/store,
//! disconnect truncation) and `PubSubCompleteness` (`SUBSCRIBE`, `PSUBSCRIBE`, `SSUBSCRIBE`,
//! direct & replicated `PUBLISH`/`SPUBLISH`, `MULTI` publish, `WAITAOF` after `PUBLISH`, zero
//! duplicates/phantoms, per-publisher/execution-order FIFO, and disconnect truncation).

use dst_oracle::clock::SHADOW_EPOCH_MS;
use dst_oracle::invariants::stock_invariants;
use dst_oracle::plugin::InvariantCategory;
use dst_oracle::{check_run_dir, OracleConfig, PluginRegistry};
use dst_schema::{
    AofAnchor, BootMode, BootstrapSpec, ByteStr, ClientHistoryRecord, ClientNodeEndpoint,
    ClientOutcome, ClientTrackingMode, DurableFileEntry, ExplicitOpStep, ExplicitWorkerScript,
    FaultSchedule, InitialRole, LifecycleEvent, MutateCause, MutateRecord, NodeRole, NodeRoleHint,
    NodeSampleRecord, NodeTracePayload, NodeTraceRecord, PreExecErrorRules, PreloadSpec,
    PubSubSubKind, QuiesceEnvelope, ReplAnchor, RespProtocolVersion, RespValue, ServerNodeSpec,
    SideEffectKind, SideEffectRecord, SimDiskEndpointSpec, SimDiskEventRecord, SimDiskOp,
    SimDiskPhase, SubOpRecord, TopologyMode, TopologySpec, TraceAofState, TrackingInvalidationMode,
    WorkloadSpec, WorkloadTiming, SCHEMA_VERSION_V1,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

const ZERO_REPLID: &str = "0000000000000000000000000000000000000000";
const REPLID_1: &str = "1111111111111111111111111111111111111111";

fn bs(s: &str) -> ByteStr {
    ByteStr::from(s)
}

fn status_ok() -> RespValue {
    RespValue::Status { val: bs("OK") }
}

fn resp_int(val: i64) -> RespValue {
    RespValue::Int { val }
}

fn wall_ms(t_us: u64) -> i64 {
    SHADOW_EPOCH_MS + (t_us / 1_000) as i64
}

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
            schema_version: Some(SCHEMA_VERSION_V1),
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
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq,
        t_us,
        wall_ms: wall_ms(t_us),
        payload: NodeTracePayload::Mutate(MutateRecord {
            conn_id: conn_id.map(str::to_owned),
            wire_seq,
            tx_index: 0,
            cause,
            db: db as i32,
            slot: -1,
            argv: argv.iter().map(|s| bs(s)).collect(),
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
        target_node: node_id.to_owned(),
        conn_id: conn_id.to_owned(),
        wire_seq: Some(wire_seq),
        db,
        cmd: bs(argv[0]),
        args: argv[1..].iter().map(|s| bs(s)).collect(),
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
    master: Option<(&str, u16, &str)>,
    replid: &str,
    offset: i64,
) -> NodeSampleRecord {
    let mut fields = BTreeMap::new();
    fields.insert("role".to_owned(), role.to_owned());
    fields.insert("run_id".to_owned(), format!("run-{node_id}-1"));
    fields.insert("master_replid".to_owned(), replid.to_owned());
    fields.insert("master_repl_offset".to_owned(), offset.to_string());
    if let Some((h, p, st)) = master {
        fields.insert("master_host".to_owned(), h.to_owned());
        fields.insert("master_port".to_owned(), p.to_string());
        fields.insert("master_link_status".to_owned(), st.to_owned());
        fields.insert("slave_repl_offset".to_owned(), offset.to_string());
    }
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

fn build_skeleton(dir: &Path, mode: TopologyMode, nodes: &[(&str, InitialRole, Option<&str>)]) {
    let mut sched_nodes = Vec::new();
    let mut wl_nodes = Vec::new();
    for (idx, &(nid, role, repl_of)) in nodes.iter().enumerate() {
        let ip = format!("11.0.0.{}", idx + 1);
        let mut cfg = BTreeMap::new();
        cfg.insert("appendonly".to_owned(), vec!["no".to_owned()]);
        cfg.insert("save".to_owned(), vec![String::new()]);
        cfg.insert("databases".to_owned(), vec!["16".to_owned()]);
        sched_nodes.push(ServerNodeSpec {
            node_id: nid.to_owned(),
            ip: ip.clone(),
            port: 6379,
            bandwidth_mbps: 1000,
            initial_role: role,
            initial_primary_node: repl_of.map(str::to_owned),
            simdisk_enabled: false,
            auto_restart_ms: Some(200),
            valkey_config: cfg,
        });
        wl_nodes.push(ClientNodeEndpoint {
            node_id: nid.to_owned(),
            ip,
            port: 6379,
            tls_port: None,
            role_hint: match role {
                InitialRole::Primary => NodeRoleHint::Primary,
                InitialRole::Replica => NodeRoleHint::Replica,
            },
        });
    }

    let schedule = FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 6001,
        scenario: "m6_unit".to_owned(),
        topology: TopologySpec {
            mode,
            switch_latency_us: 1000,
            simdisk: SimDiskEndpointSpec {
                ip: "11.0.0.100".to_owned(),
                data_port: 19001,
                ctrl_port: 19002,
            },
            client_ip: "11.0.0.10".to_owned(),
            nodes: sched_nodes,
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
        seed: 6001,
        suite: "m6_unit".to_owned(),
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
            wait_repl_connected: mode == TopologyMode::Replication,
            init_commands: vec![],
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "n1".to_owned(),
            db: 0,
            key_prefix: "pre:".to_owned(),
            key_count: 0,
            value_bytes: 8,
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
        explicit_worker_ops: Some(vec![ExplicitWorkerScript {
            worker_id: 0,
            target_node: nodes[0].0.to_owned(),
            protocol: RespProtocolVersion::Resp3,
            tracking: ClientTrackingMode::Off,
            steps: vec![ExplicitOpStep::WaitUntilUs { t_us: 100 }],
        }]),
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
    write_jsonl::<NodeSampleRecord>(&dir.join("node_samples.jsonl"), &[]);
}

fn se_rec(
    seq: u64,
    recv_us: u64,
    observer_id: &str,
    node_id: &str,
    conn_id: &str,
    kind: SideEffectKind,
) -> SideEffectRecord {
    SideEffectRecord {
        seq,
        recv_us,
        observer_id: observer_id.to_owned(),
        node_id: node_id.to_owned(),
        conn_id: conn_id.to_owned(),
        kind,
    }
}

#[test]
fn stock_invariants_includes_tracking_and_pubsub_completeness() {
    let invs = stock_invariants();
    for expected in ["TrackingCompleteness", "PubSubCompleteness"] {
        let inv = invs
            .iter()
            .find(|i| i.name() == expected)
            .unwrap_or_else(|| panic!("missing `{expected}` in stock_invariants()"));
        assert_eq!(inv.category(), InvariantCategory::Safety);
    }
}

#[test]
fn tracking_completeness_standard_optin_noloop_hash_expiry_flush_and_disconnect_positive() {
    let dir = TempDir::new().unwrap();
    build_skeleton(
        dir.path(),
        TopologyMode::Standalone,
        &[("n1", InitialRole::Primary, None)],
    );

    let field_exp_ms = (SHADOW_EPOCH_MS + 2_500).to_string();
    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            // 1. Setup keys before arming.
            mutate_rec(
                "n1",
                1,
                2,
                500_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["SET", "s:src", "hello"],
                None,
            ),
            mutate_rec(
                "n1",
                1,
                3,
                550_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                0,
                &["HSET", "h:1", "f0", "v0", "f1", "v1"],
                None,
            ),
            mutate_rec(
                "n1",
                1,
                4,
                560_000,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                0,
                &["HPEXPIREAT", "h:1", &field_exp_ms, "FIELDS", "1", "f0"],
                None,
            ),
            // 2. COPY s:src s:dst — only `s:dst` is invalidated (read-only `s:src` is NOT!).
            mutate_rec(
                "n1",
                1,
                5,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(4),
                0,
                &["COPY", "s:src", "s:dst", "REPLACE"],
                None,
            ),
            // 3. NOLOOP self-write on `obs-tr-1`'s own conn `tr-c1` to `s:self` (no invalidation!).
            mutate_rec(
                "n1",
                1,
                6,
                1_800_000,
                MutateCause::Client,
                Some("tr-c1"),
                Some(1),
                0,
                &["SET", "s:self", "self_val"],
                None,
            ),
            // 4. Multi-key DEL where `s:absent` did not exist — only `s:dst` invalidated.
            mutate_rec(
                "n1",
                1,
                7,
                2_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(5),
                0,
                &["DEL", "s:dst", "s:absent"],
                None,
            ),
            // 5. Hash-field expiration (`cause=internal HDEL`) invalidates `h:1`.
            mutate_rec(
                "n1",
                1,
                8,
                2_600_000,
                MutateCause::Internal,
                None,
                None,
                0,
                &["HDEL", "h:1", "f0"],
                None,
            ),
            // 6. FLUSHDB sends `flush: true` and disarms all Standard keys.
            mutate_rec(
                "n1",
                1,
                9,
                3_000_000,
                MutateCause::Client,
                Some("c1"),
                Some(6),
                0,
                &["FLUSHDB"],
                None,
            ),
            // 7. Write to `s:src` while disarmed after FLUSHDB -> requires NO invalidation.
            mutate_rec(
                "n1",
                1,
                10,
                3_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(7),
                0,
                &["SET", "s:src", "after_flush"],
                None,
            ),
            // 8. Write within 250ms of abrupt ObserverDisconnect at 4_500_000 -> truncated cleanly.
            mutate_rec(
                "n1",
                1,
                11,
                4_400_000,
                MutateCause::Client,
                Some("c1"),
                Some(8),
                0,
                &["SET", "s:src", "near_disconnect"],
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
                490_000,
                510_000,
                &["SET", "s:src", "hello"],
                status_ok(),
            ),
            ok_op(
                2,
                "n1",
                "c1",
                2,
                0,
                540_000,
                555_000,
                &["HSET", "h:1", "f0", "v0", "f1", "v1"],
                resp_int(2),
            ),
            ok_op(
                3,
                "n1",
                "c1",
                3,
                0,
                556_000,
                565_000,
                &["HPEXPIREAT", "h:1", &field_exp_ms, "FIELDS", "1", "f0"],
                RespValue::Array {
                    elements: vec![resp_int(1)],
                },
            ),
            ok_op(
                4,
                "n1",
                "c1",
                4,
                0,
                1_490_000,
                1_510_000,
                &["COPY", "s:src", "s:dst", "REPLACE"],
                resp_int(1),
            ),
            ok_op(
                5,
                "n1",
                "tr-c1",
                1,
                0,
                1_790_000,
                1_810_000,
                &["SET", "s:self", "self_val"],
                status_ok(),
            ),
            ok_op(
                6,
                "n1",
                "c1",
                5,
                0,
                1_990_000,
                2_010_000,
                &["DEL", "s:dst", "s:absent"],
                resp_int(1),
            ),
            ok_op(
                7,
                "n1",
                "c1",
                6,
                0,
                2_990_000,
                3_010_000,
                &["FLUSHDB"],
                status_ok(),
            ),
            ok_op(
                8,
                "n1",
                "c1",
                7,
                0,
                3_490_000,
                3_510_000,
                &["SET", "s:src", "after_flush"],
                status_ok(),
            ),
            ok_op(
                9,
                "n1",
                "c1",
                8,
                0,
                4_390_000,
                4_410_000,
                &["SET", "s:src", "near_disconnect"],
                status_ok(),
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("side_effects.jsonl"),
        &[
            se_rec(
                1,
                1_000_000,
                "obs-tr-1",
                "n1",
                "tr-c1",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![
                        bs("s:src"),
                        bs("s:dst"),
                        bs("s:self"),
                        bs("s:absent"),
                        bs("h:1"),
                    ],
                    prefixes: vec![],
                    noloop: true,
                    optin: true,
                },
            ),
            // Invalidation for `s:dst` from COPY.
            se_rec(
                2,
                1_505_000,
                "obs-tr-1",
                "n1",
                "tr-c1",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Standard,
                    flush: false,
                    keys: Some(vec![bs("s:dst")]),
                },
            ),
            // Re-arm `s:dst` before DEL.
            se_rec(
                3,
                1_900_000,
                "obs-tr-1",
                "n1",
                "tr-c1",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![bs("s:dst")],
                    prefixes: vec![],
                    noloop: true,
                    optin: true,
                },
            ),
            // Invalidation for `s:dst` from DEL (no invalidation for `s:absent`!).
            se_rec(
                4,
                2_005_000,
                "obs-tr-1",
                "n1",
                "tr-c1",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Standard,
                    flush: false,
                    keys: Some(vec![bs("s:dst")]),
                },
            ),
            // Invalidation for `h:1` from hash-field expiry `HDEL`.
            se_rec(
                5,
                2_605_000,
                "obs-tr-1",
                "n1",
                "tr-c1",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Standard,
                    flush: false,
                    keys: Some(vec![bs("h:1")]),
                },
            ),
            // Flush invalidation for FLUSHDB.
            se_rec(
                6,
                3_005_000,
                "obs-tr-1",
                "n1",
                "tr-c1",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Standard,
                    flush: true,
                    keys: None,
                },
            ),
            // Re-arm `s:src` at 4_000_000, then abruptly disconnect at 4_500_000.
            se_rec(
                7,
                4_000_000,
                "obs-tr-1",
                "n1",
                "tr-c1",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![bs("s:src")],
                    prefixes: vec![],
                    noloop: true,
                    optin: true,
                },
            ),
            se_rec(
                8,
                4_500_000,
                "obs-tr-1",
                "n1",
                "tr-c1",
                SideEffectKind::ObserverDisconnect {
                    reason: "eof".to_owned(),
                },
            ),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.violations.is_empty(),
        "valid Standard/OPTIN/NOLOOP/HDEL/FLUSHDB/disconnect run must pass: {:?}",
        report.violations
    );
}

#[test]
fn tracking_completeness_bcast_prefix_coalescing_and_noloop_positive() {
    let dir = TempDir::new().unwrap();
    build_skeleton(
        dir.path(),
        TopologyMode::Standalone,
        &[("n1", InitialRole::Primary, None)],
    );

    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            // Unrelated prefix `z:0` -> ignored by BCAST PREFIX s: h:.
            mutate_rec(
                "n1",
                1,
                2,
                1_100_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["SET", "z:0", "ignored"],
                None,
            ),
            // Two mutations to `s:1` in the same tick -> coalesced into one BCAST push!
            mutate_rec(
                "n1",
                1,
                3,
                1_200_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                0,
                &["SET", "s:1", "v1"],
                None,
            ),
            mutate_rec(
                "n1",
                1,
                4,
                1_200_500,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                0,
                &["SET", "s:1", "v2"],
                None,
            ),
            // Matching `h:2` mutation.
            mutate_rec(
                "n1",
                1,
                5,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(4),
                0,
                &["HSET", "h:2", "f", "1"],
                None,
            ),
            // NOLOOP self-write on `bc-c1` -> suppressed.
            mutate_rec(
                "n1",
                1,
                6,
                1_700_000,
                MutateCause::Client,
                Some("bc-c1"),
                Some(1),
                0,
                &["SET", "s:self", "1"],
                None,
            ),
            // FLUSHDB -> sends `flush: true` even with NOLOOP.
            mutate_rec(
                "n1",
                1,
                7,
                2_000_000,
                MutateCause::Client,
                Some("bc-c1"),
                Some(2),
                0,
                &["FLUSHDB"],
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
                1_090_000,
                1_110_000,
                &["SET", "z:0", "ignored"],
                status_ok(),
            ),
            ok_op(
                2,
                "n1",
                "c1",
                2,
                0,
                1_190_000,
                1_210_000,
                &["SET", "s:1", "v1"],
                status_ok(),
            ),
            ok_op(
                3,
                "n1",
                "c1",
                3,
                0,
                1_195_000,
                1_215_000,
                &["SET", "s:1", "v2"],
                status_ok(),
            ),
            ok_op(
                4,
                "n1",
                "c1",
                4,
                0,
                1_490_000,
                1_510_000,
                &["HSET", "h:2", "f", "1"],
                resp_int(1),
            ),
            ok_op(
                5,
                "n1",
                "bc-c1",
                1,
                0,
                1_690_000,
                1_710_000,
                &["SET", "s:self", "1"],
                status_ok(),
            ),
            ok_op(
                6,
                "n1",
                "bc-c1",
                2,
                0,
                1_990_000,
                2_010_000,
                &["FLUSHDB"],
                status_ok(),
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("side_effects.jsonl"),
        &[
            se_rec(
                1,
                1_000_000,
                "obs-bcast",
                "n1",
                "bc-c1",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Bcast,
                    db: 0,
                    keys: vec![],
                    prefixes: vec![bs("s:"), bs("h:")],
                    noloop: true,
                    optin: false,
                },
            ),
            se_rec(
                2,
                1_205_000,
                "obs-bcast",
                "n1",
                "bc-c1",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Bcast,
                    flush: false,
                    keys: Some(vec![bs("s:1")]),
                },
            ),
            se_rec(
                3,
                1_505_000,
                "obs-bcast",
                "n1",
                "bc-c1",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Bcast,
                    flush: false,
                    keys: Some(vec![bs("h:2")]),
                },
            ),
            se_rec(
                4,
                2_005_000,
                "obs-bcast",
                "n1",
                "bc-c1",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Bcast,
                    flush: true,
                    keys: None,
                },
            ),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.violations.is_empty(),
        "valid BCAST PREFIX + coalescing + NOLOOP run must pass: {:?}",
        report.violations
    );
}

#[test]
fn tracking_completeness_negative_controls_catch_dropped_standard_bcast_rearm_hash_expiry_and_swapdb(
) {
    // Helper to assert a single `TrackingCompleteness` violation with the expected `kind`.
    let assert_fails_with = |dir: &Path, expected_kind: &str, label: &str| {
        let report = check_run_dir(dir, &stock_cfg(), &PluginRegistry::new()).unwrap();
        let v = report
            .violations
            .iter()
            .find(|v| v.invariant == "TrackingCompleteness")
            .unwrap_or_else(|| {
                panic!(
                    "{label}: expected TrackingCompleteness violation, got {:?}",
                    report.violations
                )
            });
        assert_eq!(
            v.evidence.get("kind").and_then(|k| k.as_str()),
            Some(expected_kind),
            "{label}: unexpected evidence {:?}",
            v.evidence
        );
    };

    // (a) Dropped Standard invalidation.
    {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "k:1", "v1"],
                    None,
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
                1_490_000,
                1_510_000,
                &["SET", "k:1", "v1"],
                status_ok(),
            )],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[se_rec(
                1,
                1_000_000,
                "obs-tr",
                "n1",
                "tr-c1",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![bs("k:1")],
                    prefixes: vec![],
                    noloop: false,
                    optin: false,
                },
            )],
        );
        assert_fails_with(
            dir.path(),
            "missing_standard_invalidation",
            "dropped Standard",
        );
    }

    // (b) Dropped Standard invalidation before a later re-arm + later delivered invalidation.
    {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "k:1", "v1"],
                    None,
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    2_500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["SET", "k:1", "v2"],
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
                    1_490_000,
                    1_510_000,
                    &["SET", "k:1", "v1"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    2_490_000,
                    2_510_000,
                    &["SET", "k:1", "v2"],
                    status_ok(),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                se_rec(
                    1,
                    1_000_000,
                    "obs-tr",
                    "n1",
                    "tr-c1",
                    SideEffectKind::TrackingArm {
                        mode: TrackingInvalidationMode::Standard,
                        db: 0,
                        keys: vec![bs("k:1")],
                        prefixes: vec![],
                        noloop: false,
                        optin: false,
                    },
                ),
                // Re-arm 500ms after first SET without any invalidation delivered!
                se_rec(
                    2,
                    2_000_000,
                    "obs-tr",
                    "n1",
                    "tr-c1",
                    SideEffectKind::TrackingArm {
                        mode: TrackingInvalidationMode::Standard,
                        db: 0,
                        keys: vec![bs("k:1")],
                        prefixes: vec![],
                        noloop: false,
                        optin: false,
                    },
                ),
                // Second SET is invalidated at 2_505_000 (cannot excuse dropped first SET!).
                se_rec(
                    3,
                    2_505_000,
                    "obs-tr",
                    "n1",
                    "tr-c1",
                    SideEffectKind::TrackingInvalidation {
                        mode: TrackingInvalidationMode::Standard,
                        flush: false,
                        keys: Some(vec![bs("k:1")]),
                    },
                ),
            ],
        );
        assert_fails_with(
            dir.path(),
            "missing_standard_invalidation_before_rearm",
            "dropped Standard before rearm",
        );
    }

    // (c) Dropped BCAST invalidation on prefix-matching key (even when an earlier mutation succeeded).
    {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "s:1", "v1"],
                    None,
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    2_500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["SET", "s:1", "v2"],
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
                    1_490_000,
                    1_510_000,
                    &["SET", "s:1", "v1"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    2_490_000,
                    2_510_000,
                    &["SET", "s:1", "v2"],
                    status_ok(),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                se_rec(
                    1,
                    1_000_000,
                    "obs-bc",
                    "n1",
                    "bc-c1",
                    SideEffectKind::TrackingArm {
                        mode: TrackingInvalidationMode::Bcast,
                        db: 0,
                        keys: vec![],
                        prefixes: vec![bs("s:")],
                        noloop: false,
                        optin: false,
                    },
                ),
                se_rec(
                    2,
                    1_505_000,
                    "obs-bc",
                    "n1",
                    "bc-c1",
                    SideEffectKind::TrackingInvalidation {
                        mode: TrackingInvalidationMode::Bcast,
                        flush: false,
                        keys: Some(vec![bs("s:1")]),
                    },
                ),
                // Missing invalidation for second SET at 2_500_000!
            ],
        );
        assert_fails_with(dir.path(), "missing_bcast_invalidation", "dropped BCAST");
    }

    // (d) Dropped hash-field expiration (`cause=internal HDEL`) invalidation.
    {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        let exp_ms = (SHADOW_EPOCH_MS + 1_900).to_string();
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
                    &["HSET", "h:exp", "f0", "v0", "f1", "v1"],
                    None,
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    550_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["HPEXPIREAT", "h:exp", &exp_ms, "FIELDS", "1", "f0"],
                    None,
                ),
                mutate_rec(
                    "n1",
                    1,
                    4,
                    2_000_000,
                    MutateCause::Internal,
                    None,
                    None,
                    0,
                    &["HDEL", "h:exp", "f0"],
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
                    490_000,
                    510_000,
                    &["HSET", "h:exp", "f0", "v0", "f1", "v1"],
                    resp_int(2),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    540_000,
                    560_000,
                    &["HPEXPIREAT", "h:exp", &exp_ms, "FIELDS", "1", "f0"],
                    RespValue::Array {
                        elements: vec![resp_int(1)],
                    },
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[se_rec(
                1,
                1_000_000,
                "obs-tr",
                "n1",
                "tr-c1",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![bs("h:exp")],
                    prefixes: vec![],
                    noloop: false,
                    optin: false,
                },
            )],
        );
        assert_fails_with(
            dir.path(),
            "missing_standard_invalidation",
            "dropped hash-field expiry",
        );
    }

    // (e) Dropped SWAPDB invalidation (exact Stock Valkey 9.2 Bug #17 pattern, even if a later
    //     FLUSHDB emits its own `flush: true`!).
    {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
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
                    &["SET", "k:0", "db0_val"],
                    None,
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    550_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    1,
                    &["SET", "k:0", "db1_val"],
                    None,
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
                    &["SWAPDB", "0", "1"],
                    None,
                ),
                mutate_rec(
                    "n1",
                    1,
                    5,
                    2_500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(4),
                    0,
                    &["FLUSHDB"],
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
                    490_000,
                    510_000,
                    &["SET", "k:0", "db0_val"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    1,
                    540_000,
                    560_000,
                    &["SET", "k:0", "db1_val"],
                    status_ok(),
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    0,
                    1_490_000,
                    1_510_000,
                    &["SWAPDB", "0", "1"],
                    status_ok(),
                ),
                ok_op(
                    4,
                    "n1",
                    "c1",
                    4,
                    0,
                    2_490_000,
                    2_510_000,
                    &["FLUSHDB"],
                    status_ok(),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                se_rec(
                    1,
                    1_000_000,
                    "obs-tr",
                    "n1",
                    "tr-c1",
                    SideEffectKind::TrackingArm {
                        mode: TrackingInvalidationMode::Standard,
                        db: 0,
                        keys: vec![bs("k:0")],
                        prefixes: vec![],
                        noloop: false,
                        optin: false,
                    },
                ),
                // Only 1 `flush: true` delivered (for FLUSHDB), NOT 2 -> SWAPDB missed!
                se_rec(
                    2,
                    2_505_000,
                    "obs-tr",
                    "n1",
                    "tr-c1",
                    SideEffectKind::TrackingInvalidation {
                        mode: TrackingInvalidationMode::Standard,
                        flush: true,
                        keys: None,
                    },
                ),
            ],
        );
        assert_fails_with(
            dir.path(),
            "missing_swapdb_invalidation",
            "missing SWAPDB invalidation",
        );
    }
}

#[test]
fn pubsub_completeness_subscribe_psubscribe_ssubscribe_replicated_and_disconnect_positive() {
    let dir = TempDir::new().unwrap();
    build_skeleton(
        dir.path(),
        TopologyMode::Replication,
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Replica, Some("n1")),
        ],
    );

    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["PUBLISH", "ch:0", "ps:w0:1"],
                Some((REPLID_1, 40)),
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_600_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                0,
                &["PUBLISH", "ch:0", "ps:w0:2"],
                Some((REPLID_1, 80)),
            ),
            mutate_rec(
                "n1",
                1,
                4,
                1_700_000,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                0,
                &["SPUBLISH", "sch:0", "sps:w0:1"],
                Some((REPLID_1, 120)),
            ),
            // MULTI-wrapped PUBLISH.
            mutate_rec(
                "n1",
                1,
                5,
                1_800_000,
                MutateCause::Client,
                Some("c1"),
                Some(4),
                0,
                &["PUBLISH", "ch:1", "ps:w0:3"],
                Some((REPLID_1, 160)),
            ),
            // Publish near abrupt disconnect at 3_000_000 -> truncated cleanly by drain margin.
            mutate_rec(
                "n1",
                1,
                6,
                2_900_000,
                MutateCause::Client,
                Some("c1"),
                Some(5),
                0,
                &["PUBLISH", "ch:0", "ps:w0:4"],
                Some((REPLID_1, 200)),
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
                1_520_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["PUBLISH", "ch:0", "ps:w0:1"],
                Some((REPLID_1, 40)),
            ),
            mutate_rec(
                "n2",
                1,
                4,
                1_620_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["PUBLISH", "ch:0", "ps:w0:2"],
                Some((REPLID_1, 80)),
            ),
            mutate_rec(
                "n2",
                1,
                5,
                1_720_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["SPUBLISH", "sch:0", "sps:w0:1"],
                Some((REPLID_1, 120)),
            ),
            mutate_rec(
                "n2",
                1,
                6,
                1_820_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["PUBLISH", "ch:1", "ps:w0:3"],
                Some((REPLID_1, 160)),
            ),
            mutate_rec(
                "n2",
                1,
                7,
                2_920_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["PUBLISH", "ch:0", "ps:w0:4"],
                Some((REPLID_1, 200)),
            ),
        ],
    );

    let multi_pub = ClientHistoryRecord {
        op_id: 4,
        attempt: 1,
        worker_id: 0,
        pipe_id: None,
        target_node: "n1".to_owned(),
        conn_id: "c1".to_owned(),
        wire_seq: Some(4),
        db: 0,
        cmd: bs("MULTI"),
        args: vec![],
        sub_ops: Some(vec![SubOpRecord {
            wire_seq: 4,
            cmd: bs("PUBLISH"),
            args: vec![bs("ch:1"), bs("ps:w0:3")],
            queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
        }]),
        invoke_us: 1_790_000,
        complete_us: Some(1_810_000),
        disconnect_us: None,
        outcome: ClientOutcome::Ok,
        reply: Some(RespValue::Array {
            elements: vec![resp_int(1)],
        }),
        error: None,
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
                1_490_000,
                1_510_000,
                &["PUBLISH", "ch:0", "ps:w0:1"],
                resp_int(2),
            ),
            ok_op(
                2,
                "n1",
                "c1",
                2,
                0,
                1_590_000,
                1_610_000,
                &["PUBLISH", "ch:0", "ps:w0:2"],
                resp_int(2),
            ),
            ok_op(
                3,
                "n1",
                "c1",
                3,
                0,
                1_690_000,
                1_710_000,
                &["SPUBLISH", "sch:0", "sps:w0:1"],
                resp_int(1),
            ),
            multi_pub,
            ok_op(
                5,
                "n1",
                "c1",
                5,
                0,
                2_890_000,
                2_910_000,
                &["PUBLISH", "ch:0", "ps:w0:4"],
                resp_int(2),
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("side_effects.jsonl"),
        &[
            // Primary observer subscribed to ch:0 (Message), ch:* (Pmessage), sch:0 (Smessage).
            se_rec(
                1,
                1_000_000,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Message,
                    target: bs("ch:0"),
                },
            ),
            se_rec(
                2,
                1_001_000,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Pmessage,
                    target: bs("ch:*"),
                },
            ),
            se_rec(
                3,
                1_002_000,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Smessage,
                    target: bs("sch:0"),
                },
            ),
            se_rec(
                4,
                1_505_000,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:1"),
                },
            ),
            se_rec(
                5,
                1_505_500,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Pmessage,
                    pattern: Some(bs("ch:*")),
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:1"),
                },
            ),
            se_rec(
                6,
                1_605_000,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:2"),
                },
            ),
            se_rec(
                7,
                1_605_500,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Pmessage,
                    pattern: Some(bs("ch:*")),
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:2"),
                },
            ),
            se_rec(
                8,
                1_705_000,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Smessage,
                    pattern: None,
                    channel: bs("sch:0"),
                    payload: bs("sps:w0:1"),
                },
            ),
            se_rec(
                9,
                1_805_000,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Pmessage,
                    pattern: Some(bs("ch:*")),
                    channel: bs("ch:1"),
                    payload: bs("ps:w0:3"),
                },
            ),
            se_rec(
                10,
                3_000_000,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::ObserverDisconnect {
                    reason: "eof".to_owned(),
                },
            ),
            // Replica observer receives replicated PUBLISH & SPUBLISH in FIFO order!
            se_rec(
                11,
                1_000_000,
                "obs-ps-n2",
                "n2",
                "ps-c2",
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Message,
                    target: bs("ch:0"),
                },
            ),
            se_rec(
                12,
                1_001_000,
                "obs-ps-n2",
                "n2",
                "ps-c2",
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Smessage,
                    target: bs("sch:0"),
                },
            ),
            se_rec(
                13,
                1_525_000,
                "obs-ps-n2",
                "n2",
                "ps-c2",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:1"),
                },
            ),
            se_rec(
                14,
                1_625_000,
                "obs-ps-n2",
                "n2",
                "ps-c2",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:2"),
                },
            ),
            se_rec(
                15,
                1_725_000,
                "obs-ps-n2",
                "n2",
                "ps-c2",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Smessage,
                    pattern: None,
                    channel: bs("sch:0"),
                    payload: bs("sps:w0:1"),
                },
            ),
            se_rec(
                16,
                2_925_000,
                "obs-ps-n2",
                "n2",
                "ps-c2",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:4"),
                },
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("node_samples.jsonl"),
        &[
            info_sample(1, "n1", 8_500_000, "master", None, REPLID_1, 200),
            info_sample(
                2,
                "n2",
                8_500_000,
                "slave",
                Some(("11.0.0.1", 6379, "up")),
                REPLID_1,
                200,
            ),
        ],
    );

    let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
    assert!(
        report.violations.is_empty(),
        "valid SUBSCRIBE/PSUBSCRIBE/SSUBSCRIBE + replicated PubSub run must pass: {:?}",
        report.violations
    );
}

#[test]
fn pubsub_completeness_negative_controls_catch_drop_duplicate_phantom_zero_receivers_and_reordering(
) {
    let run_case = |client_ops: Vec<ClientHistoryRecord>,
                    trace_recs: Vec<NodeTraceRecord>,
                    side_effects: Vec<SideEffectRecord>,
                    expected_kind: &str,
                    label: &str| {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        write_jsonl(&dir.path().join("traces/n1/node_trace.jsonl"), &trace_recs);
        write_jsonl(&dir.path().join("client_history.jsonl"), &client_ops);
        write_jsonl(&dir.path().join("side_effects.jsonl"), &side_effects);
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        let v = report
            .violations
            .iter()
            .find(|v| v.invariant == "PubSubCompleteness")
            .unwrap_or_else(|| {
                panic!(
                    "{label}: expected PubSubCompleteness violation, got {:?}",
                    report.violations
                )
            });
        assert_eq!(
            v.evidence.get("kind").and_then(|k| k.as_str()),
            Some(expected_kind),
            "{label}: unexpected evidence {:?}",
            v.evidence
        );
    };

    // (a) Dropped SPUBLISH delivery.
    run_case(
        vec![ok_op(
            1,
            "n1",
            "c1",
            1,
            0,
            1_490_000,
            1_510_000,
            &["SPUBLISH", "sch:0", "sps:w0:1"],
            resp_int(1),
        )],
        vec![
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["SPUBLISH", "sch:0", "sps:w0:1"],
                None,
            ),
        ],
        vec![se_rec(
            1,
            1_000_000,
            "obs-ps",
            "n1",
            "ps-c1",
            SideEffectKind::PubSubSubscribeAck {
                sub_kind: PubSubSubKind::Smessage,
                target: bs("sch:0"),
            },
        )],
        "missing_pubsub_delivery",
        "dropped SPUBLISH",
    );

    // (b) Duplicate delivery of a unique payload.
    run_case(
        vec![ok_op(
            1,
            "n1",
            "c1",
            1,
            0,
            1_490_000,
            1_510_000,
            &["PUBLISH", "ch:0", "ps:w0:1"],
            resp_int(1),
        )],
        vec![
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["PUBLISH", "ch:0", "ps:w0:1"],
                None,
            ),
        ],
        vec![
            se_rec(
                1,
                1_000_000,
                "obs-ps",
                "n1",
                "ps-c1",
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Message,
                    target: bs("ch:0"),
                },
            ),
            se_rec(
                2,
                1_505_000,
                "obs-ps",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:1"),
                },
            ),
            se_rec(
                3,
                1_506_000,
                "obs-ps",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:1"),
                },
            ),
        ],
        "duplicate_pubsub_delivery",
        "duplicate delivery",
    );

    // (c) Phantom delivery of a never-published payload.
    run_case(
        vec![],
        vec![boot_rec(
            "n1",
            1,
            1,
            100_000,
            NodeRole::Primary,
            REPLID_1,
            0,
        )],
        vec![
            se_rec(
                1,
                1_000_000,
                "obs-ps",
                "n1",
                "ps-c1",
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Message,
                    target: bs("ch:0"),
                },
            ),
            se_rec(
                2,
                1_505_000,
                "obs-ps",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:ghost:99"),
                },
            ),
        ],
        "phantom_pubsub_delivery",
        "phantom delivery",
    );

    // (d) PUBLISH returning 0 receivers while subscription was provably active.
    run_case(
        vec![ok_op(
            1,
            "n1",
            "c1",
            1,
            0,
            1_490_000,
            1_510_000,
            &["PUBLISH", "ch:0", "ps:w0:1"],
            resp_int(0),
        )],
        vec![
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["PUBLISH", "ch:0", "ps:w0:1"],
                None,
            ),
        ],
        vec![
            se_rec(
                1,
                1_000_000,
                "obs-ps",
                "n1",
                "ps-c1",
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Message,
                    target: bs("ch:0"),
                },
            ),
            se_rec(
                2,
                1_505_000,
                "obs-ps",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:1"),
                },
            ),
        ],
        "pubsub_zero_receivers_reply",
        "zero receivers reply",
    );

    // (e) Out-of-order FIFO delivery (`ps:w0:2` delivered before `ps:w0:1`).
    run_case(
        vec![
            ok_op(
                1,
                "n1",
                "c1",
                1,
                0,
                1_490_000,
                1_510_000,
                &["PUBLISH", "ch:0", "ps:w0:1"],
                resp_int(1),
            ),
            ok_op(
                2,
                "n1",
                "c1",
                2,
                0,
                1_590_000,
                1_610_000,
                &["PUBLISH", "ch:0", "ps:w0:2"],
                resp_int(1),
            ),
        ],
        vec![
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["PUBLISH", "ch:0", "ps:w0:1"],
                None,
            ),
            mutate_rec(
                "n1",
                1,
                3,
                1_600_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                0,
                &["PUBLISH", "ch:0", "ps:w0:2"],
                None,
            ),
        ],
        vec![
            se_rec(
                1,
                1_000_000,
                "obs-ps",
                "n1",
                "ps-c1",
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Message,
                    target: bs("ch:0"),
                },
            ),
            // Reordered: ps:w0:2 delivered at seq=2 BEFORE ps:w0:1 at seq=3!
            se_rec(
                2,
                1_605_000,
                "obs-ps",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:2"),
                },
            ),
            se_rec(
                3,
                1_606_000,
                "obs-ps",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:1"),
                },
            ),
        ],
        "pubsub_fifo_order_violation",
        "out-of-order FIFO delivery",
    );
}

#[test]
fn pubsub_waitaof_and_monitor_survival_after_publish_positive() {
    // Regression test for `PUBLISH`/`SPUBLISH` (`PROPAGATE_REPL`-only, `aof: null`) interacting
    // with `WAITAOF` (`WaitDurability` + `ReplicationReadMonotonicity` + `ReplicaLineage`) and
    // `MONITOR` (`NoLostVisibility`): a connection doing `SET` (AOF-backed) -> `PUBLISH` (no AOF)
    // -> `WAITAOF 1 1 5000` must check durability against the prior AOF write and never falsely
    // flag `PUBLISH` as missing from AOF or snapshot survival.
    let dir = TempDir::new().unwrap();
    build_skeleton(
        dir.path(),
        TopologyMode::Replication,
        &[
            ("n1", InitialRole::Primary, None),
            ("n2", InitialRole::Replica, Some("n1")),
        ],
    );
    // Enable AOF + simdisk on both nodes in `fault_schedule.json` so `WaitDurability` exercises
    // full simdisk fsync durability replay.
    {
        let sched_path = dir.path().join("fault_schedule.json");
        let mut sched: FaultSchedule =
            serde_json::from_slice(&fs::read(&sched_path).unwrap()).unwrap();
        for n in &mut sched.topology.nodes {
            n.simdisk_enabled = true;
            n.valkey_config
                .insert("appendonly".to_owned(), vec!["yes".to_owned()]);
            n.valkey_config
                .insert("appendfsync".to_owned(), vec!["always".to_owned()]);
        }
        fs::write(&sched_path, serde_json::to_vec_pretty(&sched).unwrap()).unwrap();
    }

    let aof_file = "appendonly.aof.1.incr.aof";
    let boot_aof = |node_id: &str, role: NodeRole, replid: &str| NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id: 1,
        seq: 1,
        t_us: 100_000,
        wall_ms: wall_ms(100_000),
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            schema_version: Some(SCHEMA_VERSION_V1),
            mode: BootMode::Empty,
            run_id: format!("run-{node_id}-1"),
            role,
            aof_state: TraceAofState::On,
            replid: replid.to_owned(),
            repl_offset: 0,
            replid2: ZERO_REPLID.to_owned(),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![aof_file.to_owned()],
        }),
    };
    let set_with_aof = |node_id: &str,
                        seq: u64,
                        t_us: u64,
                        cause: MutateCause,
                        conn_id: Option<&str>,
                        wire_seq: Option<u64>| NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id: 1,
        seq,
        t_us,
        wall_ms: wall_ms(t_us),
        payload: NodeTracePayload::Mutate(MutateRecord {
            conn_id: conn_id.map(str::to_owned),
            wire_seq,
            tx_index: 0,
            cause,
            db: 0,
            slot: -1,
            argv: vec![bs("SET"), bs("k:aof"), bs("v1")],
            aof: Some(AofAnchor {
                file: aof_file.to_owned(),
                end_off: 40,
            }),
            repl: Some(ReplAnchor {
                replid: REPLID_1.to_owned(),
                end_off: 40,
            }),
            migration_job: None,
        }),
    };

    write_jsonl(
        &dir.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_aof("n1", NodeRole::Primary, REPLID_1),
            set_with_aof("n1", 2, 1_200_000, MutateCause::Client, Some("c1"), Some(1)),
            mutate_rec(
                "n1",
                1,
                3,
                1_500_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                0,
                &["PUBLISH", "ch:0", "ps:w0:1"],
                Some((REPLID_1, 80)),
            ),
        ],
    );
    write_jsonl(
        &dir.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_aof("n2", NodeRole::Replica, ZERO_REPLID),
            repl_sync_rec("n2", 1, 2, 200_000, REPLID_1, 0, true),
            set_with_aof("n2", 3, 1_210_000, MutateCause::Repl, None, None),
            mutate_rec(
                "n2",
                1,
                4,
                1_510_000,
                MutateCause::Repl,
                None,
                None,
                0,
                &["PUBLISH", "ch:0", "ps:w0:1"],
                Some((REPLID_1, 80)),
            ),
        ],
    );

    let mut disk_seq = 0u64;
    let mut next_seq = || {
        disk_seq += 1;
        disk_seq
    };
    let mut disk_events = Vec::new();
    for (nid, write_t, fsync_t) in [
        ("n1", 1_201_000u64, 1_205_000u64),
        ("n2", 1_211_000, 1_220_000),
    ] {
        let aof_path = format!("appendonlydir/{aof_file}");
        let manifest_path = "appendonlydir/appendonly.aof.manifest".to_owned();
        disk_events.push(SimDiskEventRecord {
            seq: next_seq(),
            node_id: nid.to_owned(),
            t_us: 110_000,
            submit_us: 109_000,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Mkdir,
            inode: Some(2),
            dir_inode: Some(1),
            path: Some("appendonlydir".to_owned()),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: None,
            durable_size: None,
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        });
        disk_events.push(SimDiskEventRecord {
            seq: next_seq(),
            node_id: nid.to_owned(),
            t_us: 111_000,
            submit_us: 110_500,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::FsyncDir,
            inode: Some(1),
            dir_inode: None,
            path: Some(String::new()),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: None,
            durable_size: None,
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        });
        disk_events.push(SimDiskEventRecord {
            seq: next_seq(),
            node_id: nid.to_owned(),
            t_us: 112_000,
            submit_us: 111_500,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Open,
            inode: Some(10),
            dir_inode: Some(2),
            path: Some(aof_path.clone()),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: Some(0),
            durable_size: Some(0),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        });
        disk_events.push(SimDiskEventRecord {
            seq: next_seq(),
            node_id: nid.to_owned(),
            t_us: 112_500,
            submit_us: 112_100,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Open,
            inode: Some(11),
            dir_inode: Some(2),
            path: Some(manifest_path.clone()),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: Some(0),
            durable_size: Some(0),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        });
        disk_events.push(SimDiskEventRecord {
            seq: next_seq(),
            node_id: nid.to_owned(),
            t_us: 112_700,
            submit_us: 112_600,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Write,
            inode: Some(11),
            dir_inode: None,
            path: Some(manifest_path.clone()),
            old_path: None,
            write_off: Some(0),
            write_len: Some(48),
            staged_size: Some(48),
            durable_size: Some(0),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        });
        disk_events.push(SimDiskEventRecord {
            seq: next_seq(),
            node_id: nid.to_owned(),
            t_us: 112_900,
            submit_us: 112_800,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Fsync,
            inode: Some(11),
            dir_inode: None,
            path: Some(manifest_path.clone()),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: Some(48),
            durable_size: Some(48),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        });
        disk_events.push(SimDiskEventRecord {
            seq: next_seq(),
            node_id: nid.to_owned(),
            t_us: 113_000,
            submit_us: 112_950,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::FsyncDir,
            inode: Some(2),
            dir_inode: None,
            path: Some("appendonlydir".to_owned()),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: None,
            durable_size: None,
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        });
        disk_events.push(SimDiskEventRecord {
            seq: next_seq(),
            node_id: nid.to_owned(),
            t_us: write_t,
            submit_us: write_t - 500,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Write,
            inode: Some(10),
            dir_inode: None,
            path: Some(aof_path.clone()),
            old_path: None,
            write_off: Some(0),
            write_len: Some(40),
            staged_size: Some(40),
            durable_size: Some(0),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        });
        disk_events.push(SimDiskEventRecord {
            seq: next_seq(),
            node_id: nid.to_owned(),
            t_us: fsync_t,
            submit_us: fsync_t - 1_000,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Fsync,
            inode: Some(10),
            dir_inode: None,
            path: Some(aof_path.clone()),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: Some(40),
            durable_size: Some(40),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        });
        disk_events.push(SimDiskEventRecord {
            seq: next_seq(),
            node_id: nid.to_owned(),
            t_us: 8_900_000,
            submit_us: 8_900_000,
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
            durable_files: Some(vec![
                DurableFileEntry {
                    path: aof_path,
                    inode: 10,
                    size: 40,
                    sha256: "00".repeat(32),
                },
                DurableFileEntry {
                    path: manifest_path,
                    inode: 11,
                    size: 48,
                    sha256: "00".repeat(32),
                },
            ]),
        });
    }
    write_jsonl(&dir.path().join("simdisk_history.jsonl"), &disk_events);

    write_jsonl(
        &dir.path().join("client_history.jsonl"),
        &[
            ok_op(
                1,
                "n1",
                "c1",
                1,
                0,
                1_195_000,
                1_206_000,
                &["SET", "k:aof", "v1"],
                status_ok(),
            ),
            ok_op(
                2,
                "n1",
                "c1",
                2,
                0,
                1_495_000,
                1_505_000,
                &["PUBLISH", "ch:0", "ps:w0:1"],
                resp_int(1),
            ),
            ok_op(
                3,
                "n1",
                "c1",
                3,
                0,
                1_520_000,
                1_530_000,
                &["WAITAOF", "1", "1", "5000"],
                RespValue::Array {
                    elements: vec![resp_int(1), resp_int(1)],
                },
            ),
        ],
    );

    write_jsonl(
        &dir.path().join("side_effects.jsonl"),
        &[
            se_rec(
                1,
                1_000_000,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Message,
                    target: bs("ch:0"),
                },
            ),
            se_rec(
                2,
                1_202_000,
                "obs-mon-n1",
                "n1",
                "mon-c1",
                SideEffectKind::Monitor {
                    server_ts_raw: "946684801.200000".to_owned(),
                    db: 0,
                    client_addr: "11.0.0.10:40000".to_owned(),
                    argv: vec![bs("SET"), bs("k:aof"), bs("v1")],
                },
            ),
            se_rec(
                3,
                1_502_000,
                "obs-mon-n1",
                "n1",
                "mon-c1",
                SideEffectKind::Monitor {
                    server_ts_raw: "946684801.500000".to_owned(),
                    db: 0,
                    client_addr: "11.0.0.10:40000".to_owned(),
                    argv: vec![bs("PUBLISH"), bs("ch:0"), bs("ps:w0:1")],
                },
            ),
            se_rec(
                4,
                1_503_000,
                "obs-ps-n1",
                "n1",
                "ps-c1",
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    pattern: None,
                    channel: bs("ch:0"),
                    payload: bs("ps:w0:1"),
                },
            ),
        ],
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
        report.violations.is_empty(),
        "SET -> PUBLISH -> WAITAOF + MONITOR must pass all invariants cleanly: {:?}",
        report.violations
    );
}

#[test]
fn post_stop_time_server_cron_expiry_and_replicated_pubsub_ignored_by_exited_observers() {
    // Regression test for Shadow teardown boundary: `sim-client` breaks its poll loop, closes all
    // observer sockets cleanly (without emitting `ObserverDisconnect`), and exits at
    // `stop_time_ms = 9000` (`9_000_000 us`), while `valkey-server` stays alive briefly (~250ms)
    // during Shadow teardown and runs `serverCron` active hash-field/key expiry (`HDEL`/`DEL`) or
    // trailing replicated `PUBLISH`. Open observer segments MUST cap at `stop_time_ms * 1000`,
    // while pre-`stop_time_ms` missing invalidations MUST still be caught.
    let exp_ms = (SHADOW_EPOCH_MS + 9_100).to_string();

    // (a) Post-`stop_time_ms` active expiry (`9_114_000 us` / `9_180_000 us`) & trailing replicated
    //     `PUBLISH` (`9_150_000 us`): zero violations across Standard, OPTIN, BCAST, and PubSub!
    {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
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
                    &["HSET", "h:2", "f0", "v0", "f1", "v1"],
                    None,
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    520_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["HPEXPIREAT", "h:2", &exp_ms, "FIELDS", "1", "f0"],
                    None,
                ),
                // Server teardown `serverCron` active expiry 114ms AFTER `sim-client` exited!
                mutate_rec(
                    "n1",
                    1,
                    4,
                    9_114_000,
                    MutateCause::Internal,
                    None,
                    None,
                    0,
                    &["HDEL", "h:2", "f0"],
                    None,
                ),
                // Trailing replicated `PUBLISH` 150ms AFTER `sim-client` exited!
                mutate_rec(
                    "n1",
                    1,
                    5,
                    9_150_000,
                    MutateCause::Repl,
                    None,
                    None,
                    0,
                    &["PUBLISH", "ch:0", "ps:w0:99"],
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
                    490_000,
                    505_000,
                    &["HSET", "h:2", "f0", "v0", "f1", "v1"],
                    resp_int(2),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    515_000,
                    525_000,
                    &["HPEXPIREAT", "h:2", &exp_ms, "FIELDS", "1", "f0"],
                    RespValue::Array {
                        elements: vec![resp_int(1)],
                    },
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                se_rec(
                    1,
                    1_000_000,
                    "obs_trk_std",
                    "n1",
                    "obs10",
                    SideEffectKind::TrackingArm {
                        mode: TrackingInvalidationMode::Standard,
                        db: 0,
                        keys: vec![bs("h:2")],
                        prefixes: vec![],
                        noloop: false,
                        optin: false,
                    },
                ),
                se_rec(
                    2,
                    1_001_000,
                    "obs_trk_optin",
                    "n1",
                    "obs12",
                    SideEffectKind::TrackingArm {
                        mode: TrackingInvalidationMode::Standard,
                        db: 0,
                        keys: vec![bs("h:2")],
                        prefixes: vec![],
                        noloop: false,
                        optin: true,
                    },
                ),
                se_rec(
                    3,
                    1_002_000,
                    "obs_trk_bcast",
                    "n1",
                    "obs11",
                    SideEffectKind::TrackingArm {
                        mode: TrackingInvalidationMode::Bcast,
                        db: 0,
                        keys: vec![],
                        prefixes: vec![bs("h:")],
                        noloop: false,
                        optin: false,
                    },
                ),
                se_rec(
                    4,
                    1_003_000,
                    "obs_pubsub",
                    "n1",
                    "obs13",
                    SideEffectKind::PubSubSubscribeAck {
                        sub_kind: PubSubSubKind::Message,
                        target: bs("ch:0"),
                    },
                ),
            ],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report.violations.is_empty(),
            "post-stop_time_ms teardown cron expiry / publish must not trigger false positives: {:?}",
            report.violations
        );
    }

    // (b) Contrast: the exact same `Internal HDEL` BEFORE `stop_time_ms` (at `8_500_000 us`)
    //     without invalidation MUST still fail `TrackingCompleteness`!
    {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        let pre_exp_ms = (SHADOW_EPOCH_MS + 8_490).to_string();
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
                    &["HSET", "h:2", "f0", "v0", "f1", "v1"],
                    None,
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    520_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["HPEXPIREAT", "h:2", &pre_exp_ms, "FIELDS", "1", "f0"],
                    None,
                ),
                mutate_rec(
                    "n1",
                    1,
                    4,
                    8_500_000,
                    MutateCause::Internal,
                    None,
                    None,
                    0,
                    &["HDEL", "h:2", "f0"],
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
                    490_000,
                    505_000,
                    &["HSET", "h:2", "f0", "v0", "f1", "v1"],
                    resp_int(2),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    515_000,
                    525_000,
                    &["HPEXPIREAT", "h:2", &pre_exp_ms, "FIELDS", "1", "f0"],
                    RespValue::Array {
                        elements: vec![resp_int(1)],
                    },
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[se_rec(
                1,
                1_000_000,
                "obs_trk_bcast",
                "n1",
                "obs11",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Bcast,
                    db: 0,
                    keys: vec![],
                    prefixes: vec![bs("h:")],
                    noloop: false,
                    optin: false,
                },
            )],
        );
        let report = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        assert!(
            report.violations.iter().any(|v| {
                v.invariant == "TrackingCompleteness"
                    && v.evidence.get("kind").and_then(|k| k.as_str())
                        == Some("missing_bcast_invalidation")
            }),
            "pre-stop_time_ms missing HDEL invalidation must still fail TrackingCompleteness: {:?}",
            report.violations
        );
    }
}

#[test]
fn tracking_completeness_crash_during_held_disk_stall_excludes_unflushed_eu_but_catches_earlier_drop(
) {
    // Regression test for `side_effects_completeness/seed_1026`: under `appendfsync always`, a
    // `disk_stall` holding `appendonly.aof.1.incr.aof` `write()` blocks Valkey's main thread
    // inside `flushAppendOnlyFile()` BEFORE `beforeSleep()` flushes queued BCAST invalidations,
    // and `SIGKILL` kills the node >250ms later (`eu.durable_us == None`).
    //
    // (a) EU at `3_018_000` blocked by `Held` write at `3_020_000` until `Crash` at `3_376_000`
    //     (observer EOF at `3_372_000`) -> cleanly excluded, 0 violations!
    let run_stall_case = |drop_earlier_invalidation: bool| {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        let aof_file = "appendonly.aof.1.incr.aof";
        let aof_path = format!("appendonlydir/{aof_file}");
        let manifest_path = "appendonlydir/appendonly.aof.manifest".to_owned();
        {
            let sched_path = dir.path().join("fault_schedule.json");
            let mut sched: FaultSchedule =
                serde_json::from_slice(&fs::read(&sched_path).unwrap()).unwrap();
            for n in &mut sched.topology.nodes {
                n.simdisk_enabled = true;
                n.valkey_config
                    .insert("appendonly".to_owned(), vec!["yes".to_owned()]);
                n.valkey_config
                    .insert("appendfsync".to_owned(), vec!["always".to_owned()]);
            }
            fs::write(&sched_path, serde_json::to_vec_pretty(&sched).unwrap()).unwrap();
        }

        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                NodeTraceRecord {
                    node_id: "n1".to_owned(),
                    boot_id: 1,
                    seq: 1,
                    t_us: 100_000,
                    wall_ms: wall_ms(100_000),
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                        schema_version: Some(SCHEMA_VERSION_V1),
                        mode: BootMode::Empty,
                        run_id: "run-n1-1".to_owned(),
                        role: NodeRole::Primary,
                        aof_state: TraceAofState::On,
                        replid: REPLID_1.to_owned(),
                        repl_offset: 0,
                        replid2: ZERO_REPLID.to_owned(),
                        second_replid_offset: -1,
                        aof_base_file: None,
                        aof_incr_files: vec![aof_file.to_owned()],
                    }),
                },
                // Earlier durable write at `2_000_000` (well before the stall at `3_020_000`).
                NodeTraceRecord {
                    node_id: "n1".to_owned(),
                    boot_id: 1,
                    seq: 2,
                    t_us: 2_000_000,
                    wall_ms: wall_ms(2_000_000),
                    payload: NodeTracePayload::Mutate(MutateRecord {
                        conn_id: Some("c1".to_owned()),
                        wire_seq: Some(1),
                        tx_index: 0,
                        cause: MutateCause::Client,
                        db: 0,
                        slot: -1,
                        argv: vec![bs("HSET"), bs("h:0"), bs("f0"), bs("v0")],
                        aof: Some(AofAnchor {
                            file: aof_file.to_owned(),
                            end_off: 40,
                        }),
                        repl: None,
                        migration_job: None,
                    }),
                },
                // Stalled write at `3_018_000` blocked in `write()` until SIGKILL at `3_376_000`.
                NodeTraceRecord {
                    node_id: "n1".to_owned(),
                    boot_id: 1,
                    seq: 3,
                    t_us: 3_018_000,
                    wall_ms: wall_ms(3_018_000),
                    payload: NodeTracePayload::Mutate(MutateRecord {
                        conn_id: Some("c1".to_owned()),
                        wire_seq: Some(2),
                        tx_index: 0,
                        cause: MutateCause::Client,
                        db: 0,
                        slot: -1,
                        argv: vec![bs("HSET"), bs("h:1"), bs("f1"), bs("v1")],
                        aof: Some(AofAnchor {
                            file: aof_file.to_owned(),
                            end_off: 80,
                        }),
                        repl: None,
                        migration_job: None,
                    }),
                },
                // Reboot after crash.
                NodeTraceRecord {
                    node_id: "n1".to_owned(),
                    boot_id: 2,
                    seq: 1,
                    t_us: 3_600_000,
                    wall_ms: wall_ms(3_600_000),
                    payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                        schema_version: Some(SCHEMA_VERSION_V1),
                        mode: BootMode::Aof,
                        run_id: "run-n1-2".to_owned(),
                        role: NodeRole::Primary,
                        aof_state: TraceAofState::On,
                        replid: REPLID_1.to_owned(),
                        repl_offset: 0,
                        replid2: ZERO_REPLID.to_owned(),
                        second_replid_offset: -1,
                        aof_base_file: None,
                        aof_incr_files: vec![aof_file.to_owned()],
                    }),
                },
            ],
        );

        let disk_events = vec![
            SimDiskEventRecord {
                seq: 1,
                node_id: "n1".to_owned(),
                t_us: 110_000,
                submit_us: 109_000,
                phase: SimDiskPhase::Complete,
                op: SimDiskOp::Mkdir,
                inode: Some(2),
                dir_inode: Some(1),
                path: Some("appendonlydir".to_owned()),
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: None,
                durable_size: None,
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: None,
            },
            SimDiskEventRecord {
                seq: 2,
                node_id: "n1".to_owned(),
                t_us: 111_000,
                submit_us: 110_500,
                phase: SimDiskPhase::Complete,
                op: SimDiskOp::FsyncDir,
                inode: Some(1),
                dir_inode: None,
                path: Some(String::new()),
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: None,
                durable_size: None,
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: None,
            },
            SimDiskEventRecord {
                seq: 3,
                node_id: "n1".to_owned(),
                t_us: 112_000,
                submit_us: 111_500,
                phase: SimDiskPhase::Complete,
                op: SimDiskOp::Open,
                inode: Some(10),
                dir_inode: Some(2),
                path: Some(aof_path.clone()),
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: Some(0),
                durable_size: Some(0),
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: None,
            },
            SimDiskEventRecord {
                seq: 4,
                node_id: "n1".to_owned(),
                t_us: 112_500,
                submit_us: 112_100,
                phase: SimDiskPhase::Complete,
                op: SimDiskOp::Open,
                inode: Some(11),
                dir_inode: Some(2),
                path: Some(manifest_path.clone()),
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: Some(0),
                durable_size: Some(0),
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: None,
            },
            SimDiskEventRecord {
                seq: 5,
                node_id: "n1".to_owned(),
                t_us: 112_700,
                submit_us: 112_600,
                phase: SimDiskPhase::Complete,
                op: SimDiskOp::Write,
                inode: Some(11),
                dir_inode: None,
                path: Some(manifest_path.clone()),
                old_path: None,
                write_off: Some(0),
                write_len: Some(48),
                staged_size: Some(48),
                durable_size: Some(0),
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: None,
            },
            SimDiskEventRecord {
                seq: 6,
                node_id: "n1".to_owned(),
                t_us: 112_900,
                submit_us: 112_800,
                phase: SimDiskPhase::Complete,
                op: SimDiskOp::Fsync,
                inode: Some(11),
                dir_inode: None,
                path: Some(manifest_path.clone()),
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: Some(48),
                durable_size: Some(48),
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: None,
            },
            SimDiskEventRecord {
                seq: 7,
                node_id: "n1".to_owned(),
                t_us: 113_000,
                submit_us: 112_950,
                phase: SimDiskPhase::Complete,
                op: SimDiskOp::FsyncDir,
                inode: Some(2),
                dir_inode: None,
                path: Some("appendonlydir".to_owned()),
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: None,
                durable_size: None,
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: None,
            },
            SimDiskEventRecord {
                seq: 8,
                node_id: "n1".to_owned(),
                t_us: 2_001_000,
                submit_us: 2_000_500,
                phase: SimDiskPhase::Complete,
                op: SimDiskOp::Write,
                inode: Some(10),
                dir_inode: None,
                path: Some(aof_path.clone()),
                old_path: None,
                write_off: Some(0),
                write_len: Some(40),
                staged_size: Some(40),
                durable_size: Some(0),
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: None,
            },
            SimDiskEventRecord {
                seq: 9,
                node_id: "n1".to_owned(),
                t_us: 2_002_000,
                submit_us: 2_001_500,
                phase: SimDiskPhase::Complete,
                op: SimDiskOp::Fsync,
                inode: Some(10),
                dir_inode: None,
                path: Some(aof_path.clone()),
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: Some(40),
                durable_size: Some(40),
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: None,
            },
            // Disk stall holds `write()` at `3_020_000` until SIGKILL crash at `3_376_000`.
            SimDiskEventRecord {
                seq: 10,
                node_id: "n1".to_owned(),
                t_us: 3_020_000,
                submit_us: 3_019_500,
                phase: SimDiskPhase::Held,
                op: SimDiskOp::Write,
                inode: Some(10),
                dir_inode: None,
                path: Some(aof_path.clone()),
                old_path: None,
                write_off: Some(40),
                write_len: Some(40),
                staged_size: Some(40),
                durable_size: Some(40),
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: None,
            },
            SimDiskEventRecord {
                seq: 11,
                node_id: "n1".to_owned(),
                t_us: 3_376_000,
                submit_us: 3_376_000,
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
                crash_policy: Some(dst_schema::CrashPolicy::Drop),
                durable_files: Some(vec![
                    DurableFileEntry {
                        path: aof_path.clone(),
                        inode: 10,
                        size: 40,
                        sha256: "00".repeat(32),
                    },
                    DurableFileEntry {
                        path: manifest_path.clone(),
                        inode: 11,
                        size: 48,
                        sha256: "00".repeat(32),
                    },
                ]),
            },
            SimDiskEventRecord {
                seq: 12,
                node_id: "n1".to_owned(),
                t_us: 8_900_000,
                submit_us: 8_900_000,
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
                durable_files: Some(vec![
                    DurableFileEntry {
                        path: aof_path,
                        inode: 10,
                        size: 40,
                        sha256: "00".repeat(32),
                    },
                    DurableFileEntry {
                        path: manifest_path,
                        inode: 11,
                        size: 48,
                        sha256: "00".repeat(32),
                    },
                ]),
            },
        ];
        write_jsonl(&dir.path().join("simdisk_history.jsonl"), &disk_events);

        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    1,
                    "n1",
                    "c1",
                    1,
                    0,
                    1_995_000,
                    2_003_000,
                    &["HSET", "h:0", "f0", "v0"],
                    resp_int(1),
                ),
                // Stalled write never receives reply before SIGKILL (`outcome: Unknown`).
                ClientHistoryRecord {
                    op_id: 2,
                    attempt: 1,
                    worker_id: 0,
                    pipe_id: None,
                    target_node: "n1".to_owned(),
                    conn_id: "c1".to_owned(),
                    wire_seq: Some(2),
                    db: 0,
                    cmd: bs("HSET"),
                    args: vec![bs("h:1"), bs("f1"), bs("v1")],
                    sub_ops: None,
                    outcome: ClientOutcome::Unknown,
                    error: Some("eof".to_owned()),
                    reply: None,
                    invoke_us: 3_015_000,
                    complete_us: None,
                    disconnect_us: Some(3_372_000),
                },
            ],
        );

        let mut side_effects = vec![se_rec(
            1,
            1_000_000,
            "obs_trk_bcast",
            "n1",
            "obs4",
            SideEffectKind::TrackingArm {
                mode: TrackingInvalidationMode::Bcast,
                db: 0,
                keys: vec![],
                prefixes: vec![bs("h:")],
                noloop: false,
                optin: false,
            },
        )];
        if !drop_earlier_invalidation {
            side_effects.push(se_rec(
                2,
                2_004_000,
                "obs_trk_bcast",
                "n1",
                "obs4",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Bcast,
                    flush: false,
                    keys: Some(vec![bs("h:0")]),
                },
            ));
        }
        side_effects.push(se_rec(
            3,
            3_372_000,
            "obs_trk_bcast",
            "n1",
            "obs4",
            SideEffectKind::ObserverDisconnect {
                reason: "eof".to_owned(),
            },
        ));
        write_jsonl(&dir.path().join("side_effects.jsonl"), &side_effects);

        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    let clean = run_stall_case(false);
    assert!(
        clean.violations.is_empty(),
        "EU blocked by unreleased Held disk op until SIGKILL must not trigger false positive: {:?}",
        clean.violations
    );

    let dropped_early = run_stall_case(true);
    assert!(
        dropped_early.violations.iter().any(|v| {
            v.invariant == "TrackingCompleteness"
                && v.evidence.get("kind").and_then(|k| k.as_str())
                    == Some("missing_bcast_invalidation")
                && v.evidence
                    .get("eu_t_us")
                    .and_then(serde_json::Value::as_u64)
                    == Some(2_000_000)
        }),
        "earlier pre-stall dropped invalidation must still fail TrackingCompleteness: {:?}",
        dropped_early.violations
    );
}

#[test]
fn tracking_completeness_noloop_self_lazy_expiry_during_mget_positive_and_non_noloop_negative() {
    // Regression test for `replication_side_effects_completeness/seed_1006` & `seed_1022`:
    // `obs_trk_optin` (`optin=true, noloop=true`) executes `CLIENT CACHING YES` + `MGET s:5`,
    // triggering `expireIfNeeded()` -> `MutateCause::Internal UNLINK s:5` while
    // `server.current_client == obs_trk_optin`. Valkey's `src/tracking.c:412` suppresses sending
    // the invalidation to `obs_trk_optin`, and `MGET` immediately returns + re-arms `s:5` (`TrackingArm`).
    // Meanwhile a non-`NOLOOP` observer (`obs_trk_std`, `noloop=false`) MUST still receive it, AND
    // a subsequent external write to `s:5` after the re-arm MUST still invalidate `obs_trk_optin`!
    let exp_ms = (SHADOW_EPOCH_MS + 5_000).to_string();

    let run_case = |std_drops_invalidation: bool, optin_drops_post_rearm_write: bool| {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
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
                    &["SET", "s:5", "v0", "PXAT", &exp_ms],
                    None,
                ),
                // Lazy expiry triggered by `obs_trk_optin`'s own `MGET` at `5_384_075 us`!
                mutate_rec(
                    "n1",
                    1,
                    3,
                    5_384_075,
                    MutateCause::Internal,
                    None,
                    None,
                    0,
                    &["UNLINK", "s:5"],
                    None,
                ),
                // Later external mutation AFTER `obs_trk_optin` re-armed `s:5` at `5_386_425 us`.
                mutate_rec(
                    "n1",
                    1,
                    4,
                    6_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["SET", "s:5", "v1"],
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
                    490_000,
                    505_000,
                    &["SET", "s:5", "v0", "PXAT", &exp_ms],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    5_990_000,
                    6_005_000,
                    &["SET", "s:5", "v1"],
                    status_ok(),
                ),
            ],
        );

        let mut side_effects = vec![
            // Both observers arm `s:5` at `1_000_000`.
            se_rec(
                1,
                1_000_000,
                "obs_trk_optin",
                "n1",
                "obs10",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![bs("s:5")],
                    prefixes: vec![],
                    noloop: true,
                    optin: true,
                },
            ),
            se_rec(
                2,
                1_001_000,
                "obs_trk_std",
                "n1",
                "obs11",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![bs("s:5")],
                    prefixes: vec![],
                    noloop: false,
                    optin: false,
                },
            ),
            // `obs_trk_optin` receives its `MGET` reply (re-arming `s:5`) 2.35ms after lazy UNLINK,
            // with NO invalidation frame (suppressed by NOLOOP), then re-arms again 200ms later!
            se_rec(
                3,
                5_386_425,
                "obs_trk_optin",
                "n1",
                "obs10",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![bs("s:5")],
                    prefixes: vec![],
                    noloop: true,
                    optin: true,
                },
            ),
            se_rec(
                4,
                5_586_425,
                "obs_trk_optin",
                "n1",
                "obs10",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![bs("s:5")],
                    prefixes: vec![],
                    noloop: true,
                    optin: true,
                },
            ),
        ];

        if !std_drops_invalidation {
            side_effects.push(se_rec(
                5,
                5_385_000,
                "obs_trk_std",
                "n1",
                "obs11",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Standard,
                    flush: false,
                    keys: Some(vec![bs("s:5")]),
                },
            ));
        }

        if !optin_drops_post_rearm_write {
            side_effects.push(se_rec(
                6,
                6_004_000,
                "obs_trk_optin",
                "n1",
                "obs10",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Standard,
                    flush: false,
                    keys: Some(vec![bs("s:5")]),
                },
            ));
        }
        write_jsonl(&dir.path().join("side_effects.jsonl"), &side_effects);

        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    // (a) Valid NOLOOP self-lazy-expiry + post-rearm invalidation -> 0 violations!
    let clean = run_case(false, false);
    assert!(
        clean.violations.is_empty(),
        "NOLOOP observer self-triggered lazy UNLINK during MGET must pass: {:?}",
        clean.violations
    );

    // (b) Non-NOLOOP observer (`obs_trk_std`) missing the exact same `Internal UNLINK` -> FAILS!
    let std_miss = run_case(true, false);
    assert!(
        std_miss.violations.iter().any(|v| {
            v.invariant == "TrackingCompleteness"
                && v.evidence.get("observer_id").and_then(|s| s.as_str()) == Some("obs_trk_std")
        }),
        "non-NOLOOP observer missing Internal UNLINK invalidation must fail: {:?}",
        std_miss.violations
    );

    // (c) NOLOOP observer dropping the subsequent post-rearm external `SET s:5 v1` -> FAILS!
    let optin_miss = run_case(false, true);
    assert!(
        optin_miss.violations.iter().any(|v| {
            v.invariant == "TrackingCompleteness"
                && v.evidence.get("observer_id").and_then(|s| s.as_str()) == Some("obs_trk_optin")
                && v.evidence
                    .get("eu_t_us")
                    .and_then(serde_json::Value::as_u64)
                    == Some(6_000_000)
        }),
        "NOLOOP observer dropping post-rearm external write must still fail: {:?}",
        optin_miss.violations
    );
}

#[test]
fn tracking_completeness_smove_skips_dst_when_member_already_present_and_catches_new_member_drop() {
    // Regression for `smoveCommand()` (`src/t_set.c:691-699`):
    // - Always signals `src`.
    // - Signals `dst` ONLY when `setTypeAdd(dstset, ele)` returns 1 (element was not already in `dst`).
    // Verifies both single-command `SMOVE` and multi-sub-op `MULTI` (`SADD dst m3; SMOVE src dst m3`)
    // plus a negative control where `SMOVE` adds a new member `m2` to `dst` and drops `dst`'s invalidation.
    let run_case = |drop_new_member_dst_invalidation: bool| {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        let mut multi_sub1 = mutate_rec(
            "n1",
            1,
            6,
            5_000_000,
            MutateCause::Client,
            Some("c1"),
            Some(5),
            0,
            &["SADD", "set:9", "m3"],
            None,
        );
        if let NodeTracePayload::Mutate(m) = &mut multi_sub1.payload {
            m.tx_index = 0;
        }
        let mut multi_sub2 = mutate_rec(
            "n1",
            1,
            7,
            5_000_000,
            MutateCause::Client,
            Some("c1"),
            Some(5),
            0,
            &["SMOVE", "set:2", "set:9", "m3"],
            None,
        );
        if let NodeTracePayload::Mutate(m) = &mut multi_sub2.payload {
            m.tx_index = 1;
        }

        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                // Seed `set:2 = {m1, m2, m3}` and `set:8 = {m1}` BEFORE BCAST arming.
                mutate_rec(
                    "n1",
                    1,
                    2,
                    500_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SADD", "set:2", "m1", "m2", "m3"],
                    None,
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    600_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["SADD", "set:8", "m1"],
                    None,
                ),
                // 1) `SMOVE set:2 set:8 m1`: `m1` already in `set:8` -> Valkey signals ONLY `set:2`.
                mutate_rec(
                    "n1",
                    1,
                    4,
                    3_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    0,
                    &["SMOVE", "set:2", "set:8", "m1"],
                    None,
                ),
                // 2) `SMOVE set:2 set:8 m2`: `m2` NOT in `set:8` -> Valkey signals BOTH `set:2` and `set:8`.
                mutate_rec(
                    "n1",
                    1,
                    5,
                    4_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(4),
                    0,
                    &["SMOVE", "set:2", "set:8", "m2"],
                    None,
                ),
                // 3) MULTI: `SADD set:9 m3` then `SMOVE set:2 set:9 m3` (signals `set:9` from SADD + `set:2` from SMOVE).
                multi_sub1,
                multi_sub2,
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
                    490_000,
                    505_000,
                    &["SADD", "set:2", "m1", "m2", "m3"],
                    RespValue::Int { val: 3 },
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    590_000,
                    605_000,
                    &["SADD", "set:8", "m1"],
                    RespValue::Int { val: 1 },
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    0,
                    2_990_000,
                    3_005_000,
                    &["SMOVE", "set:2", "set:8", "m1"],
                    RespValue::Int { val: 1 },
                ),
                ok_op(
                    4,
                    "n1",
                    "c1",
                    4,
                    0,
                    3_990_000,
                    4_005_000,
                    &["SMOVE", "set:2", "set:8", "m2"],
                    RespValue::Int { val: 1 },
                ),
                ClientHistoryRecord {
                    op_id: 5,
                    attempt: 1,
                    worker_id: 0,
                    pipe_id: None,
                    target_node: "n1".to_owned(),
                    conn_id: "c1".to_owned(),
                    wire_seq: Some(5),
                    db: 0,
                    cmd: bs("MULTI"),
                    args: vec![],
                    sub_ops: Some(vec![
                        SubOpRecord {
                            wire_seq: 5,
                            cmd: bs("SADD"),
                            args: vec![bs("set:9"), bs("m3")],
                            queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
                        },
                        SubOpRecord {
                            wire_seq: 6,
                            cmd: bs("SMOVE"),
                            args: vec![bs("set:2"), bs("set:9"), bs("m3")],
                            queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
                        },
                    ]),
                    outcome: ClientOutcome::Ok,
                    error: None,
                    reply: Some(RespValue::Array {
                        elements: vec![RespValue::Int { val: 1 }, RespValue::Int { val: 1 }],
                    }),
                    invoke_us: 4_990_000,
                    complete_us: Some(5_005_000),
                    disconnect_us: None,
                },
            ],
        );

        let side_effects = vec![
            se_rec(
                1,
                1_000_000,
                "obs_tracking",
                "n1",
                "obs11",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Bcast,
                    db: 0,
                    keys: vec![],
                    prefixes: vec![bs("set:")],
                    noloop: false,
                    optin: false,
                },
            ),
            // EU #1 (`SMOVE set:2 set:8 m1`): ONLY `set:2` invalidated (no `set:8`!).
            se_rec(
                2,
                3_002_000,
                "obs_tracking",
                "n1",
                "obs11",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Bcast,
                    flush: false,
                    keys: Some(vec![bs("set:2")]),
                },
            ),
            // EU #2 (`SMOVE set:2 set:8 m2`): `set:2` always invalidated; `set:8` only unless dropped.
            se_rec(
                3,
                4_002_000,
                "obs_tracking",
                "n1",
                "obs11",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Bcast,
                    flush: false,
                    keys: Some(if drop_new_member_dst_invalidation {
                        vec![bs("set:2")]
                    } else {
                        vec![bs("set:2"), bs("set:8")]
                    }),
                },
            ),
            // EU #3 (MULTI `SADD set:9 m3` + `SMOVE set:2 set:9 m3`): `set:9` and `set:2` invalidated.
            se_rec(
                4,
                5_002_000,
                "obs_tracking",
                "n1",
                "obs11",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Bcast,
                    flush: false,
                    keys: Some(vec![bs("set:9"), bs("set:2")]),
                },
            ),
        ];
        write_jsonl(&dir.path().join("side_effects.jsonl"), &side_effects);

        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    let clean = run_case(false);
    assert!(
        clean.violations.is_empty(),
        "SMOVE into set already containing member must not require dst invalidation, got: {:?}",
        clean.violations
    );

    let dropped = run_case(true);
    assert!(
        dropped.violations.iter().any(|v| {
            v.invariant == "TrackingCompleteness"
                && v.evidence.get("kind").and_then(|k| k.as_str())
                    == Some("missing_bcast_invalidation")
                && v.evidence.get("key").and_then(|k| k.as_str()) == Some("set:8")
                && v.evidence
                    .get("eu_t_us")
                    .and_then(serde_json::Value::as_u64)
                    == Some(4_000_000)
        }),
        "SMOVE adding a new member to dst must still require dst invalidation, got: {:?}",
        dropped.violations
    );
}

#[test]
fn standard_tracking_fsync_always_delayed_flush_uses_durable_us_for_rearm() {
    // Regression for Series 4 seed_3058: under `appendfsync=always` + `disk_delay`, Valkey
    // executes a write at `eu.t_us = 3_585_000`, blocks in `fdatasync` until `durable_us =
    // 3_847_000`, and flushes BOTH the queued re-arm `MGET` reply (`TrackingArm` at `3_847_200`)
    // and the invalidation (`TrackingInvalidation` at `3_847_300`) together on that single
    // post-fsync tick! Case B must compare `eu_ref_t = durable_us.max(t_us)` (3_847_000) rather
    // than `eu.t_us` (3_585_000), while a genuine missing invalidation before re-arm still fails.
    let run_case = |emit_invalidation: bool| {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        // Enable appendonly=yes, appendfsync=always on n1.
        let mut sched: FaultSchedule = serde_json::from_str(
            &fs::read_to_string(dir.path().join("fault_schedule.json")).unwrap(),
        )
        .unwrap();
        sched.topology.nodes[0].simdisk_enabled = true;
        sched.topology.nodes[0]
            .valkey_config
            .insert("appendonly".to_owned(), vec!["yes".to_owned()]);
        sched.topology.nodes[0]
            .valkey_config
            .insert("appendfsync".to_owned(), vec!["always".to_owned()]);
        fs::write(
            dir.path().join("fault_schedule.json"),
            serde_json::to_string_pretty(&sched).unwrap(),
        )
        .unwrap();

        let mut boot = boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0);
        if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            ref mut aof_state,
            ref mut aof_incr_files,
            ..
        }) = boot.payload
        {
            *aof_state = TraceAofState::On;
            *aof_incr_files = vec!["appendonly.aof.1.incr.aof".to_owned()];
        }
        let mut m1 = mutate_rec(
            "n1",
            1,
            2,
            3_585_000,
            MutateCause::Client,
            Some("c1"),
            Some(1),
            0,
            &["SET", "h:1", "v1"],
            None,
        );
        if let NodeTracePayload::Mutate(ref mut m) = m1.payload {
            m.aof = Some(AofAnchor {
                file: "appendonly.aof.1.incr.aof".to_owned(),
                end_off: 40,
            });
        }
        write_jsonl(&dir.path().join("traces/n1/node_trace.jsonl"), &[boot, m1]);

        write_jsonl(
            &dir.path().join("simdisk_history.jsonl"),
            &[
                SimDiskEventRecord {
                    seq: 1,
                    t_us: 110_000,
                    submit_us: 109_000,
                    node_id: "n1".to_owned(),
                    op: SimDiskOp::Mkdir,
                    phase: SimDiskPhase::Complete,
                    path: Some("appendonlydir".to_owned()),
                    old_path: None,
                    inode: Some(2),
                    dir_inode: Some(1),
                    write_off: None,
                    write_len: None,
                    staged_size: None,
                    durable_size: None,
                    errno: 0,
                    crash_id: None,
                    crash_policy: None,
                    durable_files: None,
                },
                SimDiskEventRecord {
                    seq: 2,
                    t_us: 111_000,
                    submit_us: 110_500,
                    node_id: "n1".to_owned(),
                    op: SimDiskOp::FsyncDir,
                    phase: SimDiskPhase::Complete,
                    path: Some(String::new()),
                    old_path: None,
                    inode: Some(1),
                    dir_inode: None,
                    write_off: None,
                    write_len: None,
                    staged_size: None,
                    durable_size: None,
                    errno: 0,
                    crash_id: None,
                    crash_policy: None,
                    durable_files: None,
                },
                SimDiskEventRecord {
                    seq: 3,
                    t_us: 112_000,
                    submit_us: 111_500,
                    node_id: "n1".to_owned(),
                    op: SimDiskOp::Open,
                    phase: SimDiskPhase::Complete,
                    path: Some("appendonlydir/appendonly.aof.1.incr.aof".to_owned()),
                    old_path: None,
                    inode: Some(10),
                    dir_inode: Some(2),
                    write_off: None,
                    write_len: None,
                    staged_size: Some(0),
                    durable_size: Some(0),
                    errno: 0,
                    crash_id: None,
                    crash_policy: None,
                    durable_files: None,
                },
                SimDiskEventRecord {
                    seq: 4,
                    t_us: 112_500,
                    submit_us: 112_100,
                    node_id: "n1".to_owned(),
                    op: SimDiskOp::Open,
                    phase: SimDiskPhase::Complete,
                    path: Some("appendonlydir/appendonly.aof.manifest".to_owned()),
                    old_path: None,
                    inode: Some(11),
                    dir_inode: Some(2),
                    write_off: None,
                    write_len: None,
                    staged_size: Some(0),
                    durable_size: Some(0),
                    errno: 0,
                    crash_id: None,
                    crash_policy: None,
                    durable_files: None,
                },
                SimDiskEventRecord {
                    seq: 5,
                    t_us: 112_700,
                    submit_us: 112_600,
                    node_id: "n1".to_owned(),
                    op: SimDiskOp::Write,
                    phase: SimDiskPhase::Complete,
                    path: Some("appendonlydir/appendonly.aof.manifest".to_owned()),
                    old_path: None,
                    inode: Some(11),
                    dir_inode: None,
                    write_off: Some(0),
                    write_len: Some(48),
                    staged_size: Some(48),
                    durable_size: Some(0),
                    errno: 0,
                    crash_id: None,
                    crash_policy: None,
                    durable_files: None,
                },
                SimDiskEventRecord {
                    seq: 6,
                    t_us: 113_000,
                    submit_us: 112_800,
                    node_id: "n1".to_owned(),
                    op: SimDiskOp::Fdatasync,
                    phase: SimDiskPhase::Complete,
                    path: Some("appendonlydir/appendonly.aof.manifest".to_owned()),
                    old_path: None,
                    inode: Some(11),
                    dir_inode: None,
                    write_off: None,
                    write_len: None,
                    staged_size: Some(48),
                    durable_size: Some(48),
                    errno: 0,
                    crash_id: None,
                    crash_policy: None,
                    durable_files: None,
                },
                SimDiskEventRecord {
                    seq: 7,
                    t_us: 114_000,
                    submit_us: 113_500,
                    node_id: "n1".to_owned(),
                    op: SimDiskOp::FsyncDir,
                    phase: SimDiskPhase::Complete,
                    path: Some("appendonlydir".to_owned()),
                    old_path: None,
                    inode: Some(2),
                    dir_inode: None,
                    write_off: None,
                    write_len: None,
                    staged_size: None,
                    durable_size: None,
                    errno: 0,
                    crash_id: None,
                    crash_policy: None,
                    durable_files: None,
                },
                SimDiskEventRecord {
                    seq: 8,
                    t_us: 3_585_100,
                    submit_us: 3_585_050,
                    node_id: "n1".to_owned(),
                    op: SimDiskOp::Write,
                    phase: SimDiskPhase::Complete,
                    path: Some("appendonlydir/appendonly.aof.1.incr.aof".to_owned()),
                    old_path: None,
                    inode: Some(10),
                    dir_inode: Some(2),
                    write_off: Some(0),
                    write_len: Some(40),
                    staged_size: Some(40),
                    durable_size: Some(0),
                    errno: 0,
                    crash_id: None,
                    crash_policy: None,
                    durable_files: None,
                },
                SimDiskEventRecord {
                    seq: 9,
                    t_us: 3_847_000,
                    submit_us: 3_585_200,
                    node_id: "n1".to_owned(),
                    op: SimDiskOp::Fdatasync,
                    phase: SimDiskPhase::Complete,
                    path: Some("appendonlydir/appendonly.aof.1.incr.aof".to_owned()),
                    old_path: None,
                    inode: Some(10),
                    dir_inode: Some(2),
                    write_off: None,
                    write_len: None,
                    staged_size: Some(40),
                    durable_size: Some(40),
                    errno: 0,
                    crash_id: None,
                    crash_policy: None,
                    durable_files: Some(vec![DurableFileEntry {
                        path: "appendonlydir/appendonly.aof.1.incr.aof".to_owned(),
                        inode: 10,
                        size: 40,
                        sha256: "00".repeat(32),
                    }]),
                },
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
                3_580_000,
                3_847_500,
                &["SET", "h:1", "v1"],
                status_ok(),
            )],
        );

        let mut ses = vec![
            se_rec(
                1,
                1_000_000,
                "obs_trk_std",
                "n1",
                "obs10",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![bs("h:1")],
                    prefixes: vec![],
                    noloop: false,
                    optin: false,
                },
            ),
            // Re-arm MGET reply flushed together with invalidation after the stalled fsync.
            se_rec(
                2,
                3_847_200,
                "obs_trk_std",
                "n1",
                "obs10",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![bs("h:1")],
                    prefixes: vec![],
                    noloop: false,
                    optin: false,
                },
            ),
        ];
        if emit_invalidation {
            ses.push(se_rec(
                3,
                3_847_300,
                "obs_trk_std",
                "n1",
                "obs10",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Standard,
                    flush: false,
                    keys: Some(vec![bs("h:1")]),
                },
            ));
        } else {
            // Next re-arm well past durable_us, followed by a late invalidation -> triggers Case B.
            ses.push(se_rec(
                3,
                4_500_000,
                "obs_trk_std",
                "n1",
                "obs10",
                SideEffectKind::TrackingArm {
                    mode: TrackingInvalidationMode::Standard,
                    db: 0,
                    keys: vec![bs("h:1")],
                    prefixes: vec![],
                    noloop: false,
                    optin: false,
                },
            ));
            ses.push(se_rec(
                4,
                4_600_000,
                "obs_trk_std",
                "n1",
                "obs10",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Standard,
                    flush: false,
                    keys: Some(vec![bs("h:1")]),
                },
            ));
        }
        write_jsonl(&dir.path().join("side_effects.jsonl"), &ses);
        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    let clean = run_case(true);
    assert!(
        clean.violations.is_empty(),
        "delayed fsync flushing arm+invalidation together at durable_us must pass: {:?}",
        clean.violations
    );

    let missing = run_case(false);
    assert!(
        missing.violations.iter().any(|v| {
            v.invariant == "TrackingCompleteness"
                && v.evidence.get("kind").and_then(|k| k.as_str())
                    == Some("missing_standard_invalidation_before_rearm")
        }),
        "missing invalidation before subsequent re-arm must still fail: {:?}",
        missing.violations
    );
}

#[test]
fn tracking_abrupt_crash_excuses_invalidation_under_client_blackhole_partition() {
    // Regression for Series 4 seed_3060: a `client <-> n1` blackhole partition starts at 3_600ms
    // and stays active across `n1`'s crash at 4_010ms. A write at 3_750ms cannot reach the
    // tracking observer before the crash; without the partition, the exact same missing
    // invalidation (260ms > 150ms delivery slack) MUST fail `TrackingCompleteness`.
    let run_case = |with_partition: bool| {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    3_750_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    0,
                    &["SET", "h:1", "v1"],
                    None,
                ),
                boot_rec("n1", 2, 1, 4_500_000, NodeRole::Primary, REPLID_1, 0),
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
                3_740_000,
                3_760_000,
                &["SET", "h:1", "v1"],
                status_ok(),
            )],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                se_rec(
                    1,
                    1_000_000,
                    "obs_trk_bcast",
                    "n1",
                    "obs11",
                    SideEffectKind::TrackingArm {
                        mode: TrackingInvalidationMode::Bcast,
                        db: 0,
                        keys: vec![],
                        prefixes: vec![bs("h:")],
                        noloop: false,
                        optin: false,
                    },
                ),
                se_rec(
                    2,
                    4_010_000,
                    "obs_trk_bcast",
                    "n1",
                    "obs11",
                    SideEffectKind::ObserverDisconnect {
                        reason: "eof".to_owned(),
                    },
                ),
            ],
        );
        if with_partition {
            write_jsonl(
                &dir.path().join("traces/n1/simfaults_trace.jsonl"),
                &[serde_json::json!({
                    "t_us": 3_600_000u64,
                    "node_id": "n1",
                    "event": "partition_apply",
                    "start_ms": 3_600u64,
                    "end_ms": 4_200u64,
                    "src": "client",
                    "dst": "n1",
                    "direction": "symmetric",
                    "mode": "blackhole",
                })],
            );
        }
        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    let partitioned = run_case(true);
    assert!(
        partitioned.violations.is_empty(),
        "invalidation blocked by active client<->n1 blackhole partition until crash must pass: {:?}",
        partitioned.violations
    );

    let unpartitioned = run_case(false);
    assert!(
        unpartitioned.violations.iter().any(|v| {
            v.invariant == "TrackingCompleteness"
                && v.evidence.get("kind").and_then(|k| k.as_str())
                    == Some("missing_bcast_invalidation")
        }),
        "without client<->n1 partition, missing invalidation 260ms before crash must fail: {:?}",
        unpartitioned.violations
    );
}

#[test]
fn no_lost_visibility_corroborates_replica_full_sync_inline_updates_and_rejects_phantoms() {
    // Regression for wave2d replication_side_effects_completeness seed_470042:
    // Forkless diskless FULLRESYNC embeds concurrent primary commands inside the RDB via
    // `RDB_OPCODE_UPDATE`, emitting `KeyspaceNotify` and `TrackingInvalidation` on the replica
    // without per-command `DST_TRACE_MUTATE` entries. The oracle must corroborate notifications
    // covered by the FULLRESYNC primary lineage offset while still rejecting untouched phantom
    // keys (even after FLUSHDB) and post-FULLRESYNC primary mutations.
    let run_case = |extra_se: Option<SideEffectRecord>| {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Replication,
            &[
                ("n1", InitialRole::Primary, None),
                ("n2", InitialRole::Replica, Some("n1")),
            ],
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
                    &["FLUSHDB"],
                    Some((REPLID_1, 100)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    1_000_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(2),
                    0,
                    &["LPUSH", "l:3", "e1"],
                    Some((REPLID_1, 46_222)),
                ),
                mutate_rec(
                    "n1",
                    1,
                    4,
                    1_100_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(3),
                    0,
                    &["LPUSH", "l:after", "e2"],
                    Some((REPLID_1, 50_000)),
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("traces/n2/node_trace.jsonl"),
            &[
                boot_rec("n2", 1, 1, 100_000, NodeRole::Replica, ZERO_REPLID, 0),
                repl_sync_rec("n2", 1, 2, 1_500_000, REPLID_1, 46_222, true),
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
                    490_000,
                    510_000,
                    &["FLUSHDB"],
                    status_ok(),
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    990_000,
                    1_010_000,
                    &["LPUSH", "l:3", "e1"],
                    resp_int(1),
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    0,
                    1_090_000,
                    1_110_000,
                    &["LPUSH", "l:after", "e2"],
                    resp_int(1),
                ),
            ],
        );
        let mut side_effects = vec![
            se_rec(
                1,
                1_510_000,
                "obs_ks",
                "n2",
                "obs1",
                SideEffectKind::KeyspaceNotify {
                    db: 0,
                    channel: bs("__keyspace@0__:l:3"),
                    key: bs("l:3"),
                    event: bs("lpush"),
                },
            ),
            se_rec(
                2,
                1_510_000,
                "obs_trk",
                "n2",
                "obs2",
                SideEffectKind::TrackingInvalidation {
                    mode: TrackingInvalidationMode::Bcast,
                    flush: false,
                    keys: Some(vec![bs("l:3")]),
                },
            ),
        ];
        if let Some(se) = extra_se {
            side_effects.push(se);
        }
        write_jsonl(&dir.path().join("side_effects.jsonl"), &side_effects);
        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    let clean = run_case(None);
    let clean_nlv: Vec<_> = clean
        .violations
        .iter()
        .filter(|v| v.invariant == "NoLostVisibility")
        .collect();
    assert!(
        clean_nlv.is_empty(),
        "RDB_OPCODE_UPDATE inline KeyspaceNotify/TrackingInvalidation covered by FULLRESYNC must pass: {:?}",
        clean_nlv
    );

    // Negative control 1: untouched phantom key (must NOT be excused by primary FLUSHDB).
    let phantom_ks = run_case(Some(se_rec(
        3,
        1_520_000,
        "obs_ks",
        "n2",
        "obs1",
        SideEffectKind::KeyspaceNotify {
            db: 0,
            channel: bs("__keyspace@0__:l:phantom"),
            key: bs("l:phantom"),
            event: bs("lpush"),
        },
    )));
    assert!(
        phantom_ks
            .violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility" && v.message.contains("l:phantom")),
        "phantom KeyspaceNotify must fail NoLostVisibility: {:?}",
        phantom_ks.violations
    );

    // Negative control 2: key only mutated AFTER FULLRESYNC primary_initial_offset (50_000 > 46_222).
    let after_sync = run_case(Some(se_rec(
        3,
        1_520_000,
        "obs_ks",
        "n2",
        "obs1",
        SideEffectKind::KeyspaceNotify {
            db: 0,
            channel: bs("__keyspace@0__:l:after"),
            key: bs("l:after"),
            event: bs("lpush"),
        },
    )));
    assert!(
        after_sync
            .violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility" && v.message.contains("l:after")),
        "post-FULLRESYNC primary mutation must NOT corroborate replica KeyspaceNotify: {:?}",
        after_sync.violations
    );

    // Negative control 3: phantom TrackingInvalidation key.
    let phantom_trk = run_case(Some(se_rec(
        3,
        1_520_000,
        "obs_trk",
        "n2",
        "obs2",
        SideEffectKind::TrackingInvalidation {
            mode: TrackingInvalidationMode::Bcast,
            flush: false,
            keys: Some(vec![bs("l:phantom")]),
        },
    )));
    assert!(
        phantom_trk
            .violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility" && v.message.contains("l:phantom")),
        "phantom TrackingInvalidation must fail NoLostVisibility: {:?}",
        phantom_trk.violations
    );
}

#[test]
fn no_lost_visibility_monitor_preexisting_conn_cannot_steal_later_setname_conn_op() {
    // Regression for wave3d replication_adversarial_load seed_510030:
    // An unmapped pre-existing connection (`c12`, whose `CLIENT SETNAME` predated `MONITOR`) runs
    // a 0-returning `UNLINK set:2` (no EU) at `recv_us=4_362_000`. A newly-opened connection
    // (`c57`, whose `CLIENT SETNAME dst:c57` appears later in the same observer segment) invokes a
    // mutating `UNLINK set:2` (`EU t_us=4_364_000 <= 4_362_000 + 5_000`). Pre-populating
    // `claimed_conns` per observer segment prevents `c12`'s frame from stealing `c57`'s EU op.
    let run_case = |include_c12_op: bool| {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    4_363_000,
                    MutateCause::Client,
                    Some("c9"),
                    Some(1),
                    0,
                    &["SADD", "set:2", "m1"],
                    None,
                ),
                mutate_rec(
                    "n1",
                    1,
                    3,
                    4_364_000,
                    MutateCause::Client,
                    Some("c57"),
                    Some(8),
                    0,
                    &["UNLINK", "set:2"],
                    None,
                ),
            ],
        );
        let mut ops = vec![
            ok_op(
                1,
                "n1",
                "c9",
                1,
                0,
                4_362_500,
                4_363_500,
                &["SADD", "set:2", "m1"],
                resp_int(1),
            ),
            ok_op(
                1016,
                "n1",
                "c57",
                8,
                0,
                4_362_000,
                4_374_000,
                &["UNLINK", "set:2"],
                resp_int(1),
            ),
        ];
        if include_c12_op {
            ops.push(ok_op(
                704,
                "n1",
                "c12",
                15,
                0,
                3_775_000,
                4_362_000,
                &["UNLINK", "set:2"],
                resp_int(0),
            ));
        }
        write_jsonl(&dir.path().join("client_history.jsonl"), &ops);
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                se_rec(
                    1336,
                    4_362_000,
                    "obs_monitor",
                    "n1",
                    "obs4",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684804.352000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:48103".to_owned(),
                        argv: vec![bs("UNLINK"), bs("set:2")],
                    },
                ),
                se_rec(
                    1430,
                    4_362_000,
                    "obs_monitor",
                    "n1",
                    "obs4",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684804.352000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:29248".to_owned(),
                        argv: vec![bs("CLIENT"), bs("SETNAME"), bs("dst:c57")],
                    },
                ),
                se_rec(
                    1728,
                    4_374_000,
                    "obs_monitor",
                    "n1",
                    "obs4",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684804.364000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:29248".to_owned(),
                        argv: vec![bs("UNLINK"), bs("set:2")],
                    },
                ),
            ],
        );
        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    let clean = run_case(true);
    let clean_nlv: Vec<_> = clean
        .violations
        .iter()
        .filter(|v| v.invariant == "NoLostVisibility")
        .collect();
    assert!(
        clean_nlv.is_empty(),
        "pre-existing c12 UNLINK no-op must not steal c57's mutating UNLINK: {clean_nlv:?}"
    );

    // Negative control: if c12 never sent `UNLINK set:2`, seq=1336 is a genuine phantom frame!
    let phantom = run_case(false);
    assert!(
        phantom
            .violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility" && v.message.contains("seq=1336")),
        "unmatched phantom MONITOR frame from unmapped addr must still fail: {:?}",
        phantom.violations
    );
}

#[test]
fn dual_port_tls_addr_collision_does_not_clobber_worker_monitor_binding() {
    // Regression for dual-port TLS runs (plaintext 6379 + TLS 6380): a director `adm*` or
    // observer `obs*` socket on port 6379 can simultaneously share the exact same client
    // ephemeral `ip:port` as an active TLS worker `c*` on port 6380. Because `MONITOR` omits
    // the server port, `CLIENT SETNAME dst:adm2` / `dst:obs8` must not overwrite `c32`'s
    // `client_addr` binding, while a genuine phantom frame from that address must still fail.
    let run_case = |include_c32_op: bool| {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        let mut trace_recs = vec![boot_rec(
            "n1",
            1,
            1,
            100_000,
            NodeRole::Primary,
            REPLID_1,
            0,
        )];
        if include_c32_op {
            trace_recs.push(mutate_rec(
                "n1",
                1,
                2,
                7_740_000,
                MutateCause::Client,
                Some("c32"),
                Some(35),
                1,
                &["SET", "s:3", "v3249"],
                None,
            ));
        }
        write_jsonl(&dir.path().join("traces/n1/node_trace.jsonl"), &trace_recs);
        let mut ops = vec![ok_op(
            3627,
            "n1",
            "obs8",
            10,
            1,
            7_745_000,
            7_755_000,
            &["GET", "s:3"],
            RespValue::Bulk { val: bs("v3249") },
        )];
        if include_c32_op {
            ops.push(ok_op(
                3249,
                "n1",
                "c32",
                35,
                1,
                7_736_000,
                7_750_000,
                &["SET", "s:3", "v3249"],
                status_ok(),
            ));
        }
        write_jsonl(&dir.path().join("client_history.jsonl"), &ops);
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                se_rec(
                    4014,
                    7_276_000,
                    "obs_monitor",
                    "n1",
                    "obs6",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684807.276000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:31869".to_owned(),
                        argv: vec![bs("CLIENT"), bs("SETNAME"), bs("dst:c32")],
                    },
                ),
                // Director on port 6379 collides with c32's ephemeral port 31869.
                se_rec(
                    4545,
                    7_709_000,
                    "obs_monitor",
                    "n1",
                    "obs6",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684807.709000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:31869".to_owned(),
                        argv: vec![bs("CLIENT"), bs("SETNAME"), bs("dst:adm2")],
                    },
                ),
                // Auxiliary observer on port 6379 also collides with port 31869.
                se_rec(
                    4550,
                    7_720_000,
                    "obs_monitor",
                    "n1",
                    "obs6",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684807.720000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:31869".to_owned(),
                        argv: vec![bs("CLIENT"), bs("SETNAME"), bs("dst:obs8")],
                    },
                ),
                se_rec(
                    4563,
                    7_750_000,
                    "obs_monitor",
                    "n1",
                    "obs6",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684807.750000".to_owned(),
                        db: 1,
                        client_addr: "11.0.0.10:31869".to_owned(),
                        argv: vec![bs("SET"), bs("s:3"), bs("v3249")],
                    },
                ),
                se_rec(
                    4564,
                    7_755_000,
                    "obs_monitor",
                    "n1",
                    "obs6",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684807.755000".to_owned(),
                        db: 1,
                        client_addr: "11.0.0.10:31869".to_owned(),
                        argv: vec![bs("GET"), bs("s:3")],
                    },
                ),
            ],
        );
        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    let clean = run_case(true);
    let clean_nlv: Vec<_> = clean
        .violations
        .iter()
        .filter(|v| v.invariant == "NoLostVisibility")
        .collect();
    assert!(
        clean_nlv.is_empty(),
        "concurrent adm*/obs* on same ephemeral port must not clobber TLS worker c32: {clean_nlv:?}"
    );

    let phantom = run_case(false);
    assert!(
        phantom
            .violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility" && v.message.contains("seq=4563")),
        "unmatched SET on collided addr must still fail when c32 never sent it: {:?}",
        phantom.violations
    );
}

#[test]
fn monitor_conn_id_change_resets_stale_addr_binding_and_preserves_same_segment_pinning() {
    // Regression for Series 5 Batch 11 seed_10152:
    // 1. When a MONITOR observer reconnects (`conn_id` changes from `obs34` -> `obs77`), any
    //    `client_addr -> conn_id` binding learned on `obs34` (e.g. `11.0.0.10:36519 -> obs35` or
    //    `c1`) becomes stale if the client socket closed and a new worker `c280` reused that
    //    ephemeral port during the reconnect gap. Resetting segment state on `conn_id` change
    //    (even when no explicit `ObserverDisconnect` was recorded) allows `c280` to match.
    // 2. Within the same segment on a dual-port TLS server, an `aux_conn` binding (`obs35`) with
    //    `worker_conn == None` must not block an unclaimed pre-existing TLS worker `c280`.
    // 3. Negative controls: (a) a genuine phantom frame after reconnect MUST still fail, and
    //    (b) within the SAME monitor segment, an explicit `worker_conn = c1` binding MUST still
    //    prevent stealing an op executed by a different worker `c280`.
    #[derive(Clone, Copy)]
    enum Mode {
        ReconnectAfterAuxReuse,
        ReconnectAfterWorkerReuse,
        SameSegmentAuxWithPreexistingWorker,
        NegativePhantomAfterReconnect,
        NegativeSameSegmentWrongWorkerPin,
    }

    let run_case = |mode: Mode| {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );
        let include_c280_op = !matches!(mode, Mode::NegativePhantomAfterReconnect);
        let mut trace_recs = vec![boot_rec(
            "n1",
            1,
            1,
            100_000,
            NodeRole::Primary,
            REPLID_1,
            0,
        )];
        if include_c280_op {
            trace_recs.push(mutate_rec(
                "n1",
                1,
                2,
                6_763_000,
                MutateCause::Client,
                Some("c280"),
                Some(3),
                1,
                &["SET", "s:0", "v280"],
                None,
            ));
        }
        write_jsonl(&dir.path().join("traces/n1/node_trace.jsonl"), &trace_recs);

        let mut ops = Vec::new();
        if include_c280_op {
            ops.push(ok_op(
                3797,
                "n1",
                "c280",
                3,
                1,
                6_743_000,
                6_775_000,
                &["SET", "s:0", "v280"],
                status_ok(),
            ));
        }
        write_jsonl(&dir.path().join("client_history.jsonl"), &ops);

        let first_mon_conn = match mode {
            Mode::SameSegmentAuxWithPreexistingWorker | Mode::NegativeSameSegmentWrongWorkerPin => {
                "obs77"
            }
            _ => "obs34",
        };
        let first_setname = match mode {
            Mode::ReconnectAfterWorkerReuse | Mode::NegativeSameSegmentWrongWorkerPin => "dst:c1",
            _ => "dst:obs35",
        };
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                se_rec(
                    3656,
                    5_713_000,
                    "obs_monitor",
                    "n1",
                    first_mon_conn,
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684805.701000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:36519".to_owned(),
                        argv: vec![bs("CLIENT"), bs("SETNAME"), bs(first_setname)],
                    },
                ),
                se_rec(
                    4263,
                    6_775_000,
                    "obs_monitor",
                    "n1",
                    "obs77",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684806.763000".to_owned(),
                        db: 1,
                        client_addr: "11.0.0.10:36519".to_owned(),
                        argv: vec![bs("SET"), bs("s:0"), bs("v280")],
                    },
                ),
            ],
        );
        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    for (label, mode) in [
        (
            "reconnect after aux port reuse",
            Mode::ReconnectAfterAuxReuse,
        ),
        (
            "reconnect after worker port reuse",
            Mode::ReconnectAfterWorkerReuse,
        ),
        (
            "same-segment aux_conn with unclaimed pre-existing TLS worker",
            Mode::SameSegmentAuxWithPreexistingWorker,
        ),
    ] {
        let rep = run_case(mode);
        let nlv: Vec<_> = rep
            .violations
            .iter()
            .filter(|v| v.invariant == "NoLostVisibility")
            .collect();
        assert!(nlv.is_empty(), "{label} must pass: {nlv:?}");
    }

    let phantom = run_case(Mode::NegativePhantomAfterReconnect);
    assert!(
        phantom
            .violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility" && v.message.contains("seq=4263")),
        "phantom MONITOR frame after reconnect must still fail: {:?}",
        phantom.violations
    );

    let wrong_pin = run_case(Mode::NegativeSameSegmentWrongWorkerPin);
    assert!(
        wrong_pin
            .violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility" && v.message.contains("seq=4263")),
        "same-segment worker_conn pinning must still reject mismatched worker op: {:?}",
        wrong_pin.violations
    );

    // Negative control / cross-steal regression (Series 5 Batch 11 seed_10152 follow-up):
    // When `c298` is pinned (`worker_conn = Some("c298"), aux_conn = None`), it must NEVER
    // steal an identical `GET bin:0` op belonging to an unclaimed pre-existing `ScanPttlReader`
    // (`obs72`, which connected before `obs77`), leaving `obs72`'s own MONITOR frame unmatched.
    {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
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
        // `obs72`'s op appears BEFORE `c298`'s op in `client_history.jsonl`.
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                ok_op(
                    9240,
                    "n1",
                    "obs72",
                    1710,
                    0,
                    10_206_951,
                    10_231_257,
                    &["GET", "bin:0"],
                    RespValue::Nil,
                ),
                ok_op(
                    9197,
                    "n1",
                    "c298",
                    44,
                    0,
                    10_197_846,
                    11_838_829,
                    &["GET", "bin:0"],
                    RespValue::Nil,
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                se_rec(
                    4171,
                    6_581_856,
                    "obs_monitor",
                    "n1",
                    "obs71",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684806.580000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:15160".to_owned(),
                        argv: vec![bs("CLIENT"), bs("SETNAME"), bs("dst:obs72")],
                    },
                ),
                se_rec(
                    5083,
                    7_503_556,
                    "obs_monitor",
                    "n1",
                    "obs77",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684807.503000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:30778".to_owned(),
                        argv: vec![bs("CLIENT"), bs("SETNAME"), bs("dst:c298")],
                    },
                ),
                se_rec(
                    11056,
                    10_220_455,
                    "obs_monitor",
                    "n1",
                    "obs77",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684810.210000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:30778".to_owned(),
                        argv: vec![bs("GET"), bs("bin:0")],
                    },
                ),
                se_rec(
                    11101,
                    10_230_357,
                    "obs_monitor",
                    "n1",
                    "obs77",
                    SideEffectKind::Monitor {
                        server_ts_raw: "946684810.218000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:15160".to_owned(),
                        argv: vec![bs("GET"), bs("bin:0")],
                    },
                ),
            ],
        );
        let rep = check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap();
        let nlv: Vec<_> = rep
            .violations
            .iter()
            .filter(|v| v.invariant == "NoLostVisibility")
            .collect();
        assert!(
            nlv.is_empty(),
            "pinned worker c298 must not steal unclaimed obs72 GET op: {nlv:?}"
        );
    }
}

#[test]
fn lua_monitor_xreadgroup_nil_does_not_steal_later_xautoclaim_xclaim() {
    // Regression for `replication_adversarial_load/seed_10128` (`op_id=2732` on `n1`):
    // inside an `Ok` dynamic `EVAL`, `out[1]` (`XREADGROUP ... c2 ... STREAMS st:0 >`) returned
    // `Nil` (emitting zero EU records) while `out[4]` (`XAUTOCLAIM st:0 g0 c0 ...`) emitted
    // `XCLAIM st:0 g0 c0 ...`. `XREADGROUP` must NOT consume `XAUTOCLAIM`'s `XCLAIM` record:
    // 1. Positive (different consumer, exact seed_10128 shape): `XREADGROUP(c2)->Nil`, `XADD`,
    //    `MGET`, `XAUTOCLAIM(c0)->claimed` -> 0 `NoLostVisibility` violations.
    // 2. Positive (same consumer): `XREADGROUP(c0)->Nil`, `XAUTOCLAIM(c0)->claimed` -> 0
    //    `NoLostVisibility` violations because `Nil` reply cannot match `XCLAIM`.
    // 3. Negative control: `XREADGROUP(c2)` returns 1 delivered entry while the EU omits `c2`'s
    //    `XCLAIM` (containing only `c0`'s `XCLAIM`) -> MUST emit a `NoLostVisibility` violation.
    let run_case = |xrg_consumer: &str, xrg_reply: RespValue, include_xadd: bool| {
        let dir = TempDir::new().unwrap();
        build_skeleton(
            dir.path(),
            TopologyMode::Standalone,
            &[("n1", InitialRole::Primary, None)],
        );

        let mut trace_recs = vec![
            boot_rec("n1", 1, 1, 100_000, NodeRole::Primary, REPLID_1, 0),
            mutate_rec(
                "n1",
                1,
                2,
                200_000,
                MutateCause::Client,
                Some("c1"),
                Some(1),
                0,
                &["XADD", "st:0", "1-0", "f", "v1"],
                None,
            ),
            mutate_rec(
                "n1",
                1,
                3,
                300_000,
                MutateCause::Client,
                Some("c1"),
                Some(2),
                0,
                &["XGROUP", "CREATE", "st:0", "g0", "0-0"],
                None,
            ),
            mutate_rec(
                "n1",
                1,
                4,
                400_000,
                MutateCause::Client,
                Some("c1"),
                Some(3),
                0,
                &[
                    "XCLAIM",
                    "st:0",
                    "g0",
                    "c1",
                    "0",
                    "1-0",
                    "TIME",
                    "946684800400",
                    "RETRYCOUNT",
                    "1",
                    "FORCE",
                    "JUSTID",
                    "LASTID",
                    "1-0",
                ],
                None,
            ),
            mutate_rec(
                "n1",
                1,
                5,
                450_000,
                MutateCause::Client,
                Some("c1"),
                Some(4),
                0,
                &["XGROUP", "CREATECONSUMER", "st:0", "g0", xrg_consumer],
                None,
            ),
        ];

        // Multi-record EU for the dynamic EVAL (`wire_seq = 5`).
        let mut tx_idx = 0u32;
        let mut seq = 6u64;
        if include_xadd {
            trace_recs.push(NodeTraceRecord {
                node_id: "n1".to_owned(),
                boot_id: 1,
                seq,
                t_us: 600_000,
                wall_ms: wall_ms(600_000),
                payload: NodeTracePayload::Mutate(MutateRecord {
                    conn_id: Some("c1".to_owned()),
                    wire_seq: Some(5),
                    tx_index: tx_idx,
                    cause: MutateCause::Client,
                    db: 0,
                    slot: -1,
                    argv: vec![bs("XADD"), bs("st:0"), bs("2-0"), bs("f"), bs("v2")],
                    aof: None,
                    repl: None,
                    migration_job: None,
                }),
            });
            tx_idx += 1;
            seq += 1;
        }
        trace_recs.push(NodeTraceRecord {
            node_id: "n1".to_owned(),
            boot_id: 1,
            seq,
            t_us: 600_000,
            wall_ms: wall_ms(600_000),
            payload: NodeTracePayload::Mutate(MutateRecord {
                conn_id: Some("c1".to_owned()),
                wire_seq: Some(5),
                tx_index: tx_idx,
                cause: MutateCause::Client,
                db: 0,
                slot: -1,
                argv: vec![
                    bs("XCLAIM"),
                    bs("st:0"),
                    bs("g0"),
                    bs("c0"),
                    bs("0"),
                    bs("1-0"),
                    bs("TIME"),
                    bs("946684800600"),
                    bs("RETRYCOUNT"),
                    bs("2"),
                    bs("FORCE"),
                    bs("JUSTID"),
                    bs("LASTID"),
                    bs("1-0"),
                ],
                aof: None,
                repl: None,
                migration_job: None,
            }),
        });
        write_jsonl(&dir.path().join("traces/n1/node_trace.jsonl"), &trace_recs);

        let (script, eval_argv_owned): (String, Vec<String>) = if include_xadd {
            let s = "--dst_dyn:pcall\n\
                     local out = {}\n\
                     out[1] = server.pcall('XREADGROUP', ARGV[1], ARGV[2], ARGV[3], ARGV[4], ARGV[5], ARGV[6], KEYS[1], ARGV[7])\n\
                     out[2] = server.pcall('XADD', KEYS[1], ARGV[8], ARGV[9], ARGV[10])\n\
                     out[3] = server.pcall('MGET', KEYS[2])\n\
                     out[4] = server.pcall('XAUTOCLAIM', KEYS[1], ARGV[2], ARGV[11], ARGV[12], ARGV[13], ARGV[4], ARGV[5], ARGV[14])\n\
                     return out"
                .to_owned();
            let argv = vec![
                "EVAL".to_owned(),
                s.clone(),
                "2".to_owned(),
                "st:0".to_owned(),
                "k:0".to_owned(),
                "GROUP".to_owned(),
                "g0".to_owned(),
                xrg_consumer.to_owned(),
                "COUNT".to_owned(),
                "1".to_owned(),
                "STREAMS".to_owned(),
                ">".to_owned(),
                "*".to_owned(),
                "f".to_owned(),
                "v2".to_owned(),
                "c0".to_owned(),
                "0".to_owned(),
                "0-0".to_owned(),
                "JUSTID".to_owned(),
            ];
            (s, argv)
        } else {
            let s = "--dst_dyn:pcall\n\
                     local out = {}\n\
                     out[1] = server.pcall('XREADGROUP', ARGV[1], ARGV[2], ARGV[3], ARGV[4], ARGV[5], ARGV[6], KEYS[1], ARGV[7])\n\
                     out[2] = server.pcall('XAUTOCLAIM', KEYS[1], ARGV[2], ARGV[8], ARGV[9], ARGV[10], ARGV[4], ARGV[5], ARGV[11])\n\
                     return out"
                .to_owned();
            let argv = vec![
                "EVAL".to_owned(),
                s.clone(),
                "1".to_owned(),
                "st:0".to_owned(),
                "GROUP".to_owned(),
                "g0".to_owned(),
                xrg_consumer.to_owned(),
                "COUNT".to_owned(),
                "1".to_owned(),
                "STREAMS".to_owned(),
                ">".to_owned(),
                "c0".to_owned(),
                "0".to_owned(),
                "0-0".to_owned(),
                "JUSTID".to_owned(),
            ];
            (s, argv)
        };
        let eval_argv_refs: Vec<&str> = eval_argv_owned.iter().map(String::as_str).collect();
        let eval_argv_bs: Vec<ByteStr> = eval_argv_refs.iter().map(|s| bs(s)).collect();
        let _ = script;
        let xac_reply = RespValue::Array {
            elements: vec![
                RespValue::Bulk { val: bs("0-0") },
                RespValue::Array {
                    elements: vec![RespValue::Bulk { val: bs("1-0") }],
                },
                RespValue::Array { elements: vec![] },
            ],
        };
        let eval_reply = if include_xadd {
            RespValue::Array {
                elements: vec![
                    xrg_reply,
                    RespValue::Bulk { val: bs("2-0") },
                    RespValue::Array {
                        elements: vec![RespValue::Nil],
                    },
                    xac_reply,
                ],
            }
        } else {
            RespValue::Array {
                elements: vec![xrg_reply, xac_reply],
            }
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
                    190_000,
                    210_000,
                    &["XADD", "st:0", "1-0", "f", "v1"],
                    RespValue::Bulk { val: bs("1-0") },
                ),
                ok_op(
                    2,
                    "n1",
                    "c1",
                    2,
                    0,
                    290_000,
                    310_000,
                    &["XGROUP", "CREATE", "st:0", "g0", "0-0"],
                    RespValue::Status { val: bs("OK") },
                ),
                ok_op(
                    3,
                    "n1",
                    "c1",
                    3,
                    0,
                    390_000,
                    410_000,
                    &["XREADGROUP", "GROUP", "g0", "c1", "STREAMS", "st:0", ">"],
                    RespValue::Array {
                        elements: vec![RespValue::Array {
                            elements: vec![
                                RespValue::Bulk { val: bs("st:0") },
                                RespValue::Array {
                                    elements: vec![RespValue::Array {
                                        elements: vec![
                                            RespValue::Bulk { val: bs("1-0") },
                                            RespValue::Array {
                                                elements: vec![
                                                    RespValue::Bulk { val: bs("f") },
                                                    RespValue::Bulk { val: bs("v1") },
                                                ],
                                            },
                                        ],
                                    }],
                                },
                            ],
                        }],
                    },
                ),
                ok_op(
                    4,
                    "n1",
                    "c1",
                    4,
                    0,
                    440_000,
                    460_000,
                    &["XGROUP", "CREATECONSUMER", "st:0", "g0", xrg_consumer],
                    RespValue::Int { val: 1 },
                ),
                ok_op(
                    5,
                    "n1",
                    "c1",
                    5,
                    0,
                    590_000,
                    610_000,
                    &eval_argv_refs,
                    eval_reply,
                ),
            ],
        );

        let mut se_recs = vec![
            se_rec(
                1,
                550_000,
                "obs_mon",
                "n1",
                "m1",
                SideEffectKind::Monitor {
                    server_ts_raw: "946684800.550000".to_owned(),
                    db: 0,
                    client_addr: "127.0.0.1:41000".to_owned(),
                    argv: vec![bs("CLIENT"), bs("SETNAME"), bs("dst:c1")],
                },
            ),
            se_rec(
                2,
                600_000,
                "obs_mon",
                "n1",
                "m1",
                SideEffectKind::Monitor {
                    server_ts_raw: "946684800.600000".to_owned(),
                    db: 0,
                    client_addr: "127.0.0.1:41000".to_owned(),
                    argv: eval_argv_bs,
                },
            ),
            se_rec(
                3,
                600_100,
                "obs_mon",
                "n1",
                "m1",
                SideEffectKind::Monitor {
                    server_ts_raw: "946684800.600100".to_owned(),
                    db: 0,
                    client_addr: "lua".to_owned(),
                    argv: vec![
                        bs("XREADGROUP"),
                        bs("GROUP"),
                        bs("g0"),
                        bs(xrg_consumer),
                        bs("COUNT"),
                        bs("1"),
                        bs("STREAMS"),
                        bs("st:0"),
                        bs(">"),
                    ],
                },
            ),
        ];
        let mut se_seq = 4u64;
        if include_xadd {
            se_recs.push(se_rec(
                se_seq,
                600_200,
                "obs_mon",
                "n1",
                "m1",
                SideEffectKind::Monitor {
                    server_ts_raw: "946684800.600200".to_owned(),
                    db: 0,
                    client_addr: "lua".to_owned(),
                    argv: vec![bs("XADD"), bs("st:0"), bs("*"), bs("f"), bs("v2")],
                },
            ));
            se_seq += 1;
            se_recs.push(se_rec(
                se_seq,
                600_300,
                "obs_mon",
                "n1",
                "m1",
                SideEffectKind::Monitor {
                    server_ts_raw: "946684800.600300".to_owned(),
                    db: 0,
                    client_addr: "lua".to_owned(),
                    argv: vec![bs("MGET"), bs("k:0")],
                },
            ));
            se_seq += 1;
        }
        se_recs.push(se_rec(
            se_seq,
            600_400,
            "obs_mon",
            "n1",
            "m1",
            SideEffectKind::Monitor {
                server_ts_raw: "946684800.600400".to_owned(),
                db: 0,
                client_addr: "lua".to_owned(),
                argv: vec![
                    bs("XAUTOCLAIM"),
                    bs("st:0"),
                    bs("g0"),
                    bs("c0"),
                    bs("0"),
                    bs("0-0"),
                    bs("COUNT"),
                    bs("1"),
                    bs("JUSTID"),
                ],
            },
        ));
        write_jsonl(&dir.path().join("side_effects.jsonl"), &se_recs);

        check_run_dir(dir.path(), &stock_cfg(), &PluginRegistry::new()).unwrap()
    };

    // 1. Positive (exact seed_10128 shape): XREADGROUP(c2)->Nil must not steal XAUTOCLAIM(c0)'s XCLAIM.
    let rep1 = run_case("c2", RespValue::Nil, true);
    assert!(
        rep1.violations.is_empty(),
        "seed_10128 XREADGROUP(c2)->Nil + XAUTOCLAIM(c0) must produce 0 violations: {:?}",
        rep1.violations
    );

    // 2. Positive (same consumer): XREADGROUP(c0)->Nil must not steal XAUTOCLAIM(c0)'s XCLAIM.
    let rep2 = run_case("c0", RespValue::Nil, false);
    assert!(
        rep2.violations.is_empty(),
        "same-consumer XREADGROUP(c0)->Nil + XAUTOCLAIM(c0) must produce 0 violations: {:?}",
        rep2.violations
    );

    // 3. Negative control: XREADGROUP(c2) claimed a stream entry without a matching XCLAIM(c2) in the EU.
    let non_empty_xrg_reply = RespValue::Array {
        elements: vec![RespValue::Array {
            elements: vec![
                RespValue::Bulk { val: bs("st:0") },
                RespValue::Array {
                    elements: vec![RespValue::Array {
                        elements: vec![
                            RespValue::Bulk { val: bs("2-0") },
                            RespValue::Array {
                                elements: vec![
                                    RespValue::Bulk { val: bs("f") },
                                    RespValue::Bulk { val: bs("v2") },
                                ],
                            },
                        ],
                    }],
                },
            ],
        }],
    };
    let rep3 = run_case("c2", non_empty_xrg_reply, false);
    let nlv3: Vec<_> = rep3
        .violations
        .iter()
        .filter(|v| v.invariant == "NoLostVisibility")
        .collect();
    assert!(
        nlv3.iter().any(|v| v
            .message
            .contains("uncommitted/phantom [lua] command `XREADGROUP`")),
        "missing XCLAIM(c2) for non-empty XREADGROUP(c2) must trip NoLostVisibility: {nlv3:?}"
    );
}
