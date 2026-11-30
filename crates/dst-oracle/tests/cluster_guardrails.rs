// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Adversarial guardrail tests for Series 3 Valkey Cluster invariants
//! (`ClusterConfigDurability`, `ClusterSlotConsistency`, `SlotMigrationIntegrity`,
//! `parse_nodes_conf`, and Cluster `RecoveryLiveness`).

use dst_oracle::snapshot_verifier::parse_nodes_conf;
use dst_oracle::{check_run_dir, OracleConfig, PluginRegistry};
use dst_schema::{
    BootMode, BootstrapSpec, ByteStr, ClientHistoryRecord, ClientNodeEndpoint, ClientOutcome,
    ClientTrackingMode, CrashPolicy, DurableFileEntry, ExplicitOpStep, ExplicitWorkerScript,
    FaultSchedule, InitialRole, LifecycleEvent, MutateCause, MutateRecord, NodeRole, NodeRoleHint,
    NodeSampleRecord, NodeTracePayload, NodeTraceRecord, PreExecErrorRules, PreloadHashTagMode,
    PreloadSpec, QuiesceEnvelope, RedirectMode, RedirectPolicy, RespProtocolVersion, RespValue,
    ServerNodeSpec, SimDiskEndpointSpec, SimDiskEventRecord, SimDiskOp, SimDiskPhase, TopologyMode,
    TopologySpec, TraceAofState, WorkloadSpec, WorkloadTiming,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

const CID_1: &str = "1111111111111111111111111111111111111111";
const CID_2: &str = "2222222222222222222222222222222222222222";
const CID_3: &str = "3333333333333333333333333333333333333333";
const JOB_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ZERO_REPLID: &str = "0000000000000000000000000000000000000000";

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

fn cluster_run_skeleton(dir: &Path, node_ids: &[&str]) {
    let mut wl_nodes = Vec::new();
    let mut topo_nodes = Vec::new();
    for (idx, &nid) in node_ids.iter().enumerate() {
        let ip = format!("11.0.0.{}", idx + 1);
        wl_nodes.push(ClientNodeEndpoint {
            node_id: nid.to_owned(),
            ip: ip.clone(),
            port: 6379,
            tls_port: None,
            role_hint: NodeRoleHint::Primary,
        });
        let mut cfg = BTreeMap::new();
        cfg.insert("cluster-enabled".to_owned(), vec!["yes".to_owned()]);
        cfg.insert("appendonly".to_owned(), vec!["yes".to_owned()]);
        cfg.insert("appendfsync".to_owned(), vec!["always".to_owned()]);
        cfg.insert("save".to_owned(), vec!["".to_owned()]);
        topo_nodes.push(ServerNodeSpec {
            node_id: nid.to_owned(),
            ip,
            port: 6379,
            cluster_bus_port: Some(16379),
            bandwidth_mbps: 1000,
            initial_role: InitialRole::Primary,
            initial_primary_node: None,
            initial_slots: None,
            simdisk_enabled: true,
            auto_restart_ms: Some(200),
            valkey_config: cfg,
        });
    }

    let workload = WorkloadSpec {
        schema_version: 1,
        seed: 9001,
        suite: "cluster_guardrail".to_owned(),
        timing: WorkloadTiming {
            start_ms: 1000,
            fault_start_ms: 2500,
            fault_stop_ms: 4000,
            stop_time_ms: 7000,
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
            target_node: node_ids[0].to_owned(),
            protocol: RespProtocolVersion::Resp2,
            tracking: ClientTrackingMode::Off,
            steps: vec![ExplicitOpStep::WaitUntilUs { t_us: 100 }],
        }]),
    };

    let schedule = FaultSchedule {
        schema_version: 1,
        seed: 9001,
        scenario: "cluster_guardrail".to_owned(),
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
            fault_stop_ms: 4000,
            settle_ms: 400,
            quiesce_lead_ms: 300,
            liveness_bound_ms: 1000,
            liveness_sustain_ms: 500,
            stop_time_ms: 7000,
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
    write_jsonl::<ClientHistoryRecord>(&dir.join("client_history.jsonl"), &[]);
    write_jsonl::<SimDiskEventRecord>(&dir.join("simdisk_history.jsonl"), &[]);
    write_jsonl::<NodeSampleRecord>(&dir.join("node_samples.jsonl"), &[]);
}

fn boot_rec(node_id: &str, boot_id: u32, seq: u64, t_us: u64, replid: &str) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq,
        t_us,
        wall_ms: 946_684_800_000 + (t_us / 1000) as i64,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            schema_version: (seq == 1).then_some(1),
            mode: BootMode::Empty,
            run_id: format!("run-{node_id}-{boot_id}"),
            role: NodeRole::Primary,
            aof_state: TraceAofState::On,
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
    cur_epoch: u64,
    cfg_epoch: u64,
    myself_id: &str,
    owned_slots: Vec<(u16, u16)>,
    use_bio: bool,
    do_fsync: bool,
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: node_id.to_owned(),
        boot_id,
        seq,
        t_us,
        wall_ms: 946_684_800_000 + (t_us / 1000) as i64,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::ClusterConfig {
            current_epoch: cur_epoch,
            config_epoch: cfg_epoch,
            myself_id: myself_id.to_owned(),
            role: NodeRole::Primary,
            primary_id: None,
            owned_slots,
            importing_slots: vec![],
            exporting_slots: vec![],
            use_bio,
            do_fsync,
        }),
    }
}

fn check_no_snap(dir: &Path) -> BTreeSet<String> {
    let cfg = OracleConfig {
        valkey_bin_dir: None,
        preload_shim_dir: None,
        verify_snapshots: false,
        enabled_plugins: vec![],
    };
    let registry = PluginRegistry::new();
    let report = check_run_dir(dir, &cfg, &registry).expect("oracle check succeeds");
    report
        .violations
        .into_iter()
        .map(|v| v.invariant.to_owned())
        .collect()
}

fn disk_nodes_conf_durable(
    node_id: &str,
    seq_base: u64,
    ino: u64,
    t_us: u64,
) -> Vec<SimDiskEventRecord> {
    let tmp = format!("nodes.conf.tmp-100-{seq_base}");
    vec![
        SimDiskEventRecord {
            seq: seq_base,
            node_id: node_id.to_owned(),
            t_us: t_us - 40,
            submit_us: t_us - 40,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Open,
            inode: Some(ino),
            dir_inode: Some(1),
            path: Some(tmp.clone()),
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
            seq: seq_base + 1,
            node_id: node_id.to_owned(),
            t_us: t_us - 30,
            submit_us: t_us - 30,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Write,
            inode: Some(ino),
            dir_inode: Some(1),
            path: Some(tmp.clone()),
            old_path: None,
            write_off: Some(0),
            write_len: Some(128),
            staged_size: Some(128),
            durable_size: Some(0),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        },
        SimDiskEventRecord {
            seq: seq_base + 2,
            node_id: node_id.to_owned(),
            t_us: t_us - 20,
            submit_us: t_us - 20,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Fsync,
            inode: Some(ino),
            dir_inode: Some(1),
            path: Some(tmp.clone()),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: Some(128),
            durable_size: Some(128),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        },
        SimDiskEventRecord {
            seq: seq_base + 3,
            node_id: node_id.to_owned(),
            t_us: t_us - 10,
            submit_us: t_us - 10,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Rename,
            inode: Some(ino),
            dir_inode: Some(1),
            path: Some("nodes.conf".to_owned()),
            old_path: Some(tmp),
            write_off: None,
            write_len: None,
            staged_size: Some(128),
            durable_size: Some(128),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        },
        SimDiskEventRecord {
            seq: seq_base + 4,
            node_id: node_id.to_owned(),
            t_us: t_us - 5,
            submit_us: t_us - 5,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::FsyncDir,
            inode: Some(1),
            dir_inode: Some(1),
            path: Some(".".to_owned()),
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
    ]
}

#[test]
fn parse_nodes_conf_accepts_valid_and_rejects_truncated_or_corrupt() {
    let valid = format!(
        "{CID_1} 11.0.0.1:6379@16379 myself,master - 0 0 3 connected 0-5460 16383 [42-<-{CID_2}]\n\
         {CID_2} 11.0.0.2:6379@16379 master - 0 1000 2 connected 5461-16382\n\
         vars currentEpoch 5 lastVoteEpoch 4\n"
    );
    let parsed = parse_nodes_conf(&valid).expect("valid nodes.conf");
    assert_eq!(parsed.myself_id, CID_1);
    assert_eq!(parsed.role, NodeRole::Primary);
    assert_eq!(parsed.primary_id, None);
    assert_eq!(parsed.current_epoch, 5);
    assert_eq!(parsed.last_vote_epoch, 4);
    assert_eq!(parsed.config_epoch, 3);
    assert_eq!(parsed.owned_slots, vec![(0, 5460), (16383, 16383)]);
    assert_eq!(parsed.known_node_ids.len(), 2);

    // Truncated (missing `vars currentEpoch` trailer) must be rejected.
    let truncated = format!("{CID_1} 11.0.0.1:6379@16379 myself,master - 0 0 3 connected 0-5460\n");
    assert!(parse_nodes_conf(&truncated).is_err());

    // Malformed node id must be rejected.
    let bad_id = "deadbeef 11.0.0.1:6379@16379 myself,master - 0 0 1 connected 0-16383\nvars currentEpoch 1 lastVoteEpoch 0\n";
    assert!(parse_nodes_conf(bad_id).is_err());
}

#[test]
fn cluster_clean_three_shard_run_has_zero_violations() {
    let tmp = TempDir::new().unwrap();
    cluster_run_skeleton(tmp.path(), &["n1", "n2", "n3"]);

    write_jsonl(
        &tmp.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100, CID_1),
            cc_rec("n1", 1, 2, 500, 3, 1, CID_1, vec![(0, 5460)], false, true),
        ],
    );
    write_jsonl(
        &tmp.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100, CID_2),
            cc_rec(
                "n2",
                1,
                2,
                500,
                3,
                2,
                CID_2,
                vec![(5461, 10922)],
                false,
                true,
            ),
        ],
    );
    write_jsonl(
        &tmp.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100, CID_3),
            cc_rec(
                "n3",
                1,
                2,
                500,
                3,
                3,
                CID_3,
                vec![(10923, 16383)],
                false,
                true,
            ),
        ],
    );

    let mut disk_evs = Vec::new();
    disk_evs.extend(disk_nodes_conf_durable("n1", 1, 10, 500));
    disk_evs.extend(disk_nodes_conf_durable("n2", 6, 20, 500));
    disk_evs.extend(disk_nodes_conf_durable("n3", 11, 30, 500));
    write_jsonl(&tmp.path().join("simdisk_history.jsonl"), &disk_evs);

    let mut samples = Vec::new();
    let mut seq = 1u64;
    for nid in ["n1", "n2", "n3"] {
        for t in [5_100_000u64, 6_000_000] {
            let mut fields = BTreeMap::new();
            fields.insert("cluster_state".to_owned(), "ok".to_owned());
            fields.insert("cluster_slots_ok".to_owned(), "16384".to_owned());
            samples.push(NodeSampleRecord {
                seq,
                node_id: nid.to_owned(),
                invoke_us: t,
                t_us: t + 100,
                reachable: true,
                error: None,
                fields,
            });
            seq += 1;
        }
    }
    write_jsonl(&tmp.path().join("node_samples.jsonl"), &samples);

    let cfg = OracleConfig {
        valkey_bin_dir: None,
        preload_shim_dir: None,
        verify_snapshots: false,
        enabled_plugins: vec![],
    };
    let registry = PluginRegistry::new();
    let report = check_run_dir(tmp.path(), &cfg, &registry).expect("oracle check succeeds");
    assert!(
        report.violations.is_empty(),
        "expected 0 violations, got {:?}",
        report.violations
    );
}

#[test]
fn cluster_config_durability_catches_epoch_regression_and_unfsynced_save() {
    let tmp = TempDir::new().unwrap();
    cluster_run_skeleton(tmp.path(), &["n1", "n2", "n3"]);

    // Boot 1 saves epoch 5 synchronously with do_fsync=true, but simdisk never fsyncs nodes.conf,
    // and boot 2 reloads regressed epoch 2!
    write_jsonl(
        &tmp.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100, CID_1),
            cc_rec("n1", 1, 2, 500, 5, 5, CID_1, vec![(0, 5460)], false, true),
            boot_rec("n1", 2, 1, 1500, CID_1),
            cc_rec("n1", 2, 2, 1510, 2, 2, CID_1, vec![(0, 5460)], false, false),
        ],
    );
    write_jsonl(
        &tmp.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100, CID_2),
            cc_rec(
                "n2",
                1,
                2,
                500,
                5,
                2,
                CID_2,
                vec![(5461, 10922)],
                false,
                true,
            ),
        ],
    );
    write_jsonl(
        &tmp.path().join("traces/n3/node_trace.jsonl"),
        &[
            boot_rec("n3", 1, 1, 100, CID_3),
            cc_rec(
                "n3",
                1,
                2,
                500,
                5,
                3,
                CID_3,
                vec![(10923, 16383)],
                false,
                true,
            ),
        ],
    );

    // n2 & n3 are properly durable; n1 crashes without fsync_dir on nodes.conf!
    let mut disk_evs = Vec::new();
    disk_evs.extend(disk_nodes_conf_durable("n2", 10, 20, 500));
    disk_evs.extend(disk_nodes_conf_durable("n3", 20, 30, 500));
    disk_evs.push(SimDiskEventRecord {
        seq: 30,
        node_id: "n1".to_owned(),
        t_us: 1200,
        submit_us: 1200,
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
        durable_files: Some(vec![DurableFileEntry {
            path: "nodes.conf".to_owned(),
            inode: 99,
            size: 128,
            sha256: "00".to_owned(),
        }]),
    });
    write_jsonl(&tmp.path().join("simdisk_history.jsonl"), &disk_evs);

    let fired = check_no_snap(tmp.path());
    assert!(
        fired.contains("ClusterConfigDurability"),
        "expected ClusterConfigDurability, got {fired:?}"
    );
}

#[test]
fn cluster_slot_consistency_catches_same_epoch_split_brain_and_uncovered_slots() {
    let tmp = TempDir::new().unwrap();
    cluster_run_skeleton(tmp.path(), &["n1", "n2"]);

    // Both n1 and n2 claim slot 100 at config_epoch=4, AND slots 5000..16383 are uncovered!
    write_jsonl(
        &tmp.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100, CID_1),
            cc_rec("n1", 1, 2, 500, 4, 4, CID_1, vec![(0, 2000)], false, false),
        ],
    );
    write_jsonl(
        &tmp.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100, CID_2),
            cc_rec(
                "n2",
                1,
                2,
                500,
                4,
                4,
                CID_2,
                vec![(100, 4999)],
                false,
                false,
            ),
        ],
    );

    let fired = check_no_snap(tmp.path());
    assert!(
        fired.contains("ClusterSlotConsistency"),
        "expected ClusterSlotConsistency, got {fired:?}"
    );
}

#[test]
fn slot_migration_integrity_catches_lost_key_across_handover() {
    let tmp = TempDir::new().unwrap();
    cluster_run_skeleton(tmp.path(), &["n1", "n2"]);

    let key_a = "{a}:k1";
    let key_b = "{a}:k2";
    let slot_a = dst_oracle::kv_model::key_hash_slot(key_a.as_bytes());
    assert_eq!(
        slot_a,
        dst_oracle::kv_model::key_hash_slot(key_b.as_bytes())
    );

    // n1 initially owns all 0..16383; client writes durable key_a and key_b on n1.
    // Then n2 imports ONLY key_a (losing key_b!) and takes over slot_a at config_epoch=2.
    write_jsonl(
        &tmp.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100, CID_1),
            cc_rec("n1", 1, 2, 200, 1, 1, CID_1, vec![(0, 16383)], false, false),
            NodeTraceRecord {
                node_id: "n1".to_owned(),
                boot_id: 1,
                seq: 3,
                t_us: 400,
                wall_ms: 946_684_800_000,
                payload: NodeTracePayload::Mutate(MutateRecord {
                    tx_index: 0,
                    cause: MutateCause::Client,
                    conn_id: Some("c1".to_owned()),
                    wire_seq: Some(1),
                    db: 0,
                    slot: slot_a as i32,
                    argv: vec![
                        ByteStr::from("SET"),
                        ByteStr::from(key_a),
                        ByteStr::from("v1"),
                    ],
                    aof: None,
                    repl: None,
                    migration_job: None,
                }),
            },
            NodeTraceRecord {
                node_id: "n1".to_owned(),
                boot_id: 1,
                seq: 4,
                t_us: 500,
                wall_ms: 946_684_800_000,
                payload: NodeTracePayload::Mutate(MutateRecord {
                    tx_index: 0,
                    cause: MutateCause::Client,
                    conn_id: Some("c1".to_owned()),
                    wire_seq: Some(2),
                    db: 0,
                    slot: slot_a as i32,
                    argv: vec![
                        ByteStr::from("SET"),
                        ByteStr::from(key_b),
                        ByteStr::from("v2"),
                    ],
                    aof: None,
                    repl: None,
                    migration_job: None,
                }),
            },
            // After handover, n1 owns everything except slot_a.
            cc_rec(
                "n1",
                1,
                5,
                1200,
                2,
                1,
                CID_1,
                vec![(0, slot_a - 1), (slot_a + 1, 16383)],
                false,
                false,
            ),
        ],
    );

    write_jsonl(
        &tmp.path().join("traces/n2/node_trace.jsonl"),
        &[
            boot_rec("n2", 1, 1, 100, CID_2),
            cc_rec("n2", 1, 2, 200, 1, 0, CID_2, vec![], false, false),
            NodeTraceRecord {
                node_id: "n2".to_owned(),
                boot_id: 1,
                seq: 3,
                t_us: 900,
                wall_ms: 946_684_800_000,
                payload: NodeTracePayload::Mutate(MutateRecord {
                    tx_index: 0,
                    cause: MutateCause::SlotImport,
                    conn_id: None,
                    wire_seq: None,
                    db: 0,
                    slot: slot_a as i32,
                    argv: vec![
                        ByteStr::from("SET"),
                        ByteStr::from(key_a),
                        ByteStr::from("v1"),
                    ],
                    aof: None,
                    repl: None,
                    migration_job: Some(JOB_1.to_owned()),
                }),
            },
            cc_rec(
                "n2",
                1,
                4,
                1000,
                2,
                2,
                CID_2,
                vec![(slot_a, slot_a)],
                false,
                false,
            ),
        ],
    );

    write_jsonl(
        &tmp.path().join("client_history.jsonl"),
        &[
            ClientHistoryRecord {
                op_id: 1,
                attempt: 1,
                worker_id: 0,
                pipe_id: None,
                target_node: "n1".to_owned(),
                conn_id: "c1".to_owned(),
                wire_seq: Some(1),
                slot: Some(slot_a),
                db: 0,
                cmd: ByteStr::from("SET"),
                args: vec![ByteStr::from(key_a), ByteStr::from("v1")],
                sub_ops: None,
                outcome: ClientOutcome::Ok,
                error: None,
                reply: Some(RespValue::Status {
                    val: ByteStr::from("OK"),
                }),
                invoke_us: 350,
                complete_us: Some(450),
                disconnect_us: None,
            },
            ClientHistoryRecord {
                op_id: 2,
                attempt: 1,
                worker_id: 0,
                pipe_id: None,
                target_node: "n1".to_owned(),
                conn_id: "c1".to_owned(),
                wire_seq: Some(2),
                slot: Some(slot_a),
                db: 0,
                cmd: ByteStr::from("SET"),
                args: vec![ByteStr::from(key_b), ByteStr::from("v2")],
                sub_ops: None,
                outcome: ClientOutcome::Ok,
                error: None,
                reply: Some(RespValue::Status {
                    val: ByteStr::from("OK"),
                }),
                invoke_us: 460,
                complete_us: Some(550),
                disconnect_us: None,
            },
        ],
    );

    let fired = check_no_snap(tmp.path());
    assert!(
        fired.contains("SlotMigrationIntegrity"),
        "expected SlotMigrationIntegrity, got {fired:?}"
    );
}

#[test]
fn cluster_recovery_liveness_catches_stuck_cluster_state_fail() {
    let tmp = TempDir::new().unwrap();
    cluster_run_skeleton(tmp.path(), &["n1"]);

    write_jsonl(
        &tmp.path().join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100, CID_1),
            cc_rec("n1", 1, 2, 200, 1, 1, CID_1, vec![(0, 16383)], false, false),
        ],
    );
    let mut fields = BTreeMap::new();
    fields.insert("cluster_state".to_owned(), "fail".to_owned());
    fields.insert("cluster_slots_ok".to_owned(), "10922".to_owned());
    write_jsonl(
        &tmp.path().join("node_samples.jsonl"),
        &[
            NodeSampleRecord {
                seq: 1,
                node_id: "n1".to_owned(),
                invoke_us: 5_100_000,
                t_us: 5_100_100,
                reachable: true,
                error: None,
                fields: fields.clone(),
            },
            NodeSampleRecord {
                seq: 2,
                node_id: "n1".to_owned(),
                invoke_us: 6_000_000,
                t_us: 6_000_100,
                reachable: true,
                error: None,
                fields,
            },
        ],
    );

    let fired = check_no_snap(tmp.path());
    assert!(
        fired.contains("RecoveryLiveness"),
        "expected RecoveryLiveness, got {fired:?}"
    );
}
