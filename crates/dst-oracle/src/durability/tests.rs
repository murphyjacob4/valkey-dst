// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

use super::disk_replay::{is_replica_sync_temp_rdb, DirPubSnapshot, DiskReplayState, ReplayInode};
use super::snapshot_reconstruct::{
    collect_boot_pre_write_internal_deletes, compute_sha256_hex,
    infer_resp_base_aof_hash_expiry_cutoff,
};
use super::timeline::compute_seq_snap_durable_us;
use super::trace_parse::parse_node_trace;
use super::*;
use crate::clock::ClockModel;
use crate::kv_model::KvValue;
use crate::kv_model::{apply_propagated_argv, DbId, KvState};
use crate::loader::DiscoveredSnapshot;
use dst_schema::{
    AofAnchor, BootMode, ByteStr, ClientOutcome, CrashPolicy, DirectorEventKind, FaultAction,
    ForkPurpose, ForklessTarget, LifecycleEvent, MutateCause, NodeRole, NodeTracePayload,
    NodeTraceRecord, ReplAnchor, ServerNodeSpec, SimDiskEventRecord, SimDiskOp, SimDiskPhase,
    TraceAofState,
};
use dst_schema::{
    BootstrapSpec, ClientNodeEndpoint, DurableFileEntry, FaultSchedule, InitialRole, MutateRecord,
    NodeRoleHint, PreExecErrorRules, PreloadSpec, QuiesceEnvelope, SimDiskEndpointSpec,
    TopologyMode, TopologySpec, WorkloadSpec, WorkloadTiming,
};
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

fn resp_cmd(parts: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", parts.len()).into_bytes();
    for p in parts {
        out.extend_from_slice(format!("${}\r\n{}\r\n", p.len(), p).as_bytes());
    }
    out
}

fn base_loaded_run(appendonly: bool, extra_conf: &[(&str, &str)]) -> LoadedRun {
    let mut valkey_config: BTreeMap<String, Vec<String>> = BTreeMap::new();
    valkey_config.insert(
        "appendonly".into(),
        vec![if appendonly { "yes" } else { "no" }.into()],
    );
    valkey_config.insert("appendfsync".into(), vec!["always".into()]);
    for &(k, v) in extra_conf {
        valkey_config.insert(k.to_owned(), vec![v.to_owned()]);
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
                simdisk_enabled: true,
                auto_restart_ms: Some(100),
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
        run_dir: PathBuf::from("/tmp/synthetic-unit-run"),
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

fn mk_boot(
    boot_id: u32,
    t_us: u64,
    mode: BootMode,
    aof_state: TraceAofState,
    base: Option<&str>,
    incrs: &[&str],
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: "n1".into(),
        boot_id,
        seq: 1,
        t_us,
        wall_ms: 1_000_000 + (t_us / 1000) as i64,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            schema_version: Some(1),
            mode,
            run_id: format!("run-{boot_id}"),
            role: NodeRole::Primary,
            aof_state,
            replid: "replid-1".into(),
            repl_offset: 0,
            replid2: "0".repeat(40),
            second_replid_offset: -1,
            aof_base_file: base.map(str::to_owned),
            aof_incr_files: incrs.iter().map(|s| (*s).to_owned()).collect(),
        }),
    }
}

fn mk_mutate(
    boot_id: u32,
    seq: u64,
    t_us: u64,
    wire_seq: u64,
    argv: &[&str],
    aof: Option<(&str, u64)>,
) -> NodeTraceRecord {
    NodeTraceRecord {
        node_id: "n1".into(),
        boot_id,
        seq,
        t_us,
        wall_ms: 1_000_000 + (t_us / 1000) as i64,
        payload: NodeTracePayload::Mutate(MutateRecord {
            conn_id: Some("c1".into()),
            wire_seq: Some(wire_seq),
            tx_index: 0,
            cause: MutateCause::Client,
            db: 0,
            slot: 0,
            argv: argv.iter().map(|&s| ByteStr::from(s)).collect(),
            aof: aof.map(|(f, off)| AofAnchor {
                file: f.to_owned(),
                end_off: off,
            }),
            repl: Some(ReplAnchor {
                replid: "replid-1".into(),
                end_off: (seq as i64) * 30,
            }),
            migration_job: None,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn mk_disk(
    seq: u64,
    submit_us: u64,
    t_us: u64,
    phase: SimDiskPhase,
    op: SimDiskOp,
    inode: Option<u64>,
    dir_inode: Option<u64>,
    path: Option<&str>,
    old_path: Option<&str>,
    write_off: Option<u64>,
    write_len: Option<u64>,
    staged_size: Option<u64>,
    durable_size: Option<u64>,
    errno: i32,
) -> SimDiskEventRecord {
    SimDiskEventRecord {
        seq,
        node_id: "n1".into(),
        t_us,
        submit_us,
        phase,
        op,
        inode,
        dir_inode,
        path: path.map(str::to_owned),
        old_path: old_path.map(str::to_owned),
        write_off,
        write_len,
        staged_size,
        durable_size,
        errno,
        crash_id: None,
        crash_policy: None,
        durable_files: None,
    }
}

fn mk_crash(
    seq: u64,
    t_us: u64,
    crash_id: u32,
    policy: CrashPolicy,
    files: &[(&str, u64, u64)],
) -> SimDiskEventRecord {
    SimDiskEventRecord {
        seq,
        node_id: "n1".into(),
        t_us,
        submit_us: t_us,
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
        crash_policy: Some(policy),
        durable_files: Some(
            files
                .iter()
                .map(|&(p, ino, sz)| DurableFileEntry {
                    path: p.to_owned(),
                    inode: ino,
                    size: sz,
                    sha256: "0".repeat(64),
                })
                .collect(),
        ),
    }
}

fn mk_final(seq: u64, t_us: u64, files: &[(&str, u64, u64)]) -> SimDiskEventRecord {
    SimDiskEventRecord {
        seq,
        node_id: "n1".into(),
        t_us,
        submit_us: t_us,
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
        durable_files: Some(
            files
                .iter()
                .map(|&(p, ino, sz)| DurableFileEntry {
                    path: p.to_owned(),
                    inode: ino,
                    size: sz,
                    sha256: "0".repeat(64),
                })
                .collect(),
        ),
    }
}

fn write_snap_file(root: &TempDir, rel: &str, bytes: &[u8]) {
    let p = root.path().join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, bytes).unwrap();
}

fn fill_snap_sha256s(run: &mut LoadedRun) {
    for ev in &mut run.simdisk_events {
        let snap_id = match ev.phase {
            SimDiskPhase::Crash => format!("crash_{}", ev.crash_id.unwrap_or(1)),
            SimDiskPhase::FinalSnapshot => "final".to_owned(),
            _ => continue,
        };
        let Some(snap) = run.snapshots.get(&(ev.node_id.clone(), snap_id)) else {
            continue;
        };
        if let Some(files) = &mut ev.durable_files {
            for f in files {
                if let Ok(raw) = fs::read(snap.dir.join(&f.path)) {
                    f.sha256 = compute_sha256_hex(&raw);
                }
            }
        }
    }
}

#[test]
fn hybrid_empty_boot_base_rdb_and_fsync_dir_inode_bug_fixes() {
    // Exercises Finding #5 (empty-boot base.rdb has no SnapshotFork) and Finding #3
    // (fsync_dir commits event.inode = 2, NOT dir_inode = 1, and ignores Held records).
    let snap_dir = TempDir::new().unwrap();
    let manifest = "file appendonly.aof.1.base.rdb seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\n";
    let cmd1 = resp_cmd(&["SET", "k1", "v1"]);
    let cmd2 = resp_cmd(&["SET", "k2", "v2"]);
    let mut incr_bytes = cmd1.clone();
    incr_bytes.extend_from_slice(&cmd2);

    write_snap_file(
        &snap_dir,
        "appendonlydir/appendonly.aof.manifest",
        manifest.as_bytes(),
    );
    write_snap_file(
        &snap_dir,
        "appendonlydir/appendonly.aof.1.base.rdb",
        b"REDIS0012\xff",
    );
    write_snap_file(&snap_dir, "appendonlydir/appendonly.aof.1.incr.aof", &cmd1);

    let mut run = base_loaded_run(true, &[]);
    run.snapshots.insert(
        ("n1".into(), "crash_1".into()),
        DiscoveredSnapshot {
            node_id: "n1".into(),
            snap_id: "crash_1".into(),
            crash_id: Some(1),
            dir: snap_dir.path().to_path_buf(),
        },
    );
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(
                1,
                100,
                BootMode::Empty,
                TraceAofState::On,
                Some("appendonlydir/appendonly.aof.1.base.rdb"),
                &["appendonlydir/appendonly.aof.1.incr.aof"],
            ),
            mk_mutate(
                1,
                2,
                200,
                1,
                &["SET", "k1", "v1"],
                Some(("appendonlydir/appendonly.aof.1.incr.aof", cmd1.len() as u64)),
            ),
            mk_mutate(
                1,
                3,
                300,
                2,
                &["SET", "k2", "v2"],
                Some((
                    "appendonlydir/appendonly.aof.1.incr.aof",
                    incr_bytes.len() as u64,
                )),
            ),
        ],
    );

    let base_sz = 10u64;
    let m_sz = manifest.len() as u64;
    let c1_sz = cmd1.len() as u64;
    let c12_sz = incr_bytes.len() as u64;

    run.simdisk_events = vec![
        mk_disk(
            1,
            10,
            10,
            SimDiskPhase::Complete,
            SimDiskOp::Mkdir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            2,
            20,
            20,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(3),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.base.rdb"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            3,
            25,
            25,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(3),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.base.rdb"),
            None,
            Some(0),
            Some(base_sz),
            Some(base_sz),
            Some(0),
            0,
        ),
        mk_disk(
            4,
            30,
            30,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(3),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.base.rdb"),
            None,
            None,
            None,
            Some(base_sz),
            Some(base_sz),
            0,
        ),
        mk_disk(
            5,
            40,
            40,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            6,
            50,
            50,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            7,
            55,
            55,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            Some(0),
            Some(m_sz),
            Some(m_sz),
            Some(0),
            0,
        ),
        mk_disk(
            8,
            60,
            60,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(m_sz),
            Some(m_sz),
            0,
        ),
        // FsyncDir on appendonlydir (inode=2, parent dir_inode=1) and root (inode=1, dir_inode=1).
        mk_disk(
            9,
            70,
            70,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            10,
            80,
            80,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(1),
            Some(1),
            Some(""),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        // Write + fdatasync cmd1.
        mk_disk(
            11,
            210,
            210,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            Some(0),
            Some(c1_sz),
            Some(c1_sz),
            Some(0),
            0,
        ),
        mk_disk(
            12,
            220,
            220,
            SimDiskPhase::Held,
            SimDiskOp::Fdatasync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(c1_sz),
            Some(0),
            0,
        ),
        mk_disk(
            13,
            220,
            240,
            SimDiskPhase::Complete,
            SimDiskOp::Fdatasync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(c1_sz),
            Some(c1_sz),
            0,
        ),
        // Write cmd2, fdatasync Held when Drop crash fires (must NOT make cmd2 durable!).
        mk_disk(
            14,
            310,
            310,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            Some(c1_sz),
            Some(cmd2.len() as u64),
            Some(c12_sz),
            Some(c1_sz),
            0,
        ),
        mk_disk(
            15,
            320,
            320,
            SimDiskPhase::Held,
            SimDiskOp::Fdatasync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(c12_sz),
            Some(c1_sz),
            0,
        ),
        mk_crash(
            16,
            350,
            1,
            CrashPolicy::Drop,
            &[
                ("appendonlydir/appendonly.aof.1.base.rdb", 3, base_sz),
                ("appendonlydir/appendonly.aof.1.incr.aof", 4, c1_sz),
                ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
            ],
        ),
    ];

    fill_snap_sha256s(&mut run);
    let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res.integrity_issues.is_empty(),
        "{:?}",
        res.integrity_issues
    );
    let tl = &res.nodes["n1"];
    assert_eq!(tl.units.len(), 2);
    // cmd1 became durable at fdatasync Complete t=240 (NOT Held t=220!).
    assert_eq!(tl.units[0].durable_us, Some(240));
    // cmd2 was Held and Dropped on crash -> durable_us == None!
    assert_eq!(tl.units[1].durable_us, None);

    assert_eq!(tl.snapshots.len(), 1);
    let snap = &tl.snapshots[0];
    assert!(!snap.has_manifest_error);
    assert_eq!(
        snap.predicted_state.get(0, b"k1").map(|e| &e.value),
        Some(&KvValue::String(b"v1".to_vec()))
    );
    assert!(snap.predicted_state.get(0, b"k2").is_none());
    assert!(snap.surviving_eus.contains(&tl.units[0].id));
    assert!(!snap.surviving_eus.contains(&tl.units[1].id));
}

#[test]
fn rdb_only_bgsave_and_sync_save_cut_points() {
    let mut run = base_loaded_run(false, &[]);
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(1, 10, BootMode::Empty, TraceAofState::Off, None, &[]),
            mk_mutate(1, 2, 100, 1, &["SET", "a", "1"], None),
            NodeTraceRecord {
                node_id: "n1".into(),
                boot_id: 1,
                seq: 3,
                t_us: 150,
                wall_ms: 1_000_150,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose: ForkPurpose::Rdb,
                    child_pid: 42,
                    cut_seq: 2,
                    repl_offset: 60,
                    temp_file: Some("temp-42.rdb".into()),
                    final_file: Some("dump.rdb".into()),
                }),
            },
            mk_mutate(1, 4, 160, 2, &["SET", "b", "2"], None),
            NodeTraceRecord {
                node_id: "n1".into(),
                boot_id: 1,
                seq: 5,
                t_us: 400,
                wall_ms: 1_000_400,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::RdbSave {
                    cut_seq: 4,
                    temp_file: "temp-7.rdb".into(),
                    filename: "dump.rdb".into(),
                    req: 0,
                    rdbflags: 0,
                    repl_offset: 120,
                    ok: true,
                }),
            },
        ],
    );

    run.simdisk_events = vec![
        // BGSAVE temp-42.rdb -> fsync -> rename dump.rdb -> fsync_dir root at t=220.
        mk_disk(
            1,
            155,
            155,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(2),
            Some(1),
            Some("temp-42.rdb"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            2,
            180,
            180,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(2),
            Some(1),
            Some("temp-42.rdb"),
            None,
            Some(0),
            Some(64),
            Some(64),
            Some(0),
            0,
        ),
        mk_disk(
            3,
            200,
            200,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(2),
            Some(1),
            Some("temp-42.rdb"),
            None,
            None,
            None,
            Some(64),
            Some(64),
            0,
        ),
        mk_disk(
            4,
            210,
            210,
            SimDiskPhase::Complete,
            SimDiskOp::Rename,
            Some(2),
            Some(1),
            Some("dump.rdb"),
            Some("temp-42.rdb"),
            None,
            None,
            Some(64),
            Some(64),
            0,
        ),
        mk_disk(
            5,
            220,
            220,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(1),
            Some(1),
            Some(""),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        // Sync SAVE temp-7.rdb -> fsync -> rename dump.rdb -> fsync_dir root at t=390 (before RdbSave trace at t=400).
        mk_disk(
            6,
            350,
            350,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(3),
            Some(1),
            Some("temp-7.rdb"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            7,
            360,
            360,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(3),
            Some(1),
            Some("temp-7.rdb"),
            None,
            Some(0),
            Some(96),
            Some(96),
            Some(0),
            0,
        ),
        mk_disk(
            8,
            370,
            370,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(3),
            Some(1),
            Some("temp-7.rdb"),
            None,
            None,
            None,
            Some(96),
            Some(96),
            0,
        ),
        mk_disk(
            9,
            380,
            380,
            SimDiskPhase::Complete,
            SimDiskOp::Rename,
            Some(3),
            Some(1),
            Some("dump.rdb"),
            Some("temp-7.rdb"),
            None,
            None,
            Some(96),
            Some(96),
            0,
        ),
        mk_disk(
            10,
            390,
            390,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(1),
            Some(1),
            Some(""),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_final(11, 500, &[("dump.rdb", 3, 96)]),
    ];

    let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res.integrity_issues.is_empty(),
        "{:?}",
        res.integrity_issues
    );
    let tl = &res.nodes["n1"];
    // EU 0 ("a") became durable via BGSAVE at t=220; EU 1 ("b") via sync SAVE at t=390!
    assert_eq!(tl.units[0].durable_us, Some(220));
    assert_eq!(tl.units[1].durable_us, Some(390));
    let fin = &tl.snapshots[0];
    assert_eq!(
        fin.predicted_state.get(0, b"a").map(|e| &e.value),
        Some(&KvValue::String(b"1".to_vec()))
    );
    assert_eq!(
        fin.predicted_state.get(0, b"b").map(|e| &e.value),
        Some(&KvValue::String(b"2".to_vec()))
    );
}

#[test]
fn aof_wait_rewrite_gap_and_temp_incr_rename() {
    let snap_dir = TempDir::new().unwrap();
    let manifest = "file appendonly.aof.1.base.rdb seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\n";
    let cmd2 = resp_cmd(&["SET", "k_incr", "v2"]);
    write_snap_file(
        &snap_dir,
        "appendonlydir/appendonly.aof.manifest",
        manifest.as_bytes(),
    );
    write_snap_file(
        &snap_dir,
        "appendonlydir/appendonly.aof.1.base.rdb",
        b"REDIS0012\xff",
    );
    write_snap_file(&snap_dir, "appendonlydir/appendonly.aof.1.incr.aof", &cmd2);

    let mut run = base_loaded_run(true, &[]);
    run.snapshots.insert(
        ("n1".into(), "final".into()),
        DiscoveredSnapshot {
            node_id: "n1".into(),
            snap_id: "final".into(),
            crash_id: None,
            dir: snap_dir.path().to_path_buf(),
        },
    );
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(
                1,
                10,
                BootMode::Empty,
                TraceAofState::WaitRewrite,
                None,
                &[],
            ),
            // Executed during AOF_WAIT_REWRITE gap: aof is None!
            mk_mutate(1, 2, 100, 1, &["SET", "k_gap", "v1"], None),
            NodeTraceRecord {
                node_id: "n1".into(),
                boot_id: 1,
                seq: 3,
                t_us: 150,
                wall_ms: 1_000_150,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose: ForkPurpose::Aof,
                    child_pid: 99,
                    cut_seq: 2,
                    repl_offset: 60,
                    temp_file: Some("temp-rewriteaof-99.aof".into()),
                    final_file: None,
                }),
            },
            // Executed while AOFRW child runs: writes to temp-appendonly.aof.incr!
            mk_mutate(
                1,
                4,
                200,
                2,
                &["SET", "k_incr", "v2"],
                Some(("appendonlydir/temp-appendonly.aof.incr", cmd2.len() as u64)),
            ),
        ],
    );

    let m_sz = manifest.len() as u64;
    let c2_sz = cmd2.len() as u64;
    run.simdisk_events = vec![
        mk_disk(
            1,
            20,
            20,
            SimDiskPhase::Complete,
            SimDiskOp::Mkdir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            2,
            25,
            25,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(1),
            Some(1),
            Some(""),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        // AOFRW child writes temp-rewriteaof-99.aof (ino=3).
        mk_disk(
            3,
            160,
            160,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(3),
            Some(1),
            Some("temp-rewriteaof-99.aof"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            4,
            170,
            170,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(3),
            Some(1),
            Some("temp-rewriteaof-99.aof"),
            None,
            Some(0),
            Some(10),
            Some(10),
            Some(0),
            0,
        ),
        mk_disk(
            5,
            180,
            180,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(3),
            Some(1),
            Some("temp-rewriteaof-99.aof"),
            None,
            None,
            None,
            Some(10),
            Some(10),
            0,
        ),
        // Parent opens temp-appendonly.aof.incr (ino=4), writes + fdatasyncs at t=230 (BEFORE manifest commit!).
        mk_disk(
            6,
            190,
            190,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(4),
            Some(2),
            Some("appendonlydir/temp-appendonly.aof.incr"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            7,
            210,
            210,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            Some(2),
            Some("appendonlydir/temp-appendonly.aof.incr"),
            None,
            Some(0),
            Some(c2_sz),
            Some(c2_sz),
            Some(0),
            0,
        ),
        mk_disk(
            8,
            230,
            230,
            SimDiskPhase::Complete,
            SimDiskOp::Fdatasync,
            Some(4),
            Some(2),
            Some("appendonlydir/temp-appendonly.aof.incr"),
            None,
            None,
            None,
            Some(c2_sz),
            Some(c2_sz),
            0,
        ),
        // backgroundRewriteDoneHandler renames both files, writes+fsyncs manifest, fsyncs appendonlydir at t=300.
        mk_disk(
            9,
            260,
            260,
            SimDiskPhase::Complete,
            SimDiskOp::Rename,
            Some(3),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.base.rdb"),
            Some("temp-rewriteaof-99.aof"),
            None,
            None,
            Some(10),
            Some(10),
            0,
        ),
        mk_disk(
            10,
            270,
            270,
            SimDiskPhase::Complete,
            SimDiskOp::Rename,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            Some("appendonlydir/temp-appendonly.aof.incr"),
            None,
            None,
            Some(c2_sz),
            Some(c2_sz),
            0,
        ),
        mk_disk(
            11,
            280,
            280,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(5),
            Some(2),
            Some("appendonlydir/temp-appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            12,
            285,
            285,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(5),
            Some(2),
            Some("appendonlydir/temp-appendonly.aof.manifest"),
            None,
            Some(0),
            Some(m_sz),
            Some(m_sz),
            Some(0),
            0,
        ),
        mk_disk(
            13,
            290,
            290,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(5),
            Some(2),
            Some("appendonlydir/temp-appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(m_sz),
            Some(m_sz),
            0,
        ),
        mk_disk(
            14,
            295,
            295,
            SimDiskPhase::Complete,
            SimDiskOp::Rename,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            Some("appendonlydir/temp-appendonly.aof.manifest"),
            None,
            None,
            Some(m_sz),
            Some(m_sz),
            0,
        ),
        mk_disk(
            15,
            300,
            300,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_final(
            16,
            400,
            &[
                ("appendonlydir/appendonly.aof.1.base.rdb", 3, 10),
                ("appendonlydir/appendonly.aof.1.incr.aof", 4, c2_sz),
                ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
            ],
        ),
    ];

    fill_snap_sha256s(&mut run);
    let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res.integrity_issues.is_empty(),
        "{:?}",
        res.integrity_issues
    );
    let tl = &res.nodes["n1"];
    // Both the aof:null gap write and temp-appendonly.aof.incr write become durable at manifest dir-fsync t=300!
    assert_eq!(tl.units[0].durable_us, Some(300));
    assert_eq!(tl.units[1].durable_us, Some(300));
    assert_eq!(tl.units[1].aof_inode, Some(4));

    let fin = &tl.snapshots[0];
    assert_eq!(
        fin.predicted_state.get(0, b"k_gap").map(|e| &e.value),
        Some(&KvValue::String(b"v1".to_vec()))
    );
    assert_eq!(
        fin.predicted_state.get(0, b"k_incr").map(|e| &e.value),
        Some(&KvValue::String(b"v2".to_vec()))
    );
}

#[test]
fn crash_policies_land_unsynced_prefix_and_sabotage() {
    // 1. CrashPolicy::Land promotes pending op with submit_us < crash_t_us into durable_us.
    // 2. CrashPolicy::UnsyncedPrefix emits synthetic Complete with submit_us == crash_t_us:
    //    passes durable_files cross-check AND torn final AOF is allowed, WITHOUT setting durable_us!
    // 3. CrashPolicy::SabotageDropDurableBytes skips durable_files mismatch and adopts truncated state.
    let manifest = "file appendonly.aof.1.incr.aof seq 1 type i\n";
    let cmd1 = resp_cmd(&["SET", "k1", "v1"]);
    let cmd2 = resp_cmd(&["SET", "k2", "v2"]);
    let mut both = cmd1.clone();
    both.extend_from_slice(&cmd2);
    let torn_len = cmd1.len() + 7; // mid-command torn tail inside cmd2

    // Case A: UnsyncedPrefix with synthetic Truncate + Fsync at crash_t_us=500.
    let snap_unsynced = TempDir::new().unwrap();
    write_snap_file(
        &snap_unsynced,
        "appendonlydir/appendonly.aof.manifest",
        manifest.as_bytes(),
    );
    write_snap_file(
        &snap_unsynced,
        "appendonlydir/appendonly.aof.1.incr.aof",
        &both[..torn_len],
    );

    let mut run = base_loaded_run(true, &[]);
    run.snapshots.insert(
        ("n1".into(), "crash_1".into()),
        DiscoveredSnapshot {
            node_id: "n1".into(),
            snap_id: "crash_1".into(),
            crash_id: Some(1),
            dir: snap_unsynced.path().to_path_buf(),
        },
    );
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(
                1,
                50,
                BootMode::Empty,
                TraceAofState::On,
                None,
                &["appendonlydir/appendonly.aof.1.incr.aof"],
            ),
            mk_mutate(
                1,
                2,
                100,
                1,
                &["SET", "k1", "v1"],
                Some(("appendonlydir/appendonly.aof.1.incr.aof", cmd1.len() as u64)),
            ),
            mk_mutate(
                1,
                3,
                200,
                2,
                &["SET", "k2", "v2"],
                Some(("appendonlydir/appendonly.aof.1.incr.aof", both.len() as u64)),
            ),
        ],
    );
    let m_sz = manifest.len() as u64;
    run.simdisk_events = vec![
        mk_disk(
            1,
            10,
            10,
            SimDiskPhase::Complete,
            SimDiskOp::Mkdir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            2,
            15,
            15,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            3,
            20,
            20,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            4,
            25,
            25,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            Some(0),
            Some(m_sz),
            Some(m_sz),
            Some(0),
            0,
        ),
        mk_disk(
            5,
            30,
            30,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(m_sz),
            Some(m_sz),
            0,
        ),
        mk_disk(
            6,
            35,
            35,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            7,
            40,
            40,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(1),
            Some(1),
            Some(""),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        // Unsynced writes (no pre-crash fdatasync!).
        mk_disk(
            8,
            110,
            110,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            Some(0),
            Some(cmd1.len() as u64),
            Some(cmd1.len() as u64),
            Some(0),
            0,
        ),
        mk_disk(
            9,
            210,
            210,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            Some(cmd1.len() as u64),
            Some(cmd2.len() as u64),
            Some(both.len() as u64),
            Some(0),
            0,
        ),
        // Synthetic UnsyncedPrefix writeback records (submit_us == t_us == 500).
        mk_disk(
            10,
            500,
            500,
            SimDiskPhase::Complete,
            SimDiskOp::Truncate,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            Some(torn_len as u64),
            Some(torn_len as u64),
            Some(0),
            0,
        ),
        mk_disk(
            11,
            500,
            500,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(torn_len as u64),
            Some(torn_len as u64),
            0,
        ),
        mk_crash(
            12,
            500,
            1,
            CrashPolicy::UnsyncedPrefix,
            &[
                (
                    "appendonlydir/appendonly.aof.1.incr.aof",
                    4,
                    torn_len as u64,
                ),
                ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
            ],
        ),
    ];

    fill_snap_sha256s(&mut run);
    let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res.integrity_issues.is_empty(),
        "{:?}",
        res.integrity_issues
    );
    let tl = &res.nodes["n1"];
    // Finding #7: synthetic crash writeback MUST NOT set pre-crash durable_us!
    assert_eq!(tl.units[0].durable_us, None);
    assert_eq!(tl.units[1].durable_us, None);
    // Yet cmd1 survived in crash_1 while torn cmd2 did not!
    assert!(tl.snapshots[0].predicted_state.get(0, b"k1").is_some());
    assert!(tl.snapshots[0].predicted_state.get(0, b"k2").is_none());

    // Case B: CrashPolicy::Land sets durable_us on landed fdatasync (submit_us=120 < crash=500).
    let snap_land = TempDir::new().unwrap();
    write_snap_file(
        &snap_land,
        "appendonlydir/appendonly.aof.manifest",
        manifest.as_bytes(),
    );
    write_snap_file(&snap_land, "appendonlydir/appendonly.aof.1.incr.aof", &cmd1);
    run.snapshots.insert(
        ("n1".into(), "crash_1".into()),
        DiscoveredSnapshot {
            node_id: "n1".into(),
            snap_id: "crash_1".into(),
            crash_id: Some(1),
            dir: snap_land.path().to_path_buf(),
        },
    );
    run.simdisk_events.truncate(8); // keep through cmd1 write
    run.simdisk_events.push(mk_disk(
        9,
        120,
        120,
        SimDiskPhase::Held,
        SimDiskOp::Fdatasync,
        Some(4),
        Some(2),
        Some("appendonlydir/appendonly.aof.1.incr.aof"),
        None,
        None,
        None,
        Some(cmd1.len() as u64),
        Some(0),
        0,
    ));
    run.simdisk_events.push(mk_disk(
        10,
        120,
        500,
        SimDiskPhase::Complete,
        SimDiskOp::Fdatasync,
        Some(4),
        Some(2),
        Some("appendonlydir/appendonly.aof.1.incr.aof"),
        None,
        None,
        None,
        Some(cmd1.len() as u64),
        Some(cmd1.len() as u64),
        0,
    ));
    run.simdisk_events.push(mk_crash(
        11,
        500,
        1,
        CrashPolicy::Land,
        &[
            (
                "appendonlydir/appendonly.aof.1.incr.aof",
                4,
                cmd1.len() as u64,
            ),
            ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
        ],
    ));
    fill_snap_sha256s(&mut run);
    let res_land = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res_land.integrity_issues.is_empty(),
        "{:?}",
        res_land.integrity_issues
    );
    assert_eq!(res_land.nodes["n1"].units[0].durable_us, Some(500));

    // Case C: SabotageDropDurableBytes truncates durable bytes silently without failing cross-check.
    let snap_sab = TempDir::new().unwrap();
    write_snap_file(
        &snap_sab,
        "appendonlydir/appendonly.aof.manifest",
        manifest.as_bytes(),
    );
    write_snap_file(&snap_sab, "appendonlydir/appendonly.aof.1.incr.aof", b"");
    run.snapshots.insert(
        ("n1".into(), "crash_1".into()),
        DiscoveredSnapshot {
            node_id: "n1".into(),
            snap_id: "crash_1".into(),
            crash_id: Some(1),
            dir: snap_sab.path().to_path_buf(),
        },
    );
    run.simdisk_events.pop(); // replace CrashPolicy::Land with SabotageDropDurableBytes
    run.simdisk_events.push(mk_crash(
        11,
        500,
        1,
        CrashPolicy::SabotageDropDurableBytes { max_bytes: 64 },
        &[
            ("appendonlydir/appendonly.aof.1.incr.aof", 4, 0),
            ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
        ],
    ));
    fill_snap_sha256s(&mut run);
    let res_sab = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res_sab.integrity_issues.is_empty(),
        "sabotage should not emit simdisk_durable_files_mismatch: {:?}",
        res_sab.integrity_issues
    );
    assert!(res_sab.nodes["n1"].snapshots[0]
        .predicted_state
        .get(0, b"k1")
        .is_none());
    assert!(!res_sab.nodes["n1"].snapshots[0]
        .surviving_eus
        .contains(&res_sab.nodes["n1"].units[0].id));
}

#[test]
fn stock_bug2_dangling_manifest_and_corrupt_final_aof_detected() {
    // Stock Bug 2: manifest references appendonly.aof.2.base.rdb which is missing from durable dir & disk.
    let snap_bug2 = TempDir::new().unwrap();
    let bad_manifest = "file appendonly.aof.2.base.rdb seq 2 type b\nfile appendonly.aof.2.incr.aof seq 2 type i\n";
    write_snap_file(
        &snap_bug2,
        "appendonlydir/appendonly.aof.manifest",
        bad_manifest.as_bytes(),
    );
    write_snap_file(&snap_bug2, "appendonlydir/appendonly.aof.2.incr.aof", b"");

    let mut run = base_loaded_run(true, &[]);
    run.snapshots.insert(
        ("n1".into(), "crash_1".into()),
        DiscoveredSnapshot {
            node_id: "n1".into(),
            snap_id: "crash_1".into(),
            crash_id: Some(1),
            dir: snap_bug2.path().to_path_buf(),
        },
    );
    run.node_traces.insert(
        "n1".into(),
        vec![mk_boot(
            1,
            10,
            BootMode::Empty,
            TraceAofState::On,
            None,
            &[],
        )],
    );
    let m_sz = bad_manifest.len() as u64;
    run.simdisk_events = vec![
        mk_disk(
            1,
            10,
            10,
            SimDiskPhase::Complete,
            SimDiskOp::Mkdir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            2,
            15,
            15,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.2.incr.aof"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            3,
            20,
            20,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            4,
            25,
            25,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            Some(0),
            Some(m_sz),
            Some(m_sz),
            Some(0),
            0,
        ),
        mk_disk(
            5,
            30,
            30,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(m_sz),
            Some(m_sz),
            0,
        ),
        mk_disk(
            6,
            35,
            35,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            7,
            40,
            40,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(1),
            Some(1),
            Some(""),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_crash(
            8,
            100,
            1,
            CrashPolicy::Drop,
            &[
                ("appendonlydir/appendonly.aof.2.incr.aof", 4, 0),
                ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
            ],
        ),
    ];

    let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res.integrity_issues
            .iter()
            .any(|i| i.code == "dangling_manifest_entry"),
        "expected dangling_manifest_entry, got {:?}",
        res.integrity_issues
    );
    assert!(res.nodes["n1"].snapshots[0].has_manifest_error);

    // Blind Spot #4: truncated final .incr.aof under CrashPolicy::Drop MUST emit final_aof_truncated!
    let snap_trunc = TempDir::new().unwrap();
    let ok_manifest = "file appendonly.aof.1.incr.aof seq 1 type i\n";
    let torn = b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$2\r\nv";
    write_snap_file(
        &snap_trunc,
        "appendonlydir/appendonly.aof.manifest",
        ok_manifest.as_bytes(),
    );
    write_snap_file(&snap_trunc, "appendonlydir/appendonly.aof.1.incr.aof", torn);

    let mut run2 = base_loaded_run(true, &[]);
    run2.snapshots.insert(
        ("n1".into(), "final".into()),
        DiscoveredSnapshot {
            node_id: "n1".into(),
            snap_id: "final".into(),
            crash_id: None,
            dir: snap_trunc.path().to_path_buf(),
        },
    );
    run2.node_traces.insert(
        "n1".into(),
        vec![mk_boot(
            1,
            10,
            BootMode::Empty,
            TraceAofState::On,
            None,
            &[],
        )],
    );
    let ok_m_sz = ok_manifest.len() as u64;
    let t_sz = torn.len() as u64;
    run2.simdisk_events = vec![
        mk_disk(
            1,
            10,
            10,
            SimDiskPhase::Complete,
            SimDiskOp::Mkdir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            2,
            15,
            15,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            3,
            18,
            18,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            Some(0),
            Some(t_sz),
            Some(t_sz),
            Some(0),
            0,
        ),
        mk_disk(
            4,
            19,
            19,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(t_sz),
            Some(t_sz),
            0,
        ),
        mk_disk(
            5,
            20,
            20,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            6,
            25,
            25,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            Some(0),
            Some(ok_m_sz),
            Some(ok_m_sz),
            Some(0),
            0,
        ),
        mk_disk(
            7,
            30,
            30,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(ok_m_sz),
            Some(ok_m_sz),
            0,
        ),
        mk_disk(
            8,
            35,
            35,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            9,
            40,
            40,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(1),
            Some(1),
            Some(""),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_final(
            10,
            100,
            &[
                ("appendonlydir/appendonly.aof.1.incr.aof", 4, t_sz),
                ("appendonlydir/appendonly.aof.manifest", 5, ok_m_sz),
            ],
        ),
    ];

    let res2 = reconstruct_nodes(&run2, &ClockModel::empty(), &[]);
    assert!(
        res2.integrity_issues
            .iter()
            .any(|i| i.code == "final_aof_truncated"),
        "expected final_aof_truncated, got {:?}",
        res2.integrity_issues
    );
}

#[test]
fn multi_boot_ttl_purge_dynamic_appendfsync_and_disk_errors() {
    let snap1 = TempDir::new().unwrap();
    let manifest = "file appendonly.aof.1.incr.aof seq 1 type i\n";
    // k_live has no TTL; k_exp expires at wall_ms 1_000_200 (before Boot 2 wall_ms 1_000_500!).
    let cmd1 = resp_cmd(&["SET", "k_live", "v1"]);
    let cmd2 = resp_cmd(&["SET", "k_exp", "v2", "PXAT", "1000200"]);
    let mut aof1 = cmd1.clone();
    aof1.extend_from_slice(&cmd2);

    write_snap_file(
        &snap1,
        "appendonlydir/appendonly.aof.manifest",
        manifest.as_bytes(),
    );
    write_snap_file(&snap1, "appendonlydir/appendonly.aof.1.incr.aof", &aof1);

    let mut run = base_loaded_run(true, &[("appendfsync", "everysec")]);
    run.snapshots.insert(
        ("n1".into(), "crash_1".into()),
        DiscoveredSnapshot {
            node_id: "n1".into(),
            snap_id: "crash_1".into(),
            crash_id: Some(1),
            dir: snap1.path().to_path_buf(),
        },
    );
    // Dynamic CONFIG SET appendfsync always at t=150 in Boot 1.
    run.client_ops.push(dst_schema::ClientHistoryRecord {
        op_id: 100,
        attempt: 1,
        worker_id: 0,
        pipe_id: None,
        target_node: "n1".into(),
        conn_id: "cfg".into(),
        wire_seq: Some(1),
        db: 0,
        cmd: ByteStr::from("CONFIG"),
        args: vec![
            ByteStr::from("SET"),
            ByteStr::from("appendfsync"),
            ByteStr::from("always"),
        ],
        sub_ops: None,
        outcome: ClientOutcome::Ok,
        error: None,
        reply: Some(dst_schema::RespValue::Status {
            val: ByteStr::from("OK"),
        }),
        invoke_us: 140,
        complete_us: Some(150),
        disconnect_us: None,
    });

    let cmd3 = resp_cmd(&["SET", "k_boot2", "v3"]);
    let aof2_end = (aof1.len() + cmd3.len()) as u64;
    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(
                1,
                50,
                BootMode::Empty,
                TraceAofState::On,
                None,
                &["appendonlydir/appendonly.aof.1.incr.aof"],
            ),
            mk_mutate(
                1,
                2,
                100,
                1,
                &["SET", "k_live", "v1"],
                Some(("appendonlydir/appendonly.aof.1.incr.aof", cmd1.len() as u64)),
            ),
            mk_mutate(
                1,
                3,
                200,
                2,
                &["SET", "k_exp", "v2", "PXAT", "1000200"],
                Some(("appendonlydir/appendonly.aof.1.incr.aof", aof1.len() as u64)),
            ),
            // Boot 2 at t_us=500_000 (wall_ms = 1_000_500 > 1_000_200!).
            mk_boot(
                2,
                500_000,
                BootMode::Aof,
                TraceAofState::On,
                None,
                &["appendonlydir/appendonly.aof.1.incr.aof"],
            ),
            mk_mutate(
                2,
                2,
                600_000,
                1,
                &["SET", "k_boot2", "v3"],
                Some(("appendonlydir/appendonly.aof.1.incr.aof", aof2_end)),
            ),
        ],
    );

    let m_sz = manifest.len() as u64;
    let aof1_sz = aof1.len() as u64;
    run.simdisk_events = vec![
        mk_disk(
            1,
            10,
            10,
            SimDiskPhase::Complete,
            SimDiskOp::Mkdir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            2,
            15,
            15,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            3,
            20,
            20,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            4,
            25,
            25,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            Some(0),
            Some(m_sz),
            Some(m_sz),
            Some(0),
            0,
        ),
        mk_disk(
            5,
            30,
            30,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(m_sz),
            Some(m_sz),
            0,
        ),
        mk_disk(
            6,
            35,
            35,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            7,
            40,
            40,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(1),
            Some(1),
            Some(""),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            8,
            210,
            210,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            Some(0),
            Some(aof1_sz),
            Some(aof1_sz),
            Some(0),
            0,
        ),
        mk_disk(
            9,
            220,
            220,
            SimDiskPhase::Complete,
            SimDiskOp::Fdatasync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(aof1_sz),
            Some(aof1_sz),
            0,
        ),
        // Injected EIO on fdatasync in Boot 1 recorded into disk_errors!
        mk_disk(
            10,
            250,
            250,
            SimDiskPhase::Complete,
            SimDiskOp::Fdatasync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(aof1_sz),
            Some(aof1_sz),
            5,
        ),
        mk_crash(
            11,
            300,
            1,
            CrashPolicy::Drop,
            &[
                ("appendonlydir/appendonly.aof.1.incr.aof", 4, aof1_sz),
                ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
            ],
        ),
        // Boot 2 reopens surviving inode 4 and appends + fdatasyncs cmd3.
        mk_disk(
            12,
            510_000,
            510_000,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(aof1_sz),
            Some(aof1_sz),
            0,
        ),
        mk_disk(
            13,
            610_000,
            610_000,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            Some(aof1_sz),
            Some(cmd3.len() as u64),
            Some(aof2_end),
            Some(aof1_sz),
            0,
        ),
        mk_disk(
            14,
            620_000,
            620_000,
            SimDiskPhase::Complete,
            SimDiskOp::Fdatasync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(aof2_end),
            Some(aof2_end),
            0,
        ),
    ];

    fill_snap_sha256s(&mut run);
    let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res.integrity_issues.is_empty(),
        "{:?}",
        res.integrity_issues
    );
    let tl = &res.nodes["n1"];
    assert_eq!(tl.boots.len(), 2);
    assert_eq!(tl.units[0].appendfsync_mode, "everysec");
    assert_eq!(tl.units[1].appendfsync_mode, "always");
    // Reboot resets to valkey.conf initial_appendfsync ("everysec").
    assert_eq!(tl.units[2].appendfsync_mode, "everysec");
    assert_eq!(tl.units[2].durable_us, Some(620_000));
    assert_eq!(tl.disk_errors, vec![(1, 250, SimDiskOp::Fdatasync, 5)]);

    // Finding #1: Valkey `BootMode::Aof` never purges expired keys during load, so `k_exp`
    // remains present at boot 2 startup with its original `expire_at_ms = Some(1_000_200)`
    // until active/lazy expiry emits `UNLINK`.
    assert!(tl.boots[1].start_state.get(0, b"k_live").is_some());
    assert_eq!(
        tl.boots[1]
            .start_state
            .get(0, b"k_exp")
            .and_then(|e| e.expire_at_ms),
        Some(1_000_200)
    );
    let b2_idx = tl.boot_start_state_idx[&2];
    assert!(tl.states[b2_idx].get(0, b"k_live").is_some());
    assert!(tl.states[b2_idx].get(0, b"k_exp").is_some());
    assert!(tl.states[tl.units[2].timeline_idx]
        .get(0, b"k_boot2")
        .is_some());
}

#[test]
fn verifier_regressions_reopened_inode_quiesce_undo_and_sha256_corruption() {
    // Finding #2: Boot 1 writes k1 (fsynced) + k_lost (un-fsynced, discarded on crash_1).
    // Boot 2 reopens the SAME `.incr.aof` inode at k1's offset and appends k2 past k_lost's
    // old end_off. Final snapshot MUST contain k1 + k2 and MUST NOT resurrect k_lost!
    let snap1 = TempDir::new().unwrap();
    let snap_fin = TempDir::new().unwrap();
    let manifest = "file appendonly.aof.1.incr.aof seq 1 type i\n";
    let cmd_k1 = resp_cmd(&["SET", "k1", "v1"]);
    let cmd_lost = resp_cmd(&["SET", "k_lost", "discarded"]);
    let cmd_k2 = resp_cmd(&["SET", "k2", "v2_longer_payload_past_lost"]);
    let mut aof_fin = cmd_k1.clone();
    aof_fin.extend_from_slice(&cmd_k2);

    write_snap_file(
        &snap1,
        "appendonlydir/appendonly.aof.manifest",
        manifest.as_bytes(),
    );
    write_snap_file(&snap1, "appendonlydir/appendonly.aof.1.incr.aof", &cmd_k1);
    write_snap_file(
        &snap_fin,
        "appendonlydir/appendonly.aof.manifest",
        manifest.as_bytes(),
    );
    write_snap_file(
        &snap_fin,
        "appendonlydir/appendonly.aof.1.incr.aof",
        &aof_fin,
    );

    let mut run = base_loaded_run(true, &[("appendfsync", "always")]);
    // Finding #3: ValkeyAdmin atom changing appendfsync everysec -> quiesce_undo always.
    run.schedule.atoms.push(dst_schema::FaultAtom {
        id: 7,
        rng_seed: 1,
        trigger: dst_schema::AtomTrigger::Time { at_ms: 10 },
        window: dst_schema::AtomWindow {
            after_ms: 0,
            until_ms: 1000,
            delay_ms: 0,
        },
        action: FaultAction::ValkeyAdmin {
            target: dst_schema::FaultNodeRef::Node {
                node_id: "n1".into(),
            },
            settle_sensitive: false,
            bind_to_current_run_id: false,
            pipeline: vec![vec![
                "CONFIG".into(),
                "SET".into(),
                "appendfsync".into(),
                "everysec".into(),
            ]],
            undo_after_ms: None,
            quiesce_undo: Some(vec![vec![
                "CONFIG".into(),
                "SET".into(),
                "appendfsync".into(),
                "always".into(),
            ]]),
        },
    });
    run.director_trace = vec![
        dst_schema::DirectorTraceRecord {
            seq: 1,
            t_us: 150,
            event: DirectorEventKind::AtomFired,
            atom_id: Some(7),
            action_kind: Some("valkey_admin".into()),
            resolved_target: Some("n1".into()),
            detail: None,
        },
        dst_schema::DirectorTraceRecord {
            seq: 2,
            t_us: 160,
            event: DirectorEventKind::AdminReply,
            atom_id: Some(7),
            action_kind: Some("valkey_admin".into()),
            resolved_target: Some("n1".into()),
            detail: Some("req_id=1 is_undo=false sent_any_bytes=true ok=true".into()),
        },
        dst_schema::DirectorTraceRecord {
            seq: 3,
            t_us: 550,
            event: DirectorEventKind::QuiesceStart,
            atom_id: None,
            action_kind: None,
            resolved_target: None,
            detail: None,
        },
        dst_schema::DirectorTraceRecord {
            seq: 4,
            t_us: 560,
            event: DirectorEventKind::AdminReply,
            atom_id: Some(7),
            action_kind: Some("valkey_admin".into()),
            resolved_target: Some("n1".into()),
            detail: Some("req_id=2 is_undo=true sent_any_bytes=true ok=true".into()),
        },
    ];
    run.snapshots.insert(
        ("n1".into(), "crash_1".into()),
        DiscoveredSnapshot {
            node_id: "n1".into(),
            snap_id: "crash_1".into(),
            crash_id: Some(1),
            dir: snap1.path().to_path_buf(),
        },
    );
    run.snapshots.insert(
        ("n1".into(), "final".into()),
        DiscoveredSnapshot {
            node_id: "n1".into(),
            snap_id: "final".into(),
            crash_id: None,
            dir: snap_fin.path().to_path_buf(),
        },
    );

    let k1_len = cmd_k1.len() as u64;
    let lost_end = (cmd_k1.len() + cmd_lost.len()) as u64;
    let fin_len = aof_fin.len() as u64;
    let m_sz = manifest.len() as u64;

    run.node_traces.insert(
        "n1".into(),
        vec![
            mk_boot(
                1,
                50,
                BootMode::Empty,
                TraceAofState::On,
                None,
                &["appendonlydir/appendonly.aof.1.incr.aof"],
            ),
            mk_mutate(
                1,
                2,
                100,
                1,
                &["SET", "k1", "v1"],
                Some(("appendonlydir/appendonly.aof.1.incr.aof", k1_len)),
            ),
            mk_mutate(
                1,
                3,
                200,
                2,
                &["SET", "k_lost", "discarded"],
                Some(("appendonlydir/appendonly.aof.1.incr.aof", lost_end)),
            ),
            mk_boot(
                2,
                500,
                BootMode::Aof,
                TraceAofState::On,
                None,
                &["appendonlydir/appendonly.aof.1.incr.aof"],
            ),
            mk_mutate(
                2,
                2,
                600,
                1,
                &["SET", "k2", "v2_longer_payload_past_lost"],
                Some(("appendonlydir/appendonly.aof.1.incr.aof", fin_len)),
            ),
        ],
    );
    run.simdisk_events = vec![
        mk_disk(
            1,
            10,
            10,
            SimDiskPhase::Complete,
            SimDiskOp::Mkdir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            2,
            15,
            15,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            3,
            20,
            20,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            4,
            25,
            25,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            Some(0),
            Some(m_sz),
            Some(m_sz),
            Some(0),
            0,
        ),
        mk_disk(
            5,
            30,
            30,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
            None,
            None,
            None,
            Some(m_sz),
            Some(m_sz),
            0,
        ),
        mk_disk(
            6,
            35,
            35,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            7,
            40,
            40,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(1),
            Some(1),
            Some(""),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_disk(
            8,
            105,
            105,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            Some(0),
            Some(k1_len),
            Some(k1_len),
            Some(0),
            0,
        ),
        mk_disk(
            9,
            110,
            110,
            SimDiskPhase::Complete,
            SimDiskOp::Fdatasync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(k1_len),
            Some(k1_len),
            0,
        ),
        mk_disk(
            10,
            205,
            205,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            Some(k1_len),
            Some(cmd_lost.len() as u64),
            Some(lost_end),
            Some(k1_len),
            0,
        ),
        mk_crash(
            11,
            300,
            1,
            CrashPolicy::Drop,
            &[
                ("appendonlydir/appendonly.aof.1.incr.aof", 4, k1_len),
                ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
            ],
        ),
        mk_disk(
            12,
            605,
            605,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            Some(k1_len),
            Some(cmd_k2.len() as u64),
            Some(fin_len),
            Some(k1_len),
            0,
        ),
        mk_disk(
            13,
            610,
            610,
            SimDiskPhase::Complete,
            SimDiskOp::Fdatasync,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
            None,
            None,
            None,
            Some(fin_len),
            Some(fin_len),
            0,
        ),
        mk_final(
            14,
            700,
            &[
                ("appendonlydir/appendonly.aof.1.incr.aof", 4, fin_len),
                ("appendonlydir/appendonly.aof.manifest", 5, m_sz),
            ],
        ),
    ];

    fill_snap_sha256s(&mut run);
    let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res.integrity_issues.is_empty(),
        "{:?}",
        res.integrity_issues
    );
    let tl = &res.nodes["n1"];
    // Finding #3: eu 0 (t=100) always, eu 1 (t=200) everysec, eu 2 (t=600, after is_undo=true) always!
    assert_eq!(tl.units[0].appendfsync_mode, "always");
    assert_eq!(tl.units[1].appendfsync_mode, "everysec");
    assert_eq!(tl.units[2].appendfsync_mode, "always");

    // Finding #2: final snapshot has k1 + k2, and MUST NOT resurrect discarded k_lost!
    let fin = tl.snapshots.last().unwrap();
    assert!(fin.predicted_state.get(0, b"k1").is_some());
    assert!(fin.predicted_state.get(0, b"k2").is_some());
    assert!(fin.predicted_state.get(0, b"k_lost").is_none());
    assert!(!fin.surviving_eus.contains(&tl.units[1].id));

    // Finding #7: flipping 1 byte of the materialized final AOF (same length!) MUST trip
    // `snapshot_file_sha256_mismatch`.
    let mut flipped = aof_fin.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    write_snap_file(
        &snap_fin,
        "appendonlydir/appendonly.aof.1.incr.aof",
        &flipped,
    );
    let res_corrupt = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res_corrupt
            .integrity_issues
            .iter()
            .any(|i| i.code == "snapshot_file_sha256_mismatch"),
        "expected snapshot_file_sha256_mismatch, got {:?}",
        res_corrupt.integrity_issues
    );
}

#[test]
fn crashed_unlogged_replica_sync_rdb_resolves_primary_state_and_rejects_unknown_replid() {
    // 1. Filename classifier distinguishes `src/replication.c:4915` (`temp-<ts>.<pid>.rdb`)
    //    from local SAVE (`temp-<pid>.rdb`) and forkless (`temp-forkless-<pid>-<n>.rdb`).
    assert!(is_replica_sync_temp_rdb("temp-946684803.1001.rdb"));
    assert!(!is_replica_sync_temp_rdb("temp-1001.rdb"));
    assert!(!is_replica_sync_temp_rdb("temp-forkless-1001-1.rdb"));
    assert!(!is_replica_sync_temp_rdb("temp-abc.1001.rdb"));
    assert!(!is_replica_sync_temp_rdb("temp-.1001.rdb"));
    assert!(!is_replica_sync_temp_rdb("dump.rdb"));

    // 2. Two-node RDB-only run:
    //    - n1 writes `p_key = p_val` on replid `repl_p` at offset 40.
    //    - n2 had local pre-sync key `stale_key = stale_val` in boot 1, then receives a
    //      disk-backed FULLRESYNC (`temp-946684803.1001.rdb -> dump.rdb`), and is SIGKILLed
    //      inside `rdbLoad()` BEFORE `DST_TRACE_REPL_SYNC(full_sync=true)` can be logged.
    //    - n2 reboots in boot 2 with `BootMode::Rdb` and `(replid=repl_p, repl_offset=40)`.
    //    Predicted state of n2's `crash_1` AND boot 2 `start_state` MUST equal n1's state
    //    (`p_key` present, `stale_key` absent).
    let repl_p = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let repl_n2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let mut run = base_loaded_run(false, &[]);
    let mut n2_spec = run.schedule.topology.nodes[0].clone();
    n2_spec.node_id = "n2".into();
    n2_spec.ip = "11.0.0.2".into();
    n2_spec.initial_role = InitialRole::Replica;
    n2_spec.initial_primary_node = Some("n1".into());
    run.schedule.topology.nodes.push(n2_spec);
    run.workload.nodes.push(ClientNodeEndpoint {
        node_id: "n2".into(),
        ip: "11.0.0.2".into(),
        port: 6379,
        tls_port: None,
        role_hint: NodeRoleHint::Replica,
    });

    let mut n1_boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::Off, None, &[]);
    if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
        role,
        replid,
        repl_offset,
        ..
    }) = &mut n1_boot.payload
    {
        *role = NodeRole::Primary;
        *replid = repl_p.into();
        *repl_offset = 0;
    }
    let mut n1_mut = mk_mutate(1, 2, 200, 1, &["SET", "p_key", "p_val"], None);
    if let NodeTracePayload::Mutate(m) = &mut n1_mut.payload {
        m.repl = Some(dst_schema::ReplAnchor {
            replid: repl_p.into(),
            end_off: 40,
        });
    }
    run.node_traces.insert("n1".into(), vec![n1_boot, n1_mut]);

    let mut n2_boot1 = mk_boot(1, 100, BootMode::Empty, TraceAofState::Off, None, &[]);
    n2_boot1.node_id = "n2".into();
    if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
        role,
        replid,
        repl_offset,
        ..
    }) = &mut n2_boot1.payload
    {
        *role = NodeRole::Replica;
        *replid = repl_n2.into();
        *repl_offset = 0;
    }
    let mut n2_stale = mk_mutate(1, 2, 150, 1, &["SET", "stale_key", "stale_val"], None);
    n2_stale.node_id = "n2".into();

    let mut n2_boot2 = mk_boot(2, 500, BootMode::Rdb, TraceAofState::Off, None, &[]);
    n2_boot2.node_id = "n2".into();
    if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
        role,
        replid,
        repl_offset,
        ..
    }) = &mut n2_boot2.payload
    {
        *role = NodeRole::Replica;
        *replid = repl_p.into();
        *repl_offset = 40;
    }
    run.node_traces
        .insert("n2".into(), vec![n2_boot1, n2_stale, n2_boot2]);

    let mk_n2_disk = |seq: u64,
                      t_us: u64,
                      op: SimDiskOp,
                      ino: Option<u64>,
                      path: Option<&str>,
                      old_path: Option<&str>,
                      staged: Option<u64>,
                      dur: Option<u64>| {
        let mut ev = mk_disk(
            seq,
            t_us,
            t_us,
            SimDiskPhase::Complete,
            op,
            ino,
            Some(1),
            path,
            old_path,
            None,
            None,
            staged,
            dur,
            0,
        );
        ev.node_id = "n2".into();
        ev
    };
    let mut c1 = mk_crash(
        6,
        350,
        1,
        CrashPolicy::UnsyncedPrefix,
        &[("dump.rdb", 3, 256)],
    );
    c1.node_id = "n2".into();
    let mut fin = mk_final(7, 700, &[("dump.rdb", 3, 256)]);
    fin.node_id = "n2".into();

    run.simdisk_events = vec![
        mk_n2_disk(
            1,
            250,
            SimDiskOp::Open,
            Some(3),
            Some("temp-946684803.1001.rdb"),
            None,
            Some(0),
            Some(0),
        ),
        mk_n2_disk(
            2,
            260,
            SimDiskOp::Write,
            Some(3),
            Some("temp-946684803.1001.rdb"),
            None,
            Some(256),
            Some(0),
        ),
        mk_n2_disk(
            3,
            270,
            SimDiskOp::Fsync,
            Some(3),
            Some("temp-946684803.1001.rdb"),
            None,
            Some(256),
            Some(256),
        ),
        mk_n2_disk(
            4,
            280,
            SimDiskOp::Rename,
            Some(3),
            Some("dump.rdb"),
            Some("temp-946684803.1001.rdb"),
            Some(256),
            Some(256),
        ),
        mk_n2_disk(
            5,
            290,
            SimDiskOp::FsyncDir,
            Some(1),
            Some("."),
            None,
            None,
            None,
        ),
        c1,
        fin,
    ];

    let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res.integrity_issues.is_empty(),
        "unexpected integrity issues: {:?}",
        res.integrity_issues
    );
    let n2_tl = &res.nodes["n2"];
    let crash1 = n2_tl
        .snapshots
        .iter()
        .find(|s| s.snap_id == "crash_1")
        .unwrap();
    assert!(crash1.predicted_state.get(0, b"p_key").is_some());
    assert!(crash1.predicted_state.get(0, b"stale_key").is_none());
    let boot2 = n2_tl.boots.iter().find(|b| b.boot_id == 2).unwrap();
    assert!(boot2.start_state.get(0, b"p_key").is_some());
    assert!(boot2.start_state.get(0, b"stale_key").is_none());

    // 3. Adversarial negative: if n2's boot 2 carries a fabricated unknown replid, the
    //    unlogged replica sync RDB MUST fail closed with `unknown_rdb_origin` (never fall back
    //    to Pass C or to the local synchronous-SAVE heuristic).
    let mut bad_run = run;
    if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot { replid, .. }) =
        &mut bad_run.node_traces.get_mut("n2").unwrap()[2].payload
    {
        *replid = "cccccccccccccccccccccccccccccccccccccccc".to_owned();
    }
    let bad_res = reconstruct_nodes(&bad_run, &ClockModel::empty(), &[]);
    assert!(
        bad_res
            .integrity_issues
            .iter()
            .any(|i| i.node_id == "n2" && i.code == "unknown_rdb_origin"),
        "expected unknown_rdb_origin for fabricated replid, got {:?}",
        bad_res.integrity_issues
    );
}

#[test]
fn empty_resp_base_aof_certifies_seq_snap_durability_while_empty_rdb_and_unfsynced_do_not() {
    let cfg = NodeConfig {
        appendonly: true,
        ..Default::default()
    };
    let mut origins = BTreeMap::new();
    origins.insert(
        10u64,
        SnapshotOrigin {
            boot_id: 1,
            cut_seq: 13,
            size_at_close: Some(0),
            override_state: None,
            aof_rewrite_wall_window: None,
        },
    );

    let mk_disk = |base_name: &str, inode: ReplayInode| -> DiskReplayState {
        let mut inodes = BTreeMap::new();
        inodes.insert(10u64, inode);
        let mut aof_entries = BTreeMap::new();
        aof_entries.insert(base_name.to_owned(), 10u64);
        DiskReplayState {
            has_events: true,
            inodes,
            path_timeline: BTreeMap::new(),
            inode_paths: BTreeMap::new(),
            pub_snapshots: vec![DirPubSnapshot {
                t_us: 2_478_000,
                crash_epoch: 0,
                root_durable_entries: BTreeMap::new(),
                aof_dir_inode: Some(2),
                aof_dir_durable_entries: aof_entries,
                manifest_fsync_t: Some(2_466_000),
            }],
            checkpoints: Vec::new(),
            raw_errors: Vec::new(),
        }
    };

    // 1. Legitimately empty 0-byte RESP `.base.aof` with genuine fsync certifies durability.
    let valid_empty_resp = ReplayInode {
        is_dir: false,
        first_seen_t_us: 2_348_000,
        staged_size: 0,
        durable_size: 0,
        fsync_milestones: vec![(0, 2_362_000, 0)],
        write_ranges: Vec::new(),
        had_write_error: false,
        last_fsynced_size: Some(0),
    };
    let disk_ok = mk_disk("appendonly.aof.2.base.aof", valid_empty_resp.clone());
    assert_eq!(
        compute_seq_snap_durable_us(1, 13, 0, &cfg, &disk_ok, &origins),
        Some(2_478_000)
    );

    // 2. 0-byte `.base.rdb` must NEVER be certified as durable.
    let disk_rdb = mk_disk("appendonly.aof.2.base.rdb", valid_empty_resp.clone());
    assert_eq!(
        compute_seq_snap_durable_us(1, 13, 0, &cfg, &disk_rdb, &origins),
        None
    );

    // 3. Un-fsynced 0-byte `.base.aof` (no fsync milestone) must NOT be certified.
    let mut no_fsync = valid_empty_resp.clone();
    no_fsync.fsync_milestones.clear();
    let disk_no_fsync = mk_disk("appendonly.aof.2.base.aof", no_fsync);
    assert_eq!(
        compute_seq_snap_durable_us(1, 13, 0, &cfg, &disk_no_fsync, &origins),
        None
    );

    // 4. `.base.aof` with staged writes after a size-0 fsync must NOT be certified.
    let mut dirty = valid_empty_resp;
    dirty.staged_size = 64;
    dirty.write_ranges.push((0, 64));
    let disk_dirty = mk_disk("appendonly.aof.2.base.aof", dirty);
    assert_eq!(
        compute_seq_snap_durable_us(1, 13, 0, &cfg, &disk_dirty, &origins),
        None
    );
}

#[test]
fn infer_resp_base_aof_hash_expiry_cutoff_preserves_emitted_in_window_and_monotonicity() {
    // Regression for wave4e replication_side_effects_completeness seed_470116:
    // `lo=3391`, `hi=3439`. `h:7 f4` expired at 3347 (<= lo -> purged), `h:6 f4` expired at
    // 3417 (in (lo, hi], emitted in `.base.aof` -> kept!), and `h:8 f1` expiring at 3425
    // (>= 3417 -> MUST NOT be purged even if omitted from `.base.aof`!).
    let mut st = KvState::new(16);
    let apply = |st: &mut KvState, db: DbId, argv: &[&str], ms: i64| {
        let bs: Vec<ByteStr> = argv.iter().map(|s| ByteStr::from(*s)).collect();
        let _ = apply_propagated_argv(st, db, &bs, ms, &[]);
    };
    apply(
        &mut st,
        1,
        &["HSETEX", "h:7", "PXAT", "3347", "FIELDS", "1", "f4", "v7"],
        1000,
    );
    apply(
        &mut st,
        1,
        &["HSETEX", "h:6", "PXAT", "3417", "FIELDS", "1", "f4", "v6"],
        1000,
    );
    apply(
        &mut st,
        1,
        &["HSETEX", "h:8", "PXAT", "3425", "FIELDS", "1", "f1", "v8"],
        1000,
    );

    let dir = tempfile::TempDir::new().unwrap();
    let base_path = dir.path().join("appendonly.aof.2.base.aof");
    fs::write(
        &base_path,
        b"*2\r\n$6\r\nSELECT\r\n$1\r\n1\r\n\
          *8\r\n$6\r\nHSETEX\r\n$3\r\nh:6\r\n$4\r\nPXAT\r\n$4\r\n3417\r\n$6\r\nFIELDS\r\n$1\r\n1\r\n$2\r\nf4\r\n$2\r\nv6\r\n",
    )
    .unwrap();

    let cutoff = infer_resp_base_aof_hash_expiry_cutoff(&st, &base_path, 3391, 3439);
    assert_eq!(cutoff, 3416);
    st.purge_expired_hash_fields_at_or_before(cutoff);
    assert!(st.get(1, b"h:7").is_none());
    assert!(st.get(1, b"h:6").is_some());
    assert!(
        st.get(1, b"h:8").is_some(),
        "field expiring after min emitted in-window field must NOT be purged"
    );
}

#[test]
fn resp_base_aof_hash_expiry_window_only_set_on_primary_cuts() {
    // Valkey #5809: replica RESP `.base.aof` rewrites preserve expired volatile hash fields
    // (`!iAmPrimary()`), while primary RESP rewrites drop fields with
    // `expiry <= commandTimeSnapshot()`. Verify `parse_node_trace` tracks active role across
    // `Boot` and `RoleChange` and only populates `aof_rewrite_wall_window` on `Primary` cuts.
    let cfg = NodeConfig {
        appendonly: true,
        appendonly_explicit: true,
        ..NodeConfig::default()
    };
    let mk_aof_fork = |boot_id: u32, seq: u64, t_us: u64, wall_ms: i64, pid: u32| NodeTraceRecord {
        node_id: "n1".into(),
        boot_id,
        seq,
        t_us,
        wall_ms,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
            purpose: ForkPurpose::Aof,
            child_pid: pid,
            cut_seq: seq - 1,
            repl_offset: 0,
            temp_file: Some(format!("appendonlydir/temp-rewriteaof-bg-{pid}.aof")),
            final_file: Some("appendonlydir/appendonly.aof.2.base.aof".into()),
        }),
    };
    let mk_role_change =
        |boot_id: u32, seq: u64, t_us: u64, wall_ms: i64, role: NodeRole| NodeTraceRecord {
            node_id: "n1".into(),
            boot_id,
            seq,
            t_us,
            wall_ms,
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                role,
                replid: "0000000000000000000000000000000000000000".into(),
                repl_offset: 0,
                replid2: "0000000000000000000000000000000000000000".into(),
                second_replid_offset: -1,
                primary_host: None,
                primary_port: None,
            }),
        };

    // Boot 1: starts Primary -> AOF fork gets window -> RoleChange(Replica) -> AOF fork gets None.
    let mut b1_boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::On, None, &[]);
    b1_boot.wall_ms = 1_000;
    let b1_fork_primary = mk_aof_fork(1, 2, 200, 1_200, 101);
    let b1_demote = mk_role_change(1, 3, 300, 1_300, NodeRole::Replica);
    let b1_fork_replica = mk_aof_fork(1, 4, 400, 1_500, 102);

    // Boot 2: starts Replica -> AOF fork gets None -> RoleChange(Primary) -> AOF fork gets window.
    let mut b2_boot = mk_boot(2, 500, BootMode::Aof, TraceAofState::On, None, &[]);
    b2_boot.wall_ms = 2_000;
    if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot { role, .. }) = &mut b2_boot.payload {
        *role = NodeRole::Replica;
    }
    let b2_fork_replica = mk_aof_fork(2, 2, 600, 2_200, 201);
    let b2_promote = mk_role_change(2, 3, 700, 2_300, NodeRole::Primary);
    let b2_fork_primary = mk_aof_fork(2, 4, 800, 2_600, 202);

    let parsed = parse_node_trace(
        &[
            b1_boot,
            b1_fork_primary,
            b1_demote,
            b1_fork_replica,
            b2_boot,
            b2_fork_replica,
            b2_promote,
            b2_fork_primary,
        ],
        &cfg,
    );
    assert_eq!(parsed.boots.len(), 2);
    assert_eq!(
        parsed.boots[0].snapshots[0].aof_rewrite_wall_window,
        Some((1_000, 1_200)),
        "primary boot AOF fork must record hash-expiry window"
    );
    assert_eq!(
        parsed.boots[0].snapshots[1].aof_rewrite_wall_window, None,
        "demoted replica AOF fork must NOT purge expired hash fields"
    );
    assert_eq!(
        parsed.boots[1].snapshots[0].aof_rewrite_wall_window, None,
        "replica boot AOF fork must NOT purge expired hash fields"
    );
    assert_eq!(
        parsed.boots[1].snapshots[1].aof_rewrite_wall_window,
        Some((2_300, 2_600)),
        "promoted primary AOF fork must record hash-expiry window"
    );
}

#[test]
fn forkless_complete_absolute_paths_include_leaf_candidates_for_pr5106() {
    let cfg = NodeConfig::default();
    let boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::Off, None, &[]);
    let forkless = NodeTraceRecord {
        node_id: "n1".into(),
        boot_id: 1,
        seq: 2,
        t_us: 500,
        wall_ms: 1_500,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
            target: ForklessTarget::Disk,
            ok: true,
            cut_seq: 1,
            repl_offset: 0,
            temp_file: Some("/dev/shm/valkey-dst-test/data/n1/temp-forkless-1001-1.rdb".into()),
            final_file: Some("/dev/shm/valkey-dst-test/data/n1/dump.rdb".into()),
        }),
    };
    let parsed = parse_node_trace(&[boot, forkless], &cfg);
    let cands = &parsed.boots[0].snapshots[0].candidate_paths;
    assert!(
        cands.iter().any(|c| c == "temp-forkless-1001-1.rdb"),
        "expected leaf temp_file candidate for #5106 absolute path: {cands:?}"
    );
    assert!(
        cands.iter().any(|c| c == "dump.rdb"),
        "expected leaf final_file candidate for #5106 absolute path: {cands:?}"
    );
}

#[test]
fn dual_channel_post_swap_aof_fork_marks_full_sync_durable_and_ignores_save_temp_rdb() {
    // Under dual-channel replication with diskless load, `replicaAfterLoadPrimaryRDB` emits
    // `ReplSync { full_sync: true }` at the RDB swap point BEFORE `restartAOFAfterSYNC`
    // (`SnapshotFork { purpose: Aof }`). Verify:
    //  1. Post-swap AOF rewrite (`cut_seq >= rs.seq`) certifies the full sync durable at
    //     manifest `FsyncDir` even when an earlier regular `SAVE` (`temp-1001.rdb -> dump.rdb`)
    //     exists (not misclassified as a replica sync RDB `temp-<unixtime>.<pid>.rdb`).
    //  2. Negative control: an AOF fork strictly BEFORE `ReplSync` (`cut_seq < rs.seq`) must
    //     NOT certify a subsequent full sync durable.
    let repl_p = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let repl_r = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let run_case = |aof_fork_after_sync: bool| {
        let mut run = base_loaded_run(true, &[]);
        let mut n2_spec = run.schedule.topology.nodes[0].clone();
        n2_spec.node_id = "n2".into();
        n2_spec.ip = "11.0.0.2".into();
        n2_spec.initial_role = InitialRole::Replica;
        n2_spec.initial_primary_node = Some("n1".into());
        n2_spec.valkey_config.insert(
            "dual-channel-replication-enabled".into(),
            vec!["yes".into()],
        );
        run.schedule.topology.nodes.push(n2_spec);
        run.workload.nodes.push(ClientNodeEndpoint {
            node_id: "n2".into(),
            ip: "11.0.0.2".into(),
            port: 6379,
            tls_port: None,
            role_hint: NodeRoleHint::Replica,
        });

        let mut n1_boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::On, None, &[]);
        if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            role,
            replid,
            repl_offset,
            ..
        }) = &mut n1_boot.payload
        {
            *role = NodeRole::Primary;
            *replid = repl_p.into();
            *repl_offset = 0;
        }
        let mut n1_mut = mk_mutate(1, 2, 200, 1, &["SET", "k", "from_primary"], None);
        if let NodeTracePayload::Mutate(m) = &mut n1_mut.payload {
            m.repl = Some(dst_schema::ReplAnchor {
                replid: repl_p.into(),
                end_off: 40,
            });
        }
        run.node_traces.insert("n1".into(), vec![n1_boot, n1_mut]);

        let mut n2_boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::On, None, &[]);
        n2_boot.node_id = "n2".into();
        if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            role,
            replid,
            repl_offset,
            ..
        }) = &mut n2_boot.payload
        {
            *role = NodeRole::Replica;
            *replid = repl_r.into();
            *repl_offset = 0;
        }
        let n2_save = NodeTraceRecord {
            node_id: "n2".into(),
            boot_id: 1,
            seq: 2,
            t_us: 300,
            wall_ms: 1_300,
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::RdbSave {
                cut_seq: 1,
                temp_file: "temp-1001.rdb".into(),
                filename: "dump.rdb".into(),
                req: 0,
                rdbflags: 0,
                repl_offset: 0,
                ok: true,
            }),
        };
        let n2_recs = if aof_fork_after_sync {
            let n2_sync = NodeTraceRecord {
                node_id: "n2".into(),
                boot_id: 1,
                seq: 3,
                t_us: 395,
                wall_ms: 1_395,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                    primary_replid: repl_p.into(),
                    primary_initial_offset: 40,
                    full_sync: true,
                }),
            };
            let n2_aof_fork = NodeTraceRecord {
                node_id: "n2".into(),
                boot_id: 1,
                seq: 4,
                t_us: 400,
                wall_ms: 1_400,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose: ForkPurpose::Aof,
                    child_pid: 1013,
                    cut_seq: 3,
                    repl_offset: 0,
                    temp_file: Some("temp-rewriteaof-1013.aof".into()),
                    final_file: None,
                }),
            };
            vec![n2_boot, n2_save, n2_sync, n2_aof_fork]
        } else {
            let n2_aof_fork = NodeTraceRecord {
                node_id: "n2".into(),
                boot_id: 1,
                seq: 3,
                t_us: 400,
                wall_ms: 1_400,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose: ForkPurpose::Aof,
                    child_pid: 1013,
                    cut_seq: 2,
                    repl_offset: 0,
                    temp_file: Some("temp-rewriteaof-1013.aof".into()),
                    final_file: None,
                }),
            };
            let n2_sync = NodeTraceRecord {
                node_id: "n2".into(),
                boot_id: 1,
                seq: 4,
                t_us: 410,
                wall_ms: 1_410,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                    primary_replid: repl_p.into(),
                    primary_initial_offset: 40,
                    full_sync: true,
                }),
            };
            vec![n2_boot, n2_save, n2_aof_fork, n2_sync]
        };
        run.node_traces.insert("n2".into(), n2_recs);

        let mk_n2_disk = |seq: u64,
                          t_us: u64,
                          op: SimDiskOp,
                          ino: Option<u64>,
                          parent: Option<u64>,
                          path: Option<&str>,
                          old_path: Option<&str>,
                          staged: Option<u64>,
                          dur: Option<u64>| {
            let mut ev = mk_disk(
                seq,
                t_us,
                t_us,
                SimDiskPhase::Complete,
                op,
                ino,
                parent,
                path,
                old_path,
                None,
                None,
                staged,
                dur,
                0,
            );
            ev.node_id = "n2".into();
            ev
        };
        let mut fin = mk_final(
            20,
            600,
            &[
                ("dump.rdb", 3, 128),
                ("appendonlydir/appendonly.aof.2.base.rdb", 11, 256),
                ("appendonlydir/appendonly.aof.manifest", 12, 64),
            ],
        );
        fin.node_id = "n2".into();

        run.simdisk_events = vec![
            // AOF dir created at boot, then durable via root FsyncDir after SAVE
            mk_n2_disk(
                1,
                200,
                SimDiskOp::Mkdir,
                Some(10),
                Some(1),
                Some("appendonlydir"),
                None,
                None,
                None,
            ),
            // Earlier regular SAVE: temp-1001.rdb -> dump.rdb
            mk_n2_disk(
                2,
                250,
                SimDiskOp::Open,
                Some(3),
                Some(1),
                Some("temp-1001.rdb"),
                None,
                Some(0),
                Some(0),
            ),
            mk_n2_disk(
                3,
                260,
                SimDiskOp::Write,
                Some(3),
                Some(1),
                Some("temp-1001.rdb"),
                None,
                Some(128),
                Some(0),
            ),
            mk_n2_disk(
                4,
                270,
                SimDiskOp::Fsync,
                Some(3),
                Some(1),
                Some("temp-1001.rdb"),
                None,
                Some(128),
                Some(128),
            ),
            mk_n2_disk(
                5,
                280,
                SimDiskOp::Rename,
                Some(3),
                Some(1),
                Some("dump.rdb"),
                Some("temp-1001.rdb"),
                Some(128),
                Some(128),
            ),
            mk_n2_disk(
                6,
                290,
                SimDiskOp::FsyncDir,
                Some(1),
                None,
                Some("."),
                None,
                None,
                None,
            ),
            // Post-load dual-channel AOFRW base (inode 11) + manifest (inode 12)
            mk_n2_disk(
                7,
                405,
                SimDiskOp::Open,
                Some(11),
                Some(1),
                Some("temp-rewriteaof-1013.aof"),
                None,
                Some(0),
                Some(0),
            ),
            mk_n2_disk(
                8,
                420,
                SimDiskOp::Write,
                Some(11),
                Some(1),
                Some("temp-rewriteaof-1013.aof"),
                None,
                Some(256),
                Some(0),
            ),
            mk_n2_disk(
                9,
                430,
                SimDiskOp::Fsync,
                Some(11),
                Some(1),
                Some("temp-rewriteaof-1013.aof"),
                None,
                Some(256),
                Some(256),
            ),
            mk_n2_disk(
                10,
                440,
                SimDiskOp::Rename,
                Some(11),
                Some(10),
                Some("appendonlydir/appendonly.aof.2.base.rdb"),
                Some("temp-rewriteaof-1013.aof"),
                Some(256),
                Some(256),
            ),
            mk_n2_disk(
                11,
                445,
                SimDiskOp::Open,
                Some(12),
                Some(10),
                Some("appendonlydir/temp-appendonly.aof.manifest"),
                None,
                Some(0),
                Some(0),
            ),
            mk_n2_disk(
                12,
                450,
                SimDiskOp::Write,
                Some(12),
                Some(10),
                Some("appendonlydir/temp-appendonly.aof.manifest"),
                None,
                Some(64),
                Some(0),
            ),
            mk_n2_disk(
                13,
                455,
                SimDiskOp::Fsync,
                Some(12),
                Some(10),
                Some("appendonlydir/temp-appendonly.aof.manifest"),
                None,
                Some(64),
                Some(64),
            ),
            mk_n2_disk(
                14,
                460,
                SimDiskOp::Rename,
                Some(12),
                Some(10),
                Some("appendonlydir/appendonly.aof.manifest"),
                Some("appendonlydir/temp-appendonly.aof.manifest"),
                Some(64),
                Some(64),
            ),
            mk_n2_disk(
                15,
                465,
                SimDiskOp::FsyncDir,
                Some(10),
                None,
                Some("appendonlydir"),
                None,
                None,
                None,
            ),
            fin,
        ];

        reconstruct_nodes(&run, &ClockModel::empty(), &[])
    };

    let post_res = run_case(true);
    let post_rs = &post_res.nodes["n2"].repl_syncs[0];
    assert_eq!(
        post_rs.durable_us,
        Some(465),
        "post-swap AOF rewrite must certify full sync durable at manifest FsyncDir"
    );

    let pre_res = run_case(false);
    let pre_rs = &pre_res.nodes["n2"].repl_syncs[0];
    assert_eq!(
        pre_rs.durable_us, None,
        "pre-ReplSync AOF fork must NOT certify a subsequent full sync durable"
    );
}

#[test]
fn forkless_complete_altdir_paths_preserve_subdir_without_root_collision() {
    let cfg = NodeConfig::default();
    let boot = mk_boot(1, 100, BootMode::Empty, TraceAofState::Off, None, &[]);
    let forkless = NodeTraceRecord {
        node_id: "n1".into(),
        boot_id: 1,
        seq: 2,
        t_us: 500,
        wall_ms: 1_500,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
            target: ForklessTarget::Disk,
            ok: true,
            cut_seq: 1,
            repl_offset: 0,
            temp_file: Some(
                "/dev/shm/valkey-dst-test/data/n1/altdir/temp-forkless-1001-1.rdb".into(),
            ),
            final_file: Some("/dev/shm/valkey-dst-test/data/n1/altdir/dump.rdb".into()),
        }),
    };
    let parsed = parse_node_trace(&[boot, forkless], &cfg);
    let cands = &parsed.boots[0].snapshots[0].candidate_paths;
    assert!(
        cands.iter().any(|c| c == "altdir/temp-forkless-1001-1.rdb"),
        "expected subdir temp_file candidate: {cands:?}"
    );
    assert!(
        cands.iter().any(|c| c == "altdir/dump.rdb"),
        "expected subdir final_file candidate: {cands:?}"
    );
    assert!(
        !cands.iter().any(|c| c == "dump.rdb"),
        "altdir save must NOT collide with root dump.rdb candidate: {cands:?}"
    );
}

#[test]
fn pre_write_internal_deletes_tracks_multikey_crossdb_and_hash_commands() {
    let mk_eu = |eu_idx: usize, cause: MutateCause, db: DbId, argv: &[&str]| RawEu {
        eu_idx,
        first_seq: eu_idx as u64 + 1,
        last_seq: eu_idx as u64 + 1,
        t_us: (eu_idx as u64 + 1) * 100,
        wall_ms: 1_000_000 + eu_idx as i64,
        cause,
        conn_id: (cause == MutateCause::Client).then(|| "c1".into()),
        wire_seq: (cause == MutateCause::Client).then_some(eu_idx as u64 + 1),
        aof: None,
        repl: None,
        records: vec![MutateSubOp {
            seq: eu_idx as u64 + 1,
            tx_index: 0,
            cause,
            db,
            argv: argv.iter().map(|&s| ByteStr::from(s)).collect(),
            aof: None,
            repl: None,
        }],
    };

    let eus = vec![
        // Negative #1: genuine pre-write internal delete before any client touch.
        mk_eu(0, MutateCause::Internal, 1, &["DEL", "untouched"]),
        // Positive #1: MSETEX (argv[1] is numkeys "2", keys are s:3 and s:0).
        mk_eu(
            1,
            MutateCause::Client,
            1,
            &[
                "MSETEX", "2", "s:3", "v_new", "s:0", "v_other", "NX", "PXAT", "2000000",
            ],
        ),
        mk_eu(2, MutateCause::Internal, 1, &["DEL", "s:3"]),
        mk_eu(3, MutateCause::Internal, 1, &["DEL", "s:0"]),
        // Positive #2: MSET second key k2.
        mk_eu(4, MutateCause::Client, 0, &["MSET", "k1", "v1", "k2", "v2"]),
        mk_eu(5, MutateCause::Internal, 0, &["DEL", "k2"]),
        // Positive #3: RENAME destination key.
        mk_eu(6, MutateCause::Client, 0, &["RENAME", "r_src", "r_dst"]),
        mk_eu(7, MutateCause::Internal, 0, &["DEL", "r_dst"]),
        // Positive #4 + Negative #3: COPY cross-DB marks dst on db 1, does NOT wipe
        // untouched sibling hash fields on source hash `h_src` in db 0.
        mk_eu(
            8,
            MutateCause::Client,
            0,
            &["COPY", "h_src", "c_dst", "DB", "1", "REPLACE"],
        ),
        mk_eu(9, MutateCause::Internal, 1, &["DEL", "c_dst"]),
        mk_eu(10, MutateCause::Internal, 0, &["HDEL", "h_src", "f_exp"]),
        // Positive #5: MOVE cross-DB marks key on db 1.
        mk_eu(
            11,
            MutateCause::Client,
            0,
            &["MOVE", "m_key", "1", "REPLACE"],
        ),
        mk_eu(12, MutateCause::Internal, 1, &["DEL", "m_key"]),
        // Positive #6: HSETEX followed by last-field expiry emitting HDEL + DEL.
        mk_eu(
            13,
            MutateCause::Client,
            0,
            &[
                "HSETEX", "h_last", "PXAT", "2000000", "FIELDS", "1", "f1", "v1",
            ],
        ),
        mk_eu(14, MutateCause::Internal, 0, &["HDEL", "h_last", "f1"]),
        mk_eu(15, MutateCause::Internal, 0, &["DEL", "h_last"]),
        // Negative #2: HSET touches only f1; sibling field f2's internal HDEL MUST be kept.
        mk_eu(16, MutateCause::Client, 0, &["HSET", "h_keep", "f1", "v1"]),
        mk_eu(17, MutateCause::Internal, 0, &["HDEL", "h_keep", "f2"]),
    ];

    let keep = collect_boot_pre_write_internal_deletes(&eus);

    // Positives: NONE of these post-write internal deletes may falsely retain RDB keys.
    assert!(!keep.keys.contains(&(1, b"s:3".to_vec())));
    assert!(!keep.keys.contains(&(1, b"s:0".to_vec())));
    assert!(!keep.keys.contains(&(0, b"k2".to_vec())));
    assert!(!keep.keys.contains(&(0, b"r_dst".to_vec())));
    assert!(!keep.keys.contains(&(1, b"c_dst".to_vec())));
    assert!(!keep.keys.contains(&(1, b"m_key".to_vec())));
    assert!(!keep.keys.contains(&(0, b"h_last".to_vec())));
    assert!(!keep
        .hash_fields
        .contains(&(0, b"h_last".to_vec(), b"f1".to_vec())));

    // Negatives: genuine pre-write internal deletes MUST still be retained.
    assert!(keep.keys.contains(&(1, b"untouched".to_vec())));
    assert!(keep
        .hash_fields
        .contains(&(0, b"h_keep".to_vec(), b"f2".to_vec())));
    assert!(keep
        .hash_fields
        .contains(&(0, b"h_src".to_vec(), b"f_exp".to_vec())));
}

#[test]
fn rdb_boot_msetex_nx_after_expired_rdb_key_not_blocked_by_later_internal_del() {
    let mut run = base_loaded_run(false, &[]);

    // Boot 1 (t=100us, wall=1_000_000ms): set s:3 (exp=1_000_200, long expired before boot 2)
    // and s:near (exp=1_004_995, near-boundary key that survives rdbLoadRio at boot 2).
    let b1 = mk_boot(1, 100, BootMode::Empty, TraceAofState::Off, None, &[]);
    let mut set_s3 = mk_mutate(
        1,
        2,
        150,
        1,
        &["SET", "s:3", "old_val", "PXAT", "1000200"],
        None,
    );
    if let NodeTracePayload::Mutate(m) = &mut set_s3.payload {
        m.db = 1;
    }
    let mut set_near = mk_mutate(
        1,
        3,
        160,
        2,
        &["SET", "s:near", "near_val", "PXAT", "1004995"],
        None,
    );
    if let NodeTracePayload::Mutate(m) = &mut set_near.payload {
        m.db = 1;
    }
    let rdb_save = NodeTraceRecord {
        node_id: "n1".into(),
        boot_id: 1,
        seq: 4,
        t_us: 200_000,
        wall_ms: 1_000_200,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::RdbSave {
            cut_seq: 3,
            temp_file: "temp-1001.rdb".into(),
            filename: "dump.rdb".into(),
            req: 0,
            rdbflags: 0,
            repl_offset: 0,
            ok: true,
        }),
    };

    // Boot 2 (t=5_000_000us, wall=1_005_000ms): loads RDB.
    // - s:near has a pre-write internal DEL -> kept at boot start, deleted at seq=2.
    // - s:3 was expired in RDB (1_000_200 < 1_005_000), recreated by MSETEX ... NX at seq=3,
    //   then expires internally at seq=4 -> MUST be purged at boot start so MSETEX NX succeeds.
    let b2 = mk_boot(2, 5_000_000, BootMode::Rdb, TraceAofState::Off, None, &[]);
    let mut del_near = mk_mutate(2, 2, 5_010_000, 0, &["DEL", "s:near"], None);
    if let NodeTracePayload::Mutate(m) = &mut del_near.payload {
        m.db = 1;
        m.cause = MutateCause::Internal;
        m.conn_id = None;
        m.wire_seq = None;
    }
    let mut msetex = mk_mutate(
        2,
        3,
        5_100_000,
        1,
        &[
            "MSETEX",
            "2",
            "s:3",
            "fresh_val",
            "s:0",
            "fresh_s0",
            "NX",
            "PXAT",
            "1007100",
        ],
        None,
    );
    if let NodeTracePayload::Mutate(m) = &mut msetex.payload {
        m.db = 1;
    }
    let mut del_s3 = mk_mutate(2, 4, 7_110_000, 0, &["DEL", "s:3"], None);
    if let NodeTracePayload::Mutate(m) = &mut del_s3.payload {
        m.db = 1;
        m.cause = MutateCause::Internal;
        m.conn_id = None;
        m.wire_seq = None;
    }

    run.node_traces.insert(
        "n1".into(),
        vec![b1, set_s3, set_near, rdb_save, b2, del_near, msetex, del_s3],
    );
    run.simdisk_events = vec![
        mk_disk(
            1,
            180_000,
            180_000,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(2),
            Some(1),
            Some("temp-1001.rdb"),
            None,
            None,
            None,
            Some(0),
            Some(0),
            0,
        ),
        mk_disk(
            2,
            185_000,
            185_000,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(2),
            Some(1),
            Some("temp-1001.rdb"),
            None,
            Some(0),
            Some(128),
            Some(128),
            Some(0),
            0,
        ),
        mk_disk(
            3,
            190_000,
            190_000,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(2),
            Some(1),
            Some("temp-1001.rdb"),
            None,
            None,
            None,
            Some(128),
            Some(128),
            0,
        ),
        mk_disk(
            4,
            195_000,
            195_000,
            SimDiskPhase::Complete,
            SimDiskOp::Rename,
            Some(2),
            Some(1),
            Some("dump.rdb"),
            Some("temp-1001.rdb"),
            None,
            None,
            Some(128),
            Some(128),
            0,
        ),
        mk_disk(
            5,
            198_000,
            198_000,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(1),
            Some(1),
            Some("."),
            None,
            None,
            None,
            None,
            None,
            0,
        ),
        mk_crash(6, 4_000_000, 1, CrashPolicy::Land, &[("dump.rdb", 2, 128)]),
        mk_final(7, 8_000_000, &[("dump.rdb", 2, 128)]),
    ];

    let res = reconstruct_nodes(&run, &ClockModel::empty(), &[]);
    assert!(
        res.integrity_issues.is_empty(),
        "unexpected integrity issues: {:?}",
        res.integrity_issues
    );
    let tl = &res.nodes["n1"];
    let boot2 = tl.boots.iter().find(|b| b.boot_id == 2).unwrap();
    // s:3 MUST be purged on RDB load; s:near MUST be preserved until its pre-write DEL.
    assert!(
        boot2.start_state.get(1, b"s:3").is_none(),
        "expired RDB key s:3 must be purged when later DEL s:3 follows MSETEX"
    );
    assert_eq!(
        boot2.start_state.get(1, b"s:near").map(|e| &e.value),
        Some(&KvValue::String(b"near_val".to_vec())),
        "pre-write internal DEL key s:near must be preserved across RDB load"
    );

    // After MSETEX ... NX executes at boot 2 eu_idx=1, s:3 must hold `fresh_val` with PXAT 1007100.
    let msetex_eu = tl
        .units
        .iter()
        .find(|u| u.id.boot_id == 2 && u.first_seq == 3)
        .expect("boot 2 MSETEX EU");
    let after_msetex = tl.state_after(&msetex_eu.id).unwrap();
    let s3_entry = after_msetex
        .get(1, b"s:3")
        .expect("MSETEX NX must set s:3 after stale RDB key is purged");
    assert_eq!(s3_entry.value, KvValue::String(b"fresh_val".to_vec()));
    assert_eq!(s3_entry.expire_at_ms, Some(1_007_100));
    assert_eq!(
        after_msetex.get(1, b"s:0").map(|e| &e.value),
        Some(&KvValue::String(b"fresh_s0".to_vec()))
    );
}
