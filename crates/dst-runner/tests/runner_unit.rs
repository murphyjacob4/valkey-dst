// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Comprehensive unit & integration tests for the `dst-runner` crate.

use dst_runner::cli::{
    evaluate_bundle_verdict, parse_args, parse_io_threads_csv, parse_seed_spec, CliCommand,
    MinimiseSource, ReplaySource, RunSource, SweepResultEntry,
};
use dst_runner::determinism::{
    diff_trees, hash_run_tree, verify_determinism_digests, DeterminismFailure,
    EXCLUDED_WALL_CLOCK_FILES,
};
use dst_runner::execute::{copy_run_dir, write_pretty_json, RunMeta};
use dst_runner::paths::{discover_shadow_libc, PathOverrides, RunnerPaths};
use dst_runner::shadow_yaml::{
    any_io_threads_gt_1, render_shadow_yaml, render_valkey_conf, render_valkey_conf_for_topology,
    ShadowRunSpec,
};
use dst_runner::sometimes::{
    evaluate_batch, evaluate_run_dir, evaluate_run_observations, merge_assertions,
    RunSometimesInput, StoredOracleReport, StoredOracleStats,
};
use dst_schema::{
    CrashPolicy, DirectorEventKind, DirectorTraceRecord, FaultSchedule, ForkPurpose, InitialRole,
    LifecycleEvent, NodeTracePayload, NodeTraceRecord, QuiesceEnvelope, ServerNodeSpec,
    SimDiskEndpointSpec, SimDiskEventRecord, SimDiskOp, SimDiskPhase, SimFaultsEventKind,
    SimFaultsTraceRecord, SometimesAssertion, TopologyMode, TopologySpec, SCHEMA_VERSION_V1,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn make_server_node(id: &str, ip: &str, simdisk_enabled: bool, io_threads: u32) -> ServerNodeSpec {
    let mut cfg = BTreeMap::new();
    cfg.insert("save".to_owned(), vec![String::new()]);
    cfg.insert("appendonly".to_owned(), vec!["yes".to_owned()]);
    cfg.insert("io-threads".to_owned(), vec![io_threads.to_string()]);
    ServerNodeSpec {
        node_id: id.to_owned(),
        ip: ip.to_owned(),
        port: 6379,
        cluster_bus_port: None,
        bandwidth_mbps: 1000,
        initial_role: InitialRole::Primary,
        initial_primary_node: None,
        initial_slots: None,
        simdisk_enabled,
        auto_restart_ms: Some(500),
        valkey_config: cfg,
    }
}

fn make_shadow_spec(nodes: Vec<ServerNodeSpec>, planted_bug: Option<&str>) -> ShadowRunSpec {
    let mode = if nodes.len() == 1 {
        TopologyMode::Standalone
    } else {
        TopologyMode::Replication
    };
    ShadowRunSpec {
        schedule: FaultSchedule {
            schema_version: SCHEMA_VERSION_V1,
            seed: 4242,
            scenario: "integration_unit".to_owned(),
            topology: TopologySpec {
                mode,
                switch_latency_us: 400,
                simdisk: SimDiskEndpointSpec {
                    ip: "11.0.0.100".to_owned(),
                    data_port: 19001,
                    ctrl_port: 19002,
                },
                client_ip: "11.0.0.10".to_owned(),
                nodes,
            },
            quiesce: QuiesceEnvelope {
                fault_start_ms: 2000,
                fault_stop_ms: 5000,
                settle_ms: 500,
                quiesce_lead_ms: 300,
                liveness_bound_ms: 1000,
                liveness_sustain_ms: 500,
                stop_time_ms: 8000,
                no_quiesce: false,
            },
            expected_violations: Vec::new(),
            sometimes_assertions: Vec::new(),
            atoms: Vec::new(),
        },
        work_root: PathBuf::from("/dev/shm/valkey-dst-test01"),
        valkey_server_bin: PathBuf::from("/opt/dst/src/valkey-server"),
        simfaults_supervisor_bin: PathBuf::from("/opt/dst/c/build/simfaults_supervisor"),
        simdisk_server_bin: PathBuf::from("/opt/dst/target/release/simdisk_server"),
        sim_client_bin: PathBuf::from("/opt/dst/target/release/sim_client"),
        libsimdisk_preload: PathBuf::from("/opt/dst/c/build/libsimdisk_preload.so"),
        libsimfaults_preload: PathBuf::from("/opt/dst/c/build/libsimfaults_preload.so"),
        libshadow_compat: PathBuf::from("/opt/dst/c/build/libshadow_compat.so"),
        libshadow_libc: PathBuf::from("/opt/shadow/lib/libshadow_libc.so"),
        planted_bug: planted_bug.map(str::to_owned),
    }
}

#[test]
fn valkey_conf_rendering_handles_quoting_escaping_and_sorted_order() {
    let mut node = make_server_node("n1", "11.0.0.1", true, 1);
    node.valkey_config
        .insert("z-custom".to_owned(), vec!["val #with hash".to_owned()]);
    node.valkey_config
        .insert("a-first".to_owned(), vec!["hello world".to_owned()]);
    node.valkey_config
        .insert("save".to_owned(), vec![String::new(), "900 1".to_owned()]);
    node.valkey_config
        .insert("dir".to_owned(), vec!["/should/be/skipped".to_owned()]);

    let conf = render_valkey_conf(&node, Path::new("/dev/shm/run/data/n1"));
    assert!(conf.contains("dir /dev/shm/run/data/n1\n"));
    assert!(!conf.contains("/should/be/skipped"));
    assert!(conf.contains("a-first \"hello world\"\n"));
    assert!(conf.contains("save \"\"\n"));
    assert!(conf.contains("save \"900 1\"\n"));
    assert!(conf.contains("z-custom \"val #with hash\"\n"));

    let pos_a = conf.find("a-first").unwrap();
    let pos_ao = conf.find("appendonly").unwrap();
    let pos_save = conf.find("save \"\"").unwrap();
    let pos_z = conf.find("z-custom").unwrap();
    assert!(pos_a < pos_ao && pos_ao < pos_save && pos_save < pos_z);
}

#[test]
fn shadow_yaml_simdisk_disabled_uses_3_preloads_and_client_none() {
    let node = make_server_node("n1", "11.0.0.1", false, 1);
    let yaml = render_shadow_yaml(&make_shadow_spec(vec![node], None));

    assert!(yaml.contains("use_preload_libc: false"));
    assert!(yaml.contains("model_unblocked_syscall_latency: false"));
    assert!(!yaml.contains("\n  unblocked_syscall_latency:"));
    assert!(!yaml.contains("libsimdisk_preload.so"));
    assert!(!yaml.contains("--simdisk-dir"));
    assert!(yaml.contains("\"--simdisk-ctrl\"\n          - \"none\""));
    assert!(yaml.contains(
        "/opt/dst/c/build/libsimfaults_preload.so:/opt/dst/c/build/libshadow_compat.so:/opt/shadow/lib/libshadow_libc.so"
    ));
    assert!(!yaml.contains("VALKEY_DST_PLANTED_BUG"));
    assert!(!yaml.contains("--origin-ns"));
}

#[test]
fn shadow_yaml_multinode_and_mixed_io_threads() {
    let n1 = make_server_node("n1", "11.0.0.1", true, 1);
    let mut n2 = make_server_node("n2", "11.0.0.2", true, 4);
    n2.initial_role = InitialRole::Replica;
    n2.initial_primary_node = Some("n1".to_owned());

    assert!(any_io_threads_gt_1(&[n1.clone(), n2.clone()]));
    let yaml = render_shadow_yaml(&make_shadow_spec(
        vec![n1, n2],
        Some("skip_manifest_dir_fsync"),
    ));

    assert!(yaml.contains("stop_time: \"8300ms\""));
    assert!(yaml.contains("model_unblocked_syscall_latency: true"));
    assert!(yaml.contains("  unblocked_syscall_latency: \"50us\""));
    assert!(yaml.contains("  max_unapplied_cpu_latency: \"50us\""));
    assert!(yaml.contains("SHADOW_COMPAT_FAKE_PROC_STAT: \"1\""));
    assert!(yaml.contains("network_node_id: 1"));
    assert!(yaml.contains("network_node_id: 2"));
    assert!(yaml.contains("network_node_id: 3"));
    assert!(yaml.contains("network_node_id: 4"));
    assert!(yaml.contains(
        "SIMFAULTS_NODE_MAP: \"n1=11.0.0.1,n2=11.0.0.2,client=11.0.0.10,simdisk=11.0.0.100\""
    ));
    assert!(yaml.contains("VALKEY_DST_PLANTED_BUG: \"skip_manifest_dir_fsync\""));
    assert!(!yaml.contains("--origin-ns"));
}

#[test]
fn determinism_detects_missing_files_and_ignores_all_allowlisted_files() {
    let left = TempDir::new().unwrap();
    let right = TempDir::new().unwrap();

    for (dir, scratch_id) in [(left.path(), "runA01"), (right.path(), "runB02")] {
        let scratch = format!("/dev/shm/valkey-dst-{scratch_id}");
        fs::create_dir_all(dir.join("conf")).unwrap();
        fs::create_dir_all(dir.join("shadow.data/hosts/n1")).unwrap();
        fs::create_dir_all(dir.join("traces/n1")).unwrap();

        fs::write(dir.join("workload.json"), b"{\"seed\":1}\n").unwrap();
        fs::write(dir.join("conf/n1.conf"), format!("dir {scratch}/data/n1\n")).unwrap();
        fs::write(
            dir.join("shadow.data/hosts/n1/valkey.1000.stderr"),
            format!("starting in {scratch}/data/n1\n"),
        )
        .unwrap();
        fs::write(
            dir.join("shadow.data/processed-config.yaml"),
            format!("path: {scratch}/conf/n1.conf\n"),
        )
        .unwrap();
        fs::write(dir.join("traces/n1/node_trace.jsonl"), b"{\"seq\":1}\n").unwrap();
    }

    // Add varying allowlisted files ONLY in `left` to verify exclusion works even on presence mismatch.
    for excluded in EXCLUDED_WALL_CLOCK_FILES {
        let p = left.path().join(excluded);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, b"volatile wall-clock content").unwrap();
    }

    let h_left = hash_run_tree(left.path(), None).unwrap();
    let h_right = hash_run_tree(right.path(), None).unwrap();
    assert!(diff_trees(&h_left, &h_right).is_identical());

    // Now add an extra non-allowlisted file on right and ensure it is caught.
    fs::write(right.path().join("traces/n1/extra.jsonl"), b"{}\n").unwrap();
    let h_right2 = hash_run_tree(right.path(), None).unwrap();
    let diff = diff_trees(&h_left, &h_right2);
    assert!(!diff.is_identical());
    assert_eq!(diff.only_in_right, vec!["traces/n1/extra.jsonl".to_owned()]);

    // And verify_determinism_digests reports NonDeterministic.
    let err = verify_determinism_digests(&h_left, &h_right2, &h_right2).unwrap_err();
    assert!(matches!(err, DeterminismFailure::NonDeterministic(_)));
}

#[test]
fn sometimes_evaluate_run_dir_reads_structured_jsonl_and_oracle_report() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("traces/n1")).unwrap();

    let dir_ev = DirectorTraceRecord {
        seq: 1,
        t_us: 2_600_000,
        event: DirectorEventKind::AtomFired,
        atom_id: Some(1),
        action_kind: Some("disk_errno".to_owned()),
        resolved_target: Some("n1".to_owned()),
        detail: None,
    };
    fs::write(
        dir.path().join("director_trace.jsonl"),
        format!("{}\n", serde_json::to_string(&dir_ev).unwrap()),
    )
    .unwrap();

    let sd_crash = SimDiskEventRecord {
        seq: 1,
        node_id: "n1".to_owned(),
        t_us: 3_000_000,
        submit_us: 3_000_000,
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
        durable_files: None,
    };
    fs::write(
        dir.path().join("simdisk_history.jsonl"),
        format!("{}\n", serde_json::to_string(&sd_crash).unwrap()),
    )
    .unwrap();

    let nt = NodeTraceRecord {
        node_id: "n1".to_owned(),
        boot_id: 1,
        seq: 1,
        t_us: 2_700_000,
        wall_ms: 946_684_802_700,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
            purpose: ForkPurpose::Aof,
            child_pid: 1005,
            cut_seq: 4,
            repl_offset: 0,
            temp_file: Some("temp-rewriteaof-1005.aof".to_owned()),
            final_file: None,
        }),
    };
    fs::write(
        dir.path().join("traces/n1/node_trace.jsonl"),
        format!("{}\n", serde_json::to_string(&nt).unwrap()),
    )
    .unwrap();

    let sf = SimFaultsTraceRecord {
        t_us: 2_800_000,
        node_id: "n1".to_owned(),
        event: SimFaultsEventKind::PauseEnter,
        clock: None,
        wall_ms: None,
        delta_us: None,
        ppm: None,
        start_ms: Some(2800),
        end_ms: Some(3000),
        freeze_monotonic: Some(false),
        duration_us: Some(200_000),
        src: None,
        dst: None,
        port: None,
        mode: None,
        direction: None,
        fd: None,
        open_accepted_tcp_fds: None,
        open_connect_tcp_fds: None,
        epoll_registered_fds: None,
        total_accepts: None,
        total_closes: None,
        close_while_in_epoll_count: None,
    };
    fs::write(
        dir.path().join("traces/n1/simfaults_trace.jsonl"),
        format!("{}\n", serde_json::to_string(&sf).unwrap()),
    )
    .unwrap();

    let report = StoredOracleReport {
        ok: true,
        run_dir: Some(".".to_owned()),
        violations: Vec::new(),
        stats: StoredOracleStats {
            snapshots_verified: 1,
            ..StoredOracleStats::default()
        },
        reachability: BTreeMap::from([("custom_plugin_hit".to_owned(), 3)]),
    };
    write_pretty_json(&dir.path().join("oracle_report.json"), &report).unwrap();

    let hits = evaluate_run_dir(dir.path(), None).unwrap();
    for expected in [
        "crash_executed",
        "disk_fault_injected",
        "snapshot_verified",
        "bgrewrite_executed",
        "pause_executed",
        "custom_plugin_hit",
    ] {
        assert!(hits.contains(expected), "expected hit `{expected}`");
    }
    assert!(!hits.contains("bgsave_executed"));
    assert!(!hits.contains("clock_fault_executed"));
}

#[test]
fn sometimes_merge_and_non_round_batch_math() {
    let a = vec![SometimesAssertion {
        id: "crash_executed".to_owned(),
        min_hits_per_100_seeds: 15,
    }];
    let b = vec![
        SometimesAssertion {
            id: "crash_executed".to_owned(),
            min_hits_per_100_seeds: 20,
        },
        SometimesAssertion {
            id: "snapshot_verified".to_owned(),
            min_hits_per_100_seeds: 80,
        },
    ];
    let merged = merge_assertions([a.as_slice(), b.as_slice()]);
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[0].id, "crash_executed");
    assert_eq!(merged[0].min_hits_per_100_seeds, 20);

    // 75 runs with threshold 20/100 => exact minimum is 15 hits (15*100 == 20*75).
    let mut hits_vec = vec![BTreeSet::new(); 75];
    for set in hits_vec.iter_mut().take(15) {
        set.insert("crash_executed".to_owned());
    }
    for set in hits_vec.iter_mut().take(60) {
        set.insert("snapshot_verified".to_owned());
    }
    let rep_exact = evaluate_batch(&merged, &hits_vec);
    assert!(rep_exact.enforced);
    assert!(rep_exact.all_passed);

    // 14 hits on 75 runs => 1400 < 1500 => must fail.
    hits_vec[0].remove("crash_executed");
    let rep_miss = evaluate_batch(&merged, &hits_vec);
    assert!(rep_miss.enforced);
    assert!(!rep_miss.all_passed);
}

#[test]
fn cli_validation_rejects_conflicting_or_invalid_arguments() {
    assert!(parse_args(&os_args(&[])).is_err());
    assert!(parse_args(&os_args(&["bogus-cmd"])).is_err());
    assert!(parse_args(&os_args(&[
        "run",
        "--profile",
        "smoke",
        "--schedule",
        "foo.json"
    ]))
    .is_err());
    assert!(parse_args(&os_args(&[
        "replay",
        "--run-dir",
        "a",
        "--results",
        "b.jsonl"
    ]))
    .is_err());
    assert!(parse_args(&os_args(&[
        "verify-determinism",
        "--seed-a",
        "5",
        "--seed-b",
        "5"
    ]))
    .is_err());
    assert!(parse_args(&os_args(&["sweep", "--seeds", "10", "--jobs", "0"])).is_err());
    assert!(parse_args(&os_args(&["minimise", "--run-dir", "/tmp/x"])).is_err());

    assert_eq!(parse_io_threads_csv("1, 2, 4").unwrap(), vec![1, 2, 4]);
    assert!(parse_io_threads_csv("1,0").is_err());
    assert!(parse_seed_spec("5..5").is_err());

    // Test US spelling alias `minimize` and `--replay --run-dir` form.
    let m = parse_args(&os_args(&[
        "minimize",
        "--run-dir",
        "/tmp/in",
        "--out-dir",
        "/tmp/out",
    ]))
    .unwrap();
    assert!(matches!(
        m.command,
        CliCommand::Minimise {
            source: MinimiseSource::RunDir(_),
            shrink_ops: true,
            ..
        }
    ));

    let r = parse_args(&os_args(&[
        "--replay",
        "--results",
        "/tmp/results.jsonl",
        "--verify-byte-identical",
    ]))
    .unwrap();
    assert_eq!(
        r.command,
        CliCommand::Replay {
            source: ReplaySource::ResultsFile(PathBuf::from("/tmp/results.jsonl")),
            verify_byte_identical: true,
            out_dir: None,
        }
    );

    let run_sched = parse_args(&os_args(&["--schedule", "/tmp/bundle.json"])).unwrap();
    assert_eq!(
        run_sched.command,
        CliCommand::Run {
            source: RunSource::SchedulePath(PathBuf::from("/tmp/bundle.json")),
            io_threads: None,
            out_dir: None,
            expect_violations: Vec::new(),
        }
    );
}

#[test]
fn shadow_libc_discovery_checks_lib64_and_portable_meta_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let shadow_bin = tmp.path().join("shadow-install/bin/shadow");
    let shadow_libc = tmp.path().join("shadow-install/lib64/libshadow_libc.so");
    fs::create_dir_all(shadow_bin.parent().unwrap()).unwrap();
    fs::create_dir_all(shadow_libc.parent().unwrap()).unwrap();
    fs::write(&shadow_bin, b"#!/bin/sh\n").unwrap();
    let mut perms = fs::metadata(&shadow_bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&shadow_bin, perms).unwrap();
    fs::write(&shadow_libc, b"elf").unwrap();

    assert_eq!(
        discover_shadow_libc(Some(&shadow_bin)).as_deref(),
        Some(shadow_libc.as_path())
    );

    // Verify RunMeta and SweepResultEntry serialize cleanly with relative paths only.
    let meta = RunMeta {
        schema_version: SCHEMA_VERSION_V1,
        workload_file: "workload.json".to_owned(),
        fault_schedule_file: "fault_schedule.json".to_owned(),
        shadow_yaml_file: "shadow.yaml".to_owned(),
        oracle_report_file: "oracle_report.json".to_owned(),
        seed: 1001,
        suite: "smoke".to_owned(),
        scenario: "smoke_1001".to_owned(),
        plugins: Vec::new(),
        planted_bug: None,
        shadow_exit_code: Some(0),
        timed_out: false,
        wall_ms: 420,
    };
    let meta_json = serde_json::to_string(&meta).unwrap();
    assert!(!meta_json.contains("/dev/shm"));
    let meta_back: RunMeta = serde_json::from_str(&meta_json).unwrap();
    assert_eq!(meta_back, meta);

    let entry = SweepResultEntry {
        schema_version: SCHEMA_VERSION_V1,
        profile: "smoke".to_owned(),
        seed: 1001,
        io_threads_override: Some(2),
        ok: true,
        timed_out: false,
        shadow_exit_code: Some(0),
        wall_ms: 500,
        violations: Vec::new(),
        safety_violations: 0,
        liveness_violations: 0,
        snapshots_verified: 1,
        client_ops: 25,
        sometimes_hits: BTreeSet::from(["snapshot_verified".to_owned()]),
        run_dir: Some("seed_1001".to_owned()),
        error: None,
    };
    let line = serde_json::to_string(&entry).unwrap();
    let back: SweepResultEntry = serde_json::from_str(&line).unwrap();
    assert_eq!(back, entry);

    // Verify copy_run_dir + RunnerPaths + evaluate_bundle_verdict sanity.
    let src = tmp.path().join("src_dir");
    let dst = tmp.path().join("dst_dir");
    fs::create_dir_all(&src).unwrap();
    write_pretty_json(&src.join("run_meta.json"), &meta).unwrap();
    copy_run_dir(&src, &dst).unwrap();
    assert!(dst.join("run_meta.json").is_file());

    let err =
        RunnerPaths::discover_with_env(&PathOverrides::default(), Some(tmp.path()), None, |_| None)
            .unwrap_err();
    assert!(err.contains("--repo-root"));

    let empty_fired = BTreeSet::new();
    let v = evaluate_bundle_verdict(&empty_fired, &[], &[], false);
    assert!(v.passed);
}

#[test]
fn valkey_conf_topology_emits_unquoted_replicaof_and_3node_yaml_isolates_simdisk() {
    let n1 = make_server_node("n1", "11.0.0.1", true, 1);
    let mut n2 = make_server_node("n2", "11.0.0.2", true, 2);
    n2.initial_role = InitialRole::Replica;
    n2.initial_primary_node = Some("n1".to_owned());
    let mut n3 = make_server_node("n3", "11.0.0.3", true, 4);
    n3.initial_role = InitialRole::Replica;
    n3.initial_primary_node = Some("n1".to_owned());
    n3.valkey_config
        .insert("replicaof".to_owned(), vec!["11.0.0.1 6379".to_owned()]);

    let nodes = vec![n1.clone(), n2.clone(), n3.clone()];
    let c1 = render_valkey_conf_for_topology(&n1, &nodes, Path::new("/dev/shm/run/data/n1"));
    let c2 = render_valkey_conf_for_topology(&n2, &nodes, Path::new("/dev/shm/run/data/n2"));
    let c3 = render_valkey_conf_for_topology(&n3, &nodes, Path::new("/dev/shm/run/data/n3"));

    assert!(!c1.contains("replicaof"));
    assert!(c2.contains("replicaof 11.0.0.1 6379\n"));
    assert!(!c2.contains("replicaof \"11.0.0.1 6379\""));
    assert!(c3.contains("replicaof 11.0.0.1 6379\n"));
    assert!(!c3.contains("replicaof \"11.0.0.1 6379\""));

    let yaml = render_shadow_yaml(&make_shadow_spec(nodes, None));
    assert!(yaml.contains(
        "SIMFAULTS_NODE_MAP: \"n1=11.0.0.1,n2=11.0.0.2,n3=11.0.0.3,client=11.0.0.10,simdisk=11.0.0.100\""
    ));
    for nid in ["n1", "n2", "n3"] {
        assert!(yaml.contains(&format!("/dev/shm/valkey-dst-test01/data/{nid}")));
        assert!(yaml.contains(&format!("/dev/shm/valkey-dst-test01/scratch/{nid}")));
        assert!(yaml.contains(&format!(
            "/dev/shm/valkey-dst-test01/traces/{nid}/node_trace.jsonl"
        )));
    }
}

#[test]
fn sometimes_observations_detect_replication_and_partition_predicates() {
    let obs = RunSometimesInput {
        director_trace: vec![DirectorTraceRecord {
            seq: 1,
            t_us: 1_000_000,
            event: DirectorEventKind::AtomFired,
            atom_id: Some(1),
            action_kind: Some("network_partition".to_owned()),
            resolved_target: Some("n1,n2".to_owned()),
            detail: None,
        }],
        simdisk_events: Vec::new(),
        node_traces: vec![
            NodeTraceRecord {
                node_id: "n2".to_owned(),
                boot_id: 1,
                seq: 1,
                t_us: 1_100_000,
                wall_ms: 1100,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                    primary_replid: "a".repeat(40),
                    primary_initial_offset: 42,
                    full_sync: true,
                }),
            },
            NodeTraceRecord {
                node_id: "n2".to_owned(),
                boot_id: 1,
                seq: 2,
                t_us: 1_200_000,
                wall_ms: 1200,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                    primary_replid: "a".repeat(40),
                    primary_initial_offset: 64,
                    full_sync: false,
                }),
            },
            NodeTraceRecord {
                node_id: "n2".to_owned(),
                boot_id: 1,
                seq: 3,
                t_us: 1_300_000,
                wall_ms: 1300,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                    role: dst_schema::NodeRole::Primary,
                    replid: "b".repeat(40),
                    repl_offset: 64,
                    replid2: "a".repeat(40),
                    second_replid_offset: 65,
                    primary_host: None,
                    primary_port: None,
                }),
            },
            NodeTraceRecord {
                node_id: "n1".to_owned(),
                boot_id: 1,
                seq: 4,
                t_us: 1_400_000,
                wall_ms: 1400,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
                    target: dst_schema::ForklessTarget::Socket,
                    cut_seq: 3,
                    repl_offset: 42,
                    ok: true,
                    temp_file: None,
                    final_file: None,
                }),
            },
        ],
        simfaults_traces: vec![
            SimFaultsTraceRecord {
                node_id: "n1".to_owned(),
                t_us: 1_000_000,
                event: SimFaultsEventKind::PartitionApply,
                clock: None,
                wall_ms: None,
                delta_us: None,
                ppm: None,
                start_ms: Some(1000),
                end_ms: Some(1500),
                freeze_monotonic: None,
                duration_us: None,
                src: Some("n1".to_owned()),
                dst: Some("n2".to_owned()),
                port: Some(6379),
                mode: Some("blackhole".to_owned()),
                direction: Some("symmetric".to_owned()),
                fd: None,
                open_accepted_tcp_fds: None,
                open_connect_tcp_fds: None,
                epoll_registered_fds: None,
                total_accepts: None,
                total_closes: None,
                close_while_in_epoll_count: None,
            },
            SimFaultsTraceRecord {
                node_id: "n1".to_owned(),
                t_us: 1_500_000,
                event: SimFaultsEventKind::PartitionHeal,
                clock: None,
                wall_ms: None,
                delta_us: None,
                ppm: None,
                start_ms: Some(1000),
                end_ms: Some(1500),
                freeze_monotonic: None,
                duration_us: None,
                src: Some("n1".to_owned()),
                dst: Some("n2".to_owned()),
                port: Some(6379),
                mode: Some("blackhole".to_owned()),
                direction: Some("symmetric".to_owned()),
                fd: None,
                open_accepted_tcp_fds: None,
                open_connect_tcp_fds: None,
                epoll_registered_fds: None,
                total_accepts: None,
                total_closes: None,
                close_while_in_epoll_count: None,
            },
        ],
        snapshots_verified: 2,
        reachability: BTreeMap::new(),
    };

    let hits = evaluate_run_observations(&obs);
    for expected in [
        "partition_applied",
        "partition_healed",
        "fullresync_executed",
        "partial_resync_executed",
        "role_changed",
        "forkless_complete",
        "snapshot_verified",
    ] {
        assert!(
            hits.contains(expected),
            "missing sometimes hit `{expected}` in {hits:?}"
        );
    }
}
