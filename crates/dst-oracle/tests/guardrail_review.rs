// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Adversarial guardrail, `HistoryIntegrity`, real-trace fixture, and Phase 1 Blind-Spot
//! conformance suite for `dst-oracle`.

mod common;

use common::ref_sim::{simulate, RefAction, RefCrashPolicy, RefScenario};
use common::{
    assert_has_violations, assert_ok, assert_violations_exact, bs, build_minimal_rdb, bulk,
    crc64_jones, locate_live_bins, resp_array, resp_cmd, resp_err, resp_int, sha256_hex, status_ok,
    ExpectedViolation, SyntheticRunBuilder, AOF_BASE_1, AOF_DIR, AOF_INCR_1, AOF_MANIFEST, NODE_ID,
    RDB_FILE, SHADOW_EPOCH_MS,
};
use dst_oracle::{check_run_dir, OracleConfig, OracleError, PluginRegistry};
use dst_schema::{
    AofAnchor, BootMode, ClientHistoryRecord, ClientOutcome, CrashPolicy, DirectorEventKind,
    DirectorTraceRecord, ForkPurpose, LifecycleEvent, MutateCause, MutateRecord, NodeTracePayload,
    NodeTraceRecord, ReplAnchor, RespValue, SideEffectKind, SideEffectRecord, SimDiskEventRecord,
    SimDiskOp, SimDiskPhase, SupervisorEventKind, SupervisorEventRecord, TrackingInvalidationMode,
};
use serde::Serialize;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

// ============================================================================
// Compact DRY Helpers
// ============================================================================

const ROOT_INO: u64 = 1;
const AOF_DIR_INO: u64 = 2;

fn ev(inv: &'static str) -> ExpectedViolation {
    ExpectedViolation::new(inv)
}

fn ev_n(inv: &'static str, msg: &str) -> ExpectedViolation {
    ev(inv).node(NODE_ID).msg_contains(msg)
}

fn ev_op(inv: &'static str, op: u64, msg: &str) -> ExpectedViolation {
    ev(inv).op_id(op).node(NODE_ID).msg_contains(msg)
}

fn aof_always() -> SyntheticRunBuilder {
    let mut b = SyntheticRunBuilder::new_aof_always();
    b.add_bootstrap_aof_init();
    b
}

fn aof_everysec() -> SyntheticRunBuilder {
    let mut b = SyntheticRunBuilder::new_aof_everysec();
    b.add_bootstrap_aof_init();
    b
}

fn live_samples(b: &mut SyntheticRunBuilder) {
    b.add_sample(7_200_000, true).add_sample(8_000_000, true);
}

fn finish_aof(b: &mut SyntheticRunBuilder) {
    live_samples(b);
    b.record_final_snapshot(8_900_000);
}

fn crash_drop(b: &mut SyntheticRunBuilder, t: u64) {
    b.record_crash_and_reboot(t, CrashPolicy::Drop, t + 200_000, BootMode::Aof);
}

fn crash_sabotage(b: &mut SyntheticRunBuilder, t: u64, max_bytes: u64) {
    let pol = CrashPolicy::SabotageDropDurableBytes { max_bytes };
    b.record_crash_and_reboot(t, pol, t + 200_000, BootMode::Aof);
}

fn w_sync(b: &mut SyntheticRunBuilder, db: u32, argv: &[&str], r: RespValue, t: u64) -> (u64, u64) {
    b.exec_write("c1", db, argv, r, t, t + 5_000, Some(t + 7_000), t + 10_000)
}

fn w_unsync(
    b: &mut SyntheticRunBuilder,
    db: u32,
    argv: &[&str],
    r: RespValue,
    t: u64,
) -> (u64, u64) {
    b.exec_write("c1", db, argv, r, t, t + 5_000, None, t + 10_000)
}

fn set_ok(b: &mut SyntheticRunBuilder, k: &str, v: &str, t: u64) -> u64 {
    w_sync(b, 0, &["SET", k, v], status_ok(), t).0
}

fn set_db(b: &mut SyntheticRunBuilder, db: u32, k: &str, v: &str, t: u64) -> u64 {
    w_sync(b, db, &["SET", k, v], status_ok(), t).0
}

fn set_pre(b: &mut SyntheticRunBuilder, k: &str, v: &str, t: u64) -> u64 {
    b.exec_write(
        "pre",
        0,
        &["SET", k, v],
        status_ok(),
        t,
        t + 2_000,
        Some(t + 3_000),
        t + 5_000,
    )
    .0
}

fn rd(
    b: &mut SyntheticRunBuilder,
    conn: &str,
    db: u32,
    argv: &[&str],
    r: RespValue,
    t: u64,
) -> u64 {
    b.exec_read(conn, db, argv, r, t, t + 5_000)
}

fn get_ok(b: &mut SyntheticRunBuilder, conn: &str, k: &str, r: RespValue, t: u64) -> u64 {
    rd(b, conn, 0, &["GET", k], r, t)
}

fn renumber_disk_seqs(b: &mut SyntheticRunBuilder) {
    for (i, e) in b.simdisk_events.iter_mut().enumerate() {
        e.seq = (i as u64) + 1;
    }
}

fn push_disk<'a>(
    b: &'a mut SyntheticRunBuilder,
    t: u64,
    op: SimDiskOp,
    errno: i32,
    tgt: (Option<u64>, Option<u64>, Option<&str>),
) -> &'a mut SimDiskEventRecord {
    let seq = b.simdisk_events.iter().map(|e| e.seq).max().unwrap_or(0) + 1;
    b.simdisk_events.push(SimDiskEventRecord {
        seq,
        node_id: NODE_ID.into(),
        t_us: t,
        submit_us: t,
        phase: SimDiskPhase::Complete,
        op,
        inode: tgt.0,
        dir_inode: tgt.1,
        path: tgt.2.map(str::to_owned),
        old_path: None,
        write_off: None,
        write_len: None,
        staged_size: None,
        durable_size: None,
        errno,
        crash_id: None,
        crash_policy: None,
        durable_files: None,
    });
    b.simdisk_events.last_mut().unwrap()
}

fn disk_sized<'a>(
    b: &'a mut SyntheticRunBuilder,
    t: u64,
    op: SimDiskOp,
    tgt: (u64, u64, &str),
    sz: (u64, u64),
) -> &'a mut SimDiskEventRecord {
    let e = push_disk(b, t, op, 0, (Some(tgt.0), Some(tgt.1), Some(tgt.2)));
    (e.staged_size, e.durable_size) = (Some(sz.0), Some(sz.1));
    e
}

fn disk_write(b: &mut SyntheticRunBuilder, t: u64, tgt: (u64, u64, &str), off: u64, len: u64) {
    let e = disk_sized(b, t, SimDiskOp::Write, tgt, (off + len, off));
    (e.write_off, e.write_len) = (Some(off), Some(len));
}

fn push_mutate(
    b: &mut SyntheticRunBuilder,
    t: u64,
    cli: (MutateCause, Option<&str>, Option<u64>, u32),
    db: u32,
    argv: &[&str],
    aof: Option<AofAnchor>,
) {
    let seq = b
        .node_traces
        .iter()
        .filter(|r| r.boot_id == 1)
        .map(|r| r.seq)
        .max()
        .unwrap_or(0)
        + 1;
    let wall_ms = b.wall_ms_at(t);
    b.node_traces.push(NodeTraceRecord {
        node_id: NODE_ID.into(),
        boot_id: 1,
        seq,
        t_us: t,
        wall_ms,
        payload: NodeTracePayload::Mutate(MutateRecord {
            conn_id: cli.1.map(str::to_owned),
            wire_seq: cli.2,
            tx_index: cli.3,
            cause: cli.0,
            db: db as i32,
            slot: if cli.0 == MutateCause::Internal {
                0
            } else {
                -1
            },
            argv: argv.iter().map(|s| bs(s)).collect(),
            aof,
            repl: Some(ReplAnchor {
                replid: format!("{:040x}", 1u32),
                end_off: (seq as i64) * 32,
            }),
            migration_job: None,
        }),
    });
}

fn push_ok_op(b: &mut SyntheticRunBuilder, op_id: u64, argv: &[&str], win: (u64, u64)) {
    b.client_ops.push(ClientHistoryRecord {
        op_id,
        attempt: 1,
        worker_id: 0,
        pipe_id: None,
        target_node: NODE_ID.into(),
        conn_id: "c1".into(),
        wire_seq: Some(op_id),
        slot: None,
        db: 0,
        cmd: bs(argv[0]),
        args: argv[1..].iter().map(|s| bs(s)).collect(),
        sub_ops: None,
        outcome: ClientOutcome::Ok,
        error: None,
        reply: Some(status_ok()),
        invoke_us: win.0,
        complete_us: Some(win.1),
        disconnect_us: None,
    });
}

fn unk_write(b: &mut SyntheticRunBuilder, conn: &str, argv: &[&str], t: u64) -> u64 {
    let (id, _) = b.exec_write(conn, 0, argv, status_ok(), t, t + 5_000, None, t + 10_000);
    let r = b.client_ops.last_mut().unwrap();
    (r.outcome, r.reply, r.complete_us, r.disconnect_us) =
        (ClientOutcome::Unknown, None, None, Some(t + 10_000));
    id
}

fn unk_noexec(b: &mut SyntheticRunBuilder, conn: &str, argv: &[&str], t: u64) -> u64 {
    let id = b.exec_read(conn, 0, argv, status_ok(), t, t + 15_000);
    let r = b.client_ops.last_mut().unwrap();
    (r.outcome, r.reply, r.complete_us, r.disconnect_us) =
        (ClientOutcome::Unknown, None, None, Some(t + 15_000));
    id
}

fn sync_snap_meta(b: &mut SyntheticRunBuilder, snap_id: &str, rel: &str) {
    let bytes = &b.snapshots[snap_id][rel];
    let (new_len, new_sha) = (bytes.len() as u64, sha256_hex(bytes));
    let mut ino = None;
    for e in &mut b.simdisk_events {
        let hit = (snap_id == "final" && e.phase == SimDiskPhase::FinalSnapshot)
            || (e.phase == SimDiskPhase::Crash
                && e.crash_id.map(|c| format!("crash_{c}")).as_deref() == Some(snap_id));
        if hit {
            if let Some(f) = e
                .durable_files
                .as_mut()
                .and_then(|fs| fs.iter_mut().find(|f| f.path == rel))
            {
                (f.size, f.sha256, ino) = (new_len, new_sha.clone(), Some(f.inode));
            }
        }
    }
    if let Some(i) = ino {
        if let Some(s) = b.simdisk_events.iter_mut().rev().find(|e| {
            e.phase == SimDiskPhase::Complete
                && e.inode == Some(i)
                && matches!(e.op, SimDiskOp::Fsync | SimDiskOp::Fdatasync)
        }) {
            (s.staged_size, s.durable_size) = (Some(new_len), Some(new_len));
        }
    }
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap().map(Result::unwrap) {
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn corrupt_line2<T: Serialize>(b: &mut SyntheticRunBuilder, rel: &str, recs: &[T]) {
    let mut text = serde_json::to_string(&recs[0]).unwrap();
    text.push_str("\n{\"corrupt_line\":true}\n");
    for rec in &recs[1..] {
        text.push_str(&serde_json::to_string(rec).unwrap());
        text.push('\n');
    }
    b.raw_file_overrides.insert(rel.into(), text.into_bytes());
}

fn sup_exit(
    b: &mut SyntheticRunBuilder,
    t: u64,
    kind: SupervisorEventKind,
    code: Option<i32>,
    sig: Option<i32>,
) {
    b.supervisor_events.push(SupervisorEventRecord {
        t_us: t,
        node_id: NODE_ID.into(),
        boot_id: 1,
        event: kind,
        pid: 1001,
        expected: false,
        exit_code: code,
        signal: sig,
        crash_id: None,
    });
}

// ============================================================================
// Section A: Real Trace Fixture & Valid Suspicious-TN Anchor Cases (7 tests)
// ============================================================================

#[test]
fn crc64_jones_and_minimal_rdb_match_valkey() {
    assert_eq!(crc64_jones(b"123456789"), 0xe9c6_d914_c4b8_d9ca);
    let lorem = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed \
do eiusmod tempor incididunt ut labore et dolore magna \
aliqua. Ut enim ad minim veniam, quis nostrud exercitation \
ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis \
aute irure dolor in reprehenderit in voluptate velit esse \
cillum dolore eu fugiat nulla pariatur. Excepteur sint \
occaecat cupidatat non proident, sunt in culpa qui officia \
deserunt mollit anim id est laborum.\0";
    assert_eq!(crc64_jones(lorem), 14_373_597_793_578_550_195u64);

    let rdb = build_minimal_rdb(&[
        (0, b"k:a", b"val-a", None),
        (2, b"k:b", b"val-b", Some(SHADOW_EPOCH_MS + 60_000)),
    ]);
    assert!(rdb.starts_with(b"REDIS0011"));
    assert_eq!(rdb[rdb.len() - 9], 0xFF);
    let crc = u64::from_le_bytes(rdb[rdb.len() - 8..].try_into().unwrap());
    assert_eq!(crc, crc64_jones(&rdb[..rdb.len() - 8]));

    if let Some((_, _, bins)) = locate_live_bins() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.rdb");
        fs::write(&path, &rdb).unwrap();
        let out = Command::new(&bins.valkey_check_rdb)
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn synthetic_builder_clean_run_and_exact_witness_assertions() {
    let mut b = aof_always();
    let w_op = set_ok(&mut b, "k:0", "hello", 1_600_000);
    let r_op = get_ok(&mut b, "c1", "k:0", bulk("hello"), 1_700_000);
    b.add_monitor("mon0", 0, &["SET", "k:0", "hello"], 1_610_000)
        .add_monitor("mon0", 0, &["GET", "k:0"], 1_705_000);
    crash_drop(&mut b, 3_000_000);
    get_ok(&mut b, "c2", "k:0", bulk("hello"), 3_300_000);
    finish_aof(&mut b);

    assert_ok(&b.check_fast());
    if let Some(live) = b.check_live() {
        assert_ok(&live);
    }

    let mut bad = b.clone();
    bad.client_ops[1].reply = Some(bulk("corrupted"));
    let report = bad.check_fast();
    assert_violations_exact(&report, &[ev_op("Linearizable", r_op, "does not match")]);
    assert_has_violations(&report, &[ev("Linearizable").op_id(r_op)]);
    assert_eq!(w_op, 1);

    let mut double_bad = bad;
    double_bad.add_stderr_text("valkey.stderr", "=== ASSERTION FAILED === boom\n");
    let dr = double_bad.check_fast();
    assert!(
        std::panic::catch_unwind(|| assert_violations_exact(&dr, &[ev("Linearizable")])).is_err()
    );
    assert_violations_exact(
        &dr,
        &[
            ev("Linearizable").op_id(r_op),
            ev_n("ProcessCrash", "ASSERTION FAILED"),
        ],
    );
}

#[test]
fn ref_sim_smoke_all_modes() {
    use RefAction::*;
    let base_ops = vec![
        SetStr {
            client: 0,
            db: 0,
            key: 0,
            val: 9,
            ttl_ms: Some(1_200),
        },
        Incr {
            client: 1,
            db: 0,
            key: 0,
        },
        Pttl {
            client: 2,
            db: 0,
            key: 0,
        },
        ListPushPop {
            client: 0,
            db: 0,
            key: 1,
            push: true,
            val: 7,
        },
        HashSetGet {
            client: 1,
            db: 0,
            key: 2,
            field: 1,
            val: 11,
            read: false,
        },
        SetAddRem {
            client: 2,
            db: 0,
            key: 3,
            member: 2,
            add: true,
        },
        ZSetAddRange {
            client: 0,
            db: 0,
            key: 4,
            member: 1,
            score_tenths: -15,
            read: false,
        },
        ZSetAddRange {
            client: 1,
            db: 0,
            key: 4,
            member: 1,
            score_tenths: -15,
            read: true,
        },
        WrongTypeAttempt {
            client: 2,
            db: 0,
            key: 0,
        },
        MultiSetGet {
            client: 0,
            db: 0,
            k1: 5,
            v1: 42,
            k2: 0,
        },
        Mget {
            client: 1,
            db: 0,
            keys: [0, 5, 1],
        },
        WaitAof { client: 0 },
        ClockJump { delta_ms: 1_500 },
        GetStr {
            client: 2,
            db: 0,
            key: 0,
        },
        SaveOrRewrite,
        SetStr {
            client: 0,
            db: 1,
            key: 6,
            val: 100,
            ttl_ms: None,
        },
        SwapDb,
        Crash {
            policy: RefCrashPolicy::UnsyncedPrefix,
        },
        GetStr {
            client: 1,
            db: 0,
            key: 6,
        },
        FlushDb { db: 0 },
        Crash {
            policy: RefCrashPolicy::Land,
        },
        Del {
            client: 0,
            db: 1,
            key: 5,
        },
    ];
    for (appendonly, appendfsync_always, maxmemory_enabled) in [
        (true, true, false),
        (true, false, true),
        (false, false, false),
    ] {
        let sc = RefScenario {
            appendonly,
            appendfsync_always,
            maxmemory_enabled,
            ops: base_ops.clone(),
        };
        let sim = simulate(&sc);
        assert!(!sim.metadata.acked_write_op_indices.is_empty());
        assert!(!sim.metadata.read_op_indices.is_empty());
        assert!(!sim.metadata.pttl_op_indices.is_empty());
        assert!(!sim.metadata.mget_op_indices.is_empty());
        assert!(!sim.metadata.waitaof_op_indices.is_empty());
        assert!(!sim.metadata.monitor_side_effect_indices.is_empty());
        assert_eq!(sim.metadata.crash_snap_ids, vec!["crash_1", "crash_2"]);
        assert!(sim.metadata.has_final_snapshot);
        assert_ok(&sim.builder.check_fast());
        if let Some(live) = sim.builder.check_live() {
            assert_ok(&live);
        }
    }
}

#[test]
fn valid_real_captured_trace_fixture_passes() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/real_trace_clean");
    let reg = PluginRegistry::new();
    let fast_cfg = OracleConfig {
        verify_snapshots: false,
        ..Default::default()
    };

    let fast = check_run_dir(&fixture, &fast_cfg, &reg).expect("fast fixture check");
    assert_ok(&fast);
    assert_eq!((fast.stats.client_ops, fast.stats.node_count), (24, 1));

    if let Some((bin_dir, shim_dir, _)) = locate_live_bins() {
        let live_cfg = OracleConfig {
            valkey_bin_dir: Some(bin_dir),
            preload_shim_dir: Some(shim_dir),
            verify_snapshots: true,
            enabled_plugins: Vec::new(),
        };
        let live = check_run_dir(&fixture, &live_cfg, &reg).expect("live fixture check");
        assert_ok(&live);
        assert_eq!((live.stats.client_ops, live.stats.node_count), (24, 1));
        assert!(live.stats.snapshots_verified >= 1);
    }

    let tmp = TempDir::new().unwrap();
    copy_dir_all(&fixture, tmp.path());
    let incr = tmp.path().join("snapshots/n1/crash_1").join(AOF_INCR_1);
    let mut raw = fs::read(&incr).unwrap();
    let idx = raw.windows(5).position(|w| w == b"pre:0").unwrap();
    raw[idx + 4] ^= 0x01;
    fs::write(&incr, &raw).unwrap();

    let mutated = check_run_dir(tmp.path(), &fast_cfg, &reg).expect("mutated fixture check");
    assert_violations_exact(&mutated, &[ev_n("PersistenceIntegrity", "SHA-256")]);
}

#[test]
fn valid_clean_run_all_surfaces_bgrewriteaof_and_multi_copy_passes() {
    let mut b = aof_always();
    let exp_s = (b.wall_ms_at(1_605_000) + 100).to_string();
    set_ok(&mut b, "src", "fresh", 1_550_000);
    b.exec_write_propagated(
        "c1",
        0,
        &["SET", "dst", "stale", "PX", "100"],
        &["SET", "dst", "stale", "PXAT", &exp_s],
        status_ok(),
        1_600_000,
        1_605_000,
        Some(1_607_000),
        1_610_000,
    );
    set_db(&mut b, 1, "db1:k", "one", 1_650_000);
    // Lazy-expiry MULTI { UNLINK dst (internal); COPY src dst (client); EXEC }.
    b.exec_multi(
        "c1",
        0,
        &[&["COPY", "src", "dst"]],
        &[&["UNLINK", "dst"], &["COPY", "src", "dst"]],
        resp_array(vec![resp_int(1)]),
        1_800_000,
        1_805_000,
        Some(1_807_000),
        1_810_000,
    );
    let n = b.node_traces.len();
    if let NodeTracePayload::Mutate(m) = &mut b.node_traces[n - 2].payload {
        (m.cause, m.conn_id, m.wire_seq, m.slot) = (MutateCause::Internal, None, None, 0);
    }
    b.add_monitor("mon0", 0, &["SET", "src", "fresh"], 1_560_000)
        .add_monitor("mon0", 0, &["COPY", "src", "dst"], 1_810_000)
        .add_monitor("mon0", 0, &["EXEC"], 1_810_000)
        .add_keyspace_notify("ks0", 0, "dst", "copy_to", 1_810_000)
        .add_tracking("tr0", &["dst", "db1:k"], 1_810_000);

    let rdb = build_minimal_rdb(&[
        (0, b"src", b"fresh", None),
        (0, b"dst", b"fresh", None),
        (1, b"db1:k", b"one", None),
    ]);
    b.record_bgrewriteaof(2_200_000, 2_220_000, rdb);
    crash_drop(&mut b, 3_000_000);
    get_ok(&mut b, "c2", "dst", bulk("fresh"), 3_400_000);
    rd(&mut b, "c2", 1, &["GET", "db1:k"], bulk("one"), 3_450_000);
    finish_aof(&mut b);

    assert_ok(&b.check_fast());
    if let Some(live) = b.check_live() {
        assert_ok(&live);
    }
}

#[test]
fn valid_deliberate_eio_fail_closed_exit_passes() {
    let mut b = aof_always();
    set_ok(&mut b, "k:0", "v0", 1_600_000);
    let tgt = (Some(4), Some(AOF_DIR_INO), Some(AOF_INCR_1));
    push_disk(&mut b, 2_900_000, SimDiskOp::Fdatasync, 5, tgt);
    sup_exit(
        &mut b,
        2_950_000,
        SupervisorEventKind::SelfExit,
        Some(1),
        None,
    );
    crash_drop(&mut b, 3_000_000);
    get_ok(&mut b, "c2", "k:0", bulk("v0"), 3_300_000);
    finish_aof(&mut b);
    renumber_disk_seqs(&mut b);
    assert_ok(&b.check_fast());
}

#[test]
fn valid_preload_durable_eviction_and_rolled_back_unlink_passes() {
    let mut b = aof_always();
    b.with_preload("p:", 2, 16).with_maxmemory(1_048_576);
    set_pre(&mut b, "p:0", "0123456789abcdef", 1_100_000);
    set_pre(&mut b, "p:1", "fedcba9876543210", 1_150_000);
    b.record_internal_mutate(0, &["UNLINK", "p:0"], 1_700_000, Some(1_702_000));
    get_ok(&mut b, "c1", "p:0", RespValue::Nil, 1_750_000);
    // Unfsynced Unlink of base.rdb before FsyncDir rolls back on CrashPolicy::Drop.
    let tgt = (Some(3), Some(AOF_DIR_INO), Some(AOF_BASE_1));
    push_disk(&mut b, 2_900_000, SimDiskOp::Unlink, 0, tgt);
    crash_drop(&mut b, 3_000_000);
    get_ok(&mut b, "c2", "p:0", RespValue::Nil, 3_300_000);
    get_ok(&mut b, "c2", "p:1", bulk("fedcba9876543210"), 3_350_000);
    finish_aof(&mut b);
    renumber_disk_seqs(&mut b);

    assert_ok(&b.check_fast());
    if let Some(live) = b.check_live() {
        assert_ok(&live);
    }
}

// ============================================================================
// Section B: `AckedDurable` Guardrails (8 tests)
// ============================================================================

#[test]
fn acked_durable_lost_write_on_sigkill() {
    let mut b = aof_always();
    let (w_op, _) = w_unsync(&mut b, 0, &["SET", "k:0", "v1"], status_ok(), 1_600_000);
    crash_drop(&mut b, 3_000_000);
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[ev_op("AckedDurable", w_op, "lost in snapshot")],
    );
}

#[test]
fn acked_durable_drop_fsynced_data_sabotage() {
    // Subcase 1: SabotageDropDurableBytes drops fsynced SET -> AckedDurable + Linearizable on post-crash GET.
    let mut b = aof_always();
    let w_op = set_ok(&mut b, "k:0", "v1", 1_600_000);
    crash_sabotage(&mut b, 3_000_000, 64);
    let r_op = get_ok(&mut b, "c2", "k:0", RespValue::Nil, 3_300_000);
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[
            ev_op("AckedDurable", w_op, "lost in snapshot"),
            ev_op("Linearizable", r_op, "rolled-back"),
        ],
    );

    // Subcase 2: Silent disk loss under Drop contradicts fsync history -> AckedDurable + PersistenceIntegrity.
    let mut silent = aof_always();
    let w2 = set_ok(&mut silent, "k:0", "v1", 1_600_000);
    crash_drop(&mut silent, 3_000_000);
    silent
        .snapshots
        .get_mut("crash_1")
        .unwrap()
        .insert(AOF_INCR_1.into(), Vec::new());
    if let Some(f) = silent
        .simdisk_events
        .iter_mut()
        .find(|e| e.phase == SimDiskPhase::Crash)
        .and_then(|c| c.durable_files.as_mut())
        .and_then(|fs| fs.iter_mut().find(|f| f.path == AOF_INCR_1))
    {
        (f.size, f.sha256) = (0, sha256_hex(&[]));
    }
    live_samples(&mut silent);
    assert_violations_exact(
        &silent.check_fast(),
        &[
            ev_op("AckedDurable", w2, "lost in snapshot"),
            ev_n("PersistenceIntegrity", "diverged"),
        ],
    );
}

#[test]
fn acked_durable_setnx_1_lost() {
    let mut bad = aof_always();
    let (setnx_op, _) = bad.exec_write_propagated(
        "c1",
        0,
        &["SETNX", "k:0", "v1"],
        &["SET", "k:0", "v1"],
        resp_int(1),
        1_600_000,
        1_605_000,
        None,
        1_610_000,
    );
    crash_drop(&mut bad, 3_000_000);
    finish_aof(&mut bad);
    assert_violations_exact(
        &bad.check_fast(),
        &[ev_op("AckedDurable", setnx_op, "lost in snapshot")],
    );

    let mut clean = aof_always();
    set_ok(&mut clean, "k:0", "v0", 1_600_000);
    rd(
        &mut clean,
        "c1",
        0,
        &["SETNX", "k:0", "v1"],
        resp_int(0),
        1_700_000,
    );
    crash_drop(&mut clean, 3_000_000);
    get_ok(&mut clean, "c2", "k:0", bulk("v0"), 3_300_000);
    finish_aof(&mut clean);
    assert_ok(&clean.check_fast());
}

#[test]
fn acked_durable_multi_flushdb_set_lost() {
    let mut b = aof_always();
    set_ok(&mut b, "k:old", "v0", 1_600_000);
    let subs: &[&[&str]] = &[&["FLUSHDB"], &["SET", "k:new", "v1"]];
    let op = b.exec_multi(
        "c1",
        0,
        subs,
        subs,
        resp_array(vec![status_ok(), status_ok()]),
        1_700_000,
        1_705_000,
        None,
        1_710_000,
    );
    crash_drop(&mut b, 3_000_000);
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[ev_op("AckedDurable", op, "lost in snapshot")],
    );
}

#[test]
fn acked_durable_cross_db_copy_and_move_lost() {
    let mut b = aof_always();
    set_ok(&mut b, "src1", "v1", 1_550_000);
    set_ok(&mut b, "src2", "v2", 1_600_000);
    let (copy_op, _) = w_unsync(
        &mut b,
        0,
        &["COPY", "src1", "dst1", "DB", "1"],
        resp_int(1),
        1_700_000,
    );
    let (move_op, _) = w_unsync(&mut b, 0, &["MOVE", "src2", "1"], resp_int(1), 1_800_000);
    crash_drop(&mut b, 3_000_000);
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[
            ev_op("AckedDurable", copy_op, "lost in snapshot"),
            ev_op("AckedDurable", move_op, "lost in snapshot"),
        ],
    );
}

#[test]
fn acked_durable_reply_1us_before_fdatasync_under_always() {
    let mut ok = aof_always();
    ok.exec_write(
        "c1",
        0,
        &["SET", "k:0", "v1"],
        status_ok(),
        1_600_000,
        1_605_000,
        Some(1_610_000),
        1_610_000,
    );
    finish_aof(&mut ok);
    assert_ok(&ok.check_fast());

    let mut bad = aof_always();
    let (op, _) = bad.exec_write(
        "c1",
        0,
        &["SET", "k:0", "v1"],
        status_ok(),
        1_600_000,
        1_605_000,
        Some(1_610_000),
        1_609_999,
    );
    finish_aof(&mut bad);
    assert_violations_exact(
        &bad.check_fast(),
        &[ev_op("AckedDurable", op, "before durable_us")],
    );
}

#[test]
fn acked_durable_second_write_before_its_byte_offset_fsynced() {
    let mut b = aof_always();
    let (w1, off1) = w_sync(&mut b, 0, &["SET", "k:1", "v1"], status_ok(), 1_600_000);
    let (w2, off2) = w_unsync(&mut b, 0, &["SET", "k:2", "v2"], status_ok(), 1_700_000);
    assert!(off2 > off1);
    b.record_fsync_aof(1_720_000);
    finish_aof(&mut b);

    let report = b.check_fast();
    assert_violations_exact(&report, &[ev_op("AckedDurable", w2, "before durable_us")]);
    assert!(report.violations.iter().all(|v| v.op_id != Some(w1)));
}

#[test]
fn acked_durable_rewrite_and_temp_incr_before_manifest_commit() {
    let sz = (resp_cmd(&["SELECT", "0"]).len() + resp_cmd(&["SET", "k:tmp", "v1"]).len()) as u64;

    // Subcase 1: write on temp-appendonly.aof.2.incr.aof fdatasynced & acked without manifest commit.
    let mut tmp = aof_always();
    let tp = format!("{AOF_DIR}/temp-appendonly.aof.2.incr.aof");
    disk_sized(
        &mut tmp,
        1_990_000,
        SimDiskOp::Open,
        (20, AOF_DIR_INO, &tp),
        (0, 0),
    );
    disk_write(&mut tmp, 2_005_000, (20, AOF_DIR_INO, &tp), 0, sz);
    disk_sized(
        &mut tmp,
        2_007_000,
        SimDiskOp::Fdatasync,
        (20, AOF_DIR_INO, &tp),
        (sz, sz),
    );
    let aof = Some(AofAnchor {
        file: tp,
        end_off: sz,
    });
    push_mutate(
        &mut tmp,
        2_005_000,
        (MutateCause::Client, Some("c1"), Some(1), 0),
        0,
        &["SET", "k:tmp", "v1"],
        aof,
    );
    push_ok_op(&mut tmp, 1, &["SET", "k:tmp", "v1"], (2_000_000, 2_010_000));
    live_samples(&mut tmp);
    assert_violations_exact(
        &tmp.check_fast(),
        &[ev_op("AckedDurable", 1, "before durable_us")],
    );

    // Subcase 2: write on new appendonly.aof.2.incr.aof acked BEFORE manifest + FsyncDir commits.
    let mut rw = aof_always();
    let i2 = format!("{AOF_DIR}/appendonly.aof.2.incr.aof");
    let mt = format!("{AOF_DIR}/temp-appendonly.aof.manifest");
    disk_sized(
        &mut rw,
        1_990_000,
        SimDiskOp::Open,
        (21, AOF_DIR_INO, &i2),
        (0, 0),
    );
    disk_write(&mut rw, 2_005_000, (21, AOF_DIR_INO, &i2), 0, sz);
    disk_sized(
        &mut rw,
        2_007_000,
        SimDiskOp::Fdatasync,
        (21, AOF_DIR_INO, &i2),
        (sz, sz),
    );
    disk_sized(
        &mut rw,
        2_040_000,
        SimDiskOp::Open,
        (22, AOF_DIR_INO, &mt),
        (0, 0),
    );
    disk_write(&mut rw, 2_042_000, (22, AOF_DIR_INO, &mt), 0, 132);
    disk_sized(
        &mut rw,
        2_045_000,
        SimDiskOp::Fsync,
        (22, AOF_DIR_INO, &mt),
        (132, 132),
    );
    disk_sized(
        &mut rw,
        2_047_000,
        SimDiskOp::Rename,
        (22, AOF_DIR_INO, AOF_MANIFEST),
        (132, 132),
    )
    .old_path = Some(mt);
    push_disk(
        &mut rw,
        2_050_000,
        SimDiskOp::FsyncDir,
        0,
        (Some(AOF_DIR_INO), Some(ROOT_INO), Some(AOF_DIR)),
    );
    let aof2 = Some(AofAnchor {
        file: i2,
        end_off: sz,
    });
    push_mutate(
        &mut rw,
        2_005_000,
        (MutateCause::Client, Some("c1"), Some(1), 0),
        0,
        &["SET", "k:tmp", "v1"],
        aof2,
    );
    push_ok_op(&mut rw, 1, &["SET", "k:tmp", "v1"], (2_000_000, 2_010_000));
    live_samples(&mut rw);
    assert_violations_exact(
        &rw.check_fast(),
        &[ev_op("AckedDurable", 1, "before durable_us")],
    );
}

// ============================================================================
// Section C: `NoLostVisibility`, `Linearizable`, `MultiAtomic`, `WaitDurability` (12 tests)
// ============================================================================

#[test]
fn no_lost_visibility_read_observes_sigkill_lost_write() {
    let mut b = aof_always();
    unk_write(&mut b, "c1", &["SET", "k:0", "v1"], 1_600_000);
    let r_get = get_ok(&mut b, "c2", "k:0", bulk("v1"), 1_700_000);
    let r_mget = rd(
        &mut b,
        "c2",
        0,
        &["MGET", "k:0"],
        resp_array(vec![bulk("v1")]),
        1_750_000,
    );
    let r_ex = rd(&mut b, "c2", 0, &["EXISTS", "k:0"], resp_int(1), 1_800_000);
    crash_drop(&mut b, 3_000_000);
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[
            ev("NoLostVisibility").op_id(r_get).node(NODE_ID),
            ev("NoLostVisibility").op_id(r_mget).node(NODE_ID),
            ev("NoLostVisibility").op_id(r_ex).node(NODE_ID),
        ],
    );
}

#[test]
fn no_lost_visibility_multi_get_observes_uncommitted_del_none() {
    let mut b = aof_always();
    set_ok(&mut b, "k:0", "v0", 1_550_000);
    set_ok(&mut b, "k:1", "v1", 1_600_000);
    unk_write(&mut b, "c1", &["DEL", "k:0"], 1_700_000);
    let m_del = b.exec_multi(
        "c2",
        0,
        &[&["GET", "k:0"]],
        &[],
        resp_array(vec![RespValue::Nil]),
        1_750_000,
        1_755_000,
        None,
        1_760_000,
    );
    unk_write(&mut b, "c1", &["FLUSHDB"], 1_800_000);
    let m_fl = b.exec_multi(
        "c2",
        0,
        &[&["GET", "k:1"]],
        &[],
        resp_array(vec![RespValue::Nil]),
        1_850_000,
        1_855_000,
        None,
        1_860_000,
    );
    crash_drop(&mut b, 3_000_000);
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[
            ev("NoLostVisibility").op_id(m_del).node(NODE_ID),
            ev("NoLostVisibility").op_id(m_fl).node(NODE_ID),
        ],
    );
}

#[test]
fn no_lost_visibility_tracking_and_keyspace_for_sigkill_lost_write() {
    let mut ks = aof_always();
    unk_write(&mut ks, "c1", &["SET", "k:0", "v1"], 1_600_000);
    ks.add_keyspace_notify("ks0", 0, "k:0", "set", 1_610_000);
    crash_drop(&mut ks, 3_000_000);
    finish_aof(&mut ks);
    assert_violations_exact(
        &ks.check_fast(),
        &[ev_n("NoLostVisibility", "KeyspaceNotify")],
    );

    let mut tr = aof_always();
    unk_write(&mut tr, "c1", &["SET", "k:0", "v1"], 1_600_000);
    tr.add_tracking("tr0", &["k:0"], 1_610_000);
    crash_drop(&mut tr, 3_000_000);
    finish_aof(&mut tr);
    assert_violations_exact(
        &tr.check_fast(),
        &[ev_n("NoLostVisibility", "TrackingInvalidation")],
    );
}

#[test]
fn no_lost_visibility_monitor_setnx_0_and_unknown_loopholes() {
    // R4 Blocker 2a: SET -> DEL -> crash-lost recreate -> SETNX -> 0 + MONITOR.
    let mut r4a = aof_always();
    set_ok(&mut r4a, "k:0", "v0", 1_550_000);
    w_sync(&mut r4a, 0, &["DEL", "k:0"], resp_int(1), 1_600_000);
    unk_write(&mut r4a, "c1", &["SET", "k:0", "v1"], 1_700_000);
    let snx = rd(
        &mut r4a,
        "c2",
        0,
        &["SETNX", "k:0", "v2"],
        resp_int(0),
        1_800_000,
    );
    r4a.add_monitor("mon0", 0, &["SETNX", "k:0", "v2"], 1_805_000);
    crash_drop(&mut r4a, 3_000_000);
    finish_aof(&mut r4a);
    assert_violations_exact(
        &r4a.check_fast(),
        &[ev("NoLostVisibility").op_id(snx).node(NODE_ID)],
    );

    // R4 Blocker 2b-i: Unknown SETNX executed & lost on crash, then key recreated post-reboot.
    let mut r4b1 = aof_always();
    let u1 = unk_write(&mut r4b1, "c1", &["SETNX", "k:1", "v1"], 1_600_000);
    r4b1.add_monitor("mon0", 0, &["SETNX", "k:1", "v1"], 1_610_000);
    crash_drop(&mut r4b1, 3_000_000);
    set_ok(&mut r4b1, "k:1", "v2", 3_400_000);
    finish_aof(&mut r4b1);
    assert_violations_exact(
        &r4b1.check_fast(),
        &[ev_op("NoLostVisibility", u1, "MONITOR")],
    );

    // R4 Blocker 2b-ii: SET -> DEL before invoke_us, then uncommitted Unknown SETNX in MONITOR.
    let mut r4b2 = aof_always();
    set_ok(&mut r4b2, "k:1", "v0", 1_550_000);
    w_sync(&mut r4b2, 0, &["DEL", "k:1"], resp_int(1), 1_600_000);
    let u2 = unk_noexec(&mut r4b2, "c2", &["SETNX", "k:1", "v1"], 1_800_000);
    r4b2.add_monitor("mon0", 0, &["SETNX", "k:1", "v1"], 1_810_000);
    finish_aof(&mut r4b2);
    assert_violations_exact(
        &r4b2.check_fast(),
        &[ev_op("NoLostVisibility", u2, "MONITOR")],
    );
}

#[test]
fn no_lost_visibility_post_load_dirty_side_effect_not_excused_by_replay() {
    let mut b = aof_always();
    set_ok(&mut b, "k:0", "v0", 1_600_000);
    crash_drop(&mut b, 3_000_000);
    let b2_op = unk_write(&mut b, "c2", &["SET", "k:0", "v0"], 3_400_000);
    b.add_monitor("mon_b2", 0, &["SET", "k:0", "v0"], 3_410_000)
        .add_keyspace_notify("ks_b2", 0, "k:0", "set", 3_410_000)
        .add_tracking("tr_b2", &["k:0"], 3_410_000);
    crash_drop(&mut b, 4_000_000);
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[
            ev_op("NoLostVisibility", b2_op, "MONITOR"),
            ev_n("NoLostVisibility", "KeyspaceNotify"),
            ev_n("NoLostVisibility", "TrackingInvalidation"),
        ],
    );
}

#[test]
fn no_lost_visibility_lost_client_del_cannot_steal_earlier_server_unlink() {
    let mut b = aof_always();
    let exp_s = (b.wall_ms_at(1_555_000) + 50).to_string();
    b.exec_write_propagated(
        "c1",
        0,
        &["SET", "k:0", "v0", "PX", "50"],
        &["SET", "k:0", "v0", "PXAT", &exp_s],
        status_ok(),
        1_550_000,
        1_555_000,
        Some(1_557_000),
        1_560_000,
    );
    b.record_internal_mutate(0, &["UNLINK", "k:0"], 1_700_000, Some(1_702_000));
    set_ok(&mut b, "k:0", "v1", 1_750_000);
    let (del_op, _) = w_unsync(&mut b, 0, &["DEL", "k:0"], resp_int(1), 1_850_000);
    crash_drop(&mut b, 3_000_000);
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[ev_op("AckedDurable", del_op, "lost in snapshot")],
    );
}

#[test]
fn linearizable_stale_read_after_acked_overwrite() {
    let mut b = aof_always();
    set_ok(&mut b, "k:0", "v1", 1_600_000);
    set_ok(&mut b, "k:0", "v2", 1_700_000);
    let r = get_ok(&mut b, "c2", "k:0", bulk("v1"), 1_800_000);
    finish_aof(&mut b);
    assert_violations_exact(&b.check_fast(), &[ev_op("Linearizable", r, "stale read")]);
}

#[test]
fn linearizable_swapdb_atomicity_and_stale_db_read() {
    let mut base = aof_always();
    set_db(&mut base, 0, "k:0", "db0_val", 1_550_000);
    set_db(&mut base, 1, "k:0", "db1_val", 1_600_000);
    w_sync(&mut base, 0, &["SWAPDB", "0", "1"], status_ok(), 1_700_000);

    let mut stale = base.clone();
    let r = get_ok(&mut stale, "c2", "k:0", bulk("db0_val"), 1_800_000);
    finish_aof(&mut stale);
    assert_violations_exact(
        &stale.check_fast(),
        &[ev_op("Linearizable", r, "stale read")],
    );

    let mut torn = base;
    let m = torn.exec_multi(
        "c2",
        0,
        &[
            &["SELECT", "0"],
            &["GET", "k:0"],
            &["SELECT", "1"],
            &["GET", "k:0"],
        ],
        &[],
        resp_array(vec![
            status_ok(),
            bulk("db0_val"),
            status_ok(),
            bulk("db0_val"),
        ]),
        1_690_000,
        1_706_000,
        None,
        1_720_000,
    );
    finish_aof(&mut torn);
    assert_violations_exact(&torn.check_fast(), &[ev_op("MultiAtomic", m, "torn")]);
}

#[test]
fn linearizable_preload_unlogged_loss_fails() {
    let mut b = aof_everysec();
    b.with_preload("p:", 2, 16);
    set_pre(&mut b, "p:1", "fedcba9876543210", 1_100_000);
    let p0 = set_pre(&mut b, "p:0", "0123456789abcdef", 1_150_000);
    crash_sabotage(&mut b, 3_000_000, 40);
    let r = get_ok(&mut b, "c2", "p:0", RespValue::Nil, 3_300_000);
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[
            ev_op("AckedDurable", p0, "preloaded key"),
            ev_op("Linearizable", r, "rolled-back"),
        ],
    );
}

#[test]
fn multi_atomic_partial_multi_visibility_in_mget() {
    let mut b = aof_always();
    set_ok(&mut b, "k:1", "old1", 1_550_000);
    set_ok(&mut b, "k:2", "old2", 1_600_000);
    let subs: &[&[&str]] = &[&["SET", "k:1", "new1"], &["SET", "k:2", "new2"]];
    b.exec_multi(
        "c1",
        0,
        subs,
        subs,
        resp_array(vec![status_ok(), status_ok()]),
        1_700_000,
        1_705_000,
        Some(1_707_000),
        1_710_000,
    );
    let mg = b.exec_read(
        "c2",
        0,
        &["MGET", "k:1", "k:2"],
        resp_array(vec![bulk("new1"), bulk("old2")]),
        1_702_000,
        1_712_000,
    );
    finish_aof(&mut b);
    assert_violations_exact(&b.check_fast(), &[ev_op("MultiAtomic", mg, "torn MGET")]);
}

#[test]
fn multi_atomic_partial_eval_visibility_in_mget() {
    let mut b = aof_always();
    set_ok(&mut b, "k:1", "old1", 1_550_000);
    set_ok(&mut b, "k:2", "old2", 1_600_000);
    let script = "redis.call('SET',KEYS[1],ARGV[1]);redis.call('SET',KEYS[2],ARGV[2]);return 'OK'";
    b.exec_read(
        "c1",
        0,
        &["EVAL", script, "2", "k:1", "k:2", "new1", "new2"],
        status_ok(),
        1_700_000,
        1_710_000,
    );
    let wseq = b.client_ops.last().unwrap().wire_seq;
    let len = (resp_cmd(&["MULTI"]).len()
        + resp_cmd(&["SET", "k:1", "new1"]).len()
        + resp_cmd(&["SET", "k:2", "new2"]).len()
        + resp_cmd(&["EXEC"]).len()) as u64;
    let off = b.active_aof_offsets().0;
    disk_write(&mut b, 1_705_000, (4, AOF_DIR_INO, AOF_INCR_1), off, len);
    disk_sized(
        &mut b,
        1_707_000,
        SimDiskOp::Fdatasync,
        (4, AOF_DIR_INO, AOF_INCR_1),
        (off + len, off + len),
    );
    let anc = Some(AofAnchor {
        file: AOF_INCR_1.into(),
        end_off: off + len,
    });
    push_mutate(
        &mut b,
        1_705_000,
        (MutateCause::Client, Some("c1"), wseq, 0),
        0,
        &["SET", "k:1", "new1"],
        anc.clone(),
    );
    push_mutate(
        &mut b,
        1_705_000,
        (MutateCause::Client, Some("c1"), wseq, 1),
        0,
        &["SET", "k:2", "new2"],
        anc,
    );
    let mg = b.exec_read(
        "c2",
        0,
        &["MGET", "k:1", "k:2"],
        resp_array(vec![bulk("new1"), bulk("old2")]),
        1_702_000,
        1_712_000,
    );
    live_samples(&mut b);
    assert_violations_exact(&b.check_fast(), &[ev_op("MultiAtomic", mg, "torn MGET")]);
}

#[test]
fn wait_durability_waitaof_returns_1_for_unfsynced_or_lost_write() {
    let mut bad = aof_everysec();
    w_unsync(&mut bad, 0, &["SET", "k:0", "v1"], status_ok(), 1_600_000);
    let w = rd(
        &mut bad,
        "c1",
        0,
        &["WAITAOF", "1", "0", "500"],
        resp_array(vec![resp_int(1), resp_int(0)]),
        1_620_000,
    );
    crash_drop(&mut bad, 3_000_000);
    finish_aof(&mut bad);
    assert_violations_exact(
        &bad.check_fast(),
        &[
            ev_op("WaitDurability", w, "became locally durable"),
            ev_op("WaitDurability", w, "lost in snapshot"),
        ],
    );

    let mut clean = aof_everysec();
    w_unsync(&mut clean, 0, &["SET", "k:0", "v1"], status_ok(), 1_600_000);
    clean.record_fsync_aof(1_622_000);
    rd(
        &mut clean,
        "c1",
        0,
        &["WAITAOF", "1", "0", "500"],
        resp_array(vec![resp_int(1), resp_int(0)]),
        1_620_000,
    );
    crash_drop(&mut clean, 3_000_000);
    finish_aof(&mut clean);
    assert_ok(&clean.check_fast());
}

// ============================================================================
// Section D: `ProcessCrash`, `PersistenceIntegrity`, & `RecoveryLiveness` (8 tests)
// ============================================================================

#[test]
fn process_crash_assertion_failed_marker_caught() {
    let mut b = aof_always();
    b.add_stderr_text(
        "valkey.stderr",
        "1001:M 01 Jan 2000 00:00:02.000 # === ASSERTION FAILED ===\n",
    );
    finish_aof(&mut b);
    assert_violations_exact(&b.check_fast(), &[ev_n("ProcessCrash", "ASSERTION FAILED")]);
}

#[test]
fn process_crash_sigsegv_and_sigabrt_caught() {
    for (sig, msg) in [(11, "Some(11)"), (6, "Some(6)")] {
        let mut b = aof_always();
        sup_exit(
            &mut b,
            2_500_000,
            SupervisorEventKind::UnexpectedSignal,
            None,
            Some(sig),
        );
        finish_aof(&mut b);
        assert_violations_exact(&b.check_fast(), &[ev_n("ProcessCrash", msg)]);
    }
}

#[test]
fn process_crash_uncorroborated_exit_1_fails() {
    let mut b = aof_always();
    sup_exit(
        &mut b,
        2_500_000,
        SupervisorEventKind::SelfExit,
        Some(1),
        None,
    );
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[ev_n("ProcessCrash", "without corroborating")],
    );
}

#[test]
fn persistence_integrity_corrupt_incr_aof_and_sha256_mismatch() {
    let mut base = aof_always();
    set_ok(&mut base, "k:0", "abcdef", 1_600_000);
    crash_drop(&mut base, 3_000_000);
    finish_aof(&mut base);

    let mut tail = base.clone();
    tail.snapshots
        .get_mut("crash_1")
        .unwrap()
        .get_mut(AOF_INCR_1)
        .unwrap()
        .extend_from_slice(b"GARBAGE\r\n");
    sync_snap_meta(&mut tail, "crash_1", AOF_INCR_1);
    assert_violations_exact(
        &tail.check_fast(),
        &[ev_n("PersistenceIntegrity", "syntax corruption")],
    );

    let mut sha = base;
    let raw = sha
        .snapshots
        .get_mut("crash_1")
        .unwrap()
        .get_mut(AOF_INCR_1)
        .unwrap();
    let pos = raw.windows(6).position(|w| w == b"abcdef").unwrap();
    raw[pos] = b'z';
    assert_violations_exact(
        &sha.check_fast(),
        &[ev_n("PersistenceIntegrity", "SHA-256")],
    );
}

#[test]
fn persistence_integrity_corrupt_base_rdb_and_dangling_manifest() {
    let mut base = aof_always();
    set_ok(&mut base, "k:0", "v1", 1_600_000);
    crash_drop(&mut base, 3_000_000);
    finish_aof(&mut base);

    // Stock Bug 2: dangling manifest referencing missing base.rdb.
    let mut dang = base.clone();
    dang.snapshots
        .get_mut("crash_1")
        .unwrap()
        .remove(AOF_BASE_1);
    assert_violations_exact(
        &dang.check_fast(),
        &[ev_n("PersistenceIntegrity", "missing file")],
    );
    if let Some(live) = dang.check_live() {
        assert_violations_exact(
            &live,
            &[
                ev_n("PersistenceIntegrity", "missing file"),
                ev_n("PersistenceIntegrity", "CheckAof"),
            ],
        );
    }

    // Corrupt RDB CRC64 caught in fast mode via SHA-256 and in live mode via valkey-check-rdb.
    let mut c_sha = base.clone();
    *c_sha
        .snapshots
        .get_mut("crash_1")
        .unwrap()
        .get_mut(AOF_BASE_1)
        .unwrap()
        .last_mut()
        .unwrap() ^= 0xFF;
    assert_violations_exact(
        &c_sha.check_fast(),
        &[ev_n("PersistenceIntegrity", "SHA-256")],
    );

    let mut c_live = base;
    let rdb = c_live
        .snapshots
        .get_mut("crash_1")
        .unwrap()
        .get_mut(AOF_BASE_1)
        .unwrap();
    rdb[0..5].copy_from_slice(b"BADHD");
    *rdb.last_mut().unwrap() ^= 0xAA;
    sync_snap_meta(&mut c_live, "crash_1", AOF_BASE_1);
    if let Some(live) = c_live.check_live() {
        assert_violations_exact(&live, &[ev_n("PersistenceIntegrity", "valkey-check-rdb")]);
    }
}

#[test]
fn persistence_integrity_r6_phantom_corrupt_or_dropped_key_in_snapshot() {
    let mut clean = SyntheticRunBuilder::new_rdb_only();
    clean.with_maxmemory(1_048_576).add_bootstrap_rdb_init();
    w_unsync(
        &mut clean,
        0,
        &["SET", "k:0", "val0"],
        status_ok(),
        1_550_000,
    );
    w_unsync(
        &mut clean,
        0,
        &["COPY", "k:0", "k:copy", "DB", "1"],
        resp_int(1),
        1_600_000,
    );
    w_unsync(&mut clean, 0, &["SWAPDB", "0", "1"], status_ok(), 1_650_000);
    clean.record_rdb_save(
        1_800_000,
        build_minimal_rdb(&[(0, b"k:copy", b"val0", None), (1, b"k:0", b"val0", None)]),
    );
    clean.record_crash_and_reboot(3_000_000, CrashPolicy::Drop, 3_200_000, BootMode::Rdb);
    live_samples(&mut clean);

    assert_ok(&clean.check_fast());
    if let Some(live) = clean.check_live() {
        assert_ok(&live);
    }

    let cases = [
        (
            build_minimal_rdb(&[
                (0, b"k:copy", b"val0", None),
                (0, b"k:phantom", b"ghost", None),
                (1, b"k:0", b"val0", None),
            ]),
            "unexpected extra key",
        ),
        (
            build_minimal_rdb(&[(0, b"k:copy", b"CORR", None), (1, b"k:0", b"val0", None)]),
            "value mismatch",
        ),
        (
            build_minimal_rdb(&[(0, b"k:copy", b"val0", None)]),
            "missing from live snapshot",
        ),
    ];
    for (tampered, live_msg) in cases {
        let mut fb = clean.clone();
        fb.snapshots
            .get_mut("crash_1")
            .unwrap()
            .insert(RDB_FILE.into(), tampered.clone());
        assert_violations_exact(&fb.check_fast(), &[ev_n("PersistenceIntegrity", "SHA-256")]);

        let mut lb = clean.clone();
        lb.snapshots
            .get_mut("crash_1")
            .unwrap()
            .insert(RDB_FILE.into(), tampered);
        sync_snap_meta(&mut lb, "crash_1", RDB_FILE);
        if let Some(live) = lb.check_live() {
            assert_violations_exact(&live, &[ev_n("PersistenceIntegrity", live_msg)]);
        }
    }
}

#[test]
fn recovery_liveness_permanent_stall_never_waived_under_no_quiesce() {
    let mut b = aof_always();
    b.with_no_quiesce(true).with_worker_pool_enabled(true);
    set_ok(&mut b, "k:0", "v1", 1_600_000);
    b.add_sample(7_200_000, false)
        .add_sample(7_800_000, false)
        .add_sample(8_500_000, false);
    assert_violations_exact(
        &b.check_fast(),
        &[
            ev_n("RecoveryLiveness", "sustained reachability"),
            ev("RecoveryLiveness").msg_contains("no Ok client operation"),
        ],
    );
}

#[test]
fn recovery_liveness_transient_blip_violating_liveness_sustain_ms() {
    let mut blip = aof_always();
    blip.add_sample(7_100_000, true)
        .add_sample(7_300_000, true)
        .add_sample(7_400_000, false)
        .add_sample(8_000_000, false);
    assert_violations_exact(
        &blip.check_fast(),
        &[ev_n("RecoveryLiveness", "sustained reachability")],
    );

    let mut ok = aof_always();
    ok.add_sample(7_100_000, true)
        .add_sample(7_500_000, true)
        .add_sample(8_000_000, true);
    assert_ok(&ok.check_fast());
}

// ============================================================================
// Section E: `HistoryIntegrity` Malformed-Input Guardrails (8 tests)
// ============================================================================

#[test]
fn history_integrity_malformed_client_history_reports_line() {
    let mut b = aof_always();
    rd(&mut b, "c1", 0, &["PING"], status_ok(), 1_600_000);
    rd(&mut b, "c1", 0, &["PING"], status_ok(), 1_700_000);
    let ops = b.client_ops.clone();
    corrupt_line2(&mut b, "client_history.jsonl", &ops);
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[ev("HistoryIntegrity").msg_contains("client_history.jsonl:2")],
    );
}

#[test]
fn history_integrity_malformed_node_trace_and_simdisk_report_line() {
    let mut b = aof_always();
    set_ok(&mut b, "k:0", "v1", 1_600_000);
    live_samples(&mut b);

    let mut b_nt = b.clone();
    let nt = b_nt.node_traces.clone();
    corrupt_line2(&mut b_nt, "traces/n1/node_trace.jsonl", &nt);
    assert_has_violations(
        &b_nt.check_fast(),
        &[ev("HistoryIntegrity").msg_contains("node_trace.jsonl:2")],
    );

    let mut b_sd = b;
    let sd = b_sd.simdisk_events.clone();
    corrupt_line2(&mut b_sd, "simdisk_history.jsonl", &sd);
    assert_has_violations(
        &b_sd.check_fast(),
        &[ev("HistoryIntegrity").msg_contains("simdisk_history.jsonl:2")],
    );
}

#[test]
fn history_integrity_malformed_side_effects_samples_supervisor_report_line() {
    let mut b = aof_always();
    rd(&mut b, "c1", 0, &["PING"], status_ok(), 1_600_000);
    b.add_monitor("mon0", 0, &["PING"], 1_605_000);
    live_samples(&mut b);
    let (se, ns, sv) = (
        b.side_effects.clone(),
        b.node_samples.clone(),
        b.supervisor_events.clone(),
    );
    corrupt_line2(&mut b, "side_effects.jsonl", &se);
    corrupt_line2(&mut b, "node_samples.jsonl", &ns);
    corrupt_line2(&mut b, "traces/n1/supervisor_events.jsonl", &sv);
    assert_violations_exact(
        &b.check_fast(),
        &[
            ev("HistoryIntegrity").msg_contains("side_effects.jsonl:2"),
            ev("HistoryIntegrity").msg_contains("node_samples.jsonl:2"),
            ev("HistoryIntegrity").msg_contains("supervisor_events.jsonl:2"),
        ],
    );
}

#[test]
fn history_integrity_duplicate_op_id_attempt() {
    let mut b = aof_always();
    let op = rd(&mut b, "c1", 0, &["PING"], status_ok(), 1_600_000);
    b.client_ops.push(b.client_ops[0].clone());
    finish_aof(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[ev_op("HistoryIntegrity", op, "duplicate")],
    );
}

#[test]
fn history_integrity_ok_missing_complete_us_or_reply() {
    let mut b1 = aof_always();
    let op1 = rd(&mut b1, "c1", 0, &["PING"], status_ok(), 1_600_000);
    b1.client_ops[0].complete_us = None;
    finish_aof(&mut b1);
    assert_violations_exact(
        &b1.check_fast(),
        &[ev_op("HistoryIntegrity", op1, "complete_us")],
    );

    let mut b2 = aof_always();
    let op2 = rd(&mut b2, "c1", 0, &["PING"], status_ok(), 1_600_000);
    b2.client_ops[0].reply = None;
    finish_aof(&mut b2);
    assert_violations_exact(&b2.check_fast(), &[ev_op("HistoryIntegrity", op2, "reply")]);
}

#[test]
fn history_integrity_unknown_with_complete_us_and_no_reply() {
    let mut bad = aof_always();
    let op = get_ok(&mut bad, "c1", "k:0", RespValue::Nil, 1_600_000);
    (bad.client_ops[0].outcome, bad.client_ops[0].reply) = (ClientOutcome::Unknown, None);
    finish_aof(&mut bad);
    assert_violations_exact(
        &bad.check_fast(),
        &[ev_op("HistoryIntegrity", op, "unknown")],
    );

    let mut ok = aof_always();
    rd(
        &mut ok,
        "c1",
        0,
        &["EVAL", "error('boom')", "0"],
        resp_err("ERR", "ERR script failed"),
        1_600_000,
    );
    ok.client_ops[0].outcome = ClientOutcome::Unknown;
    finish_aof(&mut ok);
    assert_ok(&ok.check_fast());
}

#[test]
fn history_integrity_non_monotonic_trace_seq() {
    let mut b = aof_always();
    set_ok(&mut b, "k:1", "v1", 1_600_000);
    set_ok(&mut b, "k:2", "v2", 1_700_000);
    let (nl, sl) = (b.node_traces.len(), b.simdisk_events.len());
    b.node_traces[nl - 1].seq = b.node_traces[nl - 2].seq;
    b.simdisk_events[sl - 1].seq = b.simdisk_events[sl - 2].seq;
    live_samples(&mut b);
    assert_violations_exact(
        &b.check_fast(),
        &[
            ev_n("HistoryIntegrity", "non-monotonic node_trace"),
            ev_n("HistoryIntegrity", "non-monotonic simdisk_history"),
        ],
    );
}

#[test]
fn history_integrity_missing_boot_and_missing_crash_snapshot_dir() {
    let mut no_boot = aof_always();
    set_ok(&mut no_boot, "k:0", "v1", 1_600_000);
    no_boot.node_traces.retain(|r| {
        !matches!(
            r.payload,
            NodeTracePayload::Lifecycle(LifecycleEvent::Boot { .. })
        )
    });
    live_samples(&mut no_boot);
    assert_violations_exact(
        &no_boot.check_fast(),
        &[ev_n("HistoryIntegrity", "missing Boot")],
    );

    let mut no_snap = aof_always();
    set_ok(&mut no_snap, "k:0", "v1", 1_600_000);
    crash_drop(&mut no_snap, 3_000_000);
    finish_aof(&mut no_snap);
    no_snap.snapshots.remove("crash_1");
    assert_violations_exact(
        &no_snap.check_fast(),
        &[ev_n("HistoryIntegrity", "snapshots/n1/crash_1")],
    );
}

// ============================================================================
// Section F: All 5 Phase 1 Blind-Spot Regression Tests (5 tests)
// ============================================================================

#[test]
fn blindspot_1_pttl_and_ttl_exact_1ms_passes_and_2ms_off_fails() {
    let mut base = aof_always();
    let exp_s = (SHADOW_EPOCH_MS + 12_000).to_string();
    w_sync(
        &mut base,
        0,
        &["SET", "k:ttl", "v1", "PXAT", &exp_s],
        status_ok(),
        1_600_000,
    );

    for (cmd, val) in [
        ("PTTL", 9_999),
        ("PTTL", 10_000),
        ("PTTL", 10_001),
        ("TTL", 10),
    ] {
        let mut ok = base.clone();
        ok.exec_read(
            "c1",
            0,
            &[cmd, "k:ttl"],
            resp_int(val),
            2_000_000,
            2_000_000,
        );
        finish_aof(&mut ok);
        assert_ok(&ok.check_fast());
    }
    for (cmd, bad_val) in [("PTTL", 10_002), ("TTL", 11)] {
        let mut bad = base.clone();
        let op = bad.exec_read(
            "c1",
            0,
            &[cmd, "k:ttl"],
            resp_int(bad_val),
            2_000_000,
            2_000_000,
        );
        finish_aof(&mut bad);
        assert_violations_exact(
            &bad.check_fast(),
            &[ev("Linearizable").op_id(op).node(NODE_ID)],
        );
    }
}

#[test]
fn blindspot_2_monitor_del_pexpire_copy_move_exec_and_8key_mget() {
    let mut b = aof_always();
    let keys = ["k:0", "k:1", "k:2", "k:3", "k:4", "k:5", "k:6", "k:7"];
    let mut t = 1_550_000u64;
    for (i, &k) in keys.iter().enumerate() {
        let v = format!("v{i}");
        set_ok(&mut b, k, &v, t);
        b.add_monitor("mon0", 0, &["SET", k, &v], t + 10_000);
        t += 20_000;
    }
    for (k, v) in [("src", "sval"), ("delk", "dval")] {
        set_ok(&mut b, k, v, t);
        b.add_monitor("mon0", 0, &["SET", k, v], t + 10_000);
        t += 20_000;
    }
    let exp_s = (b.wall_ms_at(t + 5_000) + 50_000).to_string();
    b.exec_write_propagated(
        "c1",
        0,
        &["PEXPIRE", "k:0", "50000"],
        &["PEXPIREAT", "k:0", &exp_s],
        resp_int(1),
        t,
        t + 5_000,
        Some(t + 7_000),
        t + 10_000,
    );
    b.add_monitor("mon0", 0, &["PEXPIRE", "k:0", "50000"], t + 10_000);
    t += 20_000;
    for argv in [
        &["COPY", "src", "dst", "DB", "1"][..],
        &["MOVE", "src", "1"][..],
        &["DEL", "delk"][..],
    ] {
        w_sync(&mut b, 0, argv, resp_int(1), t);
        b.add_monitor("mon0", 0, argv, t + 10_000);
        t += 20_000;
    }
    let subs: &[&[&str]] = &[
        &["SET", "k:0", "n0"],
        &["SET", "k:1", "n1"],
        &["SET", "k:2", "n2"],
        &["SET", "k:3", "n3"],
        &["SET", "k:4", "n4"],
        &["SET", "k:5", "n5"],
        &["SET", "k:6", "n6"],
        &["SET", "k:7", "n7"],
    ];
    b.exec_multi(
        "c1",
        0,
        subs,
        subs,
        resp_array(vec![status_ok(); 8]),
        t,
        t + 5_000,
        Some(t + 7_000),
        t + 10_000,
    );
    for sub in subs {
        b.add_monitor("mon0", 0, sub, t + 10_000);
    }
    b.add_monitor("mon0", 0, &["EXEC"], t + 10_000);

    let mg_argv = [
        "MGET", "k:0", "k:1", "k:2", "k:3", "k:4", "k:5", "k:6", "k:7",
    ];
    let mg_t = t + 20_000;
    let mg_op = rd(
        &mut b,
        "c2",
        0,
        &mg_argv,
        resp_array((0..8).map(|i| bulk(&format!("n{i}"))).collect()),
        mg_t,
    );
    b.add_monitor("mon0", 0, &mg_argv, mg_t + 5_000);
    finish_aof(&mut b);
    assert_ok(&b.check_fast());

    let mut torn = b.clone();
    let half: Vec<_> = (0..4)
        .map(|i| bulk(&format!("n{i}")))
        .chain((4..8).map(|i| bulk(&format!("v{i}"))))
        .collect();
    torn.client_ops
        .iter_mut()
        .find(|o| o.op_id == mg_op)
        .unwrap()
        .reply = Some(resp_array(half));
    assert_violations_exact(
        &torn.check_fast(),
        &[ev_op("MultiAtomic", mg_op, "torn MGET")],
    );

    for phantom in [
        &["DEL", "ghost"][..],
        &["PEXPIRE", "ghost", "1000"][..],
        &["COPY", "ghost", "ghost2"][..],
        &["MOVE", "ghost", "1"][..],
        &["EXEC"][..],
    ] {
        let mut ph = b.clone();
        ph.add_monitor("mon0", 0, phantom, mg_t + 20_000);
        assert_violations_exact(&ph.check_fast(), &[ev_n("NoLostVisibility", "MONITOR")]);
    }
}

#[test]
fn blindspot_3_preload_verified_across_db1_flushdb_and_late_flushall() {
    let mut base = aof_everysec();
    base.with_preload("p:", 4, 16);
    let p_ops: Vec<u64> = (0..4u32)
        .map(|i| {
            set_pre(
                &mut base,
                &format!("p:{i}"),
                &format!("preload_val_{i:04}"),
                1_100_000 + u64::from(i) * 30_000,
            )
        })
        .collect();

    // Put FLUSHDB on db=1 in Boot 2 so it survives into `final` while p:3 stays missing.
    let mut db1 = base.clone();
    crash_sabotage(&mut db1, 3_000_000, 40);
    set_db(&mut db1, 1, "other", "x", 3_250_000);
    w_sync(&mut db1, 1, &["FLUSHDB"], status_ok(), 3_280_000);
    let r1 = get_ok(&mut db1, "c2", "p:3", RespValue::Nil, 3_320_000);
    finish_aof(&mut db1);
    assert_violations_exact(
        &db1.check_fast(),
        &[
            ev_op("AckedDurable", p_ops[3], "preloaded key"),
            ev_op("Linearizable", r1, "rolled-back"),
        ],
    );

    let mut late = base;
    crash_sabotage(&mut late, 3_000_000, 40);
    let r2 = get_ok(&mut late, "c2", "p:3", RespValue::Nil, 3_300_000);
    w_sync(&mut late, 0, &["FLUSHALL"], status_ok(), 4_500_000);
    finish_aof(&mut late);
    assert_violations_exact(
        &late.check_fast(),
        &[
            ev_op("AckedDurable", p_ops[3], "preloaded key"),
            ev_op("Linearizable", r2, "rolled-back"),
        ],
    );
}

#[test]
fn blindspot_4_missing_check_tool_errors_and_final_incr_aof_corrupt_caught() {
    let mut b = aof_always();
    set_ok(&mut b, "k:0", "v1", 1_600_000);
    finish_aof(&mut b);

    let run_dir = b.build_dir();
    let empty = TempDir::new().unwrap();
    let cfg = OracleConfig {
        valkey_bin_dir: Some(empty.path().to_path_buf()),
        preload_shim_dir: Some(empty.path().to_path_buf()),
        verify_snapshots: true,
        enabled_plugins: Vec::new(),
    };
    let err = check_run_dir(run_dir.path(), &cfg, &PluginRegistry::new()).expect_err("must fail");
    assert!(
        matches!(err, OracleError::MissingValkeyBinary { .. }),
        "got {err:?}"
    );

    let mut corrupt = b;
    corrupt
        .snapshots
        .get_mut("final")
        .unwrap()
        .get_mut(AOF_INCR_1)
        .unwrap()
        .extend_from_slice(b"CORRUPT_TAIL\r\n");
    sync_snap_meta(&mut corrupt, "final", AOF_INCR_1);
    assert_violations_exact(
        &corrupt.check_fast(),
        &[ev_n("PersistenceIntegrity", "syntax corruption")],
    );
}

#[test]
fn blindspot_5_phantom_client_del_under_maxmemory_fails_while_internal_eviction_passes() {
    let mut ok = aof_always();
    ok.with_maxmemory(1_048_576);
    set_ok(&mut ok, "k:0", "v0", 1_600_000);
    ok.record_internal_mutate(0, &["UNLINK", "k:0"], 1_700_000, Some(1_702_000));
    get_ok(&mut ok, "c1", "k:0", RespValue::Nil, 1_750_000);
    finish_aof(&mut ok);
    assert_ok(&ok.check_fast());

    let mut phantom = aof_always();
    phantom.with_maxmemory(1_048_576);
    set_ok(&mut phantom, "k:0", "v0", 1_600_000);
    phantom.record_internal_mutate(0, &["DEL", "k:0"], 1_700_000, Some(1_702_000));
    if let NodeTracePayload::Mutate(m) = &mut phantom.node_traces.last_mut().unwrap().payload {
        (m.cause, m.conn_id, m.wire_seq, m.slot) =
            (MutateCause::Client, Some("phantom".into()), Some(99), -1);
    }
    finish_aof(&mut phantom);
    assert_violations_exact(
        &phantom.check_fast(),
        &[ev_n("Linearizable", "unmatched cause=client")],
    );
}

// ============================================================================
// Section G: Mutation-Audit Boundary & Edge-Case Guardrails (6 tests)
// ============================================================================

#[test]
fn mutation_boundary_acked_durable_and_preload_transitions() {
    // 1. Exact `snap.t_us == eu.t_us` under appendfsync=always (kills `< -> <=` at line 93).
    let mut eq_eu = aof_always();
    let (w_eq, _) = eq_eu.exec_write(
        "c1",
        0,
        &["SET", "k:eq", "v1"],
        status_ok(),
        1_995_000,
        2_000_000,
        None,
        2_005_000,
    );
    eq_eu.record_crash_and_reboot(2_000_000, CrashPolicy::Drop, 2_200_000, BootMode::Aof);
    live_samples(&mut eq_eu);
    assert_violations_exact(
        &eq_eu.check_fast(),
        &[
            ev_op("AckedDurable", w_eq, "before durable_us"),
            ev_op("AckedDurable", w_eq, "lost in snapshot"),
        ],
    );

    // 2. Exact `snap.t_us == preload_cut_t_us` AND `durable_us == snap.t_us` (kills lines 176 & 185).
    let mut pre_eq = aof_everysec();
    pre_eq.with_preload("p:", 1, 16);
    let (p_op, _) = pre_eq.exec_write(
        "pre",
        0,
        &["SET", "p:0", "0123456789abcdef"],
        status_ok(),
        1_095_000,
        1_100_000,
        Some(1_100_000),
        1_105_000,
    );
    pre_eq.record_crash_and_reboot(
        1_100_000,
        CrashPolicy::SabotageDropDurableBytes { max_bytes: 40 },
        1_300_000,
        BootMode::Aof,
    );
    live_samples(&mut pre_eq);
    assert_violations_exact(
        &pre_eq.check_fast(),
        &[ev_op("AckedDurable", p_op, "preloaded key")],
    );

    // 3. Empty preload prefix: `op.invoke_us == start_us` is NOT a preload op (kills line 308).
    let mut at_start = aof_everysec();
    at_start.with_preload("", 1, 16);
    at_start.exec_write(
        "c1",
        0,
        &["SET", "k:start", "0123456789abcdef"],
        status_ok(),
        1_500_000,
        1_505_000,
        Some(1_507_000),
        1_510_000,
    );
    crash_sabotage(&mut at_start, 3_000_000, 40);
    live_samples(&mut at_start);
    assert_ok(&at_start.check_fast());

    // 4. Surviving unrelated COPY/DEL/MSET/SUNIONSTORE/SET on db=0 must NOT hide lost preload p:0
    //    in `final` (kills lines 425, 452, 459, 476, 489).
    let mut unrel = aof_everysec();
    unrel.with_preload("p:", 1, 16);
    let p0 = set_pre(&mut unrel, "p:0", "0123456789abcdef", 1_100_000);
    unrel.record_bgrewriteaof(1_200_000, 1_220_000, build_minimal_rdb(&[]));
    if let Some(NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork { cut_seq, .. })) =
        unrel.node_traces.last_mut().map(|r| &mut r.payload)
    {
        *cut_seq = 1; // Fork cut before `p:0` so `p:0` is missing while post-rewrite EUs survive.
    }
    set_ok(&mut unrel, "other1", "a", 1_600_000);
    w_sync(
        &mut unrel,
        0,
        &["COPY", "other1", "other2"],
        resp_int(1),
        1_620_000,
    );
    w_sync(&mut unrel, 0, &["DEL", "other2"], resp_int(1), 1_640_000);
    w_sync(
        &mut unrel,
        0,
        &["MSET", "other3", "b"],
        status_ok(),
        1_660_000,
    );
    w_sync(&mut unrel, 0, &["SADD", "s1", "m1"], resp_int(1), 1_680_000);
    w_sync(
        &mut unrel,
        0,
        &["SUNIONSTORE", "s2", "s1"],
        resp_int(1),
        1_700_000,
    );
    finish_aof(&mut unrel);
    assert_violations_exact(
        &unrel.check_fast(),
        &[ev_op("AckedDurable", p0, "preloaded key")],
    );

    // 5. Durable `MOVE p:0 1` legitimately moves preload key out of db=0 (kills `|| -> &&` at line 435).
    let mut moved = aof_everysec();
    moved.with_preload("p:", 1, 16);
    set_pre(&mut moved, "p:0", "0123456789abcdef", 1_100_000);
    w_sync(&mut moved, 0, &["MOVE", "p:0", "1"], resp_int(1), 1_600_000);
    finish_aof(&mut moved);
    assert_ok(&moved.check_fast());
}

#[test]
fn mutation_boundary_no_lost_visibility_exact_timestamps_and_unknown_nodes() {
    // 1. Empty MONITOR argv + unknown-node KeyspaceNotify/TrackingInvalidation (kills lines 234, 633, 742).
    let mut bad_se = aof_always();
    bad_se.add_monitor("mon0", 0, &[], 1_600_000);
    bad_se.side_effects.push(SideEffectRecord {
        seq: 2,
        recv_us: 1_610_000,
        observer_id: "ks_ghost".into(),
        node_id: "ghost".into(),
        conn_id: "conn-ks".into(),
        kind: SideEffectKind::KeyspaceNotify {
            db: 0,
            channel: bs("__keyspace@0__:k:0"),
            key: bs("k:0"),
            event: bs("set"),
        },
    });
    bad_se.side_effects.push(SideEffectRecord {
        seq: 3,
        recv_us: 1_620_000,
        observer_id: "tr_ghost".into(),
        node_id: "ghost".into(),
        conn_id: "conn-tr".into(),
        kind: SideEffectKind::TrackingInvalidation {
            mode: TrackingInvalidationMode::Standard,
            flush: false,
            keys: Some(vec![bs("k:0")]),
        },
    });
    finish_aof(&mut bad_se);
    assert_violations_exact(
        &bad_se.check_fast(),
        &[
            ev_n("NoLostVisibility", "empty argv"),
            ev("NoLostVisibility")
                .node("ghost")
                .msg_contains("KeyspaceNotify"),
            ev("NoLostVisibility")
                .node("ghost")
                .msg_contains("TrackingInvalidation"),
        ],
    );

    // 2. Exact `everysec` `durable_us == comp_us` & `durable_us == se.recv_us` & `snap.t_us == eu.t_us`
    //    (kills lines 109, 114, 590, 595, 697, 700, 796, 799).
    let mut eq_dur = aof_everysec();
    let (w_op, _) = eq_dur.exec_write(
        "c1",
        0,
        &["SET", "k:0", "v1"],
        status_ok(),
        1_600_000,
        1_605_000,
        Some(1_610_000),
        1_610_000,
    );
    let r_op = eq_dur.exec_read("c2", 0, &["GET", "k:0"], bulk("v1"), 1_605_000, 1_610_000);
    eq_dur
        .add_monitor("mon0", 0, &["SET", "k:0", "v1"], 1_610_000)
        .add_keyspace_notify("ks0", 0, "k:0", "set", 1_610_000)
        .add_tracking("tr0", &["k:0"], 1_610_000);
    // Crash at `snap.t_us == eu.t_us` (1_605_000) dropping durable bytes.
    eq_dur.record_crash_and_reboot(
        1_605_000,
        CrashPolicy::SabotageDropDurableBytes { max_bytes: 64 },
        1_900_000,
        BootMode::Aof,
    );
    live_samples(&mut eq_dur);
    assert_violations_exact(
        &eq_dur.check_fast(),
        &[
            ev_op("NoLostVisibility", r_op, "vanished"),
            ev_op("NoLostVisibility", w_op, "MONITOR"),
            ev_n("NoLostVisibility", "KeyspaceNotify"),
            ev_n("NoLostVisibility", "TrackingInvalidation"),
        ],
    );

    // 3. Exact equality `recv_us == op.invoke_us`, `recv_us == eu.t_us`, `recv_us == boot.t_us`,
    //    and `op.complete_us == boot2.t_us` on clean run (kills lines 314, 320, 465, 489, 560, 660, 765).
    let mut eq_ts = aof_always();
    eq_ts.with_maxmemory(1_048_576);
    // Write with `invoke_us == exec_us == recv_us == boot1.t_us` (200_000) + read at `recv_us == invoke_us`.
    eq_ts.exec_write(
        "c1",
        0,
        &["SET", "k:b", "v0"],
        status_ok(),
        200_000,
        200_000,
        Some(200_000),
        200_000,
    );
    eq_ts.exec_read("c1", 0, &["GET", "k:b"], bulk("v0"), 250_000, 255_000);
    eq_ts.record_internal_mutate(0, &["UNLINK", "k:int"], 260_000, Some(260_000));
    eq_ts
        .add_monitor("mon0", 0, &["SET", "k:b", "v0"], 200_000)
        .add_monitor("mon0", 0, &["GET", "k:b"], 250_000)
        .add_monitor("mon0", 0, &["UNLINK", "k:int"], 260_000)
        .add_keyspace_notify("ks0", 0, "k:b", "set", 200_000)
        .add_tracking("tr0", &["k:b"], 200_000);
    // Reboot at `boot2.t_us = 3_200_000` with a Boot 2 read whose `complete_us == boot2.t_us`.
    crash_drop(&mut eq_ts, 3_000_000);
    eq_ts.exec_read("c2", 0, &["GET", "k:b"], bulk("v0"), 3_200_000, 3_200_000);
    eq_ts.add_monitor("mon0", 0, &["GET", "k:b"], 3_200_000);
    finish_aof(&mut eq_ts);
    assert_ok(&eq_ts.check_fast());

    // 4. Cross-DB MONITOR frame mismatch on read, executed write, and internal EU (kills lines 314, 489, 567).
    for (db, argv) in [
        (1u32, &["GET", "k:b"][..]),
        (1u32, &["SET", "k:b", "v0"][..]),
        (1u32, &["UNLINK", "k:int"][..]),
    ] {
        let mut wrong_db = aof_always();
        wrong_db.with_maxmemory(1_048_576);
        set_ok(&mut wrong_db, "k:b", "v0", 1_550_000);
        rd(
            &mut wrong_db,
            "c1",
            0,
            &["GET", "k:b"],
            bulk("v0"),
            1_600_000,
        );
        wrong_db.record_internal_mutate(0, &["UNLINK", "k:int"], 1_650_000, Some(1_652_000));
        wrong_db.add_monitor("mon0", db, argv, 1_700_000);
        finish_aof(&mut wrong_db);
        assert_violations_exact(
            &wrong_db.check_fast(),
            &[ev_n("NoLostVisibility", "phantom")],
        );
    }

    // 5. Boot 2 MONITOR at exact `se.recv_us == boot2.t_us` must NOT borrow Boot 1 durable write
    //    (kills `<= -> <` in `active_boot_at` at line 465).
    let mut b2_edge = aof_always();
    set_ok(&mut b2_edge, "k:0", "v0", 1_600_000);
    crash_drop(&mut b2_edge, 3_000_000); // boot2.t_us == 3_200_000
    let (u_b2, _) = b2_edge.exec_write(
        "c2",
        0,
        &["SET", "k:0", "v0"],
        status_ok(),
        3_200_000,
        3_200_000,
        None,
        3_200_000,
    );
    let last = b2_edge.client_ops.last_mut().unwrap();
    (last.outcome, last.reply, last.complete_us) = (ClientOutcome::Unknown, None, None);
    b2_edge.add_monitor("mon_b2", 0, &["SET", "k:0", "v0"], 3_200_000);
    crash_drop(&mut b2_edge, 4_000_000);
    finish_aof(&mut b2_edge);
    assert_violations_exact(
        &b2_edge.check_fast(),
        &[ev_op("NoLostVisibility", u_b2, "MONITOR")],
    );

    // 6. Early MONITOR frame arriving BEFORE `op.invoke_us` must NOT match a future op (kills line 489 `|| -> &&`).
    let mut early_mon = aof_always();
    set_ok(&mut early_mon, "k:fut", "v1", 1_700_000);
    early_mon.add_monitor("mon0", 0, &["SET", "k:fut", "v1"], 1_600_000);
    finish_aof(&mut early_mon);
    assert_violations_exact(
        &early_mon.check_fast(),
        &[ev_n("NoLostVisibility", "phantom")],
    );
}

#[test]
fn mutation_boundary_unknown_noop_monitor_window_edges() {
    // 1. Exact `eu.t_us == op.invoke_us` & `eu.t_us == recv_us` inside `[invoke_us, recv_us]`:
    //    SET k:0 v0 executes at `t == invoke_us == recv_us` so Unknown `SETNX k:0 v1` can legally
    //    be a 0-effect no-op (kills lines 948, 970, 971).
    let mut in_win = aof_always();
    in_win.exec_write(
        "c1",
        0,
        &["SET", "k:0", "v0"],
        status_ok(),
        1_595_000,
        1_600_000,
        Some(1_602_000),
        1_605_000,
    );
    let op_id = in_win.exec_read(
        "c2",
        0,
        &["SETNX", "k:0", "v1"],
        RespValue::Nil,
        1_600_000,
        1_600_000,
    );
    let last = in_win.client_ops.last_mut().unwrap();
    (last.outcome, last.reply, last.complete_us) = (ClientOutcome::Unknown, None, None);
    assert!(op_id > 0);
    in_win.add_monitor("mon0", 0, &["SETNX", "k:0", "v1"], 1_600_000);
    finish_aof(&mut in_win);
    assert_ok(&in_win.check_fast());

    // 1b. `SET k:0 v0` at `t < invoke_us` followed by `DEL k:0` at exact `t == invoke_us`:
    //     `prior_eu` must pick `SET` (`t < invoke_us`), so `Unknown SETNX k:0 v1` is valid
    //     (kills `< -> <=` at line 948).
    let mut del_at_inv = aof_always();
    set_ok(&mut del_at_inv, "k:0", "v0", 1_550_000);
    del_at_inv.exec_write(
        "c1",
        0,
        &["DEL", "k:0"],
        resp_int(1),
        1_595_000,
        1_600_000,
        Some(1_602_000),
        1_605_000,
    );
    del_at_inv.exec_read(
        "c2",
        0,
        &["SETNX", "k:0", "v1"],
        RespValue::Nil,
        1_600_000,
        1_605_000,
    );
    let last = del_at_inv.client_ops.last_mut().unwrap();
    (last.outcome, last.reply, last.complete_us) = (ClientOutcome::Unknown, None, None);
    del_at_inv.add_monitor("mon0", 0, &["SETNX", "k:0", "v1"], 1_610_000);
    finish_aof(&mut del_at_inv);
    assert_ok(&del_at_inv.check_fast());

    // 2. Prior EU at `t == invoke_us` (deleted key) vs `t < invoke_us` (key existed):
    //    If `SET k:1 v0` is at 1_550_000 and `DEL k:1` is at 1_600_000 == `invoke_us`, and we test
    //    boot starting inside `(invoke_us, recv_us]` at exact `boot2.t_us == recv_us` (kills lines 963 && / <=).
    let mut boot_edge = aof_always();
    set_ok(&mut boot_edge, "k:1", "v0", 1_550_000);
    // Crash before `invoke_us`? No: invoke at 2_900_000 (after DEL at 2_500_000), crash drops DEL,
    // Boot 2 starts at exact `3_200_000 == recv_us` with `k:1` restored in `boot2.start_state`!
    unk_write(&mut boot_edge, "c1", &["DEL", "k:1"], 2_500_000);
    crash_drop(&mut boot_edge, 3_000_000); // boot2.t_us == 3_200_000, start_state has k:1 = v0!
                                           // Remove DEL from snapshots? CrashPolicy::Drop already dropped DEL, so boot2.start_state HAS k:1!
    let _u = boot_edge.exec_read(
        "c2",
        0,
        &["SETNX", "k:1", "v2"],
        RespValue::Nil,
        2_900_000,
        3_200_000,
    );
    let last = boot_edge.client_ops.last_mut().unwrap();
    (last.outcome, last.reply, last.complete_us) = (ClientOutcome::Unknown, None, None);
    boot_edge.add_monitor("mon0", 0, &["SETNX", "k:1", "v2"], 3_200_000);
    finish_aof(&mut boot_edge);
    assert_ok(&boot_edge.check_fast());

    // Negative check for line 963 `&& -> ||`: if Boot 1 had empty state (`b.t_us <= invoke_us`),
    // `&& -> ||` would wrongly include `boot1.start_state` (where k:2 didn't exist) and excuse `DEL k:2`!
    let mut neg_b = aof_always();
    set_ok(&mut neg_b, "k:2", "v0", 1_550_000);
    let u_del = unk_noexec(&mut neg_b, "c2", &["DEL", "k:2"], 1_800_000);
    neg_b.add_monitor("mon0", 0, &["DEL", "k:2"], 1_810_000);
    finish_aof(&mut neg_b);
    assert_violations_exact(
        &neg_b.check_fast(),
        &[ev_op("NoLostVisibility", u_del, "MONITOR")],
    );
}

#[test]
fn mutation_boundary_process_crash_clean_exit_and_startup_eio_edges() {
    // 1. Clean exit_code=0 with expected=false must pass (kills `|| -> &&` at line 75).
    let mut clean0 = aof_always();
    sup_exit(
        &mut clean0,
        2_500_000,
        SupervisorEventKind::SelfExit,
        Some(0),
        None,
    );
    finish_aof(&mut clean0);
    assert_ok(&clean0.check_fast());

    // 2. Exact `err_t == ev.t_us` EIO corroboration via `timeline.disk_errors` WITHOUT BootSpawn
    //    so fallback doesn't shadow it (kills `<= -> <` at line 167).
    let mut eq_eio = aof_always();
    eq_eio
        .supervisor_events
        .retain(|e| e.event != SupervisorEventKind::BootSpawn);
    set_ok(&mut eq_eio, "k:0", "v0", 1_600_000);
    push_disk(
        &mut eq_eio,
        2_500_000,
        SimDiskOp::Fdatasync,
        5,
        (Some(4), Some(AOF_DIR_INO), Some(AOF_INCR_1)),
    );
    sup_exit(
        &mut eq_eio,
        2_500_000,
        SupervisorEventKind::SelfExit,
        Some(1),
        None,
    );
    finish_aof(&mut eq_eio);
    renumber_disk_seqs(&mut eq_eio);
    assert_ok(&eq_eio.check_fast());

    // 3. Boot 2 startup EIO BEFORE Boot 2 `Boot` event (`timeline.disk_errors` assigns it to boot 1,
    //    forcing fallback `spawn_t_by_boot`) at exact `de.t_us == spawn_t` AND `de.t_us == ev.t_us`
    //    (kills lines 179 & 180).
    for (spawn_t, eio_t, exit_t) in [
        (3_100_000u64, 3_100_000u64, 3_150_000u64),
        (3_100_000, 3_150_000, 3_150_000),
    ] {
        let mut st = aof_always();
        set_ok(&mut st, "k:0", "v0", 1_600_000);
        st.supervisor_events.push(SupervisorEventRecord {
            t_us: spawn_t,
            node_id: NODE_ID.into(),
            boot_id: 2,
            event: SupervisorEventKind::BootSpawn,
            pid: 1002,
            expected: true,
            exit_code: None,
            signal: None,
            crash_id: None,
        });
        push_disk(
            &mut st,
            eio_t,
            SimDiskOp::Open,
            5,
            (Some(4), Some(AOF_DIR_INO), Some(AOF_INCR_1)),
        );
        st.supervisor_events.push(SupervisorEventRecord {
            t_us: exit_t,
            node_id: NODE_ID.into(),
            boot_id: 2,
            event: SupervisorEventKind::SelfExit,
            pid: 1002,
            expected: false,
            exit_code: Some(1),
            signal: None,
            crash_id: None,
        });
        finish_aof(&mut st);
        renumber_disk_seqs(&mut st);
        assert_ok(&st.check_fast());
    }
}

#[test]
fn mutation_boundary_recovery_liveness_window_sustain_and_quiesce() {
    // 1. Exact `stop_us == recover_by_us` disables RecoveryLiveness (kills lines 33 & 43;
    //    only schema validation's QuiesceEnvelopeViolation fires, never RecoveryLiveness).
    let mut zero_win = aof_always();
    zero_win.schedule.quiesce.stop_time_ms =
        zero_win.schedule.quiesce.fault_stop_ms + zero_win.schedule.quiesce.liveness_bound_ms;
    zero_win.add_sample(7_000_000, false);
    assert_violations_exact(
        &zero_win.check_fast(),
        &[ev("HistoryIntegrity").msg_contains("QuiesceEnvelopeViolation")],
    );

    // 2. Sample at exact `s.t_us == stop_us` (`9_000_000`) failing reachability (kills line 56).
    let mut at_stop = aof_always();
    at_stop.add_sample(9_000_000, false);
    assert_violations_exact(
        &at_stop.check_fast(),
        &[ev_n("RecoveryLiveness", "sustained reachability")],
    );

    // 3. Exact `best_run_us == sustain_us` (400ms run from 7_100_000..7_500_000 then false) passes
    //    (kills `>= -> >` at line 82).
    let mut exact_sus = aof_always();
    exact_sus
        .add_sample(7_100_000, true)
        .add_sample(7_500_000, true)
        .add_sample(7_800_000, false);
    assert_ok(&exact_sus.check_fast());

    // 4. `drain_start_us == recover_by_us` falls back to `fault_stop_us` (`6_000_000`), and an Ok op
    //    at exact `complete_us == client_check_start_us` passes (kills lines 125 & 132).
    let mut drain_eq = aof_always();
    drain_eq.with_worker_pool_enabled(true);
    drain_eq.workload.timing.drain_lead_ms = 2_000; // drain_start_us = 7_000_000 == recover_by_us
    drain_eq.exec_read("c1", 0, &["PING"], status_ok(), 5_995_000, 6_000_000);
    live_samples(&mut drain_eq);
    assert_ok(&drain_eq.check_fast());

    // 5. Scheduled atoms + director_trace without QuiesceComplete fails RecoveryLiveness (kills line 166).
    let mut no_q = aof_always();
    no_q.schedule.atoms.push(
        serde_json::from_value(serde_json::json!({
            "id": 1,
            "rng_seed": 101,
            "trigger": {"kind": "time", "at_ms": 3000},
            "window": {"after_ms": 2500, "until_ms": 4000, "delay_ms": 0},
            "action": {"kind": "clock_jump", "target": {"select": "node", "node_id": "n1"}, "clock": "realtime", "delta_us": 100000}
        }))
        .unwrap(),
    );
    no_q.director_trace.push(DirectorTraceRecord {
        seq: 1,
        t_us: 6_000_000,
        event: DirectorEventKind::QuiesceStart,
        atom_id: None,
        action_kind: None,
        resolved_target: None,
        detail: None,
    });
    live_samples(&mut no_q);
    assert_violations_exact(
        &no_q.check_fast(),
        &[ev("RecoveryLiveness").msg_contains("QuiesceComplete")],
    );
}

#[test]
fn mutation_boundary_wait_and_waitaof_edges() {
    // 1. Timeout replies `WAITAOF -> [0, 0]` and `WAIT -> 0` (even without repl anchor) must pass
    //    (kills line 106 `<= -> <`).
    let mut tout = aof_everysec();
    w_unsync(&mut tout, 0, &["SET", "k:0", "v1"], status_ok(), 1_600_000);
    if let NodeTracePayload::Mutate(m) = &mut tout.node_traces.last_mut().unwrap().payload {
        m.repl = None;
    }
    rd(
        &mut tout,
        "c1",
        0,
        &["WAITAOF", "1", "0", "10"],
        resp_array(vec![resp_int(0), resp_int(0)]),
        1_620_000,
    );
    rd(
        &mut tout,
        "c1",
        0,
        &["WAIT", "1", "10"],
        resp_int(0),
        1_640_000,
    );
    finish_aof(&mut tout);
    assert_ok(&tout.check_fast());

    // 2. Exact `snap.t_us == eu.t_us` for WAITAOF lost write (kills `< -> <=` at line 172).
    let mut eq_snap = aof_everysec();
    eq_snap.exec_write(
        "c1",
        0,
        &["SET", "k:0", "v1"],
        status_ok(),
        1_595_000,
        1_600_000,
        Some(1_600_000),
        1_600_000,
    );
    let w_eq = eq_snap.exec_read(
        "c1",
        0,
        &["WAITAOF", "1", "0", "500"],
        resp_array(vec![resp_int(1), resp_int(0)]),
        1_600_000,
        1_600_000,
    );
    eq_snap.record_crash_and_reboot(
        1_600_000,
        CrashPolicy::SabotageDropDurableBytes { max_bytes: 64 },
        1_900_000,
        BootMode::Aof,
    );
    live_samples(&mut eq_snap);
    assert_violations_exact(
        &eq_snap.check_fast(),
        &[ev_op("WaitDurability", w_eq, "lost in snapshot")],
    );

    // 3. Single-node WAITAOF [0, 1] and WAIT -> 1 WITH repl_coord (kills lines 200, 205, 206, 259, 260)
    //    and WITHOUT repl_coord (kills lines 227 & 280).
    for clear_repl in [false, true] {
        let mut b = aof_always();
        set_ok(&mut b, "k:0", "v1", 1_600_000);
        if clear_repl {
            if let NodeTracePayload::Mutate(m) = &mut b.node_traces.last_mut().unwrap().payload {
                m.repl = None;
            }
        }
        let wa = rd(
            &mut b,
            "c1",
            0,
            &["WAITAOF", "0", "1", "500"],
            resp_array(vec![resp_int(0), resp_int(1)]),
            1_620_000,
        );
        let wt = rd(
            &mut b,
            "c1",
            0,
            &["WAIT", "1", "500"],
            resp_int(1),
            1_640_000,
        );
        finish_aof(&mut b);
        assert_violations_exact(
            &b.check_fast(),
            &[
                ev_op("WaitDurability", wa, "claimed 1"),
                ev_op("WaitDurability", wt, "claimed 1"),
            ],
        );
    }

    // 4. 2-node replica WAIT -> 1 and WAITAOF [0, 1] exact boundary (`actual == got_replicas == 1`,
    //    and `u.t_us == comp_us`, `rs.t_us == comp_us`, `b.t_us == comp_us` — kills lines 205, 259, 311, 318, 327).
    for mode in 0u8..3 {
        let mut b = aof_always();
        b.schedule.topology.mode = dst_schema::TopologyMode::Replication;
        if mode == 2 {
            // Mode 2 tests the minimal `boot.t_us == comp_us` WaitDurability boundary with an
            // empty-boot synthetic replica that never replays primary keyspace state.
            b.schedule.quiesce.no_quiesce = true;
            b.workload.timing.no_quiesce = true;
        }
        let mut n2 = b.schedule.topology.nodes[0].clone();
        n2.node_id = "n2".into();
        n2.ip = "11.0.0.4".into();
        n2.initial_role = dst_schema::InitialRole::Replica;
        n2.initial_primary_node = Some("n1".into());
        n2.simdisk_enabled = mode == 0;
        b.schedule.topology.nodes.push(n2);
        let mut n2_wl = b.workload.nodes[0].clone();
        n2_wl.node_id = "n2".into();
        n2_wl.ip = "11.0.0.4".into();
        n2_wl.role_hint = dst_schema::NodeRoleHint::Replica;
        b.workload.nodes.push(n2_wl);

        set_ok(&mut b, "k:0", "v1", 1_600_000);
        let (replid, repl_off) = match &b.node_traces.last().unwrap().payload {
            NodeTracePayload::Mutate(m) => {
                let r = m.repl.as_ref().unwrap();
                (r.replid.clone(), r.end_off)
            }
            _ => unreachable!(),
        };
        let comp_us = 1_625_000u64;
        b.exec_read(
            "c1",
            0,
            &["WAIT", "1", "500"],
            resp_int(1),
            1_620_000,
            comp_us,
        );
        if mode == 0 {
            b.exec_read(
                "c1",
                0,
                &["WAITAOF", "0", "1", "500"],
                resp_array(vec![resp_int(0), resp_int(1)]),
                1_620_000,
                comp_us,
            );
        }
        let mut n2_traces: Vec<NodeTraceRecord> = Vec::new();
        let boot_t = if mode == 2 { comp_us } else { 200_000 };
        let boot_off = if mode == 2 { repl_off } else { 0 };
        n2_traces.push(NodeTraceRecord {
            node_id: "n2".into(),
            boot_id: 1,
            seq: 1,
            t_us: boot_t,
            wall_ms: b.wall_ms_at(boot_t),
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                schema_version: Some(dst_schema::SCHEMA_VERSION_V1),
                mode: BootMode::Empty,
                run_id: "run-n2-b1".into(),
                role: dst_schema::NodeRole::Replica,
                aof_state: dst_schema::TraceAofState::On,
                replid: replid.clone(),
                repl_offset: boot_off,
                replid2: "0000000000000000000000000000000000000000".into(),
                second_replid_offset: -1,
                aof_base_file: None,
                aof_incr_files: Vec::new(),
            }),
        });
        if mode == 0 {
            let n2_sz = 32u64;
            // Clone n1's bootstrap simdisk events (through FsyncDir at 111_000us) for n2.
            let boot_evs: Vec<SimDiskEventRecord> = b
                .simdisk_events
                .iter()
                .filter(|e| e.t_us <= 111_000)
                .cloned()
                .map(|mut e| {
                    e.node_id = "n2".into();
                    e
                })
                .collect();
            b.simdisk_events.extend(boot_evs);
            for (op, st, dur) in [
                (SimDiskOp::Write, Some(n2_sz), Some(0)),
                (SimDiskOp::Fdatasync, Some(n2_sz), Some(n2_sz)),
            ] {
                let mut ev: SimDiskEventRecord = serde_json::from_value(serde_json::json!({
                    "seq": b.simdisk_events.len() as u64 + 1,
                    "node_id": "n2",
                    "t_us": comp_us,
                    "submit_us": comp_us,
                    "phase": "complete",
                    "op": op,
                    "errno": 0
                }))
                .unwrap();
                ev.inode = Some(4);
                ev.dir_inode = Some(AOF_DIR_INO);
                ev.path = Some(AOF_INCR_1.into());
                if op == SimDiskOp::Write {
                    (ev.write_off, ev.write_len) = (Some(0), Some(n2_sz));
                }
                (ev.staged_size, ev.durable_size) = (st, dur);
                b.simdisk_events.push(ev);
            }
            n2_traces.push(NodeTraceRecord {
                node_id: "n2".into(),
                boot_id: 1,
                seq: 2,
                t_us: comp_us,
                wall_ms: b.wall_ms_at(comp_us),
                payload: NodeTracePayload::Mutate(MutateRecord {
                    conn_id: None,
                    wire_seq: None,
                    tx_index: 0,
                    cause: MutateCause::Repl,
                    db: 0,
                    slot: -1,
                    argv: vec![bs("SET"), bs("k:0"), bs("v1")],
                    aof: Some(AofAnchor {
                        file: AOF_INCR_1.into(),
                        end_off: n2_sz,
                    }),
                    repl: Some(ReplAnchor {
                        replid: replid.clone(),
                        end_off: repl_off,
                    }),
                    migration_job: None,
                }),
            });
        } else if mode == 1 {
            n2_traces.push(NodeTraceRecord {
                node_id: "n2".into(),
                boot_id: 1,
                seq: 2,
                t_us: comp_us,
                wall_ms: b.wall_ms_at(comp_us),
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                    primary_replid: replid.clone(),
                    primary_initial_offset: repl_off,
                    full_sync: true,
                }),
            });
        }
        let mut raw = Vec::new();
        for rec in &n2_traces {
            raw.extend_from_slice(serde_json::to_string(rec).unwrap().as_bytes());
            raw.push(b'\n');
        }
        b.raw_file_overrides
            .insert("traces/n2/node_trace.jsonl".into(), raw);
        finish_aof(&mut b);
        renumber_disk_seqs(&mut b);
        assert_ok(&b.check_fast());
    }
}

#[test]
fn regression_multi_plain_set_followed_by_pexpire_and_inline_ttl_set() {
    // 1. MULTI { SET s:0 v; PEXPIRE s:0 5000; EXEC } propagates ["SET","s:0","v"] + ["PEXPIREAT",...].
    //    Plain SET must not greedily steal the subsequent PEXPIRE's PEXPIREAT record.
    let mut b = aof_always();
    let exp_ms = (SHADOW_EPOCH_MS + 6_600).to_string();
    b.exec_multi(
        "c1",
        0,
        &[&["SET", "s:0", "v1"], &["PEXPIRE", "s:0", "5000"]],
        &[&["SET", "s:0", "v1"], &["PEXPIREAT", "s:0", &exp_ms]],
        resp_array(vec![status_ok(), resp_int(1)]),
        1_595_000,
        1_600_000,
        Some(1_602_000),
        1_605_000,
    );
    // 2. MULTI { SET s:1 v2 PX 5000; EXEC } ALSO propagates ["SET","s:1","v2"] + ["PEXPIREAT",...],
    //    and here SET *does* carry PX so it must consume the trailing PEXPIREAT record.
    let exp_ms2 = (SHADOW_EPOCH_MS + 6_700).to_string();
    b.exec_multi(
        "c1",
        0,
        &[&["SET", "s:1", "v2", "PX", "5000"]],
        &[&["SET", "s:1", "v2"], &["PEXPIREAT", "s:1", &exp_ms2]],
        resp_array(vec![status_ok()]),
        1_695_000,
        1_700_000,
        Some(1_702_000),
        1_705_000,
    );
    get_ok(&mut b, "c1", "s:0", bulk("v1"), 1_800_000);
    get_ok(&mut b, "c1", "s:1", bulk("v2"), 1_810_000);
    finish_aof(&mut b);
    assert_ok(&b.check_fast());
}

#[test]
fn regression_unpropagated_ltrim_and_lazy_xreadgroup_notifications() {
    // 1. Positive: create `l:0` and `st:1` (with group `g0`) in Boot 1, reboot into Boot 2 so
    //    Boot 2 has zero EUs on either key. Then:
    //    - 0-effect `LTRIM l:0 0 100 -> +OK` corroborates both MONITOR and KeyspaceNotify("ltrim");
    //    - empty `XREADGROUP ... STREAMS st:1 > -> Nil` (Valkey #4961) propagates
    //      `XGROUP CREATECONSUMER` and corroborates `xgroup-createconsumer` + TrackingInvalidation;
    //    - after another reboot (Boot 3, zero EUs on `st:1`), history `XREADGROUP ... STREAMS st:1 0-0`
    //      on existing consumer `c0` corroborates unpropagated TrackingInvalidation (`src/t_stream.c:2556`).
    let mut ok = aof_always();
    w_sync(&mut ok, 0, &["LPUSH", "l:0", "a"], resp_int(1), 1_500_000);
    w_sync(
        &mut ok,
        0,
        &["XGROUP", "CREATE", "st:1", "g0", "0", "MKSTREAM"],
        status_ok(),
        1_550_000,
    );
    crash_drop(&mut ok, 2_000_000);
    rd(
        &mut ok,
        "c1",
        0,
        &["LTRIM", "l:0", "0", "100"],
        status_ok(),
        2_500_000,
    );
    ok.add_monitor("mon0", 0, &["LTRIM", "l:0", "0", "100"], 2_503_000);
    ok.add_keyspace_notify("ks0", 0, "l:0", "ltrim", 2_503_000);
    ok.exec_write_propagated(
        "c1",
        0,
        &[
            "XREADGROUP",
            "GROUP",
            "g0",
            "c0",
            "COUNT",
            "2",
            "STREAMS",
            "st:1",
            ">",
        ],
        &["XGROUP", "CREATECONSUMER", "st:1", "g0", "c0"],
        RespValue::Nil,
        2_600_000,
        2_601_000,
        Some(2_602_000),
        2_605_000,
    );
    ok.add_keyspace_notify("ks0", 0, "st:1", "xgroup-createconsumer", 2_603_000);
    ok.add_tracking("tr0", &["st:1"], 2_603_000);
    crash_drop(&mut ok, 3_000_000);
    rd(
        &mut ok,
        "c1",
        0,
        &[
            "XREADGROUP",
            "GROUP",
            "g0",
            "c0",
            "COUNT",
            "2",
            "STREAMS",
            "st:1",
            "0-0",
        ],
        RespValue::Array {
            elements: vec![RespValue::Array {
                elements: vec![bulk("st:1"), RespValue::Array { elements: vec![] }],
            }],
        },
        3_500_000,
    );
    ok.add_tracking("tr0", &["st:1"], 3_503_000);
    finish_aof(&mut ok);
    assert_ok(&ok.check_fast());

    // 2. Negative: post-#4961, an unpropagated `xgroup-createconsumer` or `>` TrackingInvalidation
    //    without a matching EU must NOT be excused (even for a non-error `XREADGROUP -> Nil`),
    //    and errored LTRIM (WRONGTYPE) / XREADGROUP (NOGROUP) must NOT excuse notifications.
    let mut bad = aof_always();
    set_ok(&mut bad, "l:0", "notalist", 1_500_000);
    w_sync(
        &mut bad,
        0,
        &["XGROUP", "CREATE", "st:1", "g0", "0", "MKSTREAM"],
        status_ok(),
        1_550_000,
    );
    crash_drop(&mut bad, 2_000_000);
    rd(
        &mut bad,
        "c1",
        0,
        &["LTRIM", "l:0", "0", "100"],
        resp_err(
            "WRONGTYPE",
            "WRONGTYPE Operation against a key holding the wrong kind of value",
        ),
        2_500_000,
    );
    bad.add_keyspace_notify("ks0", 0, "l:0", "ltrim", 2_503_000);
    rd(
        &mut bad,
        "c1",
        0,
        &[
            "XREADGROUP",
            "GROUP",
            "g0",
            "c0",
            "COUNT",
            "2",
            "STREAMS",
            "st:1",
            ">",
        ],
        RespValue::Nil,
        2_600_000,
    );
    bad.add_keyspace_notify("ks0", 0, "st:1", "xgroup-createconsumer", 2_603_000);
    bad.add_tracking("tr0", &["st:1"], 2_603_000);
    finish_aof(&mut bad);
    assert_violations_exact(
        &bad.check_fast(),
        &[
            ev_n("NoLostVisibility", "ltrim"),
            ev_n("NoLostVisibility", "xgroup-createconsumer"),
            ev_n("NoLostVisibility", "TrackingInvalidation"),
        ],
    );
}

#[test]
fn dynamic_appendonly_toggle_off_and_back_on_tracks_durability_correctly() {
    // 1. Positive: start with appendonly=yes + appendfsync=always, write k:durable (fsynced),
    //    run CONFIG SET appendonly no, write k:ephemeral (NOT written to AOF), then crash ->
    //    k:durable survives, k:ephemeral is lost (expected because appendonly was dynamically off).
    let mut ok = aof_always();
    set_ok(&mut ok, "k:durable", "v1", 1_500_000);
    rd(
        &mut ok,
        "admin",
        0,
        &["CONFIG", "SET", "appendonly", "no"],
        status_ok(),
        1_600_000,
    );
    // Write while appendonly is dynamically disabled: no AOF anchor, no fdatasync.
    let eph_id = 9001u64;
    push_mutate(
        &mut ok,
        1_705_000,
        (MutateCause::Client, Some("c1"), Some(eph_id), 0),
        0,
        &["SET", "k:ephemeral", "v2"],
        None,
    );
    push_ok_op(
        &mut ok,
        eph_id,
        &["SET", "k:ephemeral", "v2"],
        (1_700_000, 1_710_000),
    );
    crash_drop(&mut ok, 2_000_000);
    get_ok(&mut ok, "c2", "k:durable", bulk("v1"), 2_500_000);
    get_ok(&mut ok, "c2", "k:ephemeral", RespValue::Nil, 2_550_000);
    finish_aof(&mut ok);
    assert_ok(&ok.check_fast());

    // 2. Negative: after CONFIG SET appendonly yes restores AOF (EU carries aof anchor),
    //    an unfsynced acked write lost on crash MUST still fire AckedDurable.
    let mut bad = aof_always();
    set_ok(&mut bad, "k:durable", "v1", 1_500_000);
    rd(
        &mut bad,
        "admin",
        0,
        &["CONFIG", "SET", "appendonly", "no"],
        status_ok(),
        1_600_000,
    );
    rd(
        &mut bad,
        "admin",
        0,
        &["CONFIG", "SET", "appendonly", "yes"],
        status_ok(),
        1_700_000,
    );
    let (lost_op, _) = w_unsync(
        &mut bad,
        0,
        &["SET", "k:re_enabled", "v3"],
        status_ok(),
        1_800_000,
    );
    crash_drop(&mut bad, 2_000_000);
    get_ok(&mut bad, "c2", "k:durable", bulk("v1"), 2_500_000);
    finish_aof(&mut bad);
    assert_violations_exact(
        &bad.check_fast(),
        &[ev_op("AckedDurable", lost_op, "lost in snapshot")],
    );
}

#[test]
fn inflight_tcp_notification_passes_while_leaked_lost_eu_cannot_steal_earlier_eu() {
    // Subcase 1 (valid): eu_1 (SET s:0 v1, durable & survived) emits KeyspaceNotify +
    // TrackingInvalidation that arrive over TCP at 1_715_000, AFTER next-tick eu_2 (SET s:0 v2,
    // t=1_705_000, stalled in fdatasync and lost on crash_1). Must PASS!
    let mut ok = aof_always();
    set_ok(&mut ok, "s:0", "v1", 1_600_000);
    unk_write(&mut ok, "c2", &["SET", "s:0", "v2"], 1_700_000);
    ok.add_keyspace_notify("ks0", 0, "s:0", "set", 1_715_000)
        .add_tracking("tr0", &["s:0"], 1_715_000);
    crash_drop(&mut ok, 2_000_000);
    get_ok(&mut ok, "c3", "s:0", bulk("v1"), 2_500_000);
    finish_aof(&mut ok);
    assert_ok(&ok.check_fast());

    // Subcase 2 (bug): eu_1 already emitted notification #1 (consuming eu_1), then lost eu_2
    // leaks notification #2 -> MUST NOT steal eu_1; both KeyspaceNotify & TrackingInvalidation fail!
    let mut bad = aof_always();
    set_ok(&mut bad, "s:0", "v1", 1_600_000);
    bad.add_keyspace_notify("ks0", 0, "s:0", "set", 1_615_000)
        .add_tracking("tr0", &["s:0"], 1_615_000);
    unk_write(&mut bad, "c2", &["SET", "s:0", "v2"], 1_700_000);
    bad.add_keyspace_notify("ks0", 0, "s:0", "set", 1_715_000)
        .add_tracking("tr0", &["s:0"], 1_715_000);
    crash_drop(&mut bad, 2_000_000);
    get_ok(&mut bad, "c3", "s:0", bulk("v1"), 2_500_000);
    finish_aof(&mut bad);
    assert_violations_exact(
        &bad.check_fast(),
        &[
            ev_n("NoLostVisibility", "KeyspaceNotify"),
            ev_n("NoLostVisibility", "TrackingInvalidation"),
        ],
    );
}

#[test]
fn cross_boot_director_appendfsync_reconfig_applies_to_reply_boot() {
    let build_cross_boot = || {
        let mut b = aof_always();
        b.schedule.atoms.push(dst_schema::FaultAtom {
            id: 1,
            rng_seed: 1,
            trigger: dst_schema::AtomTrigger::Time { at_ms: 2_610 },
            window: dst_schema::AtomWindow {
                after_ms: 2_600,
                until_ms: 3_100,
                delay_ms: 0,
            },
            action: dst_schema::FaultAction::ValkeyAdmin {
                target: dst_schema::FaultNodeRef::Node {
                    node_id: NODE_ID.into(),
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
                quiesce_undo: None,
            },
        });
        set_ok(&mut b, "k:b1", "v1", 1_500_000);
        crash_drop(&mut b, 2_600_000);
        // AtomFired logged between Crash 1 (2_600_000) and Boot 2 (2_800_000); AdminReply arrives in Boot 2.
        b.director_trace.push(DirectorTraceRecord {
            seq: 1,
            t_us: 2_610_000,
            event: DirectorEventKind::AtomFired,
            atom_id: Some(1),
            action_kind: Some("valkey_admin".into()),
            resolved_target: Some(NODE_ID.into()),
            detail: None,
        });
        b.director_trace.push(DirectorTraceRecord {
            seq: 2,
            t_us: 2_900_000,
            event: DirectorEventKind::AdminReply,
            atom_id: Some(1),
            action_kind: Some("valkey_admin".into()),
            resolved_target: Some(NODE_ID.into()),
            detail: Some("req_id=1 is_undo=false sent_any_bytes=true ok=true".into()),
        });
        b.director_trace.push(DirectorTraceRecord {
            seq: 3,
            t_us: 6_000_000,
            event: DirectorEventKind::QuiesceComplete,
            atom_id: None,
            action_kind: None,
            resolved_target: None,
            detail: None,
        });
        // Boot 2 write after CONFIG SET appendfsync everysec (not fsynced, lost on crash_2) is valid!
        w_unsync(&mut b, 0, &["SET", "k:b2", "v2"], status_ok(), 3_100_000);
        crash_drop(&mut b, 3_500_000);
        b
    };

    // 1. Positive: Boot 2's unsynced write lost on crash_2 is expected under Boot 2's everysec reconfig.
    let mut ok = build_cross_boot();
    get_ok(&mut ok, "c3", "k:b1", bulk("v1"), 4_000_000);
    get_ok(&mut ok, "c3", "k:b2", RespValue::Nil, 4_050_000);
    finish_aof(&mut ok);
    assert_ok(&ok.check_fast());

    // 2. Negative: Boot 3 reverts to valkey.conf's appendfsync=always (Boot 2's AdminReply does not
    //    bleed into Boot 3), so losing an unfsynced Boot 3 write MUST still fire AckedDurable.
    let mut bad = build_cross_boot();
    let (lost_b3, _) = w_unsync(&mut bad, 0, &["SET", "k:b3", "v3"], status_ok(), 4_000_000);
    crash_drop(&mut bad, 4_500_000);
    get_ok(&mut bad, "c4", "k:b1", bulk("v1"), 5_000_000);
    finish_aof(&mut bad);
    assert_violations_exact(
        &bad.check_fast(),
        &[ev_op("AckedDurable", lost_b3, "lost in snapshot")],
    );
}

#[test]
fn s1_10_aof_wait_rewrite_and_undo_after_ms_appendfsync() {
    // 1. AOF_WAIT_REWRITE (`temp-appendonly.aof.incr`): Valkey intentionally enables AOF
    //    asynchronously (`CONFIG SET appendonly yes`) so writes to `temp-appendonly.aof.incr`
    //    before the initial rewrite commits `appendonly.aof.manifest` are NOT yet durable,
    //    even under `appendfsync=always`. Once renamed & manifest-committed, losing it MUST fail.
    let sz = (resp_cmd(&["SELECT", "0"]).len() + resp_cmd(&["SET", "k:wait", "v1"]).len()) as u64;
    let mut wait_ok = aof_always();
    let tmp_wait = format!("{AOF_DIR}/temp-appendonly.aof.incr");
    disk_sized(
        &mut wait_ok,
        1_990_000,
        SimDiskOp::Open,
        (20, AOF_DIR_INO, &tmp_wait),
        (0, 0),
    );
    disk_write(&mut wait_ok, 2_005_000, (20, AOF_DIR_INO, &tmp_wait), 0, sz);
    push_mutate(
        &mut wait_ok,
        2_005_000,
        (MutateCause::Client, Some("c1"), Some(9001), 0),
        0,
        &["SET", "k:wait", "v1"],
        Some(AofAnchor {
            file: tmp_wait,
            end_off: sz,
        }),
    );
    push_ok_op(
        &mut wait_ok,
        9001,
        &["SET", "k:wait", "v1"],
        (2_000_000, 2_010_000),
    );
    wait_ok.add_monitor("mon0", 0, &["SET", "k:wait", "v1"], 2_012_000);
    crash_drop(&mut wait_ok, 3_000_000);
    get_ok(&mut wait_ok, "c2", "k:wait", RespValue::Nil, 3_500_000);
    finish_aof(&mut wait_ok);
    renumber_disk_seqs(&mut wait_ok);
    assert_ok(&wait_ok.check_fast());

    // 2. Director `undo_after_ms` on `CONFIG SET appendfsync always` -> `everysec`:
    //    AtomEnded fires at 3_200_000 while AdminReply(is_undo=true) arrives later at 3_400_000.
    //    A write at 3_250_000 (between AtomEnded and AdminReply) is already under `everysec`
    //    and may be lost on crash; a write at 2_800_000 (between AdminReply(false) and AtomEnded)
    //    is still under `always` and MUST fail AckedDurable if lost.
    let build_undo = |unsync_at: u64| {
        let mut b = aof_everysec();
        b.schedule.atoms.push(dst_schema::FaultAtom {
            id: 7,
            rng_seed: 7,
            trigger: dst_schema::AtomTrigger::Time { at_ms: 2_600 },
            window: dst_schema::AtomWindow {
                after_ms: 2_600,
                until_ms: 4_600,
                delay_ms: 0,
            },
            action: dst_schema::FaultAction::ValkeyAdmin {
                target: dst_schema::FaultNodeRef::Node {
                    node_id: NODE_ID.into(),
                },
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![vec![
                    "CONFIG".into(),
                    "SET".into(),
                    "appendfsync".into(),
                    "always".into(),
                ]],
                undo_after_ms: Some(600),
                quiesce_undo: Some(vec![vec![
                    "CONFIG".into(),
                    "SET".into(),
                    "appendfsync".into(),
                    "everysec".into(),
                ]]),
            },
        });
        b.director_trace.push(DirectorTraceRecord {
            seq: 1,
            t_us: 2_600_000,
            event: DirectorEventKind::AtomFired,
            atom_id: Some(7),
            action_kind: Some("valkey_admin".into()),
            resolved_target: Some(NODE_ID.into()),
            detail: None,
        });
        b.director_trace.push(DirectorTraceRecord {
            seq: 2,
            t_us: 2_650_000,
            event: DirectorEventKind::AdminReply,
            atom_id: Some(7),
            action_kind: Some("valkey_admin".into()),
            resolved_target: Some(NODE_ID.into()),
            detail: Some("req_id=1 is_undo=false sent_any_bytes=true ok=true".into()),
        });
        b.director_trace.push(DirectorTraceRecord {
            seq: 3,
            t_us: 3_200_000,
            event: DirectorEventKind::AtomEnded,
            atom_id: Some(7),
            action_kind: Some("valkey_admin".into()),
            resolved_target: Some(NODE_ID.into()),
            detail: None,
        });
        b.director_trace.push(DirectorTraceRecord {
            seq: 4,
            t_us: 3_400_000,
            event: DirectorEventKind::AdminReply,
            atom_id: Some(7),
            action_kind: Some("valkey_admin".into()),
            resolved_target: Some(NODE_ID.into()),
            detail: Some("req_id=2 is_undo=true sent_any_bytes=true ok=true".into()),
        });
        b.director_trace.push(DirectorTraceRecord {
            seq: 5,
            t_us: 6_000_000,
            event: DirectorEventKind::QuiesceComplete,
            atom_id: None,
            action_kind: None,
            resolved_target: None,
            detail: None,
        });
        set_ok(&mut b, "k:base", "v0", 1_500_000);
        let (op_id, _) = w_unsync(&mut b, 0, &["SET", "k:win", "v1"], status_ok(), unsync_at);
        crash_drop(&mut b, 3_800_000);
        get_ok(&mut b, "c2", "k:base", bulk("v0"), 4_200_000);
        get_ok(&mut b, "c2", "k:win", RespValue::Nil, 4_250_000);
        finish_aof(&mut b);
        (b, op_id)
    };

    let (undo_ok, _) = build_undo(3_250_000);
    assert_ok(&undo_ok.check_fast());

    let (undo_bad, bad_op) = build_undo(2_800_000);
    assert_violations_exact(
        &undo_bad.check_fast(),
        &[
            ev_op("AckedDurable", bad_op, "lost in snapshot"),
            ev_n("Linearizable", "rolled-back key"),
        ],
    );
}

#[test]
fn s1_10_failed_rdb_snapshot_fork_preserves_prior_dump_origin() {
    let mut b = SyntheticRunBuilder::new_rdb_only();
    b.add_bootstrap_rdb_init();
    w_unsync(&mut b, 0, &["SET", "k:1", "v1"], status_ok(), 1_500_000);
    let rdb1 = build_minimal_rdb(&[(0, b"k:1", b"v1", None)]);
    b.record_rdb_save(1_800_000, rdb1);
    // Write k:2 (NOT saved to dump.rdb), then emit a BGSAVE SnapshotFork whose temp-rdb Open
    // fails with EIO. SnapshotFork must NOT overwrite dump.rdb's earlier cut_seq!
    w_unsync(&mut b, 0, &["SET", "k:2", "v2"], status_ok(), 2_000_000);
    let cut2 = b
        .node_traces
        .iter()
        .filter(|r| r.boot_id == 1)
        .map(|r| r.seq)
        .max()
        .unwrap_or(0);
    let tseq = cut2 + 1;
    let wall_ms = b.wall_ms_at(2_100_000);
    b.node_traces.push(NodeTraceRecord {
        seq: tseq,
        node_id: NODE_ID.into(),
        boot_id: 1,
        t_us: 2_100_000,
        wall_ms,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
            purpose: ForkPurpose::Rdb,
            child_pid: 2099,
            cut_seq: cut2,
            repl_offset: 0,
            temp_file: Some("temp-2099.rdb".into()),
            final_file: Some(RDB_FILE.into()),
        }),
    });
    push_disk(
        &mut b,
        2_105_000,
        SimDiskOp::Open,
        5, // EIO
        (None, Some(ROOT_INO), Some("temp-2099.rdb")),
    );
    b.record_crash_and_reboot(2_500_000, CrashPolicy::Drop, 2_700_000, BootMode::Rdb);
    get_ok(&mut b, "c2", "k:1", bulk("v1"), 3_000_000);
    get_ok(&mut b, "c2", "k:2", RespValue::Nil, 3_050_000);
    live_samples(&mut b);
    b.record_final_snapshot(8_900_000);
    renumber_disk_seqs(&mut b);
    assert_ok(&b.check_fast());
}

#[test]
fn s1_10_copy_source_and_post_reboot_read_and_watch_aborted_exec() {
    // 1. COPY src dst does NOT mutate src: losing an unsynced COPY on crash must not blame
    //    GET src -> "v1" under NoLostVisibility.
    let mut cp = aof_everysec();
    set_ok(&mut cp, "src", "v1", 1_500_000);
    w_unsync(&mut cp, 0, &["COPY", "src", "dst"], resp_int(1), 1_600_000);
    get_ok(&mut cp, "c2", "src", bulk("v1"), 1_700_000);
    crash_drop(&mut cp, 2_200_000);
    get_ok(&mut cp, "c3", "src", bulk("v1"), 2_600_000);
    get_ok(&mut cp, "c3", "dst", RespValue::Nil, 2_650_000);
    finish_aof(&mut cp);
    assert_ok(&cp.check_fast());

    // 2. Post-reboot read must NEVER linearize in a dead pre-crash boot's vanished state.
    let mut bad_boot = aof_everysec();
    set_ok(&mut bad_boot, "k:0", "v0", 1_500_000);
    w_unsync(
        &mut bad_boot,
        0,
        &["SET", "k:0", "v1"],
        status_ok(),
        1_600_000,
    );
    crash_drop(&mut bad_boot, 2_200_000);
    let ghost_read = get_ok(&mut bad_boot, "c2", "k:0", bulk("v1"), 2_600_000);
    finish_aof(&mut bad_boot);
    assert_violations_exact(
        &bad_boot.check_fast(),
        &[ev_op("Linearizable", ghost_read, "stale read")],
    );

    // 3. WATCH-aborted EXEC (`ClientOutcome::Failed` with Nil/abort + `ClientOutcome::Unknown`
    //    when zero sub-ops executed in MONITOR) must corroborate MONITOR EXEC without false
    //    NoLostVisibility.
    let mut watch_ok = aof_always();
    set_ok(&mut watch_ok, "w:0", "v0", 1_500_000);
    let abort_op_id = 8001u64;
    watch_ok.client_ops.push(ClientHistoryRecord {
        op_id: abort_op_id,
        attempt: 1,
        worker_id: 0,
        pipe_id: None,
        target_node: NODE_ID.into(),
        conn_id: "c_watch".into(),
        wire_seq: Some(10),
        db: 0,
        cmd: bs("MULTI"),
        args: Vec::new(),
        sub_ops: Some(vec![dst_schema::SubOpRecord {
            wire_seq: 9,
            cmd: bs("SET"),
            args: vec![bs("w:0"), bs("v_aborted")],
            slot: None,
            queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
        }]),
        slot: None,
        invoke_us: 1_600_000,
        complete_us: Some(1_610_000),
        disconnect_us: None,
        outcome: ClientOutcome::Failed,
        reply: Some(RespValue::Nil),
        error: Some("watch_aborted".into()),
    });
    watch_ok.add_monitor("mon0", 0, &["WATCH", "w:0"], 1_590_000);
    watch_ok.add_monitor("mon0", 0, &["MULTI"], 1_601_000);
    watch_ok.add_monitor("mon0", 0, &["EXEC"], 1_605_000);
    // Also an Unknown EXEC during crash where WATCH was active and zero sub-ops ran.
    watch_ok.client_ops.push(ClientHistoryRecord {
        op_id: 8002,
        attempt: 1,
        worker_id: 0,
        pipe_id: None,
        target_node: NODE_ID.into(),
        conn_id: "c_watch2".into(),
        wire_seq: Some(10),
        db: 0,
        cmd: bs("MULTI"),
        args: Vec::new(),
        sub_ops: Some(vec![dst_schema::SubOpRecord {
            wire_seq: 9,
            cmd: bs("SET"),
            args: vec![bs("w:0"), bs("v_aborted2")],
            slot: None,
            queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
        }]),
        slot: None,
        invoke_us: 1_800_000,
        complete_us: None,
        disconnect_us: Some(2_200_000),
        outcome: ClientOutcome::Unknown,
        reply: None,
        error: Some("connection reset".into()),
    });
    watch_ok.add_monitor("mon0", 0, &["WATCH", "w:0"], 1_790_000);
    watch_ok.add_monitor("mon0", 0, &["MULTI"], 1_801_000);
    watch_ok.add_monitor("mon0", 0, &["EXEC"], 1_805_000);
    crash_drop(&mut watch_ok, 2_200_000);
    get_ok(&mut watch_ok, "c3", "w:0", bulk("v0"), 2_600_000);
    finish_aof(&mut watch_ok);
    assert_ok(&watch_ok.check_fast());
}

// ============================================================================
// Section G: Series 2 Multi-Node `ReplicaLineage`, `WaitDurability` & Lean 4
// Projection Guardrails (11 tests)
// ============================================================================

#[test]
fn s2_3_multinode_3node_multihop_failover_and_lean_projection_clean() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};
    use dst_schema::ProtocolEvent;

    let sim = simulate_repl(&ReplScenario {
        node_count: 3,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 101,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 2,
                fsync: true,
            },
            ReplAction::Wait { min_replicas: 2 },
            ReplAction::WaitAof {
                local: true,
                min_replicas: 2,
            },
            ReplAction::ReplicaRead { replica: 1, key: 0 },
            // Hop 1: n1 -> n2
            ReplAction::Failover { new_primary: 1 },
            ReplAction::ReplicaContinue { replica: 0 },
            ReplAction::ReplicaContinue { replica: 2 },
            ReplAction::PrimarySet {
                key: 1,
                val: 202,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 2,
                fsync: true,
            },
            ReplAction::WaitAof {
                local: true,
                min_replicas: 1,
            },
            // Hop 2: n2 -> n3
            ReplAction::Failover { new_primary: 2 },
            ReplAction::ReplicaContinue { replica: 1 },
            ReplAction::PrimarySet {
                key: 2,
                val: 303,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::Wait { min_replicas: 1 },
            ReplAction::WaitAof {
                local: true,
                min_replicas: 1,
            },
        ],
    });

    let (report, events) = sim.builder.check_fast_with_lean();
    assert_ok(&report);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ProtocolEvent::PrimaryMutate { .. })),
        "Lean projection must include PrimaryMutate"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ProtocolEvent::ReplicaApply { .. })),
        "Lean projection must distinguish ReplicaApply"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ProtocolEvent::RoleChange { .. })),
        "Lean projection must include RoleChange"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            ProtocolEvent::ReplicaSync {
                full_sync: false,
                ..
            }
        )),
        "Lean projection must include +CONTINUE ReplicaSync"
    );
}

#[test]
fn s2_3_replica_lineage_non_monotonic_reads_same_boot_id_fails() {
    // Ports `test_replica_durable_cap_non_monotonic_same_run_id`: within the same replica
    // `boot_id` (no crash or intervening FULLRESYNC), read R1 observes W2 then R2 regresses to W1.
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};

    let mut sim = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 1,
                val: 11,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::PrimarySet {
                key: 1,
                val: 22,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::ReplicaRead { replica: 1, key: 1 },
            ReplAction::ReplicaRead { replica: 1, key: 1 },
        ],
    });
    // Tamper the second replica GET reply from "v22" back to stale "v11".
    let r2 = sim
        .builder
        .client_ops
        .iter_mut()
        .rev()
        .find(|o| o.target_node == "n2" && o.cmd == bs("GET"))
        .expect("second replica read");
    let r2_id = r2.op_id;
    r2.reply = Some(bulk("v11"));

    assert_has_violations(
        &sim.builder.check_fast(),
        &[
            ExpectedViolation::new("ReplicaLineage")
                .node("n2")
                .op_id(r2_id)
                .msg_contains("non-monotonic replica read"),
            ExpectedViolation::new("Linearizable")
                .node("n2")
                .op_id(r2_id),
        ],
    );
}

#[test]
fn s2_3_replica_lineage_stale_prefix_offset_regression_within_boot_fails() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};

    let mut sim = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 1,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::PrimarySet {
                key: 1,
                val: 2,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
        ],
    });
    let &(_, second_idx) = sim.replica_eu_trace_indices.last().unwrap();
    if let NodeTracePayload::Mutate(m) = &mut sim.builder.node_traces[second_idx].payload {
        m.repl.as_mut().unwrap().end_off = 5;
    }
    assert_has_violations(
        &sim.builder.check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("stale-prefix regression")],
    );
}

#[test]
fn s2_3_replica_lineage_intra_boot_fullresync_regression_same_replid_fails() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};

    let mut sim = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 1,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::ReplicaFullResync { replica: 1 },
        ],
    });
    // Force the second FULLRESYNC on n2 to regress its offset on the same replid.
    let rs_rec = sim
        .builder
        .node_traces
        .iter_mut()
        .rev()
        .find(|r| {
            r.node_id == "n2"
                && matches!(
                    r.payload,
                    NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                        full_sync: true,
                        ..
                    })
                )
        })
        .expect("second FULLRESYNC");
    if let NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
        primary_initial_offset,
        ..
    }) = &mut rs_rec.payload
    {
        *primary_initial_offset = 0;
    }
    assert_has_violations(
        &sim.builder.check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("intra-boot FULLRESYNC")],
    );
}

#[test]
fn s2_3_replica_lineage_phantom_write_unknown_replid_and_wrong_argv_fails() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};

    let base = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 1,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
        ],
    });
    let &(_, repl_idx) = base.replica_eu_trace_indices.last().unwrap();

    // Case A: unknown primary replid.
    let mut b_unknown = base.builder.clone();
    if let NodeTracePayload::Mutate(m) = &mut b_unknown.node_traces[repl_idx].payload {
        m.repl.as_mut().unwrap().replid = format!("{:040x}", 0xdead_beefu32);
    }
    assert_has_violations(
        &b_unknown.check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("unknown primary replid")],
    );

    // Case B: valid primary coordinate, wrong payload argv.
    let mut b_argv = base.builder;
    if let NodeTracePayload::Mutate(m) = &mut b_argv.node_traces[repl_idx].payload {
        m.argv = vec![bs("SET"), bs("k:0"), bs("forged_val")];
    }
    assert_has_violations(
        &b_argv.check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("phantom/divergent replica write")],
    );
}

#[test]
fn s2_3_replica_lineage_illegal_continue_divergent_branch_and_future_offset_fails() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};
    use dst_schema::NodeRole;

    let base = simulate_repl(&ReplScenario {
        node_count: 3,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 1,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 2,
                fsync: true,
            },
            ReplAction::Failover { new_primary: 1 },
            ReplAction::ReplicaContinue { replica: 2 },
        ],
    });
    let &(_, cont_idx) = base.continue_trace_indices.last().unwrap();

    // Case A: +CONTINUE at future offset exceeding primary's produced offset.
    let mut b_future = base.builder.clone();
    if let NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
        primary_initial_offset,
        ..
    }) = &mut b_future.node_traces[cont_idx].payload
    {
        *primary_initial_offset += 500;
    }
    assert_has_violations(
        &b_future.check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n3")
            .msg_contains("beyond primary")],
    );

    // Case B: +CONTINUE onto an incompatible divergent branch (n2 branched at offset 10, n3 was at offset > 10).
    let mut b_div = base.builder;
    let rc_rec = b_div
        .node_traces
        .iter_mut()
        .find(|r| {
            r.node_id == "n2"
                && matches!(
                    r.payload,
                    NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                        role: NodeRole::Primary,
                        ..
                    })
                )
        })
        .expect("n2 promotion");
    if let NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
        second_replid_offset,
        ..
    }) = &mut rc_rec.payload
    {
        *second_replid_offset = 10; // parent branch point = 9 < n3's applied offset!
    }
    assert_has_violations(
        &b_div.check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n3")
            .msg_contains("non-descendant lineage")],
    );
}

#[test]
fn s2_3_replica_lineage_invalid_failover_parent_replid2_fails() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};
    use dst_schema::NodeRole;

    let mut sim = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 1,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::Failover { new_primary: 1 },
        ],
    });
    let rc_rec = sim
        .builder
        .node_traces
        .iter_mut()
        .find(|r| {
            r.node_id == "n2"
                && matches!(
                    r.payload,
                    NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                        role: NodeRole::Primary,
                        ..
                    })
                )
        })
        .expect("n2 promotion");
    if let NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange { replid2, .. }) =
        &mut rc_rec.payload
    {
        *replid2 = format!("{:040x}", 0xbadc0deu32);
    }
    assert_has_violations(
        &sim.builder.check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("unknown parent replid2")],
    );
}

#[test]
fn s2_3_wait_durability_waitaof_replica_ack_10us_before_replica_fdatasync_fails() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};

    let mut sim = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: false,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 77,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::WaitAof {
                local: true,
                min_replicas: 1,
            },
        ],
    });
    let op_idx = *sim.waitaof_op_indices.last().unwrap();
    let op_id = sim.builder.client_ops[op_idx].op_id;
    let comp_us = sim.builder.client_ops[op_idx].complete_us.unwrap();

    // Shift n2's Fdatasync 10us after WAITAOF returned [1, 1].
    let pos = sim
        .builder
        .simdisk_events
        .iter()
        .rposition(|e| e.node_id == "n2" && e.op == SimDiskOp::Fdatasync)
        .unwrap();
    sim.builder.simdisk_events[pos].t_us = comp_us + 10;

    assert_violations_exact(
        &sim.builder.check_fast(),
        &[ExpectedViolation::new("WaitDurability")
            .node("n1")
            .op_id(op_id)
            .msg_contains("only 0 were durable")],
    );
}

#[test]
fn s2_3_wait_durability_waitaof_replica_ack_before_fullresync_manifest_commit_fails() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};

    let mut sim = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 55,
                fsync_primary: true,
            },
            ReplAction::ReplicaFullResync { replica: 1 },
            ReplAction::WaitAof {
                local: true,
                min_replicas: 1,
            },
        ],
    });
    let op_idx = *sim.waitaof_op_indices.last().unwrap();
    let op_id = sim.builder.client_ops[op_idx].op_id;
    let comp_us = sim.builder.client_ops[op_idx].complete_us.unwrap();

    // Shift n2's post-FULLRESYNC `FsyncDir(appendonlydir)` 10us after WAITAOF returned [1, 1].
    let pos = sim
        .builder
        .simdisk_events
        .iter()
        .rposition(|e| {
            e.node_id == "n2" && e.op == SimDiskOp::FsyncDir && e.path.as_deref() == Some(AOF_DIR)
        })
        .expect("n2 appendonlydir FsyncDir");
    sim.builder.simdisk_events[pos].t_us = comp_us + 10;

    assert_violations_exact(
        &sim.builder.check_fast(),
        &[ExpectedViolation::new("WaitDurability")
            .node("n1")
            .op_id(op_id)
            .msg_contains("only 0 were durable")],
    );
}

#[test]
fn s2_3_wait_durability_waitaof_replica_sabotage_drop_durable_on_crash_fails() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};

    let mut sim = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 88,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::WaitAof {
                local: true,
                min_replicas: 1,
            },
            ReplAction::ReplicaCrash { replica: 1 },
        ],
    });
    let op_idx = *sim.waitaof_op_indices.last().unwrap();
    let op_id = sim.builder.client_ops[op_idx].op_id;

    // Sabotage-drop n2's already-fsynced incr AOF bytes during crash_1.
    let crash_ev = sim
        .builder
        .simdisk_events
        .iter_mut()
        .rev()
        .find(|e| e.node_id == "n2" && e.phase == SimDiskPhase::Crash)
        .unwrap();
    crash_ev.crash_policy = Some(CrashPolicy::SabotageDropDurableBytes { max_bytes: 512 });
    let empty_sha = common::sha256_hex(&[]);
    let mut trunc_path = String::new();
    for df in crash_ev.durable_files.as_mut().unwrap() {
        if df.path.ends_with(".incr.aof") {
            df.size = 0;
            df.sha256 = empty_sha.clone();
            trunc_path = df.path.clone();
        }
    }
    sim.builder
        .extra_snapshots
        .get_mut(&("n2".into(), "crash_1".into()))
        .unwrap()
        .get_mut(&trunc_path)
        .unwrap()
        .clear();

    assert_has_violations(
        &sim.builder.check_fast(),
        &[ExpectedViolation::new("WaitDurability")
            .node("n1")
            .op_id(op_id)
            .msg_contains("preserved it across subsequent snapshots")],
    );
}

#[test]
fn s2_3_wait_durability_wait_memory_quorum_before_replica_apply_fails() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};

    let mut sim = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: false,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 99,
                fsync_primary: false,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: false,
            },
            ReplAction::Wait { min_replicas: 1 },
        ],
    });
    let wait_op = sim
        .builder
        .client_ops
        .iter_mut()
        .rev()
        .find(|o| o.cmd == bs("WAIT"))
        .unwrap();
    let op_id = wait_op.op_id;
    let comp_us = wait_op.complete_us.unwrap();

    // Delay n2's replica apply 10us past WAIT completion.
    let &(_, repl_idx) = sim.replica_eu_trace_indices.last().unwrap();
    sim.builder.node_traces[repl_idx].t_us = comp_us + 10;

    assert_violations_exact(
        &sim.builder.check_fast(),
        &[ExpectedViolation::new("WaitDurability")
            .node("n1")
            .op_id(op_id)
            .msg_contains("only 0 had reached that offset")],
    );
}

#[test]
fn s2_3_boundary_guardrails_for_replica_lineage_and_wait_durability() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};
    use dst_schema::NodeRole;

    // 1. Positive exact-equality boundaries:
    //    - Two sequential replica reads observing the exact same state (`prior_min_idx == r.max_idx`).
    //    - `+CONTINUE` at exact `primary_initial_offset == max_known_primary_offset`.
    //    - Intra-boot `FULLRESYNC` on same `replid` at exact `primary_initial_offset == cur_off`.
    //    - Local `WAITAOF` completing at exact `comp_us == eu.durable_us`.
    let mut exact_ok = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: false,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 10,
                fsync_primary: false,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::PrimaryFsync,
            ReplAction::WaitAof {
                local: true,
                min_replicas: 1,
            },
            ReplAction::ReplicaRead { replica: 1, key: 0 },
            ReplAction::ReplicaRead { replica: 1, key: 0 },
            ReplAction::PrimarySet {
                key: 0,
                val: 11,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::ReplicaContinue { replica: 1 },
            ReplAction::ReplicaFullResync { replica: 1 },
        ],
    });
    // Pin primary WAITAOF `complete_us` to exact equality with primary's first Fdatasync `t_us`
    // (kills `d <= comp_us` -> `d < comp_us` boundary mutant in `wait_durability.rs`).
    let wait_idx = *exact_ok.waitaof_op_indices.last().unwrap();
    let n1_fsync_t = exact_ok
        .builder
        .simdisk_events
        .iter()
        .find(|e| e.node_id == "n1" && e.op == SimDiskOp::Fdatasync)
        .map(|e| e.t_us)
        .unwrap();
    exact_ok.builder.client_ops[wait_idx].invoke_us = n1_fsync_t;
    exact_ok.builder.client_ops[wait_idx].complete_us = Some(n1_fsync_t);
    assert_ok(&exact_ok.builder.check_fast());

    // 2. Positive boundary: replica EU with `end_off == cur_off` (non-regressing) passes `stale-prefix` check.
    let mut eq_off = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 1,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
        ],
    });
    let &(_, r_idx) = eq_off.replica_eu_trace_indices.last().unwrap();
    let r_end = match &eq_off.builder.node_traces[r_idx].payload {
        NodeTracePayload::Mutate(m) => m.repl.as_ref().unwrap().end_off,
        _ => unreachable!(),
    };
    // Seed n2's initial FULLRESYNC to exact `r_end` so `r_end == cur_off` (no regression).
    for rec in &mut eq_off.builder.node_traces {
        if rec.node_id == "n2" {
            if let NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                primary_initial_offset,
                full_sync: true,
                ..
            }) = &mut rec.payload
            {
                *primary_initial_offset = r_end;
                break;
            }
        }
    }
    assert_ok(&eq_off.builder.check_fast());

    // 3. Negative: phantom replica EU on valid primary replid at offset with no primary EU (`end_off > cur_off`).
    let mut no_prim = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 1,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
        ],
    });
    let &(_, repl_idx) = no_prim.replica_eu_trace_indices.last().unwrap();
    if let NodeTracePayload::Mutate(m) = &mut no_prim.builder.node_traces[repl_idx].payload {
        m.repl.as_mut().unwrap().end_off += 777;
    }
    assert_has_violations(
        &no_prim.builder.check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("no matching primary ExecutionUnit")],
    );

    // 4. Negative: `+CONTINUE` on the same replid regressing `primary_initial_offset < cur_off`.
    let mut cont_reg = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 1,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::ReplicaContinue { replica: 1 },
        ],
    });
    let &(_, c_idx) = cont_reg.continue_trace_indices.last().unwrap();
    if let NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
        primary_initial_offset,
        ..
    }) = &mut cont_reg.builder.node_traces[c_idx].payload
    {
        *primary_initial_offset = 1;
    }
    assert_violations_exact(
        &cont_reg.builder.check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("+CONTINUE regressed offset")],
    );

    // 5. Negative: promotion `RoleChange` with `base_off > parent max_offset`.
    let base_failover = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 1,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::Failover { new_primary: 1 },
        ],
    });
    let mut bad_base_hi = base_failover.builder.clone();
    let rc_hi = bad_base_hi
        .node_traces
        .iter_mut()
        .find(|r| {
            r.node_id == "n2"
                && matches!(
                    r.payload,
                    NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                        role: NodeRole::Primary,
                        ..
                    })
                )
        })
        .unwrap();
    if let NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
        second_replid_offset,
        ..
    }) = &mut rc_hi.payload
    {
        *second_replid_offset += 500;
    }
    assert_has_violations(
        &bad_base_hi.check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("promotion base offset")],
    );

    // 6. Negative: promotion `RoleChange` failing to preserve already-applied prefix (`repl_offset < cur_off`).
    let mut bad_trunc = base_failover.builder;
    let rc_lo = bad_trunc
        .node_traces
        .iter_mut()
        .find(|r| {
            r.node_id == "n2"
                && matches!(
                    r.payload,
                    NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                        role: NodeRole::Primary,
                        ..
                    })
                )
        })
        .unwrap();
    if let NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
        repl_offset,
        second_replid_offset,
        ..
    }) = &mut rc_lo.payload
    {
        *repl_offset = 1;
        *second_replid_offset = 2;
    }
    assert_has_violations(
        &bad_trunc.check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("failed to preserve prior applied prefix")],
    );
}

#[test]
fn s2_4_monitor_replicated_multi_exec_corroboration_and_negative_cases() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};
    use dst_schema::{ByteStr, SideEffectKind, SideEffectRecord};

    // 1. Positive: MONITOR on replica n2 observes replicated MULTI; SET; EXEC from peer n1 (11.0.0.1:6379)
    //    backed by a durable MutateCause::Repl EU on n2 -> passes with zero violations.
    let mut sim = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 123,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
        ],
    });
    let repl_rec = sim
        .builder
        .node_traces
        .iter()
        .find_map(|r| match &r.payload {
            NodeTracePayload::Mutate(m) if r.node_id == "n2" => {
                Some((r.t_us, m.db as u32, m.argv.clone()))
            }
            _ => None,
        })
        .expect("replicated mutate on n2");
    let recv_us = repl_rec.0 + 5_000;
    sim.builder.side_effects.push(SideEffectRecord {
        seq: 1,
        recv_us,
        observer_id: "obs_monitor".to_owned(),
        node_id: "n2".to_owned(),
        conn_id: "obs1".to_owned(),
        kind: SideEffectKind::Monitor {
            server_ts_raw: "946684802.000000".to_owned(),
            db: repl_rec.1,
            client_addr: "11.0.0.1:6379".to_owned(),
            argv: vec![ByteStr::from("MULTI")],
        },
    });
    sim.builder.side_effects.push(SideEffectRecord {
        seq: 2,
        recv_us,
        observer_id: "obs_monitor".to_owned(),
        node_id: "n2".to_owned(),
        conn_id: "obs1".to_owned(),
        kind: SideEffectKind::Monitor {
            server_ts_raw: "946684802.000000".to_owned(),
            db: repl_rec.1,
            client_addr: "11.0.0.1:6379".to_owned(),
            argv: repl_rec.2.clone(),
        },
    });
    sim.builder.side_effects.push(SideEffectRecord {
        seq: 3,
        recv_us,
        observer_id: "obs_monitor".to_owned(),
        node_id: "n2".to_owned(),
        conn_id: "obs1".to_owned(),
        kind: SideEffectKind::Monitor {
            server_ts_raw: "946684802.000000".to_owned(),
            db: repl_rec.1,
            client_addr: "11.0.0.1:6379".to_owned(),
            argv: vec![ByteStr::from("EXEC")],
        },
    });
    let clean = sim.builder.check_fast();
    assert!(clean.ok, "unexpected violations: {:?}", clean.violations);

    // 2. Negative: a second (phantom) EXEC from the peer with no second backing MutateCause::Repl EU
    //    must still trigger NoLostVisibility.
    let mut phantom = sim.builder.clone();
    phantom.side_effects.push(SideEffectRecord {
        seq: 4,
        recv_us: recv_us + 1_000,
        observer_id: "obs_monitor".to_owned(),
        node_id: "n2".to_owned(),
        conn_id: "obs1".to_owned(),
        kind: SideEffectKind::Monitor {
            server_ts_raw: "946684802.001000".to_owned(),
            db: repl_rec.1,
            client_addr: "11.0.0.1:6379".to_owned(),
            argv: vec![ByteStr::from("EXEC")],
        },
    });
    assert_has_violations(
        &phantom.check_fast(),
        &[ExpectedViolation::new("NoLostVisibility")
            .node("n2")
            .msg_contains("phantom/unmatched command `EXEC`")],
    );

    // 3. Negative: an EXEC from a non-peer client address must NOT match a replicated EU.
    let mut non_peer = sim.builder.clone();
    if let SideEffectKind::Monitor { client_addr, .. } = &mut non_peer.side_effects[2].kind {
        *client_addr = "11.0.0.10:55555".to_owned();
    }
    assert_has_violations(
        &non_peer.check_fast(),
        &[ExpectedViolation::new("NoLostVisibility")
            .node("n2")
            .msg_contains("phantom/unmatched command `EXEC`")],
    );
}

#[test]
fn s2_6_oracle_edge_case_guardrails_positive_and_negative() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};
    use dst_schema::{ByteStr, NodeRole, SideEffectKind, SideEffectRecord};

    // -------------------------------------------------------------------------
    // Group 1 (Quirk Q8): `REPLICAOF NO ONE` on a fresh replica at offset 0
    // shifts its own boot replid into `replid2` with `second_replid_offset = 1`.
    // -------------------------------------------------------------------------
    let base_zero = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![],
    });
    let n2_boot_replid = base_zero
        .builder
        .node_traces
        .iter()
        .find_map(|r| match &r.payload {
            NodeTracePayload::Lifecycle(LifecycleEvent::Boot { replid, .. })
                if r.node_id == "n2" =>
            {
                Some(replid.clone())
            }
            _ => None,
        })
        .expect("n2 boot replid");
    let make_q8_promo = |replid2: String, second_off: i64| {
        let mut b = base_zero.builder.clone();
        // Remove n2's initial FULLRESYNC (and its simdisk AOF base rewrite) so n2 stays on its
        // own freshly-booted replid at offset 0 before `REPLICAOF NO ONE`.
        b.node_traces.retain(|r| {
            !(r.node_id == "n2"
                && matches!(
                    r.payload,
                    NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync { .. })
                ))
        });
        b.simdisk_events.retain(|e| e.node_id != "n2");
        b.extra_snapshots.retain(|(nid, _), _| nid != "n2");
        let next_seq = b
            .node_traces
            .iter()
            .filter(|r| r.node_id == "n2")
            .map(|r| r.seq)
            .max()
            .unwrap_or(1)
            + 1;
        b.node_traces.push(dst_schema::NodeTraceRecord {
            node_id: "n2".to_owned(),
            boot_id: 1,
            seq: next_seq,
            t_us: 1_500_000,
            wall_ms: 946_684_801_500,
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                role: NodeRole::Primary,
                replid: format!("{:040x}", 0xfeedfaceu32),
                repl_offset: (second_off - 1).max(0),
                replid2,
                second_replid_offset: second_off,
                primary_host: None,
                primary_port: None,
            }),
        });
        b
    };
    // Positive: own boot replid at base_off == 0 (`second_replid_offset = 1`) -> clean.
    assert_ok(&make_q8_promo(n2_boot_replid.clone(), 1).check_fast());
    // Negative 1: different fabricated unknown replid at base_off == 0 -> MUST FAIL.
    assert_has_violations(
        &make_q8_promo(format!("{:040x}", 0xbadc0deu32), 1).check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("unknown parent replid2")],
    );
    // Negative 2: own unknown replid at base_off == 1 (`second_replid_offset = 2`) -> MUST FAIL.
    assert_has_violations(
        &make_q8_promo(n2_boot_replid, 2).check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("unknown parent replid2")],
    );

    // -------------------------------------------------------------------------
    // Group 2: Non-mutating replication control frames (`PING` 14B, `REPLCONF GETACK *` 37B)
    // advancing replica offset before promotion (`ReplicaLineage` + `WaitDurability`).
    // -------------------------------------------------------------------------
    let base_ctl = simulate_repl(&ReplScenario {
        node_count: 2,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 1,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::Failover { new_primary: 1 },
            ReplAction::PrimarySet {
                key: 1,
                val: 2,
                fsync_primary: true,
            },
            ReplAction::WaitAof {
                local: true,
                min_replicas: 0,
            },
        ],
    });
    let bump_n2_promo = |delta_off: i64, delta_off2: i64| {
        let mut b = base_ctl.builder.clone();
        let mut promoted_replid = String::new();
        for rec in &mut b.node_traces {
            if rec.node_id == "n2" {
                match &mut rec.payload {
                    NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                        role: NodeRole::Primary,
                        replid,
                        repl_offset,
                        second_replid_offset,
                        ..
                    }) => {
                        promoted_replid = replid.clone();
                        *repl_offset += delta_off;
                        *second_replid_offset += delta_off2;
                    }
                    NodeTracePayload::Mutate(m) => {
                        if let Some(r) = m.repl.as_mut() {
                            if m.cause != dst_schema::MutateCause::Repl {
                                r.end_off += delta_off;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // Keep n1's post-failover quiesce FULLRESYNC aligned with n2's bumped post-failover offset.
        if !promoted_replid.is_empty() {
            for rec in &mut b.node_traces {
                if rec.node_id == "n1" {
                    if let NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                        primary_replid,
                        primary_initial_offset,
                        full_sync: true,
                    }) = &mut rec.payload
                    {
                        if *primary_replid == promoted_replid {
                            *primary_initial_offset += delta_off;
                        }
                    }
                }
            }
        }
        b
    };
    // Positive: exact +37B (`REPLCONF GETACK *`) advances both `repl_offset` and `second_replid_offset`
    // cleanly through BOTH `ReplicaLineage` and post-failover `WaitDurability`.
    assert_ok(&bump_n2_promo(37, 37).check_fast());
    // Negative 1: arbitrary +38B (not a 14*a + 37*b control-frame delta) -> MUST FAIL.
    assert_has_violations(
        &bump_n2_promo(38, 38).check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("promotion base offset")],
    );
    // Negative 2: mismatched `base_off != rc.repl_offset` (+37 on second_replid_offset only) -> MUST FAIL.
    assert_has_violations(
        &bump_n2_promo(0, 37).check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("promotion base offset")],
    );
    // Negative 3: excessive +185B (5 * 37 > 148 cap) -> MUST FAIL.
    assert_has_violations(
        &bump_n2_promo(185, 185).check_fast(),
        &[ExpectedViolation::new("ReplicaLineage")
            .node("n2")
            .msg_contains("promotion base offset")],
    );

    // -------------------------------------------------------------------------
    // Group 3a: MONITOR arrives <= 5ms before `eu.t_us` within `[invoke_us, complete_us]`.
    // -------------------------------------------------------------------------
    let make_mon_lead = |recv_us: u64, eu_t: u64, complete_us: u64| {
        let mut b = aof_always();
        b.exec_write(
            "c1",
            0,
            &["SET", "k:lead", "v1"],
            status_ok(),
            1_500_000,
            eu_t,
            Some(eu_t + 500),
            complete_us,
        );
        b.add_monitor("mon0", 0, &["SET", "k:lead", "v1"], recv_us);
        finish_aof(&mut b);
        b
    };
    // Positive: invoke=1_500_000 <= recv=1_501_000 < eu=1_502_000 (+1ms) <= complete=1_505_000 -> clean.
    assert_ok(&make_mon_lead(1_501_000, 1_502_000, 1_505_000).check_fast());
    // Negative 1: lead > 5ms (`eu_t = recv + 6_000`) -> MUST FAIL `NoLostVisibility`.
    assert_has_violations(
        &make_mon_lead(1_501_000, 1_507_000, 1_510_000).check_fast(),
        &[ExpectedViolation::new("NoLostVisibility").node(NODE_ID)],
    );
    // Negative 2: `eu_t > op.complete_us` even within 5ms -> MUST FAIL `NoLostVisibility`.
    assert_has_violations(
        &make_mon_lead(1_501_000, 1_503_000, 1_502_000).check_fast(),
        &[ExpectedViolation::new("NoLostVisibility").node(NODE_ID)],
    );

    // -------------------------------------------------------------------------
    // Group 3b (Quirk Q9): Peer replicated `XCLAIM ... TIME <ms>` clamped downward on replica.
    // -------------------------------------------------------------------------
    let make_xclaim_mon = |peer_addr: &str, eu_time: &str, mon_time: &str, mon_id: &str| {
        let mut sim = simulate_repl(&ReplScenario {
            node_count: 2,
            appendfsync_always: true,
            actions: vec![
                ReplAction::PrimarySet {
                    key: 0,
                    val: 1,
                    fsync_primary: true,
                },
                ReplAction::ReplicaApplyNext {
                    replica: 1,
                    fsync: true,
                },
            ],
        });
        let eu_argv: Vec<ByteStr> = [
            "XCLAIM",
            "st:0",
            "g0",
            "c0",
            "0",
            "946684802000-0",
            "TIME",
            eu_time,
            "RETRYCOUNT",
            "1",
            "FORCE",
            "JUSTID",
            "LASTID",
            "946684802000-0",
        ]
        .iter()
        .map(|s| ByteStr::from(*s))
        .collect();
        let mon_argv: Vec<ByteStr> = [
            "XCLAIM",
            "st:0",
            "g0",
            "c0",
            "0",
            mon_id,
            "TIME",
            mon_time,
            "RETRYCOUNT",
            "1",
            "FORCE",
            "JUSTID",
            "LASTID",
            mon_id,
        ]
        .iter()
        .map(|s| ByteStr::from(*s))
        .collect();
        let mut repl_t = 0u64;
        for rec in &mut sim.builder.node_traces {
            if rec.node_id == "n2" {
                if let NodeTracePayload::Mutate(m) = &mut rec.payload {
                    m.argv = eu_argv.clone();
                    repl_t = rec.t_us;
                    break;
                }
            }
        }
        // Keep primary EU argv matching n2's EU argv so ReplicaLineage passes cleanly.
        for rec in &mut sim.builder.node_traces {
            if rec.node_id == "n1" {
                if let NodeTracePayload::Mutate(m) = &mut rec.payload {
                    m.argv = eu_argv.clone();
                    break;
                }
            }
        }
        sim.builder.side_effects.push(SideEffectRecord {
            seq: 1,
            recv_us: repl_t + 1_000,
            observer_id: "obs_monitor".to_owned(),
            node_id: "n2".to_owned(),
            conn_id: "obs1".to_owned(),
            kind: SideEffectKind::Monitor {
                server_ts_raw: "946684802.000000".to_owned(),
                db: 0,
                client_addr: peer_addr.to_owned(),
                argv: mon_argv,
            },
        });
        sim.builder
    };
    // Positive: peer addr + replica TIME clamped downward (6500 <= 7000) -> no NoLostVisibility.
    let q9_ok = make_xclaim_mon(
        "11.0.0.1:6379",
        "946684806500",
        "946684807000",
        "946684802000-0",
    )
    .check_fast();
    assert!(
        !q9_ok
            .violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility"),
        "unexpected NoLostVisibility: {:?}",
        q9_ok.violations
    );
    // Negative 1: replica TIME > monitor TIME (7001 > 7000) -> MUST FAIL NoLostVisibility.
    assert_has_violations(
        &make_xclaim_mon(
            "11.0.0.1:6379",
            "946684807001",
            "946684807000",
            "946684802000-0",
        )
        .check_fast(),
        &[ExpectedViolation::new("NoLostVisibility")
            .node("n2")
            .msg_contains("phantom/unmatched command `XCLAIM`")],
    );
    // Negative 2: non-peer client address -> MUST FAIL NoLostVisibility.
    assert_has_violations(
        &make_xclaim_mon(
            "11.0.0.10:55555",
            "946684806500",
            "946684807000",
            "946684802000-0",
        )
        .check_fast(),
        &[ExpectedViolation::new("NoLostVisibility")
            .node("n2")
            .msg_contains("phantom/unmatched command `XCLAIM`")],
    );
    // Negative 3: different entry ID with clamped TIME -> MUST FAIL NoLostVisibility.
    assert_has_violations(
        &make_xclaim_mon(
            "11.0.0.1:6379",
            "946684806500",
            "946684807000",
            "946684809999-0",
        )
        .check_fast(),
        &[ExpectedViolation::new("NoLostVisibility")
            .node("n2")
            .msg_contains("phantom/unmatched command `XCLAIM`")],
    );
}

#[test]
fn s4_sweep_monitor_and_keyspace_guardrails() {
    use common::ref_repl_sim::{simulate_repl, ReplAction, ReplScenario};
    use dst_schema::{ByteStr, NodeRole, SubOpRecord, TraceAofState};

    let mon_rec =
        |seq: u64, recv_us: u64, node_id: &str, addr: &str, argv: &[&str]| SideEffectRecord {
            seq,
            recv_us,
            observer_id: "obs_monitor".to_owned(),
            node_id: node_id.to_owned(),
            conn_id: "obs1".to_owned(),
            kind: SideEffectKind::Monitor {
                server_ts_raw: format!("{}.000000", 946684800 + recv_us / 1_000_000),
                db: 0,
                client_addr: addr.to_owned(),
                argv: argv.iter().map(|s| ByteStr::from(*s)).collect(),
            },
        };

    let mk_boot = |seq: u64, t_us: u64| NodeTraceRecord {
        node_id: NODE_ID.to_owned(),
        boot_id: 1,
        seq,
        t_us,
        wall_ms: SHADOW_EPOCH_MS + (t_us / 1_000) as i64,
        payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            schema_version: Some(1),
            mode: BootMode::Empty,
            run_id: "run-n1-1".to_owned(),
            role: NodeRole::Primary,
            aof_state: TraceAofState::Off,
            replid: format!("{:040x}", 1u32),
            repl_offset: 0,
            replid2: "0".repeat(40),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![],
        }),
    };

    let mk_mutate = |seq: u64,
                     t_us: u64,
                     cause: MutateCause,
                     conn_id: Option<&str>,
                     wire_seq: Option<u64>,
                     argv: &[&str]| NodeTraceRecord {
        node_id: NODE_ID.to_owned(),
        boot_id: 1,
        seq,
        t_us,
        wall_ms: SHADOW_EPOCH_MS + (t_us / 1_000) as i64,
        payload: NodeTracePayload::Mutate(MutateRecord {
            conn_id: conn_id.map(str::to_owned),
            wire_seq,
            tx_index: 0,
            cause,
            db: 0,
            slot: -1,
            argv: argv.iter().map(|s| bs(s)).collect(),
            aof: None,
            repl: None,
            migration_job: None,
        }),
    };

    // -------------------------------------------------------------------------
    // Fix 2: 0-returning `HDEL h:0 f6` MONITOR frame must NOT steal an executed
    // `HGETDEL h:0 FIELDS 1 f6` op whose propagated EU argv is `HDEL h:0 f6`.
    // -------------------------------------------------------------------------
    {
        let mut b = SyntheticRunBuilder::new_rdb_only();
        b.node_traces.push(mk_boot(1, 100_000));
        b.client_ops.push(ClientHistoryRecord {
            op_id: 1,
            attempt: 1,
            worker_id: 1,
            pipe_id: None,
            target_node: NODE_ID.to_owned(),
            conn_id: "c1".to_owned(),
            wire_seq: Some(1),
            slot: None,
            db: 0,
            cmd: bs("HSET"),
            args: vec![bs("h:0"), bs("f6"), bs("v6")],
            sub_ops: None,
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(resp_int(1)),
            invoke_us: 1_000_000,
            complete_us: Some(1_010_000),
            disconnect_us: None,
        });
        b.node_traces.push(mk_mutate(
            2,
            1_005_000,
            MutateCause::Client,
            Some("c1"),
            Some(1),
            &["HSET", "h:0", "f6", "v6"],
        ));
        b.client_ops.push(ClientHistoryRecord {
            op_id: 2,
            attempt: 1,
            worker_id: 1,
            pipe_id: None,
            target_node: NODE_ID.to_owned(),
            conn_id: "c1".to_owned(),
            wire_seq: Some(2),
            slot: None,
            db: 0,
            cmd: bs("HGETDEL"),
            args: vec![bs("h:0"), bs("FIELDS"), bs("1"), bs("f6")],
            sub_ops: None,
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(resp_array(vec![bulk("v6")])),
            invoke_us: 1_100_000,
            complete_us: Some(1_110_000),
            disconnect_us: None,
        });
        b.node_traces.push(mk_mutate(
            3,
            1_105_000,
            MutateCause::Client,
            Some("c1"),
            Some(2),
            &["HDEL", "h:0", "f6"],
        ));
        b.client_ops.push(ClientHistoryRecord {
            op_id: 3,
            attempt: 1,
            worker_id: 2,
            pipe_id: None,
            target_node: NODE_ID.to_owned(),
            conn_id: "c2".to_owned(),
            wire_seq: Some(1),
            slot: None,
            db: 0,
            cmd: bs("HDEL"),
            args: vec![bs("h:0"), bs("f6")],
            sub_ops: None,
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(resp_int(0)),
            invoke_us: 1_090_000,
            complete_us: Some(1_120_000),
            disconnect_us: None,
        });
        b.side_effects = vec![
            mon_rec(
                1,
                1_006_000,
                NODE_ID,
                "11.0.0.10:1001",
                &["HSET", "h:0", "f6", "v6"],
            ),
            mon_rec(
                2,
                1_106_000,
                NODE_ID,
                "11.0.0.10:1002",
                &["HDEL", "h:0", "f6"],
            ),
            mon_rec(
                3,
                1_107_000,
                NODE_ID,
                "11.0.0.10:1001",
                &["HGETDEL", "h:0", "FIELDS", "1", "f6"],
            ),
        ];
        assert_ok(&b.check_fast());
    }

    // -------------------------------------------------------------------------
    // Fix 3a + 3b: `CLIENT SETNAME dst:<id>` + `active_multi_by_addr` pins EXEC
    // to its own connection/MULTI, and `watch_aborted` queued sub-ops are excused
    // while `queue_reply = Error` sub-ops are still rejected!
    // -------------------------------------------------------------------------
    {
        let mut b = SyntheticRunBuilder::new_rdb_only();
        b.node_traces.push(mk_boot(1, 100_000));
        b.client_ops.push(ClientHistoryRecord {
            op_id: 1,
            attempt: 1,
            worker_id: 1,
            pipe_id: None,
            target_node: NODE_ID.to_owned(),
            conn_id: "c1".to_owned(),
            wire_seq: Some(2),
            slot: None,
            db: 0,
            cmd: bs("MULTI"),
            args: vec![],
            sub_ops: Some(vec![SubOpRecord {
                wire_seq: 1,
                cmd: bs("SET"),
                args: vec![bs("k:a"), bs("1")],
                slot: None,
                queue_reply: None,
            }]),
            outcome: ClientOutcome::Failed,
            error: Some("unsent_before_disconnect".to_owned()),
            reply: None,
            invoke_us: 1_000_000,
            complete_us: None,
            disconnect_us: Some(1_005_000),
        });
        b.client_ops.push(ClientHistoryRecord {
            op_id: 2,
            attempt: 1,
            worker_id: 2,
            pipe_id: None,
            target_node: NODE_ID.to_owned(),
            conn_id: "c2".to_owned(),
            wire_seq: Some(2),
            slot: None,
            db: 0,
            cmd: bs("MULTI"),
            args: vec![],
            sub_ops: Some(vec![SubOpRecord {
                wire_seq: 1,
                cmd: bs("SPOP"),
                args: vec![bs("set:0")],
                slot: None,
                queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
            }]),
            outcome: ClientOutcome::Failed,
            error: Some("watch_aborted".to_owned()),
            reply: Some(RespValue::Nil),
            invoke_us: 1_001_000,
            complete_us: Some(1_020_000),
            disconnect_us: None,
        });
        b.client_ops.push(ClientHistoryRecord {
            op_id: 3,
            attempt: 1,
            worker_id: 3,
            pipe_id: None,
            target_node: NODE_ID.to_owned(),
            conn_id: "c3".to_owned(),
            wire_seq: Some(2),
            slot: None,
            db: 0,
            cmd: bs("MULTI"),
            args: vec![],
            sub_ops: Some(vec![SubOpRecord {
                wire_seq: 1,
                cmd: bs("SET"),
                args: vec![bs("k:b"), bs("2")],
                slot: None,
                queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
            }]),
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(resp_array(vec![status_ok()])),
            invoke_us: 1_002_000,
            complete_us: Some(1_025_000),
            disconnect_us: None,
        });
        b.node_traces.push(mk_mutate(
            2,
            1_015_000,
            MutateCause::Client,
            Some("c3"),
            Some(2),
            &["SET", "k:b", "2"],
        ));
        b.side_effects = vec![
            mon_rec(
                1,
                500_000,
                NODE_ID,
                "11.0.0.10:2001",
                &["CLIENT", "SETNAME", "dst:c1"],
            ),
            mon_rec(
                2,
                500_000,
                NODE_ID,
                "11.0.0.10:2002",
                &["CLIENT", "SETNAME", "dst:c2"],
            ),
            mon_rec(
                3,
                500_000,
                NODE_ID,
                "11.0.0.10:2003",
                &["CLIENT", "SETNAME", "dst:c3"],
            ),
            mon_rec(4, 1_010_000, NODE_ID, "11.0.0.10:2002", &["MULTI"]),
            mon_rec(5, 1_011_000, NODE_ID, "11.0.0.10:2002", &["SPOP", "set:0"]),
            mon_rec(6, 1_012_000, NODE_ID, "11.0.0.10:2002", &["EXEC"]),
            mon_rec(7, 1_014_000, NODE_ID, "11.0.0.10:2003", &["MULTI"]),
            mon_rec(
                8,
                1_015_000,
                NODE_ID,
                "11.0.0.10:2003",
                &["SET", "k:b", "2"],
            ),
            mon_rec(9, 1_016_000, NODE_ID, "11.0.0.10:2003", &["EXEC"]),
        ];
        assert_ok(&b.check_fast());

        // Negative: if c2's SPOP had `queue_reply = Error`, MONITOR must NOT excuse it.
        let mut bad_q = b.clone();
        bad_q.client_ops[1].sub_ops.as_mut().unwrap()[0].queue_reply =
            Some(resp_err("ERR", "ERR bad"));
        assert_has_violations(
            &bad_q.check_fast(),
            &[ev_n(
                "NoLostVisibility",
                "observed command from Failed op_id=2 (SPOP)",
            )],
        );
    }

    // -------------------------------------------------------------------------
    // Fix 3c: Unknown MULTI `EXEC` under ACL restrictions with unobserved
    // `queue_reply = None` and `!first_sub_ran` is excused; without ACL it fails!
    // -------------------------------------------------------------------------
    {
        let make_acl_case = |with_acl_conf: bool| {
            let mut b = SyntheticRunBuilder::new_rdb_only();
            if with_acl_conf {
                b.schedule.topology.nodes[0]
                    .valkey_config
                    .insert("aclfile".to_owned(), vec!["users.acl".to_owned()]);
            }
            b.node_traces.push(mk_boot(1, 100_000));
            b.client_ops.push(ClientHistoryRecord {
                op_id: 1,
                attempt: 1,
                worker_id: 1,
                pipe_id: None,
                target_node: NODE_ID.to_owned(),
                conn_id: "c3".to_owned(),
                wire_seq: Some(2),
                slot: None,
                db: 0,
                cmd: bs("MULTI"),
                args: vec![],
                sub_ops: Some(vec![SubOpRecord {
                    wire_seq: 1,
                    cmd: bs("SET"),
                    args: vec![bs("s:0"), bs("v:1")],
                    slot: None,
                    queue_reply: None,
                }]),
                outcome: ClientOutcome::Unknown,
                error: Some("abrupt_disconnect_fin".to_owned()),
                reply: None,
                invoke_us: 1_000_000,
                complete_us: None,
                disconnect_us: Some(1_002_000),
            });
            b.side_effects = vec![
                mon_rec(
                    1,
                    500_000,
                    NODE_ID,
                    "11.0.0.10:3001",
                    &["CLIENT", "SETNAME", "dst:c3"],
                ),
                mon_rec(2, 1_001_000, NODE_ID, "11.0.0.10:3001", &["MULTI"]),
                mon_rec(3, 1_001_500, NODE_ID, "11.0.0.10:3001", &["EXEC"]),
            ];
            b.check_fast()
        };
        assert_ok(&make_acl_case(true));
        assert_has_violations(
            &make_acl_case(false),
            &[ev_n(
                "NoLostVisibility",
                "observed uncommitted mutating command `EXEC`",
            )],
        );
    }

    // -------------------------------------------------------------------------
    // Fix 5: Peer-replicated `UNLINK h:3` following `Repl HDEL h:3 f6` when
    // primary emitted `HDEL + UNLINK` (`dbReclaimExpiredFields`) passes;
    // uncorroborated peer `UNLINK` fails.
    // -------------------------------------------------------------------------
    {
        let make_peer_unlink = |primary_emits_pair: bool| {
            let mut sim = simulate_repl(&ReplScenario {
                node_count: 2,
                appendfsync_always: false,
                actions: vec![
                    ReplAction::PrimarySet {
                        key: 0,
                        val: 1,
                        fsync_primary: true,
                    },
                    ReplAction::ReplicaApplyNext {
                        replica: 1,
                        fsync: true,
                    },
                ],
            });
            let mut n1_t = 0u64;
            let mut n2_t = 0u64;
            let mut n1_repl = None;
            for rec in &mut sim.builder.node_traces {
                if let NodeTracePayload::Mutate(m) = &mut rec.payload {
                    if rec.node_id == "n1" {
                        m.cause = MutateCause::Internal;
                        m.conn_id = None;
                        m.wire_seq = None;
                        m.argv = vec![bs("HDEL"), bs("h:3"), bs("f6")];
                        n1_t = rec.t_us;
                        n1_repl = m.repl.clone();
                    } else if rec.node_id == "n2" {
                        m.argv = vec![bs("HDEL"), bs("h:3"), bs("f6")];
                        n2_t = rec.t_us;
                    }
                }
            }
            sim.builder.client_ops.clear();
            if primary_emits_pair {
                sim.builder.node_traces.push(NodeTraceRecord {
                    node_id: "n1".to_owned(),
                    boot_id: 1,
                    seq: 99,
                    t_us: n1_t,
                    wall_ms: SHADOW_EPOCH_MS + (n1_t / 1_000) as i64,
                    payload: NodeTracePayload::Mutate(MutateRecord {
                        conn_id: None,
                        wire_seq: None,
                        tx_index: 1,
                        cause: MutateCause::Internal,
                        db: 0,
                        slot: -1,
                        argv: vec![bs("UNLINK"), bs("h:3")],
                        aof: None,
                        repl: n1_repl,
                        migration_job: None,
                    }),
                });
            }
            sim.builder.side_effects = vec![
                mon_rec(1, n2_t + 1_000, "n2", "11.0.0.1:6379", &["MULTI"]),
                mon_rec(
                    2,
                    n2_t + 1_000,
                    "n2",
                    "11.0.0.1:6379",
                    &["HDEL", "h:3", "f6"],
                ),
                mon_rec(3, n2_t + 1_000, "n2", "11.0.0.1:6379", &["UNLINK", "h:3"]),
                mon_rec(4, n2_t + 1_000, "n2", "11.0.0.1:6379", &["EXEC"]),
            ];
            sim.builder.check_fast()
        };
        let ok_rep = make_peer_unlink(true);
        assert!(
            !ok_rep
                .violations
                .iter()
                .any(|v| v.invariant == "NoLostVisibility"),
            "peer UNLINK following Repl HDEL backed by primary HDEL+UNLINK must pass NoLostVisibility: {:?}",
            ok_rep.violations
        );
        assert_has_violations(
            &make_peer_unlink(false),
            &[ExpectedViolation::new("NoLostVisibility")
                .node("n2")
                .msg_contains("phantom/unmatched command `UNLINK`")],
        );
    }

    // -------------------------------------------------------------------------
    // Fix 9 (updated for Valkey #4961): Blocked `XREADGROUP BLOCK ... STREAMS st:0 >`
    // propagates `XGROUP CREATECONSUMER` before blocking, then wakes with `-NOGROUP`
    // after stream eviction (`DEL st:0`). Both `NoLostVisibility` and `Linearizable`
    // must pass when both EUs exist, while an unpropagated `xgroup-createconsumer`
    // without a matching EU must fail `NoLostVisibility`.
    // -------------------------------------------------------------------------
    {
        let make_xreadgroup_evict = |with_create_and_eviction: bool| {
            let mut b = SyntheticRunBuilder::new_rdb_only();
            b.schedule.topology.nodes[0]
                .valkey_config
                .insert("maxmemory".to_owned(), vec!["4mb".to_owned()]);
            b.node_traces.push(mk_boot(1, 100_000));
            if with_create_and_eviction {
                b.node_traces.push(mk_mutate(
                    2,
                    500_000,
                    MutateCause::Client,
                    Some("c0"),
                    Some(1),
                    &["XGROUP", "CREATE", "st:0", "g1", "0", "MKSTREAM"],
                ));
                b.node_traces.push(mk_mutate(
                    3,
                    1_010_000,
                    MutateCause::Client,
                    Some("c1"),
                    Some(1),
                    &["XGROUP", "CREATECONSUMER", "st:0", "g1", "c2"],
                ));
                b.node_traces.push(mk_mutate(
                    4,
                    1_200_000,
                    MutateCause::Internal,
                    None,
                    None,
                    &["DEL", "st:0"],
                ));
                b.client_ops.push(ClientHistoryRecord {
                    op_id: 0,
                    attempt: 1,
                    worker_id: 0,
                    pipe_id: None,
                    target_node: NODE_ID.to_owned(),
                    conn_id: "c0".to_owned(),
                    wire_seq: Some(1),
                    slot: None,
                    db: 0,
                    cmd: bs("XGROUP"),
                    args: vec![bs("CREATE"), bs("st:0"), bs("g1"), bs("0"), bs("MKSTREAM")],
                    sub_ops: None,
                    outcome: ClientOutcome::Ok,
                    error: None,
                    reply: Some(status_ok()),
                    invoke_us: 490_000,
                    complete_us: Some(510_000),
                    disconnect_us: None,
                });
            }
            b.client_ops.push(ClientHistoryRecord {
                op_id: 1,
                attempt: 1,
                worker_id: 1,
                pipe_id: None,
                target_node: NODE_ID.to_owned(),
                conn_id: "c1".to_owned(),
                wire_seq: Some(1),
                slot: None,
                db: 0,
                cmd: bs("XREADGROUP"),
                args: vec![
                    bs("GROUP"),
                    bs("g1"),
                    bs("c2"),
                    bs("COUNT"),
                    bs("2"),
                    bs("BLOCK"),
                    bs("300"),
                    bs("STREAMS"),
                    bs("st:0"),
                    bs(">"),
                ],
                sub_ops: None,
                outcome: ClientOutcome::Ok,
                error: None,
                reply: Some(resp_err("NOGROUP", "NOGROUP No such key 'st:0'")),
                invoke_us: 1_000_000,
                complete_us: Some(1_250_000),
                disconnect_us: None,
            });
            b.side_effects = vec![SideEffectRecord {
                seq: 1,
                recv_us: 1_050_000,
                observer_id: "obs_pubsub".to_owned(),
                node_id: NODE_ID.to_owned(),
                conn_id: "obs2".to_owned(),
                kind: SideEffectKind::KeyspaceNotify {
                    db: 0,
                    channel: bs("__keyspace@0__:st:0"),
                    key: bs("st:0"),
                    event: bs("xgroup-createconsumer"),
                },
            }];
            b.check_fast()
        };
        let ok_evict = make_xreadgroup_evict(true);
        assert!(
            !ok_evict
                .violations
                .iter()
                .any(|v| matches!(v.invariant, "NoLostVisibility" | "Linearizable")),
            "blocked XREADGROUP propagating CREATECONSUMER then returning -NOGROUP after eviction must pass: {:?}",
            ok_evict.violations
        );
        assert_has_violations(
            &make_xreadgroup_evict(false),
            &[ev_n(
                "NoLostVisibility",
                "reported event \"xgroup-createconsumer\" for untouched/phantom key \"st:0\"",
            )],
        );
    }
}
