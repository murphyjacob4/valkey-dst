// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! M7 unit tests and negative controls for `snapshot_verifier` `aclfile` checks (`parse_acl_file`,
//! Stage-1 `AclConfParse`, Stage-2 live `valkey-server --aclfile` + `ACL LIST`) and
//! `AclConfigDurability` (Rules A, B, and C, plus `NoLostVisibility` `MONITOR` corroboration).

use dst_oracle::clock::SHADOW_EPOCH_MS;
use dst_oracle::invariants::stock_invariants;
use dst_oracle::plugin::InvariantCategory;
use dst_oracle::snapshot_verifier::{
    parse_acl_file, resolve_verifier_bins, verify_snapshot, SnapshotCheckStage,
    SnapshotVerifierBins, SnapshotVerifyRequest,
};
use dst_oracle::{check_run_dir, OracleConfig, PluginRegistry};
use dst_schema::{
    BootMode, BootstrapSpec, ByteStr, ClientHistoryRecord, ClientNodeEndpoint, ClientOutcome,
    ClientTrackingMode, CrashPolicy, DurableFileEntry, EndpointSelector, ExplicitOpStep,
    ExplicitWorkerScript, FaultSchedule, InitCmdSpec, InitialRole, LifecycleEvent, MutateCause,
    MutateRecord, NodeRole, NodeRoleHint, NodeSampleRecord, NodeTracePayload, NodeTraceRecord,
    PreExecErrorRules, PreloadHashTagMode, PreloadSpec, QuiesceEnvelope, RedirectMode,
    RedirectPolicy, RespProtocolVersion, RespValue, ServerNodeSpec, SideEffectKind,
    SideEffectRecord, SimDiskEndpointSpec, SimDiskEventRecord, SimDiskOp, SimDiskPhase,
    SubOpRecord, TopologyMode, TopologySpec, TraceAofState, WorkloadSpec, WorkloadTiming,
    SCHEMA_VERSION_V1,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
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

fn resp_err(code: &str, msg: &str) -> RespValue {
    RespValue::Error {
        code: code.to_owned(),
        val: bs(&format!("{code} {msg}")),
    }
}

fn wall_ms(t_us: u64) -> i64 {
    SHADOW_EPOCH_MS + (t_us / 1_000) as i64
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn pw_hash(pw: &str) -> String {
    format!("#{}", sha256_hex(pw.as_bytes()))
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

fn live_valkey_and_shim_dirs() -> Option<(PathBuf, PathBuf)> {
    let bin_dir = std::env::var_os("VALKEY_BIN_DIR").map(PathBuf::from)?;
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let shim_dir = manifest_dir.join("../../c/build");
    if resolve_verifier_bins(&bin_dir, &shim_dir).is_ok() {
        Some((bin_dir, shim_dir))
    } else if std::env::var_os("VALKEY_DST_REQUIRE_LIVE_BINS").is_some() {
        panic!(
            "VALKEY_DST_REQUIRE_LIVE_BINS set but live verifier bins unavailable at {:?} / {:?}",
            bin_dir, shim_dir
        );
    } else {
        None
    }
}

fn live_bins() -> Option<SnapshotVerifierBins> {
    let (b, s) = live_valkey_and_shim_dirs()?;
    Some(resolve_verifier_bins(&b, &s).unwrap())
}

fn live_oracle_cfg(bin_dir: PathBuf, shim_dir: PathBuf) -> OracleConfig {
    OracleConfig {
        valkey_bin_dir: Some(bin_dir),
        preload_shim_dir: Some(shim_dir),
        verify_snapshots: true,
        enabled_plugins: vec![],
    }
}

fn stock_cfg_no_snaps() -> OracleConfig {
    OracleConfig {
        valkey_bin_dir: None,
        preload_shim_dir: None,
        verify_snapshots: false,
        enabled_plugins: vec![],
    }
}

fn boot_rec(node_id: &str, boot_id: u32, seq: u64, t_us: u64) -> NodeTraceRecord {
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
            role: NodeRole::Primary,
            aof_state: TraceAofState::Off,
            replid: REPLID_1.to_owned(),
            repl_offset: 0,
            replid2: ZERO_REPLID.to_owned(),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![],
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn mutate_rec(
    node_id: &str,
    boot_id: u32,
    seq: u64,
    t_us: u64,
    conn_id: Option<&str>,
    wire_seq: Option<u64>,
    argv: &[&str],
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
            cause: MutateCause::Client,
            db: 0,
            slot: -1,
            argv: argv.iter().map(|s| bs(s)).collect(),
            aof: None,
            repl: None,
            migration_job: None,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn ok_op(
    op_id: u64,
    conn_id: &str,
    wire_seq: u64,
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
        target_node: "n1".to_owned(),
        conn_id: conn_id.to_owned(),
        wire_seq: Some(wire_seq),
        slot: None,
        db: 0,
        cmd: bs(argv[0]),
        args: argv[1..].iter().map(|s| bs(s)).collect(),
        sub_ops: None,
        outcome: ClientOutcome::Ok,
        error: None,
        reply: Some(reply),
        invoke_us,
        complete_us: Some(complete_us),
        disconnect_us: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn failed_op(
    op_id: u64,
    conn_id: &str,
    wire_seq: u64,
    invoke_us: u64,
    complete_us: u64,
    argv: &[&str],
    code: &str,
    msg: &str,
) -> ClientHistoryRecord {
    ClientHistoryRecord {
        op_id,
        attempt: 1,
        worker_id: 1,
        pipe_id: None,
        target_node: "n1".to_owned(),
        conn_id: conn_id.to_owned(),
        wire_seq: Some(wire_seq),
        slot: None,
        db: 0,
        cmd: bs(argv[0]),
        args: argv[1..].iter().map(|s| bs(s)).collect(),
        sub_ops: None,
        outcome: ClientOutcome::Failed,
        error: Some(format!("preexec:{code}")),
        reply: Some(resp_err(code, msg)),
        invoke_us,
        complete_us: Some(complete_us),
        disconnect_us: None,
    }
}

fn build_acl_skeleton(dir: &Path, init_commands: Vec<InitCmdSpec>, simdisk_enabled: bool) {
    let mut cfg = BTreeMap::new();
    cfg.insert("aclfile".to_owned(), vec!["users.acl".to_owned()]);
    cfg.insert("appendonly".to_owned(), vec!["no".to_owned()]);
    cfg.insert("save".to_owned(), vec![String::new()]);
    cfg.insert("databases".to_owned(), vec!["16".to_owned()]);

    let schedule = FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 7001,
        scenario: "m7_acl_unit".to_owned(),
        topology: TopologySpec {
            mode: TopologyMode::Standalone,
            switch_latency_us: 1000,
            simdisk: SimDiskEndpointSpec {
                ip: "11.0.0.100".to_owned(),
                data_port: 19001,
                ctrl_port: 19002,
            },
            client_ip: "11.0.0.10".to_owned(),
            nodes: vec![ServerNodeSpec {
                node_id: "n1".to_owned(),
                ip: "11.0.0.1".to_owned(),
                port: 6379,
                cluster_bus_port: None,
                bandwidth_mbps: 1000,
                initial_role: InitialRole::Primary,
                initial_primary_node: None,
                initial_slots: None,
                simdisk_enabled,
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
            no_quiesce: false,
        },
        expected_violations: vec![],
        sometimes_assertions: vec![],
        atoms: vec![],
    };

    let workload = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 7001,
        suite: "m7_acl_unit".to_owned(),
        timing: WorkloadTiming {
            start_ms: 1000,
            fault_start_ms: 2500,
            fault_stop_ms: 6000,
            stop_time_ms: 9000,
            drain_lead_ms: 200,
            op_timeout_ms: 1000,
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
            ready_timeout_ms: 1000,
            wait_repl_connected: false,
            wait_cluster_ok: false,
            init_commands,
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "n1".to_owned(),
            db: 0,
            key_prefix: "p:".to_owned(),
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
        observer_pools: vec![],
        tls: None,
        tls_fault_pools: vec![],
        explicit_worker_ops: Some(vec![ExplicitWorkerScript {
            worker_id: 0,
            target_node: "n1".to_owned(),
            protocol: RespProtocolVersion::Resp2,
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

#[test]
fn stock_invariants_includes_acl_config_durability() {
    let invs = stock_invariants();
    let inv = invs
        .iter()
        .find(|i| i.name() == "AclConfigDurability")
        .expect("missing `AclConfigDurability` in stock_invariants()");
    assert_eq!(inv.category(), InvariantCategory::Safety);
}

#[test]
fn parse_acl_file_validates_syntax_and_rejects_truncation_comments_duplicates() {
    let valid = format!(
        "user default on nopass ~* &* +@all\nuser ro_user on {} ~* &* -@all +@read\n",
        pw_hash("ropass")
    );
    let parsed = parse_acl_file(&valid).expect("valid users.acl must parse");
    assert_eq!(parsed.len(), 2);
    assert!(parsed["default"].contains("nopass"));
    assert!(parsed["ro_user"].contains("+@read"));

    // Empty file rejected.
    assert!(parse_acl_file("").is_err());
    // Torn file missing trailing `\n` rejected.
    assert!(parse_acl_file("user default on nopass ~* &* +@all").is_err());
    // `#` comment lines rejected (Valkey `ACLLoadFromFile` rejects comments).
    assert!(parse_acl_file("# comment\nuser default on nopass ~* &* +@all\n").is_err());
    // NUL byte rejected.
    assert!(parse_acl_file("user default on\0 nopass ~* &* +@all\n").is_err());
    // Unbalanced double quotes rejected.
    assert!(parse_acl_file("user default on nopass ~\"foo &* +@all\n").is_err());
    // Truncated bare `user <name>` rejected.
    assert!(parse_acl_file("user default on nopass ~* &* +@all\nuser dyn\n").is_err());
    // Duplicate username rejected.
    assert!(parse_acl_file("user default on nopass ~* &* +@all\nuser default off\n").is_err());
    // Unknown directive rejected.
    assert!(parse_acl_file("bogus default on\n").is_err());
}

#[test]
fn live_snapshot_verifier_boots_valid_aclfile_extracts_acl_list_and_rejects_torn_or_corrupt_aclfile(
) {
    let Some(bins) = live_bins() else {
        return;
    };

    // (a) Valid `users.acl` boots cleanly with `--aclfile` and populates `acl_users` via `ACL LIST`.
    let good_dir = TempDir::new().unwrap();
    let valid_acl = format!(
        "user default on nopass ~* &* +@all\n\
         user rw_user on {} ~* &* +@all\n\
         user ro_user on {} ~* &* -@all +@read -@write +ping +select +hello\n\
         user key_user on {} ~s:* resetchannels &ch:* -@all +@read +@write -@dangerous -@admin +ping +select +hello\n",
        pw_hash("rwpass"),
        pw_hash("ropass"),
        pw_hash("keypass"),
    );
    fs::write(good_dir.path().join("users.acl"), &valid_acl).unwrap();

    let mut req = SnapshotVerifyRequest::new(good_dir.path(), false);
    req.acl_filename = Some("users.acl");
    let obs = verify_snapshot(&bins, &req).unwrap();
    assert!(
        obs.issues.is_empty(),
        "valid users.acl must verify cleanly with 0 issues: {:?}",
        obs.issues
    );
    let acl_users = obs
        .acl_users
        .as_ref()
        .expect("acl_users must be populated when acl_filename is set");
    assert_eq!(acl_users.len(), 4);
    assert!(acl_users["default"].contains("nopass"));
    assert!(acl_users["rw_user"].contains(&pw_hash("rwpass")));
    assert!(acl_users["ro_user"].contains("-@all"));
    assert!(acl_users["key_user"].contains("~s:*"));
    assert!(acl_users["key_user"].contains("&ch:*"));

    // (b) Missing `users.acl` flags Stage-1 `AclConfParse` and Stage-2 `ServerBoot`.
    let missing_dir = TempDir::new().unwrap();
    let mut miss_req = SnapshotVerifyRequest::new(missing_dir.path(), false);
    miss_req.acl_filename = Some("users.acl");
    let miss_obs = verify_snapshot(&bins, &miss_req).unwrap();
    assert!(
        miss_obs
            .issues
            .iter()
            .any(|i| i.stage == SnapshotCheckStage::AclConfParse),
        "missing users.acl must flag AclConfParse: {:?}",
        miss_obs.issues
    );
    assert!(
        miss_obs
            .issues
            .iter()
            .any(|i| i.stage == SnapshotCheckStage::ServerBoot),
        "missing users.acl must fail live valkey-server --aclfile boot: {:?}",
        miss_obs.issues
    );

    // (c) Torn `users.acl` (tail truncated mid-line without `\n`) flags Stage-1 `AclConfParse`.
    let torn_dir = TempDir::new().unwrap();
    let torn_acl = &valid_acl[..valid_acl.len() - 18];
    fs::write(torn_dir.path().join("users.acl"), torn_acl).unwrap();
    let mut torn_req = SnapshotVerifyRequest::new(torn_dir.path(), false);
    torn_req.acl_filename = Some("users.acl");
    let torn_obs = verify_snapshot(&bins, &torn_req).unwrap();
    assert!(
        torn_obs
            .issues
            .iter()
            .any(|i| i.stage == SnapshotCheckStage::AclConfParse),
        "torn users.acl must flag AclConfParse: {:?}",
        torn_obs.issues
    );

    // (d) Semantically corrupt `users.acl` (valid trailing `\n`, bogus command rule) fails Stage-2
    //     `valkey-server --aclfile` `ACLLoadFromFile()` with `ServerBoot`!
    let bad_dir = TempDir::new().unwrap();
    fs::write(
        bad_dir.path().join("users.acl"),
        "user default on nopass ~* &* +@all\nuser broken on +totally_nonexistent_cmd\n",
    )
    .unwrap();
    let mut bad_req = SnapshotVerifyRequest::new(bad_dir.path(), false);
    bad_req.acl_filename = Some("users.acl");
    let bad_obs = verify_snapshot(&bins, &bad_req).unwrap();
    assert!(
        bad_obs
            .issues
            .iter()
            .any(|i| i.stage == SnapshotCheckStage::ServerBoot),
        "semantically corrupt users.acl must abort live valkey-server boot: {:?}",
        bad_obs.issues
    );
}

fn build_acl_run_with_snapshots(
    dir: &Path,
    crash1_acl: &str,
    crash2_acl: &str,
    final_acl: &str,
    sabotage_crash1: bool,
) {
    let init_cmds = vec![
        InitCmdSpec {
            target: EndpointSelector::Node {
                node_id: "n1".to_owned(),
            },
            argv: vec![
                "ACL".into(),
                "SETUSER".into(),
                "rw_user".into(),
                "on".into(),
                ">rwpass".into(),
                "~*".into(),
                "&*".into(),
                "+@all".into(),
            ],
            reapply_on_run_id_change: false,
        },
        InitCmdSpec {
            target: EndpointSelector::Node {
                node_id: "n1".to_owned(),
            },
            argv: vec![
                "ACL".into(),
                "SETUSER".into(),
                "ro_user".into(),
                "on".into(),
                ">ropass".into(),
                "~*".into(),
                "&*".into(),
                "+@read".into(),
                "-@write".into(),
                "+ping".into(),
                "+select".into(),
                "+hello".into(),
            ],
            reapply_on_run_id_change: false,
        },
        InitCmdSpec {
            target: EndpointSelector::Node {
                node_id: "n1".to_owned(),
            },
            argv: vec![
                "ACL".into(),
                "SETUSER".into(),
                "key_user".into(),
                "on".into(),
                ">keypass".into(),
                "~s:*".into(),
                "&ch:*".into(),
                "+@read".into(),
                "+@write".into(),
                "-@dangerous".into(),
                "-@admin".into(),
                "+ping".into(),
                "+select".into(),
                "+hello".into(),
            ],
            reapply_on_run_id_change: false,
        },
        InitCmdSpec {
            target: EndpointSelector::Node {
                node_id: "n1".to_owned(),
            },
            argv: vec!["ACL".into(), "SAVE".into()],
            reapply_on_run_id_change: false,
        },
    ];
    build_acl_skeleton(dir, init_cmds, true);

    write_jsonl(
        &dir.join("traces/n1/node_trace.jsonl"),
        &[
            boot_rec("n1", 1, 1, 100_000),
            boot_rec("n1", 2, 1, 3_600_000),
            boot_rec("n1", 3, 1, 5_600_000),
        ],
    );

    // Client ops across 3 boots:
    // Boot 1: create `dyn_u1`, `ACL SAVE` (+OK), crash_1 at 3_000_000!
    // Boot 2: create `unsaved_u`, EIO-failed `ACL SAVE` (-ERR), crash_2 at 5_000_000!
    // Boot 3: create `temp_u`, `ACL LOAD` (+OK, wipes `temp_u`), `ACL DELUSER dyn_u1`, `ACL SAVE` (+OK), final at 8_900_000!
    write_jsonl(
        &dir.join("client_history.jsonl"),
        &[
            ok_op(
                1,
                "c1",
                1,
                1_500_000,
                1_505_000,
                &[
                    "ACL", "SETUSER", "dyn_u1", "on", ">dynpass", "~s:*", "&ch:*", "+@read",
                    "-@write",
                ],
                status_ok(),
            ),
            ok_op(
                2,
                "c1",
                2,
                1_600_000,
                1_610_000,
                &["ACL", "SAVE"],
                status_ok(),
            ),
            ok_op(
                3,
                "c2",
                1,
                4_000_000,
                4_005_000,
                &["ACL", "SETUSER", "unsaved_u", "on", ">p2", "~*", "+@all"],
                status_ok(),
            ),
            // EIO-failed `ACL SAVE` must preserve previously durable `users.acl`!
            ok_op(
                4,
                "c2",
                2,
                4_100_000,
                4_110_000,
                &["ACL", "SAVE"],
                resp_err("ERR", "There was an error trying to save the ACLs."),
            ),
            ok_op(
                5,
                "c3",
                1,
                6_000_000,
                6_005_000,
                &["ACL", "SETUSER", "temp_u", "on", ">p3", "~*", "+@all"],
                status_ok(),
            ),
            // `ACL LOAD` reloads durable `users.acl`, wiping unsaved `temp_u` from memory.
            ok_op(
                6,
                "c3",
                2,
                6_100_000,
                6_110_000,
                &["ACL", "LOAD"],
                status_ok(),
            ),
            ok_op(
                7,
                "c3",
                3,
                6_200_000,
                6_205_000,
                &["ACL", "DELUSER", "dyn_u1"],
                resp_int(1),
            ),
            ok_op(
                8,
                "c3",
                4,
                6_300_000,
                6_310_000,
                &["ACL", "SAVE"],
                status_ok(),
            ),
        ],
    );

    // Materialise the 3 snapshot directories.
    let s1 = dir.join("snapshots/n1/crash_1");
    let s2 = dir.join("snapshots/n1/crash_2");
    let sf = dir.join("snapshots/n1/final");
    fs::create_dir_all(&s1).unwrap();
    fs::create_dir_all(&s2).unwrap();
    fs::create_dir_all(&sf).unwrap();
    fs::write(s1.join("users.acl"), crash1_acl).unwrap();
    fs::write(s2.join("users.acl"), crash2_acl).unwrap();
    fs::write(sf.join("users.acl"), final_acl).unwrap();

    // Matching simdisk_history.jsonl so `PersistenceIntegrity` passes cleanly on positive tests.
    let c1_len = crash1_acl.len() as u64;
    let c2_len = crash2_acl.len() as u64;
    let cf_len = final_acl.len() as u64;
    let mut seq = 0u64;
    let mut next_seq = || {
        seq += 1;
        seq
    };
    let mut disk_evs = vec![
        SimDiskEventRecord {
            seq: next_seq(),
            node_id: "n1".to_owned(),
            t_us: 1_602_000,
            submit_us: 1_601_000,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Open,
            inode: Some(10),
            dir_inode: Some(1),
            path: Some("users.acl".to_owned()),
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
            seq: next_seq(),
            node_id: "n1".to_owned(),
            t_us: 1_604_000,
            submit_us: 1_603_000,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Write,
            inode: Some(10),
            dir_inode: None,
            path: Some("users.acl".to_owned()),
            old_path: None,
            write_off: Some(0),
            write_len: Some(c1_len),
            staged_size: Some(c1_len),
            durable_size: Some(0),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        },
        SimDiskEventRecord {
            seq: next_seq(),
            node_id: "n1".to_owned(),
            t_us: 1_606_000,
            submit_us: 1_605_000,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Fsync,
            inode: Some(10),
            dir_inode: None,
            path: Some("users.acl".to_owned()),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: Some(c1_len),
            durable_size: Some(c1_len),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        },
        SimDiskEventRecord {
            seq: next_seq(),
            node_id: "n1".to_owned(),
            t_us: 1_608_000,
            submit_us: 1_607_000,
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
            seq: next_seq(),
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
            crash_policy: Some(if sabotage_crash1 {
                CrashPolicy::SabotageDropDurableBytes { max_bytes: 32 }
            } else {
                CrashPolicy::Drop
            }),
            durable_files: Some(vec![DurableFileEntry {
                path: "users.acl".to_owned(),
                inode: 10,
                size: c1_len,
                sha256: sha256_hex(crash1_acl.as_bytes()),
            }]),
        },
        SimDiskEventRecord {
            seq: next_seq(),
            node_id: "n1".to_owned(),
            t_us: 5_000_000,
            submit_us: 5_000_000,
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
            crash_id: Some(2),
            crash_policy: Some(CrashPolicy::Drop),
            durable_files: Some(vec![DurableFileEntry {
                path: "users.acl".to_owned(),
                inode: 10,
                size: c2_len,
                sha256: sha256_hex(crash2_acl.as_bytes()),
            }]),
        },
        // Boot 3 atomic rename for `ACL SAVE` after `ACL DELUSER dyn_u1`.
        SimDiskEventRecord {
            seq: next_seq(),
            node_id: "n1".to_owned(),
            t_us: 6_302_000,
            submit_us: 6_301_000,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Open,
            inode: Some(12),
            dir_inode: Some(1),
            path: Some("users.acl.tmp-100-6302".to_owned()),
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
            seq: next_seq(),
            node_id: "n1".to_owned(),
            t_us: 6_304_000,
            submit_us: 6_303_000,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Write,
            inode: Some(12),
            dir_inode: None,
            path: Some("users.acl.tmp-100-6302".to_owned()),
            old_path: None,
            write_off: Some(0),
            write_len: Some(cf_len),
            staged_size: Some(cf_len),
            durable_size: Some(0),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        },
        SimDiskEventRecord {
            seq: next_seq(),
            node_id: "n1".to_owned(),
            t_us: 6_306_000,
            submit_us: 6_305_000,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Fsync,
            inode: Some(12),
            dir_inode: None,
            path: Some("users.acl.tmp-100-6302".to_owned()),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: Some(cf_len),
            durable_size: Some(cf_len),
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        },
        SimDiskEventRecord {
            seq: next_seq(),
            node_id: "n1".to_owned(),
            t_us: 6_307_000,
            submit_us: 6_306_500,
            phase: SimDiskPhase::Complete,
            op: SimDiskOp::Rename,
            inode: Some(12),
            dir_inode: Some(1),
            path: Some("users.acl".to_owned()),
            old_path: Some("users.acl.tmp-100-6302".to_owned()),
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
            seq: next_seq(),
            node_id: "n1".to_owned(),
            t_us: 6_309_000,
            submit_us: 6_308_000,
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
            seq: next_seq(),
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
            durable_files: Some(vec![DurableFileEntry {
                path: "users.acl".to_owned(),
                inode: 12,
                size: cf_len,
                sha256: sha256_hex(final_acl.as_bytes()),
            }]),
        },
    ];
    if c2_len != c1_len {
        disk_evs[5].crash_policy = Some(CrashPolicy::SabotageDropDurableBytes { max_bytes: 32 });
    }
    write_jsonl(&dir.join("simdisk_history.jsonl"), &disk_evs);
}

fn base_bootstrap_acl_lines() -> String {
    format!(
        "user default on nopass ~* &* +@all\n\
         user rw_user on {} ~* &* +@all\n\
         user ro_user on {} ~* &* -@all +@read -@write +ping +select +hello\n\
         user key_user on {} ~s:* resetchannels &ch:* -@all +@read +@write -@dangerous -@admin +ping +select +hello\n",
        pw_hash("rwpass"),
        pw_hash("ropass"),
        pw_hash("keypass"),
    )
}

#[test]
fn acl_config_durability_positive_save_eio_deluser_load_and_reboot() {
    let Some((bin_dir, shim_dir)) = live_valkey_and_shim_dirs() else {
        return;
    };
    let dir = TempDir::new().unwrap();
    let base = base_bootstrap_acl_lines();
    let with_dyn = format!(
        "{base}user dyn_u1 on {} ~s:* resetchannels &ch:* -@all +@read -@write\n",
        pw_hash("dynpass")
    );

    build_acl_run_with_snapshots(dir.path(), &with_dyn, &with_dyn, &base, false);
    let report = check_run_dir(
        dir.path(),
        &live_oracle_cfg(bin_dir, shim_dir),
        &PluginRegistry::new(),
    )
    .unwrap();
    assert!(
        report.violations.is_empty(),
        "valid ACL SAVE + EIO-failed ACL SAVE + ACL LOAD + ACL DELUSER + reboots must pass: {:?}",
        report.violations
    );
}

#[test]
fn acl_config_durability_negative_controls_catch_lost_user_rule_mismatch_resurrected_user_and_torn_aclfile(
) {
    let Some((bin_dir, shim_dir)) = live_valkey_and_shim_dirs() else {
        return;
    };
    let base = base_bootstrap_acl_lines();
    let with_dyn = format!(
        "{base}user dyn_u1 on {} ~s:* resetchannels &ch:* -@all +@read -@write\n",
        pw_hash("dynpass")
    );

    let assert_acl_fails =
        |crash1: &str, crash2: &str, final_acl: &str, expected_kind: &str, label: &str| {
            let dir = TempDir::new().unwrap();
            build_acl_run_with_snapshots(dir.path(), crash1, crash2, final_acl, true);
            let report = check_run_dir(
                dir.path(),
                &live_oracle_cfg(bin_dir.clone(), shim_dir.clone()),
                &PluginRegistry::new(),
            )
            .unwrap();
            let v = report
                .violations
                .iter()
                .find(|v| {
                    v.invariant == "AclConfigDurability"
                        && v.evidence.get("kind").and_then(|k| k.as_str()) == Some(expected_kind)
                })
                .unwrap_or_else(|| {
                    panic!(
                        "{label}: expected AclConfigDurability `{expected_kind}`, got {:?}",
                        report.violations
                    )
                });
            assert_eq!(v.category, InvariantCategory::Safety);
        };

    // (a) Lost saved user (`dyn_u1` missing from `crash_1` despite acked `ACL SAVE`).
    assert_acl_fails(
        &base,
        &with_dyn,
        &base,
        "lost_saved_acl_user",
        "lost saved user",
    );

    // (b) Stale/mismatched rules (`dyn_u1` rolled back to wrong password / `off` flag).
    let stale_dyn = format!(
        "{base}user dyn_u1 off {} ~s:* resetchannels &ch:* -@all +@read -@write\n",
        pw_hash("oldpass")
    );
    assert_acl_fails(
        &stale_dyn,
        &with_dyn,
        &base,
        "acl_user_rules_mismatch",
        "stale user rules/password",
    );

    // (c) Resurrected deleted user (`dyn_u1` still in `final` after `ACL DELUSER` + `ACL SAVE`).
    assert_acl_fails(
        &with_dyn,
        &with_dyn,
        &with_dyn,
        "resurrected_deleted_acl_user",
        "resurrected deleted user",
    );

    // (d) Torn `users.acl` on `crash_1` (truncated mid-line).
    let torn = &with_dyn[..with_dyn.len() - 16];
    assert_acl_fails(
        torn,
        &with_dyn,
        &base,
        "corrupt_or_missing_aclfile",
        "torn users.acl",
    );
}

#[test]
fn acl_config_durability_rule_c_noperm_zero_mutation_and_monitor_corroboration() {
    // (a) Positive: single-command `-NOPERM`/`-NOAUTH`/`-WRONGPASS`, partial-`-NOPERM` `MULTI/EXEC`
    //     only mutating the allowed key, and `MONITOR` frames for redacted `ACL`/`AUTH` +
    //     `-NOPERM`-rejected `EVAL` all pass cleanly.
    {
        let dir = TempDir::new().unwrap();
        build_acl_skeleton(dir.path(), vec![], false);
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000),
                // Only `s:allowed` is mutated by the partial-NOPERM MULTI (`h:denied` untouched!).
                mutate_rec(
                    "n1",
                    1,
                    2,
                    2_000_000,
                    Some("c-key"),
                    Some(2),
                    &["SET", "s:allowed", "ok"],
                ),
            ],
        );
        let partial_multi = ClientHistoryRecord {
            op_id: 4,
            attempt: 1,
            worker_id: 2,
            pipe_id: None,
            target_node: "n1".to_owned(),
            conn_id: "c-key".to_owned(),
            wire_seq: Some(2),
            slot: None,
            db: 0,
            cmd: bs("MULTI"),
            args: vec![],
            sub_ops: Some(vec![
                SubOpRecord {
                    wire_seq: 2,
                    cmd: bs("SET"),
                    args: vec![bs("s:allowed"), bs("ok")],
                    slot: None,
                    queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
                },
                SubOpRecord {
                    wire_seq: 3,
                    cmd: bs("SET"),
                    args: vec![bs("h:denied"), bs("nope")],
                    slot: None,
                    queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
                },
            ]),
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(RespValue::Array {
                elements: vec![
                    status_ok(),
                    resp_err("NOPERM", "ACLs rules changed between queueing and EXEC"),
                ],
            }),
            invoke_us: 1_990_000,
            complete_us: Some(2_010_000),
            disconnect_us: None,
        };
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[
                failed_op(
                    1,
                    "c-ro",
                    1,
                    1_200_000,
                    1_205_000,
                    &["SET", "s:0", "blocked"],
                    "NOPERM",
                    "this user has no permissions to run the 'set' command",
                ),
                failed_op(
                    2,
                    "c-unauth",
                    1,
                    1_300_000,
                    1_305_000,
                    &["GET", "s:0"],
                    "NOAUTH",
                    "Authentication required.",
                ),
                failed_op(
                    3,
                    "c-bad",
                    1,
                    1_400_000,
                    1_405_000,
                    &["AUTH", "ro_user", "badpw"],
                    "WRONGPASS",
                    "invalid username-password pair",
                ),
                partial_multi,
                failed_op(
                    5,
                    "c-ro",
                    2,
                    2_200_000,
                    2_205_000,
                    &["EVAL", "return redis.call('SET', KEYS[1], 'x')", "1", "s:0"],
                    "NOPERM",
                    "this user has no permissions to run the 'eval' command",
                ),
            ],
        );
        // Redacted MONITOR frames for `AUTH`/`ACL` and `EXEC` + allowed `SET s:allowed`.
        write_jsonl(
            &dir.path().join("side_effects.jsonl"),
            &[
                SideEffectRecord {
                    seq: 1,
                    recv_us: 1_100_000,
                    observer_id: "obs_mon".to_owned(),
                    node_id: "n1".to_owned(),
                    conn_id: "mon1".to_owned(),
                    kind: SideEffectKind::Monitor {
                        server_ts_raw: "946684801.100000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:40001".to_owned(),
                        argv: vec![bs("AUTH"), bs("(redacted)"), bs("(redacted)")],
                    },
                },
                SideEffectRecord {
                    seq: 2,
                    recv_us: 1_150_000,
                    observer_id: "obs_mon".to_owned(),
                    node_id: "n1".to_owned(),
                    conn_id: "mon1".to_owned(),
                    kind: SideEffectKind::Monitor {
                        server_ts_raw: "946684801.150000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:40001".to_owned(),
                        argv: vec![bs("ACL"), bs("SETUSER"), bs("(redacted)"), bs("(redacted)")],
                    },
                },
                SideEffectRecord {
                    seq: 3,
                    recv_us: 2_001_000,
                    observer_id: "obs_mon".to_owned(),
                    node_id: "n1".to_owned(),
                    conn_id: "mon1".to_owned(),
                    kind: SideEffectKind::Monitor {
                        server_ts_raw: "946684802.001000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:40002".to_owned(),
                        argv: vec![bs("EXEC")],
                    },
                },
                SideEffectRecord {
                    seq: 4,
                    recv_us: 2_002_000,
                    observer_id: "obs_mon".to_owned(),
                    node_id: "n1".to_owned(),
                    conn_id: "mon1".to_owned(),
                    kind: SideEffectKind::Monitor {
                        server_ts_raw: "946684802.002000".to_owned(),
                        db: 0,
                        client_addr: "11.0.0.10:40002".to_owned(),
                        argv: vec![bs("SET"), bs("s:allowed"), bs("ok")],
                    },
                },
            ],
        );
        let report =
            check_run_dir(dir.path(), &stock_cfg_no_snaps(), &PluginRegistry::new()).unwrap();
        assert!(
            report.violations.is_empty(),
            "clean ACL rejections & MONITOR frames must pass: {:?}",
            report.violations
        );
    }

    // (b) Negative control 1: `Failed -NOPERM` single command leaking a mutation EU fails Rule C!
    {
        let dir = TempDir::new().unwrap();
        build_acl_skeleton(dir.path(), vec![], false);
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000),
                mutate_rec(
                    "n1",
                    1,
                    2,
                    1_202_000,
                    Some("c-ro"),
                    Some(1),
                    &["SET", "s:0", "leaked"],
                ),
            ],
        );
        write_jsonl(
            &dir.path().join("client_history.jsonl"),
            &[failed_op(
                1,
                "c-ro",
                1,
                1_200_000,
                1_205_000,
                &["SET", "s:0", "leaked"],
                "NOPERM",
                "this user has no permissions to run the 'set' command",
            )],
        );
        let report =
            check_run_dir(dir.path(), &stock_cfg_no_snaps(), &PluginRegistry::new()).unwrap();
        assert!(
            report.violations.iter().any(|v| {
                v.invariant == "AclConfigDurability"
                    && v.evidence.get("kind").and_then(|k| k.as_str())
                        == Some("acl_rejected_op_mutated_state")
            }),
            "leaked mutation on -NOPERM single op must fail AclConfigDurability: {:?}",
            report.violations
        );
    }

    // (c) Negative control 2: `MULTI` whose `-NOPERM` sub-op leaked a mutation to `h:denied` fails Rule C!
    {
        let dir = TempDir::new().unwrap();
        build_acl_skeleton(dir.path(), vec![], false);
        write_jsonl(
            &dir.path().join("traces/n1/node_trace.jsonl"),
            &[
                boot_rec("n1", 1, 1, 100_000),
                NodeTraceRecord {
                    node_id: "n1".to_owned(),
                    boot_id: 1,
                    seq: 2,
                    t_us: 2_000_000,
                    wall_ms: wall_ms(2_000_000),
                    payload: NodeTracePayload::Mutate(MutateRecord {
                        conn_id: Some("c-key".to_owned()),
                        wire_seq: Some(2),
                        tx_index: 0,
                        cause: MutateCause::Client,
                        db: 0,
                        slot: -1,
                        argv: vec![bs("SET"), bs("s:allowed"), bs("ok")],
                        aof: None,
                        repl: None,
                        migration_job: None,
                    }),
                },
                NodeTraceRecord {
                    node_id: "n1".to_owned(),
                    boot_id: 1,
                    seq: 3,
                    t_us: 2_000_010,
                    wall_ms: wall_ms(2_000_010),
                    payload: NodeTracePayload::Mutate(MutateRecord {
                        conn_id: Some("c-key".to_owned()),
                        wire_seq: Some(2),
                        tx_index: 1,
                        cause: MutateCause::Client,
                        db: 0,
                        slot: -1,
                        argv: vec![bs("SET"), bs("h:denied"), bs("leaked")],
                        aof: None,
                        repl: None,
                        migration_job: None,
                    }),
                },
            ],
        );
        let leaked_multi = ClientHistoryRecord {
            op_id: 1,
            attempt: 1,
            worker_id: 2,
            pipe_id: None,
            target_node: "n1".to_owned(),
            conn_id: "c-key".to_owned(),
            wire_seq: Some(2),
            slot: None,
            db: 0,
            cmd: bs("MULTI"),
            args: vec![],
            sub_ops: Some(vec![
                SubOpRecord {
                    wire_seq: 2,
                    cmd: bs("SET"),
                    args: vec![bs("s:allowed"), bs("ok")],
                    slot: None,
                    queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
                },
                SubOpRecord {
                    wire_seq: 3,
                    cmd: bs("SET"),
                    args: vec![bs("h:denied"), bs("leaked")],
                    slot: None,
                    queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
                },
            ]),
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(RespValue::Array {
                elements: vec![
                    status_ok(),
                    resp_err("NOPERM", "ACLs rules changed between queueing and EXEC"),
                ],
            }),
            invoke_us: 1_990_000,
            complete_us: Some(2_010_000),
            disconnect_us: None,
        };
        write_jsonl(&dir.path().join("client_history.jsonl"), &[leaked_multi]);
        let report =
            check_run_dir(dir.path(), &stock_cfg_no_snaps(), &PluginRegistry::new()).unwrap();
        assert!(
            report.violations.iter().any(|v| {
                v.invariant == "AclConfigDurability"
                    && v.evidence.get("kind").and_then(|k| k.as_str())
                        == Some("acl_rejected_multi_subop_mutated_key")
            }),
            "leaked mutation on -NOPERM MULTI sub-op must fail AclConfigDurability: {:?}",
            report.violations
        );
    }
}
