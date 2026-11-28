// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

use dst_schema::{
    AbruptDisconnectSpec, ArgExpr, AtomTrigger, AtomWindow, BootstrapSpec, ByteStr, ChainPoint,
    ClientHistoryRecord, ClientNodeEndpoint, ClientOutcome, ClientTrackingMode, CommandTemplate,
    CrashPolicy, DirectorEventKind, DirectorTraceRecord, DisconnectMechanism, DiskEventPhase,
    DiskOpKind, EndpointSelector, ErrorDirtyBehavior, ExplicitOpStep, ExplicitWorkerScript,
    FaultAction, FaultAtom, FaultNodeRef, FaultSchedule, InitCmdSpec, InitialRole, InjectedErrno,
    KeyDataType, KeySlotSpec, KeyspaceSpec, LinkDirection, NodeRoleHint, NodeSampleRecord,
    ObserverPoolSpec, PartitionDropMode, PartitionEndpoint, PartitionLinkRule, PipelineSpec,
    PortFilter, PreExecErrorRules, PreloadHashTagMode, PreloadSpec, PubSubSubKind, QuiesceEnvelope,
    RangeU64, RedirectMode, RedirectPolicy, ReleaseOrder, RespProtocolVersion, RespValue,
    ServerNodeSpec, SideEffectKind, SideEffectRecord, SimDiskEndpointSpec, SimDiskEventRecord,
    SimDiskOp, SimDiskPhase, TemplateMode, TemplateWeight, TopologyMode, TopologySpec,
    TrackingInvalidationMode, ValueGenSpec, WorkerPoolSpec, WorkerTargetPolicy, WorkloadSpec,
    WorkloadTiming, SCHEMA_VERSION_V1,
};
use serde::de::DeserializeOwned;
use sim_client::crc16::key_hash_slot;
use sim_client::resp::{encode_resp_value, RespDecoder};
use simdisk::server::{SimDiskServer, SimDiskServerConfig};
use simdisk::wire::{
    ClientRole, SimdiskReqHdr, SimdiskRespHdr, WireOpcode, SIMDISK_O_CREAT, SIMDISK_O_RDWR,
    SIMDISK_RESP_HDR_LEN,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[derive(Debug, Clone)]
struct RecordedCmd {
    conn_idx: usize,
    conn_name: Option<String>,
    wire_seq: u64,
    argv: Vec<ByteStr>,
}

struct MockConnCtx {
    conn_idx: usize,
    conn_name: Option<String>,
    wire_seq: u64,
    asking_armed: bool,
}

enum MockAction {
    Reply(RespValue),
    Replies(Vec<RespValue>),
    ReplyAndClose(RespValue),
    Hang,
}

type MockHandler = dyn Fn(&mut MockConnCtx, &[ByteStr]) -> MockAction + Send + Sync + 'static;

struct MockRespServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    recorded: Arc<Mutex<Vec<RecordedCmd>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockRespServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&mut MockConnCtx, &[ByteStr]) -> MockAction + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock RESP server");
        listener.set_nonblocking(true).expect("set_nonblocking");
        let addr = listener.local_addr().expect("local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let handler: Arc<MockHandler> = Arc::new(handler);
        let next_conn = Arc::new(AtomicUsize::new(0));

        let stop_bg = Arc::clone(&stop);
        let rec_bg = Arc::clone(&recorded);
        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let cid = next_conn.fetch_add(1, Ordering::Relaxed);
                        let stop_c = Arc::clone(&stop_bg);
                        let rec_c = Arc::clone(&rec_bg);
                        let h_c = Arc::clone(&handler);
                        workers.push(thread::spawn(move || {
                            run_mock_conn(stream, cid, stop_c, rec_c, h_c);
                        }));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        Self {
            addr,
            stop,
            recorded,
            handle: Some(handle),
        }
    }

    fn commands(&self) -> Vec<RecordedCmd> {
        self.recorded.lock().unwrap().clone()
    }
}

impl Drop for MockRespServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn run_mock_conn(
    mut stream: TcpStream,
    conn_idx: usize,
    stop: Arc<AtomicBool>,
    recorded: Arc<Mutex<Vec<RecordedCmd>>>,
    handler: Arc<MockHandler>,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(10)));
    let mut ctx = MockConnCtx {
        conn_idx,
        conn_name: None,
        wire_seq: 0,
        asking_armed: false,
    };
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];

    while !stop.load(Ordering::Relaxed) {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {}
            Err(_) => break,
        }

        loop {
            match RespDecoder::try_decode(&buf) {
                Ok(Some((frame, consumed))) => {
                    buf.drain(..consumed);
                    let argv: Vec<ByteStr> = match frame {
                        RespValue::Array { elements } => elements
                            .into_iter()
                            .filter_map(|e| match e {
                                RespValue::Bulk { val } | RespValue::Status { val } => Some(val),
                                _ => None,
                            })
                            .collect(),
                        _ => continue,
                    };
                    if argv.len() >= 3
                        && argv[0].as_bytes().eq_ignore_ascii_case(b"CLIENT")
                        && argv[1].as_bytes().eq_ignore_ascii_case(b"SETNAME")
                    {
                        ctx.conn_name = Some(argv[2].to_lossy_string());
                    }
                    let seq = ctx.wire_seq;
                    recorded.lock().unwrap().push(RecordedCmd {
                        conn_idx,
                        conn_name: ctx.conn_name.clone(),
                        wire_seq: seq,
                        argv: argv.clone(),
                    });
                    let action = handler(&mut ctx, &argv);
                    ctx.wire_seq += 1;

                    let mut wire = Vec::new();
                    match action {
                        MockAction::Reply(val) => {
                            encode_resp_value(&val, &mut wire);
                            if stream.write_all(&wire).is_err() {
                                return;
                            }
                        }
                        MockAction::Replies(vals) => {
                            for v in vals {
                                encode_resp_value(&v, &mut wire);
                            }
                            if stream.write_all(&wire).is_err() {
                                return;
                            }
                        }
                        MockAction::ReplyAndClose(val) => {
                            encode_resp_value(&val, &mut wire);
                            let _ = stream.write_all(&wire);
                            let _ = stream.flush();
                            return;
                        }
                        MockAction::Hang => {
                            while !stop.load(Ordering::Relaxed) {
                                thread::sleep(Duration::from_millis(5));
                            }
                            return;
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
}

fn resp_ok() -> RespValue {
    RespValue::Status {
        val: ByteStr::from("OK"),
    }
}

fn resp_err(code: &str, msg: &str) -> RespValue {
    RespValue::Error {
        code: code.to_owned(),
        val: ByteStr::from(format!("{code} {msg}")),
    }
}

fn resp_bulk(s: impl Into<ByteStr>) -> RespValue {
    RespValue::Bulk { val: s.into() }
}

fn resp_status(s: &str) -> RespValue {
    RespValue::Status {
        val: ByteStr::from(s),
    }
}

fn default_handshake_reply(argv: &[ByteStr]) -> Option<MockAction> {
    let cmd = argv.first()?.as_str()?.to_ascii_uppercase();
    match cmd.as_str() {
        "CLIENT" => Some(MockAction::Reply(resp_ok())),
        "PING" => Some(MockAction::Reply(resp_status("PONG"))),
        "HELLO" => Some(MockAction::Reply(RespValue::Map {
            entries: vec![[resp_bulk("proto"), RespValue::Int { val: 3 }]],
        })),
        "READONLY" | "SELECT" => Some(MockAction::Reply(resp_ok())),
        _ => None,
    }
}

fn base_workload(nodes: Vec<ClientNodeEndpoint>, stop_time_ms: u64) -> WorkloadSpec {
    WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 42,
        suite: "loopback".into(),
        timing: WorkloadTiming {
            start_ms: 0,
            fault_start_ms: 0,
            fault_stop_ms: stop_time_ms,
            stop_time_ms,
            drain_lead_ms: 50,
            op_timeout_ms: 150,
            no_quiesce: true,
        },
        nodes,
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 0,
            wait_repl_connected: false,
            wait_cluster_ok: false,
            init_commands: vec![],
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "n1".into(),
            db: 0,
            key_prefix: "pre:".into(),
            key_count: 0,
            hash_tag_mode: PreloadHashTagMode::None,
            value_bytes: 16,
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
        explicit_worker_ops: None,
    }
}

fn run_sim_client_bin(
    dir: &Path,
    wl: &WorkloadSpec,
    sched: Option<&FaultSchedule>,
    simdisk_ctrl: Option<&str>,
) {
    let wl_path = dir.join("workload.json");
    fs::write(&wl_path, serde_json::to_string_pretty(wl).unwrap()).unwrap();
    let out_dir = dir.join("out");
    let ctl_dir = dir.join("ctl");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sim_client"));
    cmd.arg("--workload")
        .arg(&wl_path)
        .arg("--out-dir")
        .arg(&out_dir)
        .arg("--ctl-dir")
        .arg(&ctl_dir)
        .arg("--origin-ns")
        .arg("now");

    if let Some(s) = sched {
        let sp = dir.join("fault_schedule.json");
        fs::write(&sp, serde_json::to_string_pretty(s).unwrap()).unwrap();
        cmd.arg("--schedule").arg(&sp);
    }
    if let Some(ctrl) = simdisk_ctrl {
        cmd.arg("--simdisk-ctrl").arg(ctrl);
    }

    let output = cmd.output().expect("spawn sim_client binary");
    assert!(
        output.status.success(),
        "sim_client failed (status={:?}):\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn read_jsonl<T: DeserializeOwned>(path: &Path) -> Vec<T> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
        .map(|(i, line)| {
            serde_json::from_str::<T>(line).unwrap_or_else(|e| {
                panic!(
                    "strict dst-schema decode failed at {}:{}: {e}\nline={line}",
                    path.display(),
                    i + 1
                )
            })
        })
        .collect()
}

fn assert_op_ids_contiguous(records: &[ClientHistoryRecord]) {
    let ids: BTreeSet<u64> = records.iter().map(|r| r.op_id).collect();
    for (idx, &id) in ids.iter().enumerate() {
        assert_eq!(id, (idx + 1) as u64, "gap in op_id sequence: {ids:?}");
    }
    for r in records {
        assert_eq!(
            r.reply.is_none() && r.outcome == ClientOutcome::Unknown,
            r.complete_us.is_none(),
            "complete_us invariant broken for op_id={} rec={r:?}",
            r.op_id
        );
    }
}

fn all_14_resp3_variants() -> RespValue {
    RespValue::Array {
        elements: vec![
            RespValue::Nil,
            resp_status("OK"),
            resp_err("ERR", "embedded"),
            RespValue::Int { val: -42 },
            resp_bulk(vec![0x00, 0xff, b'A']),
            RespValue::Verb {
                format: "txt".into(),
                val: ByteStr::from("verbatim\r\ntext"),
            },
            RespValue::Double { raw: "-inf".into() },
            RespValue::Bool { val: true },
            RespValue::Bool { val: false },
            RespValue::Bignum {
                raw: "123456789012345678901234567890".into(),
            },
            RespValue::Array {
                elements: vec![RespValue::Int { val: 7 }],
            },
            RespValue::Set {
                elements: vec![resp_bulk("member")],
            },
            RespValue::Map {
                entries: vec![[resp_bulk("k"), RespValue::Int { val: 9 }]],
            },
            RespValue::Attr {
                entries: vec![[resp_bulk("ttl"), RespValue::Double { raw: "1.5".into() }]],
            },
            RespValue::Push {
                elements: vec![resp_bulk("custom_push"), RespValue::Int { val: 1 }],
            },
        ],
    }
}

#[test]
fn handshake_loading_wire_seq_multi_exec_finding12_and_explicit_ops() {
    let exec_count = Arc::new(AtomicUsize::new(0));
    let exec_count_c = Arc::clone(&exec_count);
    let expected_resp3 = all_14_resp3_variants();
    let resp3_c = expected_resp3.clone();

    let srv = MockRespServer::start(move |ctx, argv| {
        let cmd = argv[0].to_lossy_string().to_ascii_uppercase();
        // Connection 0 simulates -LOADING during PING readiness gate.
        if ctx.conn_idx == 0 {
            if cmd == "CLIENT" {
                return MockAction::Reply(resp_ok());
            }
            if cmd == "PING" {
                return MockAction::Reply(resp_err("LOADING", "Valkey is loading the dataset"));
            }
            panic!("client sent `{cmd}` on conn 0 before PING readiness gate succeeded");
        }

        if let Some(act) = default_handshake_reply(argv) {
            return act;
        }
        match cmd.as_str() {
            "SET" if argv.get(1).is_some_and(|k| k == "k:oom") => MockAction::Reply(resp_err(
                "OOM",
                "command not allowed when used memory > maxmemory",
            )),
            "SET" => MockAction::Reply(resp_ok()),
            "WATCH" | "MULTI" => MockAction::Reply(resp_ok()),
            "LPUSH" => MockAction::Reply(resp_status("QUEUED")),
            "INCR" if argv.get(1).is_some_and(|k| k == "k:tx") => {
                MockAction::Reply(resp_status("QUEUED"))
            }
            "EXEC" => {
                let n = exec_count_c.fetch_add(1, Ordering::Relaxed);
                if n == 0 {
                    MockAction::Reply(RespValue::Array {
                        elements: vec![
                            RespValue::Int { val: 1 },
                            resp_err("ERR", "value is not an integer or out of range"),
                        ],
                    })
                } else {
                    MockAction::Reply(RespValue::Nil)
                }
            }
            "GET" => MockAction::Reply(resp_err("WRONGTYPE", "Operation against wrong kind")),
            "INCR" => MockAction::Reply(resp_err("ERR", "value is not an integer or out of range")),
            "EVAL" => MockAction::Reply(resp_err("ERR", "user_script:1: runtime error")),
            "RESP3TEST" => MockAction::Reply(resp3_c.clone()),
            _ => MockAction::Reply(resp_ok()),
        }
    });

    let mut wl = base_workload(
        vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port: srv.addr.port(),
            role_hint: NodeRoleHint::Primary,
        }],
        350,
    );
    wl.explicit_worker_ops = Some(vec![ExplicitWorkerScript {
        worker_id: 0,
        target_node: "n1".into(),
        protocol: RespProtocolVersion::Resp3,
        tracking: ClientTrackingMode::Off,
        steps: vec![
            ExplicitOpStep::SelectDb { db: 1 },
            ExplicitOpStep::Single {
                argv: vec!["SET".into(), "k:0".into(), "v0".into()],
                mutates_hint: true,
            },
            ExplicitOpStep::MultiExec {
                watch_keys: vec!["k:0".into()],
                sub_commands: vec![
                    vec!["LPUSH".into(), "l:0".into(), "a".into()],
                    vec!["INCR".into(), "k:tx".into()],
                ],
            },
            ExplicitOpStep::MultiExec {
                watch_keys: vec!["k:0".into()],
                sub_commands: vec![vec!["LPUSH".into(), "l:0".into(), "b".into()]],
            },
            ExplicitOpStep::Single {
                argv: vec!["GET".into(), "l:0".into()],
                mutates_hint: false,
            },
            ExplicitOpStep::Single {
                argv: vec!["INCR".into(), "k:0".into()],
                mutates_hint: true,
            },
            ExplicitOpStep::Single {
                argv: vec!["SET".into(), "k:oom".into(), "v".into()],
                mutates_hint: true,
            },
            ExplicitOpStep::Single {
                argv: vec![
                    "EVAL".into(),
                    "return redis.call('INCR','k:0')".into(),
                    "1".into(),
                    "k:0".into(),
                ],
                mutates_hint: true,
            },
            ExplicitOpStep::Single {
                argv: vec!["RESP3TEST".into()],
                mutates_hint: false,
            },
        ],
    }]);

    let tmp = TempDir::new().unwrap();
    run_sim_client_bin(tmp.path(), &wl, None, Some("none"));

    let history: Vec<ClientHistoryRecord> =
        read_jsonl(&tmp.path().join("out/client_history.jsonl"));
    assert_eq!(history.len(), 8);
    assert_op_ids_contiguous(&history);

    // Server saw only CLIENT SETNAME + PING on conn 0 (-LOADING backoff verified).
    let srv_cmds = srv.commands();
    let conn0_cmds: Vec<&RecordedCmd> = srv_cmds.iter().filter(|c| c.conn_idx == 0).collect();
    assert_eq!(conn0_cmds.len(), 2);

    // Exact wire_seq parity between server and client_history on conn 1.
    // Conn 1 wire_seq: 0=SETNAME, 1=PING, 2=HELLO 3, 3=SELECT 1, 4=SET k:0 v0.
    assert_eq!(history[0].cmd, "SET");
    assert_eq!(history[0].db, 1);
    assert_eq!(history[0].wire_seq, Some(4));
    let srv_set = srv_cmds
        .iter()
        .find(|c| c.conn_idx == 1 && c.argv[0] == "SET" && c.argv[1] == "k:0")
        .unwrap();
    assert_eq!(srv_set.wire_seq, 4);
    assert_eq!(
        srv_set.conn_name.as_deref(),
        Some(format!("dst:{}", history[0].conn_id).as_str())
    );

    // Op 2: WATCH (5), MULTI (6), LPUSH (7), INCR (8), EXEC (9) with partial error inside array.
    let tx_ok = &history[1];
    assert_eq!(tx_ok.cmd, "MULTI");
    assert_eq!(tx_ok.wire_seq, Some(9));
    assert_eq!(tx_ok.outcome, ClientOutcome::Ok);
    assert_eq!(tx_ok.error, None);
    let subs = tx_ok.sub_ops.as_ref().unwrap();
    assert_eq!(subs.len(), 2);
    assert_eq!(subs[0].wire_seq, 7);
    assert_eq!(subs[0].queue_reply, Some(resp_status("QUEUED")));
    assert_eq!(subs[1].wire_seq, 8);
    assert_eq!(subs[1].queue_reply, Some(resp_status("QUEUED")));

    // Op 3: WATCH-aborted MULTI/EXEC -> Nil => Failed / watch_aborted.
    let tx_abort = &history[2];
    assert_eq!(tx_abort.outcome, ClientOutcome::Failed);
    assert_eq!(tx_abort.error.as_deref(), Some("watch_aborted"));
    assert_eq!(tx_abort.reply, Some(RespValue::Nil));
    assert!(tx_abort.complete_us.is_some());

    // Finding #12: -WRONGTYPE & -ERR on single cmds => Ok (error: None); -OOM => Failed; EVAL => Unknown + complete_us: Some.
    assert_eq!(history[3].outcome, ClientOutcome::Ok);
    assert_eq!(history[3].error, None);
    assert_eq!(history[4].outcome, ClientOutcome::Ok);
    assert_eq!(history[4].error, None);
    assert_eq!(history[5].outcome, ClientOutcome::Failed);
    assert_eq!(history[5].error.as_deref(), Some("preexec:OOM"));
    assert_eq!(history[6].outcome, ClientOutcome::Unknown);
    assert_eq!(history[6].error.as_deref(), Some("script_runtime_err"));
    assert!(history[6].complete_us.is_some());

    // All 14 RESP3 variants round-tripped losslessly.
    assert_eq!(history[7].outcome, ClientOutcome::Ok);
    assert_eq!(history[7].reply, Some(expected_resp3));
}

#[test]
fn moved_and_ask_redirects() {
    let slot_moved = key_hash_slot(b"{mtag}:k1");
    let slot_ask = key_hash_slot(b"{atag}:k2");

    let n2 = MockRespServer::start(move |ctx, argv| {
        if let Some(act) = default_handshake_reply(argv) {
            return act;
        }
        let cmd = argv[0].to_lossy_string().to_ascii_uppercase();
        if cmd == "ASKING" {
            ctx.asking_armed = true;
            return MockAction::Reply(resp_ok());
        }
        if cmd == "SET" && argv[1] == "{atag}:k2" {
            if !ctx.asking_armed {
                return MockAction::Reply(resp_err("ERR", "missing ASKING before ASK retry"));
            }
            ctx.asking_armed = false;
            return MockAction::Reply(resp_ok());
        }
        if cmd == "GET" {
            return MockAction::Reply(resp_bulk("v1"));
        }
        MockAction::Reply(resp_ok())
    });
    let n2_port = n2.addr.port();

    let n1 = MockRespServer::start(move |_ctx, argv| {
        if let Some(act) = default_handshake_reply(argv) {
            return act;
        }
        let key = argv.get(1).map(|k| k.to_lossy_string()).unwrap_or_default();
        if key == "{mtag}:k1" {
            MockAction::Reply(resp_err(
                "MOVED",
                &format!("{slot_moved} 127.0.0.1:{n2_port}"),
            ))
        } else if key == "{atag}:k2" {
            MockAction::Reply(resp_err("ASK", &format!("{slot_ask} 127.0.0.1:{n2_port}")))
        } else {
            MockAction::Reply(resp_ok())
        }
    });

    let mut wl = base_workload(
        vec![
            ClientNodeEndpoint {
                node_id: "n1".into(),
                ip: "127.0.0.1".into(),
                port: n1.addr.port(),
                role_hint: NodeRoleHint::ClusterMember,
            },
            ClientNodeEndpoint {
                node_id: "n2".into(),
                ip: "127.0.0.1".into(),
                port: n2_port,
                role_hint: NodeRoleHint::ClusterMember,
            },
        ],
        300,
    );
    wl.redirect_policy = RedirectPolicy {
        mode: RedirectMode::FollowMovedAsk,
        max_hops: 4,
        update_slot_table_on_moved: true,
        send_readonly_on_replica: false,
    };
    wl.explicit_worker_ops = Some(vec![ExplicitWorkerScript {
        worker_id: 0,
        target_node: "n1".into(),
        protocol: RespProtocolVersion::Resp2,
        tracking: ClientTrackingMode::Off,
        steps: vec![
            ExplicitOpStep::Single {
                argv: vec!["SET".into(), "{mtag}:k1".into(), "v1".into()],
                mutates_hint: true,
            },
            ExplicitOpStep::Single {
                argv: vec!["GET".into(), "{mtag}:k1".into()],
                mutates_hint: false,
            },
            ExplicitOpStep::Single {
                argv: vec!["SET".into(), "{atag}:k2".into(), "v2".into()],
                mutates_hint: true,
            },
        ],
    }]);

    let tmp = TempDir::new().unwrap();
    run_sim_client_bin(tmp.path(), &wl, None, Some("none"));

    let history: Vec<ClientHistoryRecord> =
        read_jsonl(&tmp.path().join("out/client_history.jsonl"));
    assert_op_ids_contiguous(&history);
    assert_eq!(history.len(), 5);

    // op_id=1: MOVED from n1 -> attempt 2 Ok on n2.
    assert_eq!(
        (
            history[0].op_id,
            history[0].attempt,
            history[0].target_node.as_str()
        ),
        (1, 1, "n1")
    );
    assert_eq!(history[0].error.as_deref(), Some("preexec:MOVED"));
    assert_eq!(
        (
            history[1].op_id,
            history[1].attempt,
            history[1].target_node.as_str()
        ),
        (1, 2, "n2")
    );
    assert_eq!(history[1].outcome, ClientOutcome::Ok);

    // op_id=2: slot table updated on MOVED -> GET goes directly to n2 on attempt 1.
    assert_eq!(
        (
            history[2].op_id,
            history[2].attempt,
            history[2].target_node.as_str()
        ),
        (2, 1, "n2")
    );
    assert_eq!(history[2].outcome, ClientOutcome::Ok);
    assert_eq!(history[2].reply, Some(resp_bulk("v1")));

    // op_id=3: ASK from n1 -> ASKING + SET on n2, attempt 2 Ok.
    assert_eq!(
        (
            history[3].op_id,
            history[3].attempt,
            history[3].target_node.as_str()
        ),
        (3, 1, "n1")
    );
    assert_eq!(history[3].error.as_deref(), Some("preexec:ASK"));
    assert_eq!(
        (
            history[4].op_id,
            history[4].attempt,
            history[4].target_node.as_str()
        ),
        (3, 2, "n2")
    );
    assert_eq!(history[4].outcome, ClientOutcome::Ok);

    // Verify n2 actually received ASKING right before SET {atag}:k2.
    let n2_cmds = n2.commands();
    let ask_pos = n2_cmds
        .iter()
        .position(|c| c.argv[0].as_bytes().eq_ignore_ascii_case(b"ASKING"))
        .expect("n2 must receive ASKING");
    assert_eq!(n2_cmds[ask_pos + 1].argv[1], "{atag}:k2");
    assert_eq!(history[4].wire_seq, Some(n2_cmds[ask_pos + 1].wire_seq));
}

#[test]
fn obuf_partial_write_abrupt_close_and_connect_timeout_recovery() {
    let srv = MockRespServer::start(move |ctx, argv| {
        // Conn 0: Blackhole during handshake -> verifies connect_timeout recovery (Bug B1).
        if ctx.conn_idx == 0 {
            return MockAction::Hang;
        }
        if let Some(act) = default_handshake_reply(argv) {
            return act;
        }
        let key = argv.get(1).map(|k| k.to_lossy_string()).unwrap_or_default();
        match key.as_str() {
            // Mid-pipeline disconnect: reply +OK to p0 and immediately close TCP stream.
            "p0" => MockAction::ReplyAndClose(resp_ok()),
            // Operation timeout: hang silently on "slow".
            "slow" => MockAction::Hang,
            _ => MockAction::Reply(resp_ok()),
        }
    });

    let mut wl = base_workload(
        vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port: srv.addr.port(),
            role_hint: NodeRoleHint::Primary,
        }],
        700,
    );
    wl.timing.op_timeout_ms = 120;
    wl.timing.drain_lead_ms = 80;
    wl.explicit_worker_ops = Some(vec![ExplicitWorkerScript {
        worker_id: 0,
        target_node: "n1".into(),
        protocol: RespProtocolVersion::Resp2,
        tracking: ClientTrackingMode::Off,
        steps: vec![
            ExplicitOpStep::Pipeline {
                commands: vec![
                    vec!["SET".into(), "p0".into(), "v0".into()],
                    vec!["SET".into(), "p1".into(), "v1".into()],
                    vec!["SET".into(), "p2".into(), "v2".into()],
                ],
                mutates_hints: vec![true, true, true],
                abrupt_close: None,
            },
            ExplicitOpStep::Pipeline {
                commands: vec![
                    vec!["SET".into(), "a0".into(), "v0".into()],
                    vec!["SET".into(), "a1".into(), "v1".into()],
                ],
                mutates_hints: vec![true, true],
                abrupt_close: Some(DisconnectMechanism::CloseFin),
            },
            ExplicitOpStep::Single {
                argv: vec!["SET".into(), "slow".into(), "v".into()],
                mutates_hint: true,
            },
            ExplicitOpStep::Single {
                argv: vec!["SET".into(), "after_recovery".into(), "ok".into()],
                mutates_hint: true,
            },
        ],
    }]);

    let tmp = TempDir::new().unwrap();
    run_sim_client_bin(tmp.path(), &wl, None, Some("none"));

    let history: Vec<ClientHistoryRecord> =
        read_jsonl(&tmp.path().join("out/client_history.jsonl"));
    assert_op_ids_contiguous(&history);
    assert_eq!(history.len(), 7, "history={history:?}");

    // Mid-pipeline disconnect after blackhole connect_timeout recovery:
    assert_eq!(history[0].args[0], "p0");
    assert_eq!(history[0].outcome, ClientOutcome::Ok);
    assert_eq!(history[0].pipe_id, Some(1));
    assert_eq!(history[1].args[0], "p1");
    assert_eq!(history[1].pipe_id, Some(1));
    assert!(history[1].disconnect_us.is_some());
    assert_eq!(history[2].args[0], "p2");
    assert_eq!(history[2].pipe_id, Some(1));
    assert!(history[2].disconnect_us.is_some());

    // Abrupt FIN close on pipeline:
    for r in &history[3..5] {
        assert_eq!(r.pipe_id, Some(4));
        assert_eq!(r.outcome, ClientOutcome::Unknown);
        assert_eq!(r.error.as_deref(), Some("abrupt_disconnect_fin"));
        assert_eq!(r.complete_us, None);
        assert!(r.disconnect_us.is_some());
    }

    // Op timeout:
    assert_eq!(history[5].args[0], "slow");
    assert_eq!(history[5].outcome, ClientOutcome::Unknown);
    assert_eq!(history[5].error.as_deref(), Some("op_timeout"));
    assert_eq!(history[5].complete_us, None);
    assert!(history[5].disconnect_us.is_some());

    // Post-timeout recovery:
    assert_eq!(history[6].args[0], "after_recovery");
    assert_eq!(history[6].outcome, ClientOutcome::Ok);
}

#[test]
fn all_five_observers_and_preload() {
    let info_calls = Arc::new(AtomicUsize::new(0));
    let info_calls_c = Arc::clone(&info_calls);
    let track_pushed = Arc::new(AtomicBool::new(false));
    let track_pushed_c = Arc::clone(&track_pushed);

    let srv = MockRespServer::start(move |_ctx, argv| {
        if let Some(act) = default_handshake_reply(argv) {
            return act;
        }
        let cmd = argv[0].to_lossy_string().to_ascii_uppercase();
        match cmd.as_str() {
            "CONFIG" | "BGREWRITEAOF" => MockAction::Reply(resp_ok()),
            "SET" if argv.get(1).is_some_and(|k| k == "pre:2") => {
                MockAction::Reply(resp_err("OOM", "maxmemory reached"))
            }
            "SET" => MockAction::Reply(resp_ok()),
            "MONITOR" => MockAction::Replies(vec![
                resp_ok(),
                resp_status(
                    r#"946684805.013000 [0 11.0.0.10:40112] "MGET" "k1" "k2" "k3" "k4" "k5" "k6""#,
                ),
                resp_status(r#"946684805.014000 [0 11.0.0.10:40112] "SET" "bin" "\x00\xff""#),
            ]),
            "PSUBSCRIBE" => MockAction::Replies(vec![
                RespValue::Push {
                    elements: vec![
                        resp_bulk("psubscribe"),
                        resp_bulk("__keyspace@*__:*"),
                        RespValue::Int { val: 1 },
                    ],
                },
                RespValue::Push {
                    elements: vec![
                        resp_bulk("pmessage"),
                        resp_bulk("__keyspace@*__:*"),
                        resp_bulk("__keyspace@0__:k:0"),
                        resp_bulk("set"),
                    ],
                },
                RespValue::Push {
                    elements: vec![
                        resp_bulk("pmessage"),
                        resp_bulk("ch:*"),
                        resp_bulk("ch:1"),
                        resp_bulk(vec![0xff, 0x00]),
                    ],
                },
            ]),
            "MGET" => {
                let n = argv.len().saturating_sub(1);
                let mut replies = vec![RespValue::Array {
                    elements: vec![RespValue::Nil; n],
                }];
                if !track_pushed_c.swap(true, Ordering::Relaxed) {
                    replies.push(RespValue::Push {
                        elements: vec![
                            resp_bulk("invalidate"),
                            RespValue::Array {
                                elements: vec![resp_bulk("k:0"), resp_bulk("k:1")],
                            },
                        ],
                    });
                    replies.push(RespValue::Push {
                        elements: vec![resp_bulk("invalidate"), RespValue::Nil],
                    });
                }
                MockAction::Replies(replies)
            }
            "SCAN" => MockAction::Reply(RespValue::Array {
                elements: vec![
                    resp_bulk("0"),
                    RespValue::Array {
                        elements: vec![resp_bulk("k:str"), resp_bulk("k:hash")],
                    },
                ],
            }),
            "TYPE" => {
                let t = if argv.get(1).is_some_and(|k| k == "k:hash") {
                    "hash"
                } else {
                    "string"
                };
                MockAction::Reply(resp_status(t))
            }
            "PTTL" => MockAction::Reply(RespValue::Int { val: 5000 }),
            "GET" => MockAction::Reply(resp_bulk("val_str")),
            "HGETALL" => MockAction::Reply(RespValue::Array {
                elements: vec![resp_bulk("f0"), resp_bulk("v0")],
            }),
            "INFO" => {
                let n = info_calls_c.fetch_add(1, Ordering::Relaxed);
                let run_id = if n < 2 { "run_aaa" } else { "run_bbb" };
                MockAction::Reply(resp_bulk(format!(
                    "# Server\r\nrun_id:{run_id}\r\nrole:master\r\n"
                )))
            }
            _ => MockAction::Reply(resp_ok()),
        }
    });

    let mut wl = base_workload(
        vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port: srv.addr.port(),
            role_hint: NodeRoleHint::Primary,
        }],
        450,
    );
    wl.timing.start_ms = 50;
    wl.bootstrap = BootstrapSpec {
        ready_timeout_ms: 200,
        wait_repl_connected: false,
        wait_cluster_ok: false,
        init_commands: vec![InitCmdSpec {
            target: EndpointSelector::AllNodes,
            argv: vec![
                "CONFIG".into(),
                "SET".into(),
                "notify-keyspace-events".into(),
                "KEA".into(),
            ],
            reapply_on_run_id_change: true,
        }],
    };
    wl.preload = PreloadSpec {
        enabled: true,
        target_node: "n1".into(),
        db: 0,
        key_prefix: "pre:".into(),
        key_count: 5,
        hash_tag_mode: PreloadHashTagMode::None,
        value_bytes: 16,
        trigger_bgrewriteaof_min_bytes: Some(10),
        stop_on_oom: true,
    };
    wl.keyspaces = vec![KeyspaceSpec {
        id: "ks1".into(),
        data_type: KeyDataType::String,
        prefix: "k:".into(),
        count: 3,
        hot_key_bias_pct: 0,
        slot_spec: KeySlotSpec::Untagged,
    }];
    wl.observer_pools = vec![
        ObserverPoolSpec::Monitor {
            observer_id: "mon_n1".into(),
            target: EndpointSelector::Node {
                node_id: "n1".into(),
            },
        },
        ObserverPoolSpec::PubSub {
            observer_id: "psub_n1".into(),
            target: EndpointSelector::AllNodes,
            protocol: RespProtocolVersion::Resp3,
            patterns: vec!["__keyspace@*__:*".into(), "ch:*".into()],
            channels: vec![],
            sharded_channels: vec![],
        },
        ObserverPoolSpec::TrackingProbe {
            observer_id: "trk_n1".into(),
            target: EndpointSelector::AllNodes,
            mode: ClientTrackingMode::Standard,
            arm_interval_ms: 40,
            probe_keyspaces: vec!["ks1".into()],
        },
        ObserverPoolSpec::ScanPttlReader {
            observer_id: "scan_n1".into(),
            target: EndpointSelector::AllNodes,
            dbs: vec![0],
            interval_ms: 60,
            count_hint: 10,
        },
        ObserverPoolSpec::InfoSampler {
            observer_id: "info_n1".into(),
            target: EndpointSelector::AllNodes,
            interval_ms: 40,
            sections: vec!["server".into(), "replication".into()],
        },
    ];

    let tmp = TempDir::new().unwrap();
    run_sim_client_bin(tmp.path(), &wl, None, Some("none"));

    let history: Vec<ClientHistoryRecord> =
        read_jsonl(&tmp.path().join("out/client_history.jsonl"));
    assert_op_ids_contiguous(&history);

    // Preload logged with conn_id="pre1", stopped on OOM at pre:2 (so pre:3/4 never sent).
    let pre_ops: Vec<&ClientHistoryRecord> =
        history.iter().filter(|r| r.conn_id == "pre1").collect();
    assert_eq!(pre_ops.len(), 3);
    assert_eq!(pre_ops[0].outcome, ClientOutcome::Ok);
    assert_eq!(pre_ops[1].outcome, ClientOutcome::Ok);
    assert_eq!(pre_ops[2].outcome, ClientOutcome::Failed);
    assert_eq!(pre_ops[2].error.as_deref(), Some("preexec:OOM"));

    // Verify BGREWRITEAOF was triggered after preload and init_commands reapplied on run_id change.
    let srv_cmds = srv.commands();
    assert!(
        srv_cmds
            .iter()
            .any(|c| c.argv[0].as_bytes().eq_ignore_ascii_case(b"BGREWRITEAOF")),
        "expected BGREWRITEAOF after preload"
    );
    let config_count = srv_cmds
        .iter()
        .filter(|c| c.argv[0].as_bytes().eq_ignore_ascii_case(b"CONFIG"))
        .count();
    assert!(
        config_count >= 2,
        "expected CONFIG SET at bootstrap AND reapplied on run_id change, got {config_count}"
    );

    // ScanPttlReader logged SCAN, TYPE, PTTL, GET, HGETALL with a distinct worker_id above preload/workers.
    let scan_cmds: BTreeSet<String> = history
        .iter()
        .filter(|r| r.conn_id != "pre1")
        .map(|r| r.cmd.to_lossy_string())
        .collect();
    for expected in ["SCAN", "TYPE", "PTTL", "GET", "HGETALL"] {
        assert!(
            scan_cmds.contains(expected),
            "missing {expected} in {scan_cmds:?}"
        );
    }

    // Side effects: Monitor (6-key MGET + binary \x00\xff), KeyspaceNotify, PubSub, TrackingInvalidation (keys + flush).
    let se: Vec<SideEffectRecord> = read_jsonl(&tmp.path().join("out/side_effects.jsonl"));
    assert!(se.iter().any(|r| matches!(
        &r.kind,
        SideEffectKind::Monitor { argv, .. } if argv.len() == 7 && argv[0] == "MGET" && argv[6] == "k6"
    )));
    assert!(se.iter().any(|r| matches!(
        &r.kind,
        SideEffectKind::Monitor { argv, .. } if argv.len() == 3 && argv[2].as_bytes() == [0x00, 0xff]
    )));
    assert!(se.iter().any(|r| matches!(
        &r.kind,
        SideEffectKind::KeyspaceNotify { db: 0, channel, key, event }
            if channel == "__keyspace@0__:k:0" && key == "k:0" && event == "set"
    )));
    assert!(se.iter().any(|r| matches!(
        &r.kind,
        SideEffectKind::PubSub { sub_kind: PubSubSubKind::Pmessage, channel, payload, .. }
            if channel == "ch:1" && payload.as_bytes() == [0xff, 0x00]
    )));
    assert!(se.iter().any(|r| matches!(
        &r.kind,
        SideEffectKind::TrackingInvalidation {
            mode: TrackingInvalidationMode::Standard,
            flush: false,
            keys: Some(ks),
        } if ks.len() == 2 && ks[0] == "k:0" && ks[1] == "k:1"
    )));
    assert!(se.iter().any(|r| matches!(
        &r.kind,
        SideEffectKind::TrackingInvalidation {
            mode: TrackingInvalidationMode::Standard,
            flush: true,
            keys: None,
        }
    )));

    // InfoSampler emitted NodeSampleRecords with run_aaa and run_bbb.
    let samples: Vec<NodeSampleRecord> = read_jsonl(&tmp.path().join("out/node_samples.jsonl"));
    assert!(samples
        .iter()
        .any(|s| s.reachable && s.fields.get("run_id").map(String::as_str) == Some("run_aaa")));
    assert!(samples
        .iter()
        .any(|s| s.reachable && s.fields.get("run_id").map(String::as_str) == Some("run_bbb")));
}

fn simdisk_rpc(
    stream: &mut TcpStream,
    hdr: SimdiskReqHdr,
    payload: &[u8],
) -> (SimdiskRespHdr, Vec<u8>) {
    stream.write_all(&hdr.encode()).unwrap();
    stream.write_all(payload).unwrap();
    stream.flush().unwrap();
    let mut rbuf = [0u8; SIMDISK_RESP_HDR_LEN];
    stream.read_exact(&mut rbuf).unwrap();
    let rhdr = SimdiskRespHdr::decode(&rbuf).unwrap();
    let mut rpay = vec![0u8; rhdr.payload_len as usize];
    if !rpay.is_empty() {
        stream.read_exact(&mut rpay).unwrap();
    }
    (rhdr, rpay)
}

#[test]
fn real_simdisk_short_write_disk_event_crash_and_valkey_admin_quiesce() {
    let tmp = TempDir::new().unwrap();
    let simdisk_history_path = tmp.path().join("out/simdisk_history.jsonl");
    let snapshots_dir = tmp.path().join("snapshots");

    // Start a real SimDiskServer on ephemeral loopback data + ctrl ports.
    let mut simdisk = SimDiskServer::bind(SimDiskServerConfig {
        data_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        ctrl_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        history_file: Some(simdisk_history_path.clone()),
        snapshots_dir,
        seed: 777,
        ready_file: None,
    })
    .expect("bind real SimDiskServer");
    let data_addr = simdisk.data_local_addr();
    let ctrl_addr = simdisk.ctrl_local_addr();
    let simdisk_stop = Arc::new(AtomicBool::new(false));
    let simdisk_stop_bg = Arc::clone(&simdisk_stop);
    let simdisk_thread = thread::spawn(move || {
        simdisk.run_until(&simdisk_stop_bg, 5).unwrap();
    });

    // Mock Valkey server n1:
    // - Reports run_id "run_live_1" on InfoSampler and adm2, but "run_stale_mismatch" on adm1!
    let srv = MockRespServer::start(move |ctx, argv| {
        if let Some(act) = default_handshake_reply(argv) {
            return act;
        }
        let cmd = argv[0].to_lossy_string().to_ascii_uppercase();
        match cmd.as_str() {
            "INFO" => {
                let rid = if ctx.conn_name.as_deref() == Some("dst:adm1") {
                    "run_stale_mismatch"
                } else {
                    "run_live_1"
                };
                MockAction::Reply(resp_bulk(format!(
                    "# Server\r\nrun_id:{rid}\r\nrole:master\r\n"
                )))
            }
            "MONITOR" => MockAction::Replies(vec![
                resp_ok(),
                resp_status(r#"946684805.001000 [0 127.0.0.1:40000] "SET" "k:0" "v""#),
            ]),
            "CONFIG" | "SET" | "GET" => MockAction::Reply(resp_ok()),
            _ => MockAction::Reply(resp_ok()),
        }
    });

    let mut wl = base_workload(
        vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port: srv.addr.port(),
            role_hint: NodeRoleHint::Primary,
        }],
        850,
    );
    wl.timing.start_ms = 20;
    wl.timing.fault_start_ms = 0;
    wl.timing.fault_stop_ms = 650;
    wl.timing.drain_lead_ms = 80;
    wl.timing.op_timeout_ms = 200;
    wl.timing.no_quiesce = false;
    wl.keyspaces = vec![KeyspaceSpec {
        id: "ks".into(),
        data_type: KeyDataType::String,
        prefix: "k:".into(),
        count: 4,
        hot_key_bias_pct: 0,
        slot_spec: KeySlotSpec::Untagged,
    }];
    wl.value_generators.insert(
        "v".into(),
        ValueGenSpec::TaggedAscii {
            min_bytes: 16,
            max_bytes: 16,
        },
    );
    wl.command_templates = vec![CommandTemplate {
        id: "set".into(),
        mode: TemplateMode::Single,
        mutates_state_hint: true,
        pipeline_eligible: true,
        argv: vec![
            ArgExpr::Lit { val: "SET".into() },
            ArgExpr::Key {
                keyspace: "ks".into(),
                bind: None,
                same_slot_as: None,
                distinct_from: None,
            },
            ArgExpr::Val { gen: "v".into() },
        ],
        watch_keys: vec![],
        sub_commands: vec![],
    }];
    wl.worker_pools = vec![WorkerPoolSpec {
        pool_id: "p0".into(),
        count: 1,
        target: WorkerTargetPolicy::FixedNode {
            node_id: "n1".into(),
        },
        protocol: RespProtocolVersion::Resp2,
        tracking: ClientTrackingMode::Off,
        dbs: vec![0],
        db_switch_prob_pct: 0,
        pacing_us: RangeU64 {
            min: 40_000,
            max: 40_000,
        },
        pipeline: PipelineSpec {
            prob_pct: 0,
            min_depth: 1,
            max_depth: 1,
        },
        abrupt_disconnect: AbruptDisconnectSpec {
            prob_pct: 0,
            mechanism: DisconnectMechanism::CloseFin,
            delay_after_send_us: RangeU64 { min: 0, max: 0 },
        },
        weights: vec![TemplateWeight {
            template_id: "set".into(),
            weight: 1,
        }],
    }];
    wl.observer_pools = vec![
        ObserverPoolSpec::InfoSampler {
            observer_id: "info_n1".into(),
            target: EndpointSelector::AllNodes,
            interval_ms: 40,
            sections: vec!["server".into()],
        },
        ObserverPoolSpec::Monitor {
            observer_id: "mon_n1".into(),
            target: EndpointSelector::AllNodes,
        },
    ];

    let sched = FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 777,
        scenario: "simdisk_admin_e2e".into(),
        topology: TopologySpec {
            mode: TopologyMode::Standalone,
            switch_latency_us: 100,
            simdisk: SimDiskEndpointSpec {
                ip: "127.0.0.1".into(),
                data_port: data_addr.port(),
                ctrl_port: ctrl_addr.port(),
            },
            client_ip: "127.0.0.1".into(),
            nodes: vec![ServerNodeSpec {
                node_id: "n1".into(),
                ip: "127.0.0.1".into(),
                port: srv.addr.port(),
                cluster_bus_port: None,
                bandwidth_mbps: 1000,
                initial_role: InitialRole::Primary,
                initial_primary_node: None,
                initial_slots: None,
                simdisk_enabled: true,
                auto_restart_ms: Some(100),
                valkey_config: BTreeMap::new(),
            }],
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: 0,
            fault_stop_ms: 650,
            settle_ms: 150,
            quiesce_lead_ms: 100,
            liveness_bound_ms: 500,
            liveness_sustain_ms: 100,
            stop_time_ms: 850,
            no_quiesce: false,
        },
        expected_violations: vec![],
        sometimes_assertions: vec![],
        atoms: vec![
            // Atom 1: short_write_bytes = Some(8) on *.aof (Bug B2 verification).
            FaultAtom {
                id: 1,
                rng_seed: 101,
                trigger: AtomTrigger::Time { at_ms: 40 },
                window: AtomWindow {
                    after_ms: 0,
                    until_ms: 500,
                    delay_ms: 0,
                },
                action: FaultAction::DiskErrno {
                    target: FaultNodeRef::Node {
                        node_id: "n1".into(),
                    },
                    ops: vec![DiskOpKind::Write],
                    path_glob: "*.aof".into(),
                    errno: InjectedErrno::Enospc,
                    count: 1,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: Some(8),
                },
            },
            // Atom 2: DiskStall holding Fdatasync on *.aof.
            FaultAtom {
                id: 2,
                rng_seed: 102,
                trigger: AtomTrigger::Time { at_ms: 60 },
                window: AtomWindow {
                    after_ms: 0,
                    until_ms: 500,
                    delay_ms: 0,
                },
                action: FaultAction::DiskStall {
                    target: FaultNodeRef::Node {
                        node_id: "n1".into(),
                    },
                    ops: vec![DiskOpKind::Fdatasync],
                    path_glob: "*.aof".into(),
                    release_ms: 200,
                    release_order: ReleaseOrder::Fifo,
                    permanent: false,
                },
            },
            // Atom 3: Triggered by live :19002 subscribe DiskEvent(Held) -> set_crash_policy + CRASH.
            FaultAtom {
                id: 3,
                rng_seed: 103,
                trigger: AtomTrigger::DiskEvent {
                    node: FaultNodeRef::Node {
                        node_id: "n1".into(),
                    },
                    ops: vec![DiskOpKind::Fdatasync],
                    path_glob: "*.aof".into(),
                    phase: DiskEventPhase::Held,
                },
                window: AtomWindow {
                    after_ms: 0,
                    until_ms: 500,
                    delay_ms: 0,
                },
                action: FaultAction::Crash {
                    target: FaultNodeRef::SameAsTrigger,
                    crash_policy: CrashPolicy::UnsyncedPrefix,
                    restart_after_ms: Some(100),
                },
            },
            // Atom 4: ValkeyAdmin bound to run_id -> MISMATCH on adm1 -> sent_any_bytes=false, no undo!
            FaultAtom {
                id: 4,
                rng_seed: 104,
                trigger: AtomTrigger::Time { at_ms: 120 },
                window: AtomWindow {
                    after_ms: 0,
                    until_ms: 500,
                    delay_ms: 0,
                },
                action: FaultAction::ValkeyAdmin {
                    target: FaultNodeRef::Node {
                        node_id: "n1".into(),
                    },
                    settle_sensitive: false,
                    bind_to_current_run_id: true,
                    pipeline: vec![vec![
                        "CONFIG".into(),
                        "SET".into(),
                        "maxmemory".into(),
                        "1mb".into(),
                    ]],
                    undo_after_ms: None,
                    quiesce_undo: Some(vec![vec![
                        "CONFIG".into(),
                        "SET".into(),
                        "maxmemory".into(),
                        "0".into(),
                    ]]),
                },
            },
            // Atom 5: ValkeyAdmin bound to run_id -> MATCH on adm2 -> quiesce_undo executes before QuiesceComplete!
            FaultAtom {
                id: 5,
                rng_seed: 105,
                trigger: AtomTrigger::Time { at_ms: 160 },
                window: AtomWindow {
                    after_ms: 0,
                    until_ms: 500,
                    delay_ms: 0,
                },
                action: FaultAction::ValkeyAdmin {
                    target: FaultNodeRef::Node {
                        node_id: "n1".into(),
                    },
                    settle_sensitive: false,
                    bind_to_current_run_id: true,
                    pipeline: vec![vec![
                        "CONFIG".into(),
                        "SET".into(),
                        "appendfsync".into(),
                        "always".into(),
                    ]],
                    undo_after_ms: None,
                    quiesce_undo: Some(vec![vec![
                        "CONFIG".into(),
                        "SET".into(),
                        "appendfsync".into(),
                        "everysec".into(),
                    ]]),
                },
            },
        ],
    };

    // Background disk driver talks real SimDisk binary wire protocol to :data_port once
    // Atoms 1 and 2 have fired, verifying real 8-byte short_write_bytes AND Held Fdatasync!
    let dir_trace_path = tmp.path().join("out/director_trace.jsonl");
    let driver_handle = thread::spawn(move || {
        let mut s = TcpStream::connect(data_addr).expect("connect simdisk data");
        let _ = s.set_nodelay(true);
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));

        // HELLO as PrimarySentinel for n1.
        let (rh, _) = simdisk_rpc(
            &mut s,
            SimdiskReqHdr::new(
                WireOpcode::Hello,
                ClientRole::PrimarySentinel as u32,
                1,
                1001,
                0,
                1,
                2,
                0,
            ),
            b"n1",
        );
        assert_eq!(rh.err_no, 0);

        // Wait until sim_client's director has fired both Atom 1 (DiskErrno) & Atom 2 (DiskStall).
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(txt) = fs::read_to_string(&dir_trace_path) {
                let mut f1 = false;
                let mut f2 = false;
                for line in txt.lines().filter(|l| !l.trim().is_empty()) {
                    if let Ok(rec) = serde_json::from_str::<DirectorTraceRecord>(line) {
                        if rec.event == DirectorEventKind::AtomFired {
                            if rec.atom_id == Some(1) {
                                f1 = true;
                            }
                            if rec.atom_id == Some(2) {
                                f2 = true;
                            }
                        }
                    }
                }
                if f1 && f2 {
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for atoms 1 & 2 to fire"
            );
            thread::sleep(Duration::from_millis(10));
        }

        // Open appendonly.aof on virtual fd 7.
        let path = b"appendonly.aof";
        let fd = 7i32;
        let (rh, _) = simdisk_rpc(
            &mut s,
            SimdiskReqHdr::new(
                WireOpcode::Open,
                SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                2,
                1001,
                fd,
                0,
                path.len() as u32,
                0o644,
            ),
            path,
        );
        assert_eq!(rh.err_no, 0);

        // Write 64 bytes -> Bug B2 verification: real 8-byte short write (err_no == 0, ret_val == 8)!
        let payload = [b'A'; 64];
        let (rh, _) = simdisk_rpc(
            &mut s,
            SimdiskReqHdr::new(
                WireOpcode::Write,
                0,
                3,
                1001,
                fd,
                0,
                payload.len() as u32,
                0,
            ),
            &payload,
        );
        assert_eq!(rh.err_no, 0, "short_write_bytes must NOT fail with -errno");
        assert_eq!(rh.ret_val, 8, "expected real 8-byte short write");

        // Fdatasync -> held by Atom 2, triggering live :19002 subscribe DiskEvent(Held) -> Atom 3!
        let (rh, _) = simdisk_rpc(
            &mut s,
            SimdiskReqHdr::new(WireOpcode::Fdatasync, 0, 4, 1001, fd, 0, 0, 0),
            &[],
        );
        assert_eq!(
            rh.err_no, 0,
            "fdatasync should complete once stall releases"
        );
    });

    run_sim_client_bin(tmp.path(), &wl, Some(&sched), None);
    driver_handle
        .join()
        .expect("simdisk driver thread panicked");

    simdisk_stop.store(true, Ordering::Relaxed);
    simdisk_thread.join().expect("simdisk thread panicked");

    // 100% strict dst-schema deserialization across ALL 5 JSONL files!
    let history: Vec<ClientHistoryRecord> =
        read_jsonl(&tmp.path().join("out/client_history.jsonl"));
    let side_effects: Vec<SideEffectRecord> =
        read_jsonl(&tmp.path().join("out/side_effects.jsonl"));
    let node_samples: Vec<NodeSampleRecord> =
        read_jsonl(&tmp.path().join("out/node_samples.jsonl"));
    let director_trace: Vec<DirectorTraceRecord> =
        read_jsonl(&tmp.path().join("out/director_trace.jsonl"));
    let simdisk_history: Vec<SimDiskEventRecord> = read_jsonl(&simdisk_history_path);

    assert!(!history.is_empty());
    assert_op_ids_contiguous(&history);
    assert!(!side_effects.is_empty());
    assert!(!node_samples.is_empty());
    assert!(!director_trace.is_empty());
    assert!(!simdisk_history.is_empty());

    // Real SimDisk recorded 8-byte short write AND Held fdatasync!
    assert!(simdisk_history.iter().any(|e| {
        e.op == SimDiskOp::Write
            && e.phase == SimDiskPhase::Complete
            && e.errno == 0
            && e.write_len == Some(8)
    }));
    assert!(simdisk_history
        .iter()
        .any(|e| e.op == SimDiskOp::Fdatasync && e.phase == SimDiskPhase::Held));

    // Live DiskEvent(Held) triggered Atom 3 (Crash) -> CRASH written to ctl/n1.supervisor!
    assert!(director_trace
        .iter()
        .any(|r| r.atom_id == Some(3) && r.event == DirectorEventKind::AtomFired));
    let sup_text = fs::read_to_string(tmp.path().join("ctl/n1.supervisor"))
        .expect("ctl/n1.supervisor should exist");
    assert!(
        sup_text
            .lines()
            .any(|l| l.starts_with("CRASH ") && l.ends_with(" 0 100")),
        "unexpected supervisor file:\n{sup_text}"
    );

    // ValkeyAdmin Atom 4 (run_id mismatch): sent_any_bytes=false, NEVER sent maxmemory, NO undo!
    let srv_cmds = srv.commands();
    assert!(
        !srv_cmds
            .iter()
            .any(|c| c.argv.iter().any(|a| a == "maxmemory")),
        "Atom 4 pipeline must NOT execute on run_id mismatch"
    );
    let atom4_fired = director_trace
        .iter()
        .position(|r| r.atom_id == Some(4) && r.event == DirectorEventKind::AtomFired)
        .expect("atom 4 fired");
    let atom4_reply = director_trace
        .iter()
        .position(|r| {
            r.atom_id == Some(4)
                && r.event == DirectorEventKind::AdminReply
                && r.detail.as_deref().is_some_and(|d| {
                    d.contains("is_undo=false") && d.contains("sent_any_bytes=false")
                })
        })
        .expect("atom 4 mismatch admin reply");
    assert!(
        atom4_fired < atom4_reply,
        "AtomFired must precede AdminReply"
    );
    assert!(
        !director_trace.iter().any(|r| {
            r.atom_id == Some(4)
                && r.event == DirectorEventKind::AdminReply
                && r.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("is_undo=true"))
        }),
        "Atom 4 must not dispatch quiesce_undo when sent_any_bytes=false"
    );

    // ValkeyAdmin Atom 5 (run_id match): executed appendfsync=always, then quiesce_undo everysec,
    // and QuiesceComplete strictly AFTER undo_ok AdminReply!
    assert!(srv_cmds
        .iter()
        .any(|c| c.argv.len() >= 4 && c.argv[2] == "appendfsync" && c.argv[3] == "always"));
    assert!(srv_cmds
        .iter()
        .any(|c| c.argv.len() >= 4 && c.argv[2] == "appendfsync" && c.argv[3] == "everysec"));

    let quiesce_start = director_trace
        .iter()
        .position(|r| r.event == DirectorEventKind::QuiesceStart)
        .expect("QuiesceStart");
    let undo_ok = director_trace
        .iter()
        .position(|r| {
            r.atom_id == Some(5)
                && r.event == DirectorEventKind::AdminReply
                && r.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("is_undo=true") && d.contains("ok=true"))
        })
        .expect("Atom 5 quiesce_undo ok");
    let quiesce_complete = director_trace
        .iter()
        .position(|r| r.event == DirectorEventKind::QuiesceComplete)
        .expect("QuiesceComplete");
    assert!(
        quiesce_start < undo_ok && undo_ok < quiesce_complete,
        "expected QuiesceStart ({quiesce_start}) < undo_ok ({undo_ok}) < QuiesceComplete ({quiesce_complete})"
    );
}

#[test]
fn multinode_wait_repl_connected_waitaof_and_role_promotion_rerouting() {
    let n1_is_primary = Arc::new(AtomicBool::new(true));
    let n2_is_primary = Arc::new(AtomicBool::new(false));
    let n2_info_polls = Arc::new(AtomicUsize::new(0));

    let n1_role = Arc::clone(&n1_is_primary);
    let srv_n1 = MockRespServer::start(move |_ctx, argv| {
        let cmd = argv[0].to_lossy_string().to_ascii_uppercase();
        let status = |s: &str| RespValue::Status {
            val: ByteStr::from(s),
        };
        let bulk = |s: &str| RespValue::Bulk {
            val: ByteStr::from(s),
        };
        match cmd.as_str() {
            "CLIENT" => MockAction::Reply(status("OK")),
            "PING" => MockAction::Reply(status("PONG")),
            "INFO" => {
                let body = if n1_role.load(Ordering::SeqCst) {
                    "# Server\r\nrun_id:run_n1\r\n# Replication\r\nrole:master\r\nconnected_slaves:1\r\n"
                } else {
                    "# Server\r\nrun_id:run_n1\r\n# Replication\r\nrole:slave\r\nmaster_link_status:up\r\n"
                };
                MockAction::Reply(bulk(body))
            }
            "REPLICAOF" => {
                n1_role.store(false, Ordering::SeqCst);
                MockAction::Reply(status("OK"))
            }
            "SET" => MockAction::Reply(status("OK")),
            "WAITAOF" => MockAction::Reply(RespValue::Array {
                elements: vec![RespValue::Int { val: 1 }, RespValue::Int { val: 1 }],
            }),
            "GET" => MockAction::Reply(bulk("v_n1")),
            _ => MockAction::Reply(status("OK")),
        }
    });

    let n2_role = Arc::clone(&n2_is_primary);
    let n2_polls = Arc::clone(&n2_info_polls);
    let srv_n2 = MockRespServer::start(move |_ctx, argv| {
        let cmd = argv[0].to_lossy_string().to_ascii_uppercase();
        let status = |s: &str| RespValue::Status {
            val: ByteStr::from(s),
        };
        let bulk = |s: &str| RespValue::Bulk {
            val: ByteStr::from(s),
        };
        match cmd.as_str() {
            "CLIENT" => MockAction::Reply(status("OK")),
            "PING" => MockAction::Reply(status("PONG")),
            "INFO" => {
                let poll_n = n2_polls.fetch_add(1, Ordering::SeqCst);
                let body = if n2_role.load(Ordering::SeqCst) {
                    "# Server\r\nrun_id:run_n2\r\n# Replication\r\nrole:master\r\nconnected_slaves:1\r\n"
                } else if poll_n == 0 {
                    // First poll returns link down to prove WaitRepl actually waits.
                    "# Server\r\nrun_id:run_n2\r\n# Replication\r\nrole:slave\r\nmaster_link_status:down\r\n"
                } else {
                    "# Server\r\nrun_id:run_n2\r\n# Replication\r\nrole:slave\r\nmaster_link_status:up\r\n"
                };
                MockAction::Reply(bulk(body))
            }
            "REPLICAOF" => {
                if argv.len() >= 3 && argv[1].to_lossy_string().eq_ignore_ascii_case("NO") {
                    n2_role.store(true, Ordering::SeqCst);
                }
                MockAction::Reply(status("OK"))
            }
            "SET" => MockAction::Reply(status("OK")),
            "WAITAOF" => MockAction::Reply(RespValue::Array {
                elements: vec![RespValue::Int { val: 1 }, RespValue::Int { val: 1 }],
            }),
            "GET" => MockAction::Reply(bulk("v_n2")),
            _ => MockAction::Reply(status("OK")),
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let workload = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 7007,
        suite: "multinode_loopback".into(),
        timing: WorkloadTiming {
            start_ms: 0,
            fault_start_ms: 100,
            fault_stop_ms: 900,
            stop_time_ms: 1200,
            drain_lead_ms: 100,
            op_timeout_ms: 400,
            no_quiesce: false,
        },
        nodes: vec![
            ClientNodeEndpoint {
                node_id: "n1".into(),
                ip: "127.0.0.1".into(),
                port: srv_n1.addr.port(),
                role_hint: NodeRoleHint::Primary,
            },
            ClientNodeEndpoint {
                node_id: "n2".into(),
                ip: "127.0.0.1".into(),
                port: srv_n2.addr.port(),
                role_hint: NodeRoleHint::Replica,
            },
        ],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 1000,
            wait_repl_connected: true,
            wait_cluster_ok: false,
            init_commands: Vec::new(),
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "n1".into(),
            db: 0,
            key_prefix: "p:".into(),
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
        preexec_error_rules: PreExecErrorRules {
            process_command_codes: vec!["READONLY".into()],
            single_command_codes: Vec::new(),
        },
        keyspaces: vec![KeyspaceSpec {
            id: "ks".into(),
            data_type: KeyDataType::String,
            prefix: "k:".into(),
            count: 4,
            hot_key_bias_pct: 0,
            slot_spec: KeySlotSpec::Untagged,
        }],
        value_generators: BTreeMap::from([(
            "v".into(),
            ValueGenSpec::TaggedAscii {
                min_bytes: 8,
                max_bytes: 12,
            },
        )]),
        command_templates: vec![
            CommandTemplate {
                id: "set".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: true,
                pipeline_eligible: true,
                argv: vec![
                    ArgExpr::Lit { val: "SET".into() },
                    ArgExpr::Key {
                        keyspace: "ks".into(),
                        bind: None,
                        same_slot_as: None,
                        distinct_from: None,
                    },
                    ArgExpr::Val { gen: "v".into() },
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "waitaof".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: false,
                argv: vec![
                    ArgExpr::Lit {
                        val: "WAITAOF".into(),
                    },
                    ArgExpr::Lit { val: "1".into() },
                    ArgExpr::Lit { val: "1".into() },
                    ArgExpr::Lit { val: "200".into() },
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "get".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: true,
                argv: vec![
                    ArgExpr::Lit { val: "GET".into() },
                    ArgExpr::Key {
                        keyspace: "ks".into(),
                        bind: None,
                        same_slot_as: None,
                        distinct_from: None,
                    },
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
        ],
        worker_pools: vec![
            WorkerPoolSpec {
                pool_id: "writers".into(),
                count: 1,
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                target: WorkerTargetPolicy::Role {
                    role: NodeRoleHint::Primary,
                },
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 15_000,
                    max: 25_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 1,
                    max_depth: 1,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                weights: vec![
                    TemplateWeight {
                        template_id: "set".into(),
                        weight: 70,
                    },
                    TemplateWeight {
                        template_id: "waitaof".into(),
                        weight: 30,
                    },
                ],
            },
            WorkerPoolSpec {
                pool_id: "readers".into(),
                count: 1,
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                target: WorkerTargetPolicy::Role {
                    role: NodeRoleHint::Replica,
                },
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 15_000,
                    max: 25_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 1,
                    max_depth: 1,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                weights: vec![TemplateWeight {
                    template_id: "get".into(),
                    weight: 100,
                }],
            },
        ],
        observer_pools: vec![ObserverPoolSpec::InfoSampler {
            observer_id: "info_all".into(),
            target: EndpointSelector::AllNodes,
            interval_ms: 40,
            sections: vec!["server".into(), "replication".into()],
        }],
        explicit_worker_ops: None,
    };

    let schedule = FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 7007,
        scenario: "multinode_loopback".into(),
        topology: TopologySpec {
            mode: TopologyMode::Replication,
            switch_latency_us: 100,
            simdisk: SimDiskEndpointSpec {
                ip: "127.0.0.1".into(),
                data_port: 19001,
                ctrl_port: 19002,
            },
            client_ip: "127.0.0.1".into(),
            nodes: vec![
                ServerNodeSpec {
                    node_id: "n1".into(),
                    ip: "127.0.0.1".into(),
                    port: srv_n1.addr.port(),
                    cluster_bus_port: None,
                    bandwidth_mbps: 1000,
                    initial_role: InitialRole::Primary,
                    initial_primary_node: None,
                    initial_slots: None,
                    simdisk_enabled: false,
                    auto_restart_ms: Some(500),
                    valkey_config: BTreeMap::new(),
                },
                ServerNodeSpec {
                    node_id: "n2".into(),
                    ip: "127.0.0.1".into(),
                    port: srv_n2.addr.port(),
                    cluster_bus_port: None,
                    bandwidth_mbps: 1000,
                    initial_role: InitialRole::Replica,
                    initial_primary_node: Some("n1".into()),
                    initial_slots: None,
                    simdisk_enabled: false,
                    auto_restart_ms: Some(500),
                    valkey_config: BTreeMap::new(),
                },
            ],
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: 100,
            fault_stop_ms: 900,
            settle_ms: 100,
            quiesce_lead_ms: 50,
            liveness_bound_ms: 300,
            liveness_sustain_ms: 100,
            stop_time_ms: 1200,
            no_quiesce: false,
        },
        expected_violations: Vec::new(),
        sometimes_assertions: Vec::new(),
        atoms: vec![
            FaultAtom {
                id: 1,
                rng_seed: 1,
                trigger: AtomTrigger::Time { at_ms: 250 },
                window: AtomWindow {
                    after_ms: 100,
                    until_ms: 700,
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
                        mode: PartitionDropMode::Blackhole,
                        port_filter: PortFilter::DataPort,
                    }],
                    duration_ms: 200,
                },
            },
            FaultAtom {
                id: 2,
                rng_seed: 2,
                trigger: AtomTrigger::AtomChain {
                    ref_id: 1,
                    on: ChainPoint::End,
                },
                window: AtomWindow {
                    after_ms: 100,
                    until_ms: 850,
                    delay_ms: 0,
                },
                action: FaultAction::ValkeyAdmin {
                    target: FaultNodeRef::Node {
                        node_id: "n2".into(),
                    },
                    settle_sensitive: false,
                    bind_to_current_run_id: false,
                    pipeline: vec![vec!["REPLICAOF".into(), "NO".into(), "ONE".into()]],
                    undo_after_ms: None,
                    quiesce_undo: None,
                },
            },
            FaultAtom {
                id: 3,
                rng_seed: 3,
                trigger: AtomTrigger::AtomChain {
                    ref_id: 2,
                    on: ChainPoint::Fire,
                },
                window: AtomWindow {
                    after_ms: 100,
                    until_ms: 850,
                    delay_ms: 10,
                },
                action: FaultAction::ValkeyAdmin {
                    target: FaultNodeRef::Node {
                        node_id: "n1".into(),
                    },
                    settle_sensitive: false,
                    bind_to_current_run_id: false,
                    pipeline: vec![vec![
                        "REPLICAOF".into(),
                        "127.0.0.1".into(),
                        srv_n2.addr.port().to_string(),
                    ]],
                    undo_after_ms: None,
                    quiesce_undo: None,
                },
            },
        ],
    };

    let wl_path = tmp.path().join("workload.json");
    let sched_path = tmp.path().join("fault_schedule.json");
    let ctl_dir = tmp.path().join("ctl");
    fs::write(&wl_path, serde_json::to_string_pretty(&workload).unwrap()).unwrap();
    fs::write(
        &sched_path,
        serde_json::to_string_pretty(&schedule).unwrap(),
    )
    .unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_sim_client"))
        .args([
            "--workload",
            wl_path.to_str().unwrap(),
            "--schedule",
            sched_path.to_str().unwrap(),
            "--out-dir",
            tmp.path().to_str().unwrap(),
            "--ctl-dir",
            ctl_dir.to_str().unwrap(),
            "--simdisk-ctrl",
            "none",
        ])
        .status()
        .expect("run sim_client");
    assert!(status.success(), "sim_client failed: {status}");

    assert!(
        n2_info_polls.load(Ordering::SeqCst) >= 2,
        "WaitRepl should have polled n2 at least twice"
    );

    let history: Vec<ClientHistoryRecord> = read_jsonl(&tmp.path().join("client_history.jsonl"));
    let n1_writes = history
        .iter()
        .filter(|r| r.target_node == "n1" && (r.cmd == "SET" || r.cmd == "WAITAOF"))
        .count();
    let n2_writes = history
        .iter()
        .filter(|r| r.target_node == "n2" && (r.cmd == "SET" || r.cmd == "WAITAOF"))
        .count();
    let n2_reads = history
        .iter()
        .filter(|r| r.target_node == "n2" && r.cmd == "GET")
        .count();
    let n1_reads = history
        .iter()
        .filter(|r| r.target_node == "n1" && r.cmd == "GET")
        .count();
    let waitaof_ok = history
        .iter()
        .filter(|r| r.cmd == "WAITAOF" && r.outcome == ClientOutcome::Ok)
        .count();

    assert!(n1_writes > 0, "expected writes on initial primary n1");
    assert!(
        n2_writes > 0,
        "expected writes rerouted to promoted primary n2"
    );
    assert!(n2_reads > 0, "expected reads on initial replica n2");
    assert!(
        n1_reads > 0,
        "expected reads rerouted to demoted replica n1"
    );
    assert!(waitaof_ok > 0, "expected successful WAITAOF replies");

    let n1_ctl = fs::read_to_string(ctl_dir.join("n1.simfaults")).expect("n1.simfaults");
    let n2_ctl = fs::read_to_string(ctl_dir.join("n2.simfaults")).expect("n2.simfaults");
    let expected_dst = format!("n2:{}", srv_n2.addr.port());
    assert!(
        n1_ctl.contains(&format!("n1 {expected_dst} symmetric blackhole")),
        "n1 ctl missing partition:\n{n1_ctl}"
    );
    assert!(
        n2_ctl.contains(&format!("n1 {expected_dst} symmetric blackhole")),
        "n2 ctl missing partition:\n{n2_ctl}"
    );
    assert!(
        n1_ctl.contains("HEAL ") && n1_ctl.contains(&expected_dst),
        "n1 ctl missing HEAL:\n{n1_ctl}"
    );
    assert!(
        n2_ctl.contains("HEAL ") && n2_ctl.contains(&expected_dst),
        "n2 ctl missing HEAL:\n{n2_ctl}"
    );
}
