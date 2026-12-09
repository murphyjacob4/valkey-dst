// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

use dst_schema::{
    AbruptDisconnectSpec, ArgExpr, AtomTrigger, AtomWindow, BootstrapSpec, ByteStr, ChainPoint,
    ClientHistoryRecord, ClientNodeEndpoint, ClientOutcome, ClientTlsSpec, ClientTrackingMode,
    CommandTemplate, CrashPolicy, DirectorEventKind, DirectorTraceRecord, DisconnectMechanism,
    DiskEventPhase, DiskOpKind, DynamicEvalSpec, DynamicMultiSpec, EndpointSelector,
    ErrorDirtyBehavior, ExplicitOpStep, ExplicitWorkerScript, FaultAction, FaultAtom, FaultNodeRef,
    FaultSchedule, InitCmdSpec, InitialRole, InjectedErrno, KeyDataType, KeySlotSpec, KeyspaceSpec,
    LifecycleEvent, LinkDirection, MutateCause, NodeRoleHint, NodeSampleRecord, NodeTracePayload,
    NodeTraceRecord, ObserverPoolSpec, PartitionDropMode, PartitionEndpoint, PartitionLinkRule,
    PipelineSpec, PortFilter, PreExecErrorRules, PreloadHashTagMode, PreloadSpec, PubSubSubKind,
    QuiesceEnvelope, RangeU64, RedirectMode, RedirectPolicy, ReleaseOrder, RespProtocolVersion,
    RespValue, ServerNodeSpec, SideEffectKind, SideEffectRecord, SimDiskEndpointSpec,
    SimDiskEventRecord, SimDiskOp, SimDiskPhase, SlowReaderSpec, StatefulWorkflowSpec,
    TemplateMode, TemplateWeight, TlsFaultKind, TlsFaultPoolSpec, TopologyMode, TopologySpec,
    TrackingInvalidationMode, TrafficPhaseSpec, ValueGenSpec, WireFramingSpec, WorkerAuthSpec,
    WorkerPoolSpec, WorkerTargetPolicy, WorkloadSpec, WorkloadTiming, ENV_BOOT_ID, ENV_NODE_ID,
    ENV_TRACE_FILE, SCHEMA_VERSION_V1,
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
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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
        tls: None,
        tls_fault_pools: Vec::new(),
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
            tls_port: None,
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
                tls_port: None,
                role_hint: NodeRoleHint::ClusterMember,
            },
            ClientNodeEndpoint {
                node_id: "n2".into(),
                ip: "127.0.0.1".into(),
                port: n2_port,
                tls_port: None,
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
            tls_port: None,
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
            tls_port: None,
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
            prefixes: Vec::new(),
            noloop: false,
            optin: false,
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
        seed_dir: None,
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
            tls_port: None,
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
                    skip_hits: 0,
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
                tls_port: None,
                role_hint: NodeRoleHint::Primary,
            },
            ClientNodeEndpoint {
                node_id: "n2".into(),
                ip: "127.0.0.1".into(),
                port: srv_n2.addr.port(),
                tls_port: None,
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
                op_timeout_ms: None,
                auth: None,
                use_tls: false,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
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
        tls: None,
        tls_fault_pools: Vec::new(),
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

fn locate_live_valkey_server() -> Option<PathBuf> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bin_dir = std::env::var_os("VALKEY_BIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let sibling = manifest_dir.join("../../../valkey/src");
            if sibling.join("valkey-server").is_file() {
                sibling
            } else {
                manifest_dir.join("../../../../src")
            }
        });
    let bin = bin_dir.join("valkey-server");
    if bin.is_file() {
        return Some(bin);
    }
    let require = std::env::var("VALKEY_DST_REQUIRE_LIVE_BINS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    assert!(
        !require,
        "VALKEY_DST_REQUIRE_LIVE_BINS=1 set, but `{}` is missing",
        bin.display()
    );
    None
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn pick_ephemeral_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

fn try_send_raw_resp(stream: &mut TcpStream, args: &[&str]) -> Option<RespValue> {
    let mut wire = Vec::new();
    let argv: Vec<ByteStr> = args.iter().map(|&s| ByteStr::from(s)).collect();
    sim_client::resp::encode_command_bytes(&argv, &mut wire);
    stream.write_all(&wire).ok()?;
    stream.flush().ok()?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if let Some((val, _)) = RespDecoder::try_decode(&buf).ok()? {
            return Some(val);
        }
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn send_raw_resp(stream: &mut TcpStream, args: &[&str]) -> RespValue {
    let mut wire = Vec::new();
    let argv: Vec<ByteStr> = args.iter().map(|&s| ByteStr::from(s)).collect();
    sim_client::resp::encode_command_bytes(&argv, &mut wire);
    stream.write_all(&wire).expect("write raw RESP");
    stream.flush().expect("flush raw RESP");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if let Some((val, _)) = RespDecoder::try_decode(&buf).expect("decode RESP") {
            return val;
        }
        let n = stream.read(&mut tmp).expect("read raw RESP");
        assert!(n > 0, "unexpected EOF reading RESP");
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[test]
fn per_pool_op_timeout_ms_overrides_global_timeout() {
    let srv = MockRespServer::start(|_ctx, argv| {
        let cmd = argv[0].as_bytes();
        if cmd.eq_ignore_ascii_case(b"CLIENT") {
            return MockAction::Reply(RespValue::Status {
                val: ByteStr::from("OK"),
            });
        }
        if cmd.eq_ignore_ascii_case(b"PING") {
            return MockAction::Reply(RespValue::Status {
                val: ByteStr::from("PONG"),
            });
        }
        if cmd.eq_ignore_ascii_case(b"GET") {
            thread::sleep(Duration::from_millis(160));
            return MockAction::Reply(RespValue::Bulk {
                val: ByteStr::from("slow_ok"),
            });
        }
        MockAction::Reply(RespValue::Status {
            val: ByteStr::from("OK"),
        })
    });

    let tmp = TempDir::new().expect("tempdir");
    let wl = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 44,
        suite: "per_pool_timeout".into(),
        timing: WorkloadTiming {
            start_ms: 20,
            fault_start_ms: 100,
            fault_stop_ms: 550,
            stop_time_ms: 700,
            drain_lead_ms: 100,
            op_timeout_ms: 500,
            no_quiesce: true,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port: srv.addr.port(),
            tls_port: None,
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 1500,
            wait_repl_connected: false,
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
            id: "ks".into(),
            data_type: KeyDataType::String,
            prefix: "k:".into(),
            count: 2,
            hot_key_bias_pct: 0,
            slot_spec: KeySlotSpec::Untagged,
        }],
        value_generators: BTreeMap::new(),
        command_templates: vec![CommandTemplate {
            id: "get".into(),
            mode: TemplateMode::Single,
            mutates_state_hint: false,
            pipeline_eligible: false,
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
        }],
        worker_pools: vec![
            WorkerPoolSpec {
                pool_id: "short_timeout".into(),
                count: 1,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 20_000,
                    max: 20_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: Some(60),
                auth: None,
                use_tls: false,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: vec![TemplateWeight {
                    template_id: "get".into(),
                    weight: 10,
                }],
            },
            WorkerPoolSpec {
                pool_id: "long_timeout".into(),
                count: 1,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 20_000,
                    max: 20_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: Some(1500),
                auth: None,
                use_tls: false,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: vec![TemplateWeight {
                    template_id: "get".into(),
                    weight: 10,
                }],
            },
        ],
        observer_pools: Vec::new(),
        tls: None,
        tls_fault_pools: Vec::new(),
        explicit_worker_ops: None,
    };

    let wl_path = tmp.path().join("workload.json");
    let ctl_dir = tmp.path().join("ctl");
    fs::write(&wl_path, serde_json::to_string_pretty(&wl).unwrap()).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_sim_client"))
        .args([
            "--workload",
            wl_path.to_str().unwrap(),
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

    let history: Vec<ClientHistoryRecord> = read_jsonl(&tmp.path().join("client_history.jsonl"));
    // Worker 0 = short_timeout (60ms < 160ms server delay -> op_timeout).
    let w0_timeouts = history
        .iter()
        .filter(|r| {
            r.worker_id == 0
                && r.outcome == ClientOutcome::Unknown
                && r.error.as_deref() == Some("op_timeout")
        })
        .count();
    // Worker 1 = long_timeout (1500ms > 160ms server delay -> Ok).
    let w1_oks = history
        .iter()
        .filter(|r| {
            r.worker_id == 1
                && r.outcome == ClientOutcome::Ok
                && r.reply
                    == Some(RespValue::Bulk {
                        val: ByteStr::from("slow_ok"),
                    })
        })
        .count();
    assert!(
        w0_timeouts >= 1,
        "short_timeout pool should have hit op_timeout: {history:?}"
    );
    assert!(
        w1_oks >= 1,
        "long_timeout pool should have succeeded without timing out: {history:?}"
    );
}

#[test]
fn live_valkey_blocking_wakeups_timeouts_abrupt_disconnect_and_client_pause_wire_seq() {
    let Some(valkey_bin) = locate_live_valkey_server() else {
        return;
    };
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("create data_dir");
    let trace_path = tmp.path().join("node_trace.jsonl");
    let port = pick_ephemeral_port();

    let child = Command::new(&valkey_bin)
        .args([
            "--port",
            &port.to_string(),
            "--bind",
            "127.0.0.1",
            "--dir",
            data_dir.to_str().unwrap(),
            "--save",
            "",
            "--appendonly",
            "no",
            "--loglevel",
            "warning",
        ])
        .env(ENV_NODE_ID, "n1")
        .env(ENV_BOOT_ID, "1")
        .env(ENV_TRACE_FILE, &trace_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live valkey-server");
    let _guard = ChildGuard(Some(child));

    // Wait for live valkey-server to accept PING.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let pong = try_send_raw_resp(&mut s, &["PING"]);
            if matches!(pong, Some(RespValue::Status { ref val }) if val.as_bytes() == b"PONG") {
                break;
            }
        }
        assert!(Instant::now() < deadline, "valkey-server did not start");
        thread::sleep(Duration::from_millis(20));
    }

    // Pass 1: blocking wakeups (BLPOP, BZPOPMIN, BZMPOP, XREADGROUP BLOCK), timeouts (Nil),
    // and CLIENT PAUSE WRITE (+ UNPAUSE) & CLIENT PAUSE ALL (natural expiry).
    let pass1_dir = tmp.path().join("pass1");
    let pass1_ctl = tmp.path().join("ctl1");
    fs::create_dir_all(&pass1_dir).unwrap();
    let wl1 = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 101,
        suite: "m4_blocking_pause_loopback".into(),
        timing: WorkloadTiming {
            start_ms: 50,
            fault_start_ms: 500,
            fault_stop_ms: 1700,
            stop_time_ms: 2100,
            drain_lead_ms: 150,
            op_timeout_ms: 2500,
            no_quiesce: false,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port,
            tls_port: None,
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 2000,
            wait_repl_connected: false,
            wait_cluster_ok: false,
            init_commands: vec![InitCmdSpec {
                target: EndpointSelector::Node {
                    node_id: "n1".into(),
                },
                argv: vec![
                    "XGROUP".into(),
                    "CREATE".into(),
                    "st:wake".into(),
                    "g1".into(),
                    "0".into(),
                    "MKSTREAM".into(),
                ],
                reapply_on_run_id_change: false,
            }],
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "n1".into(),
            db: 0,
            key_prefix: "p:".into(),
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
        keyspaces: Vec::new(),
        value_generators: BTreeMap::new(),
        command_templates: Vec::new(),
        worker_pools: Vec::new(),
        observer_pools: Vec::new(),
        tls: None,
        tls_fault_pools: Vec::new(),
        explicit_worker_ops: Some(vec![
            // Worker 0: blocking consumer woken by Worker 1 across all 4 families, then paused SETs.
            ExplicitWorkerScript {
                worker_id: 0,
                target_node: "n1".into(),
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                steps: vec![
                    ExplicitOpStep::WaitUntilUs { t_us: 80_000 },
                    ExplicitOpStep::Single {
                        argv: vec!["BLPOP".into(), "l:wake".into(), "1".into()],
                        mutates_hint: true,
                    },
                    ExplicitOpStep::Single {
                        argv: vec!["BZPOPMIN".into(), "z:wake".into(), "1".into()],
                        mutates_hint: true,
                    },
                    ExplicitOpStep::Single {
                        argv: vec![
                            "BZMPOP".into(),
                            "1".into(),
                            "1".into(),
                            "z:mpop".into(),
                            "MIN".into(),
                            "COUNT".into(),
                            "1".into(),
                        ],
                        mutates_hint: true,
                    },
                    ExplicitOpStep::Single {
                        argv: vec![
                            "XREADGROUP".into(),
                            "GROUP".into(),
                            "g1".into(),
                            "c1".into(),
                            "COUNT".into(),
                            "1".into(),
                            "BLOCK".into(),
                            "1000".into(),
                            "STREAMS".into(),
                            "st:wake".into(),
                            ">".into(),
                        ],
                        mutates_hint: true,
                    },
                    // Issued inside CLIENT PAUSE WRITE window (fired at 600ms, UNPAUSE at +200ms).
                    ExplicitOpStep::WaitUntilUs { t_us: 680_000 },
                    ExplicitOpStep::Single {
                        argv: vec!["SET".into(), "k:pause_w".into(), "v_write".into()],
                        mutates_hint: true,
                    },
                    // Issued inside CLIENT PAUSE ALL window (fired at 1050ms, 250ms natural expiry).
                    ExplicitOpStep::WaitUntilUs { t_us: 1_120_000 },
                    ExplicitOpStep::Single {
                        argv: vec!["SET".into(), "k:pause_a".into(), "v_all".into()],
                        mutates_hint: true,
                    },
                ],
            },
            // Worker 1: producer waking Worker 0 + read during CLIENT PAUSE WRITE & ALL.
            ExplicitWorkerScript {
                worker_id: 1,
                target_node: "n1".into(),
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                steps: vec![
                    ExplicitOpStep::WaitUntilUs { t_us: 140_000 },
                    ExplicitOpStep::Single {
                        argv: vec!["RPUSH".into(), "l:wake".into(), "item1".into()],
                        mutates_hint: true,
                    },
                    ExplicitOpStep::WaitUntilUs { t_us: 220_000 },
                    ExplicitOpStep::Single {
                        argv: vec!["ZADD".into(), "z:wake".into(), "1.5".into(), "m1".into()],
                        mutates_hint: true,
                    },
                    ExplicitOpStep::WaitUntilUs { t_us: 300_000 },
                    ExplicitOpStep::Single {
                        argv: vec!["ZADD".into(), "z:mpop".into(), "2.5".into(), "m2".into()],
                        mutates_hint: true,
                    },
                    ExplicitOpStep::WaitUntilUs { t_us: 380_000 },
                    ExplicitOpStep::Single {
                        argv: vec![
                            "XADD".into(),
                            "st:wake".into(),
                            "*".into(),
                            "f".into(),
                            "v1".into(),
                        ],
                        mutates_hint: true,
                    },
                    // Read during CLIENT PAUSE WRITE (must NOT block!).
                    ExplicitOpStep::WaitUntilUs { t_us: 680_000 },
                    ExplicitOpStep::Single {
                        argv: vec!["GET".into(), "k:pause_w".into()],
                        mutates_hint: false,
                    },
                    // Read during CLIENT PAUSE ALL (must wait until pause expires!).
                    ExplicitOpStep::WaitUntilUs { t_us: 1_120_000 },
                    ExplicitOpStep::Single {
                        argv: vec!["GET".into(), "k:pause_w".into()],
                        mutates_hint: false,
                    },
                ],
            },
            // Worker 2: blocking timeout (Nil) checks + Lua EVAL attribution regression check.
            ExplicitWorkerScript {
                worker_id: 2,
                target_node: "n1".into(),
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                steps: vec![
                    ExplicitOpStep::WaitUntilUs { t_us: 80_000 },
                    ExplicitOpStep::Single {
                        argv: vec!["BLPOP".into(), "l:empty".into(), "0.12".into()],
                        mutates_hint: true,
                    },
                    ExplicitOpStep::Single {
                        argv: vec![
                            "XREAD".into(),
                            "BLOCK".into(),
                            "120".into(),
                            "STREAMS".into(),
                            "st:empty".into(),
                            "$".into(),
                        ],
                        mutates_hint: false,
                    },
                    ExplicitOpStep::Single {
                        argv: vec![
                            "EVAL".into(),
                            "return redis.call('SET', KEYS[1], ARGV[1])".into(),
                            "1".into(),
                            "k:lua_attr".into(),
                            "ok".into(),
                        ],
                        mutates_hint: true,
                    },
                ],
            },
        ]),
    };

    let sched1 = FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 101,
        scenario: "m4_blocking_pause_loopback".into(),
        topology: TopologySpec {
            mode: TopologyMode::Standalone,
            switch_latency_us: 1000,
            simdisk: SimDiskEndpointSpec {
                ip: "127.0.0.1".into(),
                data_port: 19001,
                ctrl_port: 19002,
            },
            client_ip: "127.0.0.1".into(),
            nodes: vec![ServerNodeSpec {
                node_id: "n1".into(),
                ip: "127.0.0.1".into(),
                port,
                cluster_bus_port: None,
                bandwidth_mbps: 1000,
                initial_role: InitialRole::Primary,
                initial_primary_node: None,
                initial_slots: None,
                simdisk_enabled: false,
                auto_restart_ms: Some(500),
                valkey_config: BTreeMap::new(),
            }],
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: 500,
            fault_stop_ms: 1700,
            settle_ms: 150,
            quiesce_lead_ms: 100,
            liveness_bound_ms: 200,
            liveness_sustain_ms: 100,
            stop_time_ms: 2100,
            no_quiesce: false,
        },
        expected_violations: Vec::new(),
        sometimes_assertions: Vec::new(),
        atoms: vec![
            FaultAtom {
                id: 1,
                rng_seed: 11,
                trigger: AtomTrigger::Time { at_ms: 600 },
                window: AtomWindow {
                    after_ms: 500,
                    until_ms: 1500,
                    delay_ms: 0,
                },
                action: FaultAction::ValkeyAdmin {
                    target: FaultNodeRef::Node {
                        node_id: "n1".into(),
                    },
                    settle_sensitive: false,
                    bind_to_current_run_id: false,
                    pipeline: vec![vec![
                        "CLIENT".into(),
                        "PAUSE".into(),
                        "600".into(),
                        "WRITE".into(),
                    ]],
                    undo_after_ms: Some(200),
                    quiesce_undo: Some(vec![vec!["CLIENT".into(), "UNPAUSE".into()]]),
                },
            },
            FaultAtom {
                id: 2,
                rng_seed: 22,
                trigger: AtomTrigger::Time { at_ms: 1050 },
                window: AtomWindow {
                    after_ms: 500,
                    until_ms: 1500,
                    delay_ms: 0,
                },
                action: FaultAction::ValkeyAdmin {
                    target: FaultNodeRef::Node {
                        node_id: "n1".into(),
                    },
                    settle_sensitive: false,
                    bind_to_current_run_id: false,
                    pipeline: vec![vec![
                        "CLIENT".into(),
                        "PAUSE".into(),
                        "250".into(),
                        "ALL".into(),
                    ]],
                    undo_after_ms: None,
                    quiesce_undo: Some(vec![vec!["CLIENT".into(), "UNPAUSE".into()]]),
                },
            },
        ],
    };

    let wl1_path = pass1_dir.join("workload.json");
    let sc1_path = pass1_dir.join("fault_schedule.json");
    fs::write(&wl1_path, serde_json::to_string_pretty(&wl1).unwrap()).unwrap();
    fs::write(&sc1_path, serde_json::to_string_pretty(&sched1).unwrap()).unwrap();

    let status1 = Command::new(env!("CARGO_BIN_EXE_sim_client"))
        .args([
            "--workload",
            wl1_path.to_str().unwrap(),
            "--schedule",
            sc1_path.to_str().unwrap(),
            "--out-dir",
            pass1_dir.to_str().unwrap(),
            "--ctl-dir",
            pass1_ctl.to_str().unwrap(),
            "--simdisk-ctrl",
            "none",
        ])
        .status()
        .expect("run sim_client pass1");
    assert!(status1.success(), "sim_client pass1 failed: {status1}");

    let hist1: Vec<ClientHistoryRecord> = read_jsonl(&pass1_dir.join("client_history.jsonl"));
    let dir1: Vec<DirectorTraceRecord> = read_jsonl(&pass1_dir.join("director_trace.jsonl"));
    let node_trace: Vec<NodeTraceRecord> = read_jsonl(&trace_path);

    // Index all client mutations in node_trace.jsonl by (conn_id, wire_seq).
    let mut traced_by_key: BTreeMap<(String, u64), Vec<Vec<ByteStr>>> = BTreeMap::new();
    for rec in &node_trace {
        if let NodeTracePayload::Mutate(m) = &rec.payload {
            if m.cause == MutateCause::Client {
                if let (Some(cid), Some(wseq)) = (&m.conn_id, m.wire_seq) {
                    traced_by_key
                        .entry((cid.clone(), wseq))
                        .or_default()
                        .push(m.argv.clone());
                }
            }
        }
    }

    // Verify all 4 blocking wakeups succeeded AND matched exact (conn_id, wire_seq) in node_trace!
    let w0_ops: Vec<&ClientHistoryRecord> = hist1.iter().filter(|r| r.worker_id == 0).collect();
    assert_eq!(w0_ops.len(), 6, "expected 6 worker-0 ops: {w0_ops:?}");
    for op in &w0_ops {
        assert_eq!(op.outcome, ClientOutcome::Ok, "op failed: {op:?}");
        let wseq = op.wire_seq.expect("wire_seq");
        let matched = traced_by_key
            .get(&(op.conn_id.clone(), wseq))
            .unwrap_or_else(|| {
                panic!(
                    "missing node_trace match for {} ({}, wire_seq={wseq}); traced keys={:?}",
                    op.cmd.to_lossy_string(),
                    op.conn_id,
                    traced_by_key.keys().collect::<Vec<_>>()
                )
            });
        assert!(!matched.is_empty());
    }
    // Check specific replies for BLPOP, BZPOPMIN, BZMPOP, XREADGROUP BLOCK.
    assert_eq!(
        w0_ops[0].reply,
        Some(RespValue::Array {
            elements: vec![
                RespValue::Bulk {
                    val: ByteStr::from("l:wake")
                },
                RespValue::Bulk {
                    val: ByteStr::from("item1")
                },
            ]
        })
    );
    assert_eq!(
        w0_ops[1].reply,
        Some(RespValue::Array {
            elements: vec![
                RespValue::Bulk {
                    val: ByteStr::from("z:wake")
                },
                RespValue::Bulk {
                    val: ByteStr::from("m1")
                },
                RespValue::Bulk {
                    val: ByteStr::from("1.5")
                },
            ]
        })
    );
    assert!(matches!(
        &w0_ops[2].reply,
        Some(RespValue::Array { elements }) if elements.len() == 2
    ));
    assert!(matches!(
        &w0_ops[3].reply,
        Some(RespValue::Array { elements }) if elements.len() == 1
    ));

    // Verify timeouts (Worker 2 ops 0..2) returned Nil with zero traced mutations and elapsed >= 90ms,
    // and op 2 (Lua EVAL calling SET) preserved outer client (conn_id, wire_seq) attribution.
    let w2_ops: Vec<&ClientHistoryRecord> = hist1.iter().filter(|r| r.worker_id == 2).collect();
    assert_eq!(w2_ops.len(), 3, "expected 3 worker-2 ops: {w2_ops:?}");
    for op in &w2_ops[..2] {
        assert_eq!(op.outcome, ClientOutcome::Ok);
        assert_eq!(op.reply, Some(RespValue::Nil));
        let elapsed_us = op.complete_us.unwrap().saturating_sub(op.invoke_us);
        assert!(
            elapsed_us >= 90_000,
            "{} returned Nil prematurely after {elapsed_us}us",
            op.cmd.to_lossy_string()
        );
        let key = (op.conn_id.clone(), op.wire_seq.unwrap());
        assert!(
            !traced_by_key.contains_key(&key),
            "timed-out blocking op must not emit node_trace mutations: {key:?}"
        );
    }
    let lua_op = w2_ops[2];
    assert_eq!(lua_op.outcome, ClientOutcome::Ok);
    let lua_key = (lua_op.conn_id.clone(), lua_op.wire_seq.unwrap());
    let lua_traced = traced_by_key
        .get(&lua_key)
        .unwrap_or_else(|| panic!("missing node_trace match for Lua EVAL {lua_key:?}"));
    assert!(
        lua_traced.iter().any(|argv| {
            argv.first()
                .is_some_and(|c| c.to_lossy_string().eq_ignore_ascii_case("SET"))
        }),
        "expected Lua EVAL SET mutation attributed to {lua_key:?}, got {lua_traced:?}"
    );

    // Verify director fired both CLIENT PAUSE atoms + UNPAUSE, and paused writes/reads respected them.
    let fired_atoms: BTreeSet<u32> = dir1
        .iter()
        .filter(|r| r.event == DirectorEventKind::AtomFired)
        .filter_map(|r| r.atom_id)
        .collect();
    assert!(fired_atoms.contains(&1) && fired_atoms.contains(&2));
    assert!(
        dir1.iter()
            .any(|r| r.event == DirectorEventKind::AtomEnded && r.atom_id == Some(1)),
        "expected AtomEnded (CLIENT UNPAUSE) for atom 1: {dir1:?}"
    );
    let w1_gets: Vec<&ClientHistoryRecord> = hist1
        .iter()
        .filter(|r| r.worker_id == 1 && r.cmd == "GET")
        .collect();
    assert_eq!(w1_gets.len(), 2);
    // GET during CLIENT PAUSE WRITE completes before SET k:pause_w (which waited for UNPAUSE).
    assert!(
        w1_gets[0].complete_us.unwrap() < w0_ops[4].complete_us.unwrap(),
        "GET during CLIENT PAUSE WRITE should complete before paused SET"
    );
    // GET during CLIENT PAUSE ALL completes only after pause expires (>= 1250ms).
    assert!(
        w1_gets[1].complete_us.unwrap() >= 1_250_000,
        "GET during CLIENT PAUSE ALL completed too early: {:?}",
        w1_gets[1]
    );

    // Pass 2: abrupt disconnect while blocked on BLPOP (verifying pool_blockers op_timeout_ms +
    // dead-blocked-client cleanup so subsequent RPUSH is NOT popped into closed socket).
    let pass2_dir = tmp.path().join("pass2");
    let pass2_ctl = tmp.path().join("ctl2");
    fs::create_dir_all(&pass2_dir).unwrap();
    let wl2 = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 202,
        suite: "m4_abrupt_disconnect_blocked".into(),
        timing: WorkloadTiming {
            start_ms: 20,
            fault_start_ms: 100,
            fault_stop_ms: 350,
            stop_time_ms: 450,
            drain_lead_ms: 50,
            op_timeout_ms: 1000,
            no_quiesce: true,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port,
            tls_port: None,
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 1500,
            wait_repl_connected: false,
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
            id: "ks_disc".into(),
            data_type: KeyDataType::List,
            prefix: "ldisc:".into(),
            count: 1,
            hot_key_bias_pct: 0,
            slot_spec: KeySlotSpec::Untagged,
        }],
        value_generators: BTreeMap::new(),
        command_templates: vec![CommandTemplate {
            id: "blpop_disc".into(),
            mode: TemplateMode::Single,
            mutates_state_hint: true,
            pipeline_eligible: false,
            argv: vec![
                ArgExpr::Lit {
                    val: "BLPOP".into(),
                },
                ArgExpr::Key {
                    keyspace: "ks_disc".into(),
                    bind: None,
                    same_slot_as: None,
                    distinct_from: None,
                },
                ArgExpr::Lit { val: "2".into() },
            ],
            watch_keys: Vec::new(),
            sub_commands: Vec::new(),
        }],
        worker_pools: vec![WorkerPoolSpec {
            pool_id: "pool_blockers".into(),
            count: 1,
            target: WorkerTargetPolicy::FixedNode {
                node_id: "n1".into(),
            },
            protocol: RespProtocolVersion::Resp2,
            tracking: ClientTrackingMode::Off,
            dbs: vec![0],
            db_switch_prob_pct: 0,
            pacing_us: RangeU64 {
                min: 20_000,
                max: 20_000,
            },
            pipeline: PipelineSpec {
                prob_pct: 0,
                min_depth: 2,
                max_depth: 2,
            },
            abrupt_disconnect: AbruptDisconnectSpec {
                prob_pct: 100,
                mechanism: DisconnectMechanism::CloseFin,
                delay_after_send_us: RangeU64 {
                    min: 30_000,
                    max: 50_000,
                },
            },
            op_timeout_ms: Some(4000),
            auth: None,
            use_tls: false,
            dynamic_multi: None,
            dynamic_eval: None,
            wire_framing: None,
            slow_reader: None,
            traffic_phases: Vec::new(),
            stateful_workflow: None,
            weights: vec![TemplateWeight {
                template_id: "blpop_disc".into(),
                weight: 10,
            }],
        }],
        observer_pools: Vec::new(),
        tls: None,
        tls_fault_pools: Vec::new(),
        explicit_worker_ops: None,
    };
    let wl2_path = pass2_dir.join("workload.json");
    fs::write(&wl2_path, serde_json::to_string_pretty(&wl2).unwrap()).unwrap();
    let status2 = Command::new(env!("CARGO_BIN_EXE_sim_client"))
        .args([
            "--workload",
            wl2_path.to_str().unwrap(),
            "--out-dir",
            pass2_dir.to_str().unwrap(),
            "--ctl-dir",
            pass2_ctl.to_str().unwrap(),
            "--simdisk-ctrl",
            "none",
        ])
        .status()
        .expect("run sim_client pass2");
    assert!(status2.success(), "sim_client pass2 failed: {status2}");

    let hist2: Vec<ClientHistoryRecord> = read_jsonl(&pass2_dir.join("client_history.jsonl"));
    let abrupt_cnt = hist2
        .iter()
        .filter(|r| {
            r.cmd == "BLPOP"
                && r.outcome == ClientOutcome::Unknown
                && r.error.as_deref() == Some("abrupt_disconnect_fin")
        })
        .count();
    assert!(
        abrupt_cnt >= 1,
        "expected >= 1 abrupt_disconnect_fin while blocked: {hist2:?}"
    );

    // Push to ldisc:0 after the abrupt disconnect and verify Valkey did NOT pop into dead client!
    let mut check_conn = TcpStream::connect(("127.0.0.1", port)).expect("connect check");
    let _ = check_conn.set_read_timeout(Some(Duration::from_secs(1)));
    assert_eq!(
        send_raw_resp(&mut check_conn, &["RPUSH", "ldisc:0", "survivor"]),
        RespValue::Int { val: 1 }
    );
    assert_eq!(
        send_raw_resp(&mut check_conn, &["LLEN", "ldisc:0"]),
        RespValue::Int { val: 1 }
    );
}

#[test]
fn live_valkey_dump_restore_all_types_and_wire_seq() {
    let Some(valkey_bin) = locate_live_valkey_server() else {
        return;
    };

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let out_dir = tmp.path().join("out");
    let ctl_dir = tmp.path().join("ctl");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&ctl_dir).unwrap();
    let trace_path = tmp.path().join("node_trace.jsonl");
    let port = pick_ephemeral_port();

    let child = Command::new(&valkey_bin)
        .args([
            "--port",
            &port.to_string(),
            "--bind",
            "127.0.0.1",
            "--dir",
            data_dir.to_str().unwrap(),
            "--save",
            "",
            "--appendonly",
            "no",
            "--loglevel",
            "warning",
        ])
        .env(ENV_NODE_ID, "n1")
        .env(ENV_BOOT_ID, "1")
        .env(ENV_TRACE_FILE, &trace_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live valkey-server");
    let _guard = ChildGuard(Some(child));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let pong = try_send_raw_resp(&mut s, &["PING"]);
            if matches!(pong, Some(RespValue::Status { ref val }) if val.as_bytes() == b"PONG") {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "live valkey-server failed to start"
        );
        thread::sleep(Duration::from_millis(20));
    }

    let mut setup = TcpStream::connect(("127.0.0.1", port)).expect("connect setup");
    let _ = setup.set_read_timeout(Some(Duration::from_secs(2)));
    assert_eq!(
        send_raw_resp(&mut setup, &["SET", "src_str:0", "hello_dump"]),
        RespValue::Status {
            val: ByteStr::from("OK")
        }
    );
    assert_eq!(
        send_raw_resp(&mut setup, &["HSET", "src_hash:0", "f1", "v1", "f2", "v2"]),
        RespValue::Int { val: 2 }
    );
    assert_eq!(
        send_raw_resp(
            &mut setup,
            &["HPEXPIRE", "src_hash:0", "60000", "FIELDS", "1", "f2"]
        ),
        RespValue::Array {
            elements: vec![RespValue::Int { val: 1 }]
        }
    );
    assert_eq!(
        send_raw_resp(&mut setup, &["RPUSH", "src_list:0", "a", "b", "c"]),
        RespValue::Int { val: 3 }
    );
    assert_eq!(
        send_raw_resp(
            &mut setup,
            &["ZADD", "src_zset:0", "1.5", "m1", "2.5", "m2"]
        ),
        RespValue::Int { val: 2 }
    );
    assert_eq!(
        send_raw_resp(&mut setup, &["XADD", "src_stream:0", "1-0", "k", "v"]),
        RespValue::Bulk {
            val: ByteStr::from("1-0")
        }
    );
    assert_eq!(
        send_raw_resp(&mut setup, &["XGROUP", "CREATE", "src_stream:0", "g1", "0"]),
        RespValue::Status {
            val: ByteStr::from("OK")
        }
    );
    assert_eq!(
        send_raw_resp(&mut setup, &["PFADD", "src_hll:0", "e0", "e1", "e2", "e3"]),
        RespValue::Int { val: 1 }
    );
    assert_eq!(
        send_raw_resp(&mut setup, &["SET", "dst_busy:0", "occupied"]),
        RespValue::Status {
            val: ByteStr::from("OK")
        }
    );
    drop(setup);

    let cases: [(&str, &str, &str, KeyDataType, bool); 8] = [
        ("str", "src_str:", "dst_str:", KeyDataType::String, true),
        ("hash", "src_hash:", "dst_hash:", KeyDataType::Hash, true),
        ("list", "src_list:", "dst_list:", KeyDataType::List, true),
        ("zset", "src_zset:", "dst_zset:", KeyDataType::ZSet, true),
        (
            "stream",
            "src_stream:",
            "dst_stream:",
            KeyDataType::Stream,
            true,
        ),
        ("hll", "src_hll:", "dst_hll:", KeyDataType::String, true),
        (
            "absent",
            "src_absent:",
            "dst_absent:",
            KeyDataType::String,
            true,
        ),
        ("busy", "src_str:", "dst_busy:", KeyDataType::String, false),
    ];

    let mut keyspaces = Vec::new();
    let mut templates = Vec::new();
    let mut pools = Vec::new();
    for (tag, src_pfx, dst_pfx, dtype, replace) in cases {
        let src_ks = format!("ks_src_{tag}");
        let dst_ks = format!("ks_dst_{tag}");
        keyspaces.push(KeyspaceSpec {
            id: src_ks.clone(),
            prefix: src_pfx.into(),
            count: 1,
            data_type: dtype,
            slot_spec: KeySlotSpec::Untagged,
            hot_key_bias_pct: 0,
        });
        keyspaces.push(KeyspaceSpec {
            id: dst_ks.clone(),
            prefix: dst_pfx.into(),
            count: 1,
            data_type: KeyDataType::Any,
            slot_spec: KeySlotSpec::Untagged,
            hot_key_bias_pct: 0,
        });
        let mut restore_args = vec![
            ArgExpr::Lit {
                val: "RESTORE".into(),
            },
            ArgExpr::Key {
                keyspace: dst_ks,
                bind: None,
                same_slot_as: None,
                distinct_from: None,
            },
            ArgExpr::Lit { val: "0".into() },
            ArgExpr::Lit {
                val: dst_schema::DUMP_PAYLOAD_PLACEHOLDER.into(),
            },
        ];
        if replace {
            restore_args.push(ArgExpr::Lit {
                val: "REPLACE".into(),
            });
        }
        let tpl_id = format!("dr_{tag}");
        templates.push(CommandTemplate {
            id: tpl_id.clone(),
            mode: TemplateMode::DumpRestore,
            mutates_state_hint: true,
            pipeline_eligible: false,
            argv: Vec::new(),
            watch_keys: Vec::new(),
            sub_commands: vec![
                vec![
                    ArgExpr::Lit { val: "DUMP".into() },
                    ArgExpr::Key {
                        keyspace: src_ks,
                        bind: None,
                        same_slot_as: None,
                        distinct_from: None,
                    },
                ],
                restore_args,
            ],
        });
        pools.push(WorkerPoolSpec {
            pool_id: format!("pool_{tag}"),
            count: 1,
            target: WorkerTargetPolicy::FixedNode {
                node_id: "n1".into(),
            },
            protocol: RespProtocolVersion::Resp2,
            tracking: ClientTrackingMode::Off,
            dbs: vec![0],
            db_switch_prob_pct: 0,
            pacing_us: RangeU64 {
                min: 30_000,
                max: 30_000,
            },
            pipeline: PipelineSpec {
                prob_pct: 0,
                min_depth: 2,
                max_depth: 2,
            },
            abrupt_disconnect: AbruptDisconnectSpec {
                prob_pct: 0,
                mechanism: DisconnectMechanism::CloseFin,
                delay_after_send_us: RangeU64 { min: 100, max: 200 },
            },
            op_timeout_ms: Some(1500),
            auth: None,
            use_tls: false,
            dynamic_multi: None,
            dynamic_eval: None,
            wire_framing: None,
            slow_reader: None,
            traffic_phases: Vec::new(),
            stateful_workflow: None,
            weights: vec![TemplateWeight {
                template_id: tpl_id,
                weight: 10,
            }],
        });
    }

    let wl = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 505,
        suite: "m5_dump_restore_loopback".into(),
        timing: WorkloadTiming {
            start_ms: 50,
            fault_start_ms: 100,
            fault_stop_ms: 450,
            stop_time_ms: 700,
            drain_lead_ms: 120,
            op_timeout_ms: 1500,
            no_quiesce: false,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port,
            tls_port: None,
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 2000,
            wait_repl_connected: false,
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
            value_bytes: 16,
            stop_on_oom: false,
            trigger_bgrewriteaof_min_bytes: None,
        },
        redirect_policy: RedirectPolicy {
            mode: RedirectMode::None,
            max_hops: 0,
            update_slot_table_on_moved: false,
            send_readonly_on_replica: false,
        },
        preexec_error_rules: PreExecErrorRules::default_v1(),
        keyspaces,
        value_generators: BTreeMap::new(),
        command_templates: templates,
        worker_pools: pools,
        observer_pools: Vec::new(),
        tls: None,
        tls_fault_pools: Vec::new(),
        explicit_worker_ops: None,
    };
    dst_schema::validate_workload(&wl).expect("valid M5 dump_restore loopback workload");
    let wl_path = out_dir.join("workload.json");
    fs::write(&wl_path, serde_json::to_string_pretty(&wl).unwrap()).unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_sim_client"))
        .args([
            "--workload",
            wl_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--ctl-dir",
            ctl_dir.to_str().unwrap(),
            "--simdisk-ctrl",
            "none",
        ])
        .status()
        .expect("run sim_client");
    assert!(status.success(), "sim_client failed: {status}");

    let hist: Vec<ClientHistoryRecord> = read_jsonl(&out_dir.join("client_history.jsonl"));
    // Verify absent key emitted DUMP -> Nil and zero RESTORE ops.
    assert!(hist.iter().any(|r| r.cmd == "DUMP"
        && r.args[0] == "src_absent:0"
        && r.reply == Some(RespValue::Nil)));
    assert!(!hist
        .iter()
        .any(|r| r.cmd == "RESTORE" && r.args[0] == "dst_absent:0"));

    // Verify busy key emitted RESTORE without REPLACE -> -BUSYKEY semantic error.
    assert!(hist.iter().any(|r| {
        r.cmd == "RESTORE"
            && r.args[0] == "dst_busy:0"
            && r.outcome == ClientOutcome::Ok
            && matches!(&r.reply, Some(RespValue::Error { code, .. }) if code == "BUSYKEY")
    }));

    // Verify every successful RESTORE immediately followed a DUMP on the same connection
    // with wire_seq == dump_wire_seq + 1 and exact node_trace attribution.
    let mut traced_restore: BTreeSet<(String, u64)> = BTreeSet::new();
    let node_trace: Vec<NodeTraceRecord> = read_jsonl(&trace_path);
    for rec in &node_trace {
        if let NodeTracePayload::Mutate(m) = &rec.payload {
            if m.cause == MutateCause::Client
                && m.argv
                    .first()
                    .is_some_and(|c| c.to_lossy_string().eq_ignore_ascii_case("RESTORE"))
            {
                if let (Some(cid), Some(ws)) = (&m.conn_id, m.wire_seq) {
                    traced_restore.insert((cid.clone(), ws));
                }
            }
        }
    }

    for dst_key in [
        "dst_str:0",
        "dst_hash:0",
        "dst_list:0",
        "dst_zset:0",
        "dst_stream:0",
        "dst_hll:0",
    ] {
        let rest_op = hist
            .iter()
            .find(|r| {
                r.cmd == "RESTORE"
                    && r.args[0] == dst_key
                    && r.reply
                        == Some(RespValue::Status {
                            val: ByteStr::from("OK"),
                        })
            })
            .unwrap_or_else(|| panic!("missing OK RESTORE for {dst_key}: {hist:?}"));
        let r_wseq = rest_op.wire_seq.expect("restore wire_seq");
        assert!(
            hist.iter().any(|d| d.cmd == "DUMP"
                && d.conn_id == rest_op.conn_id
                && d.wire_seq == Some(r_wseq - 1)
                && matches!(&d.reply, Some(RespValue::Bulk { val }) if val == &rest_op.args[2])),
            "RESTORE for {dst_key} must carry exact DUMP Bulk bytes at wire_seq-1"
        );
        assert!(
            traced_restore.contains(&(rest_op.conn_id.clone(), r_wseq)),
            "missing node_trace match for RESTORE {dst_key} ({}, wire_seq={r_wseq})",
            rest_op.conn_id
        );
    }

    // Verify restored state in live Valkey across all 6 data types + untouched busy key!
    let mut check = TcpStream::connect(("127.0.0.1", port)).expect("connect verify");
    let _ = check.set_read_timeout(Some(Duration::from_secs(2)));
    assert_eq!(
        send_raw_resp(&mut check, &["GET", "dst_str:0"]),
        RespValue::Bulk {
            val: ByteStr::from("hello_dump")
        }
    );
    assert_eq!(
        send_raw_resp(&mut check, &["HGET", "dst_hash:0", "f1"]),
        RespValue::Bulk {
            val: ByteStr::from("v1")
        }
    );
    assert_eq!(
        send_raw_resp(&mut check, &["HGET", "dst_hash:0", "f2"]),
        RespValue::Bulk {
            val: ByteStr::from("v2")
        }
    );
    match send_raw_resp(&mut check, &["HPTTL", "dst_hash:0", "FIELDS", "1", "f2"]) {
        RespValue::Array { elements } => match elements.first() {
            Some(RespValue::Int { val }) if *val > 0 => {}
            other => panic!("expected positive HPTTL for restored hash field f2, got {other:?}"),
        },
        other => panic!("unexpected HPTTL reply: {other:?}"),
    }
    assert_eq!(
        send_raw_resp(&mut check, &["LRANGE", "dst_list:0", "0", "-1"]),
        RespValue::Array {
            elements: vec![
                RespValue::Bulk {
                    val: ByteStr::from("a")
                },
                RespValue::Bulk {
                    val: ByteStr::from("b")
                },
                RespValue::Bulk {
                    val: ByteStr::from("c")
                },
            ]
        }
    );
    assert_eq!(
        send_raw_resp(
            &mut check,
            &["ZRANGE", "dst_zset:0", "0", "-1", "WITHSCORES"]
        ),
        RespValue::Array {
            elements: vec![
                RespValue::Bulk {
                    val: ByteStr::from("m1")
                },
                RespValue::Bulk {
                    val: ByteStr::from("1.5")
                },
                RespValue::Bulk {
                    val: ByteStr::from("m2")
                },
                RespValue::Bulk {
                    val: ByteStr::from("2.5")
                },
            ]
        }
    );
    assert_eq!(
        send_raw_resp(&mut check, &["XLEN", "dst_stream:0"]),
        RespValue::Int { val: 1 }
    );
    let xinfo = send_raw_resp(&mut check, &["XINFO", "GROUPS", "dst_stream:0"]);
    assert!(
        format!("{xinfo:?}").contains("g1"),
        "expected restored stream consumer group g1, got {xinfo:?}"
    );
    assert_eq!(
        send_raw_resp(&mut check, &["PFCOUNT", "dst_hll:0"]),
        RespValue::Int { val: 4 }
    );
    assert_eq!(
        send_raw_resp(&mut check, &["GET", "dst_busy:0"]),
        RespValue::Bulk {
            val: ByteStr::from("occupied")
        }
    );
    drop(check);
}

#[test]
fn live_valkey_tracking_arm_invalidation_and_pubsub_ack_delivery() {
    let Some(valkey_bin) = locate_live_valkey_server() else {
        return;
    };

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let out_dir = tmp.path().join("out");
    let ctl_dir = tmp.path().join("ctl");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&ctl_dir).unwrap();
    let trace_path = tmp.path().join("node_trace.jsonl");
    let port = pick_ephemeral_port();

    let child = Command::new(&valkey_bin)
        .args([
            "--port",
            &port.to_string(),
            "--bind",
            "127.0.0.1",
            "--dir",
            data_dir.to_str().unwrap(),
            "--save",
            "",
            "--appendonly",
            "no",
            "--hz",
            "100",
            "--loglevel",
            "warning",
        ])
        .env(ENV_NODE_ID, "n1")
        .env(ENV_BOOT_ID, "1")
        .env(ENV_TRACE_FILE, &trace_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live valkey-server");
    let _guard = ChildGuard(Some(child));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let pong = try_send_raw_resp(&mut s, &["PING"]);
            if matches!(pong, Some(RespValue::Status { ref val }) if val.as_bytes() == b"PONG") {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "live valkey-server failed to start"
        );
        thread::sleep(Duration::from_millis(20));
    }

    let wl = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 606,
        suite: "m6_side_effects_loopback".into(),
        timing: WorkloadTiming {
            start_ms: 80,
            fault_start_ms: 150,
            fault_stop_ms: 1200,
            stop_time_ms: 1550,
            drain_lead_ms: 250,
            op_timeout_ms: 1500,
            no_quiesce: false,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port,
            tls_port: None,
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 2000,
            wait_repl_connected: false,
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
            value_bytes: 16,
            stop_on_oom: false,
            trigger_bgrewriteaof_min_bytes: None,
        },
        redirect_policy: RedirectPolicy {
            mode: RedirectMode::None,
            max_hops: 0,
            update_slot_table_on_moved: false,
            send_readonly_on_replica: false,
        },
        preexec_error_rules: PreExecErrorRules::default_v1(),
        keyspaces: vec![
            KeyspaceSpec {
                id: "ks_str".into(),
                prefix: "s:".into(),
                count: 2,
                data_type: KeyDataType::String,
                slot_spec: KeySlotSpec::Untagged,
                hot_key_bias_pct: 0,
            },
            KeyspaceSpec {
                id: "ks_hash".into(),
                prefix: "h:".into(),
                count: 1,
                data_type: KeyDataType::Hash,
                slot_spec: KeySlotSpec::Untagged,
                hot_key_bias_pct: 0,
            },
        ],
        value_generators: BTreeMap::new(),
        command_templates: Vec::new(),
        worker_pools: Vec::new(),
        observer_pools: vec![
            ObserverPoolSpec::TrackingProbe {
                observer_id: "obs_trk_std".into(),
                target: EndpointSelector::Node {
                    node_id: "n1".into(),
                },
                mode: ClientTrackingMode::Standard,
                arm_interval_ms: 120,
                probe_keyspaces: vec!["ks_str".into(), "ks_hash".into()],
                prefixes: Vec::new(),
                noloop: false,
                optin: false,
            },
            ObserverPoolSpec::TrackingProbe {
                observer_id: "obs_trk_optin".into(),
                target: EndpointSelector::Node {
                    node_id: "n1".into(),
                },
                mode: ClientTrackingMode::Standard,
                arm_interval_ms: 120,
                probe_keyspaces: vec!["ks_str".into()],
                prefixes: Vec::new(),
                noloop: true,
                optin: true,
            },
            ObserverPoolSpec::TrackingProbe {
                observer_id: "obs_trk_bcast".into(),
                target: EndpointSelector::Node {
                    node_id: "n1".into(),
                },
                mode: ClientTrackingMode::Bcast,
                arm_interval_ms: 0,
                probe_keyspaces: Vec::new(),
                prefixes: vec!["s:".into(), "h:".into()],
                noloop: false,
                optin: false,
            },
            ObserverPoolSpec::PubSub {
                observer_id: "obs_ps_r2".into(),
                target: EndpointSelector::Node {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp2,
                patterns: vec!["ch:*".into()],
                channels: vec!["ch:0".into(), "ch:1".into()],
                sharded_channels: vec!["sch:0".into()],
            },
            ObserverPoolSpec::PubSub {
                observer_id: "obs_ps_r3".into(),
                target: EndpointSelector::Node {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp3,
                patterns: vec!["ch:*".into()],
                channels: vec!["ch:0".into()],
                sharded_channels: vec!["sch:0".into()],
            },
        ],
        tls: None,
        tls_fault_pools: Vec::new(),
        explicit_worker_ops: Some(vec![ExplicitWorkerScript {
            worker_id: 0,
            target_node: "n1".into(),
            protocol: RespProtocolVersion::Resp2,
            tracking: ClientTrackingMode::Off,
            steps: vec![
                // Wait for observers to connect, subscribe, and arm initial keys.
                ExplicitOpStep::WaitUntilUs { t_us: 260_000 },
                // SET, DEL, unmatched prefix key, and volatile string PEXPIRE.
                ExplicitOpStep::Single {
                    argv: vec!["SET".into(), "s:0".into(), "v1".into()],
                    mutates_hint: true,
                },
                ExplicitOpStep::Single {
                    argv: vec!["SET".into(), "other:0".into(), "ignored".into()],
                    mutates_hint: true,
                },
                ExplicitOpStep::Single {
                    argv: vec!["DEL".into(), "s:0".into()],
                    mutates_hint: true,
                },
                ExplicitOpStep::Single {
                    argv: vec![
                        "SET".into(),
                        "s:1".into(),
                        "exp".into(),
                        "PX".into(),
                        "120".into(),
                    ],
                    mutates_hint: true,
                },
                // Hash field expiration (HSETEX PX 120 -> HDEL field expiry).
                ExplicitOpStep::Single {
                    argv: vec![
                        "HSETEX".into(),
                        "h:0".into(),
                        "PX".into(),
                        "120".into(),
                        "FIELDS".into(),
                        "1".into(),
                        "f:0".into(),
                        "hv".into(),
                    ],
                    mutates_hint: true,
                },
                // Ordered PUBLISH and SPUBLISH bursts.
                ExplicitOpStep::Single {
                    argv: vec!["PUBLISH".into(), "ch:0".into(), "ps:0:1".into()],
                    mutates_hint: false,
                },
                ExplicitOpStep::Single {
                    argv: vec!["PUBLISH".into(), "ch:0".into(), "ps:0:2".into()],
                    mutates_hint: false,
                },
                ExplicitOpStep::Single {
                    argv: vec!["PUBLISH".into(), "ch:1".into(), "ps:0:3".into()],
                    mutates_hint: false,
                },
                ExplicitOpStep::Single {
                    argv: vec!["SPUBLISH".into(), "sch:0".into(), "sps:0:1".into()],
                    mutates_hint: false,
                },
                ExplicitOpStep::Single {
                    argv: vec!["SPUBLISH".into(), "sch:0".into(), "sps:0:2".into()],
                    mutates_hint: false,
                },
                // Wait for PX 120 expiry + re-arming, then FLUSHDB and FLUSHALL.
                ExplicitOpStep::WaitUntilUs { t_us: 620_000 },
                ExplicitOpStep::Single {
                    argv: vec!["FLUSHDB".into()],
                    mutates_hint: true,
                },
                ExplicitOpStep::WaitUntilUs { t_us: 820_000 },
                ExplicitOpStep::Single {
                    argv: vec!["FLUSHALL".into()],
                    mutates_hint: true,
                },
                // Force-disconnect PubSub observer connections to exercise ObserverDisconnect.
                ExplicitOpStep::WaitUntilUs { t_us: 960_000 },
                ExplicitOpStep::Single {
                    argv: vec![
                        "CLIENT".into(),
                        "KILL".into(),
                        "TYPE".into(),
                        "pubsub".into(),
                    ],
                    mutates_hint: false,
                },
            ],
        }]),
    };
    dst_schema::validate_workload(&wl).expect("valid M6 loopback workload");
    let wl_path = out_dir.join("workload.json");
    fs::write(&wl_path, serde_json::to_string_pretty(&wl).unwrap()).unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_sim_client"))
        .args([
            "--workload",
            wl_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--ctl-dir",
            ctl_dir.to_str().unwrap(),
            "--simdisk-ctrl",
            "none",
        ])
        .status()
        .expect("run sim_client");
    assert!(status.success(), "sim_client failed: {status}");

    let ses: Vec<SideEffectRecord> = read_jsonl(&out_dir.join("side_effects.jsonl"));

    // 1. Standard, OPTIN, and BCAST PREFIX TrackingArm records emitted.
    assert!(ses.iter().any(|r| r.observer_id == "obs_trk_std"
        && matches!(
            &r.kind,
            SideEffectKind::TrackingArm {
                mode: TrackingInvalidationMode::Standard,
                db: 0,
                keys,
                prefixes,
                noloop: false,
                optin: false,
            } if keys.contains(&ByteStr::from("s:0"))
                && keys.contains(&ByteStr::from("h:0"))
                && prefixes.is_empty()
        )));
    assert!(ses.iter().any(|r| r.observer_id == "obs_trk_optin"
        && matches!(
            &r.kind,
            SideEffectKind::TrackingArm {
                mode: TrackingInvalidationMode::Standard,
                keys,
                noloop: true,
                optin: true,
                ..
            } if keys.contains(&ByteStr::from("s:0"))
        )));
    assert!(ses.iter().any(|r| r.observer_id == "obs_trk_bcast"
        && matches!(
            &r.kind,
            SideEffectKind::TrackingArm {
                mode: TrackingInvalidationMode::Bcast,
                prefixes,
                noloop: false,
                optin: false,
                ..
            } if prefixes == &vec![ByteStr::from("s:"), ByteStr::from("h:")]
        )));

    // 2. TrackingInvalidation received across Standard, OPTIN, and BCAST (including s:0, h:0,
    //    and flush: true from FLUSHDB/FLUSHALL, while BCAST ignores unmatched `other:0`).
    let bcast_keys: Vec<ByteStr> = ses
        .iter()
        .filter(|r| r.observer_id == "obs_trk_bcast")
        .filter_map(|r| match &r.kind {
            SideEffectKind::TrackingInvalidation { keys: Some(ks), .. } => Some(ks.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(bcast_keys.contains(&ByteStr::from("s:0")));
    assert!(bcast_keys.contains(&ByteStr::from("s:1")));
    assert!(bcast_keys.contains(&ByteStr::from("h:0")));
    assert!(
        !bcast_keys.contains(&ByteStr::from("other:0")),
        "BCAST PREFIX s:/h: must not invalidate other:0: {bcast_keys:?}"
    );
    assert!(ses.iter().any(|r| r.observer_id == "obs_trk_optin"
        && matches!(
            &r.kind,
            SideEffectKind::TrackingInvalidation {
                keys: Some(ks), ..
            } if ks.contains(&ByteStr::from("s:0"))
        )));
    let std_flushes = ses
        .iter()
        .filter(|r| {
            r.observer_id == "obs_trk_std"
                && matches!(
                    &r.kind,
                    SideEffectKind::TrackingInvalidation { flush: true, .. }
                )
        })
        .count();
    assert!(
        std_flushes >= 2,
        "expected >= 2 flush invalidations (FLUSHDB + FLUSHALL) on obs_trk_std, got {std_flushes}"
    );

    // 3. PubSubSubscribeAck emitted for both RESP2 and RESP3 across SUBSCRIBE/PSUBSCRIBE/SSUBSCRIBE.
    for obs_id in ["obs_ps_r2", "obs_ps_r3"] {
        assert!(ses.iter().any(|r| r.observer_id == obs_id
            && matches!(
                &r.kind,
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Message,
                    target,
                } if target == "ch:0"
            )));
        assert!(ses.iter().any(|r| r.observer_id == obs_id
            && matches!(
                &r.kind,
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Pmessage,
                    target,
                } if target == "ch:*"
            )));
        assert!(ses.iter().any(|r| r.observer_id == obs_id
            && matches!(
                &r.kind,
                SideEffectKind::PubSubSubscribeAck {
                    sub_kind: PubSubSubKind::Smessage,
                    target,
                } if target == "sch:0"
            )));

        // Strict FIFO delivery for PUBLISH ch:0 and SPUBLISH sch:0.
        let ch0_msgs: Vec<String> = ses
            .iter()
            .filter(|r| r.observer_id == obs_id)
            .filter_map(|r| match &r.kind {
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Message,
                    channel,
                    payload,
                    ..
                } if channel == "ch:0" => Some(payload.to_lossy_string()),
                _ => None,
            })
            .collect();
        assert_eq!(ch0_msgs, vec!["ps:0:1", "ps:0:2"], "obs={obs_id}");

        let sch0_msgs: Vec<String> = ses
            .iter()
            .filter(|r| r.observer_id == obs_id)
            .filter_map(|r| match &r.kind {
                SideEffectKind::PubSub {
                    sub_kind: PubSubSubKind::Smessage,
                    channel,
                    payload,
                    ..
                } if channel == "sch:0" => Some(payload.to_lossy_string()),
                _ => None,
            })
            .collect();
        assert_eq!(sch0_msgs, vec!["sps:0:1", "sps:0:2"], "obs={obs_id}");
    }

    // 4. ObserverDisconnect emitted when CLIENT KILL TYPE pubsub drops PubSub observers.
    assert!(ses.iter().any(|r| r.observer_id == "obs_ps_r2"
        && matches!(&r.kind, SideEffectKind::ObserverDisconnect { .. })));
    assert!(ses.iter().any(|r| r.observer_id == "obs_ps_r3"
        && matches!(&r.kind, SideEffectKind::ObserverDisconnect { .. })));
}

#[test]
fn m7_multi_user_acl_auth_permissions_and_wire_seq_alignment() {
    let Some(valkey_bin) = locate_live_valkey_server() else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    let out_dir = tmp.path().join("out");
    let ctl_dir = tmp.path().join("ctl");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&ctl_dir).unwrap();

    // Seed initial users.acl inside data_dir so Valkey boots cleanly with relative `--aclfile users.acl`.
    let acl_path = data_dir.join("users.acl");
    fs::write(&acl_path, "user default on nopass ~* &* +@all\n").unwrap();

    let trace_path = tmp.path().join("node_trace.jsonl");
    let port = pick_ephemeral_port();

    let child = Command::new(&valkey_bin)
        .args([
            "--port",
            &port.to_string(),
            "--bind",
            "127.0.0.1",
            "--dir",
            data_dir.to_str().unwrap(),
            "--aclfile",
            "users.acl",
            "--save",
            "",
            "--appendonly",
            "no",
            "--hz",
            "100",
            "--loglevel",
            "warning",
        ])
        .env(ENV_NODE_ID, "n1")
        .env(ENV_BOOT_ID, "1")
        .env(ENV_TRACE_FILE, &trace_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live valkey-server with --aclfile");
    let _guard = ChildGuard(Some(child));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let pong = try_send_raw_resp(&mut s, &["PING"]);
            if matches!(pong, Some(RespValue::Status { ref val }) if val.as_bytes() == b"PONG") {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "live valkey-server with --aclfile failed to start"
        );
        thread::sleep(Duration::from_millis(20));
    }

    let fn_code = "#!lua name=m7lib\nserver.register_function('m7_set', function(keys, args) return server.call('SET', keys[1], args[1]) end)";
    let init_cmd = |argv: &[&str]| InitCmdSpec {
        target: EndpointSelector::Node {
            node_id: "n1".into(),
        },
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        reapply_on_run_id_change: false,
    };

    let mut value_generators = BTreeMap::new();
    value_generators.insert(
        "v_str".into(),
        ValueGenSpec::TaggedAscii {
            min_bytes: 12,
            max_bytes: 20,
        },
    );

    let key_s = |bind: Option<&str>| ArgExpr::Key {
        keyspace: "ks_str".into(),
        bind: bind.map(str::to_owned),
        same_slot_as: None,
        distinct_from: None,
    };
    let key_h = |bind: Option<&str>| ArgExpr::Key {
        keyspace: "ks_hash".into(),
        bind: bind.map(str::to_owned),
        same_slot_as: None,
        distinct_from: None,
    };
    let lit = |s: &str| ArgExpr::Lit { val: s.into() };

    let wl = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 707,
        suite: "m7_acl_loopback".into(),
        timing: WorkloadTiming {
            start_ms: 150,
            fault_start_ms: 300,
            fault_stop_ms: 1500,
            stop_time_ms: 1850,
            drain_lead_ms: 250,
            op_timeout_ms: 1500,
            no_quiesce: false,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port,
            tls_port: None,
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 2000,
            wait_repl_connected: false,
            wait_cluster_ok: false,
            init_commands: vec![
                init_cmd(&["FUNCTION", "LOAD", "REPLACE", fn_code]),
                init_cmd(&[
                    "ACL", "SETUSER", "rw_user", "on", ">rwpass", "~*", "&*", "+@all",
                ]),
                init_cmd(&[
                    "ACL",
                    "SETUSER",
                    "ro_user",
                    "on",
                    ">ropass",
                    "~*",
                    "&*",
                    "+@read",
                    "-@write",
                    "+@transaction",
                    "+ping",
                    "+select",
                    "+hello",
                ]),
                init_cmd(&[
                    "ACL",
                    "SETUSER",
                    "key_user",
                    "on",
                    ">keypass",
                    "~s:*",
                    "&ch:*",
                    "+@read",
                    "+@write",
                    "+@transaction",
                    "+publish",
                    "-@dangerous",
                    "-@admin",
                    "+ping",
                    "+select",
                    "+hello",
                ]),
                init_cmd(&["ACL", "SAVE"]),
            ],
        },
        preload: PreloadSpec {
            enabled: true,
            target_node: "n1".into(),
            db: 0,
            key_prefix: "s:".into(),
            key_count: 2,
            hash_tag_mode: PreloadHashTagMode::None,
            value_bytes: 16,
            stop_on_oom: false,
            trigger_bgrewriteaof_min_bytes: None,
        },
        redirect_policy: RedirectPolicy {
            mode: RedirectMode::None,
            max_hops: 0,
            update_slot_table_on_moved: false,
            send_readonly_on_replica: false,
        },
        preexec_error_rules: PreExecErrorRules::default_v1(),
        keyspaces: vec![
            KeyspaceSpec {
                id: "ks_str".into(),
                prefix: "s:".into(),
                count: 3,
                data_type: KeyDataType::String,
                slot_spec: KeySlotSpec::Untagged,
                hot_key_bias_pct: 0,
            },
            KeyspaceSpec {
                id: "ks_hash".into(),
                prefix: "h:".into(),
                count: 2,
                data_type: KeyDataType::Hash,
                slot_spec: KeySlotSpec::Untagged,
                hot_key_bias_pct: 0,
            },
        ],
        value_generators,
        command_templates: vec![
            CommandTemplate {
                id: "set_s".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: true,
                pipeline_eligible: true,
                argv: vec![
                    lit("SET"),
                    key_s(None),
                    ArgExpr::Val {
                        gen: "v_str".into(),
                    },
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "get_s".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: true,
                argv: vec![lit("GET"), key_s(None)],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "hset_h".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: true,
                pipeline_eligible: true,
                argv: vec![
                    lit("HSET"),
                    key_h(None),
                    lit("f0"),
                    ArgExpr::Val {
                        gen: "v_str".into(),
                    },
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "multi_set_s".into(),
                mode: TemplateMode::MultiExec,
                mutates_state_hint: true,
                pipeline_eligible: false,
                argv: Vec::new(),
                watch_keys: Vec::new(),
                sub_commands: vec![vec![
                    lit("SET"),
                    key_s(None),
                    ArgExpr::Val {
                        gen: "v_str".into(),
                    },
                ]],
            },
            CommandTemplate {
                id: "multi_hset_h".into(),
                mode: TemplateMode::MultiExec,
                mutates_state_hint: true,
                pipeline_eligible: false,
                argv: Vec::new(),
                watch_keys: Vec::new(),
                sub_commands: vec![vec![
                    lit("HSET"),
                    key_h(None),
                    lit("f0"),
                    ArgExpr::Val {
                        gen: "v_str".into(),
                    },
                ]],
            },
            CommandTemplate {
                id: "eval_set_s".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: true,
                pipeline_eligible: false,
                argv: vec![
                    lit("EVAL"),
                    lit("return server.call('SET', KEYS[1], ARGV[1])"),
                    lit("1"),
                    key_s(None),
                    ArgExpr::Val {
                        gen: "v_str".into(),
                    },
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "eval_hset_h".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: true,
                pipeline_eligible: false,
                argv: vec![
                    lit("EVAL"),
                    lit("return server.call('HSET', KEYS[1], 'f0', ARGV[1])"),
                    lit("1"),
                    key_h(None),
                    ArgExpr::Val {
                        gen: "v_str".into(),
                    },
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "fcall_set_s".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: true,
                pipeline_eligible: false,
                argv: vec![
                    lit("FCALL"),
                    lit("m7_set"),
                    lit("1"),
                    key_s(None),
                    ArgExpr::Val {
                        gen: "v_str".into(),
                    },
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "fcall_set_h".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: true,
                pipeline_eligible: false,
                argv: vec![
                    lit("FCALL"),
                    lit("m7_set"),
                    lit("1"),
                    key_h(None),
                    ArgExpr::Val {
                        gen: "v_str".into(),
                    },
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "pub_allowed".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: true,
                argv: vec![lit("PUBLISH"), lit("ch:0"), lit("msg")],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "pub_denied".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: true,
                argv: vec![lit("PUBLISH"), lit("other:0"), lit("msg")],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "acl_set_dyn".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: false,
                argv: vec![
                    lit("ACL"),
                    lit("SETUSER"),
                    lit("dyn_user"),
                    lit("on"),
                    lit(">dynpass"),
                    lit("~s:*"),
                    lit("+@read"),
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "acl_save".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: false,
                argv: vec![lit("ACL"), lit("SAVE")],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "acl_revoke_ro".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: false,
                argv: vec![lit("ACL"), lit("SETUSER"), lit("ro_user"), lit("off")],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "acl_restore_ro".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: false,
                argv: vec![lit("ACL"), lit("SETUSER"), lit("ro_user"), lit("on")],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "acl_load".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: false,
                argv: vec![lit("ACL"), lit("LOAD")],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
        ],
        worker_pools: vec![
            WorkerPoolSpec {
                pool_id: "pool_admin_rw".into(),
                count: 1,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp3,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 20_000,
                    max: 30_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: None,
                auth: Some(WorkerAuthSpec {
                    username: "rw_user".into(),
                    password: "rwpass".into(),
                }),
                use_tls: false,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: vec![
                    TemplateWeight {
                        template_id: "set_s".into(),
                        weight: 25,
                    },
                    TemplateWeight {
                        template_id: "hset_h".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "acl_set_dyn".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "acl_save".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "acl_revoke_ro".into(),
                        weight: 8,
                    },
                    TemplateWeight {
                        template_id: "acl_restore_ro".into(),
                        weight: 12,
                    },
                    TemplateWeight {
                        template_id: "acl_load".into(),
                        weight: 15,
                    },
                ],
            },
            WorkerPoolSpec {
                pool_id: "pool_ro".into(),
                count: 1,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 15_000,
                    max: 25_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: None,
                auth: Some(WorkerAuthSpec {
                    username: "ro_user".into(),
                    password: "ropass".into(),
                }),
                use_tls: false,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: vec![
                    TemplateWeight {
                        template_id: "get_s".into(),
                        weight: 30,
                    },
                    TemplateWeight {
                        template_id: "set_s".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "multi_set_s".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "eval_set_s".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "fcall_set_s".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "pub_allowed".into(),
                        weight: 10,
                    },
                ],
            },
            WorkerPoolSpec {
                pool_id: "pool_key".into(),
                count: 1,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp3,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 15_000,
                    max: 25_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: None,
                auth: Some(WorkerAuthSpec {
                    username: "key_user".into(),
                    password: "keypass".into(),
                }),
                use_tls: false,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: vec![
                    TemplateWeight {
                        template_id: "set_s".into(),
                        weight: 25,
                    },
                    TemplateWeight {
                        template_id: "hset_h".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "multi_hset_h".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "eval_hset_h".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "fcall_set_h".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "pub_allowed".into(),
                        weight: 10,
                    },
                    TemplateWeight {
                        template_id: "pub_denied".into(),
                        weight: 10,
                    },
                ],
            },
        ],
        observer_pools: Vec::new(),
        tls: None,
        tls_fault_pools: Vec::new(),
        explicit_worker_ops: None,
    };

    dst_schema::validate_workload(&wl).expect("valid M7 ACL loopback workload");
    let wl_path = out_dir.join("workload.json");
    fs::write(&wl_path, serde_json::to_string_pretty(&wl).unwrap()).unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_sim_client"))
        .args([
            "--workload",
            wl_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--ctl-dir",
            ctl_dir.to_str().unwrap(),
            "--simdisk-ctrl",
            "none",
        ])
        .status()
        .expect("run sim_client");
    assert!(status.success(), "sim_client failed: {status}");

    // (b) ACL SAVE persisted users.acl on disk.
    let saved_acl = fs::read_to_string(&acl_path).expect("read users.acl");
    for user in [
        "user default",
        "user rw_user",
        "user ro_user",
        "user key_user",
    ] {
        assert!(
            saved_acl.contains(user),
            "users.acl missing `{user}`:\n{saved_acl}"
        );
    }

    let ops: Vec<ClientHistoryRecord> = read_jsonl(&out_dir.join("client_history.jsonl"));
    // Worker 0 = rw_user, Worker 1 = ro_user, Worker 2 = key_user.
    let rw_ops: Vec<&ClientHistoryRecord> = ops.iter().filter(|o| o.worker_id == 0).collect();
    let ro_ops: Vec<&ClientHistoryRecord> = ops.iter().filter(|o| o.worker_id == 1).collect();
    let key_ops: Vec<&ClientHistoryRecord> = ops.iter().filter(|o| o.worker_id == 2).collect();

    assert!(
        rw_ops
            .iter()
            .any(|o| o.cmd == "SET" && o.outcome == ClientOutcome::Ok),
        "rw_user should succeed on SET"
    );
    assert!(
        rw_ops.iter().any(|o| o.cmd == "ACL"
            && o.args.first().map(|a| a.as_bytes()) == Some(b"SAVE")
            && o.outcome == ClientOutcome::Ok),
        "rw_user should succeed on ACL SAVE"
    );
    assert!(
        rw_ops.iter().any(|o| o.cmd == "ACL"
            && o.args.first().map(|a| a.as_bytes()) == Some(b"LOAD")
            && o.outcome == ClientOutcome::Ok),
        "rw_user should succeed on ACL LOAD"
    );

    // (c) ro_user: GET succeeds, while SET/MULTI/EVAL/FCALL/PUBLISH get preexec NOPERM/EXECABORT.
    assert!(
        ro_ops
            .iter()
            .any(|o| o.cmd == "GET" && o.outcome == ClientOutcome::Ok),
        "ro_user should succeed on GET"
    );
    for denied_cmd in ["SET", "MULTI", "EVAL", "FCALL", "PUBLISH"] {
        assert!(
            ro_ops.iter().any(|o| {
                o.cmd == denied_cmd
                    && o.outcome == ClientOutcome::Failed
                    && o.error
                        .as_deref()
                        .is_some_and(|e| e == "preexec:NOPERM" || e == "preexec:EXECABORT")
            }),
            "ro_user should get preexec NOPERM/EXECABORT on `{denied_cmd}`; ops={ro_ops:?}"
        );
    }

    // (c) key_user: SET on s:* and PUBLISH on ch:0 succeed; HSET/MULTI/EVAL/FCALL on h:* and
    // PUBLISH on other:0 get preexec NOPERM/EXECABORT.
    assert!(
        key_ops
            .iter()
            .any(|o| o.cmd == "SET" && o.outcome == ClientOutcome::Ok),
        "key_user should succeed on SET s:*"
    );
    assert!(
        key_ops.iter().any(|o| {
            o.cmd == "PUBLISH"
                && o.args.first().map(|a| a.as_bytes()) == Some(b"ch:0")
                && o.outcome == ClientOutcome::Ok
        }),
        "key_user should succeed on PUBLISH ch:0"
    );
    for denied_cmd in ["HSET", "MULTI", "EVAL", "FCALL", "PUBLISH"] {
        assert!(
            key_ops.iter().any(|o| {
                o.cmd == denied_cmd
                    && o.outcome == ClientOutcome::Failed
                    && o.error
                        .as_deref()
                        .is_some_and(|e| e == "preexec:NOPERM" || e == "preexec:EXECABORT")
            }),
            "key_user should get preexec NOPERM/EXECABORT on `{denied_cmd}`; ops={key_ops:?}"
        );
    }

    // (d) Dynamic revocation + ACL LOAD recovery: ro_user reconnects cleanly if disconnected and
    // completes GET ops after an ACL LOAD.
    if let Some(first_load_us) = rw_ops
        .iter()
        .filter(|o| {
            o.cmd == "ACL"
                && o.args.first().map(|a| a.as_bytes()) == Some(b"LOAD")
                && o.outcome == ClientOutcome::Ok
        })
        .filter_map(|o| o.complete_us)
        .min()
    {
        assert!(
            ro_ops.iter().any(|o| {
                o.cmd == "GET"
                    && o.outcome == ClientOutcome::Ok
                    && o.complete_us.is_some_and(|t| t >= first_load_us)
            }),
            "ro_user should continue completing GET ops after ACL LOAD"
        );
    }

    // (e) Exact (conn_id, wire_seq) trace alignment between client_history.jsonl and
    // node_trace.jsonl for authenticated workers, and zero mutations for NOPERM/EXECABORT ops.
    let traces: Vec<NodeTraceRecord> = read_jsonl(&trace_path);
    let mut op_by_conn_seq: BTreeMap<(&str, u64), &ClientHistoryRecord> = BTreeMap::new();
    let mut failed_noperm_keys: BTreeSet<(&str, u64)> = BTreeSet::new();
    let mut auth_conn_ids: BTreeSet<&str> = BTreeSet::new();
    for op in &ops {
        if let Some(ws) = op.wire_seq {
            op_by_conn_seq.insert((op.conn_id.as_str(), ws), op);
            if op.worker_id <= 2 {
                auth_conn_ids.insert(op.conn_id.as_str());
            }
            if op.outcome == ClientOutcome::Failed
                && op
                    .error
                    .as_deref()
                    .is_some_and(|e| e == "preexec:NOPERM" || e == "preexec:EXECABORT")
            {
                failed_noperm_keys.insert((op.conn_id.as_str(), ws));
            }
        }
    }

    let mut matched_auth_mutates = 0usize;
    for rec in &traces {
        if let NodeTracePayload::Mutate(m) = &rec.payload {
            if m.cause != MutateCause::Client {
                continue;
            }
            let (Some(cid), Some(ws)) = (m.conn_id.as_deref(), m.wire_seq) else {
                continue;
            };
            assert!(
                !failed_noperm_keys.contains(&(cid, ws)),
                "preexec NOPERM/EXECABORT op ({cid}, {ws}) leaked a mutation: {rec:?}"
            );
            if auth_conn_ids.contains(cid) {
                let op = op_by_conn_seq.get(&(cid, ws)).unwrap_or_else(|| {
                    panic!(
                        "authenticated worker mutate ({cid}, {ws}) missing from client_history (wire_seq drift!)"
                    )
                });
                assert_ne!(
                    op.outcome,
                    ClientOutcome::Failed,
                    "failed op ({cid}, {ws}) should not mutate: {op:?}"
                );
                matched_auth_mutates += 1;
            }
        }
    }
    assert!(
        matched_auth_mutates >= 5,
        "expected >= 5 wire_seq-aligned mutations from authenticated workers, got {matched_auth_mutates}"
    );
}

/// Live M8 loopback test exercising pure-Rust `rustls` mTLS workers (RESP2 + RESP3,
/// large multi-record payloads, pipelining, MULTI, EVAL, abrupt FIN), all 6 raw-TCP
/// adversarial `TlsFaultKind` attacker modes, hot `CONFIG SET tls-cert-file` rotation,
/// exact `(conn_id, wire_seq)` trace alignment, and `EventLoopState` trace emission.
#[test]
fn m8_tls_rustls_mtls_and_adversarial_fault_pools() {
    let Some(valkey_bin) = locate_live_valkey_server() else {
        return;
    };

    let certs_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .join("suites")
        .join("certs");
    let ca_crt = certs_dir.join("ca.crt");
    let server_crt = certs_dir.join("server.crt");
    let server_key = certs_dir.join("server.key");
    let server2_crt = certs_dir.join("server2.crt");
    let server2_key = certs_dir.join("server2.key");
    let client_crt = certs_dir.join("client.crt");
    let client_key = certs_dir.join("client.key");
    assert!(ca_crt.exists(), "missing test CA cert {}", ca_crt.display());

    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let out_dir = tmp.path().join("out");
    let ctl_dir = tmp.path().join("ctl");
    fs::create_dir_all(&data_dir).unwrap();
    let trace_path = tmp.path().join("node_trace.jsonl");

    let tcp_port = pick_ephemeral_port();
    let tls_port = pick_ephemeral_port();

    let child = Command::new(&valkey_bin)
        .args([
            "--bind",
            "127.0.0.1",
            "--port",
            &tcp_port.to_string(),
            "--tls-port",
            &tls_port.to_string(),
            "--tls-cert-file",
            server_crt.to_str().unwrap(),
            "--tls-key-file",
            server_key.to_str().unwrap(),
            "--tls-ca-cert-file",
            ca_crt.to_str().unwrap(),
            "--tls-auth-clients",
            "yes",
            "--io-threads",
            "2",
            "--io-threads-do-reads",
            "yes",
            "--protected-mode",
            "no",
            "--save",
            "",
            "--appendonly",
            "no",
            "--dir",
            data_dir.to_str().unwrap(),
            "--hz",
            "100",
            "--loglevel",
            "warning",
        ])
        .env(ENV_NODE_ID, "n1")
        .env(ENV_BOOT_ID, "1")
        .env(ENV_TRACE_FILE, &trace_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live valkey-server with --tls-port");
    let _guard = ChildGuard(Some(child));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", tcp_port)) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let pong = try_send_raw_resp(&mut s, &["PING"]);
            if matches!(pong, Some(RespValue::Status { ref val }) if val.as_bytes() == b"PONG") {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "live valkey-server with --tls-port failed to start"
        );
        thread::sleep(Duration::from_millis(20));
    }

    let mut value_generators = BTreeMap::new();
    value_generators.insert(
        "v_small".into(),
        ValueGenSpec::TaggedAscii {
            min_bytes: 32,
            max_bytes: 128,
        },
    );
    value_generators.insert(
        "v_large".into(),
        ValueGenSpec::TaggedAscii {
            min_bytes: 8192,
            max_bytes: 16384,
        },
    );

    let key_s = || ArgExpr::Key {
        keyspace: "ks_tls".into(),
        bind: None,
        same_slot_as: None,
        distinct_from: None,
    };
    let lit = |s: &str| ArgExpr::Lit { val: s.into() };

    let wl = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 808,
        suite: "m8_tls_loopback".into(),
        timing: WorkloadTiming {
            start_ms: 150,
            fault_start_ms: 300,
            fault_stop_ms: 1500,
            stop_time_ms: 2100,
            drain_lead_ms: 300,
            op_timeout_ms: 1500,
            no_quiesce: false,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port: tcp_port,
            tls_port: Some(tls_port),
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 2000,
            wait_repl_connected: false,
            wait_cluster_ok: false,
            init_commands: Vec::new(),
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: "n1".into(),
            db: 0,
            key_prefix: "pre:".into(),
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
            id: "ks_tls".into(),
            data_type: KeyDataType::String,
            prefix: "tls:".into(),
            count: 16,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        }],
        value_generators,
        command_templates: vec![
            CommandTemplate {
                id: "set_large".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: true,
                pipeline_eligible: true,
                argv: vec![
                    lit("SET"),
                    key_s(),
                    ArgExpr::Val {
                        gen: "v_large".into(),
                    },
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "get_k".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: true,
                argv: vec![lit("GET"), key_s()],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
            CommandTemplate {
                id: "multi_set".into(),
                mode: TemplateMode::MultiExec,
                mutates_state_hint: true,
                pipeline_eligible: false,
                argv: Vec::new(),
                watch_keys: Vec::new(),
                sub_commands: vec![vec![
                    lit("SET"),
                    key_s(),
                    ArgExpr::Val {
                        gen: "v_small".into(),
                    },
                ]],
            },
            CommandTemplate {
                id: "eval_set".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: true,
                pipeline_eligible: false,
                argv: vec![
                    lit("EVAL"),
                    lit("return server.call('SET', KEYS[1], ARGV[1])"),
                    lit("1"),
                    key_s(),
                    ArgExpr::Val {
                        gen: "v_small".into(),
                    },
                ],
                watch_keys: Vec::new(),
                sub_commands: Vec::new(),
            },
        ],
        worker_pools: vec![
            WorkerPoolSpec {
                pool_id: "tls_resp3".into(),
                count: 2,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp3,
                tracking: ClientTrackingMode::Standard,
                dbs: vec![0, 1],
                db_switch_prob_pct: 10,
                pacing_us: RangeU64 {
                    min: 10_000,
                    max: 25_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 35,
                    min_depth: 2,
                    max_depth: 4,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 10,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 5_000 },
                },
                op_timeout_ms: None,
                auth: None,
                use_tls: true,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: vec![
                    TemplateWeight {
                        template_id: "set_large".into(),
                        weight: 40,
                    },
                    TemplateWeight {
                        template_id: "get_k".into(),
                        weight: 30,
                    },
                    TemplateWeight {
                        template_id: "multi_set".into(),
                        weight: 30,
                    },
                ],
            },
            WorkerPoolSpec {
                pool_id: "tls_resp2".into(),
                count: 1,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 15_000,
                    max: 30_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: None,
                auth: None,
                use_tls: true,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: vec![
                    TemplateWeight {
                        template_id: "eval_set".into(),
                        weight: 50,
                    },
                    TemplateWeight {
                        template_id: "get_k".into(),
                        weight: 50,
                    },
                ],
            },
        ],
        observer_pools: Vec::new(),
        tls: Some(ClientTlsSpec {
            ca_cert_path: ca_crt.to_string_lossy().into_owned(),
            client_cert_path: Some(client_crt.to_string_lossy().into_owned()),
            client_key_path: Some(client_key.to_string_lossy().into_owned()),
            server_name: None,
        }),
        tls_fault_pools: vec![TlsFaultPoolSpec {
            pool_id: "tls_attacker".into(),
            count: 3,
            target: EndpointSelector::AllNodes,
            pacing_us: RangeU64 {
                min: 5_000,
                max: 15_000,
            },
            modes: vec![
                TlsFaultKind::ImmediateFin,
                TlsFaultKind::PartialClientHelloFin,
                TlsFaultKind::PartialClientHelloStall,
                TlsFaultKind::CorruptRecord,
                TlsFaultKind::PlaintextOnTlsPort,
                TlsFaultKind::FatalAlertMidHandshake,
            ],
            stall_ms: Some(RangeU64 { min: 20, max: 60 }),
        }],
        explicit_worker_ops: None,
    };

    // Hot cert rotation mid-run via ValkeyAdmin atom (no_quiesce=true on schedule so we keep
    // test duration short while still exercising live cert reload).
    let mut valkey_cfg = BTreeMap::new();
    valkey_cfg.insert("tls-port".into(), vec![tls_port.to_string()]);
    let sched = FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 808,
        scenario: "m8_tls_loopback".into(),
        topology: TopologySpec {
            mode: TopologyMode::Standalone,
            switch_latency_us: 100,
            simdisk: SimDiskEndpointSpec {
                ip: "127.0.0.1".into(),
                data_port: 19001,
                ctrl_port: 19002,
            },
            client_ip: "127.0.0.1".into(),
            nodes: vec![ServerNodeSpec {
                node_id: "n1".into(),
                ip: "127.0.0.1".into(),
                port: tcp_port,
                cluster_bus_port: None,
                bandwidth_mbps: 1000,
                initial_role: InitialRole::Primary,
                initial_primary_node: None,
                initial_slots: None,
                simdisk_enabled: false,
                auto_restart_ms: None,
                valkey_config: valkey_cfg,
            }],
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: 300,
            fault_stop_ms: 1500,
            settle_ms: 200,
            quiesce_lead_ms: 100,
            liveness_bound_ms: 200,
            liveness_sustain_ms: 100,
            stop_time_ms: 2100,
            no_quiesce: true,
        },
        expected_violations: Vec::new(),
        sometimes_assertions: Vec::new(),
        atoms: vec![FaultAtom {
            id: 1,
            rng_seed: 8081,
            trigger: AtomTrigger::Time { at_ms: 850 },
            window: AtomWindow {
                after_ms: 300,
                until_ms: 1400,
                delay_ms: 0,
            },
            action: FaultAction::ValkeyAdmin {
                target: FaultNodeRef::Node {
                    node_id: "n1".into(),
                },
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![vec![
                    "CONFIG".into(),
                    "SET".into(),
                    "tls-cert-file".into(),
                    server2_crt.to_string_lossy().into_owned(),
                    "tls-key-file".into(),
                    server2_key.to_string_lossy().into_owned(),
                ]],
                undo_after_ms: None,
                quiesce_undo: None,
            },
        }],
    };

    dst_schema::validate_workload(&wl).expect("valid M8 TLS loopback workload");
    let wl_path = tmp.path().join("workload.json");
    let sched_path = tmp.path().join("fault_schedule.json");
    fs::write(&wl_path, serde_json::to_string_pretty(&wl).unwrap()).unwrap();
    fs::write(&sched_path, serde_json::to_string_pretty(&sched).unwrap()).unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_sim_client"))
        .args([
            "--workload",
            wl_path.to_str().unwrap(),
            "--schedule",
            sched_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--ctl-dir",
            ctl_dir.to_str().unwrap(),
            "--simdisk-ctrl",
            "none",
            "--origin-ns",
            "now",
        ])
        .status()
        .expect("run sim_client");
    assert!(status.success(), "sim_client TLS loopback failed: {status}");

    let ops: Vec<ClientHistoryRecord> = read_jsonl(&out_dir.join("client_history.jsonl"));
    let dir_trace: Vec<DirectorTraceRecord> = read_jsonl(&out_dir.join("director_trace.jsonl"));
    assert!(
        dir_trace.iter().any(|r| {
            r.event == DirectorEventKind::AdminReply
                && r.detail.as_deref().is_some_and(|d| d.contains("ok=true"))
        }),
        "expected hot TLS cert rotation ValkeyAdmin to succeed: {dir_trace:?}"
    );

    let ok_resp3 = ops
        .iter()
        .filter(|o| o.worker_id <= 1 && o.outcome == ClientOutcome::Ok)
        .count();
    let ok_resp2 = ops
        .iter()
        .filter(|o| o.worker_id == 2 && o.outcome == ClientOutcome::Ok)
        .count();
    assert!(
        ok_resp3 >= 15 && ok_resp2 >= 10,
        "expected healthy TLS mTLS completions on both RESP3 ({ok_resp3}) and RESP2 ({ok_resp2})"
    );
    // Verify TLS ops continued succeeding after hot cert rotation (~850ms) and after attacker stop (1500ms).
    assert!(
        ops.iter().any(
            |o| o.outcome == ClientOutcome::Ok && o.complete_us.is_some_and(|t| t >= 1_500_000)
        ),
        "expected post-attacker-stop TLS completions"
    );
    // Verify exact (conn_id, wire_seq) trace alignment over TLS and presence of EventLoopState traces.
    let traces: Vec<NodeTraceRecord> = read_jsonl(&trace_path);
    let eventloop_samples: Vec<&NodeTraceRecord> = traces
        .iter()
        .filter(|r| {
            matches!(
                r.payload,
                NodeTracePayload::Lifecycle(LifecycleEvent::EventLoopState { .. })
            )
        })
        .collect();
    assert!(
        !eventloop_samples.is_empty(),
        "expected EventLoopState lifecycle records in node_trace.jsonl"
    );

    let mut op_by_conn_seq: BTreeMap<(&str, u64), &ClientHistoryRecord> = BTreeMap::new();
    for op in &ops {
        if let Some(ws) = op.wire_seq {
            op_by_conn_seq.insert((op.conn_id.as_str(), ws), op);
        }
    }
    let mut matched_tls_mutates = 0usize;
    for rec in &traces {
        if let NodeTracePayload::Mutate(m) = &rec.payload {
            if m.cause != MutateCause::Client {
                continue;
            }
            if let (Some(cid), Some(ws)) = (m.conn_id.as_deref(), m.wire_seq) {
                if cid.starts_with('c') {
                    let op = op_by_conn_seq.get(&(cid, ws)).unwrap_or_else(|| {
                        panic!("TLS mutate ({cid}, {ws}) missing from client_history (wire_seq drift!)")
                    });
                    assert_ne!(op.outcome, ClientOutcome::Failed);
                    matched_tls_mutates += 1;
                }
            }
        }
    }
    assert!(
        matched_tls_mutates >= 10,
        "expected >= 10 wire_seq-aligned TLS mutations, got {matched_tls_mutates}"
    );

    // Server stayed healthy after all 6 adversarial raw-TCP TLS modes and client shutdown.
    let mut check_s = TcpStream::connect(("127.0.0.1", tcp_port)).expect("server still reachable");
    let _ = check_s.set_read_timeout(Some(Duration::from_millis(500)));
    let pong = try_send_raw_resp(&mut check_s, &["PING"]);
    assert!(
        matches!(pong, Some(RespValue::Status { ref val }) if val.as_bytes() == b"PONG"),
        "expected PONG from server after TLS torture, got {pong:?}"
    );
}

/// Phase L1 live `valkey-server` loopback test exercising dynamic `MULTI/EXEC` (with `WATCH`)
/// and dynamic `EVAL` (`--dst_dyn:pcall`, `--dst_dyn:call`, `--dst_dyn:ro`) across all command
/// families (String, Hash + Hash Field Expiry, List, Set, ZSet, Stream, Bitmap/Bitfield, Geo,
/// HLL, `SORT`/`SORT_RO`/`COPY`, `PUBLISH`/`SPUBLISH`, and blocking commands under `deny_blocking`),
/// verifying zero syntax/disallowed errors and exact `(conn_id, wire_seq)` trace matching.
#[test]
fn l1_dynamic_multi_and_eval_all_command_families_live_valkey() {
    let Some(valkey_bin) = locate_live_valkey_server() else {
        return;
    };

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let out_dir = tmp.path().join("out");
    let ctl_dir = tmp.path().join("ctl");
    fs::create_dir_all(&data_dir).unwrap();
    let trace_path = tmp.path().join("node_trace.jsonl");
    let tcp_port = pick_ephemeral_port();

    let child = Command::new(&valkey_bin)
        .args([
            "--bind",
            "127.0.0.1",
            "--port",
            &tcp_port.to_string(),
            "--protected-mode",
            "no",
            "--save",
            "",
            "--appendonly",
            "no",
            "--dir",
            data_dir.to_str().unwrap(),
            "--hz",
            "100",
            "--loglevel",
            "warning",
        ])
        .env(ENV_NODE_ID, "n1")
        .env(ENV_BOOT_ID, "1")
        .env(ENV_TRACE_FILE, &trace_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live valkey-server");
    let _guard = ChildGuard(Some(child));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", tcp_port)) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            if matches!(
                try_send_raw_resp(&mut s, &["PING"]),
                Some(RespValue::Status { ref val }) if val.as_bytes() == b"PONG"
            ) {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "live valkey-server failed to start"
        );
        thread::sleep(Duration::from_millis(20));
    }

    let lit = |s: &str| ArgExpr::Lit { val: s.into() };
    let key = |ks: &str| ArgExpr::Key {
        keyspace: ks.into(),
        bind: None,
        same_slot_as: None,
        distinct_from: None,
    };
    let key_bind = |ks: &str, b: &str| ArgExpr::Key {
        keyspace: ks.into(),
        bind: Some(b.into()),
        same_slot_as: None,
        distinct_from: None,
    };
    let key_dist = |ks: &str, d: &str| ArgExpr::Key {
        keyspace: ks.into(),
        bind: None,
        same_slot_as: None,
        distinct_from: Some(d.into()),
    };
    let val = |g: &str| ArgExpr::Val { gen: g.into() };
    let single = |id: &str, mutates: bool, argv: Vec<ArgExpr>| CommandTemplate {
        id: id.into(),
        mode: TemplateMode::Single,
        mutates_state_hint: mutates,
        pipeline_eligible: true,
        argv,
        watch_keys: Vec::new(),
        sub_commands: Vec::new(),
    };

    let mut value_generators = BTreeMap::new();
    value_generators.insert(
        "v_str".into(),
        ValueGenSpec::TaggedAscii {
            min_bytes: 12,
            max_bytes: 24,
        },
    );
    value_generators.insert(
        "v_member".into(),
        ValueGenSpec::EnumSet {
            values: vec!["m0".into(), "m1".into(), "m2".into(), "m3".into()],
        },
    );
    value_generators.insert(
        "v_num".into(),
        ValueGenSpec::EnumSet {
            values: vec!["1".into(), "2".into(), "5".into(), "10".into()],
        },
    );
    value_generators.insert(
        "v_geo_lon".into(),
        ValueGenSpec::EnumSet {
            values: vec!["-122.4194".into(), "-122.2711".into()],
        },
    );
    value_generators.insert(
        "v_geo_lat".into(),
        ValueGenSpec::EnumSet {
            values: vec!["37.7749".into(), "37.8044".into()],
        },
    );
    value_generators.insert(
        "v_bit".into(),
        ValueGenSpec::EnumSet {
            values: vec!["0".into(), "1".into()],
        },
    );
    value_generators.insert(
        "v_bit_off".into(),
        ValueGenSpec::IntRange { min: 0, max: 31 },
    );

    let keyspaces = vec![
        KeyspaceSpec {
            id: "ks_str".into(),
            data_type: KeyDataType::String,
            prefix: "s:".into(),
            count: 3,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_hash".into(),
            data_type: KeyDataType::Hash,
            prefix: "h:".into(),
            count: 3,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_list".into(),
            data_type: KeyDataType::List,
            prefix: "l:".into(),
            count: 3,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_set".into(),
            data_type: KeyDataType::Set,
            prefix: "set:".into(),
            count: 3,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_zset".into(),
            data_type: KeyDataType::ZSet,
            prefix: "z:".into(),
            count: 3,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_stream".into(),
            data_type: KeyDataType::Stream,
            prefix: "x:".into(),
            count: 2,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_bm".into(),
            data_type: KeyDataType::String,
            prefix: "bm:".into(),
            count: 2,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_geo".into(),
            data_type: KeyDataType::ZSet,
            prefix: "g:".into(),
            count: 2,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_hll".into(),
            data_type: KeyDataType::String,
            prefix: "hll:".into(),
            count: 2,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_num".into(),
            data_type: KeyDataType::List,
            prefix: "num:".into(),
            count: 2,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        },
    ];

    let templates = vec![
        // Strings
        single("s_set", true, vec![lit("SET"), key("ks_str"), val("v_str")]),
        single("s_get", false, vec![lit("GET"), key("ks_str")]),
        single(
            "s_mget",
            false,
            vec![
                lit("MGET"),
                ArgExpr::KeyList {
                    keyspace: "ks_str".into(),
                    min_count: 2,
                    max_count: 3,
                    same_slot: false,
                },
            ],
        ),
        // Hash + Hash Field Expiry
        single(
            "h_hsetex",
            true,
            vec![
                lit("HSETEX"),
                key("ks_hash"),
                lit("EX"),
                lit("10"),
                lit("FIELDS"),
                lit("1"),
                ArgExpr::Field {
                    prefix: "f".into(),
                    count: 4,
                },
                val("v_str"),
            ],
        ),
        single(
            "h_hgetex_ro",
            false,
            vec![
                lit("HGETEX"),
                key("ks_hash"),
                lit("FIELDS"),
                lit("1"),
                ArgExpr::Field {
                    prefix: "f".into(),
                    count: 4,
                },
            ],
        ),
        single("h_hgetall", false, vec![lit("HGETALL"), key("ks_hash")]),
        single(
            "h_httl",
            false,
            vec![
                lit("HTTL"),
                key("ks_hash"),
                lit("FIELDS"),
                lit("1"),
                ArgExpr::Field {
                    prefix: "f".into(),
                    count: 4,
                },
            ],
        ),
        // List
        single(
            "l_rpush",
            true,
            vec![lit("RPUSH"), key("ks_list"), val("v_member")],
        ),
        single(
            "l_lrange",
            false,
            vec![lit("LRANGE"), key("ks_list"), lit("0"), lit("4")],
        ),
        // Set
        single(
            "set_sadd",
            true,
            vec![lit("SADD"), key("ks_set"), val("v_member")],
        ),
        single("set_smembers", false, vec![lit("SMEMBERS"), key("ks_set")]),
        // ZSet
        single(
            "z_zadd",
            true,
            vec![lit("ZADD"), key("ks_zset"), val("v_num"), val("v_member")],
        ),
        single(
            "z_zscore",
            false,
            vec![lit("ZSCORE"), key("ks_zset"), val("v_member")],
        ),
        // Stream
        single(
            "x_xadd",
            true,
            vec![
                lit("XADD"),
                key("ks_stream"),
                lit("*"),
                lit("f"),
                val("v_str"),
            ],
        ),
        single(
            "x_xgroup",
            true,
            vec![
                lit("XGROUP"),
                lit("CREATE"),
                key("ks_stream"),
                lit("g1"),
                lit("0"),
                lit("MKSTREAM"),
            ],
        ),
        single("x_xlen", false, vec![lit("XLEN"), key("ks_stream")]),
        // Bitmap / Bitfield
        single(
            "bm_setbit",
            true,
            vec![lit("SETBIT"), key("ks_bm"), val("v_bit_off"), val("v_bit")],
        ),
        single(
            "bm_bitfield",
            true,
            vec![
                lit("BITFIELD"),
                key("ks_bm"),
                lit("OVERFLOW"),
                lit("SAT"),
                lit("INCRBY"),
                lit("u8"),
                lit("#0"),
                lit("1"),
            ],
        ),
        single(
            "bm_bitfield_ro",
            false,
            vec![
                lit("BITFIELD_RO"),
                key("ks_bm"),
                lit("GET"),
                lit("u8"),
                lit("#0"),
            ],
        ),
        // Geo
        single(
            "g_geoadd",
            true,
            vec![
                lit("GEOADD"),
                key("ks_geo"),
                val("v_geo_lon"),
                val("v_geo_lat"),
                val("v_member"),
            ],
        ),
        single(
            "g_geodist",
            false,
            vec![
                lit("GEODIST"),
                key("ks_geo"),
                lit("m0"),
                lit("m1"),
                lit("km"),
            ],
        ),
        single(
            "g_geosearchstore",
            true,
            vec![
                lit("GEOSEARCHSTORE"),
                key_bind("ks_geo", "dst"),
                key_dist("ks_geo", "dst"),
                lit("FROMLONLAT"),
                lit("-122.4194"),
                lit("37.7749"),
                lit("BYRADIUS"),
                lit("50"),
                lit("km"),
            ],
        ),
        // HLL
        single(
            "hll_pfadd",
            true,
            vec![lit("PFADD"), key("ks_hll"), val("v_member")],
        ),
        single("hll_pfcount", false, vec![lit("PFCOUNT"), key("ks_hll")]),
        single(
            "hll_pfmerge",
            true,
            vec![
                lit("PFMERGE"),
                key_bind("ks_hll", "dst"),
                key_dist("ks_hll", "dst"),
            ],
        ),
        // SORT / SORT_RO / COPY (same-DB and cross-DB)
        single(
            "num_rpush",
            true,
            vec![lit("RPUSH"), key("ks_num"), val("v_num")],
        ),
        single(
            "sort_store",
            true,
            vec![
                lit("SORT"),
                key_bind("ks_num", "src"),
                lit("ASC"),
                lit("STORE"),
                key_dist("ks_num", "src"),
            ],
        ),
        single(
            "sort_ro",
            false,
            vec![lit("SORT_RO"), key("ks_num"), lit("ASC")],
        ),
        single(
            "copy_same",
            true,
            vec![
                lit("COPY"),
                key_bind("ks_str", "src"),
                key_dist("ks_str", "src"),
                lit("REPLACE"),
            ],
        ),
        single(
            "copy_other_db",
            true,
            vec![
                lit("COPY"),
                key_bind("ks_str", "src"),
                key_dist("ks_str", "src"),
                lit("DB"),
                ArgExpr::OtherDb,
                lit("REPLACE"),
            ],
        ),
        // PubSub
        single(
            "ps_pub",
            false,
            vec![
                lit("PUBLISH"),
                lit("ch:l1"),
                ArgExpr::Seq {
                    prefix: "pub".into(),
                },
            ],
        ),
        single(
            "ps_spub",
            false,
            vec![
                lit("SPUBLISH"),
                lit("sch:l1"),
                ArgExpr::Seq {
                    prefix: "spub".into(),
                },
            ],
        ),
        // Blocking commands (non-blocking via deny_blocking inside MULTI and EVAL)
        single(
            "blk_blpop",
            true,
            vec![lit("BLPOP"), key("ks_list"), lit("0.5")],
        ),
        single(
            "blk_bzpopmin",
            true,
            vec![lit("BZPOPMIN"), key("ks_zset"), lit("0.5")],
        ),
        single(
            "blk_bzmpop",
            true,
            vec![
                lit("BZMPOP"),
                lit("0.5"),
                lit("1"),
                key("ks_zset"),
                lit("MIN"),
                lit("COUNT"),
                lit("2"),
            ],
        ),
        single(
            "blk_xread",
            false,
            vec![
                lit("XREAD"),
                lit("COUNT"),
                lit("2"),
                lit("BLOCK"),
                lit("300"),
                lit("STREAMS"),
                key("ks_stream"),
                lit("0-0"),
            ],
        ),
        single(
            "blk_xreadgroup",
            true,
            vec![
                lit("XREADGROUP"),
                lit("GROUP"),
                lit("g1"),
                lit("c1"),
                lit("COUNT"),
                lit("2"),
                lit("BLOCK"),
                lit("300"),
                lit("STREAMS"),
                key("ks_stream"),
                lit(">"),
            ],
        ),
        // Disallowed templates to verify exclusion inside dynamic MULTI and EVAL
        single("admin_wait", false, vec![lit("WAIT"), lit("0"), lit("10")]),
        single("admin_flushdb", true, vec![lit("FLUSHDB")]),
    ];

    let all_weights: Vec<TemplateWeight> = templates
        .iter()
        .map(|t| TemplateWeight {
            template_id: t.id.clone(),
            weight: 10,
        })
        .collect();

    let wl = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 1101,
        suite: "l1_dynamic_loopback".into(),
        timing: WorkloadTiming {
            start_ms: 100,
            fault_start_ms: 300,
            fault_stop_ms: 1500,
            stop_time_ms: 2100,
            drain_lead_ms: 300,
            op_timeout_ms: 1500,
            no_quiesce: false,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port: tcp_port,
            tls_port: None,
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 2000,
            wait_repl_connected: false,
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
            value_bytes: 32,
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
        keyspaces,
        value_generators,
        command_templates: templates,
        worker_pools: vec![
            WorkerPoolSpec {
                pool_id: "pool_dyn_multi".into(),
                count: 2,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp3,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0, 1],
                db_switch_prob_pct: 10,
                pacing_us: RangeU64 {
                    min: 5_000,
                    max: 10_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: None,
                auth: None,
                use_tls: false,
                dynamic_multi: Some(DynamicMultiSpec {
                    prob_pct: 100,
                    min_cmds: 2,
                    max_cmds: 5,
                    watch_prob_pct: 50,
                    allow_blocking_cmds: true,
                }),
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: all_weights.clone(),
            },
            WorkerPoolSpec {
                pool_id: "pool_dyn_eval_rw".into(),
                count: 2,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0, 1],
                db_switch_prob_pct: 10,
                pacing_us: RangeU64 {
                    min: 5_000,
                    max: 10_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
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
                dynamic_eval: Some(DynamicEvalSpec {
                    prob_pct: 100,
                    min_cmds: 2,
                    max_cmds: 4,
                    pcall_prob_pct: 65,
                    ro_prob_pct: 0,
                    allow_blocking_cmds: true,
                }),
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: all_weights.clone(),
            },
            WorkerPoolSpec {
                pool_id: "pool_dyn_eval_ro".into(),
                count: 1,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp3,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0, 1],
                db_switch_prob_pct: 10,
                pacing_us: RangeU64 {
                    min: 5_000,
                    max: 10_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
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
                dynamic_eval: Some(DynamicEvalSpec {
                    prob_pct: 100,
                    min_cmds: 2,
                    max_cmds: 4,
                    pcall_prob_pct: 100,
                    ro_prob_pct: 100,
                    allow_blocking_cmds: true,
                }),
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: all_weights,
            },
        ],
        observer_pools: Vec::new(),
        tls: None,
        tls_fault_pools: Vec::new(),
        explicit_worker_ops: None,
    };
    dst_schema::validate_workload(&wl).expect("L1 loopback workload must validate");

    let wl_path = tmp.path().join("workload.json");
    fs::write(&wl_path, serde_json::to_vec_pretty(&wl).unwrap()).unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_sim_client"))
        .args([
            "--workload",
            wl_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--ctl-dir",
            ctl_dir.to_str().unwrap(),
            "--simdisk-ctrl",
            "none",
            "--origin-ns",
            "now",
        ])
        .status()
        .expect("run sim_client");
    assert!(status.success(), "sim_client L1 loopback failed: {status}");

    let ops: Vec<ClientHistoryRecord> = read_jsonl(&out_dir.join("client_history.jsonl"));
    assert!(!ops.is_empty(), "expected non-empty client_history.jsonl");

    let mut multi_ok = 0usize;
    let mut multi_blocking_cmds = 0usize;
    let mut eval_pcall_ok = 0usize;
    let mut eval_call_count = 0usize;
    let mut eval_ro_ok = 0usize;
    let mut eval_blocking_cmds = 0usize;
    let mut seen_multi_cmds: BTreeSet<String> = BTreeSet::new();
    let mut seen_eval_cmds: BTreeSet<String> = BTreeSet::new();

    let check_no_syntax_or_disallowed_err = |ctx: &str, msg: &str| {
        let lower = msg.to_ascii_lowercase();
        for forbidden in [
            "syntax error",
            "wrong number of arguments",
            "wrong number of args",
            "unknown command",
            "not allowed from script",
            "not allowed from read-only scripts",
            "not allowed inside a transaction",
            "error compiling script",
            "non local key",
        ] {
            assert!(
                !lower.contains(forbidden),
                "{ctx} tripped unexpected syntax/disallowed error `{forbidden}`: {msg}"
            );
        }
    };

    for op in &ops {
        let cmd_str = op.cmd.to_lossy_string();
        if cmd_str == "MULTI" {
            let subs = op.sub_ops.as_ref().expect("MULTI must carry sub_ops");
            assert!(
                (2..=5).contains(&subs.len()),
                "dynamic MULTI sub_ops count {} out of 2..=5",
                subs.len()
            );
            for sub in subs {
                let scmd = sub.cmd.to_lossy_string().to_ascii_uppercase();
                assert!(
                    scmd != "WAIT" && scmd != "FLUSHDB",
                    "excluded command `{scmd}` leaked into dynamic MULTI"
                );
                if matches!(
                    scmd.as_str(),
                    "BLPOP" | "BZPOPMIN" | "BZMPOP" | "XREAD" | "XREADGROUP"
                ) {
                    multi_blocking_cmds += 1;
                }
                seen_multi_cmds.insert(scmd);
                assert!(
                    matches!(sub.queue_reply, Some(RespValue::Status { ref val }) if val.as_bytes() == b"QUEUED"),
                    "dynamic MULTI sub-command {:?} failed to queue: {:?}",
                    sub.cmd,
                    sub.queue_reply
                );
            }
            if op.outcome == ClientOutcome::Ok {
                multi_ok += 1;
                if let Some(RespValue::Array { elements }) = &op.reply {
                    assert_eq!(elements.len(), subs.len());
                    for el in elements {
                        if let RespValue::Error { val, .. } = el {
                            check_no_syntax_or_disallowed_err(
                                "MULTI reply",
                                &val.to_lossy_string(),
                            );
                        }
                    }
                } else {
                    panic!("expected Array reply on Ok MULTI, got {:?}", op.reply);
                }
            }
        } else if cmd_str == "EVAL" || cmd_str == "EVAL_RO" {
            let script = op.args[0].to_lossy_string();
            let lines: Vec<&str> = script.lines().collect();
            let header = lines[0];
            let call_lines: Vec<&str> = lines
                .iter()
                .copied()
                .filter(|l| l.starts_with("out["))
                .collect();
            assert!(
                (2..=4).contains(&call_lines.len()),
                "dynamic {cmd_str} inner count {} out of 2..=4",
                call_lines.len()
            );
            for cl in &call_lines {
                if let Some(rest) = cl.split("('").nth(1) {
                    if let Some(icmd) = rest.split('\'').next() {
                        assert!(
                            icmd != "WAIT" && icmd != "FLUSHDB",
                            "excluded command `{icmd}` leaked into dynamic {cmd_str}"
                        );
                        if header == "--dst_dyn:ro" {
                            assert!(
                                !matches!(
                                    icmd,
                                    "PFCOUNT"
                                        | "HGETEX"
                                        | "SORT"
                                        | "BITFIELD"
                                        | "PUBLISH"
                                        | "SPUBLISH"
                                ),
                                "RO-disallowed command `{icmd}` leaked into --dst_dyn:ro"
                            );
                        }
                        if matches!(
                            icmd,
                            "BLPOP" | "BZPOPMIN" | "BZMPOP" | "XREAD" | "XREADGROUP"
                        ) {
                            eval_blocking_cmds += 1;
                        }
                        seen_eval_cmds.insert(icmd.to_owned());
                    }
                }
            }
            // Cross-DB COPY must never appear inside dynamic EVAL.
            assert!(
                !(script.contains("'COPY'")
                    && op
                        .args
                        .iter()
                        .skip(2)
                        .any(|a| a.as_bytes().eq_ignore_ascii_case(b"DB"))),
                "cross-DB COPY leaked into dynamic {cmd_str}: {op:?}"
            );

            match header {
                "--dst_dyn:pcall" => {
                    assert_eq!(cmd_str, "EVAL");
                    assert_eq!(
                        op.outcome,
                        ClientOutcome::Ok,
                        "dynamic pcall EVAL failed unexpectedly: {op:?}"
                    );
                    let Some(RespValue::Array { elements }) = &op.reply else {
                        panic!("expected Array reply on pcall EVAL, got {:?}", op.reply);
                    };
                    assert_eq!(elements.len(), call_lines.len());
                    for el in elements {
                        if let RespValue::Error { val, .. } = el {
                            check_no_syntax_or_disallowed_err(
                                "EVAL pcall elem",
                                &val.to_lossy_string(),
                            );
                        }
                    }
                    eval_pcall_ok += 1;
                }
                "--dst_dyn:call" => {
                    assert_eq!(cmd_str, "EVAL");
                    eval_call_count += 1;
                    match &op.reply {
                        Some(RespValue::Array { elements }) => {
                            assert_eq!(elements.len(), call_lines.len());
                        }
                        Some(RespValue::Error { val, .. }) => {
                            check_no_syntax_or_disallowed_err(
                                "EVAL call err",
                                &val.to_lossy_string(),
                            );
                        }
                        other => panic!("unexpected EVAL call reply: {other:?}"),
                    }
                }
                "--dst_dyn:ro" => {
                    assert_eq!(cmd_str, "EVAL_RO");
                    assert_eq!(
                        op.outcome,
                        ClientOutcome::Ok,
                        "dynamic EVAL_RO failed unexpectedly: {op:?}"
                    );
                    let Some(RespValue::Array { elements }) = &op.reply else {
                        panic!("expected Array reply on EVAL_RO, got {:?}", op.reply);
                    };
                    assert_eq!(elements.len(), call_lines.len());
                    for el in elements {
                        if let RespValue::Error { val, .. } = el {
                            check_no_syntax_or_disallowed_err(
                                "EVAL_RO elem",
                                &val.to_lossy_string(),
                            );
                        }
                    }
                    eval_ro_ok += 1;
                }
                other => panic!("unexpected dynamic script header `{other}`"),
            }
        }
    }

    assert!(
        multi_ok >= 20,
        "expected >= 20 Ok dynamic MULTI ops, got {multi_ok}"
    );
    assert!(
        eval_pcall_ok >= 15,
        "expected >= 15 Ok dynamic EVAL pcall ops, got {eval_pcall_ok}"
    );
    assert!(
        eval_call_count >= 5,
        "expected >= 5 dynamic EVAL call ops, got {eval_call_count}"
    );
    assert!(
        eval_ro_ok >= 15,
        "expected >= 15 Ok dynamic EVAL_RO ops, got {eval_ro_ok}"
    );
    assert!(
        multi_blocking_cmds > 0 && eval_blocking_cmds > 0,
        "expected blocking commands inside both dynamic MULTI ({multi_blocking_cmds}) and dynamic EVAL ({eval_blocking_cmds})"
    );
    assert!(
        seen_multi_cmds.len() >= 15 && seen_eval_cmds.len() >= 15,
        "expected wide command diversity across dynamic MULTI ({}) and EVAL ({})",
        seen_multi_cmds.len(),
        seen_eval_cmds.len()
    );

    // Exact (conn_id, wire_seq) trace alignment between Valkey node_trace.jsonl and client_history.jsonl.
    let traces: Vec<NodeTraceRecord> = read_jsonl(&trace_path);
    let mut op_by_conn_seq: BTreeMap<(&str, u64), &ClientHistoryRecord> = BTreeMap::new();
    for op in &ops {
        if let Some(ws) = op.wire_seq {
            op_by_conn_seq.insert((op.conn_id.as_str(), ws), op);
        }
    }
    let mut matched_mutates = 0usize;
    for rec in &traces {
        if let NodeTracePayload::Mutate(m) = &rec.payload {
            if m.cause != MutateCause::Client {
                continue;
            }
            if let (Some(cid), Some(ws)) = (m.conn_id.as_deref(), m.wire_seq) {
                if cid.starts_with('c') {
                    let op = op_by_conn_seq.get(&(cid, ws)).unwrap_or_else(|| {
                        panic!(
                            "dynamic MULTI/EVAL mutate ({cid}, {ws}) missing from client_history (wire_seq drift!)"
                        )
                    });
                    assert_ne!(op.outcome, ClientOutcome::Failed);
                    matched_mutates += 1;
                }
            }
        }
    }
    assert!(
        matched_mutates >= 40,
        "expected >= 40 wire_seq-aligned mutations from dynamic MULTI/EVAL, got {matched_mutates}"
    );
}

/// Phase L2 live `valkey-server` loopback test exercising adversarial client load:
/// binary-hostile payloads (`\0`, `\r\n`, `$`, `*`, `"`, `\`, `0x80..0xFF`, empty `""`)
/// with byte-identical `MONITOR` round-trip verification, 64KB-128KB `LargeBulk` payloads,
/// 1-byte fragmented RESP writes over both TCP and TLS, inline text protocol, slow-reader
/// `client-output-buffer-limit` disconnect + clean reconnect, multi-phase traffic shaping,
/// real cursor-feeding `StatefulScan` (`SCAN`/`HSCAN`/`SSCAN`/`ZSCAN`), real
/// `StatefulStreamClaim` (`XPENDING` -> `XCLAIM` -> `XACK`), and exact `(conn_id, wire_seq)`
/// trace alignment.
#[test]
fn l2_adversarial_load_binary_large_frag_inline_slow_reader_stateful_live_valkey() {
    let Some(valkey_bin) = locate_live_valkey_server() else {
        return;
    };

    let certs_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("suites")
        .join("certs");
    let ca_crt = certs_dir.join("ca.crt");
    let server_crt = certs_dir.join("server.crt");
    let server_key = certs_dir.join("server.key");
    let client_crt = certs_dir.join("client.crt");
    let client_key = certs_dir.join("client.key");
    assert!(ca_crt.exists(), "missing test CA cert {}", ca_crt.display());

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let out_dir = tmp.path().join("out");
    let ctl_dir = tmp.path().join("ctl");
    fs::create_dir_all(&data_dir).unwrap();
    let trace_path = tmp.path().join("node_trace.jsonl");
    let tcp_port = pick_ephemeral_port();
    let tls_port = pick_ephemeral_port();

    let conf_path = tmp.path().join("valkey.conf");
    let conf_body = format!(
        "bind 127.0.0.1\n\
         port {tcp_port}\n\
         tls-port {tls_port}\n\
         tls-cert-file {}\n\
         tls-key-file {}\n\
         tls-ca-cert-file {}\n\
         tls-auth-clients yes\n\
         protected-mode no\n\
         save \"\"\n\
         appendonly no\n\
         dir {}\n\
         hz 100\n\
         loglevel warning\n\
         client-output-buffer-limit normal 256kb 128kb 1\n",
        server_crt.display(),
        server_key.display(),
        ca_crt.display(),
        data_dir.display(),
    );
    fs::write(&conf_path, conf_body).unwrap();

    let child = Command::new(&valkey_bin)
        .arg(&conf_path)
        .env(ENV_NODE_ID, "n1")
        .env(ENV_BOOT_ID, "1")
        .env(ENV_TRACE_FILE, &trace_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live valkey-server for L2");
    let _guard = ChildGuard(Some(child));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", tcp_port)) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            if matches!(
                try_send_raw_resp(&mut s, &["PING"]),
                Some(RespValue::Status { ref val }) if val.as_bytes() == b"PONG"
            ) {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "live valkey-server failed to start"
        );
        thread::sleep(Duration::from_millis(20));
    }

    // Pre-seed datasets so SCAN/HSCAN/SSCAN/ZSCAN return real non-zero cursors,
    // streams have real pending entries in consumer group g1, and huge keys exist
    // immediately for slow-reader output-buffer backpressure.
    {
        let mut s = TcpStream::connect(("127.0.0.1", tcp_port)).expect("connect seed socket");
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        for i in 0..48 {
            let k = format!("rh:{i}");
            assert!(try_send_raw_resp(&mut s, &["SET", &k, "v"]).is_some());
            let f = format!("f{i}");
            assert!(try_send_raw_resp(&mut s, &["HSET", "h:0", &f, "hv"]).is_some());
            let m = format!("m{i}");
            assert!(try_send_raw_resp(&mut s, &["SADD", "set:0", &m]).is_some());
            let sc = format!("{i}");
            assert!(try_send_raw_resp(&mut s, &["ZADD", "z:0", &sc, &m]).is_some());
        }
        let huge_val = "H".repeat(120_000);
        for i in 0..4 {
            let k = format!("huge:{i}");
            assert!(try_send_raw_resp(&mut s, &["SET", &k, &huge_val]).is_some());
        }
        for sk in ["x:0", "x:1"] {
            assert!(
                try_send_raw_resp(&mut s, &["XGROUP", "CREATE", sk, "g1", "0", "MKSTREAM"])
                    .is_some()
            );
            for j in 0..12 {
                let v = format!("p{j}");
                assert!(try_send_raw_resp(&mut s, &["XADD", sk, "*", "f", &v]).is_some());
            }
            assert!(try_send_raw_resp(
                &mut s,
                &[
                    "XREADGROUP",
                    "GROUP",
                    "g1",
                    "c1",
                    "COUNT",
                    "12",
                    "STREAMS",
                    sk,
                    ">",
                ],
            )
            .is_some());
        }
    }

    let lit = |s: &str| ArgExpr::Lit { val: s.into() };
    let key = |ks: &str| ArgExpr::Key {
        keyspace: ks.into(),
        bind: None,
        same_slot_as: None,
        distinct_from: None,
    };
    let val = |g: &str| ArgExpr::Val { gen: g.into() };
    let single =
        |id: &str, mutates: bool, pipeline_eligible: bool, argv: Vec<ArgExpr>| CommandTemplate {
            id: id.into(),
            mode: TemplateMode::Single,
            mutates_state_hint: mutates,
            pipeline_eligible,
            argv,
            watch_keys: Vec::new(),
            sub_commands: Vec::new(),
        };

    let mut value_generators = BTreeMap::new();
    value_generators.insert(
        "v_bin".into(),
        ValueGenSpec::Binary {
            min_bytes: 0,
            max_bytes: 64,
        },
    );
    value_generators.insert(
        "v_huge".into(),
        ValueGenSpec::LargeBulk {
            min_bytes: 65_536,
            max_bytes: 131_072,
        },
    );
    value_generators.insert(
        "v_small".into(),
        ValueGenSpec::TaggedAscii {
            min_bytes: 8,
            max_bytes: 16,
        },
    );

    let keyspaces = vec![
        KeyspaceSpec {
            id: "ks_bin".into(),
            data_type: KeyDataType::String,
            prefix: "bin:".into(),
            count: 6,
            hot_key_bias_pct: 30,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_huge".into(),
            data_type: KeyDataType::String,
            prefix: "huge:".into(),
            count: 4,
            hot_key_bias_pct: 50,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_rehash".into(),
            data_type: KeyDataType::String,
            prefix: "rh:".into(),
            count: 48,
            hot_key_bias_pct: 10,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_hash".into(),
            data_type: KeyDataType::Hash,
            prefix: "h:".into(),
            count: 1,
            hot_key_bias_pct: 0,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_set".into(),
            data_type: KeyDataType::Set,
            prefix: "set:".into(),
            count: 1,
            hot_key_bias_pct: 0,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_zset".into(),
            data_type: KeyDataType::ZSet,
            prefix: "z:".into(),
            count: 1,
            hot_key_bias_pct: 0,
            slot_spec: KeySlotSpec::Untagged,
        },
        KeyspaceSpec {
            id: "ks_stream".into(),
            data_type: KeyDataType::Stream,
            prefix: "x:".into(),
            count: 2,
            hot_key_bias_pct: 0,
            slot_spec: KeySlotSpec::Untagged,
        },
    ];

    let templates = vec![
        single(
            "bin_set",
            true,
            true,
            vec![lit("SET"), key("ks_bin"), val("v_bin")],
        ),
        single("bin_get", false, true, vec![lit("GET"), key("ks_bin")]),
        single(
            "huge_set",
            true,
            true,
            vec![lit("SET"), key("ks_huge"), val("v_huge")],
        ),
        single("huge_get", false, true, vec![lit("GET"), key("ks_huge")]),
        single(
            "huge_mget",
            false,
            true,
            vec![
                lit("MGET"),
                lit("huge:0"),
                lit("huge:1"),
                lit("huge:2"),
                lit("huge:3"),
            ],
        ),
        single("inline_incr", true, true, vec![lit("INCR"), lit("cnt:0")]),
        single("inline_ping", false, true, vec![lit("PING")]),
        single(
            "st_xadd",
            true,
            true,
            vec![
                lit("XADD"),
                key("ks_stream"),
                lit("*"),
                lit("f"),
                val("v_small"),
            ],
        ),
        single(
            "st_xreadgroup",
            true,
            false,
            vec![
                lit("XREADGROUP"),
                lit("GROUP"),
                lit("g1"),
                lit("c1"),
                lit("COUNT"),
                lit("4"),
                lit("STREAMS"),
                key("ks_stream"),
                lit(">"),
            ],
        ),
    ];

    let wl = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 2202,
        suite: "l2_adversarial_loopback".into(),
        timing: WorkloadTiming {
            start_ms: 100,
            fault_start_ms: 300,
            fault_stop_ms: 2800,
            stop_time_ms: 3400,
            drain_lead_ms: 500,
            op_timeout_ms: 2000,
            no_quiesce: false,
        },
        nodes: vec![ClientNodeEndpoint {
            node_id: "n1".into(),
            ip: "127.0.0.1".into(),
            port: tcp_port,
            tls_port: Some(tls_port),
            role_hint: NodeRoleHint::Primary,
        }],
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 2000,
            wait_repl_connected: false,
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
            value_bytes: 32,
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
        keyspaces,
        value_generators,
        command_templates: templates,
        worker_pools: vec![
            WorkerPoolSpec {
                pool_id: "pool_bin_frag_inline".into(),
                count: 2,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp3,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 5_000,
                    max: 10_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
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
                wire_framing: Some(WireFramingSpec {
                    fragment_prob_pct: 60,
                    min_chunk_bytes: 1,
                    max_chunk_bytes: 2,
                    inter_chunk_delay_us: RangeU64 { min: 150, max: 350 },
                    inline_prob_pct: 60,
                }),
                slow_reader: None,
                traffic_phases: vec![
                    TrafficPhaseSpec {
                        start_offset_ms: 0,
                        end_offset_ms: 700,
                        pacing_us: RangeU64 {
                            min: 8_000,
                            max: 15_000,
                        },
                        pipeline: PipelineSpec {
                            prob_pct: 0,
                            min_depth: 2,
                            max_depth: 2,
                        },
                    },
                    TrafficPhaseSpec {
                        start_offset_ms: 700,
                        end_offset_ms: 1500,
                        pacing_us: RangeU64 {
                            min: 2_000,
                            max: 4_000,
                        },
                        pipeline: PipelineSpec {
                            prob_pct: 50,
                            min_depth: 3,
                            max_depth: 6,
                        },
                    },
                    TrafficPhaseSpec {
                        start_offset_ms: 1500,
                        end_offset_ms: 2000,
                        pacing_us: RangeU64 {
                            min: 40_000,
                            max: 60_000,
                        },
                        pipeline: PipelineSpec {
                            prob_pct: 0,
                            min_depth: 2,
                            max_depth: 2,
                        },
                    },
                    TrafficPhaseSpec {
                        start_offset_ms: 2000,
                        end_offset_ms: 2800,
                        pacing_us: RangeU64 {
                            min: 2_000,
                            max: 5_000,
                        },
                        pipeline: PipelineSpec {
                            prob_pct: 40,
                            min_depth: 2,
                            max_depth: 5,
                        },
                    },
                ],
                stateful_workflow: None,
                weights: vec![
                    TemplateWeight {
                        template_id: "bin_set".into(),
                        weight: 35,
                    },
                    TemplateWeight {
                        template_id: "bin_get".into(),
                        weight: 20,
                    },
                    TemplateWeight {
                        template_id: "huge_set".into(),
                        weight: 10,
                    },
                    TemplateWeight {
                        template_id: "huge_get".into(),
                        weight: 10,
                    },
                    TemplateWeight {
                        template_id: "inline_incr".into(),
                        weight: 15,
                    },
                    TemplateWeight {
                        template_id: "inline_ping".into(),
                        weight: 10,
                    },
                ],
            },
            WorkerPoolSpec {
                pool_id: "pool_tls_frag".into(),
                count: 1,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 15_000,
                    max: 25_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: None,
                auth: None,
                use_tls: true,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: Some(WireFramingSpec {
                    fragment_prob_pct: 100,
                    min_chunk_bytes: 1,
                    max_chunk_bytes: 3,
                    inter_chunk_delay_us: RangeU64 { min: 150, max: 350 },
                    inline_prob_pct: 35,
                }),
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: vec![
                    TemplateWeight {
                        template_id: "bin_set".into(),
                        weight: 40,
                    },
                    TemplateWeight {
                        template_id: "huge_get".into(),
                        weight: 30,
                    },
                    TemplateWeight {
                        template_id: "inline_incr".into(),
                        weight: 30,
                    },
                ],
            },
            WorkerPoolSpec {
                pool_id: "pool_slow_reader".into(),
                count: 2,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 10_000,
                    max: 20_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 80,
                    min_depth: 16,
                    max_depth: 20,
                },
                abrupt_disconnect: AbruptDisconnectSpec {
                    prob_pct: 0,
                    mechanism: DisconnectMechanism::CloseFin,
                    delay_after_send_us: RangeU64 { min: 0, max: 0 },
                },
                op_timeout_ms: Some(3000),
                auth: None,
                use_tls: false,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: Some(SlowReaderSpec {
                    pause_prob_pct: 55,
                    pause_duration_us: RangeU64 {
                        min: 1_200_000,
                        max: 1_500_000,
                    },
                }),
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: vec![
                    TemplateWeight {
                        template_id: "huge_mget".into(),
                        weight: 85,
                    },
                    TemplateWeight {
                        template_id: "inline_ping".into(),
                        weight: 15,
                    },
                ],
            },
            WorkerPoolSpec {
                pool_id: "pool_stateful".into(),
                count: 2,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp3,
                tracking: ClientTrackingMode::Off,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 {
                    min: 8_000,
                    max: 15_000,
                },
                pipeline: PipelineSpec {
                    prob_pct: 0,
                    min_depth: 2,
                    max_depth: 2,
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
                stateful_workflow: Some(StatefulWorkflowSpec {
                    scan_prob_pct: 55,
                    stream_claim_prob_pct: 40,
                }),
                weights: vec![
                    TemplateWeight {
                        template_id: "st_xadd".into(),
                        weight: 50,
                    },
                    TemplateWeight {
                        template_id: "st_xreadgroup".into(),
                        weight: 50,
                    },
                ],
            },
        ],
        observer_pools: vec![ObserverPoolSpec::Monitor {
            observer_id: "obs_mon".into(),
            target: EndpointSelector::Node {
                node_id: "n1".into(),
            },
        }],
        tls: Some(ClientTlsSpec {
            ca_cert_path: ca_crt.to_string_lossy().into_owned(),
            client_cert_path: Some(client_crt.to_string_lossy().into_owned()),
            client_key_path: Some(client_key.to_string_lossy().into_owned()),
            server_name: Some("localhost".into()),
        }),
        tls_fault_pools: Vec::new(),
        explicit_worker_ops: None,
    };
    dst_schema::validate_workload(&wl).expect("L2 loopback workload must validate");

    let wl_path = tmp.path().join("workload.json");
    fs::write(&wl_path, serde_json::to_vec_pretty(&wl).unwrap()).unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_sim_client"))
        .args([
            "--workload",
            wl_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--ctl-dir",
            ctl_dir.to_str().unwrap(),
            "--simdisk-ctrl",
            "none",
            "--origin-ns",
            "now",
        ])
        .status()
        .expect("run sim_client");
    assert!(status.success(), "sim_client L2 loopback failed: {status}");

    let ops: Vec<ClientHistoryRecord> = read_jsonl(&out_dir.join("client_history.jsonl"));
    let side_effects: Vec<SideEffectRecord> = read_jsonl(&out_dir.join("side_effects.jsonl"));
    assert!(!ops.is_empty(), "expected non-empty client_history.jsonl");

    // 1. Binary-hostile values round-tripped cleanly AND matched MONITOR byte-for-byte.
    let mut bin_set_vals: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut saw_nul = false;
    let mut saw_crlf = false;
    let mut saw_high = false;
    let mut saw_empty = false;
    let mut large_sets = 0usize;
    let mut large_gets = 0usize;
    let mut tls_ok = 0usize;
    let mut nonzero_scan_cursors = 0usize;
    let mut xpending_ok = 0usize;
    let mut xclaim_ok = 0usize;
    let mut xack_ok = 0usize;

    // Track slow-reader per-worker disconnect followed by clean reconnect Ok.
    // Worker IDs by pool order: 0..=1 pool_bin_frag_inline, 2 pool_tls_frag,
    // 3..=4 pool_slow_reader, 5..=6 pool_stateful.
    let mut sr_saw_unknown: BTreeSet<u32> = BTreeSet::new();
    let mut sr_recovered_ok = 0usize;

    for op in &ops {
        let cmd = op.cmd.to_lossy_string().to_ascii_uppercase();
        if op.worker_id == 2 && op.outcome == ClientOutcome::Ok {
            tls_ok += 1;
        }
        if (3..=4).contains(&op.worker_id) {
            if op.outcome == ClientOutcome::Unknown {
                sr_saw_unknown.insert(op.worker_id);
            } else if op.outcome == ClientOutcome::Ok && sr_saw_unknown.contains(&op.worker_id) {
                sr_recovered_ok += 1;
            }
        }
        if op.outcome == ClientOutcome::Ok {
            if cmd == "SET" && op.args.len() >= 2 {
                let k = op.args[0].as_bytes();
                let v = op.args[1].as_bytes();
                if k.starts_with(b"bin:") {
                    if v.contains(&0x00) {
                        saw_nul = true;
                    }
                    if v.windows(2).any(|w| w == b"\r\n") {
                        saw_crlf = true;
                    }
                    if v.iter().any(|&b| b >= 0x80) {
                        saw_high = true;
                    }
                    if v.is_empty() {
                        saw_empty = true;
                    }
                    bin_set_vals.insert(v.to_vec());
                } else if k.starts_with(b"huge:") && (65_536..=131_072).contains(&v.len()) {
                    large_sets += 1;
                }
            } else if cmd == "GET"
                && op
                    .args
                    .first()
                    .is_some_and(|k| k.as_bytes().starts_with(b"huge:"))
            {
                if let Some(RespValue::Bulk { val }) = &op.reply {
                    if (65_536..=131_072).contains(&val.as_bytes().len()) {
                        large_gets += 1;
                    }
                }
            } else if cmd == "SCAN" {
                if let Some(cur) = op.args.first() {
                    if cur.as_bytes() != b"0" {
                        nonzero_scan_cursors += 1;
                    }
                }
            } else if matches!(cmd.as_str(), "HSCAN" | "SSCAN" | "ZSCAN") {
                if let Some(cur) = op.args.get(1) {
                    if cur.as_bytes() != b"0" {
                        nonzero_scan_cursors += 1;
                    }
                }
            } else if cmd == "XPENDING" {
                xpending_ok += 1;
            } else if cmd == "XCLAIM" {
                assert!(
                    op.args
                        .get(4)
                        .is_some_and(|id| id.as_bytes().contains(&b'-')),
                    "expected real stream ID in XCLAIM, got {:?}",
                    op.args
                );
                xclaim_ok += 1;
            } else if cmd == "XACK" {
                assert!(
                    op.args
                        .get(2)
                        .is_some_and(|id| id.as_bytes().contains(&b'-')),
                    "expected real stream ID in XACK, got {:?}",
                    op.args
                );
                xack_ok += 1;
            }
        }
        // Zero syntax/protocol errors across all pools!
        if let Some(RespValue::Error { val, .. }) = &op.reply {
            let msg = val.to_lossy_string().to_ascii_lowercase();
            for forbidden in [
                "syntax error",
                "protocol error",
                "unknown command",
                "wrong number",
            ] {
                assert!(
                    !msg.contains(forbidden),
                    "L2 adversarial op tripped unexpected `{forbidden}`: {op:?}"
                );
            }
        }
    }

    assert!(
        saw_nul && saw_crlf && saw_high && saw_empty,
        "expected binary hostile coverage: nul={saw_nul} crlf={saw_crlf} high={saw_high} empty={saw_empty}"
    );
    assert!(
        large_sets >= 2 && large_gets >= 2,
        "expected >=2 LargeBulk SET ({large_sets}) and GET ({large_gets})"
    );
    assert!(
        tls_ok >= 10,
        "expected >=10 Ok fragmented TLS ops, got {tls_ok}"
    );
    assert!(
        !sr_saw_unknown.is_empty() && sr_recovered_ok > 0,
        "expected slow-reader client-output-buffer-limit disconnect ({:?}) AND clean post-reconnect Ok ({sr_recovered_ok})",
        sr_saw_unknown
    );
    assert!(
        nonzero_scan_cursors >= 2,
        "expected >=2 real non-zero cursor follow-ups in StatefulScan, got {nonzero_scan_cursors}"
    );
    assert!(
        xpending_ok >= 1 && xclaim_ok >= 1 && xack_ok >= 1,
        "expected full StatefulStreamClaim chain: xpending={xpending_ok} xclaim={xclaim_ok} xack={xack_ok}"
    );

    // Verify MONITOR observer unescaped binary-hostile SET values byte-for-byte identically.
    let mut mon_binary_exact_matches = 0usize;
    for se in &side_effects {
        if let SideEffectKind::Monitor { argv, .. } = &se.kind {
            if argv.len() >= 3
                && argv[0].as_bytes().eq_ignore_ascii_case(b"SET")
                && argv[1].as_bytes().starts_with(b"bin:")
            {
                let v = argv[2].as_bytes();
                if (v.contains(&0x00) || v.iter().any(|&b| b >= 0x80)) && bin_set_vals.contains(v) {
                    mon_binary_exact_matches += 1;
                }
            }
        }
    }
    assert!(
        mon_binary_exact_matches >= 5,
        "expected >=5 byte-exact binary MONITOR unescape matches, got {mon_binary_exact_matches}"
    );

    // Exact (conn_id, wire_seq) trace alignment between Valkey node_trace.jsonl and client_history.jsonl.
    let traces: Vec<NodeTraceRecord> = read_jsonl(&trace_path);
    let mut op_by_conn_seq: BTreeMap<(&str, u64), &ClientHistoryRecord> = BTreeMap::new();
    for op in &ops {
        if let Some(ws) = op.wire_seq {
            op_by_conn_seq.insert((op.conn_id.as_str(), ws), op);
        }
    }
    let mut matched_mutates = 0usize;
    for rec in &traces {
        if let NodeTracePayload::Mutate(m) = &rec.payload {
            if m.cause != MutateCause::Client {
                continue;
            }
            if let (Some(cid), Some(ws)) = (m.conn_id.as_deref(), m.wire_seq) {
                if cid.starts_with('c') {
                    let op = op_by_conn_seq.get(&(cid, ws)).unwrap_or_else(|| {
                        panic!(
                            "L2 adversarial mutate ({cid}, {ws}) missing from client_history (wire_seq drift!)"
                        )
                    });
                    assert_ne!(op.outcome, ClientOutcome::Failed);
                    matched_mutates += 1;
                }
            }
        }
    }
    assert!(
        matched_mutates >= 30,
        "expected >= 30 wire_seq-aligned mutations from L2 adversarial load, got {matched_mutates}"
    );
}
