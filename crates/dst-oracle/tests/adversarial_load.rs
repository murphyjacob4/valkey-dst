// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Live `valkey-server` cross-check and negative-control suite for Phase L2:
//! - Binary-hostile (`\0`, `\r\n`, `$`, `*`, `:`, `-`, `+`, `"`, `\`, `0x80..0xFF`, `""`) and
//!   128 KiB `LargeBulk` payloads through `snapshot_verifier` (RDB + AOF reload), `MONITOR`
//!   corroboration (`NoLostVisibility`), and `KvModel` (`Linearizable`);
//! - Multi-step non-zero-cursor `SCAN` / `HSCAN` / `SSCAN` / `ZSCAN` verification;
//! - Detailed `XPENDING <key> <group> [IDLE ms] - + <count> [consumer]` -> `XCLAIM` -> `XACK`
//!   (including dangling-PEL `XDEL`+`XCLAIM` cleanup and lazy consumer creation);
//! - High fan-in (24 workers) + slow-reader disconnect (`disconnect_us`) `NoFdOrEventLoopLeak`
//!   verification.

use dst_oracle::snapshot_verifier::{
    resolve_verifier_bins, verify_snapshot, ObservedHashField, ObservedValue, SnapshotVerifyRequest,
};
use dst_oracle::{check_run_dir, CheckReport, OracleConfig, PluginRegistry};
use dst_schema::{
    AbruptDisconnectSpec, ArgExpr, BootMode, BootstrapSpec, ByteStr, ClientHistoryRecord,
    ClientNodeEndpoint, ClientOutcome, ClientTrackingMode, CommandTemplate, DisconnectMechanism,
    ExplicitOpStep, ExplicitWorkerScript, FaultSchedule, InitialRole, KeyDataType, KeySlotSpec,
    KeyspaceSpec, LifecycleEvent, NodeRole, NodeRoleHint, NodeTracePayload, NodeTraceRecord,
    PipelineSpec, PreExecErrorRules, PreloadHashTagMode, PreloadSpec, QuiesceEnvelope, RangeU64,
    RedirectMode, RedirectPolicy, RespProtocolVersion, RespValue, ServerNodeSpec, SideEffectKind,
    SideEffectRecord, SimDiskEndpointSpec, SimFaultsEventKind, SimFaultsTraceRecord, TemplateMode,
    TemplateWeight, TopologyMode, TopologySpec, TraceAofState, ValueGenSpec, WorkerPoolSpec,
    WorkerTargetPolicy, WorkloadSpec, WorkloadTiming, SCHEMA_VERSION_V1,
};
use sim_client::monitor::parse_monitor_line;
use sim_client::resp::{encode_command, RespDecoder};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const ENV_NODE_ID: &str = "VALKEY_DST_NODE_ID";
const ENV_BOOT_ID: &str = "VALKEY_DST_BOOT_ID";
const ENV_TRACE_FILE: &str = "VALKEY_DST_TRACE_FILE";

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn locate_live_valkey_dir() -> Option<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        std::env::var_os("VALKEY_BIN_DIR").map(PathBuf::from),
        std::env::var_os("VALKEY_SERVER_BIN")
            .and_then(|p| PathBuf::from(p).parent().map(Path::to_path_buf)),
        Some(manifest_dir.join("../../../valkey/src")),
    ];
    for dir in candidates.into_iter().flatten() {
        if dir.join("valkey-server").is_file() {
            return Some(dir);
        }
    }
    let require = std::env::var("VALKEY_DST_REQUIRE_LIVE_BINS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    assert!(
        !require,
        "VALKEY_DST_REQUIRE_LIVE_BINS=1 set, but live valkey-server binary was not found (set VALKEY_BIN_DIR)"
    );
    None
}

fn locate_preload_shim_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("VALKEY_DST_PRELOAD_SHIM_DIR") {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c/build")
}

fn pick_ephemeral_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn spawn_live_valkey(
    valkey_bin: &Path,
    node_id: &str,
    port: u16,
    data_dir: &Path,
    trace_path: &Path,
    extra_args: &[&str],
) -> ChildGuard {
    let mut cmd = Command::new(valkey_bin);
    cmd.env(ENV_NODE_ID, node_id)
        .env(ENV_BOOT_ID, "1")
        .env(ENV_TRACE_FILE, trace_path)
        .args([
            "--bind",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--dir",
            data_dir.to_str().unwrap(),
            "--save",
            "",
            "--appendonly",
            "no",
            "--loglevel",
            "warning",
            "--protected-mode",
            "no",
        ])
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let child = cmd.spawn().expect("spawn live valkey-server");
    let guard = ChildGuard(Some(child));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut c) = LiveConn::connect(port, "probe", false) {
            if matches!(
                c.cmd(&[b"PING"]),
                RespValue::Status { ref val } if val.as_bytes() == b"PONG"
            ) {
                return guard;
            }
        }
        assert!(
            Instant::now() < deadline,
            "live valkey-server failed to start on port {port}"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

struct LiveConn {
    stream: TcpStream,
    conn_id: String,
    buf: Vec<u8>,
    pos: usize,
    wire_seq: u64,
}

impl LiveConn {
    fn connect(port: u16, conn_id: &str, resp3: bool) -> std::io::Result<Self> {
        let stream = TcpStream::connect(("127.0.0.1", port))?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut conn = Self {
            stream,
            conn_id: conn_id.to_owned(),
            buf: Vec::with_capacity(64 * 1024),
            pos: 0,
            wire_seq: 0,
        };
        if resp3 {
            let r = conn.cmd(&[b"HELLO", b"3"]);
            assert!(
                !matches!(r, RespValue::Error { .. }),
                "HELLO 3 failed: {r:?}"
            );
        }
        let name = format!("dst:{conn_id}");
        let r = conn.cmd(&[b"CLIENT", b"SETNAME", name.as_bytes()]);
        assert!(
            matches!(r, RespValue::Status { ref val } if val.as_bytes() == b"OK"),
            "CLIENT SETNAME failed: {r:?}"
        );
        Ok(conn)
    }

    fn send_raw(&mut self, argv: &[&[u8]]) {
        let mut out = Vec::new();
        encode_command(argv, &mut out);
        self.stream.write_all(&out).expect("write command");
    }

    fn read_reply(&mut self) -> RespValue {
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match RespDecoder::try_decode(&self.buf[self.pos..]).expect("decode RESP") {
                Some((val, consumed)) => {
                    self.pos += consumed;
                    if self.pos == self.buf.len() {
                        self.buf.clear();
                        self.pos = 0;
                    } else if self.pos >= 128 * 1024 {
                        self.buf.drain(..self.pos);
                        self.pos = 0;
                    }
                    return val;
                }
                None => {
                    let n = self.stream.read(&mut chunk).expect("read reply");
                    assert!(n > 0, "unexpected EOF on {}", self.conn_id);
                    self.buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
    }

    fn try_read_reply(&mut self, timeout: Duration) -> Option<RespValue> {
        let _ = self.stream.set_read_timeout(Some(timeout));
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match RespDecoder::try_decode(&self.buf[self.pos..]).expect("decode RESP") {
                Some((val, consumed)) => {
                    self.pos += consumed;
                    if self.pos == self.buf.len() {
                        self.buf.clear();
                        self.pos = 0;
                    } else if self.pos >= 128 * 1024 {
                        self.buf.drain(..self.pos);
                        self.pos = 0;
                    }
                    return Some(val);
                }
                None => match self.stream.read(&mut chunk) {
                    Ok(0) => return None,
                    Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                        ) =>
                    {
                        return None;
                    }
                    Err(e) => panic!("read error on {}: {e}", self.conn_id),
                },
            }
        }
    }

    fn cmd(&mut self, argv: &[&[u8]]) -> RespValue {
        self.send_raw(argv);
        self.read_reply()
    }

    fn shutdown_nosave(&mut self) {
        let mut out = Vec::new();
        encode_command(&[b"SHUTDOWN", b"NOSAVE"], &mut out);
        let _ = self.stream.write_all(&out);
        let _ = self.stream.shutdown(Shutdown::Write);
    }
}

struct RecordedOp {
    op: ClientHistoryRecord,
    invoke_wall: Instant,
    complete_wall: Instant,
}

struct RecordedSideEffect {
    se: SideEffectRecord,
    recv_wall: Instant,
}

struct Recorder {
    t0: Instant,
    next_op_id: u64,
    next_se_seq: u64,
    ops: Vec<RecordedOp>,
    side_effects: Vec<RecordedSideEffect>,
}

impl Recorder {
    fn new() -> Self {
        Self {
            t0: Instant::now(),
            next_op_id: 1,
            next_se_seq: 1,
            ops: Vec::new(),
            side_effects: Vec::new(),
        }
    }

    fn exec_single(&mut self, conn: &mut LiveConn, argv: &[&[u8]]) -> RespValue {
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        conn.wire_seq += 1;
        let wseq = conn.wire_seq;

        let invoke_wall = Instant::now();
        let reply = conn.cmd(argv);
        let complete_wall = Instant::now();

        self.ops.push(RecordedOp {
            op: ClientHistoryRecord {
                op_id,
                attempt: 1,
                worker_id: 0,
                pipe_id: None,
                target_node: "n1".into(),
                conn_id: conn.conn_id.clone(),
                wire_seq: Some(wseq),
                slot: None,
                db: 0,
                cmd: ByteStr::new(argv[0].to_vec()),
                args: argv[1..].iter().map(|a| ByteStr::new(a.to_vec())).collect(),
                sub_ops: None,
                outcome: ClientOutcome::Ok,
                error: None,
                reply: Some(reply.clone()),
                invoke_us: 0,
                complete_us: Some(0),
                disconnect_us: None,
            },
            invoke_wall,
            complete_wall,
        });
        reply
    }

    fn drain_monitor(&mut self, mon: &mut LiveConn, observer_id: &str) {
        while let Some(val) = mon.try_read_reply(Duration::from_millis(60)) {
            let recv_wall = Instant::now();
            if let RespValue::Status { val: line } = val {
                if let Some(parsed) = parse_monitor_line(line.as_bytes()) {
                    let seq = self.next_se_seq;
                    self.next_se_seq += 1;
                    self.side_effects.push(RecordedSideEffect {
                        se: SideEffectRecord {
                            seq,
                            recv_us: 0,
                            observer_id: observer_id.to_owned(),
                            node_id: "n1".into(),
                            conn_id: observer_id.to_owned(),
                            kind: SideEffectKind::Monitor {
                                server_ts_raw: parsed.server_ts_raw,
                                db: parsed.db,
                                client_addr: parsed.client_addr,
                                argv: parsed.argv,
                            },
                        },
                        recv_wall,
                    });
                }
            }
        }
    }
}

fn read_node_trace(path: &Path) -> Vec<NodeTraceRecord> {
    let f = File::open(path).expect("open node_trace.jsonl");
    BufReader::new(f)
        .lines()
        .map(|l| l.expect("read trace line"))
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<NodeTraceRecord>(&l).expect("parse NodeTraceRecord"))
        .collect()
}

fn align_timestamps(
    traces: &BTreeMap<String, Vec<NodeTraceRecord>>,
    t0: Instant,
    ops: &mut [RecordedOp],
    side_effects: &mut [RecordedSideEffect],
) {
    let min_trace_us = traces
        .values()
        .flatten()
        .map(|r| r.t_us)
        .min()
        .unwrap_or(1_000_000);
    let max_trace_us = traces
        .values()
        .flatten()
        .map(|r| r.t_us)
        .max()
        .unwrap_or(min_trace_us);

    let mut eu_by_conn_seq: BTreeMap<(String, u64), u64> = BTreeMap::new();
    for recs in traces.values() {
        for r in recs {
            if let NodeTracePayload::Mutate(m) = &r.payload {
                if let (Some(cid), Some(seq)) = (&m.conn_id, m.wire_seq) {
                    eu_by_conn_seq
                        .entry((cid.clone(), seq))
                        .and_modify(|t| *t = (*t).min(r.t_us))
                        .or_insert(r.t_us);
                }
            }
        }
    }

    let mut wall_to_us: Vec<(u64, u64)> = Vec::new();
    for rec in ops.iter() {
        if let Some(wseq) = rec.op.wire_seq {
            if let Some(&eu_t) = eu_by_conn_seq.get(&(rec.op.conn_id.clone(), wseq)) {
                let mid = (rec.invoke_wall.duration_since(t0).as_micros() as u64
                    + rec.complete_wall.duration_since(t0).as_micros() as u64)
                    / 2;
                wall_to_us.push((mid, eu_t));
            }
        }
    }
    let offset_signed: i128 = if !wall_to_us.is_empty() {
        let mut diffs: Vec<i128> = wall_to_us
            .iter()
            .map(|&(w, t)| i128::from(t) - i128::from(w))
            .collect();
        diffs.sort_unstable();
        diffs[diffs.len() / 2]
    } else {
        i128::from(min_trace_us)
    };
    let map_wall = |inst: Instant| -> u64 {
        let raw = i128::from(inst.duration_since(t0).as_micros() as u64) + offset_signed;
        raw.max(1) as u64
    };

    let mut last_comp = min_trace_us;
    for rec in ops.iter_mut() {
        let mut inv = map_wall(rec.invoke_wall).max(last_comp);
        let mut comp = map_wall(rec.complete_wall).max(inv.saturating_add(1));
        if let Some(wseq) = rec.op.wire_seq {
            if let Some(&eu_t) = eu_by_conn_seq.get(&(rec.op.conn_id.clone(), wseq)) {
                inv = inv.min(eu_t.saturating_sub(50));
                comp = comp.max(eu_t.saturating_add(50));
            }
        }
        rec.op.invoke_us = inv;
        rec.op.complete_us = Some(comp);
        last_comp = comp;
    }

    let se_floor = max_trace_us.max(last_comp).saturating_add(100);
    for (idx, se) in side_effects.iter_mut().enumerate() {
        se.se.recv_us = map_wall(se.recv_wall)
            .max(se_floor)
            .saturating_add(idx as u64);
    }
}

fn write_run_dir(
    port: u16,
    traces: &BTreeMap<String, Vec<NodeTraceRecord>>,
    ops: &[ClientHistoryRecord],
    side_effects: &[SideEffectRecord],
) -> TempDir {
    let dir = TempDir::new().expect("create run dir");
    let root = dir.path();

    let mut valkey_config = BTreeMap::new();
    valkey_config.insert("appendonly".into(), vec!["no".into()]);
    valkey_config.insert("databases".into(), vec!["16".into()]);

    let workload = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 707,
        suite: "adversarial_load_live".into(),
        timing: WorkloadTiming {
            start_ms: 0,
            fault_start_ms: 2_500,
            fault_stop_ms: 5_000,
            drain_lead_ms: 500,
            stop_time_ms: 60_000,
            op_timeout_ms: 5_000,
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
            ready_timeout_ms: 5_000,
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
        tls_fault_pools: vec![],
        explicit_worker_ops: Some(vec![ExplicitWorkerScript {
            worker_id: 1,
            target_node: "n1".into(),
            protocol: RespProtocolVersion::Resp2,
            tracking: ClientTrackingMode::Off,
            steps: vec![ExplicitOpStep::Single {
                argv: vec!["PING".into()],
                mutates_hint: false,
            }],
        }]),
    };

    let schedule = FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 707,
        scenario: "adversarial_load_live".into(),
        topology: TopologySpec {
            mode: TopologyMode::Standalone,
            switch_latency_us: 1_000,
            simdisk: SimDiskEndpointSpec {
                ip: "127.0.0.100".into(),
                data_port: 19_001,
                ctrl_port: 19_002,
            },
            client_ip: "127.0.0.200".into(),
            nodes: vec![ServerNodeSpec {
                node_id: "n1".into(),
                ip: "127.0.0.1".into(),
                port,
                cluster_bus_port: None,
                bandwidth_mbps: 1_000,
                initial_role: InitialRole::Primary,
                initial_primary_node: None,
                initial_slots: None,
                simdisk_enabled: false,
                auto_restart_ms: None,
                valkey_config,
            }],
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: 2_500,
            fault_stop_ms: 5_000,
            settle_ms: 500,
            quiesce_lead_ms: 200,
            liveness_bound_ms: 2_000,
            liveness_sustain_ms: 200,
            stop_time_ms: 60_000,
            no_quiesce: true,
        },
        expected_violations: vec![],
        sometimes_assertions: vec![],
        atoms: vec![],
    };

    fs::write(
        root.join("workload.json"),
        serde_json::to_vec_pretty(&workload).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("fault_schedule.json"),
        serde_json::to_vec_pretty(&schedule).unwrap(),
    )
    .unwrap();

    let mut ch = String::new();
    for op in ops {
        ch.push_str(&serde_json::to_string(op).unwrap());
        ch.push('\n');
    }
    fs::write(root.join("client_history.jsonl"), ch).unwrap();

    let mut se_txt = String::new();
    for se in side_effects {
        se_txt.push_str(&serde_json::to_string(se).unwrap());
        se_txt.push('\n');
    }
    fs::write(root.join("side_effects.jsonl"), se_txt).unwrap();

    fs::create_dir_all(root.join("traces")).unwrap();
    for (nid, recs) in traces {
        let nd = root.join("traces").join(nid);
        fs::create_dir_all(&nd).unwrap();
        let mut nt = String::new();
        for r in recs {
            nt.push_str(&serde_json::to_string(r).unwrap());
            nt.push('\n');
        }
        fs::write(nd.join("node_trace.jsonl"), nt).unwrap();
        fs::create_dir_all(root.join("snapshots").join(nid).join("final")).unwrap();
    }

    dir
}

fn run_oracle(run_dir: &Path) -> CheckReport {
    check_run_dir(
        run_dir,
        &OracleConfig {
            verify_snapshots: false,
            ..OracleConfig::default()
        },
        &PluginRegistry::default(),
    )
    .expect("run oracle")
}

/// Builds a deterministic binary-hostile payload exercising `\0`, `\r\n`, RESP framing
/// characters (`$`, `*`, `:`, `-`, `+`), quotes/escapes (`"`, `\`), and high bytes `0x80..=0xFF`.
fn make_binary_hostile_payload(tag: u8) -> Vec<u8> {
    let mut out = vec![
        tag, 0x00, b'\r', b'\n', b'$', b'9', b'\r', b'\n', b'*', b'3', b':', b'-', b'+', b'"',
        b'\\', b'\t', 0x07, 0x08, 0x7f,
    ];
    for b in 0x80u8..=0xffu8 {
        out.push(b);
    }
    out.extend_from_slice(&[0x00, b'\r', b'\n', tag]);
    out
}

/// Builds a deterministic 128 KiB payload mixing repeated runs and high-entropy bytes
/// (matching `ValueGenSpec::LargeBulk`).
fn make_large_bulk(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15 ^ u64::from(seed);
    while out.len() < len {
        // Alternate 1 KiB repeated runs (exercises LZF compression) and 1 KiB high-entropy
        // bytes including `\0`, `\r\n`, and `0x80..0xFF`.
        let run_len = (len - out.len()).min(1024);
        out.extend(std::iter::repeat_n(seed.wrapping_add(0x41), run_len));
        let ent_len = (len - out.len()).min(1024);
        for _ in 0..ent_len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state & 0xff) as u8);
        }
    }
    out
}

#[test]
fn live_valkey_binary_hostile_and_large_bulk_rdb_aof_and_monitor() {
    let Some(valkey_dir) = locate_live_valkey_dir() else {
        return;
    };
    let valkey_bin = valkey_dir.join("valkey-server");
    let shim_dir = locate_preload_shim_dir();
    let verifier_bins = resolve_verifier_bins(&valkey_dir, &shim_dir)
        .expect("resolve live valkey snapshot verifier bins");

    let work = TempDir::new().expect("tempdir");
    let data_dir = work.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let trace_path = work.path().join("node_trace.jsonl");
    let port = pick_ephemeral_port();

    let _server = spawn_live_valkey(
        &valkey_bin,
        "n1",
        port,
        &data_dir,
        &trace_path,
        &["--appendonly", "yes", "--appendfsync", "always"],
    );

    let mut mon = LiveConn::connect(port, "obs_mon", false).expect("connect monitor");
    let mr = mon.cmd(&[b"MONITOR"]);
    assert!(matches!(mr, RespValue::Status { ref val } if val.as_bytes() == b"OK"));

    let mut c = LiveConn::connect(port, "w0", false).expect("connect client");
    let mut rec = Recorder::new();

    let bin1 = make_binary_hostile_payload(1);
    let bin2 = make_binary_hostile_payload(2);
    let bin_field = make_binary_hostile_payload(3);
    let bin_val = make_binary_hostile_payload(4);
    let large_128k = make_large_bulk(128 * 1024, 0x11);
    let large_96k = make_large_bulk(96 * 1024, 0x22);
    let large_64k = make_large_bulk(64 * 1024, 0x33);

    // Strings: empty "", binary-hostile, and 128 KiB / 96 KiB large bulks.
    let _ = rec.exec_single(&mut c, &[b"SET", b"str:empty", b""]);
    let _ = rec.exec_single(&mut c, &[b"SET", b"str:bin", &bin1]);
    let _ = rec.exec_single(&mut c, &[b"SET", b"str:large128", &large_128k]);
    let _ = rec.exec_single(&mut c, &[b"SET", b"str:large96", &large_96k]);

    let get_empty_idx = rec.ops.len();
    let r = rec.exec_single(&mut c, &[b"GET", b"str:empty"]);
    assert_eq!(r.as_bulk().map(ByteStr::as_bytes), Some(b"".as_slice()));

    let get_bin_idx = rec.ops.len();
    let r = rec.exec_single(&mut c, &[b"GET", b"str:bin"]);
    assert_eq!(r.as_bulk().map(ByteStr::as_bytes), Some(bin1.as_slice()));

    let get_large_idx = rec.ops.len();
    let r = rec.exec_single(&mut c, &[b"GET", b"str:large128"]);
    assert_eq!(
        r.as_bulk().map(ByteStr::as_bytes),
        Some(large_128k.as_slice())
    );
    let _ = rec.exec_single(&mut c, &[b"STRLEN", b"str:large128"]);
    let _ = rec.exec_single(&mut c, &[b"GETRANGE", b"str:bin", b"0", b"31"]);
    let _ = rec.exec_single(&mut c, &[b"MGET", b"str:empty", b"str:bin", b"str:large96"]);

    // Hash with binary-hostile field/value, empty value, 64 KiB field value, and field TTL.
    let _ = rec.exec_single(
        &mut c,
        &[
            b"HSET",
            b"hash:bin",
            &bin_field,
            &bin_val,
            b"empty_f",
            b"",
            b"big_f",
            &large_64k,
        ],
    );
    let _ = rec.exec_single(
        &mut c,
        &[b"HEXPIRE", b"hash:bin", b"600", b"FIELDS", b"1", &bin_field],
    );
    let hget_bin_idx = rec.ops.len();
    let r = rec.exec_single(&mut c, &[b"HGET", b"hash:bin", &bin_field]);
    assert_eq!(r.as_bulk().map(ByteStr::as_bytes), Some(bin_val.as_slice()));
    let _ = rec.exec_single(&mut c, &[b"HGETALL", b"hash:bin"]);

    // List, Set, ZSet, Stream with binary-hostile + empty + large values.
    let _ = rec.exec_single(&mut c, &[b"RPUSH", b"list:bin", b"", &bin1, &large_64k]);
    let _ = rec.exec_single(&mut c, &[b"LRANGE", b"list:bin", b"0", b"-1"]);
    let _ = rec.exec_single(&mut c, &[b"SADD", b"set:bin", b"", &bin1, &bin2]);
    let _ = rec.exec_single(&mut c, &[b"SMEMBERS", b"set:bin"]);
    let _ = rec.exec_single(&mut c, &[b"ZADD", b"zset:bin", b"1.5", &bin1, b"2.5", b""]);
    let _ = rec.exec_single(
        &mut c,
        &[b"ZRANGE", b"zset:bin", b"0", b"-1", b"WITHSCORES"],
    );
    let _ = rec.exec_single(
        &mut c,
        &[
            b"XADD",
            b"stream:bin",
            b"100-1",
            &bin_field,
            &bin_val,
            b"big",
            &large_64k,
        ],
    );
    let _ = rec.exec_single(&mut c, &[b"XRANGE", b"stream:bin", b"-", b"+"]);

    // DUMP / RESTORE round-trip of 128 KiB binary bulk.
    let dumped = rec.exec_single(&mut c, &[b"DUMP", b"str:large128"]);
    let dump_bytes = dumped
        .as_bulk()
        .expect("DUMP must return bulk")
        .as_bytes()
        .to_vec();
    let _ = rec.exec_single(&mut c, &[b"RESTORE", b"str:restored128", b"0", &dump_bytes]);
    let r = rec.exec_single(&mut c, &[b"GET", b"str:restored128"]);
    assert_eq!(
        r.as_bulk().map(ByteStr::as_bytes),
        Some(large_128k.as_slice())
    );

    // Trigger synchronous RDB SAVE so data_dir holds BOTH a complete RDB and a complete AOF!
    let save_r = c.cmd(&[b"SAVE"]);
    assert!(matches!(save_r, RespValue::Status { ref val } if val.as_bytes() == b"OK"));

    std::thread::sleep(Duration::from_millis(80));
    rec.drain_monitor(&mut mon, "obs_mon");
    c.shutdown_nosave();
    std::thread::sleep(Duration::from_millis(80));

    // 1. Verify BOTH RDB-only and AOF-enabled snapshot_verifier reload byte-exact values!
    for appendonly in [false, true] {
        let req = SnapshotVerifyRequest::new(&data_dir, appendonly);
        let obs = verify_snapshot(&verifier_bins, &req).expect("verify_snapshot");
        assert!(
            obs.issues.is_empty(),
            "snapshot_verifier (appendonly={appendonly}) reported issues: {:?}",
            obs.issues
        );
        let db0 = obs.dbs.get(&0).expect("db 0 present");
        assert_eq!(
            db0.get(b"str:empty".as_slice()).map(|e| &e.value),
            Some(&ObservedValue::String(Vec::new()))
        );
        assert_eq!(
            db0.get(b"str:bin".as_slice()).map(|e| &e.value),
            Some(&ObservedValue::String(bin1.clone()))
        );
        assert_eq!(
            db0.get(b"str:large128".as_slice()).map(|e| &e.value),
            Some(&ObservedValue::String(large_128k.clone()))
        );
        assert_eq!(
            db0.get(b"str:large96".as_slice()).map(|e| &e.value),
            Some(&ObservedValue::String(large_96k.clone()))
        );
        assert_eq!(
            db0.get(b"str:restored128".as_slice()).map(|e| &e.value),
            Some(&ObservedValue::String(large_128k.clone()))
        );
        match db0.get(b"hash:bin".as_slice()).map(|e| &e.value) {
            Some(ObservedValue::Hash(h)) => {
                assert_eq!(h.get(&bin_field).map(|f| &f.value), Some(&bin_val));
                assert!(
                    h.get(&bin_field).and_then(|f| f.expire_at_ms).is_some(),
                    "binary hash field TTL must survive snapshot reload (appendonly={appendonly})"
                );
                assert_eq!(
                    h.get(b"empty_f".as_slice()),
                    Some(&ObservedHashField::plain(Vec::new()))
                );
                assert_eq!(
                    h.get(b"big_f".as_slice()),
                    Some(&ObservedHashField::plain(large_64k.clone()))
                );
            }
            other => panic!("unexpected hash:bin observed value: {other:?}"),
        }
        assert_eq!(
            db0.get(b"list:bin".as_slice()).map(|e| &e.value),
            Some(&ObservedValue::List(vec![
                Vec::new(),
                bin1.clone(),
                large_64k.clone()
            ]))
        );
        assert_eq!(
            db0.get(b"set:bin".as_slice()).map(|e| &e.value),
            Some(&ObservedValue::Set(BTreeSet::from([
                Vec::new(),
                bin1.clone(),
                bin2.clone()
            ])))
        );
        assert_eq!(
            db0.get(b"zset:bin".as_slice()).map(|e| &e.value),
            Some(&ObservedValue::ZSet(vec![
                (bin1.clone(), 1.5),
                (Vec::new(), 2.5)
            ]))
        );
        match db0.get(b"stream:bin".as_slice()).map(|e| &e.value) {
            Some(ObservedValue::Stream(st)) => {
                assert_eq!(st.entries.len(), 1);
                assert_eq!(st.entries[0].0, "100-1");
                assert_eq!(
                    st.entries[0].1,
                    vec![
                        (bin_field.clone(), bin_val.clone()),
                        (b"big".to_vec(), large_64k.clone()),
                    ]
                );
            }
            other => panic!("unexpected stream:bin observed value: {other:?}"),
        }
    }

    // 2. Verify full oracle check (Linearizable + NoLostVisibility on live MONITOR binary frames).
    let raw_trace = read_node_trace(&trace_path);
    let mut traces = BTreeMap::new();
    traces.insert("n1".to_owned(), raw_trace);
    align_timestamps(&traces, rec.t0, &mut rec.ops, &mut rec.side_effects);

    let base_ops: Vec<ClientHistoryRecord> = rec.ops.iter().map(|r| r.op.clone()).collect();
    let base_se: Vec<SideEffectRecord> = rec.side_effects.iter().map(|r| r.se.clone()).collect();
    assert!(
        base_se.iter().any(|se| matches!(
            &se.kind,
            SideEffectKind::Monitor { argv, .. }
                if argv.len() >= 3
                    && argv[0].as_bytes().eq_ignore_ascii_case(b"SET")
                    && argv[1].as_bytes() == b"str:bin"
                    && argv[2].as_bytes() == bin1.as_slice()
        )),
        "MONITOR must round-trip binary-hostile SET payload byte-identically"
    );

    let clean_dir = write_run_dir(port, &traces, &base_ops, &base_se);
    let clean_report = run_oracle(clean_dir.path());
    assert!(
        clean_report.ok && clean_report.violations.is_empty(),
        "binary-hostile + 128 KiB run must pass with 0 violations, got: {:#?}",
        clean_report.violations
    );

    // Negative control A: flip 1 byte in the middle of the 128 KiB GET reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        let mut bad = large_128k.clone();
        bad[65_537] ^= 0x01;
        ops[get_large_idx].reply = Some(RespValue::Bulk {
            val: ByteStr::new(bad),
        });
        let d = write_run_dir(port, &traces, &ops, &base_se);
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "1-byte flip in 128 KiB GET must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // Negative control B: corrupt 1 byte in binary-hostile HGET reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        let mut bad = bin_val.clone();
        bad[1] ^= 0xff;
        ops[hget_bin_idx].reply = Some(RespValue::Bulk {
            val: ByteStr::new(bad),
        });
        let d = write_run_dir(port, &traces, &ops, &base_se);
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "corrupted binary HGET must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // Negative control C: corrupt empty "" GET reply to single NUL byte -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        ops[get_empty_idx].reply = Some(RespValue::Bulk {
            val: ByteStr::new(vec![0x00]),
        });
        let d = write_run_dir(port, &traces, &ops, &base_se);
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "corrupted empty GET must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // Negative control D: corrupt 1 byte in binary-hostile GET reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        let mut bad = bin1.clone();
        bad[0] ^= 0x80;
        ops[get_bin_idx].reply = Some(RespValue::Bulk {
            val: ByteStr::new(bad),
        });
        let d = write_run_dir(port, &traces, &ops, &base_se);
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "corrupted binary GET must fail Linearizable: {:?}",
            rep.violations
        );
    }
}

#[test]
fn live_valkey_stateful_scan_cursors_and_negative_controls() {
    let Some(valkey_dir) = locate_live_valkey_dir() else {
        return;
    };
    let valkey_bin = valkey_dir.join("valkey-server");
    let work = TempDir::new().expect("tempdir");
    let data_dir = work.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let trace_path = work.path().join("node_trace.jsonl");
    let port = pick_ephemeral_port();

    // Force hashtable encodings for Hash/Set/ZSet so multi-step *SCAN yields real non-zero cursors.
    let _server = spawn_live_valkey(
        &valkey_bin,
        "n1",
        port,
        &data_dir,
        &trace_path,
        &[
            "--hash-max-listpack-entries",
            "4",
            "--set-max-listpack-entries",
            "4",
            "--set-max-intset-entries",
            "4",
            "--zset-max-listpack-entries",
            "4",
        ],
    );

    let mut mon = LiveConn::connect(port, "obs_mon", false).expect("connect monitor");
    let mr = mon.cmd(&[b"MONITOR"]);
    assert!(matches!(mr, RespValue::Status { ref val } if val.as_bytes() == b"OK"));

    let mut c = LiveConn::connect(port, "w0", false).expect("connect client");
    let mut rec = Recorder::new();

    for i in 0..40 {
        let k = format!("sk:{i:02}");
        let v = format!("v:{i:02}");
        let f = format!("f:{i:02}");
        let m = format!("m:{i:02}");
        let sc = format!("{}.5", i);
        let _ = rec.exec_single(&mut c, &[b"SET", k.as_bytes(), v.as_bytes()]);
        let _ = rec.exec_single(&mut c, &[b"HSET", b"scan:h", f.as_bytes(), v.as_bytes()]);
        let _ = rec.exec_single(&mut c, &[b"SADD", b"scan:s", m.as_bytes()]);
        let _ = rec.exec_single(&mut c, &[b"ZADD", b"scan:z", sc.as_bytes(), m.as_bytes()]);
    }
    // Add a hash field with a long TTL so HSCAN exercises Valkey 9.x hash-field-expiry hashtables.
    let _ = rec.exec_single(
        &mut c,
        &[b"HEXPIRE", b"scan:h", b"600", b"FIELDS", b"1", b"f:00"],
    );

    // Helper to walk a real stateful cursor loop from "0" -> c1 -> ... -> "0".
    let walk_scan = |rec: &mut Recorder,
                     c: &mut LiveConn,
                     cmd: &[u8],
                     key: Option<&[u8]>,
                     extra: &[&[u8]]|
     -> (usize, usize, bool) {
        let mut cursor = b"0".to_vec();
        let mut first_nonempty_idx: Option<usize> = None;
        let mut steps = 0usize;
        let mut saw_nonzero = false;
        loop {
            let op_idx = rec.ops.len();
            let mut argv: Vec<&[u8]> = vec![cmd];
            if let Some(k) = key {
                argv.push(k);
            }
            argv.push(&cursor);
            argv.push(b"COUNT");
            argv.push(b"5");
            argv.extend_from_slice(extra);
            let reply = rec.exec_single(c, &argv);
            let RespValue::Array { elements } = reply else {
                panic!("expected Array from {:?}, got {reply:?}", cmd);
            };
            let next_c = elements[0]
                .as_bulk()
                .expect("cursor bulk")
                .as_bytes()
                .to_vec();
            let items_len = match &elements[1] {
                RespValue::Array { elements: items } => items.len(),
                other => panic!("expected items Array, got {other:?}"),
            };
            if items_len > 0 && first_nonempty_idx.is_none() {
                first_nonempty_idx = Some(op_idx);
            }
            steps += 1;
            if next_c != b"0" {
                saw_nonzero = true;
            }
            cursor = next_c;
            if cursor == b"0" || steps > 200 {
                break;
            }
        }
        assert_eq!(cursor, b"0", "scan loop must terminate at cursor 0");
        (
            first_nonempty_idx.expect("scan returned >=1 item"),
            steps,
            saw_nonzero,
        )
    };

    let (scan_idx, _, scan_nz) = walk_scan(&mut rec, &mut c, b"SCAN", None, &[]);
    let (hscan_idx, _, hscan_nz) = walk_scan(&mut rec, &mut c, b"HSCAN", Some(b"scan:h"), &[]);
    let (_, _, _) = walk_scan(&mut rec, &mut c, b"HSCAN", Some(b"scan:h"), &[b"NOVALUES"]);
    let (sscan_idx, _, sscan_nz) = walk_scan(&mut rec, &mut c, b"SSCAN", Some(b"scan:s"), &[]);
    let (zscan_idx, _, zscan_nz) = walk_scan(&mut rec, &mut c, b"ZSCAN", Some(b"scan:z"), &[]);
    let (_, _, _) = walk_scan(&mut rec, &mut c, b"ZSCAN", Some(b"scan:z"), &[b"NOSCORES"]);

    assert!(scan_nz, "SCAN must exercise real non-zero cursor");
    assert!(hscan_nz, "HSCAN must exercise real non-zero cursor");
    assert!(sscan_nz, "SSCAN must exercise real non-zero cursor");
    assert!(zscan_nz, "ZSCAN must exercise real non-zero cursor");

    // Absent-key HSCAN / SSCAN / ZSCAN return ["0", []].
    let absent_sscan_idx = rec.ops.len();
    let r = rec.exec_single(&mut c, &[b"SSCAN", b"scan:missing", b"0", b"COUNT", b"5"]);
    assert_eq!(
        r,
        RespValue::Array {
            elements: vec![
                RespValue::Bulk {
                    val: ByteStr::from("0")
                },
                RespValue::Array { elements: vec![] },
            ]
        }
    );
    let _ = rec.exec_single(&mut c, &[b"HSCAN", b"scan:missing", b"0", b"COUNT", b"5"]);
    let _ = rec.exec_single(&mut c, &[b"ZSCAN", b"scan:missing", b"0", b"COUNT", b"5"]);

    // Wrongtype SSCAN / ZSCAN return -WRONGTYPE.
    let wt_s = rec.exec_single(&mut c, &[b"SSCAN", b"sk:00", b"0"]);
    assert!(matches!(wt_s, RespValue::Error { ref code, .. } if code == "WRONGTYPE"));
    let wt_z = rec.exec_single(&mut c, &[b"ZSCAN", b"sk:00", b"0"]);
    assert!(matches!(wt_z, RespValue::Error { ref code, .. } if code == "WRONGTYPE"));

    std::thread::sleep(Duration::from_millis(60));
    rec.drain_monitor(&mut mon, "obs_mon");
    c.shutdown_nosave();
    std::thread::sleep(Duration::from_millis(60));

    let raw_trace = read_node_trace(&trace_path);
    let mut traces = BTreeMap::new();
    traces.insert("n1".to_owned(), raw_trace);
    align_timestamps(&traces, rec.t0, &mut rec.ops, &mut rec.side_effects);

    let base_ops: Vec<ClientHistoryRecord> = rec.ops.iter().map(|r| r.op.clone()).collect();
    let base_se: Vec<SideEffectRecord> = rec.side_effects.iter().map(|r| r.se.clone()).collect();

    // Baseline check: ALL invariants (Linearizable + NoLostVisibility on SCAN/HSCAN/SSCAN/ZSCAN) PASS.
    let clean_dir = write_run_dir(port, &traces, &base_ops, &base_se);
    let clean_report = run_oracle(clean_dir.path());
    assert!(
        clean_report.ok && clean_report.violations.is_empty(),
        "stateful SCAN/HSCAN/SSCAN/ZSCAN run must pass with 0 violations, got: {:#?}",
        clean_report.violations
    );

    // NC1: Bogus key injected into SCAN reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[scan_idx].reply {
            if let RespValue::Array { elements: keys } = &mut elements[1] {
                keys.push(RespValue::Bulk {
                    val: ByteStr::from("phantom:key"),
                });
            }
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC1 (bogus SCAN key) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC2: Non-numeric cursor in SCAN reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[scan_idx].reply {
            elements[0] = RespValue::Bulk {
                val: ByteStr::from("not_a_cursor"),
            };
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC2 (non-numeric SCAN cursor) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC3: Corrupted field value in HSCAN reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[hscan_idx].reply {
            if let RespValue::Array { elements: items } = &mut elements[1] {
                items[1] = RespValue::Bulk {
                    val: ByteStr::from("corrupted_val"),
                };
            }
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC3 (corrupted HSCAN value) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC4: Bogus member injected into SSCAN reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[sscan_idx].reply {
            if let RespValue::Array { elements: items } = &mut elements[1] {
                items.push(RespValue::Bulk {
                    val: ByteStr::from("phantom_member"),
                });
            }
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC4 (bogus SSCAN member) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC5: Corrupted score in ZSCAN reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[zscan_idx].reply {
            if let RespValue::Array { elements: items } = &mut elements[1] {
                items[1] = RespValue::Bulk {
                    val: ByteStr::from("999999.25"),
                };
            }
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC5 (corrupted ZSCAN score) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC6: Odd-length ZSCAN items array -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[zscan_idx].reply {
            if let RespValue::Array { elements: items } = &mut elements[1] {
                items.pop();
            }
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC6 (odd ZSCAN items) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC7: Non-zero cursor returned for absent key SSCAN -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[absent_sscan_idx].reply {
            elements[0] = RespValue::Bulk {
                val: ByteStr::from("16"),
            };
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC7 (non-zero cursor on absent SSCAN) must fail Linearizable: {:?}",
            rep.violations
        );
    }
}

#[test]
fn live_valkey_detailed_xpending_xclaim_xack_and_negative_controls() {
    let Some(valkey_dir) = locate_live_valkey_dir() else {
        return;
    };
    let valkey_bin = valkey_dir.join("valkey-server");
    let work = TempDir::new().expect("tempdir");
    let data_dir = work.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let trace_path = work.path().join("node_trace.jsonl");
    let port = pick_ephemeral_port();

    let _server = spawn_live_valkey(&valkey_bin, "n1", port, &data_dir, &trace_path, &[]);

    let mut mon = LiveConn::connect(port, "obs_mon", false).expect("connect monitor");
    let mr = mon.cmd(&[b"MONITOR"]);
    assert!(matches!(mr, RespValue::Status { ref val } if val.as_bytes() == b"OK"));

    let mut c = LiveConn::connect(port, "w0", false).expect("connect client");
    let mut rec = Recorder::new();

    let bin_val = make_binary_hostile_payload(9);
    let _ = rec.exec_single(&mut c, &[b"XADD", b"st:work", b"100-1", b"f", b"v1"]);
    let _ = rec.exec_single(&mut c, &[b"XADD", b"st:work", b"100-2", b"f", b"v2"]);
    let _ = rec.exec_single(&mut c, &[b"XADD", b"st:work", b"100-3", b"f", &bin_val]);
    let _ = rec.exec_single(&mut c, &[b"XADD", b"st:work", b"100-4", b"f", b"v4"]);
    let _ = rec.exec_single(&mut c, &[b"XGROUP", b"CREATE", b"st:work", b"g1", b"0"]);
    let _ = rec.exec_single(
        &mut c,
        &[
            b"XREADGROUP",
            b"GROUP",
            b"g1",
            b"c1",
            b"COUNT",
            b"4",
            b"STREAMS",
            b"st:work",
            b">",
        ],
    );

    // Summary XPENDING + detailed range XPENDING (all, consumer-filtered, and IDLE).
    let _ = rec.exec_single(&mut c, &[b"XPENDING", b"st:work", b"g1"]);
    let r_pend1 = rec.exec_single(&mut c, &[b"XPENDING", b"st:work", b"g1", b"-", b"+", b"4"]);
    assert!(matches!(r_pend1, RespValue::Array { ref elements } if elements.len() == 4));
    let _ = rec.exec_single(
        &mut c,
        &[b"XPENDING", b"st:work", b"g1", b"-", b"+", b"2", b"c1"],
    );
    let _ = rec.exec_single(
        &mut c,
        &[
            b"XPENDING",
            b"st:work",
            b"g1",
            b"IDLE",
            b"0",
            b"-",
            b"+",
            b"4",
        ],
    );

    // Claim 100-1 to c2 -> delivery_count becomes 2; verify via detailed XPENDING.
    let xclaim_idx = rec.ops.len();
    let r_claim = rec.exec_single(
        &mut c,
        &[b"XCLAIM", b"st:work", b"g1", b"c2", b"0", b"100-1"],
    );
    assert!(matches!(r_claim, RespValue::Array { ref elements } if elements.len() == 1));

    let xpend_after_claim_idx = rec.ops.len();
    let r_pend2 = rec.exec_single(&mut c, &[b"XPENDING", b"st:work", b"g1", b"-", b"+", b"4"]);
    assert!(matches!(r_pend2, RespValue::Array { ref elements } if elements.len() == 4));

    // XACK 100-1, then XDEL 100-2 + XCLAIM 100-2 (exercises dangling PEL cleanup!).
    let _ = rec.exec_single(&mut c, &[b"XACK", b"st:work", b"g1", b"100-1"]);
    let _ = rec.exec_single(&mut c, &[b"XDEL", b"st:work", b"100-2"]);
    let r_dangling = rec.exec_single(
        &mut c,
        &[b"XCLAIM", b"st:work", b"g1", b"c2", b"0", b"100-2"],
    );
    assert!(matches!(r_dangling, RespValue::Array { ref elements } if elements.is_empty()));

    // Verify 100-2 was removed from PEL by XCLAIM.
    let r_pend3 = rec.exec_single(&mut c, &[b"XPENDING", b"st:work", b"g1", b"-", b"+", b"4"]);
    assert!(matches!(r_pend3, RespValue::Array { ref elements } if elements.len() == 2));

    // XCLAIM on a brand-new consumer with a non-pending ID (returns [], 0 propagation).
    let r_empty_claim = rec.exec_single(
        &mut c,
        &[b"XCLAIM", b"st:work", b"g1", b"c_lazy", b"0", b"999999-0"],
    );
    assert!(matches!(r_empty_claim, RespValue::Array { ref elements } if elements.is_empty()));

    // Claim binary-payload entry 100-3 with JUSTID, then XACK remaining entries.
    let _ = rec.exec_single(
        &mut c,
        &[
            b"XCLAIM", b"st:work", b"g1", b"c2", b"0", b"100-3", b"JUSTID",
        ],
    );
    let _ = rec.exec_single(&mut c, &[b"XACK", b"st:work", b"g1", b"100-3", b"100-4"]);
    let r_pend_empty = rec.exec_single(&mut c, &[b"XPENDING", b"st:work", b"g1", b"-", b"+", b"4"]);
    assert!(matches!(r_pend_empty, RespValue::Array { ref elements } if elements.is_empty()));

    std::thread::sleep(Duration::from_millis(60));
    rec.drain_monitor(&mut mon, "obs_mon");
    c.shutdown_nosave();
    std::thread::sleep(Duration::from_millis(60));

    let raw_trace = read_node_trace(&trace_path);
    let mut traces = BTreeMap::new();
    traces.insert("n1".to_owned(), raw_trace);
    align_timestamps(&traces, rec.t0, &mut rec.ops, &mut rec.side_effects);

    let base_ops: Vec<ClientHistoryRecord> = rec.ops.iter().map(|r| r.op.clone()).collect();
    let base_se: Vec<SideEffectRecord> = rec.side_effects.iter().map(|r| r.se.clone()).collect();

    let clean_dir = write_run_dir(port, &traces, &base_ops, &base_se);
    let clean_report = run_oracle(clean_dir.path());
    assert!(
        clean_report.ok && clean_report.violations.is_empty(),
        "detailed XPENDING -> XCLAIM -> XACK run must pass with 0 violations, got: {:#?}",
        clean_report.violations
    );

    // NC1: Bogus entry_id in detailed XPENDING reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[xpend_after_claim_idx].reply {
            if let RespValue::Array { elements: row } = &mut elements[0] {
                row[0] = RespValue::Bulk {
                    val: ByteStr::from("999999-0"),
                };
            }
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC1 (bogus XPENDING entry_id) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC2: Wrong consumer_name in detailed XPENDING reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[xpend_after_claim_idx].reply {
            if let RespValue::Array { elements: row } = &mut elements[0] {
                row[1] = RespValue::Bulk {
                    val: ByteStr::from("wrong_consumer"),
                };
            }
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC2 (wrong XPENDING consumer) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC3: Negative elapsed_ms in detailed XPENDING reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[xpend_after_claim_idx].reply {
            if let RespValue::Array { elements: row } = &mut elements[0] {
                row[2] = RespValue::Int { val: -5 };
            }
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC3 (negative XPENDING elapsed_ms) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC4: Wrong delivery_count in detailed XPENDING reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[xpend_after_claim_idx].reply {
            if let RespValue::Array { elements: row } = &mut elements[0] {
                row[3] = RespValue::Int { val: 99 };
            }
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC4 (wrong XPENDING delivery_count) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC5: Bogus entry ID in XCLAIM reply -> Linearizable fails.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[xclaim_idx].reply {
            if let RespValue::Array { elements: entry } = &mut elements[0] {
                entry[0] = RespValue::Bulk {
                    val: ByteStr::from("888888-0"),
                };
            }
        }
        let rep = run_oracle(write_run_dir(port, &traces, &ops, &base_se).path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC5 (bogus XCLAIM entry_id) must fail Linearizable: {:?}",
            rep.violations
        );
    }
}

#[test]
fn high_fanin_slow_reader_disconnect_preserves_fd_and_busy_spin_detection() {
    // 24 workers + an earlier slow-reader disconnect (`outcome=Unknown, complete_us=None,
    // disconnect_us=Some(3_000_000)`) must:
    //   1. Pass NoFdOrEventLoopLeak cleanly when post-quiesce FDs/clients/wakeups converge.
    //   2. STILL catch a post-quiesce busy-spin or stuck `clients_to_close` even after an
    //      earlier slow-reader disconnect (proving `disconnect_us` bounds `op_end`).
    let build_run = |final_wakeups: u64, stuck_to_close: u32| -> TempDir {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        let mut cfg = BTreeMap::new();
        cfg.insert("appendonly".into(), vec!["no".into()]);
        cfg.insert("save".into(), vec![String::new()]);

        let workload = WorkloadSpec {
            schema_version: SCHEMA_VERSION_V1,
            seed: 909,
            suite: "l2_fanin_unit".into(),
            timing: WorkloadTiming {
                start_ms: 0,
                fault_start_ms: 2_500,
                fault_stop_ms: 6_000,
                drain_lead_ms: 500,
                stop_time_ms: 9_000,
                op_timeout_ms: 5_000,
                no_quiesce: false,
            },
            nodes: vec![ClientNodeEndpoint {
                node_id: "n1".into(),
                ip: "127.0.0.1".into(),
                port: 6379,
                tls_port: None,
                role_hint: NodeRoleHint::Primary,
            }],
            bootstrap: BootstrapSpec {
                ready_timeout_ms: 5_000,
                wait_repl_connected: false,
                wait_cluster_ok: false,
                init_commands: vec![],
            },
            preload: PreloadSpec {
                enabled: false,
                target_node: "n1".into(),
                db: 0,
                key_prefix: "k:".into(),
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
            keyspaces: vec![KeyspaceSpec {
                id: "ks".into(),
                data_type: KeyDataType::String,
                prefix: "k:".into(),
                count: 16,
                hot_key_bias_pct: 0,
                slot_spec: KeySlotSpec::Untagged,
            }],
            value_generators: BTreeMap::from([(
                "bin".into(),
                ValueGenSpec::Binary {
                    min_bytes: 0,
                    max_bytes: 64,
                },
            )]),
            command_templates: vec![CommandTemplate {
                id: "get_k".into(),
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
                watch_keys: vec![],
                sub_commands: vec![],
            }],
            worker_pools: vec![WorkerPoolSpec {
                pool_id: "fanin_24".into(),
                count: 24,
                target: WorkerTargetPolicy::FixedNode {
                    node_id: "n1".into(),
                },
                protocol: RespProtocolVersion::Resp2,
                tracking: ClientTrackingMode::Off,
                auth: None,
                dbs: vec![0],
                db_switch_prob_pct: 0,
                pacing_us: RangeU64 { min: 100, max: 200 },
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
                use_tls: false,
                dynamic_multi: None,
                dynamic_eval: None,
                wire_framing: None,
                slow_reader: None,
                traffic_phases: Vec::new(),
                stateful_workflow: None,
                weights: vec![TemplateWeight {
                    template_id: "get_k".into(),
                    weight: 1,
                }],
            }],
            observer_pools: vec![],
            tls: None,
            tls_fault_pools: vec![],
            explicit_worker_ops: None,
        };

        let schedule = FaultSchedule {
            schema_version: SCHEMA_VERSION_V1,
            seed: 909,
            scenario: "l2_fanin_unit".into(),
            topology: TopologySpec {
                mode: TopologyMode::Standalone,
                switch_latency_us: 1_000,
                simdisk: SimDiskEndpointSpec {
                    ip: "127.0.0.100".into(),
                    data_port: 19_001,
                    ctrl_port: 19_002,
                },
                client_ip: "127.0.0.200".into(),
                nodes: vec![ServerNodeSpec {
                    node_id: "n1".into(),
                    ip: "127.0.0.1".into(),
                    port: 6379,
                    cluster_bus_port: None,
                    bandwidth_mbps: 1_000,
                    initial_role: InitialRole::Primary,
                    initial_primary_node: None,
                    initial_slots: None,
                    simdisk_enabled: false,
                    auto_restart_ms: None,
                    valkey_config: cfg,
                }],
            },
            quiesce: QuiesceEnvelope {
                fault_start_ms: 2_500,
                fault_stop_ms: 6_000,
                settle_ms: 400,
                quiesce_lead_ms: 300,
                liveness_bound_ms: 1_000,
                liveness_sustain_ms: 500,
                stop_time_ms: 9_000,
                no_quiesce: false,
            },
            expected_violations: vec![],
            sometimes_assertions: vec![],
            atoms: vec![],
        };

        // Earlier slow-reader disconnect at t=3.0s (`complete_us: None, disconnect_us: Some(3_000_000)`)
        // plus a normal post-recovery `Ok` read at t=7.5s (well before the 8.6s..9.2s idle window).
        let ops = [
            ClientHistoryRecord {
                op_id: 1,
                attempt: 1,
                worker_id: 7,
                pipe_id: None,
                target_node: "n1".into(),
                conn_id: "w7".into(),
                wire_seq: Some(1),
                slot: None,
                db: 0,
                cmd: ByteStr::from("MGET"),
                args: vec![ByteStr::from("k:0")],
                sub_ops: None,
                outcome: ClientOutcome::Unknown,
                error: Some("eof".into()),
                reply: None,
                invoke_us: 2_900_000,
                complete_us: None,
                disconnect_us: Some(3_000_000),
            },
            ClientHistoryRecord {
                op_id: 2,
                attempt: 1,
                worker_id: 7,
                pipe_id: None,
                target_node: "n1".into(),
                conn_id: "w7_reconn".into(),
                wire_seq: Some(1),
                slot: None,
                db: 0,
                cmd: ByteStr::from("GET"),
                args: vec![ByteStr::from("k:0")],
                sub_ops: None,
                outcome: ClientOutcome::Ok,
                error: None,
                reply: Some(RespValue::Nil),
                invoke_us: 7_500_000,
                complete_us: Some(7_501_000),
                disconnect_us: None,
            },
        ];

        let node_trace = vec![
            NodeTraceRecord {
                node_id: "n1".into(),
                boot_id: 1,
                seq: 1,
                t_us: 100,
                wall_ms: 946_684_800_000,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                    schema_version: Some(1),
                    mode: BootMode::Empty,
                    run_id: "run_fanin".into(),
                    role: NodeRole::Primary,
                    aof_state: TraceAofState::Off,
                    replid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    repl_offset: 0,
                    replid2: "0000000000000000000000000000000000000000".into(),
                    second_replid_offset: -1,
                    aof_base_file: None,
                    aof_incr_files: vec![],
                }),
            },
            NodeTraceRecord {
                node_id: "n1".into(),
                boot_id: 1,
                seq: 2,
                t_us: 500,
                wall_ms: 946_684_800_001,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::EventLoopState {
                    ae_registered_fds: 4,
                    ae_high_priority_fds: 0,
                    ae_maxfd: 10,
                    ae_poll_wakeups: 10,
                    clients_count: 0,
                    clients_to_close: 0,
                    clients_pending_read: 0,
                    clients_pending_write: 0,
                    blocked_clients: 0,
                    tls_pending_list_len: 0,
                }),
            },
            NodeTraceRecord {
                node_id: "n1".into(),
                boot_id: 1,
                seq: 3,
                t_us: 8_600_000,
                wall_ms: 946_684_808_600,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::EventLoopState {
                    ae_registered_fds: 28,
                    ae_high_priority_fds: 0,
                    ae_maxfd: 40,
                    ae_poll_wakeups: 1_000,
                    clients_count: 24,
                    clients_to_close: 0,
                    clients_pending_read: 0,
                    clients_pending_write: 0,
                    blocked_clients: 0,
                    tls_pending_list_len: 0,
                }),
            },
            NodeTraceRecord {
                node_id: "n1".into(),
                boot_id: 1,
                seq: 4,
                t_us: 9_200_000,
                wall_ms: 946_684_809_200,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::EventLoopState {
                    ae_registered_fds: 4,
                    ae_high_priority_fds: 0,
                    ae_maxfd: 40,
                    ae_poll_wakeups: final_wakeups,
                    clients_count: 0,
                    clients_to_close: stuck_to_close,
                    clients_pending_read: 0,
                    clients_pending_write: 0,
                    blocked_clients: 0,
                    tls_pending_list_len: 0,
                }),
            },
        ];

        let mk_sf = |t_us: u64, accepts: u64, closes: u64| SimFaultsTraceRecord {
            t_us,
            node_id: "n1".into(),
            event: SimFaultsEventKind::FdEpollSummary,
            clock: None,
            wall_ms: None,
            delta_us: None,
            ppm: None,
            start_ms: None,
            end_ms: None,
            freeze_monotonic: None,
            duration_us: None,
            src: None,
            dst: None,
            port: None,
            mode: None,
            direction: None,
            fd: None,
            open_accepted_tcp_fds: Some(0),
            open_connect_tcp_fds: Some(0),
            epoll_registered_fds: Some(4),
            total_accepts: Some(accepts),
            total_closes: Some(closes),
            close_while_in_epoll_count: Some(0),
        };
        let sf_trace = vec![mk_sf(500, 0, 0), mk_sf(9_200_000, 25, 25)];

        fs::write(
            root.join("workload.json"),
            serde_json::to_vec_pretty(&workload).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("fault_schedule.json"),
            serde_json::to_vec_pretty(&schedule).unwrap(),
        )
        .unwrap();
        let mut ch = String::new();
        for op in &ops {
            ch.push_str(&serde_json::to_string(op).unwrap());
            ch.push('\n');
        }
        fs::write(root.join("client_history.jsonl"), ch).unwrap();
        fs::write(root.join("side_effects.jsonl"), "").unwrap();

        let nd = root.join("traces/n1");
        fs::create_dir_all(&nd).unwrap();
        let mut nt = String::new();
        for r in &node_trace {
            nt.push_str(&serde_json::to_string(r).unwrap());
            nt.push('\n');
        }
        fs::write(nd.join("node_trace.jsonl"), nt).unwrap();

        let mut sft = String::new();
        for r in &sf_trace {
            sft.push_str(&serde_json::to_string(r).unwrap());
            sft.push('\n');
        }
        fs::write(nd.join("simfaults_trace.jsonl"), sft).unwrap();
        fs::create_dir_all(root.join("snapshots/n1/final")).unwrap();
        dir
    };

    // Clean convergence after 24-worker fan-in + slow-reader disconnect -> 0 violations.
    let clean_rep = run_oracle(build_run(1_040, 0).path());
    assert!(
        clean_rep.ok && clean_rep.violations.is_empty(),
        "clean 24-worker convergence must pass: {:?}",
        clean_rep.violations
    );

    // Negative control: idle busy-spin after earlier slow-reader disconnect MUST still be caught!
    let spin_rep = run_oracle(build_run(20_000, 0).path());
    assert!(
        spin_rep
            .violations
            .iter()
            .any(|v| v.invariant == "NoFdOrEventLoopLeak"),
        "busy-spin after earlier slow-reader disconnect must fail NoFdOrEventLoopLeak: {:?}",
        spin_rep.violations
    );

    // Negative control: stuck `clients_to_close` after earlier slow-reader disconnect MUST be caught!
    let stuck_rep = run_oracle(build_run(1_040, 1).path());
    assert!(
        stuck_rep
            .violations
            .iter()
            .any(|v| v.invariant == "NoFdOrEventLoopLeak"),
        "stuck clients_to_close must fail NoFdOrEventLoopLeak: {:?}",
        stuck_rep.violations
    );
}
