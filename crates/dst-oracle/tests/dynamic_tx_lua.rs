// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Live `valkey-server` cross-check and negative-control suite for Phase L1:
//! Dynamic `MULTI/EXEC` and Dynamic `EVAL` / `EVAL_RO` (`--dst_dyn:{pcall|call|ro}`)
//! verification across all Valkey command families (Strings, Hashes + Hash Field Expiry,
//! Lists + Blocking, Sets, ZSets + Blocking, Streams + Blocking, Bitmaps/Bitfields,
//! Geo, HyperLogLog, `SORT`/`COPY`, and `PUBLISH`/`SPUBLISH`) on both RESP2 and RESP3,
//! plus live Primary->Replica `EVAL_RO` verification.

use dst_oracle::{check_run_dir, CheckReport, OracleConfig, PluginRegistry};
use dst_schema::{
    BootstrapSpec, ByteStr, ClientHistoryRecord, ClientNodeEndpoint, ClientOutcome, FaultSchedule,
    InitialRole, NodeRoleHint, NodeTracePayload, NodeTraceRecord, PreExecErrorRules,
    PreloadHashTagMode, PreloadSpec, PubSubSubKind, QuiesceEnvelope, RedirectMode, RedirectPolicy,
    RespValue, ServerNodeSpec, SideEffectKind, SideEffectRecord, SimDiskEndpointSpec, SubOpRecord,
    TopologyMode, TopologySpec, WorkloadSpec, WorkloadTiming, SCHEMA_VERSION_V1,
};
use sim_client::eval::{build_dynamic_eval_argv, DynamicEvalMode};
use sim_client::monitor::parse_monitor_line;
use sim_client::resp::{encode_command, RespDecoder};
use std::collections::BTreeMap;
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

fn locate_live_valkey_server() -> Option<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        std::env::var_os("VALKEY_SERVER_BIN").map(PathBuf::from),
        std::env::var_os("VALKEY_BIN_DIR").map(|d| PathBuf::from(d).join("valkey-server")),
        Some(manifest_dir.join("../../../valkey/src/valkey-server")),
    ];
    for path in candidates.into_iter().flatten() {
        if path.is_file() {
            return Some(path);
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
    fs::create_dir_all(data_dir).unwrap();
    let mut cmd = Command::new(valkey_bin);
    cmd.args([
        "--bind",
        "127.0.0.1",
        "--port",
        &port.to_string(),
        "--protected-mode",
        "no",
        "--save",
        "",
        "--appendonly",
        "no",
        "--databases",
        "16",
        "--dir",
        data_dir.to_str().unwrap(),
        "--hz",
        "100",
        "--repl-diskless-sync-delay",
        "0",
        "--loglevel",
        "warning",
    ])
    .args(extra_args)
    .env(ENV_NODE_ID, node_id)
    .env(ENV_BOOT_ID, "1")
    .env(ENV_TRACE_FILE, trace_path)
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    let mut child = cmd.spawn().expect("spawn live valkey-server");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            child.try_wait().unwrap().is_none(),
            "live valkey-server `{node_id}` exited early"
        );
        if let Ok(mut c) = RespClient::connect(port, node_id, "probe", false) {
            if matches!(
                c.raw_cmd(&[b"PING"]),
                Ok(RespValue::Status { ref val }) if val.as_bytes() == b"PONG"
            ) {
                return ChildGuard(Some(child));
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for live valkey-server `{node_id}` on port {port}"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

struct RespClient {
    stream: TcpStream,
    buf: Vec<u8>,
    node_id: String,
    conn_id: String,
    wire_seq: u64,
}

impl RespClient {
    fn connect(port: u16, node_id: &str, conn_id: &str, resp3: bool) -> Result<Self, String> {
        let stream =
            TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("connect error: {e}"))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let mut client = Self {
            stream,
            buf: Vec::new(),
            node_id: node_id.to_owned(),
            conn_id: conn_id.to_owned(),
            wire_seq: 0,
        };
        if conn_id != "probe" {
            let dst_name = format!("dst:{conn_id}");
            let r = client.raw_cmd(&[b"CLIENT", b"SETNAME", dst_name.as_bytes()])?;
            if !matches!(r, RespValue::Status { ref val } if val.as_bytes() == b"OK") {
                return Err(format!("CLIENT SETNAME failed: {r:?}"));
            }
            if resp3 {
                let r = client.raw_cmd(&[b"HELLO", b"3"])?;
                if matches!(r, RespValue::Error { .. }) {
                    return Err(format!("HELLO 3 failed: {r:?}"));
                }
            }
        }
        Ok(client)
    }

    fn send_raw(&mut self, argv: &[&[u8]]) -> Result<u64, String> {
        let seq = self.wire_seq;
        self.wire_seq += 1;
        let mut out = Vec::new();
        encode_command(argv, &mut out);
        self.stream
            .write_all(&out)
            .map_err(|e| format!("write error: {e}"))?;
        Ok(seq)
    }

    fn recv_reply(&mut self) -> Result<RespValue, String> {
        let mut chunk = [0u8; 8192];
        loop {
            if let Some((val, consumed)) =
                RespDecoder::try_decode(&self.buf).map_err(|e| format!("decode error: {e}"))?
            {
                self.buf.drain(..consumed);
                return Ok(val);
            }
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err("unexpected EOF".to_owned()),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("read error: {e}")),
            }
        }
    }

    fn try_recv_nonblocking(&mut self, timeout: Duration) -> Option<RespValue> {
        let _ = self.stream.set_read_timeout(Some(timeout));
        if let Ok(Some((val, consumed))) = RespDecoder::try_decode(&self.buf) {
            self.buf.drain(..consumed);
            return Some(val);
        }
        let mut chunk = [0u8; 8192];
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => return None,
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    if let Ok(Some((val, consumed))) = RespDecoder::try_decode(&self.buf) {
                        self.buf.drain(..consumed);
                        return Some(val);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return None;
                }
                Err(_) => return None,
            }
        }
    }

    fn raw_cmd(&mut self, argv: &[&[u8]]) -> Result<RespValue, String> {
        let _ = self.send_raw(argv)?;
        self.recv_reply()
    }

    fn shutdown_nosave(mut self) {
        let _ = self.send_raw(&[b"SHUTDOWN", b"NOSAVE"]);
        let _ = self.stream.shutdown(Shutdown::Write);
    }
}

struct RecordedOp {
    op: ClientHistoryRecord,
    inv_rel_us: u64,
    comp_rel_us: u64,
}

struct RecordedSideEffect {
    se: SideEffectRecord,
    recv_rel_us: u64,
}

struct LiveRecorder {
    t0: Instant,
    next_op_id: u64,
    ops: Vec<RecordedOp>,
    side_effects: Vec<RecordedSideEffect>,
    next_se_seq: u64,
}

impl LiveRecorder {
    fn new() -> Self {
        Self {
            t0: Instant::now(),
            next_op_id: 1,
            ops: Vec::new(),
            side_effects: Vec::new(),
            next_se_seq: 1,
        }
    }

    fn rel_us(&self) -> u64 {
        self.t0.elapsed().as_micros() as u64
    }

    fn exec_single(&mut self, client: &mut RespClient, argv: &[&str]) -> RespValue {
        let raw: Vec<&[u8]> = argv.iter().map(|s| s.as_bytes()).collect();
        let inv = self.rel_us();
        let wseq = client.send_raw(&raw).expect("send single cmd");
        let reply = client.recv_reply().expect("recv single reply");
        let comp = self.rel_us();
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        let cmd_bs = ByteStr::from(argv[0]);
        let args_bs: Vec<ByteStr> = argv[1..].iter().map(|s| ByteStr::from(*s)).collect();
        self.ops.push(RecordedOp {
            op: ClientHistoryRecord {
                op_id,
                attempt: 1,
                worker_id: 1,
                conn_id: client.conn_id.clone(),
                wire_seq: Some(wseq),
                target_node: client.node_id.clone(),
                db: 0,
                slot: None,
                pipe_id: None,
                invoke_us: inv,
                complete_us: Some(comp),
                disconnect_us: None,
                cmd: cmd_bs,
                args: args_bs,
                sub_ops: None,
                outcome: ClientOutcome::Ok,
                reply: Some(reply.clone()),
                error: None,
            },
            inv_rel_us: inv,
            comp_rel_us: comp,
        });
        reply
    }

    fn exec_multi(
        &mut self,
        client: &mut RespClient,
        watch_keys: &[&str],
        interleave: Option<(&mut RespClient, &[&str])>,
        subs: &[Vec<&str>],
    ) -> RespValue {
        if !watch_keys.is_empty() {
            let mut w_argv: Vec<&[u8]> = vec![b"WATCH"];
            w_argv.extend(watch_keys.iter().map(|k| k.as_bytes()));
            let wr = client.raw_cmd(&w_argv).expect("WATCH");
            assert!(matches!(wr, RespValue::Status { ref val } if val.as_bytes() == b"OK"));
        }
        if let Some((other_client, other_argv)) = interleave {
            let _ = self.exec_single(other_client, other_argv);
        }
        let inv = self.rel_us();
        let mr = client.raw_cmd(&[b"MULTI"]).expect("MULTI");
        assert!(matches!(mr, RespValue::Status { ref val } if val.as_bytes() == b"OK"));
        let mut sub_ops = Vec::with_capacity(subs.len());
        for sub in subs {
            let raw: Vec<&[u8]> = sub.iter().map(|s| s.as_bytes()).collect();
            let sub_wseq = client.send_raw(&raw).expect("send queue sub-op");
            let qr = client.recv_reply().expect("recv queue sub-op");
            sub_ops.push(SubOpRecord {
                cmd: ByteStr::from(sub[0]),
                args: sub[1..].iter().map(|s| ByteStr::from(*s)).collect(),
                slot: None,
                wire_seq: sub_wseq,
                queue_reply: Some(qr),
            });
        }
        let exec_wseq = client.send_raw(&[b"EXEC"]).expect("send EXEC");
        let reply = client.recv_reply().expect("recv EXEC reply");
        let comp = self.rel_us();
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        self.ops.push(RecordedOp {
            op: ClientHistoryRecord {
                op_id,
                attempt: 1,
                worker_id: 1,
                conn_id: client.conn_id.clone(),
                wire_seq: Some(exec_wseq),
                target_node: client.node_id.clone(),
                db: 0,
                slot: None,
                pipe_id: None,
                invoke_us: inv,
                complete_us: Some(comp),
                disconnect_us: None,
                cmd: ByteStr::from("MULTI"),
                args: Vec::new(),
                sub_ops: Some(sub_ops),
                outcome: ClientOutcome::Ok,
                reply: Some(reply.clone()),
                error: None,
            },
            inv_rel_us: inv,
            comp_rel_us: comp,
        });
        reply
    }

    fn exec_dynamic_eval(
        &mut self,
        client: &mut RespClient,
        mode: DynamicEvalMode,
        cmds: &[Vec<&str>],
    ) -> RespValue {
        let bs_cmds: Vec<Vec<ByteStr>> = cmds
            .iter()
            .map(|c| c.iter().map(|s| ByteStr::from(*s)).collect())
            .collect();
        let (argv_bs, _) = build_dynamic_eval_argv(mode, &bs_cmds).expect("build dynamic eval");
        let raw: Vec<&[u8]> = argv_bs.iter().map(ByteStr::as_bytes).collect();
        let inv = self.rel_us();
        let wseq = client.send_raw(&raw).expect("send dynamic EVAL");
        let reply = client.recv_reply().expect("recv dynamic EVAL reply");
        let comp = self.rel_us();
        let op_id = self.next_op_id;
        self.next_op_id += 1;

        // Match `sim-client` (`engine.rs:775`): script runtime errors classify as `Unknown`.
        let (outcome, error) = if matches!(reply, RespValue::Error { .. }) {
            (
                ClientOutcome::Unknown,
                Some("script_runtime_err".to_owned()),
            )
        } else {
            (ClientOutcome::Ok, None)
        };

        self.ops.push(RecordedOp {
            op: ClientHistoryRecord {
                op_id,
                attempt: 1,
                worker_id: 1,
                conn_id: client.conn_id.clone(),
                wire_seq: Some(wseq),
                target_node: client.node_id.clone(),
                db: 0,
                slot: None,
                pipe_id: None,
                invoke_us: inv,
                complete_us: Some(comp),
                disconnect_us: None,
                cmd: argv_bs[0].clone(),
                args: argv_bs[1..].to_vec(),
                sub_ops: None,
                outcome,
                reply: Some(reply.clone()),
                error,
            },
            inv_rel_us: inv,
            comp_rel_us: comp,
        });
        reply
    }

    fn drain_monitor(&mut self, mon: &mut RespClient, observer_id: &str) {
        while let Some(frame) = mon.try_recv_nonblocking(Duration::from_millis(20)) {
            let recv_rel = self.rel_us();
            let raw = match &frame {
                RespValue::Status { val } | RespValue::Bulk { val } => val.as_bytes(),
                _ => continue,
            };
            let Some(parsed) = parse_monitor_line(raw) else {
                continue;
            };
            let seq = self.next_se_seq;
            self.next_se_seq += 1;
            self.side_effects.push(RecordedSideEffect {
                se: SideEffectRecord {
                    seq,
                    recv_us: recv_rel,
                    observer_id: observer_id.to_owned(),
                    node_id: mon.node_id.clone(),
                    conn_id: mon.conn_id.clone(),
                    kind: SideEffectKind::Monitor {
                        server_ts_raw: parsed.server_ts_raw,
                        db: parsed.db,
                        client_addr: parsed.client_addr,
                        argv: parsed.argv,
                    },
                },
                recv_rel_us: recv_rel,
            });
        }
    }

    fn record_subscribe_ack(
        &mut self,
        sub: &RespClient,
        observer_id: &str,
        sub_kind: PubSubSubKind,
        target: &str,
    ) {
        let recv_rel = self.rel_us();
        let seq = self.next_se_seq;
        self.next_se_seq += 1;
        self.side_effects.push(RecordedSideEffect {
            se: SideEffectRecord {
                seq,
                recv_us: recv_rel,
                observer_id: observer_id.to_owned(),
                node_id: sub.node_id.clone(),
                conn_id: sub.conn_id.clone(),
                kind: SideEffectKind::PubSubSubscribeAck {
                    sub_kind,
                    target: ByteStr::from(target),
                },
            },
            recv_rel_us: recv_rel,
        });
    }

    fn drain_pubsub(&mut self, sub: &mut RespClient, observer_id: &str) {
        while let Some(frame) = sub.try_recv_nonblocking(Duration::from_millis(20)) {
            let recv_rel = self.rel_us();
            let RespValue::Array { elements } = frame else {
                continue;
            };
            if elements.len() < 3 {
                continue;
            }
            let kind_str = elements[0]
                .as_bulk()
                .and_then(ByteStr::as_str)
                .unwrap_or("");
            let sub_kind = match kind_str {
                "message" => PubSubSubKind::Message,
                "smessage" => PubSubSubKind::Smessage,
                _ => continue,
            };
            let (Some(ch), Some(payload)) = (elements[1].as_bulk(), elements[2].as_bulk()) else {
                continue;
            };
            let seq = self.next_se_seq;
            self.next_se_seq += 1;
            self.side_effects.push(RecordedSideEffect {
                se: SideEffectRecord {
                    seq,
                    recv_us: recv_rel,
                    observer_id: observer_id.to_owned(),
                    node_id: sub.node_id.clone(),
                    conn_id: sub.conn_id.clone(),
                    kind: SideEffectKind::PubSub {
                        sub_kind,
                        pattern: None,
                        channel: ch.clone(),
                        payload: payload.clone(),
                    },
                },
                recv_rel_us: recv_rel,
            });
        }
    }
}

fn read_node_trace(path: &Path) -> Vec<NodeTraceRecord> {
    let f = File::open(path).expect("open node_trace.jsonl");
    BufReader::new(f)
        .lines()
        .map(|l| l.expect("read line"))
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<NodeTraceRecord>(&l).expect("parse NodeTraceRecord"))
        .collect()
}

/// Computes the exact constant `CLOCK_MONOTONIC` offset aligning `LiveRecorder` relative
/// microseconds onto `valkey-server`'s `dstNowMonotonicUs()` timestamps.
fn align_timestamps(
    traces: &BTreeMap<String, Vec<NodeTraceRecord>>,
    ops: &mut [RecordedOp],
    side_effects: &mut [RecordedSideEffect],
) {
    let mut trace_t_by_wire: BTreeMap<(String, String, u64), u64> = BTreeMap::new();
    let mut max_boot_t_us = 0u64;
    for (node_id, recs) in traces {
        for r in recs {
            match &r.payload {
                NodeTracePayload::Lifecycle(dst_schema::LifecycleEvent::Boot { .. }) => {
                    max_boot_t_us = max_boot_t_us.max(r.t_us);
                }
                NodeTracePayload::Mutate(m) => {
                    if let (Some(cid), Some(wseq)) = (&m.conn_id, m.wire_seq) {
                        trace_t_by_wire
                            .entry((node_id.clone(), cid.clone(), wseq))
                            .or_insert(r.t_us);
                    }
                }
                _ => {}
            }
        }
    }

    let mut lo_off = max_boot_t_us;
    let mut hi_off = u64::MAX;
    for rec in ops.iter() {
        let Some(wseq) = rec.op.wire_seq else {
            continue;
        };
        let key = (rec.op.target_node.clone(), rec.op.conn_id.clone(), wseq);
        if let Some(&eu_t) = trace_t_by_wire.get(&key) {
            lo_off = lo_off.max(eu_t.saturating_sub(rec.comp_rel_us));
            hi_off = hi_off.min(eu_t.saturating_sub(rec.inv_rel_us));
        }
    }
    let offset_us = if lo_off <= hi_off && hi_off < u64::MAX {
        lo_off + (hi_off - lo_off) / 2
    } else {
        lo_off
    };

    for rec in ops.iter_mut() {
        rec.op.invoke_us = rec.inv_rel_us + offset_us;
        rec.op.complete_us = Some(rec.comp_rel_us + offset_us);
        // Guard tiny cross-thread jitter for any op whose server timestamp fell 1-2us on edge.
        if let Some(wseq) = rec.op.wire_seq {
            let key = (rec.op.target_node.clone(), rec.op.conn_id.clone(), wseq);
            if let Some(&eu_t) = trace_t_by_wire.get(&key) {
                if rec.op.invoke_us > eu_t {
                    rec.op.invoke_us = eu_t;
                }
                if rec.op.complete_us.unwrap() < eu_t {
                    rec.op.complete_us = Some(eu_t);
                }
            }
        }
    }
    for rec in side_effects.iter_mut() {
        rec.se.recv_us = rec.recv_rel_us + offset_us;
    }
}

fn write_run_dir(
    mode: TopologyMode,
    node_specs: &[(String, u16, InitialRole, NodeRoleHint)],
    traces: &BTreeMap<String, Vec<NodeTraceRecord>>,
    client_ops: &[ClientHistoryRecord],
    side_effects: &[SideEffectRecord],
) -> TempDir {
    let dir = TempDir::new().expect("run dir");
    let mut valkey_config = BTreeMap::new();
    valkey_config.insert("appendonly".into(), vec!["no".into()]);
    valkey_config.insert("databases".into(), vec!["16".into()]);

    let workload = WorkloadSpec {
        schema_version: SCHEMA_VERSION_V1,
        seed: 1,
        suite: "dynamic_tx_lua_live".into(),
        timing: WorkloadTiming {
            start_ms: 0,
            fault_start_ms: 2_500,
            fault_stop_ms: 5_000,
            stop_time_ms: 60_000,
            drain_lead_ms: 500,
            op_timeout_ms: 5_000,
            no_quiesce: false,
        },
        nodes: node_specs
            .iter()
            .enumerate()
            .map(|(i, (nid, port, _, hint))| ClientNodeEndpoint {
                node_id: nid.clone(),
                ip: format!("127.0.0.{}", i + 1),
                port: *port,
                tls_port: None,
                role_hint: *hint,
            })
            .collect(),
        bootstrap: BootstrapSpec {
            ready_timeout_ms: 5_000,
            wait_repl_connected: false,
            wait_cluster_ok: false,
            init_commands: vec![],
        },
        preload: PreloadSpec {
            enabled: false,
            target_node: node_specs[0].0.clone(),
            db: 0,
            key_prefix: "p:".into(),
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
        explicit_worker_ops: Some(vec![dst_schema::ExplicitWorkerScript {
            worker_id: 1,
            target_node: node_specs[0].0.clone(),
            protocol: dst_schema::RespProtocolVersion::Resp2,
            tracking: dst_schema::ClientTrackingMode::Off,
            steps: vec![dst_schema::ExplicitOpStep::Single {
                argv: vec!["PING".into()],
                mutates_hint: false,
            }],
        }]),
    };

    let schedule = FaultSchedule {
        schema_version: SCHEMA_VERSION_V1,
        seed: 1,
        scenario: "dynamic_tx_lua_live".into(),
        topology: TopologySpec {
            mode,
            switch_latency_us: 1_000,
            simdisk: SimDiskEndpointSpec {
                ip: "127.0.0.100".into(),
                data_port: 19_001,
                ctrl_port: 19_002,
            },
            client_ip: "127.0.0.200".into(),
            nodes: node_specs
                .iter()
                .enumerate()
                .map(|(i, (nid, port, role, _))| ServerNodeSpec {
                    node_id: nid.clone(),
                    ip: format!("127.0.0.{}", i + 1),
                    port: *port,
                    cluster_bus_port: None,
                    bandwidth_mbps: 1_000,
                    initial_role: *role,
                    initial_primary_node: if *role == InitialRole::Replica {
                        Some(node_specs[0].0.clone())
                    } else {
                        None
                    },
                    initial_slots: None,
                    simdisk_enabled: false,
                    auto_restart_ms: None,
                    valkey_config: valkey_config.clone(),
                })
                .collect(),
        },
        quiesce: QuiesceEnvelope {
            fault_start_ms: 2_500,
            fault_stop_ms: 5_000,
            settle_ms: 500,
            quiesce_lead_ms: 200,
            liveness_bound_ms: 2_000,
            liveness_sustain_ms: 200,
            stop_time_ms: 60_000,
            no_quiesce: false,
        },
        expected_violations: vec![],
        sometimes_assertions: vec![],
        atoms: vec![],
    };

    fs::write(
        dir.path().join("workload.json"),
        serde_json::to_vec_pretty(&workload).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.path().join("fault_schedule.json"),
        serde_json::to_vec_pretty(&schedule).unwrap(),
    )
    .unwrap();
    fs::write(dir.path().join("simdisk_events.jsonl"), b"").unwrap();

    let mut hist_buf = String::new();
    for op in client_ops {
        hist_buf.push_str(&serde_json::to_string(op).unwrap());
        hist_buf.push('\n');
    }
    fs::write(dir.path().join("client_history.jsonl"), hist_buf).unwrap();

    let mut se_buf = String::new();
    for se in side_effects {
        se_buf.push_str(&serde_json::to_string(se).unwrap());
        se_buf.push('\n');
    }
    fs::write(dir.path().join("side_effects.jsonl"), se_buf).unwrap();

    for (nid, recs) in traces {
        let tdir = dir.path().join("traces").join(nid);
        fs::create_dir_all(&tdir).unwrap();
        let mut tb = String::new();
        for r in recs {
            tb.push_str(&serde_json::to_string(r).unwrap());
            tb.push('\n');
        }
        fs::write(tdir.join("node_trace.jsonl"), tb).unwrap();
        fs::create_dir_all(dir.path().join("snapshots").join(nid).join("final")).unwrap();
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
    .expect("oracle run")
}

#[test]
fn live_valkey_dynamic_multi_and_eval_all_families_and_negative_controls() {
    let Some(valkey_bin) = locate_live_valkey_server() else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let trace_path = tmp.path().join("node_trace.jsonl");
    let port = pick_ephemeral_port();
    let _server = spawn_live_valkey(
        &valkey_bin,
        "n1",
        port,
        &tmp.path().join("data"),
        &trace_path,
        &[],
    );

    let mut c2 = RespClient::connect(port, "n1", "c_resp2", false).expect("connect resp2");
    let mut c3 = RespClient::connect(port, "n1", "c_resp3", true).expect("connect resp3");
    let mut mon = RespClient::connect(port, "n1", "obs_mon", false).expect("connect monitor");
    let mut sub = RespClient::connect(port, "n1", "obs_sub", false).expect("connect sub");

    let mut rec = LiveRecorder::new();

    // Arm live MONITOR and SUBSCRIBE/SSUBSCRIBE observers.
    let mr = mon.raw_cmd(&[b"MONITOR"]).expect("MONITOR");
    assert!(matches!(mr, RespValue::Status { ref val } if val.as_bytes() == b"OK"));

    let _ = sub
        .raw_cmd(&[b"SUBSCRIBE", b"ch:dyn"])
        .expect("SUBSCRIBE ch:dyn");
    rec.record_subscribe_ack(&sub, "obs_sub", PubSubSubKind::Message, "ch:dyn");
    let _ = sub
        .raw_cmd(&[b"SSUBSCRIBE", b"sch:dyn"])
        .expect("SSUBSCRIBE sch:dyn");
    rec.record_subscribe_ack(&sub, "obs_sub", PubSubSubKind::Smessage, "sch:dyn");

    // ------------------------------------------------------------------------
    // 1. Dynamic MULTI/EXEC across ALL command families (RESP2 + RESP3)
    // ------------------------------------------------------------------------

    // 1a. Strings + Pub/Sub + Control + noop-before-write on SAME key + INCRBYFLOAT + past PXAT
    let multi_str_idx = rec.ops.len();
    let r = rec.exec_multi(
        &mut c2,
        &[],
        None,
        &[
            vec!["PING"],
            vec!["ECHO", "hi-multi"],
            vec!["PUBLISH", "ch:dyn", "m-pub-1"],
            vec!["SPUBLISH", "sch:dyn", "m-spub-1"],
            vec!["SET", "s:k1", "10"],
            vec!["SET", "s:k1", "999", "NX"], // definitely noop -> Nil (must NOT steal next SET!)
            vec!["SET", "s:k1", "20", "EX", "300"],
            vec!["INCRBYFLOAT", "s:k1", "2.5"], // rewrites to SET KEEPTTL!
            vec!["SET", "s:past_absent", "v", "PXAT", "1000"], // past PXAT on absent -> OK noop
            vec!["SET", "s:past_exists", "old"],
            vec!["SET", "s:past_exists", "v", "PXAT", "1000"], // past PXAT on existing -> DEL
            vec!["RENAME", "s:k1", "s:k1"],                    // same-key noop -> OK
            vec!["SETRANGE", "s:k1", "0", ""],                 // empty SETRANGE noop
            vec!["GET", "s:k1"],
            vec!["MGET", "s:k1", "s:past_absent", "s:past_exists"],
            vec!["SET", "s:delme", "bye"],
            vec!["GETDEL", "s:delme"],
            vec!["SET", "s:ex", "val"],
            vec!["GETEX", "s:ex", "EX", "120"],
            vec!["PTTL", "s:ex"],
            vec!["PERSIST", "s:ex"],
            vec!["DBSIZE"],
            vec!["SET", "s:nonint", "not-a-number"],
            vec!["INCR", "s:nonint"], // inline semantic ERR inside MULTI
        ],
    );
    assert!(matches!(r, RespValue::Array { ref elements } if elements.len() == 24));

    // 1b. Hashes + all 12 Hash Field Expiration commands (RESP3)
    let r = rec.exec_multi(
        &mut c3,
        &[],
        None,
        &[
            vec!["HSET", "h:1", "f1", "10", "f2", "hello"],
            vec!["HMSET", "h:1", "f3", "world"],
            vec!["HSETNX", "h:1", "f1", "ignored"], // noop -> 0
            vec!["HSETNX", "h:1", "f4", "created"], // mutates -> 1
            vec!["HINCRBY", "h:1", "f1", "5"],
            vec!["HINCRBYFLOAT", "h:1", "f1", "0.5"],
            vec![
                "HSETEX", "h:1", "EX", "300", "FIELDS", "2", "fe1", "v1", "fe2", "v2",
            ],
            vec![
                "HSETEX", "h:1", "FNX", "EX", "300", "FIELDS", "1", "fe1", "no",
            ], // noop -> 0
            vec![
                "HSETEX", "h:1", "PXAT", "1000", "FIELDS", "1", "fe_dead", "x",
            ], // immediate expire
            vec!["HEXPIRE", "h:1", "200", "FIELDS", "2", "f2", "missing_f"],
            vec!["HPEXPIRE", "h:1", "250000", "FIELDS", "1", "f3"],
            vec!["HPERSIST", "h:1", "FIELDS", "2", "f3", "f4"],
            vec!["HTTL", "h:1", "FIELDS", "2", "fe1", "f3"],
            vec!["HPTTL", "h:1", "FIELDS", "1", "f2"],
            vec!["HEXPIRETIME", "h:1", "FIELDS", "1", "fe1"],
            vec!["HPEXPIRETIME", "h:1", "FIELDS", "1", "fe1"],
            vec![
                "HGETEX",
                "h:1",
                "EX",
                "400",
                "FIELDS",
                "2",
                "fe2",
                "missing_f",
            ],
            vec!["HGETEX", "h:1", "PERSIST", "FIELDS", "1", "fe2"],
            vec!["HGETDEL", "h:1", "FIELDS", "2", "f4", "missing_f"],
            vec!["HGETALL", "h:1"],
            vec!["HLEN", "h:1"],
            vec!["HDEL", "h:1", "fe1", "nonexistent"],
        ],
    );
    assert!(matches!(r, RespValue::Array { ref elements } if elements.len() == 22));

    // 1c. Lists + Blocking commands (empty -> Nil & non-empty -> pop) + Sets + SPOP (SREM & DEL)
    let r = rec.exec_multi(
        &mut c2,
        &[],
        None,
        &[
            vec!["BLPOP", "l:empty", "1"], // deny_blocking -> Nil
            vec!["BRPOP", "l:empty", "1"], // deny_blocking -> Nil
            vec!["BLMOVE", "l:empty", "l:dst", "LEFT", "RIGHT", "1"], // deny_blocking -> Nil
            vec!["RPUSH", "l:1", "a", "b", "c", "d"],
            vec!["LINSERT", "l:1", "BEFORE", "missing_pivot", "x"], // noop -> -1
            vec!["LINSERT", "l:1", "BEFORE", "b", "ab"],
            vec!["BLPOP", "l:1", "1"], // pops "a" -> LPOP
            vec!["BRPOP", "l:1", "1"], // pops "d" -> RPOP
            vec!["BLMOVE", "l:1", "l:dst", "LEFT", "RIGHT", "1"], // pops "ab" -> LMOVE
            vec!["LTRIM", "l:1", "0", "10"], // noop OK
            vec!["LRANGE", "l:1", "0", "-1"],
            vec!["SADD", "set:1", "m1", "m2", "m3", "m4"],
            vec!["SADD", "set:2", "m2", "m3", "m5"],
            vec!["SUNIONSTORE", "set:u", "set:1", "set:2"],
            vec!["SINTERSTORE", "set:i", "set:1", "set:2"],
            vec!["SDIFFSTORE", "set:d", "set:1", "set:2"],
            vec!["SPOP", "set:1"],       // single -> SREM
            vec!["SPOP", "set:1", "2"],  // partial -> SREM
            vec!["SPOP", "set:1", "10"], // >= scard -> DEL
            vec!["SPOP", "set:1"],       // empty -> Nil noop
            vec!["SMEMBERS", "set:i"],
        ],
    );
    assert!(matches!(r, RespValue::Array { ref elements } if elements.len() == 21));

    // 1d. ZSets + Blocking (BZPOPMIN/BZPOPMAX/BZMPOP) + Streams + Blocking (XREAD/XREADGROUP/XCLAIM)
    let r = rec.exec_multi(
        &mut c3,
        &[],
        None,
        &[
            vec!["BZPOPMIN", "z:empty", "1"],                         // Nil
            vec!["BZPOPMAX", "z:empty", "1"],                         // Nil
            vec!["BZMPOP", "1", "1", "z:empty", "MIN", "COUNT", "2"], // Nil
            vec![
                "ZADD", "z:1", "1.5", "a", "2.5", "b", "3.5", "c", "4.5", "d",
            ],
            vec!["ZINCRBY", "z:1", "0.5", "b"],
            vec!["ZRANK", "z:1", "b", "WITHSCORE"],
            vec!["ZRANGE", "z:1", "0", "-1", "WITHSCORES"],
            vec!["BZPOPMIN", "z:1", "1"], // ZPOPMIN
            vec!["BZPOPMAX", "z:1", "1"], // ZPOPMAX
            vec!["BZMPOP", "1", "1", "z:1", "MIN", "COUNT", "1"], // ZPOPMIN
            vec!["ZADD", "z:2", "10", "x", "20", "y"],
            vec!["ZCOUNT", "z:2", "5", "25"],
            vec!["ZSCORE", "z:2", "x"],
            vec!["ZMSCORE", "z:2", "x", "missing"],
            vec!["ZREMRANGEBYSCORE", "z:2", "15", "25"],
            vec!["XADD", "st:1", "1-1", "k", "v1"],
            vec!["XADD", "st:1", "1-2", "k", "v2"],
            vec!["XADD", "st:1", "1-3", "k", "v3"],
            vec!["XGROUP", "CREATE", "st:1", "g1", "0"],
            vec!["XREAD", "BLOCK", "100", "STREAMS", "st:1", "$"], // Nil (deny_blocking)
            vec!["XREAD", "BLOCK", "100", "STREAMS", "st:1", "0-0"], // returns 3 entries
            vec![
                "XREADGROUP",
                "GROUP",
                "g1",
                "c1",
                "COUNT",
                "1",
                "BLOCK",
                "100",
                "STREAMS",
                "st:1",
                ">",
            ],
            vec![
                "XREADGROUP",
                "GROUP",
                "g1",
                "c1",
                "COUNT",
                "1",
                "BLOCK",
                "100",
                "STREAMS",
                "st:1",
                ">",
            ],
            vec!["XGROUP", "CREATE", "st:1", "g2", "$"], // immediately after XREADGROUP!
            vec![
                "XREADGROUP",
                "GROUP",
                "g2",
                "c_noack",
                "NOACK",
                "STREAMS",
                "st:1",
                ">",
            ], // Nil + CREATECONSUMER
            vec!["XCLAIM", "st:1", "g1", "c2", "0", "1-1", "1-2"],
            vec!["XACK", "st:1", "g1", "1-1"],
            vec!["XPENDING", "st:1", "g1"],
            vec!["XDEL", "st:1", "1-3"],
            vec!["XLEN", "st:1"],
        ],
    );
    assert!(matches!(r, RespValue::Array { ref elements } if elements.len() == 30));

    // 1e. Extended types (Bitmaps/Bitfields, Geo, HLL, SORT/COPY) + WATCH abort
    let r = rec.exec_multi(
        &mut c2,
        &[],
        None,
        &[
            vec!["SETBIT", "bm:1", "7", "1"],
            vec!["GETBIT", "bm:1", "7"],
            vec!["BITCOUNT", "bm:1"],
            vec!["BITPOS", "bm:1", "1"],
            vec!["BITOP", "OR", "bm:dst", "bm:1"],
            vec!["BITFIELD", "bm:1", "INCRBY", "u8", "0", "3"],
            vec!["BITFIELD_RO", "bm:1", "GET", "u8", "0"],
            vec![
                "GEOADD",
                "geo:1",
                "-122.4194",
                "37.7749",
                "sf",
                "-122.2711",
                "37.8044",
                "oak",
            ],
            vec!["GEODIST", "geo:1", "sf", "oak", "km"],
            vec!["GEOPOS", "geo:1", "sf", "missing"],
            vec!["GEOHASH", "geo:1", "sf"],
            vec![
                "GEOSEARCH",
                "geo:1",
                "FROMLONLAT",
                "-122.4194",
                "37.7749",
                "BYRADIUS",
                "50",
                "km",
            ],
            vec![
                "GEOSEARCHSTORE",
                "geo:dst",
                "geo:1",
                "FROMLONLAT",
                "-122.4194",
                "37.7749",
                "BYRADIUS",
                "50",
                "km",
            ],
            vec!["PFADD", "hll:1", "a", "b", "c"],
            vec!["PFADD", "hll:2", "c", "d"],
            vec!["PFCOUNT", "hll:1"],
            vec!["PFCOUNT", "hll:1", "hll:2"],
            vec!["PFMERGE", "hll:m", "hll:1", "hll:2"],
            vec!["RPUSH", "num:1", "3", "1", "2"],
            vec!["SORT", "num:1", "ASC"],
            vec!["SORT", "num:1", "ASC", "STORE", "num:sorted"],
            vec!["SORT_RO", "num:1", "DESC"],
            vec!["COPY", "s:k1", "s:k1_copy", "REPLACE"],
        ],
    );
    assert!(matches!(r, RespValue::Array { ref elements } if elements.len() == 23));

    // WATCH-aborted MULTI (`Nil`).
    let r_watch = rec.exec_multi(
        &mut c2,
        &["s:k1"],
        Some((&mut c3, &["SET", "s:k1", "watch_mutated"])),
        &[vec!["SET", "s:k1", "should_not_commit"]],
    );
    assert!(r_watch.is_nil(), "WATCH-aborted MULTI should return Nil");

    // ------------------------------------------------------------------------
    // 2. Dynamic EVAL `--dst_dyn:pcall` across ALL command families (RESP2 & RESP3)
    // ------------------------------------------------------------------------

    let eval_pcall_idx = rec.ops.len();
    let r = rec.exec_dynamic_eval(
        &mut c3, // RESP3 connection verifying Lua resp=2 reply shapes!
        DynamicEvalMode::Pcall,
        &[
            vec!["PING"],
            vec!["ECHO", "lua-pcall"],
            vec!["PUBLISH", "ch:dyn", "lua-pcall-pub"],
            vec!["SPUBLISH", "sch:dyn", "lua-pcall-spub"],
            vec!["SET", "lua:s1", "5"],
            vec!["SET", "lua:s1", "5", "NX"], // same-value noop -> Nil (must NOT steal next SET!)
            vec!["SET", "lua:s1", "5"],       // same-value mutating SET
            vec!["INCRBYFLOAT", "lua:s1", "1.25"],
            vec!["GET", "lua:s1"],
            vec!["HGET", "lua:s1", "f"], // inline WRONGTYPE caught by pcall!
            vec![
                "HSETEX", "lua:h1", "EX", "300", "FIELDS", "2", "a", "1", "b", "2",
            ],
            // Past EXAT on an absent field returns Int(1) with 0 propagated records; must NOT
            // steal the following KEEPTTL HSETEX on the same hash key (sweep Fix 1 & Fix 3b).
            vec![
                "HSETEX", "lua:h1", "EXAT", "1", "FIELDS", "1", "ghost_f", "ghost_v",
            ],
            vec![
                "HSETEX", "lua:h1", "KEEPTTL", "FIELDS", "1", "keep_f", "keep_v",
            ],
            vec!["HEXPIRE", "lua:h1", "200", "FIELDS", "1", "a"],
            vec!["HGETEX", "lua:h1", "PERSIST", "FIELDS", "1", "a"],
            // Missing-field HGETDEL returns [nil] (0 propagation); must NOT steal the next
            // HGETDEL's HDEL record in MONITOR check_lua_monitor_frame (sweep Fix 1).
            vec!["HGETDEL", "lua:h1", "FIELDS", "1", "missing_f"],
            vec!["HGETDEL", "lua:h1", "FIELDS", "1", "b"],
            vec!["HGETALL", "lua:h1"],
            vec!["RPUSH", "lua:l1", "x", "y"],
            vec!["BLPOP", "lua:l1", "1"],
            vec!["BLPOP", "lua:empty_l", "1"], // Nil
            vec!["SADD", "lua:set1", "p", "q", "r"],
            vec!["SPOP", "lua:set1", "2"],
            vec!["ZADD", "lua:z1", "1.5", "m1", "2.5", "m2"],
            vec!["BZPOPMIN", "lua:z1", "1"],
            vec!["BZMPOP", "1", "1", "lua:z1", "MAX", "COUNT", "1"],
            vec!["XADD", "lua:st1", "2-1", "f", "val"],
            vec!["XGROUP", "CREATE", "lua:st1", "lg", "0"],
            vec![
                "XREADGROUP",
                "GROUP",
                "lg",
                "lc",
                "COUNT",
                "1",
                "BLOCK",
                "100",
                "STREAMS",
                "lua:st1",
                ">",
            ],
            vec!["SETBIT", "lua:bm", "3", "1"],
            vec!["BITFIELD", "lua:bm", "INCRBY", "u8", "0", "2"],
            // GEOADD XX CH on an absent member returns Int(0) (0 propagation); must NOT steal
            // the following GEOADD's ZADD record (sweep Fix 1 & Fix 3a).
            vec![
                "GEOADD", "lua:geo", "XX", "CH", "-0.1276", "0.0", "absent_m",
            ],
            vec!["GEOADD", "lua:geo", "-122.4194", "37.7749", "sf"],
            vec!["GEOPOS", "lua:geo", "sf"],
            vec!["PFADD", "lua:hll", "e1", "e2"],
            vec!["PFCOUNT", "lua:hll"],
            vec!["RPUSH", "lua:num", "9", "4", "7"],
            vec!["SORT", "lua:num", "ASC", "STORE", "lua:num_sorted"],
            vec!["COPY", "lua:s1", "lua:s1_copy", "REPLACE"],
        ],
    );
    assert!(
        matches!(r, RespValue::Array { ref elements } if elements.len() == 39),
        "pcall dynamic EVAL reply: {r:?}"
    );

    // Unpinned all-noop/read-only dynamic EVAL pcall (emits NO EU!).
    let r = rec.exec_dynamic_eval(
        &mut c2,
        DynamicEvalMode::Pcall,
        &[
            vec!["GET", "lua:s1"],
            vec!["DEL", "lua:definitely_absent"],
            vec!["SET", "lua:s1", "nope", "NX"],
            vec!["HGET", "lua:s1", "wrongtype_field"],
        ],
    );
    assert!(matches!(r, RespValue::Array { ref elements } if elements.len() == 4));

    // ------------------------------------------------------------------------
    // 3. Dynamic EVAL `--dst_dyn:call` (success + mid-script aborts WITH & WITHOUT EU)
    // ------------------------------------------------------------------------

    let eval_call_ok_idx = rec.ops.len();
    let r = rec.exec_dynamic_eval(
        &mut c2,
        DynamicEvalMode::Call,
        &[
            vec!["SET", "atom:a", "v1"],
            vec!["SET", "atom:b", "v1"],
            vec!["PUBLISH", "ch:dyn", "lua-call-pub"],
            vec!["GET", "atom:a"],
        ],
    );
    assert!(matches!(r, RespValue::Array { ref elements } if elements.len() == 4));

    // Mid-script `call` abort WITH committed EU (SET + PUBLISH commit, then INCR on non-int fails).
    let eval_call_abort_eu_idx = rec.ops.len();
    let r = rec.exec_dynamic_eval(
        &mut c2,
        DynamicEvalMode::Call,
        &[
            vec!["SET", "abort:committed", "yes"],
            vec!["PUBLISH", "ch:dyn", "lua-abort-pub"],
            vec!["INCR", "s:nonint"], // fails with ERR @user_script:5!
            vec!["SET", "abort:never_runs", "no"],
        ],
    );
    assert!(
        matches!(r, RespValue::Error { .. }),
        "expected abort error, got {r:?}"
    );

    // Mid-script `call` abort WITHOUT EU (GET succeeds, HGET on string fails WRONGTYPE).
    let eval_call_abort_no_eu_idx = rec.ops.len();
    let r = rec.exec_dynamic_eval(
        &mut c3,
        DynamicEvalMode::Call,
        &[
            vec!["GET", "atom:a"],
            vec!["HGET", "atom:a", "f"], // fails WRONGTYPE @user_script:4!
        ],
    );
    assert!(
        matches!(r, RespValue::Error { ref code, .. } if code == "WRONGTYPE"),
        "expected WRONGTYPE, got {r:?}"
    );

    // Mid-script `call` abort WITHOUT EU (NOGROUP).
    let r = rec.exec_dynamic_eval(
        &mut c2,
        DynamicEvalMode::Call,
        &[
            vec!["XLEN", "st:1"],
            vec![
                "XREADGROUP",
                "GROUP",
                "missing_grp",
                "c1",
                "STREAMS",
                "st:1",
                ">",
            ],
        ],
    );
    assert!(
        matches!(r, RespValue::Error { ref code, .. } if code == "NOGROUP"),
        "expected NOGROUP, got {r:?}"
    );

    // ------------------------------------------------------------------------
    // 4. Dynamic EVAL_RO `--dst_dyn:ro` on RESP2 and RESP3 (plus atomic 2-key update)
    // ------------------------------------------------------------------------

    let eval_ro_before_idx = rec.ops.len();
    let r = rec.exec_dynamic_eval(
        &mut c3,
        DynamicEvalMode::Ro,
        &[
            vec!["GET", "atom:a"],
            vec!["GET", "atom:b"],
            vec!["HGETALL", "h:1"],
            vec!["HTTL", "h:1", "FIELDS", "1", "f2"],
            vec!["HPTTL", "h:1", "FIELDS", "1", "f2"],
            vec!["HEXPIRETIME", "h:1", "FIELDS", "1", "f2"],
            vec!["HPEXPIRETIME", "h:1", "FIELDS", "1", "f2"],
            vec!["LRANGE", "l:1", "0", "-1"],
            vec!["SMEMBERS", "set:i"],
            vec!["ZRANGE", "z:1", "0", "-1", "WITHSCORES"],
            vec!["XRANGE", "st:1", "-", "+"],
            vec!["BITFIELD_RO", "bm:1", "GET", "u8", "0"],
            vec!["GEODIST", "geo:1", "sf", "oak", "km"],
            vec!["GEOPOS", "geo:1", "sf"],
            vec!["GEOHASH", "geo:1", "sf"],
            vec![
                "GEOSEARCH",
                "geo:1",
                "FROMLONLAT",
                "-122.4194",
                "37.7749",
                "BYRADIUS",
                "50",
                "km",
            ],
            vec!["SORT_RO", "num:1", "ASC"],
            vec!["PING"],
            vec!["ECHO", "ro-ok"],
            vec!["HGET", "atom:a", "wrongtype"], // inline WRONGTYPE via pcall inside EVAL_RO!
        ],
    );
    assert!(
        matches!(r, RespValue::Array { ref elements } if elements.len() == 20),
        "EVAL_RO reply: {r:?}"
    );

    // Atomically flip `(atom:a, atom:b)` from `(v1, v1)` to `(v2, v2)` so we can test torn EVAL_RO!
    let _ = rec.exec_dynamic_eval(
        &mut c2,
        DynamicEvalMode::Call,
        &[vec!["SET", "atom:a", "v2"], vec!["SET", "atom:b", "v2"]],
    );

    let eval_ro_pair_idx = rec.ops.len();
    let r = rec.exec_dynamic_eval(
        &mut c2,
        DynamicEvalMode::Ro,
        &[vec!["GET", "atom:a"], vec!["GET", "atom:b"]],
    );
    assert_eq!(
        r,
        RespValue::Array {
            elements: vec![
                RespValue::Bulk {
                    val: ByteStr::from("v2")
                },
                RespValue::Bulk {
                    val: ByteStr::from("v2")
                },
            ]
        }
    );

    // Drain all MONITOR and Pub/Sub side-effect frames before shutting down server.
    std::thread::sleep(Duration::from_millis(50));
    rec.drain_monitor(&mut mon, "obs_mon");
    rec.drain_pubsub(&mut sub, "obs_sub");

    c2.shutdown_nosave();
    std::thread::sleep(Duration::from_millis(50));

    let raw_trace = read_node_trace(&trace_path);
    assert!(!raw_trace.is_empty(), "live valkey-server must emit trace");

    let mut traces = BTreeMap::new();
    traces.insert("n1".to_owned(), raw_trace);
    align_timestamps(&traces, &mut rec.ops, &mut rec.side_effects);

    let base_ops: Vec<ClientHistoryRecord> = rec.ops.iter().map(|r| r.op.clone()).collect();
    let base_se: Vec<SideEffectRecord> = rec.side_effects.iter().map(|r| r.se.clone()).collect();
    assert!(
        base_se.iter().any(|se| matches!(
            &se.kind,
            SideEffectKind::Monitor { client_addr, .. } if client_addr == "lua"
        )),
        "live MONITOR observer must have captured real [lua] frames"
    );
    assert!(
        base_se
            .iter()
            .filter(|se| matches!(se.kind, SideEffectKind::PubSub { .. }))
            .count()
            >= 6,
        "live SUBSCRIBE/SSUBSCRIBE observer must have captured all MULTI & dynamic EVAL publishes"
    );

    let node_specs = vec![(
        "n1".to_owned(),
        port,
        InitialRole::Primary,
        NodeRoleHint::Primary,
    )];

    // Baseline check: ALL stock invariants MUST PASS with ZERO violations on real live Valkey!
    let clean_dir = write_run_dir(
        TopologyMode::Standalone,
        &node_specs,
        &traces,
        &base_ops,
        &base_se,
    );
    let clean_report = run_oracle(clean_dir.path());
    assert!(
        clean_report.ok && clean_report.violations.is_empty(),
        "live valkey-server dynamic MULTI + EVAL run must pass all invariants with 0 violations, got: {:#?}",
        clean_report.violations
    );

    // ------------------------------------------------------------------------
    // Negative Controls (directly mutating the real captured Valkey run!)
    // ------------------------------------------------------------------------

    // NC1: Corrupt a sub-reply inside dynamic MULTI/EXEC -> Linearizable violation.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[multi_str_idx].reply {
            elements[13] = RespValue::Bulk {
                val: ByteStr::from("999999"),
            };
        }
        let d = write_run_dir(
            TopologyMode::Standalone,
            &node_specs,
            &traces,
            &ops,
            &base_se,
        );
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC1 (corrupted MULTI sub-reply) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC2: Corrupt a sub-reply inside dynamic EVAL (--dst_dyn:pcall) -> Linearizable violation.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[eval_pcall_idx].reply {
            elements[8] = RespValue::Bulk {
                val: ByteStr::from("wrong-value"),
            };
        }
        let d = write_run_dir(
            TopologyMode::Standalone,
            &node_specs,
            &traces,
            &ops,
            &base_se,
        );
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC2 (corrupted EVAL pcall sub-reply) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC3: Corrupt a sub-reply inside dynamic EVAL (--dst_dyn:call) -> Linearizable violation.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[eval_call_ok_idx].reply {
            elements[3] = RespValue::Bulk {
                val: ByteStr::from("stale-v0"),
            };
        }
        let d = write_run_dir(
            TopologyMode::Standalone,
            &node_specs,
            &traces,
            &ops,
            &base_se,
        );
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC3 (corrupted EVAL call sub-reply) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC4: Corrupt a sub-reply inside dynamic EVAL_RO (--dst_dyn:ro) -> Linearizable violation.
    {
        let mut ops = base_ops.clone();
        if let Some(RespValue::Array { elements }) = &mut ops[eval_ro_before_idx].reply {
            elements[0] = RespValue::Bulk {
                val: ByteStr::from("impossible-val"),
            };
        }
        let d = write_run_dir(
            TopologyMode::Standalone,
            &node_specs,
            &traces,
            &ops,
            &base_se,
        );
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC4 (corrupted EVAL_RO sub-reply) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC5: Torn dynamic EVAL_RO (reads atom:a=v1 from pre-state, atom:b=v2 from post-state) -> MultiAtomic.
    {
        let mut ops = base_ops.clone();
        ops[eval_ro_pair_idx].reply = Some(RespValue::Array {
            elements: vec![
                RespValue::Bulk {
                    val: ByteStr::from("v1"),
                },
                RespValue::Bulk {
                    val: ByteStr::from("v2"),
                },
            ],
        });
        let d = write_run_dir(
            TopologyMode::Standalone,
            &node_specs,
            &traces,
            &ops,
            &base_se,
        );
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "MultiAtomic"),
            "NC5 (torn EVAL_RO) must fail MultiAtomic: {:?}",
            rep.violations
        );
    }

    // NC6a: Bogus mid-script `call` abort WITH EU (claiming WRONGTYPE on SET @user_script:3).
    {
        let mut ops = base_ops.clone();
        ops[eval_call_abort_eu_idx].reply = Some(RespValue::Error {
            code: "WRONGTYPE".to_owned(),
            val: ByteStr::from("bogus error script: on @user_script:3."),
        });
        let d = write_run_dir(
            TopologyMode::Standalone,
            &node_specs,
            &traces,
            &ops,
            &base_se,
        );
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC6a (bogus mid-script call abort with EU) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC6b: Bogus mid-script `call` abort WITHOUT EU (claiming WRONGTYPE on GET of string key @user_script:3).
    {
        let mut ops = base_ops.clone();
        ops[eval_call_abort_no_eu_idx].reply = Some(RespValue::Error {
            code: "WRONGTYPE".to_owned(),
            val: ByteStr::from("bogus error script: on @user_script:3."),
        });
        let d = write_run_dir(
            TopologyMode::Standalone,
            &node_specs,
            &traces,
            &ops,
            &base_se,
        );
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC6b (bogus mid-script call abort without EU) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC7: Inject an extra unconsumed non-internal trace record into a dynamic EVAL EU -> Linearizable.
    {
        let mut bad_traces = traces.clone();
        let target_wseq = base_ops[eval_call_ok_idx].wire_seq.unwrap();
        let target_cid = base_ops[eval_call_ok_idx].conn_id.clone();
        let n1 = bad_traces.get_mut("n1").unwrap();
        let insert_pos = n1
            .iter()
            .rposition(|r| match &r.payload {
                NodeTracePayload::Mutate(m) => {
                    m.conn_id.as_deref() == Some(target_cid.as_str())
                        && m.wire_seq == Some(target_wseq)
                }
                _ => false,
            })
            .expect("find eval_call_ok EU");
        let mut extra = n1[insert_pos].clone();
        if let NodeTracePayload::Mutate(ref mut m) = extra.payload {
            m.tx_index += 1;
            m.argv = vec![
                ByteStr::from("SET"),
                ByteStr::from("phantom:extra"),
                ByteStr::from("1"),
            ];
        }
        n1.insert(insert_pos + 1, extra);
        // Re-number trace seqs monotonically.
        for (i, r) in n1.iter_mut().enumerate() {
            r.seq = (i as u64) + 1;
        }
        let d = write_run_dir(
            TopologyMode::Standalone,
            &node_specs,
            &bad_traces,
            &base_ops,
            &base_se,
        );
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| {
                v.invariant == "Linearizable"
                    && v.message.contains("unconsumed non-internal trace record")
            }),
            "NC7 (extra unconsumed trace record in dynamic EVAL EU) must fail: {:?}",
            rep.violations
        );
    }

    // NC8: Drop EU for aborted `call` script that failed after unconditional `SET` -> Linearizable.
    {
        let mut bad_traces = traces.clone();
        let target_wseq = base_ops[eval_call_abort_eu_idx].wire_seq.unwrap();
        let target_cid = base_ops[eval_call_abort_eu_idx].conn_id.clone();
        let n1 = bad_traces.get_mut("n1").unwrap();
        n1.retain(|r| match &r.payload {
            NodeTracePayload::Mutate(m) => {
                !(m.conn_id.as_deref() == Some(target_cid.as_str())
                    && m.wire_seq == Some(target_wseq))
            }
            _ => true,
        });
        for (i, r) in n1.iter_mut().enumerate() {
            r.seq = (i as u64) + 1;
        }
        let d = write_run_dir(
            TopologyMode::Standalone,
            &node_specs,
            &bad_traces,
            &base_ops,
            &base_se,
        );
        let rep = run_oracle(d.path());
        assert!(
            rep.violations.iter().any(|v| v.invariant == "Linearizable"),
            "NC8 (missing EU for call abort after unconditional SET) must fail Linearizable: {:?}",
            rep.violations
        );
    }

    // NC9: Inject a phantom `[lua]` MONITOR frame not in the dynamic EVAL script plan -> NoLostVisibility.
    {
        let mut bad_se = base_se.clone();
        let lua_idx = bad_se
            .iter()
            .position(|se| {
                matches!(
                    &se.kind,
                    SideEffectKind::Monitor { client_addr, .. } if client_addr == "lua"
                )
            })
            .expect("find real [lua] MONITOR frame");
        let mut phantom = bad_se[lua_idx].clone();
        if let SideEffectKind::Monitor { ref mut argv, .. } = phantom.kind {
            *argv = vec![
                ByteStr::from("SET"),
                ByteStr::from("phantom:lua:key"),
                ByteStr::from("evil"),
            ];
        }
        bad_se.insert(lua_idx + 1, phantom);
        for (i, se) in bad_se.iter_mut().enumerate() {
            se.seq = (i as u64) + 1;
        }
        let d = write_run_dir(
            TopologyMode::Standalone,
            &node_specs,
            &traces,
            &base_ops,
            &bad_se,
        );
        let rep = run_oracle(d.path());
        assert!(
            rep.violations
                .iter()
                .any(|v| v.invariant == "NoLostVisibility"),
            "NC9 (phantom [lua] MONITOR command in dynamic EVAL) must fail NoLostVisibility: {:?}",
            rep.violations
        );
    }
}

#[test]
fn live_replica_dynamic_eval_ro_and_stale_rejection() {
    let Some(valkey_bin) = locate_live_valkey_server() else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let p_trace = tmp.path().join("n1_trace.jsonl");
    let r_trace = tmp.path().join("n2_trace.jsonl");
    let p_port = pick_ephemeral_port();
    let r_port = pick_ephemeral_port();

    let _primary = spawn_live_valkey(
        &valkey_bin,
        "n1",
        p_port,
        &tmp.path().join("n1_data"),
        &p_trace,
        &[],
    );
    let _replica = spawn_live_valkey(
        &valkey_bin,
        "n2",
        r_port,
        &tmp.path().join("n2_data"),
        &r_trace,
        &["--replicaof", "127.0.0.1", &p_port.to_string()],
    );

    let mut cp = RespClient::connect(p_port, "n1", "c_pri", false).expect("connect primary");
    let mut cr = RespClient::connect(r_port, "n2", "c_rep", true).expect("connect replica");
    let mut rec = LiveRecorder::new();

    // Wait for replica link to come up (probe on RESP2 so INFO returns Bulk string).
    let mut probe = RespClient::connect(r_port, "n2", "probe", false).expect("probe replica");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let info = probe.raw_cmd(&[b"INFO", b"replication"]).expect("INFO");
        if info
            .as_bulk()
            .and_then(ByteStr::as_str)
            .is_some_and(|s| s.contains("master_link_status:up"))
        {
            break;
        }
        assert!(Instant::now() < deadline, "replica failed to sync");
        std::thread::sleep(Duration::from_millis(25));
    }

    // Write via dynamic EVAL on primary, wait for replication, then read via dynamic EVAL_RO on replica.
    let r = rec.exec_dynamic_eval(
        &mut cp,
        DynamicEvalMode::Call,
        &[
            vec!["SET", "rep:k1", "alpha"],
            vec!["SET", "rep:k2", "beta"],
            vec!["HSETEX", "rep:h", "EX", "300", "FIELDS", "1", "f", "val"],
            vec!["ZADD", "rep:z", "4.25", "m1"],
        ],
    );
    assert!(matches!(r, RespValue::Array { ref elements } if elements.len() == 4));

    // Poll replica until replicated (using raw_cmd probe outside recorded client history).
    let sync_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if probe.raw_cmd(&[b"GET", b"rep:k2"]).ok()
            == Some(RespValue::Bulk {
                val: ByteStr::from("beta"),
            })
        {
            break;
        }
        assert!(
            Instant::now() < sync_deadline,
            "replica did not apply primary dynamic EVAL"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let rep_ro_idx = rec.ops.len();
    let r_ro = rec.exec_dynamic_eval(
        &mut cr,
        DynamicEvalMode::Ro,
        &[
            vec!["GET", "rep:k1"],
            vec!["GET", "rep:k2"],
            vec!["HGET", "rep:h", "f"],
            vec!["HTTL", "rep:h", "FIELDS", "1", "f"],
            vec!["ZSCORE", "rep:z", "m1"],
        ],
    );
    assert!(
        matches!(r_ro, RespValue::Array { ref elements } if elements.len() == 5),
        "replica EVAL_RO reply: {r_ro:?}"
    );

    cr.shutdown_nosave();
    cp.shutdown_nosave();
    std::thread::sleep(Duration::from_millis(50));

    let mut traces = BTreeMap::new();
    traces.insert("n1".to_owned(), read_node_trace(&p_trace));
    traces.insert("n2".to_owned(), read_node_trace(&r_trace));
    align_timestamps(&traces, &mut rec.ops, &mut rec.side_effects);

    let base_ops: Vec<ClientHistoryRecord> = rec.ops.iter().map(|r| r.op.clone()).collect();
    let node_specs = vec![
        (
            "n1".to_owned(),
            p_port,
            InitialRole::Primary,
            NodeRoleHint::Primary,
        ),
        (
            "n2".to_owned(),
            r_port,
            InitialRole::Replica,
            NodeRoleHint::Replica,
        ),
    ];

    let clean_dir = write_run_dir(
        TopologyMode::Replication,
        &node_specs,
        &traces,
        &base_ops,
        &[],
    );
    let clean_rep = run_oracle(clean_dir.path());
    assert!(
        clean_rep.ok && clean_rep.violations.is_empty(),
        "live replica dynamic EVAL_RO must pass with 0 violations: {:#?}",
        clean_rep.violations
    );

    // Negative control: corrupted replica dynamic EVAL_RO reply MUST fail Linearizable.
    let mut bad_ops = base_ops;
    if let Some(RespValue::Array { elements }) = &mut bad_ops[rep_ro_idx].reply {
        elements[0] = RespValue::Bulk {
            val: ByteStr::from("corrupted-replica-val"),
        };
    }
    let bad_dir = write_run_dir(
        TopologyMode::Replication,
        &node_specs,
        &traces,
        &bad_ops,
        &[],
    );
    let bad_rep = run_oracle(bad_dir.path());
    assert!(
        bad_rep
            .violations
            .iter()
            .any(|v| v.invariant == "Linearizable"),
        "corrupted replica dynamic EVAL_RO must fail Linearizable: {:?}",
        bad_rep.violations
    );
}

#[test]
fn unknown_multi_monitor_queued_subops_noop_watch_and_negative_control() {
    let boot = NodeTraceRecord {
        node_id: "n1".into(),
        boot_id: 1,
        seq: 1,
        t_us: 100,
        wall_ms: 946_684_800_000,
        payload: NodeTracePayload::Lifecycle(dst_schema::LifecycleEvent::Boot {
            schema_version: Some(1),
            mode: dst_schema::BootMode::Empty,
            run_id: "run_1".into(),
            role: dst_schema::NodeRole::Primary,
            aof_state: dst_schema::TraceAofState::Off,
            replid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            repl_offset: 0,
            replid2: "0000000000000000000000000000000000000000".into(),
            second_replid_offset: -1,
            aof_base_file: None,
            aof_incr_files: vec![],
        }),
    };
    let mut traces = BTreeMap::new();
    traces.insert("n1".to_owned(), vec![boot]);
    let node_specs = vec![(
        "n1".to_owned(),
        6379,
        InitialRole::Primary,
        NodeRoleHint::Primary,
    )];

    let mk_mon = |seq: u64, recv_us: u64, addr: &str, argv: &[&str]| SideEffectRecord {
        seq,
        recv_us,
        observer_id: "obs_mon".into(),
        node_id: "n1".into(),
        conn_id: "obs_mon".into(),
        kind: SideEffectKind::Monitor {
            server_ts_raw: "946684800.001000".into(),
            db: 0,
            client_addr: addr.into(),
            argv: argv.iter().map(|s| ByteStr::from(*s)).collect(),
        },
    };

    // 1. Positive: Unknown MULTI (abrupt disconnect) with all-noop sub-ops (HPEXPIRE + BZMPOP)
    //    AND Unknown MULTI with active WATCH (WATCH + COPY) both pass NoLostVisibility.
    let ops_ok = vec![
        ClientHistoryRecord {
            op_id: 1,
            attempt: 1,
            worker_id: 1,
            conn_id: "c1".into(),
            wire_seq: Some(3),
            target_node: "n1".into(),
            db: 0,
            slot: None,
            pipe_id: None,
            invoke_us: 1_000,
            complete_us: None,
            disconnect_us: Some(1_100),
            cmd: ByteStr::from("MULTI"),
            args: vec![],
            sub_ops: Some(vec![
                SubOpRecord {
                    cmd: ByteStr::from("HPEXPIRE"),
                    args: vec![
                        ByteStr::from("h:0"),
                        ByteStr::from("2000"),
                        ByteStr::from("FIELDS"),
                        ByteStr::from("1"),
                        ByteStr::from("f1"),
                    ],
                    slot: None,
                    wire_seq: 1,
                    queue_reply: None,
                },
                SubOpRecord {
                    cmd: ByteStr::from("BZMPOP"),
                    args: vec![
                        ByteStr::from("0.5"),
                        ByteStr::from("1"),
                        ByteStr::from("z:1"),
                        ByteStr::from("MIN"),
                        ByteStr::from("COUNT"),
                        ByteStr::from("1"),
                    ],
                    slot: None,
                    wire_seq: 2,
                    queue_reply: None,
                },
            ]),
            outcome: ClientOutcome::Unknown,
            reply: None,
            error: Some("abrupt_disconnect_fin".into()),
        },
        ClientHistoryRecord {
            op_id: 2,
            attempt: 1,
            worker_id: 1,
            conn_id: "c2".into(),
            wire_seq: Some(3),
            target_node: "n1".into(),
            db: 0,
            slot: None,
            pipe_id: None,
            invoke_us: 2_000,
            complete_us: None,
            disconnect_us: Some(2_100),
            cmd: ByteStr::from("MULTI"),
            args: vec![],
            sub_ops: Some(vec![SubOpRecord {
                cmd: ByteStr::from("SET"),
                args: vec![ByteStr::from("w:k"), ByteStr::from("v1")],
                slot: None,
                wire_seq: 2,
                queue_reply: None,
            }]),
            outcome: ClientOutcome::Unknown,
            reply: None,
            error: Some("abrupt_disconnect_fin".into()),
        },
    ];
    let se_ok = vec![
        mk_mon(1, 1_050, "11.0.0.10:1001", &["MULTI"]),
        mk_mon(
            2,
            1_051,
            "11.0.0.10:1001",
            &["HPEXPIRE", "h:0", "2000", "FIELDS", "1", "f1"],
        ),
        mk_mon(
            3,
            1_052,
            "11.0.0.10:1001",
            &["BZMPOP", "0.5", "1", "z:1", "MIN", "COUNT", "1"],
        ),
        mk_mon(4, 1_053, "11.0.0.10:1001", &["EXEC"]),
        mk_mon(5, 2_049, "11.0.0.10:1002", &["WATCH", "w:k"]),
        mk_mon(6, 2_050, "11.0.0.10:1002", &["MULTI"]),
        mk_mon(7, 2_051, "11.0.0.10:1002", &["SET", "w:k", "v1"]),
        mk_mon(8, 2_052, "11.0.0.10:1002", &["EXEC"]),
    ];
    let dir_ok = write_run_dir(
        TopologyMode::Standalone,
        &node_specs,
        &traces,
        &ops_ok,
        &se_ok,
    );
    let rep_ok = run_oracle(dir_ok.path());
    assert!(
        rep_ok.ok && rep_ok.violations.is_empty(),
        "valid Unknown MULTI (all-noop and WATCH-aborted) must pass: {:#?}",
        rep_ok.violations
    );

    // 2. Negative control: Unknown MULTI with unconditional `SET` + `EXEC` and NO `WATCH`
    //    and NO EU MUST fail NoLostVisibility.
    let se_bad = vec![
        mk_mon(1, 2_050, "11.0.0.10:1002", &["MULTI"]),
        mk_mon(2, 2_051, "11.0.0.10:1002", &["SET", "w:k", "v1"]),
        mk_mon(3, 2_052, "11.0.0.10:1002", &["EXEC"]),
    ];
    let dir_bad = write_run_dir(
        TopologyMode::Standalone,
        &node_specs,
        &traces,
        &ops_ok[1..2],
        &se_bad,
    );
    let rep_bad = run_oracle(dir_bad.path());
    assert!(
        rep_bad
            .violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility"),
        "uncommitted Unknown MULTI with unconditional SET + EXEC and no WATCH must fail NoLostVisibility: {:?}",
        rep_bad.violations
    );
}
