// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Single-threaded deterministic `libc::poll` simulation client engine,
//! five observer pools, and [`SimDirector`] host adapter.

use crate::conn::{
    check_connect_complete, nonblocking_read, nonblocking_write, open_nonblocking_tcp, ConnState,
    HandshakeConfig, RespConn, RECONNECT_BACKOFF_US,
};
use crate::crc16::{compute_cmd_slot, key_hash_slot, HashTagTable};
use crate::director::{DirectorEnv, SimDirector};
use crate::eval::{
    eval_argv, eval_dump_restore, eval_dynamic_eval, eval_dynamic_multi, eval_multi_exec,
    format_preload_key, is_dynamic_eval_eligible, is_dynamic_multi_eligible, EvalContext,
    WorkerRng,
};
use crate::monitor::parse_monitor_line;
use crate::resp::can_encode_inline;
use crate::tls::{
    build_client_hello_template, build_tls_client_config, resolve_server_name, TlsConnSpec,
};
use crate::tls_faults::TlsFaultRunner;
use dst_schema::{
    ArgExpr, ByteStr, ClientDirectiveSpec, ClientHistoryRecord, ClientNodeEndpoint, ClientOutcome,
    ClientTrackingMode, DirectorTraceRecord, EndpointSelector, ExplicitOpStep, FaultSchedule,
    KeyDataType, KeySlotSpec, NodeRoleHint, NodeSampleRecord, ObserverPoolSpec, PreExecErrorRules,
    PubSubSubKind, RedirectMode, RespProtocolVersion, RespValue, SideEffectKind, SideEffectRecord,
    SimDiskCtrlCmd, SimDiskCtrlResp, SimDiskEventRecord, SlowReaderSpec, SubOpRecord, TemplateMode,
    TrackingInvalidationMode, WireFramingSpec, WorkerTargetPolicy, WorkloadSpec,
    DUMP_PAYLOAD_PLACEHOLDER, SCHEMA_VERSION_V1,
};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, ErrorKind, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Shadow v3.3.0 default clock origin (`2000-01-01T00:00:00Z`) in nanoseconds,
/// matching `SIMFAULTS_DEFAULT_ORIGIN_NS` in `c/include/simfaults_ctl.h`.
pub const SIMFAULTS_DEFAULT_ORIGIN_NS: i64 = 946_684_800_000_000_000;

const MAX_POLL_MS: i32 = 10;
const BOOTSTRAP_POLL_US: u64 = 20_000;
const SIMDISK_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const PRELOAD_PAD: &[u8] = b"0123456789abcdef";

/// Clock origin selection for simulated `t_us` timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginMode {
    Auto,
    FixedNs(i64),
    Now,
}

/// Runtime configuration for [`run_sim_client`].
#[derive(Debug, Clone)]
pub struct SimClientConfig {
    pub workload_path: PathBuf,
    pub schedule_path: Option<PathBuf>,
    pub out_dir: PathBuf,
    pub ctl_dir: PathBuf,
    pub simdisk_ctrl_override: Option<Option<SocketAddr>>,
    pub origin_override: OriginMode,
}

struct SimClock {
    origin_ns: i128,
}

impl SimClock {
    fn new(mode: OriginMode) -> Self {
        let raw = raw_mono_ns();
        let origin_ns = match mode {
            OriginMode::Auto if raw >= SIMFAULTS_DEFAULT_ORIGIN_NS as i128 => {
                SIMFAULTS_DEFAULT_ORIGIN_NS as i128
            }
            OriginMode::Auto | OriginMode::Now => raw,
            OriginMode::FixedNs(ns) => ns as i128,
        };
        Self { origin_ns }
    }

    fn now_us(&self) -> u64 {
        let delta = raw_mono_ns().saturating_sub(self.origin_ns);
        if delta <= 0 {
            0
        } else {
            (delta / 1_000) as u64
        }
    }
}

fn raw_mono_ns() -> i128 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid stack-allocated `libc::timespec`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 {
        return 0;
    }
    (ts.tv_sec as i128)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec.max(0) as i128)
}

fn ignore_sigpipe() {
    // SAFETY: installing `SIG_IGN` for `SIGPIPE` is async-signal-safe POSIX.
    unsafe {
        let _ = libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

fn next_prefixed_id(counter: &mut u64, prefix: &str) -> String {
    let id = *counter;
    *counter += 1;
    format!("{prefix}{id}")
}

fn is_script_command(cmd: &[u8]) -> bool {
    cmd.eq_ignore_ascii_case(b"EVAL")
        || cmd.eq_ignore_ascii_case(b"EVALSHA")
        || cmd.eq_ignore_ascii_case(b"EVAL_RO")
        || cmd.eq_ignore_ascii_case(b"EVALSHA_RO")
        || cmd.eq_ignore_ascii_case(b"FCALL")
        || cmd.eq_ignore_ascii_case(b"FCALL_RO")
}

fn is_slow_reader_candidate_cmd(cmd: &[u8]) -> bool {
    cmd.eq_ignore_ascii_case(b"GET")
        || cmd.eq_ignore_ascii_case(b"MGET")
        || cmd.eq_ignore_ascii_case(b"GETRANGE")
        || cmd.eq_ignore_ascii_case(b"LRANGE")
        || cmd.eq_ignore_ascii_case(b"HGETALL")
        || cmd.eq_ignore_ascii_case(b"HGET")
        || cmd.eq_ignore_ascii_case(b"HMGET")
        || cmd.eq_ignore_ascii_case(b"HKEYS")
        || cmd.eq_ignore_ascii_case(b"HVALS")
        || cmd.eq_ignore_ascii_case(b"SMEMBERS")
        || cmd.eq_ignore_ascii_case(b"ZRANGE")
        || cmd.eq_ignore_ascii_case(b"ZREVRANGE")
        || cmd.eq_ignore_ascii_case(b"XRANGE")
        || cmd.eq_ignore_ascii_case(b"XREVRANGE")
        || cmd.eq_ignore_ascii_case(b"XREAD")
        || cmd.eq_ignore_ascii_case(b"SCAN")
        || cmd.eq_ignore_ascii_case(b"HSCAN")
        || cmd.eq_ignore_ascii_case(b"SSCAN")
        || cmd.eq_ignore_ascii_case(b"ZSCAN")
        || cmd.eq_ignore_ascii_case(b"SORT_RO")
        || cmd.eq_ignore_ascii_case(b"GEOSEARCH")
        || cmd.eq_ignore_ascii_case(b"EVAL_RO")
        || cmd.eq_ignore_ascii_case(b"EVALSHA_RO")
        || cmd.eq_ignore_ascii_case(b"FCALL_RO")
        || cmd.eq_ignore_ascii_case(b"BITFIELD_RO")
        || cmd.eq_ignore_ascii_case(b"DUMP")
}

fn resp_bytes(val: &RespValue) -> Option<ByteStr> {
    match val {
        RespValue::Bulk { val } | RespValue::Status { val } => Some(val.clone()),
        _ => None,
    }
}

fn parse_info_fields(reply: &RespValue, out: &mut BTreeMap<String, String>) {
    let Some(raw) = resp_bytes(reply) else { return };
    for line in raw.to_lossy_string().lines() {
        let line = line.trim_end_matches('\r');
        if !line.is_empty() && !line.starts_with('#') {
            if let Some((k, v)) = line.split_once(':') {
                out.insert(k.to_owned(), v.to_owned());
            }
        }
    }
}

fn selector_matches(sel: &EndpointSelector, node: &ClientNodeEndpoint) -> bool {
    match sel {
        EndpointSelector::Node { node_id } => node.node_id == *node_id,
        EndpointSelector::Role { role } => node.role_hint == *role,
        EndpointSelector::AllNodes => true,
    }
}

fn uniform_multi_slot(watch: &[ByteStr], subs: &[(Vec<ByteStr>, Option<u16>)]) -> Option<u16> {
    let mut slot: Option<u16> = None;
    let iter = watch
        .iter()
        .map(|k| key_hash_slot(k.as_bytes()))
        .chain(subs.iter().filter_map(|(_, s)| *s));
    for s in iter {
        match slot {
            None => slot = Some(s),
            Some(prev) if prev != s => return None,
            Some(_) => {}
        }
    }
    slot
}

fn parse_redirect(val: &ByteStr, nodes: &[NodeRuntime]) -> Option<(u16, usize)> {
    let mut parts = val.as_str()?.split_ascii_whitespace();
    let _code = parts.next()?;
    let slot = parts.next()?.parse::<u16>().ok().filter(|&s| s < 16384)?;
    let addr: SocketAddr = parts.next()?.parse().ok()?;
    let idx = nodes
        .iter()
        .position(|n| n.addr == addr || n.tls_addr == Some(addr))?;
    Some((slot, idx))
}

fn parse_tracking_push(val: &RespValue) -> Option<(bool, Option<Vec<ByteStr>>)> {
    let RespValue::Push { elements } = val else {
        return None;
    };
    if !resp_bytes(elements.first()?)?
        .as_bytes()
        .eq_ignore_ascii_case(b"invalidate")
    {
        return None;
    }
    match elements.get(1) {
        Some(RespValue::Nil) | None => Some((true, None)),
        Some(RespValue::Array { elements: ks }) => {
            Some((false, Some(ks.iter().filter_map(resp_bytes).collect())))
        }
        _ => None,
    }
}

fn parse_keyspace_event(channel: &ByteStr, payload: &ByteStr) -> Option<SideEffectKind> {
    let raw = channel.as_bytes();
    let (is_ks, rest) = if let Some(r) = raw.strip_prefix(b"__keyspace@") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix(b"__keyevent@") {
        (false, r)
    } else {
        return None;
    };
    let sep = rest.windows(3).position(|w| w == b"__:")?;
    let db_str = std::str::from_utf8(&rest[..sep]).ok()?;
    if db_str.is_empty() || !db_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let db = db_str.parse::<u32>().ok()?;
    let suffix = ByteStr::from(&rest[sep + 3..]);
    let (key, event) = if is_ks {
        (suffix, payload.clone())
    } else {
        (payload.clone(), suffix)
    };
    Some(SideEffectKind::KeyspaceNotify {
        db,
        channel: channel.clone(),
        key,
        event,
    })
}

fn parse_pubsub_frame(val: &RespValue) -> Option<SideEffectKind> {
    let elems = match val {
        RespValue::Array { elements } | RespValue::Push { elements } => elements,
        _ => return None,
    };
    let tag = resp_bytes(elems.first()?)?;
    let t = tag.as_bytes();
    if t.eq_ignore_ascii_case(b"subscribe") && elems.len() >= 3 {
        return Some(SideEffectKind::PubSubSubscribeAck {
            sub_kind: PubSubSubKind::Message,
            target: resp_bytes(&elems[1])?,
        });
    }
    if t.eq_ignore_ascii_case(b"psubscribe") && elems.len() >= 3 {
        return Some(SideEffectKind::PubSubSubscribeAck {
            sub_kind: PubSubSubKind::Pmessage,
            target: resp_bytes(&elems[1])?,
        });
    }
    if t.eq_ignore_ascii_case(b"ssubscribe") && elems.len() >= 3 {
        return Some(SideEffectKind::PubSubSubscribeAck {
            sub_kind: PubSubSubKind::Smessage,
            target: resp_bytes(&elems[1])?,
        });
    }
    let (sub_kind, pattern, ch_i, pay_i) = if t.eq_ignore_ascii_case(b"message") && elems.len() >= 3
    {
        (PubSubSubKind::Message, None, 1, 2)
    } else if t.eq_ignore_ascii_case(b"pmessage") && elems.len() >= 4 {
        (PubSubSubKind::Pmessage, Some(resp_bytes(&elems[1])?), 2, 3)
    } else if t.eq_ignore_ascii_case(b"smessage") && elems.len() >= 3 {
        (PubSubSubKind::Smessage, None, 1, 2)
    } else {
        return None;
    };
    let channel = resp_bytes(&elems[ch_i])?;
    let payload = resp_bytes(&elems[pay_i])?;
    Some(
        parse_keyspace_event(&channel, &payload).unwrap_or(SideEffectKind::PubSub {
            sub_kind,
            pattern,
            channel,
            payload,
        }),
    )
}

fn atomic_append_line(path: &Path, line: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    if !line.ends_with('\n') {
        buf.push(b'\n');
    }
    file.write_all(&buf)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

struct TraceWriters {
    history: BufWriter<File>,
    side_effects: BufWriter<File>,
    node_samples: BufWriter<File>,
    director_trace: BufWriter<File>,
    next_se_seq: u64,
    next_ns_seq: u64,
}

impl TraceWriters {
    fn open(out_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(out_dir)
            .map_err(|e| format!("create_dir_all {}: {e}", out_dir.display()))?;
        let mk = |name: &str| {
            let p = out_dir.join(name);
            File::create(&p)
                .map(BufWriter::new)
                .map_err(|e| format!("create {}: {e}", p.display()))
        };
        Ok(Self {
            history: mk("client_history.jsonl")?,
            side_effects: mk("side_effects.jsonl")?,
            node_samples: mk("node_samples.jsonl")?,
            director_trace: mk("director_trace.jsonl")?,
            next_se_seq: 1,
            next_ns_seq: 1,
        })
    }

    fn write_line<T: serde::Serialize>(w: &mut BufWriter<File>, rec: &T) {
        if let Ok(line) = serde_json::to_string(rec) {
            let _ = w.write_all(line.as_bytes());
            let _ = w.write_all(b"\n");
        }
    }

    fn write_history(&mut self, rec: &ClientHistoryRecord) {
        Self::write_line(&mut self.history, rec);
    }

    fn write_side_effect(
        &mut self,
        recv_us: u64,
        observer_id: &str,
        node_id: &str,
        conn_id: &str,
        kind: SideEffectKind,
    ) {
        let seq = self.next_se_seq;
        self.next_se_seq += 1;
        Self::write_line(
            &mut self.side_effects,
            &SideEffectRecord {
                seq,
                recv_us,
                observer_id: observer_id.to_owned(),
                node_id: node_id.to_owned(),
                conn_id: conn_id.to_owned(),
                kind,
            },
        );
    }

    fn write_node_sample(
        &mut self,
        node_id: &str,
        invoke_us: u64,
        t_us: u64,
        reachable: bool,
        error: Option<String>,
        fields: BTreeMap<String, String>,
    ) {
        let seq = self.next_ns_seq;
        self.next_ns_seq += 1;
        Self::write_line(
            &mut self.node_samples,
            &NodeSampleRecord {
                seq,
                node_id: node_id.to_owned(),
                invoke_us,
                t_us,
                reachable,
                error,
                fields,
            },
        );
    }

    fn flush_all(&mut self) {
        let _ = self.history.flush();
        let _ = self.side_effects.flush();
        let _ = self.node_samples.flush();
        let _ = self.director_trace.flush();
    }
}

struct NodeRuntime {
    spec: ClientNodeEndpoint,
    addr: SocketAddr,
    tls_addr: Option<SocketAddr>,
    observed_role: NodeRoleHint,
    cluster_node_id: Option<String>,
}

#[derive(Clone, Copy)]
struct OpMeta<'a> {
    op_id: u64,
    attempt: u32,
    worker_id: u32,
    pipe_id: Option<u64>,
    target_node: &'a str,
    slot: Option<u16>,
    db: u32,
    now_us: u64,
    timeout_us: u64,
}

#[derive(Clone)]
enum PendingOpKind {
    Single,
    MultiExec {
        watch_keys: Vec<ByteStr>,
        need_watch: bool,
        need_multi: bool,
        sub_ops: Vec<SubOpRecord>,
        next_sub: usize,
    },
}

struct PendingOp {
    op_id: u64,
    attempt: u32,
    worker_id: u32,
    pipe_id: Option<u64>,
    target_node: String,
    conn_id: String,
    wire_seq: u64,
    slot: Option<u16>,
    db: u32,
    cmd: ByteStr,
    args: Vec<ByteStr>,
    stream_start: u64,
    exec_stream_start: u64,
    queued_us: u64,
    invoke_us: Option<u64>,
    deadline_us: u64,
    kind: PendingOpKind,
}

enum PendingEntry {
    InternalSelect,
    InternalAsking,
    InternalCmd,
    UserOp(Box<PendingOp>),
}

struct CompletedOp {
    op: PendingOp,
    reply: RespValue,
}

enum RetryPayload {
    Single(Vec<ByteStr>),
    MultiExec {
        watch_keys: Vec<ByteStr>,
        sub_commands: Vec<(Vec<ByteStr>, Option<u16>)>,
    },
}

struct RetryOp {
    op_id: u64,
    attempt: u32,
    target_node_idx: usize,
    need_asking: bool,
    db: u32,
    slot: Option<u16>,
    payload: RetryPayload,
}

#[derive(Clone, Copy, Default)]
struct SubmitWireOpts {
    inline: bool,
    fragment: Option<(usize, u64, u16)>,
    read_pause_until_us: Option<u64>,
}

/// A [`RespConn`] paired with its FIFO pending op queue and exact `obuf` accounting.
struct ConnQueue {
    conn: RespConn,
    pending: VecDeque<PendingEntry>,
    abrupt_close_at_us: Option<u64>,
    read_paused_until_us: Option<u64>,
    touched: bool,
}

impl ConnQueue {
    fn new(addr: SocketAddr, hs: HandshakeConfig, touched: bool) -> Self {
        Self::new_with_tls(addr, hs, None, touched)
    }

    fn new_with_tls(
        addr: SocketAddr,
        hs: HandshakeConfig,
        tls: Option<TlsConnSpec>,
        touched: bool,
    ) -> Self {
        let mut conn = RespConn::new(addr, hs);
        if let Some(spec) = tls {
            conn = conn.with_tls(spec);
        }
        Self {
            conn,
            pending: VecDeque::new(),
            abrupt_close_at_us: None,
            read_paused_until_us: None,
            touched,
        }
    }

    fn is_read_paused(&self, now_us: u64, drain_start_us: u64) -> bool {
        now_us < drain_start_us && self.read_paused_until_us.is_some_and(|t| now_us < t)
    }

    fn bump_deadlines_for_pause(&mut self, pause_until_us: u64, max_deadline_us: u64) {
        let floor = pause_until_us.saturating_add(500_000).min(max_deadline_us);
        for entry in &mut self.pending {
            if let PendingEntry::UserOp(op) = entry {
                if op.deadline_us < floor {
                    op.deadline_us = floor;
                }
            }
        }
    }

    fn has_in_flight(&self) -> bool {
        !self.pending.is_empty()
    }

    fn has_timed_out(&self, now_us: u64) -> bool {
        self.pending
            .iter()
            .any(|e| matches!(e, PendingEntry::UserOp(op) if now_us >= op.deadline_us))
    }

    fn ensure_db(&mut self, desired_db: u32) {
        if self.conn.cur_db != desired_db {
            self.conn.queue_command(&[
                ByteStr::from("SELECT"),
                ByteStr::from(desired_db.to_string()),
            ]);
            self.conn.cur_db = desired_db;
            self.pending.push_back(PendingEntry::InternalSelect);
        }
    }

    fn queue_asking(&mut self) {
        self.conn.queue_command(&[ByteStr::from("ASKING")]);
        self.pending.push_back(PendingEntry::InternalAsking);
    }

    fn queue_single(&mut self, meta: OpMeta<'_>, argv: &[ByteStr]) {
        self.queue_single_framed(meta, argv, false);
    }

    fn queue_single_framed(&mut self, meta: OpMeta<'_>, argv: &[ByteStr], inline: bool) {
        let (wire_seq, stream_start, _) = if inline {
            self.conn.queue_inline_command(argv)
        } else {
            self.conn.queue_command(argv)
        };
        let cmd = argv.first().cloned().unwrap_or_default();
        let args = argv.get(1..).map_or_else(Vec::new, <[ByteStr]>::to_vec);
        self.pending
            .push_back(PendingEntry::UserOp(Box::new(PendingOp {
                op_id: meta.op_id,
                attempt: meta.attempt,
                worker_id: meta.worker_id,
                pipe_id: meta.pipe_id,
                target_node: meta.target_node.to_owned(),
                conn_id: self.conn.conn_id.clone(),
                wire_seq,
                slot: meta.slot,
                db: meta.db,
                cmd,
                args,
                stream_start,
                exec_stream_start: stream_start,
                queued_us: meta.now_us,
                invoke_us: None,
                deadline_us: meta.now_us.saturating_add(meta.timeout_us),
                kind: PendingOpKind::Single,
            })));
    }

    fn queue_multi(
        &mut self,
        meta: OpMeta<'_>,
        watch_keys: &[ByteStr],
        subs: &[(Vec<ByteStr>, Option<u16>)],
    ) {
        let need_watch = !watch_keys.is_empty();
        let watch_start = if need_watch {
            let mut argv = Vec::with_capacity(1 + watch_keys.len());
            argv.push(ByteStr::from("WATCH"));
            argv.extend_from_slice(watch_keys);
            Some(self.conn.queue_command(&argv).1)
        } else {
            None
        };
        let multi_start = self.conn.queue_command(&[ByteStr::from("MULTI")]).1;
        let sub_ops = subs
            .iter()
            .map(|(argv, slot)| {
                let (wire_seq, _, _) = self.conn.queue_command(argv);
                SubOpRecord {
                    wire_seq,
                    cmd: argv.first().cloned().unwrap_or_default(),
                    args: argv.get(1..).map_or_else(Vec::new, <[ByteStr]>::to_vec),
                    slot: *slot,
                    queue_reply: None,
                }
            })
            .collect();
        let (exec_seq, exec_start, _) = self.conn.queue_command(&[ByteStr::from("EXEC")]);
        self.pending
            .push_back(PendingEntry::UserOp(Box::new(PendingOp {
                op_id: meta.op_id,
                attempt: meta.attempt,
                worker_id: meta.worker_id,
                pipe_id: None,
                target_node: meta.target_node.to_owned(),
                conn_id: self.conn.conn_id.clone(),
                wire_seq: exec_seq,
                slot: meta.slot,
                db: meta.db,
                cmd: ByteStr::from("MULTI"),
                args: Vec::new(),
                stream_start: watch_start.unwrap_or(multi_start),
                exec_stream_start: exec_start,
                queued_us: meta.now_us,
                invoke_us: None,
                deadline_us: meta.now_us.saturating_add(meta.timeout_us),
                kind: PendingOpKind::MultiExec {
                    watch_keys: watch_keys.to_vec(),
                    need_watch,
                    need_multi: true,
                    sub_ops,
                    next_sub: 0,
                },
            })));
    }

    fn flush_and_stamp(&mut self, now_us: u64) -> Option<String> {
        let prog = self.conn.flush_writes(now_us);
        for entry in &mut self.pending {
            if let PendingEntry::UserOp(op) = entry {
                if op.invoke_us.is_none() && prog.bytes_sent > op.stream_start {
                    op.invoke_us = Some(now_us);
                }
            }
        }
        prog.closed_err
    }

    fn deliver_reply(&mut self, frame: RespValue) -> Option<CompletedOp> {
        match self.pending.front_mut()? {
            PendingEntry::InternalSelect => {
                if matches!(frame, RespValue::Error { .. }) {
                    self.conn.cur_db = u32::MAX;
                }
                self.pending.pop_front();
                None
            }
            PendingEntry::InternalAsking | PendingEntry::InternalCmd => {
                self.pending.pop_front();
                None
            }
            PendingEntry::UserOp(op) => match &mut op.kind {
                PendingOpKind::Single => {
                    let Some(PendingEntry::UserOp(op)) = self.pending.pop_front() else {
                        return None;
                    };
                    if op.cmd.as_bytes().eq_ignore_ascii_case(b"SELECT")
                        && !matches!(frame, RespValue::Error { .. })
                    {
                        if let Some(db) = op
                            .args
                            .first()
                            .and_then(|a| a.as_str()?.parse::<u32>().ok())
                        {
                            self.conn.cur_db = db;
                        }
                    }
                    Some(CompletedOp {
                        op: *op,
                        reply: frame,
                    })
                }
                PendingOpKind::MultiExec {
                    need_watch,
                    need_multi,
                    sub_ops,
                    next_sub,
                    ..
                } => {
                    if *need_watch {
                        *need_watch = false;
                        None
                    } else if *need_multi {
                        *need_multi = false;
                        None
                    } else if *next_sub < sub_ops.len() {
                        sub_ops[*next_sub].queue_reply = Some(frame);
                        *next_sub += 1;
                        None
                    } else {
                        let Some(PendingEntry::UserOp(op)) = self.pending.pop_front() else {
                            return None;
                        };
                        Some(CompletedOp {
                            op: *op,
                            reply: frame,
                        })
                    }
                }
            },
        }
    }

    fn close_and_drain(
        &mut self,
        disc_us: u64,
        backoff_us: u64,
        reason: &str,
        writers: &mut TraceWriters,
    ) {
        let sent = self.conn.force_close(disc_us, backoff_us);
        self.abrupt_close_at_us = None;
        self.read_paused_until_us = None;
        while let Some(entry) = self.pending.pop_front() {
            let PendingEntry::UserOp(op) = entry else {
                continue;
            };
            let is_multi = matches!(op.kind, PendingOpKind::MultiExec { .. });
            let sub_ops = match op.kind {
                PendingOpKind::Single => None,
                PendingOpKind::MultiExec { sub_ops, .. } => Some(sub_ops),
            };
            let commit_off = if is_multi {
                op.exec_stream_start
            } else {
                op.stream_start
            };
            let (outcome, error, invoke_us, complete_us) = if sent <= commit_off {
                (
                    ClientOutcome::Failed,
                    Some("unsent_before_disconnect".into()),
                    op.queued_us,
                    Some(disc_us),
                )
            } else {
                (
                    ClientOutcome::Unknown,
                    Some(reason.to_owned()),
                    op.invoke_us.unwrap_or(op.queued_us),
                    None,
                )
            };
            writers.write_history(&ClientHistoryRecord {
                op_id: op.op_id,
                attempt: op.attempt,
                worker_id: op.worker_id,
                pipe_id: op.pipe_id,
                target_node: op.target_node,
                conn_id: op.conn_id,
                wire_seq: Some(op.wire_seq),
                slot: op.slot,
                db: op.db,
                cmd: op.cmd,
                args: op.args,
                sub_ops,
                outcome,
                error,
                reply: None,
                invoke_us,
                complete_us,
                disconnect_us: Some(disc_us),
            });
        }
    }
}

fn classify_error_reply(
    cmd: &[u8],
    code: &str,
    val: &ByteStr,
    rules: &PreExecErrorRules,
) -> (ClientOutcome, Option<String>) {
    let is_script = is_script_command(cmd);
    // Valkey formats mid-script errors from `server.call()` with `" script: on @..."`
    // (`src/modules/lua/script_lua.c:2151`) or `"ACL failure in script: "` (`:766`).
    // Unlike pre-exec rejections before the script starts, earlier commands inside the
    // same compat-mode script may already have executed and propagated (e.g. `PUBLISH`
    // before `XADD -> -NOREPLICAS`), so classify as `Unknown("script_runtime_err")`.
    let is_mid_script_error = is_script
        && val.as_str().is_some_and(|s| {
            s.contains(" script: on ")
                || s.contains("@user_script")
                || s.contains("@user_function")
                || s.contains("ACL failure in script:")
        });
    if !is_mid_script_error && rules.is_preexec_rejection(cmd, code) {
        (ClientOutcome::Failed, Some(format!("preexec:{code}")))
    } else if is_script {
        (ClientOutcome::Unknown, Some("script_runtime_err".into()))
    } else {
        (ClientOutcome::Ok, None)
    }
}

fn emit_completed_op(
    op: &PendingOp,
    reply: &RespValue,
    tick_us: u64,
    wl: &WorkloadSpec,
    writers: &mut TraceWriters,
) {
    let is_multi = matches!(op.kind, PendingOpKind::MultiExec { .. });
    let sub_ops = match &op.kind {
        PendingOpKind::Single => None,
        PendingOpKind::MultiExec { sub_ops, .. } => Some(sub_ops.clone()),
    };
    let (outcome, error) = match reply {
        RespValue::Error { code, val } => {
            classify_error_reply(op.cmd.as_bytes(), code, val, &wl.preexec_error_rules)
        }
        RespValue::Nil if is_multi => (ClientOutcome::Failed, Some("watch_aborted".into())),
        _ => (ClientOutcome::Ok, None),
    };
    writers.write_history(&ClientHistoryRecord {
        op_id: op.op_id,
        attempt: op.attempt,
        worker_id: op.worker_id,
        pipe_id: op.pipe_id,
        target_node: op.target_node.clone(),
        conn_id: op.conn_id.clone(),
        wire_seq: Some(op.wire_seq),
        slot: op.slot,
        db: op.db,
        cmd: op.cmd.clone(),
        args: op.args.clone(),
        sub_ops,
        outcome,
        error,
        reply: Some(reply.clone()),
        invoke_us: op.invoke_us.unwrap_or(op.queued_us),
        complete_us: Some(tick_us),
        disconnect_us: None,
    });
}

fn maybe_build_redirect(
    comp: &CompletedOp,
    wl: &WorkloadSpec,
    nodes: &[NodeRuntime],
    slot_owner: &mut [Option<usize>; 16384],
) -> Option<RetryOp> {
    if wl.redirect_policy.mode != RedirectMode::FollowMovedAsk
        || comp.op.attempt > wl.redirect_policy.max_hops as u32
    {
        return None;
    }
    let RespValue::Error { code, val } = &comp.reply else {
        return None;
    };
    if code != "MOVED" && code != "ASK" {
        return None;
    }
    let (slot, target_node_idx) = parse_redirect(val, nodes)?;
    if code == "MOVED" && wl.redirect_policy.update_slot_table_on_moved {
        slot_owner[slot as usize] = Some(target_node_idx);
    }
    let payload = match &comp.op.kind {
        PendingOpKind::Single => {
            let mut argv = Vec::with_capacity(1 + comp.op.args.len());
            argv.push(comp.op.cmd.clone());
            argv.extend_from_slice(&comp.op.args);
            RetryPayload::Single(argv)
        }
        PendingOpKind::MultiExec {
            watch_keys,
            sub_ops,
            ..
        } => RetryPayload::MultiExec {
            watch_keys: watch_keys.clone(),
            sub_commands: sub_ops
                .iter()
                .map(|s| {
                    let mut argv = Vec::with_capacity(1 + s.args.len());
                    argv.push(s.cmd.clone());
                    argv.extend_from_slice(&s.args);
                    (argv, s.slot)
                })
                .collect(),
        },
    };
    Some(RetryOp {
        op_id: comp.op.op_id,
        attempt: comp.op.attempt + 1,
        target_node_idx,
        need_asking: code == "ASK",
        db: comp.op.db,
        slot: Some(slot),
        payload,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatefulScanKind {
    Scan,
    Hscan,
    Sscan,
    Zscan,
}

impl StatefulScanKind {
    fn cmd_name(self) -> &'static str {
        match self {
            Self::Scan => "SCAN",
            Self::Hscan => "HSCAN",
            Self::Sscan => "SSCAN",
            Self::Zscan => "ZSCAN",
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveScanState {
    kind: StatefulScanKind,
    key: Option<ByteStr>,
    slot: Option<u16>,
    db: u32,
    cursor: ByteStr,
    inflight_op_id: Option<u64>,
}

#[derive(Debug, Clone)]
enum StreamClaimPhase {
    PendingLookup {
        op_id: u64,
        key: ByteStr,
        slot: Option<u16>,
        db: u32,
    },
    ReadyToClaim {
        key: ByteStr,
        slot: Option<u16>,
        db: u32,
        entry_id: ByteStr,
    },
    DeleteInFlight {
        op_id: u64,
        key: ByteStr,
        slot: Option<u16>,
        db: u32,
    },
    ReadyToAutoClaim {
        key: ByteStr,
        slot: Option<u16>,
        db: u32,
        dangling: bool,
    },
    ClaimInFlight {
        op_id: u64,
        key: ByteStr,
        slot: Option<u16>,
        db: u32,
        entry_id: ByteStr,
    },
    AutoClaimInFlight {
        op_id: u64,
        key: ByteStr,
        slot: Option<u16>,
        db: u32,
    },
    ReadyToAck {
        key: ByteStr,
        slot: Option<u16>,
        db: u32,
        entry_id: ByteStr,
    },
}

enum WorkerKind {
    Generative {
        pool_idx: usize,
        rng: WorkerRng,
        next_op_us: u64,
        load_burst_until_us: u64,
        forced_pipeline: Option<(u8, u32)>,
        forced_abrupt_disconnects: u32,
        active_scan: Option<ActiveScanState>,
        stream_claim: Option<StreamClaimPhase>,
    },
    Explicit {
        target_node_idx: usize,
        steps: Vec<ExplicitOpStep>,
        step_idx: usize,
    },
}

struct PendingDumpRestore {
    dump_op_id: u64,
    target_node_idx: usize,
    db: u32,
    restore_argv: Vec<ByteStr>,
    restore_slot: Option<u16>,
    abrupt_delay: Option<u64>,
}

struct WorkerState {
    worker_id: u32,
    tracking: ClientTrackingMode,
    desired_db: u32,
    op_timeout_us: u64,
    node_conns: Vec<ConnQueue>,
    pending_retries: VecDeque<RetryOp>,
    pending_dump_restore: Option<PendingDumpRestore>,
    kind: WorkerKind,
}

impl WorkerState {
    fn has_in_flight(&self) -> bool {
        self.node_conns.iter().any(ConnQueue::has_in_flight)
    }
}

type SlottedCmd = (Vec<ByteStr>, Option<u16>);
type ScanPlan = (u32, u32, Vec<SlottedCmd>, ScanState);

#[derive(Clone, Copy, PartialEq, Eq)]
enum MonitorState {
    NeedSend,
    AwaitingOk,
    Streaming,
}

enum ScanState {
    Idle,
    Scanning {
        db_idx: usize,
    },
    Inspecting {
        db_idx: usize,
        next_cursor: ByteStr,
        keys: Vec<ByteStr>,
        types: Vec<Option<String>>,
        expect: usize,
        recv: usize,
    },
    ReadingValues {
        db_idx: usize,
        next_cursor: ByteStr,
        expect: usize,
        recv: usize,
    },
}

struct InfoInFlight {
    invoke_us: u64,
    deadline_us: u64,
    expected: usize,
    received: usize,
    fields: BTreeMap<String, String>,
}

enum PendingArmReply {
    CachingYes,
    ReadKeys { db: u32, keys: Vec<ByteStr> },
}

enum ObserverKind {
    Monitor {
        state: MonitorState,
    },
    PubSub {
        patterns: Vec<String>,
        channels: Vec<String>,
        sharded_channels: Vec<String>,
        sub_sent: bool,
    },
    TrackingProbe {
        mode: ClientTrackingMode,
        arm_interval_us: u64,
        probe_keyspaces: Vec<String>,
        prefixes: Vec<String>,
        noloop: bool,
        optin: bool,
        next_arm_us: u64,
        pending_arm_replies: VecDeque<PendingArmReply>,
    },
    ScanPttlReader {
        worker_id: u32,
        dbs: Vec<u32>,
        interval_us: u64,
        count_hint: u32,
        next_run_us: u64,
        state: ScanState,
    },
    InfoSampler {
        interval_us: u64,
        sections: Vec<String>,
        next_sample_us: u64,
        in_flight: Option<InfoInFlight>,
        last_run_id: Option<String>,
        connect_failed: Option<String>,
    },
}

struct ObserverInstance {
    observer_id: String,
    node_idx: usize,
    node_id: String,
    queue: ConnQueue,
    kind: ObserverKind,
}

enum BootstrapPhase {
    Connecting,
    FetchClusterIds {
        next_poll_us: u64,
        waiting: usize,
        ready: Vec<bool>,
    },
    WaitRepl {
        next_poll_us: u64,
        waiting: usize,
        ready: Vec<bool>,
    },
    WaitCluster {
        next_poll_us: u64,
        waiting: usize,
        ready: Vec<bool>,
    },
    FetchSlotTable {
        next_poll_us: u64,
        waiting: bool,
        done: bool,
    },
    InitCmds {
        cmd_idx: usize,
        waiting: usize,
        dispatched: bool,
        had_transient_err: bool,
        retry_at_us: u64,
    },
    Done,
}

struct BootstrapState {
    phase: BootstrapPhase,
    deadline_us: u64,
    conns: Vec<RespConn>,
    awaiting: Vec<bool>,
}

struct PreloadState {
    done: bool,
    worker_id: u32,
    by_slot: bool,
    target_node_idx: usize,
    next_key_idx: u32,
    bytes_written: u64,
    bgrewrite_sent: bool,
    bgrewrite_done: bool,
    conns: Vec<ConnQueue>,
    pending_retry: Option<RetryOp>,
}

struct NewAdminReq {
    req_id: Option<u32>,
    node_id: String,
    bound_run_id: Option<String>,
    pipeline: Vec<Vec<ByteStr>>,
}

enum AdminPhase {
    Connecting,
    CheckingRunId,
    SendingPipeline {
        pipe_stream_start: u64,
        expected: usize,
        received: usize,
        all_ok: bool,
    },
    DeferredFail,
}

struct AdminTask {
    task_id: u64,
    req_id: Option<u32>,
    bound_run_id: Option<String>,
    pipeline: Vec<Vec<ByteStr>>,
    conn: RespConn,
    phase: AdminPhase,
    deadline_us: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubState {
    Disconnected,
    Connecting,
    AwaitingAck,
    Subscribed,
}

struct SimDiskSubConn {
    addr: SocketAddr,
    fd: Option<OwnedFd>,
    state: SubState,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_buf: Vec<u8>,
    connect_start_us: u64,
    reconnect_after_us: u64,
}

impl SimDiskSubConn {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            fd: None,
            state: SubState::Disconnected,
            write_buf: Vec::new(),
            write_pos: 0,
            read_buf: Vec::new(),
            connect_start_us: 0,
            reconnect_after_us: 0,
        }
    }

    fn poll_events(&self) -> Option<(RawFd, i16)> {
        let fd = self.fd.as_ref()?.as_raw_fd();
        let ev = if self.state == SubState::Connecting {
            libc::POLLOUT
        } else if self.write_pos < self.write_buf.len() {
            libc::POLLIN | libc::POLLOUT
        } else {
            libc::POLLIN
        };
        Some((fd, ev))
    }

    fn start_connect(&mut self, now_us: u64) {
        self.write_buf.clear();
        self.write_pos = 0;
        self.read_buf.clear();
        self.connect_start_us = now_us;
        match open_nonblocking_tcp(self.addr) {
            Ok((fd, true)) => {
                self.fd = Some(fd);
                self.begin_subscribe();
            }
            Ok((fd, false)) => {
                self.fd = Some(fd);
                self.state = SubState::Connecting;
            }
            Err(_) => self.close(now_us),
        }
    }

    fn finish_connect(&mut self, now_us: u64) {
        if self.state != SubState::Connecting {
            return;
        }
        if self
            .fd
            .as_ref()
            .is_some_and(|f| check_connect_complete(f.as_raw_fd()).is_ok())
        {
            self.begin_subscribe();
        } else {
            self.close(now_us);
        }
    }

    fn begin_subscribe(&mut self) {
        self.state = SubState::AwaitingAck;
        self.write_buf.clear();
        self.write_pos = 0;
        if let Ok(mut s) = serde_json::to_string(&SimDiskCtrlCmd::Subscribe) {
            s.push('\n');
            self.write_buf.extend_from_slice(s.as_bytes());
        }
        let _ = self.flush_writes();
    }

    fn flush_writes(&mut self) -> bool {
        let Some(fd) = self.fd.as_ref().map(AsRawFd::as_raw_fd) else {
            return false;
        };
        while self.write_pos < self.write_buf.len() {
            match nonblocking_write(fd, &self.write_buf[self.write_pos..]) {
                Ok(0) => return false,
                Ok(n) => self.write_pos += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        if self.write_pos == self.write_buf.len() {
            self.write_buf.clear();
            self.write_pos = 0;
        }
        true
    }

    fn read_events(&mut self, now_us: u64, out: &mut Vec<SimDiskEventRecord>) {
        let Some(fd) = self.fd.as_ref().map(AsRawFd::as_raw_fd) else {
            return;
        };
        let mut tmp = [0u8; 4096];
        let mut eof = false;
        loop {
            match nonblocking_read(fd, &mut tmp) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => self.read_buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    eof = true;
                    break;
                }
            }
        }
        let mut bad = false;
        while let Some(nl) = self.read_buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.read_buf.drain(..=nl).collect();
            let line = String::from_utf8_lossy(&line_bytes).trim().to_owned();
            if line.is_empty() {
                continue;
            }
            match self.state {
                SubState::AwaitingAck => match serde_json::from_str::<SimDiskCtrlResp>(&line) {
                    Ok(resp) if resp.ok => self.state = SubState::Subscribed,
                    _ => {
                        bad = true;
                        break;
                    }
                },
                SubState::Subscribed => {
                    if let Ok(ev) = serde_json::from_str::<SimDiskEventRecord>(&line) {
                        out.push(ev);
                    }
                }
                _ => {}
            }
        }
        if bad || eof {
            self.close(now_us);
        }
    }

    fn close(&mut self, now_us: u64) {
        self.fd = None;
        self.state = SubState::Disconnected;
        self.write_buf.clear();
        self.write_pos = 0;
        self.read_buf.clear();
        self.reconnect_after_us = now_us.saturating_add(RECONNECT_BACKOFF_US);
    }
}

struct HostEnv<'a> {
    clock: &'a SimClock,
    simdisk_ctrl_addr: Option<SocketAddr>,
    simdisk_rpc_stream: &'a mut Option<TcpStream>,
    ctl_dir: &'a Path,
    writers: &'a mut TraceWriters,
    pending_new_admins: &'a mut Vec<NewAdminReq>,
    pending_directives: &'a mut Vec<ClientDirectiveSpec>,
}

impl HostEnv<'_> {
    fn rpc_once(
        addr: SocketAddr,
        slot: &mut Option<TcpStream>,
        payload: &str,
    ) -> Result<SimDiskCtrlResp, String> {
        if slot.is_none() {
            let s = TcpStream::connect_timeout(&addr, SIMDISK_RPC_TIMEOUT)
                .map_err(|e| format!("simdisk connect {addr}: {e}"))?;
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(SIMDISK_RPC_TIMEOUT));
            let _ = s.set_write_timeout(Some(SIMDISK_RPC_TIMEOUT));
            *slot = Some(s);
        }
        let s = slot.as_mut().expect("stream initialized");
        s.write_all(payload.as_bytes())
            .and_then(|_| s.flush())
            .map_err(|e| format!("simdisk write: {e}"))?;
        let mut line = String::new();
        let n = BufReader::new(&*s)
            .read_line(&mut line)
            .map_err(|e| format!("simdisk read: {e}"))?;
        if n == 0 {
            return Err("simdisk ctrl eof".into());
        }
        serde_json::from_str(line.trim()).map_err(|e| format!("simdisk resp json: {e}"))
    }
}

impl DirectorEnv for HostEnv<'_> {
    fn now_us(&self) -> u64 {
        self.clock.now_us()
    }

    fn simdisk_ctrl_rpc(&mut self, cmd: &SimDiskCtrlCmd) -> Result<SimDiskCtrlResp, String> {
        let addr = self
            .simdisk_ctrl_addr
            .ok_or_else(|| "simdisk_ctrl not configured".to_owned())?;
        let mut payload =
            serde_json::to_string(cmd).map_err(|e| format!("serialize simdisk cmd: {e}"))?;
        payload.push('\n');
        let had = self.simdisk_rpc_stream.is_some();
        match Self::rpc_once(addr, self.simdisk_rpc_stream, &payload) {
            Ok(resp) => Ok(resp),
            Err(e) => {
                *self.simdisk_rpc_stream = None;
                if had {
                    Self::rpc_once(addr, self.simdisk_rpc_stream, &payload)
                } else {
                    Err(e)
                }
            }
        }
    }

    fn emit_simfaults_cmd(&mut self, node_id: &str, line: &str) -> Result<(), String> {
        atomic_append_line(&self.ctl_dir.join(format!("{node_id}.simfaults")), line)
    }

    fn emit_supervisor_cmd(&mut self, node_id: &str, line: &str) -> Result<(), String> {
        atomic_append_line(&self.ctl_dir.join(format!("{node_id}.supervisor")), line)
    }

    fn dispatch_valkey_admin(
        &mut self,
        req_id: u32,
        node_id: &str,
        bound_run_id: Option<&str>,
        pipeline: &[Vec<String>],
    ) -> Result<(), String> {
        let node_data_dir = self
            .ctl_dir
            .parent()
            .map(|work_root| {
                work_root
                    .join("data")
                    .join(node_id)
                    .to_string_lossy()
                    .into_owned()
            })
            .unwrap_or_default();
        self.pending_new_admins.push(NewAdminReq {
            req_id: Some(req_id),
            node_id: node_id.to_owned(),
            bound_run_id: bound_run_id.map(ToOwned::to_owned),
            pipeline: pipeline
                .iter()
                .map(|c| {
                    c.iter()
                        .map(|s| {
                            if !node_data_dir.is_empty()
                                && s.contains(dst_schema::NODE_DATA_DIR_PLACEHOLDER)
                            {
                                ByteStr::from(
                                    s.replace(
                                        dst_schema::NODE_DATA_DIR_PLACEHOLDER,
                                        &node_data_dir,
                                    ),
                                )
                            } else {
                                ByteStr::from(s.as_str())
                            }
                        })
                        .collect()
                })
                .collect(),
        });
        Ok(())
    }

    fn emit_client_directive(&mut self, dir: &ClientDirectiveSpec) {
        self.pending_directives.push(dir.clone());
    }

    fn write_trace(&mut self, rec: &DirectorTraceRecord) {
        TraceWriters::write_line(&mut self.writers.director_trace, rec);
        let _ = self.writers.director_trace.flush();
    }

    fn persist_node_replicaof(
        &mut self,
        node_id: &str,
        replicaof: Option<(&str, u16)>,
    ) -> Result<(), String> {
        let Some(work_root) = self.ctl_dir.parent() else {
            return Err("ctl_dir has no parent work_root".into());
        };
        let conf_path = work_root.join("conf").join(format!("{node_id}.conf"));
        update_conf_replicaof(&conf_path, replicaof)
    }
}

/// Rewrites `replicaof` / `slaveof` directives in `conf_path` atomically (mode `0644`).
fn update_conf_replicaof(conf_path: &Path, replicaof: Option<(&str, u16)>) -> Result<(), String> {
    let existing = fs::read_to_string(conf_path)
        .map_err(|e| format!("read `{}`: {e}", conf_path.display()))?;
    let mut out = String::with_capacity(existing.len() + 64);
    for line in existing.lines() {
        let first_tok = line.split_whitespace().next().unwrap_or("");
        if first_tok.eq_ignore_ascii_case("replicaof") || first_tok.eq_ignore_ascii_case("slaveof")
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if let Some((ip, port)) = replicaof {
        out.push_str(&format!("replicaof {ip} {port}\n"));
    }
    let tmp_path = conf_path.with_extension("conf.tmp");
    fs::write(&tmp_path, out.as_bytes())
        .map_err(|e| format!("write `{}`: {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, conf_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "rename `{}` -> `{}`: {e}",
            tmp_path.display(),
            conf_path.display()
        )
    })
}

#[derive(Clone, Copy)]
enum PollEntry {
    WorkerConn { worker_idx: usize, node_idx: usize },
    Observer { obs_idx: usize },
    Bootstrap { node_idx: usize },
    Preload { node_idx: usize },
    Admin { task_id: u64 },
    TlsAttacker { idx: usize },
    SimDiskSub,
}

struct Engine {
    wl: WorkloadSpec,
    nodes: Vec<NodeRuntime>,
    extra_admin_addrs: BTreeMap<String, SocketAddr>,
    slot_owner: [Option<usize>; 16384],
    hot_keys: BTreeMap<String, ByteStr>,
    recent_stream_ids: BTreeMap<(u32, ByteStr), Vec<ByteStr>>,
    template_by_id: BTreeMap<String, usize>,
    clock: SimClock,
    ctl_dir: PathBuf,
    writers: TraceWriters,
    simdisk_ctrl_addr: Option<SocketAddr>,
    simdisk_rpc_stream: Option<TcpStream>,
    simdisk_sub: Option<SimDiskSubConn>,
    director: Option<SimDirector>,
    bootstrap: BootstrapState,
    preload: PreloadState,
    workers: Vec<WorkerState>,
    observers: Vec<ObserverInstance>,
    tls_faults: TlsFaultRunner,
    admin_tasks: Vec<AdminTask>,
    pending_new_admins: Vec<NewAdminReq>,
    pending_directives: Vec<ClientDirectiveSpec>,
    next_op_id: u64,
    next_conn_ids: [u64; 5], // [worker, obs, boot, pre, adm]
    next_admin_task_id: u64,
    connect_timeout_us: u64,
    op_timeout_us: u64,
    start_us: u64,
    tls_fault_stop_us: u64,
    drain_start_us: u64,
    stop_time_us: u64,
}

impl Engine {
    fn new(cfg: &SimClientConfig) -> Result<Self, String> {
        let wl: WorkloadSpec = serde_json::from_str(
            &fs::read_to_string(&cfg.workload_path)
                .map_err(|e| format!("read workload {}: {e}", cfg.workload_path.display()))?,
        )
        .map_err(|e| format!("parse workload {}: {e}", cfg.workload_path.display()))?;
        if wl.schema_version != SCHEMA_VERSION_V1 {
            return Err(format!(
                "unsupported workload schema_version {}",
                wl.schema_version
            ));
        }

        let schedule = match &cfg.schedule_path {
            Some(p) => {
                let s: FaultSchedule = serde_json::from_str(
                    &fs::read_to_string(p)
                        .map_err(|e| format!("read schedule {}: {e}", p.display()))?,
                )
                .map_err(|e| format!("parse schedule {}: {e}", p.display()))?;
                if s.schema_version != SCHEMA_VERSION_V1 {
                    return Err(format!(
                        "unsupported schedule schema_version {}",
                        s.schema_version
                    ));
                }
                Some(s)
            }
            None => None,
        };

        fs::create_dir_all(&cfg.ctl_dir)
            .map_err(|e| format!("create_dir_all {}: {e}", cfg.ctl_dir.display()))?;
        let writers = TraceWriters::open(&cfg.out_dir)?;
        let clock = SimClock::new(cfg.origin_override);

        let mut nodes = Vec::with_capacity(wl.nodes.len());
        for ep in &wl.nodes {
            let ip: IpAddr = ep
                .ip
                .parse()
                .map_err(|e| format!("invalid IP `{}` for node `{}`: {e}", ep.ip, ep.node_id))?;
            nodes.push(NodeRuntime {
                spec: ep.clone(),
                addr: SocketAddr::new(ip, ep.port),
                tls_addr: ep.tls_port.map(|tp| SocketAddr::new(ip, tp)),
                observed_role: ep.role_hint,
                cluster_node_id: None,
            });
        }

        let mut slot_owner = [None; 16384];
        let mut extra_admin_addrs = BTreeMap::new();
        if let Some(sched) = &schedule {
            for sn in &sched.topology.nodes {
                if let Ok(ip) = sn.ip.parse::<IpAddr>() {
                    extra_admin_addrs.insert(sn.node_id.clone(), SocketAddr::new(ip, sn.port));
                }
                if let Some(n_idx) = nodes.iter().position(|n| n.spec.node_id == sn.node_id) {
                    if let Some(ranges) = &sn.initial_slots {
                        for &[start, end] in ranges {
                            for s in start..=end.min(16383) {
                                slot_owner[s as usize] = Some(n_idx);
                            }
                        }
                    }
                }
            }
        }

        let simdisk_ctrl_addr = match cfg.simdisk_ctrl_override {
            Some(ov) => ov,
            None => match &schedule {
                Some(s) => {
                    let ip: IpAddr = s
                        .topology
                        .simdisk
                        .ip
                        .parse()
                        .map_err(|e| format!("invalid simdisk ip: {e}"))?;
                    Some(SocketAddr::new(ip, s.topology.simdisk.ctrl_port))
                }
                None => None,
            },
        };
        let director = match schedule {
            Some(s) => Some(SimDirector::new(s)?),
            None => None,
        };
        let simdisk_sub = director
            .as_ref()
            .and(simdisk_ctrl_addr)
            .map(SimDiskSubConn::new);

        let tags = HashTagTable::global();
        let mut hot_keys = BTreeMap::new();
        for ks in &wl.keyspaces {
            if ks.count == 0 {
                continue;
            }
            let hk = match &ks.slot_spec {
                KeySlotSpec::Untagged => ByteStr::from(format!("{}0", ks.prefix)),
                KeySlotSpec::HashTaggedSlots { slots } => {
                    let tag = tags.tag_for_slot(slots.first().copied().unwrap_or(0));
                    ByteStr::from(format!("{{{tag}}}:{}0", ks.prefix))
                }
            };
            hot_keys.insert(ks.id.clone(), hk);
        }
        let template_by_id = wl
            .command_templates
            .iter()
            .enumerate()
            .map(|(i, t)| (t.id.clone(), i))
            .collect();

        let tls_cfg = match &wl.tls {
            Some(spec) => Some(build_tls_client_config(spec, cfg.workload_path.parent())?),
            None => None,
        };
        let workers = Self::build_workers(&wl, &nodes, tls_cfg.as_ref())?;
        let node_tls_addrs: Vec<Option<SocketAddr>> = nodes.iter().map(|n| n.tls_addr).collect();
        let client_hello = if wl.tls_fault_pools.is_empty() {
            Vec::new()
        } else {
            build_client_hello_template(tls_cfg.as_ref())?
        };
        let tls_faults = TlsFaultRunner::new(&wl, &node_tls_addrs, client_hello);
        let mut next_aux_wid = workers
            .iter()
            .map(|w| w.worker_id)
            .max()
            .map_or(0, |m| m + 1);
        let preload_wid = next_aux_wid;
        next_aux_wid += 1;
        let observers = Self::build_observers(&wl, &nodes, &mut next_aux_wid);
        let bootstrap = Self::build_bootstrap(&wl, &nodes, clock.now_us());
        let preload = Self::build_preload(&wl, &nodes, preload_wid)?;
        let drain_start_us = wl
            .timing
            .stop_time_ms
            .saturating_sub(wl.timing.drain_lead_ms)
            .saturating_mul(1_000);
        let tls_fault_stop_us = if wl.timing.no_quiesce {
            drain_start_us
        } else {
            wl.timing
                .fault_stop_ms
                .saturating_mul(1_000)
                .min(drain_start_us)
        };

        Ok(Self {
            op_timeout_us: wl.timing.op_timeout_ms.max(1).saturating_mul(1_000),
            connect_timeout_us: wl.timing.op_timeout_ms.max(50).saturating_mul(1_000),
            start_us: wl.timing.start_ms.saturating_mul(1_000),
            tls_fault_stop_us,
            stop_time_us: wl.timing.stop_time_ms.saturating_mul(1_000),
            drain_start_us,
            wl,
            nodes,
            extra_admin_addrs,
            slot_owner,
            hot_keys,
            recent_stream_ids: BTreeMap::new(),
            template_by_id,
            clock,
            ctl_dir: cfg.ctl_dir.clone(),
            writers,
            simdisk_ctrl_addr,
            simdisk_rpc_stream: None,
            simdisk_sub,
            director,
            bootstrap,
            preload,
            workers,
            observers,
            tls_faults,
            admin_tasks: Vec::new(),
            pending_new_admins: Vec::new(),
            pending_directives: Vec::new(),
            next_op_id: 1,
            next_conn_ids: [1; 5],
            next_admin_task_id: 1,
        })
    }

    fn build_workers(
        wl: &WorkloadSpec,
        nodes: &[NodeRuntime],
        tls_cfg: Option<&Arc<rustls::ClientConfig>>,
    ) -> Result<Vec<WorkerState>, String> {
        let make_hs = |protocol, tracking, role_hint, auth| HandshakeConfig {
            protocol,
            tracking,
            tracking_prefixes: Vec::new(),
            tracking_noloop: false,
            tracking_optin: false,
            send_readonly_on_replica: wl.redirect_policy.send_readonly_on_replica
                && role_hint == NodeRoleHint::Replica,
            auth,
        };
        if let Some(scripts) = &wl.explicit_worker_ops {
            return scripts
                .iter()
                .map(|s| {
                    let target_node_idx = nodes
                        .iter()
                        .position(|n| n.spec.node_id == s.target_node)
                        .ok_or_else(|| format!("unknown node `{}`", s.target_node))?;
                    let node_conns = nodes
                        .iter()
                        .enumerate()
                        .map(|(i, n)| {
                            ConnQueue::new(
                                n.addr,
                                make_hs(s.protocol, s.tracking, n.spec.role_hint, None),
                                i == target_node_idx,
                            )
                        })
                        .collect();
                    Ok(WorkerState {
                        worker_id: s.worker_id,
                        tracking: s.tracking,
                        desired_db: 0,
                        op_timeout_us: wl.timing.op_timeout_ms.max(1).saturating_mul(1_000),
                        node_conns,
                        pending_retries: VecDeque::new(),
                        pending_dump_restore: None,
                        kind: WorkerKind::Explicit {
                            target_node_idx,
                            steps: s.steps.clone(),
                            step_idx: 0,
                        },
                    })
                })
                .collect();
        }
        let mut workers = Vec::new();
        let mut wid = 0u32;
        for (pool_idx, pool) in wl.worker_pools.iter().enumerate() {
            for _ in 0..pool.count {
                let mut node_conns = Vec::with_capacity(nodes.len());
                for n in nodes {
                    let touched = match &pool.target {
                        WorkerTargetPolicy::FixedNode { node_id } => n.spec.node_id == *node_id,
                        WorkerTargetPolicy::Role { role } => n.spec.role_hint == *role,
                        WorkerTargetPolicy::ClusterSlotMap { seed_nodes } => {
                            seed_nodes.is_empty() || seed_nodes.contains(&n.spec.node_id)
                        }
                    };
                    let (addr, tls_spec) = if pool.use_tls {
                        if let (Some(tls_addr), Some(cfg), Some(spec)) =
                            (n.tls_addr, tls_cfg, wl.tls.as_ref())
                        {
                            let sni = resolve_server_name(spec, tls_addr)?;
                            (
                                tls_addr,
                                Some(TlsConnSpec {
                                    config: Arc::clone(cfg),
                                    server_name: sni,
                                }),
                            )
                        } else if touched {
                            return Err(format!(
                                "worker_pool `{}` use_tls=true requires workload.tls and tls_port on node `{}`",
                                pool.pool_id, n.spec.node_id
                            ));
                        } else {
                            (n.addr, None)
                        }
                    } else {
                        (n.addr, None)
                    };
                    node_conns.push(ConnQueue::new_with_tls(
                        addr,
                        make_hs(
                            pool.protocol,
                            pool.tracking,
                            n.spec.role_hint,
                            pool.auth.clone(),
                        ),
                        tls_spec,
                        touched,
                    ));
                }
                workers.push(WorkerState {
                    worker_id: wid,
                    tracking: pool.tracking,
                    desired_db: pool.dbs.first().copied().unwrap_or(0),
                    op_timeout_us: pool
                        .op_timeout_ms
                        .unwrap_or(wl.timing.op_timeout_ms)
                        .max(1)
                        .saturating_mul(1_000),
                    node_conns,
                    pending_retries: VecDeque::new(),
                    pending_dump_restore: None,
                    kind: WorkerKind::Generative {
                        pool_idx,
                        rng: WorkerRng::new(wl.seed, wid),
                        next_op_us: wl.timing.start_ms.saturating_mul(1_000),
                        load_burst_until_us: 0,
                        forced_pipeline: None,
                        forced_abrupt_disconnects: 0,
                        active_scan: None,
                        stream_claim: None,
                    },
                });
                wid += 1;
            }
        }
        Ok(workers)
    }

    fn build_observers(
        wl: &WorkloadSpec,
        nodes: &[NodeRuntime],
        next_wid: &mut u32,
    ) -> Vec<ObserverInstance> {
        let mut out = Vec::new();
        for spec in &wl.observer_pools {
            for (node_idx, node) in nodes.iter().enumerate() {
                if !selector_matches(spec.target(), &node.spec) {
                    continue;
                }
                let ro = wl.redirect_policy.send_readonly_on_replica
                    && node.spec.role_hint == NodeRoleHint::Replica;
                let (hs, kind) = match spec {
                    ObserverPoolSpec::Monitor { .. } => (
                        HandshakeConfig::default(),
                        ObserverKind::Monitor {
                            state: MonitorState::NeedSend,
                        },
                    ),
                    ObserverPoolSpec::PubSub {
                        protocol,
                        patterns,
                        channels,
                        sharded_channels,
                        ..
                    } => (
                        HandshakeConfig {
                            protocol: *protocol,
                            tracking: ClientTrackingMode::Off,
                            tracking_prefixes: Vec::new(),
                            tracking_noloop: false,
                            tracking_optin: false,
                            send_readonly_on_replica: false,
                            auth: None,
                        },
                        ObserverKind::PubSub {
                            patterns: patterns.clone(),
                            channels: channels.clone(),
                            sharded_channels: sharded_channels.clone(),
                            sub_sent: false,
                        },
                    ),
                    ObserverPoolSpec::TrackingProbe {
                        mode,
                        arm_interval_ms,
                        probe_keyspaces,
                        prefixes,
                        noloop,
                        optin,
                        ..
                    } => (
                        HandshakeConfig {
                            protocol: RespProtocolVersion::Resp3,
                            tracking: *mode,
                            tracking_prefixes: prefixes.clone(),
                            tracking_noloop: *noloop,
                            tracking_optin: *optin,
                            send_readonly_on_replica: ro,
                            auth: None,
                        },
                        ObserverKind::TrackingProbe {
                            mode: *mode,
                            arm_interval_us: arm_interval_ms.saturating_mul(1_000),
                            probe_keyspaces: probe_keyspaces.clone(),
                            prefixes: prefixes.clone(),
                            noloop: *noloop,
                            optin: *optin,
                            next_arm_us: 0,
                            pending_arm_replies: VecDeque::new(),
                        },
                    ),
                    ObserverPoolSpec::ScanPttlReader {
                        dbs,
                        interval_ms,
                        count_hint,
                        ..
                    } => {
                        let wid = *next_wid;
                        *next_wid += 1;
                        (
                            HandshakeConfig {
                                protocol: RespProtocolVersion::Resp2,
                                tracking: ClientTrackingMode::Off,
                                tracking_prefixes: Vec::new(),
                                tracking_noloop: false,
                                tracking_optin: false,
                                send_readonly_on_replica: ro,
                                auth: None,
                            },
                            ObserverKind::ScanPttlReader {
                                worker_id: wid,
                                dbs: if dbs.is_empty() { vec![0] } else { dbs.clone() },
                                interval_us: (*interval_ms).max(1).saturating_mul(1_000),
                                count_hint: (*count_hint).max(1),
                                next_run_us: wl.timing.start_ms.saturating_mul(1_000),
                                state: ScanState::Idle,
                            },
                        )
                    }
                    ObserverPoolSpec::InfoSampler {
                        interval_ms,
                        sections,
                        ..
                    } => (
                        HandshakeConfig::default(),
                        ObserverKind::InfoSampler {
                            interval_us: (*interval_ms).max(1).saturating_mul(1_000),
                            sections: sections.clone(),
                            next_sample_us: 0,
                            in_flight: None,
                            last_run_id: None,
                            connect_failed: None,
                        },
                    ),
                };
                out.push(ObserverInstance {
                    observer_id: spec.observer_id().to_owned(),
                    node_idx,
                    node_id: node.spec.node_id.clone(),
                    queue: ConnQueue::new(node.addr, hs, true),
                    kind,
                });
            }
        }
        out
    }

    fn build_bootstrap(wl: &WorkloadSpec, nodes: &[NodeRuntime], t0_us: u64) -> BootstrapState {
        let skip = wl.bootstrap.ready_timeout_ms == 0
            && !wl.bootstrap.wait_repl_connected
            && !wl.bootstrap.wait_cluster_ok
            && wl.bootstrap.init_commands.is_empty();
        let conns = if skip {
            Vec::new()
        } else {
            nodes
                .iter()
                .map(|n| RespConn::new(n.addr, HandshakeConfig::default()))
                .collect()
        };
        let awaiting = vec![false; conns.len()];
        let start_us = t0_us.max(wl.timing.start_ms.saturating_mul(1_000));
        BootstrapState {
            phase: if skip {
                BootstrapPhase::Done
            } else {
                BootstrapPhase::Connecting
            },
            deadline_us: start_us
                .saturating_add(wl.bootstrap.ready_timeout_ms.saturating_mul(1_000)),
            conns,
            awaiting,
        }
    }

    fn build_preload(
        wl: &WorkloadSpec,
        nodes: &[NodeRuntime],
        worker_id: u32,
    ) -> Result<PreloadState, String> {
        if !wl.preload.enabled || wl.preload.key_count == 0 {
            return Ok(PreloadState {
                done: true,
                worker_id,
                by_slot: false,
                target_node_idx: 0,
                next_key_idx: 0,
                bytes_written: 0,
                bgrewrite_sent: true,
                bgrewrite_done: true,
                conns: Vec::new(),
                pending_retry: None,
            });
        }
        let (by_slot, target_node_idx) = if wl.preload.target_node == "by_slot" {
            if nodes.is_empty() {
                return Err("preload target_node `by_slot` requires at least one node".into());
            }
            (true, 0)
        } else {
            let idx = nodes
                .iter()
                .position(|n| n.spec.node_id == wl.preload.target_node)
                .ok_or_else(|| {
                    format!("unknown preload target_node `{}`", wl.preload.target_node)
                })?;
            (false, idx)
        };
        let conns = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                ConnQueue::new(
                    n.addr,
                    HandshakeConfig::default(),
                    by_slot || i == target_node_idx,
                )
            })
            .collect();
        Ok(PreloadState {
            done: false,
            worker_id,
            by_slot,
            target_node_idx,
            next_key_idx: 0,
            bytes_written: 0,
            bgrewrite_sent: false,
            bgrewrite_done: false,
            conns,
            pending_retry: None,
        })
    }

    fn alloc_op_id(&mut self) -> u64 {
        let id = self.next_op_id;
        self.next_op_id += 1;
        id
    }

    fn with_director(&mut self, tick_us: u64, f: impl FnOnce(&mut SimDirector, &mut HostEnv<'_>)) {
        if let Some(mut dir) = self.director.take() {
            {
                let mut env = HostEnv {
                    clock: &self.clock,
                    simdisk_ctrl_addr: self.simdisk_ctrl_addr,
                    simdisk_rpc_stream: &mut self.simdisk_rpc_stream,
                    ctl_dir: &self.ctl_dir,
                    writers: &mut self.writers,
                    pending_new_admins: &mut self.pending_new_admins,
                    pending_directives: &mut self.pending_directives,
                };
                f(&mut dir, &mut env);
            }
            self.director = Some(dir);
        }
        self.drain_director_side_outputs(tick_us);
    }

    fn run(&mut self) -> Result<(), String> {
        let t0 = self.clock.now_us();
        if let Some(sub) = self.simdisk_sub.as_mut() {
            sub.start_connect(t0);
        }
        self.with_director(t0, |dir, env| dir.arm_all(env));
        self.ensure_connections(t0);
        self.step_bootstrap(t0);
        self.step_preload(t0);

        loop {
            let now_us = self.clock.now_us();
            if now_us >= self.stop_time_us {
                break;
            }
            let timeout_ms = self.compute_poll_timeout_ms(now_us);
            let (mut pfds, entries) = self.build_poll_list(now_us);
            let rc = if pfds.is_empty() {
                // SAFETY: empty pollfd pointer with nfds == 0 is standard POSIX timed wait.
                unsafe { libc::poll(std::ptr::null_mut(), 0, timeout_ms) }
            } else {
                // SAFETY: `pfds` is a valid contiguous buffer of `pfds.len()` entries.
                unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) }
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("poll: {err}"));
            }

            let tick_us = self.clock.now_us();
            self.dispatch_poll_events(&pfds, &entries, tick_us);
            self.check_timeouts_and_abrupt_closes(tick_us);
            if tick_us >= self.stop_time_us {
                break;
            }
            self.ensure_connections(tick_us);
            self.step_bootstrap(tick_us);
            self.step_preload(tick_us);
            self.step_observers(tick_us);
            self.step_workers(tick_us)?;
            let tls_active = self.is_tls_fault_active(tick_us);
            self.tls_faults
                .step(tick_us, tls_active, self.tls_fault_stop_us);
            self.step_admins(tick_us);
            self.with_director(tick_us, |dir, env| dir.on_tick(env));
        }

        self.clean_shutdown();
        Ok(())
    }

    fn is_tls_fault_active(&self, now_us: u64) -> bool {
        matches!(self.bootstrap.phase, BootstrapPhase::Done)
            && self.preload.done
            && now_us >= self.start_us
            && now_us < self.tls_fault_stop_us
    }

    fn compute_poll_timeout_ms(&self, now_us: u64) -> i32 {
        if !self.pending_new_admins.is_empty()
            || !self.pending_directives.is_empty()
            || self
                .admin_tasks
                .iter()
                .any(|a| matches!(a.phase, AdminPhase::DeferredFail))
        {
            return 0;
        }
        let mut earliest = self.stop_time_us;
        let ready_phase = self.preload.done && matches!(self.bootstrap.phase, BootstrapPhase::Done);
        for w in &self.workers {
            for nc in &w.node_conns {
                if let Some(t) = nc.abrupt_close_at_us {
                    earliest = earliest.min(t);
                }
                if now_us < self.drain_start_us {
                    if let Some(t) = nc.read_paused_until_us {
                        if t > now_us {
                            earliest = earliest.min(t);
                        }
                    }
                    if let Some(t) = nc.conn.next_fragment_write_at_us() {
                        earliest = earliest.min(t);
                    }
                }
            }
            if ready_phase && !w.has_in_flight() && now_us < self.drain_start_us {
                match &w.kind {
                    WorkerKind::Generative { next_op_us, .. } => {
                        earliest = earliest.min(*next_op_us);
                    }
                    WorkerKind::Explicit {
                        steps, step_idx, ..
                    } => {
                        if let Some(ExplicitOpStep::WaitUntilUs { t_us }) = steps.get(*step_idx) {
                            earliest = earliest.min(*t_us);
                        }
                    }
                }
            }
        }
        if let Some(t) = self
            .tls_faults
            .earliest_wakeup_us(self.is_tls_fault_active(now_us))
        {
            earliest = earliest.min(t);
        }
        if earliest <= now_us {
            return 1;
        }
        ((earliest - now_us).div_ceil(1_000).min(MAX_POLL_MS as u64) as i32).max(1)
    }

    fn build_poll_list(&self, now_us: u64) -> (Vec<libc::pollfd>, Vec<PollEntry>) {
        let (mut pfds, mut entries) = (Vec::new(), Vec::new());
        let mut push = |opt: Option<(RawFd, i16)>, entry: PollEntry| {
            if let Some((fd, events)) = opt {
                pfds.push(libc::pollfd {
                    fd,
                    events,
                    revents: 0,
                });
                entries.push(entry);
            }
        };
        // Fixed deterministic poll order:
        // 1. Workers, 2. Observers, 3. Bootstrap & Preload, 4. Admins, 5. SimDiskSub.
        for (worker_idx, w) in self.workers.iter().enumerate() {
            for (node_idx, nc) in w.node_conns.iter().enumerate() {
                let pause_read = nc.is_read_paused(now_us, self.drain_start_us);
                push(
                    nc.conn.poll_events_with_options(now_us, pause_read),
                    PollEntry::WorkerConn {
                        worker_idx,
                        node_idx,
                    },
                );
            }
        }
        for (obs_idx, obs) in self.observers.iter().enumerate() {
            push(
                obs.queue.conn.poll_events(),
                PollEntry::Observer { obs_idx },
            );
        }
        for (node_idx, c) in self.bootstrap.conns.iter().enumerate() {
            push(c.poll_events(), PollEntry::Bootstrap { node_idx });
        }
        for (node_idx, nc) in self.preload.conns.iter().enumerate() {
            push(nc.conn.poll_events(), PollEntry::Preload { node_idx });
        }
        for adm in &self.admin_tasks {
            push(
                adm.conn.poll_events(),
                PollEntry::Admin {
                    task_id: adm.task_id,
                },
            );
        }
        for (idx, fd, events) in self.tls_faults.poll_events() {
            push(Some((fd, events)), PollEntry::TlsAttacker { idx });
        }
        if let Some(sub) = &self.simdisk_sub {
            push(sub.poll_events(), PollEntry::SimDiskSub);
        }
        (pfds, entries)
    }

    fn dispatch_poll_events(&mut self, pfds: &[libc::pollfd], entries: &[PollEntry], tick_us: u64) {
        let tls_active = self.is_tls_fault_active(tick_us);
        for (pfd, entry) in pfds.iter().zip(entries.iter()) {
            let rev = pfd.revents;
            if rev == 0 {
                continue;
            }
            match *entry {
                PollEntry::WorkerConn {
                    worker_idx,
                    node_idx,
                } => {
                    self.handle_worker_io(worker_idx, node_idx, rev, tick_us);
                }
                PollEntry::Observer { obs_idx } => self.handle_observer_io(obs_idx, rev, tick_us),
                PollEntry::Bootstrap { node_idx } => {
                    self.handle_bootstrap_io(node_idx, rev, tick_us)
                }
                PollEntry::Preload { node_idx } => self.handle_preload_io(node_idx, rev, tick_us),
                PollEntry::Admin { task_id } => {
                    if let Some(idx) = self.admin_tasks.iter().position(|t| t.task_id == task_id) {
                        self.handle_admin_io(idx, rev, tick_us);
                    }
                }
                PollEntry::TlsAttacker { idx } => {
                    self.tls_faults.handle_io(
                        idx,
                        rev,
                        tick_us,
                        tls_active,
                        self.tls_fault_stop_us,
                    );
                }
                PollEntry::SimDiskSub => self.handle_simdisk_sub_io(rev, tick_us),
            }
        }
    }

    fn handle_worker_io(&mut self, w_idx: usize, n_idx: usize, rev: i16, tick_us: u64) {
        if self.workers[w_idx].node_conns[n_idx].conn.state == ConnState::Connecting {
            if (rev & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP)) != 0 {
                let _ = self.workers[w_idx].node_conns[n_idx]
                    .conn
                    .finish_connect(tick_us);
            }
            return;
        }
        if (rev & libc::POLLOUT) != 0 {
            if let Some(err) = self.workers[w_idx].node_conns[n_idx].flush_and_stamp(tick_us) {
                self.close_worker_conn(w_idx, n_idx, tick_us, &err);
                return;
            }
        }
        let read_paused =
            self.workers[w_idx].node_conns[n_idx].is_read_paused(tick_us, self.drain_start_us);
        let peer_err_or_hup = (rev & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0;
        if (!read_paused && (rev & libc::POLLIN) != 0) || peer_err_or_hup {
            if peer_err_or_hup {
                self.workers[w_idx].node_conns[n_idx].read_paused_until_us = None;
            }
            let out = self.workers[w_idx].node_conns[n_idx]
                .conn
                .read_and_decode(tick_us);
            let read_us = if !out.frames.is_empty() || out.closed_err.is_some() {
                self.clock.now_us().max(tick_us)
            } else {
                tick_us
            };
            let conn_id = self.workers[w_idx].node_conns[n_idx].conn.conn_id.clone();
            let node_id = self.nodes[n_idx].spec.node_id.clone();
            let wid = self.workers[w_idx].worker_id;
            let tracking = self.workers[w_idx].tracking;

            for frame in out.frames {
                if let Some((flush, keys)) = parse_tracking_push(&frame) {
                    let mode = match tracking {
                        ClientTrackingMode::Bcast => TrackingInvalidationMode::Bcast,
                        _ => TrackingInvalidationMode::Standard,
                    };
                    self.writers.write_side_effect(
                        read_us,
                        &format!("inline_w{wid}"),
                        &node_id,
                        &conn_id,
                        SideEffectKind::TrackingInvalidation { mode, flush, keys },
                    );
                    continue;
                }
                if let Some(comp) = self.workers[w_idx].node_conns[n_idx].deliver_reply(frame) {
                    emit_completed_op(&comp.op, &comp.reply, read_us, &self.wl, &mut self.writers);
                    if let Some(retry) =
                        maybe_build_redirect(&comp, &self.wl, &self.nodes, &mut self.slot_owner)
                    {
                        if let Some(pdr) = self.workers[w_idx].pending_dump_restore.as_mut() {
                            if pdr.dump_op_id == comp.op.op_id {
                                pdr.target_node_idx = retry.target_node_idx;
                            }
                        }
                        self.workers[w_idx].node_conns[retry.target_node_idx].touched = true;
                        self.workers[w_idx].pending_retries.push_back(retry);
                    } else {
                        self.record_recent_stream_id(&comp);
                        self.on_stateful_workflow_reply(w_idx, &comp);
                        if self.workers[w_idx]
                            .pending_dump_restore
                            .as_ref()
                            .is_some_and(|pdr| pdr.dump_op_id == comp.op.op_id)
                        {
                            if let Some(mut pdr) = self.workers[w_idx].pending_dump_restore.take() {
                                if read_us < self.drain_start_us {
                                    if let RespValue::Bulk { val } = &comp.reply {
                                        if !val.as_bytes().is_empty() {
                                            for arg in &mut pdr.restore_argv {
                                                if arg.as_bytes()
                                                    == DUMP_PAYLOAD_PLACEHOLDER.as_bytes()
                                                {
                                                    *arg = val.clone();
                                                }
                                            }
                                            self.workers[w_idx].desired_db = pdr.db;
                                            let _ = self.submit_single(
                                                w_idx,
                                                n_idx,
                                                pdr.restore_slot,
                                                &pdr.restore_argv,
                                                read_us,
                                                pdr.abrupt_delay,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(err) = out.closed_err {
                self.close_worker_conn(w_idx, n_idx, read_us, &err);
            } else if (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                self.close_worker_conn(w_idx, n_idx, read_us, "poll_err");
            }
        }
    }

    fn record_recent_stream_id(&mut self, comp: &CompletedOp) {
        if comp.op.cmd.as_bytes().eq_ignore_ascii_case(b"XADD") {
            if let (Some(key), RespValue::Bulk { val }) = (comp.op.args.first(), &comp.reply) {
                if !val.as_bytes().is_empty() && val.as_bytes().contains(&b'-') {
                    let ids = self
                        .recent_stream_ids
                        .entry((comp.op.db, key.clone()))
                        .or_default();
                    if !ids.contains(val) {
                        ids.push(val.clone());
                        if ids.len() > 6 {
                            ids.remove(0);
                        }
                    }
                }
            }
        } else if comp.op.cmd.as_bytes().eq_ignore_ascii_case(b"XDEL") {
            if let (Some(key), RespValue::Int { val }) = (comp.op.args.first(), &comp.reply) {
                if *val > 0 {
                    if let Some(ids) = self.recent_stream_ids.get_mut(&(comp.op.db, key.clone())) {
                        ids.retain(|id| !comp.op.args[1..].contains(id));
                    }
                }
            }
        }
    }

    fn on_stateful_workflow_reply(&mut self, w_idx: usize, comp: &CompletedOp) {
        let WorkerKind::Generative {
            active_scan,
            stream_claim,
            ..
        } = &mut self.workers[w_idx].kind
        else {
            return;
        };
        if let Some(scan) = active_scan.as_mut() {
            if scan.inflight_op_id == Some(comp.op.op_id) {
                let next_cursor = match &comp.reply {
                    RespValue::Array { elements } if elements.len() == 2 => {
                        resp_bytes(&elements[0]).filter(|c| !c.as_bytes().is_empty())
                    }
                    _ => None,
                };
                match next_cursor {
                    Some(c) if c.as_bytes() != b"0" => {
                        scan.cursor = c;
                        scan.inflight_op_id = None;
                    }
                    _ => {
                        *active_scan = None;
                    }
                }
            }
        }
        let next_claim = match stream_claim.take() {
            Some(StreamClaimPhase::PendingLookup {
                op_id,
                key,
                slot,
                db,
            }) if op_id == comp.op.op_id => {
                let first_id = match &comp.reply {
                    RespValue::Array { elements } => elements.iter().find_map(|item| match item {
                        RespValue::Array { elements: row } => row
                            .first()
                            .and_then(resp_bytes)
                            .filter(|id| !id.as_bytes().is_empty()),
                        _ => None,
                    }),
                    _ => None,
                };
                first_id.map(|entry_id| StreamClaimPhase::ReadyToClaim {
                    key,
                    slot,
                    db,
                    entry_id,
                })
            }
            Some(StreamClaimPhase::DeleteInFlight {
                op_id,
                key,
                slot,
                db,
            }) if op_id == comp.op.op_id => Some(StreamClaimPhase::ReadyToAutoClaim {
                key,
                slot,
                db,
                dangling: true,
            }),
            Some(StreamClaimPhase::ClaimInFlight {
                op_id,
                key,
                slot,
                db,
                entry_id,
            }) if op_id == comp.op.op_id => match &comp.reply {
                RespValue::Array { elements } if !elements.is_empty() => {
                    Some(StreamClaimPhase::ReadyToAck {
                        key,
                        slot,
                        db,
                        entry_id,
                    })
                }
                _ => None,
            },
            Some(StreamClaimPhase::AutoClaimInFlight {
                op_id,
                key,
                slot,
                db,
            }) if op_id == comp.op.op_id => {
                let first_claimed = match &comp.reply {
                    RespValue::Array { elements } if elements.len() >= 2 => match &elements[1] {
                        RespValue::Array { elements: items } => {
                            items.first().and_then(|item| match item {
                                RespValue::Bulk { val } if !val.as_bytes().is_empty() => {
                                    Some(val.clone())
                                }
                                RespValue::Array { elements: pair } => pair
                                    .first()
                                    .and_then(resp_bytes)
                                    .filter(|id| !id.as_bytes().is_empty()),
                                _ => None,
                            })
                        }
                        _ => None,
                    },
                    _ => None,
                };
                first_claimed.map(|entry_id| StreamClaimPhase::ReadyToAck {
                    key,
                    slot,
                    db,
                    entry_id,
                })
            }
            other => other,
        };
        *stream_claim = next_claim;
    }

    fn close_worker_conn(&mut self, w_idx: usize, n_idx: usize, disc_us: u64, reason: &str) {
        if self.workers[w_idx]
            .pending_dump_restore
            .as_ref()
            .is_some_and(|pdr| pdr.target_node_idx == n_idx)
        {
            self.workers[w_idx].pending_dump_restore = None;
        }
        if let WorkerKind::Generative {
            active_scan,
            stream_claim,
            ..
        } = &mut self.workers[w_idx].kind
        {
            *active_scan = None;
            *stream_claim = None;
        }
        self.workers[w_idx].node_conns[n_idx].close_and_drain(
            disc_us,
            RECONNECT_BACKOFF_US,
            reason,
            &mut self.writers,
        );
    }

    fn handle_observer_io(&mut self, o_idx: usize, rev: i16, tick_us: u64) {
        if self.observers[o_idx].queue.conn.state == ConnState::Connecting {
            if (rev & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP)) != 0 {
                if let Err(err) = self.observers[o_idx].queue.conn.finish_connect(tick_us) {
                    self.on_observer_disconnected(o_idx, tick_us, &err);
                }
            }
            return;
        }
        if (rev & libc::POLLOUT) != 0 {
            if let Some(err) = self.observers[o_idx].queue.flush_and_stamp(tick_us) {
                self.on_observer_disconnected(o_idx, tick_us, &err);
                return;
            }
        }
        if (rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            let out = self.observers[o_idx].queue.conn.read_and_decode(tick_us);
            let read_us = if out.became_ready || !out.frames.is_empty() || out.closed_err.is_some()
            {
                self.clock.now_us().max(tick_us)
            } else {
                tick_us
            };
            if out.became_ready {
                let obs = &self.observers[o_idx];
                if let ObserverKind::TrackingProbe {
                    mode: ClientTrackingMode::Bcast,
                    prefixes,
                    noloop,
                    ..
                } = &obs.kind
                {
                    let conn_id = obs.queue.conn.conn_id.clone();
                    let observer_id = obs.observer_id.clone();
                    let node_id = obs.node_id.clone();
                    let bcast_prefixes: Vec<ByteStr> =
                        prefixes.iter().map(|p| ByteStr::from(p.as_str())).collect();
                    let noloop_v = *noloop;
                    self.writers.write_side_effect(
                        read_us,
                        &observer_id,
                        &node_id,
                        &conn_id,
                        SideEffectKind::TrackingArm {
                            mode: TrackingInvalidationMode::Bcast,
                            db: 0,
                            keys: Vec::new(),
                            prefixes: bcast_prefixes,
                            noloop: noloop_v,
                            optin: false,
                        },
                    );
                }
            }
            let mut info_done = None;
            let mut obs_err = out.closed_err;
            for frame in out.frames {
                if let Err(err) = self.process_observer_frame(o_idx, frame, read_us, &mut info_done)
                {
                    obs_err = Some(err);
                    break;
                }
            }
            if let Some((node_id, invoke_us, fields)) = info_done {
                self.on_info_sample_complete(o_idx, &node_id, invoke_us, read_us, fields);
            }
            if let Some(err) = obs_err {
                self.on_observer_disconnected(o_idx, read_us, &err);
            } else if (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                self.on_observer_disconnected(o_idx, read_us, "poll_err");
            }
        }
    }

    fn process_observer_frame(
        &mut self,
        o_idx: usize,
        frame: RespValue,
        tick_us: u64,
        info_done: &mut Option<(String, u64, BTreeMap<String, String>)>,
    ) -> Result<(), String> {
        let obs = &mut self.observers[o_idx];
        let conn_id = obs.queue.conn.conn_id.clone();
        let (observer_id, node_id) = (obs.observer_id.clone(), obs.node_id.clone());

        match &mut obs.kind {
            ObserverKind::Monitor { state } => match *state {
                MonitorState::AwaitingOk => {
                    if matches!(frame, RespValue::Error { .. }) {
                        return Err("monitor_err".into());
                    }
                    *state = MonitorState::Streaming;
                }
                MonitorState::Streaming => {
                    if let Some(parsed) =
                        resp_bytes(&frame).and_then(|r| parse_monitor_line(r.as_bytes()))
                    {
                        self.writers.write_side_effect(
                            tick_us,
                            &observer_id,
                            &node_id,
                            &conn_id,
                            SideEffectKind::Monitor {
                                server_ts_raw: parsed.server_ts_raw,
                                db: parsed.db,
                                client_addr: parsed.client_addr,
                                argv: parsed.argv,
                            },
                        );
                    }
                }
                MonitorState::NeedSend => {}
            },
            ObserverKind::PubSub { .. } => {
                if let Some(kind) = parse_pubsub_frame(&frame) {
                    self.writers
                        .write_side_effect(tick_us, &observer_id, &node_id, &conn_id, kind);
                }
            }
            ObserverKind::TrackingProbe {
                mode,
                noloop,
                optin,
                pending_arm_replies,
                ..
            } => {
                if let Some((flush, keys)) = parse_tracking_push(&frame) {
                    let tmode = match mode {
                        ClientTrackingMode::Bcast => TrackingInvalidationMode::Bcast,
                        _ => TrackingInvalidationMode::Standard,
                    };
                    self.writers.write_side_effect(
                        tick_us,
                        &observer_id,
                        &node_id,
                        &conn_id,
                        SideEffectKind::TrackingInvalidation {
                            mode: tmode,
                            flush,
                            keys,
                        },
                    );
                } else if let Some(PendingArmReply::ReadKeys { db, keys }) =
                    pending_arm_replies.pop_front()
                {
                    if !matches!(frame, RespValue::Error { .. }) && !keys.is_empty() {
                        self.writers.write_side_effect(
                            tick_us,
                            &observer_id,
                            &node_id,
                            &conn_id,
                            SideEffectKind::TrackingArm {
                                mode: TrackingInvalidationMode::Standard,
                                db,
                                keys,
                                prefixes: Vec::new(),
                                noloop: *noloop,
                                optin: *optin,
                            },
                        );
                    }
                }
            }
            ObserverKind::ScanPttlReader { state, .. } => {
                if let Some(comp) = obs.queue.deliver_reply(frame) {
                    emit_completed_op(&comp.op, &comp.reply, tick_us, &self.wl, &mut self.writers);
                    advance_scan_state(state, comp.reply);
                }
            }
            ObserverKind::InfoSampler { in_flight, .. } => {
                if let Some(inf) = in_flight.as_mut() {
                    if matches!(frame, RespValue::Error { .. }) {
                        return Err("info_err".into());
                    }
                    parse_info_fields(&frame, &mut inf.fields);
                    inf.received += 1;
                    if inf.received >= inf.expected {
                        let done = in_flight.take().expect("in_flight");
                        *info_done = Some((node_id, done.invoke_us, done.fields));
                    }
                }
            }
        }
        Ok(())
    }

    fn on_info_sample_complete(
        &mut self,
        o_idx: usize,
        node_id: &str,
        invoke_us: u64,
        tick_us: u64,
        fields: BTreeMap<String, String>,
    ) {
        let node_idx = self.observers[o_idx].node_idx;
        let prev_role = self.nodes[node_idx].observed_role;
        match fields.get("role").map(String::as_str) {
            Some("master" | "primary") => {
                self.nodes[node_idx].observed_role = NodeRoleHint::Primary
            }
            Some("slave" | "replica") => self.nodes[node_idx].observed_role = NodeRoleHint::Replica,
            _ => {}
        }
        let new_role = self.nodes[node_idx].observed_role;
        if new_role != prev_role {
            for w in &mut self.workers {
                if let WorkerKind::Generative { pool_idx, .. } = w.kind {
                    if matches!(
                        self.wl.worker_pools[pool_idx].target,
                        WorkerTargetPolicy::Role { role } if role == new_role
                    ) {
                        w.node_conns[node_idx].touched = true;
                    }
                }
            }
        }
        let mut run_id_changed = false;
        if let ObserverKind::InfoSampler { last_run_id, .. } = &mut self.observers[o_idx].kind {
            if let Some(rid) = fields.get("run_id").filter(|r| !r.is_empty()) {
                run_id_changed = last_run_id.as_deref().is_some_and(|prev| prev != rid);
                *last_run_id = Some(rid.clone());
            }
        }
        self.writers
            .write_node_sample(node_id, invoke_us, tick_us, true, None, fields.clone());
        if run_id_changed {
            let node = &self.nodes[node_idx].spec;
            let pipeline: Vec<Vec<ByteStr>> = self
                .wl
                .bootstrap
                .init_commands
                .iter()
                .filter(|c| c.reapply_on_run_id_change && selector_matches(&c.target, node))
                .map(|c| c.argv.iter().map(|s| ByteStr::from(s.as_str())).collect())
                .collect();
            if !pipeline.is_empty() {
                self.pending_new_admins.push(NewAdminReq {
                    req_id: None,
                    node_id: node.node_id.clone(),
                    bound_run_id: None,
                    pipeline,
                });
            }
        }
        self.with_director(tick_us, |dir, env| {
            dir.on_info_sample(node_id, true, &fields, env)
        });
    }

    fn on_observer_disconnected(&mut self, o_idx: usize, disc_us: u64, reason: &str) {
        let was_ready = self.observers[o_idx].queue.conn.is_ready();
        let old_conn_id = self.observers[o_idx].queue.conn.conn_id.clone();
        let observer_id = self.observers[o_idx].observer_id.clone();
        let node_id = self.observers[o_idx].node_id.clone();
        let emit_disconnect = was_ready
            && !old_conn_id.is_empty()
            && matches!(
                self.observers[o_idx].kind,
                ObserverKind::Monitor { .. }
                    | ObserverKind::TrackingProbe { .. }
                    | ObserverKind::PubSub { .. }
            );
        self.observers[o_idx].queue.close_and_drain(
            disc_us,
            RECONNECT_BACKOFF_US,
            reason,
            &mut self.writers,
        );
        if emit_disconnect {
            self.writers.write_side_effect(
                disc_us,
                &observer_id,
                &node_id,
                &old_conn_id,
                SideEffectKind::ObserverDisconnect {
                    reason: reason.to_owned(),
                },
            );
        }
        let mut emit_unreach = None;
        match &mut self.observers[o_idx].kind {
            ObserverKind::Monitor { state } => *state = MonitorState::NeedSend,
            ObserverKind::PubSub { sub_sent, .. } => *sub_sent = false,
            ObserverKind::TrackingProbe {
                pending_arm_replies,
                ..
            } => pending_arm_replies.clear(),
            ObserverKind::ScanPttlReader {
                state,
                interval_us,
                next_run_us,
                ..
            } => {
                *state = ScanState::Idle;
                *next_run_us = disc_us.saturating_add(*interval_us);
            }
            ObserverKind::InfoSampler {
                in_flight,
                connect_failed,
                interval_us,
                next_sample_us,
                ..
            } => {
                if let Some(inf) = in_flight.take() {
                    emit_unreach = Some((inf.invoke_us, reason.to_owned()));
                    *next_sample_us = disc_us.saturating_add(*interval_us);
                } else {
                    *connect_failed = Some(reason.to_owned());
                }
            }
        }
        if let Some((invoke_us, err)) = emit_unreach {
            self.emit_unreachable_sample(&node_id, invoke_us, disc_us, err);
        }
    }

    fn emit_unreachable_sample(
        &mut self,
        node_id: &str,
        invoke_us: u64,
        tick_us: u64,
        err: String,
    ) {
        let empty = BTreeMap::new();
        self.writers.write_node_sample(
            node_id,
            invoke_us,
            tick_us,
            false,
            Some(err),
            empty.clone(),
        );
        self.with_director(tick_us, |dir, env| {
            dir.on_info_sample(node_id, false, &empty, env)
        });
    }

    fn handle_bootstrap_io(&mut self, n_idx: usize, rev: i16, tick_us: u64) {
        if matches!(self.bootstrap.phase, BootstrapPhase::Done) {
            return;
        }
        if self.bootstrap.conns[n_idx].state == ConnState::Connecting {
            if (rev & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP)) != 0 {
                let _ = self.bootstrap.conns[n_idx].finish_connect(tick_us);
            }
            return;
        }
        if (rev & libc::POLLOUT) != 0
            && self.bootstrap.conns[n_idx]
                .flush_writes(tick_us)
                .closed_err
                .is_some()
        {
            self.close_bootstrap_conn(n_idx, tick_us);
            return;
        }
        if (rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            let out = self.bootstrap.conns[n_idx].read_and_decode(tick_us);
            for frame in out.frames {
                if !self.bootstrap.awaiting[n_idx] {
                    continue;
                }
                self.bootstrap.awaiting[n_idx] = false;
                match &mut self.bootstrap.phase {
                    BootstrapPhase::FetchClusterIds { waiting, ready, .. } => {
                        *waiting = waiting.saturating_sub(1);
                        let id_opt = match &frame {
                            RespValue::Bulk { val } | RespValue::Status { val } => {
                                val.as_str().map(str::trim)
                            }
                            _ => None,
                        };
                        if let Some(cid) = id_opt {
                            if cid.len() == 40 && cid.bytes().all(|b| b.is_ascii_hexdigit()) {
                                self.nodes[n_idx].cluster_node_id = Some(cid.to_owned());
                                ready[n_idx] = true;
                            }
                        }
                    }
                    BootstrapPhase::WaitRepl { waiting, ready, .. } => {
                        *waiting = waiting.saturating_sub(1);
                        let mut f = BTreeMap::new();
                        parse_info_fields(&frame, &mut f);
                        let status = f
                            .get("master_link_status")
                            .or_else(|| f.get("primary_link_status"))
                            .map(String::as_str);
                        if status == Some("up") {
                            ready[n_idx] = true;
                        }
                    }
                    BootstrapPhase::WaitCluster { waiting, ready, .. } => {
                        *waiting = waiting.saturating_sub(1);
                        let mut f = BTreeMap::new();
                        parse_info_fields(&frame, &mut f);
                        if f.get("cluster_state").map(String::as_str) == Some("ok") {
                            ready[n_idx] = true;
                        }
                    }
                    BootstrapPhase::FetchSlotTable { waiting, done, .. } => {
                        *waiting = false;
                        if parse_cluster_slots_frame(&frame, &self.nodes, &mut self.slot_owner) > 0
                        {
                            *done = true;
                        }
                    }
                    BootstrapPhase::InitCmds {
                        waiting,
                        had_transient_err,
                        ..
                    } => {
                        *waiting = waiting.saturating_sub(1);
                        if self.wl.bootstrap.wait_cluster_ok
                            && is_transient_cluster_init_err(&frame)
                        {
                            *had_transient_err = true;
                        }
                    }
                    _ => {}
                }
            }
            if out.closed_err.is_some() || (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                self.close_bootstrap_conn(n_idx, tick_us);
            }
        }
    }

    fn close_bootstrap_conn(&mut self, n_idx: usize, tick_us: u64) {
        self.bootstrap.conns[n_idx].force_close(tick_us, RECONNECT_BACKOFF_US);
        if self.bootstrap.awaiting[n_idx] {
            self.bootstrap.awaiting[n_idx] = false;
            match &mut self.bootstrap.phase {
                BootstrapPhase::FetchClusterIds { waiting, .. }
                | BootstrapPhase::WaitRepl { waiting, .. }
                | BootstrapPhase::WaitCluster { waiting, .. } => {
                    *waiting = waiting.saturating_sub(1)
                }
                BootstrapPhase::FetchSlotTable { waiting, .. } => {
                    *waiting = false;
                }
                BootstrapPhase::InitCmds {
                    waiting,
                    had_transient_err,
                    ..
                } => {
                    *waiting = waiting.saturating_sub(1);
                    if self.wl.bootstrap.wait_cluster_ok {
                        *had_transient_err = true;
                    }
                }
                _ => {}
            }
        }
    }

    fn handle_preload_io(&mut self, n_idx: usize, rev: i16, tick_us: u64) {
        if self.preload.done {
            return;
        }
        if self.preload.conns[n_idx].conn.state == ConnState::Connecting {
            if (rev & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP)) != 0 {
                let _ = self.preload.conns[n_idx].conn.finish_connect(tick_us);
            }
            return;
        }
        if (rev & libc::POLLOUT) != 0 {
            if let Some(err) = self.preload.conns[n_idx].flush_and_stamp(tick_us) {
                self.close_preload_conn(n_idx, tick_us, &err);
                return;
            }
        }
        if (rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            let out = self.preload.conns[n_idx].conn.read_and_decode(tick_us);
            for frame in out.frames {
                let was_bg = matches!(
                    self.preload.conns[n_idx].pending.front(),
                    Some(PendingEntry::InternalCmd)
                );
                if let Some(comp) = self.preload.conns[n_idx].deliver_reply(frame) {
                    emit_completed_op(&comp.op, &comp.reply, tick_us, &self.wl, &mut self.writers);
                    if let Some(retry) =
                        maybe_build_redirect(&comp, &self.wl, &self.nodes, &mut self.slot_owner)
                    {
                        self.preload.conns[retry.target_node_idx].touched = true;
                        self.preload.pending_retry = Some(retry);
                    } else if let RespValue::Error { code, .. } = &comp.reply {
                        if self.wl.preload.stop_on_oom && code == "OOM" {
                            self.preload.next_key_idx = self.wl.preload.key_count;
                        }
                    } else {
                        let klen = comp.op.args.first().map_or(0, ByteStr::len) as u64;
                        let vlen = comp.op.args.get(1).map_or(0, ByteStr::len) as u64;
                        self.preload.bytes_written += klen + vlen;
                    }
                } else if was_bg {
                    self.preload.bgrewrite_done = true;
                }
            }
            if let Some(err) = out.closed_err {
                self.close_preload_conn(n_idx, tick_us, &err);
            } else if (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                self.close_preload_conn(n_idx, tick_us, "poll_err");
            }
        }
    }

    fn close_preload_conn(&mut self, n_idx: usize, disc_us: u64, reason: &str) {
        let had_bg = self.preload.conns[n_idx]
            .pending
            .iter()
            .any(|e| matches!(e, PendingEntry::InternalCmd));
        self.preload.conns[n_idx].close_and_drain(
            disc_us,
            RECONNECT_BACKOFF_US,
            reason,
            &mut self.writers,
        );
        if had_bg {
            self.preload.bgrewrite_done = true;
        }
    }

    fn handle_admin_io(&mut self, idx: usize, rev: i16, tick_us: u64) {
        if self.admin_tasks[idx].conn.state == ConnState::Connecting {
            if (rev & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP)) != 0
                && self.admin_tasks[idx].conn.finish_connect(tick_us).is_err()
            {
                self.admin_tasks[idx].phase = AdminPhase::DeferredFail;
            }
            return;
        }
        if (rev & libc::POLLOUT) != 0
            && self.admin_tasks[idx]
                .conn
                .flush_writes(tick_us)
                .closed_err
                .is_some()
        {
            self.finish_admin_task(idx, false, tick_us);
            return;
        }
        if (rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            let task_id = self.admin_tasks[idx].task_id;
            let out = self.admin_tasks[idx].conn.read_and_decode(tick_us);
            if out.became_ready {
                self.on_admin_conn_ready(idx, tick_us);
            }
            let Some(cur_idx) = self.admin_tasks.iter().position(|t| t.task_id == task_id) else {
                return;
            };
            for frame in out.frames {
                if self.process_admin_frame(cur_idx, frame, tick_us) {
                    return;
                }
            }
            if out.closed_err.is_some() || (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                self.finish_admin_task(cur_idx, false, tick_us);
            }
        }
    }

    fn on_admin_conn_ready(&mut self, idx: usize, tick_us: u64) {
        if !matches!(self.admin_tasks[idx].phase, AdminPhase::Connecting) {
            return;
        }
        if self.admin_tasks[idx].bound_run_id.is_some() {
            self.admin_tasks[idx]
                .conn
                .queue_command(&[ByteStr::from("INFO"), ByteStr::from("server")]);
            self.admin_tasks[idx].phase = AdminPhase::CheckingRunId;
            if self.admin_tasks[idx]
                .conn
                .flush_writes(tick_us)
                .closed_err
                .is_some()
            {
                self.finish_admin_task(idx, false, tick_us);
            }
        } else {
            let _ = self.start_admin_pipeline(idx, tick_us);
        }
    }

    /// Returns `true` if `self.admin_tasks[idx]` was completed and removed synchronously.
    fn start_admin_pipeline(&mut self, idx: usize, tick_us: u64) -> bool {
        let expected = self.admin_tasks[idx].pipeline.len();
        if expected == 0 {
            self.complete_admin(idx, false, true, tick_us);
            return true;
        }
        let cmds: Vec<Vec<ByteStr>> = self.admin_tasks[idx]
            .pipeline
            .iter()
            .map(|cmd| {
                cmd.iter()
                    .map(|tok| expand_cluster_placeholder_bytestr(&self.nodes, tok))
                    .collect()
            })
            .collect();
        let task = &mut self.admin_tasks[idx];
        let pipe_stream_start = task.conn.total_queued_bytes;
        for cmd in &cmds {
            task.conn.queue_command(cmd);
        }
        task.phase = AdminPhase::SendingPipeline {
            pipe_stream_start,
            expected,
            received: 0,
            all_ok: true,
        };
        if task.conn.flush_writes(tick_us).closed_err.is_some() {
            self.finish_admin_task(idx, false, tick_us);
            return true;
        }
        false
    }

    fn process_admin_frame(&mut self, idx: usize, frame: RespValue, tick_us: u64) -> bool {
        if matches!(frame, RespValue::Push { .. }) {
            return false;
        }
        match &mut self.admin_tasks[idx].phase {
            AdminPhase::CheckingRunId => {
                if matches!(frame, RespValue::Error { .. }) {
                    self.complete_admin(idx, false, false, tick_us);
                    return true;
                }
                let mut f = BTreeMap::new();
                parse_info_fields(&frame, &mut f);
                if f.get("run_id").map(String::as_str)
                    == self.admin_tasks[idx].bound_run_id.as_deref()
                {
                    self.start_admin_pipeline(idx, tick_us)
                } else {
                    self.complete_admin(idx, false, false, tick_us);
                    true
                }
            }
            AdminPhase::SendingPipeline {
                pipe_stream_start,
                expected,
                received,
                all_ok,
            } => {
                if matches!(frame, RespValue::Error { .. }) {
                    *all_ok = false;
                }
                *received += 1;
                if *received >= *expected {
                    let ok = *all_ok;
                    let start = *pipe_stream_start;
                    let sent = self.admin_tasks[idx].conn.bytes_sent_to_kernel() > start;
                    self.complete_admin(idx, sent, ok, tick_us);
                    return true;
                }
                false
            }
            _ => false,
        }
    }

    fn finish_admin_task(&mut self, idx: usize, ok: bool, tick_us: u64) {
        let sent_any = match self.admin_tasks[idx].phase {
            AdminPhase::SendingPipeline {
                pipe_stream_start, ..
            } => self.admin_tasks[idx].conn.bytes_sent_to_kernel() > pipe_stream_start,
            _ => false,
        };
        self.complete_admin(idx, sent_any, ok, tick_us);
    }

    fn complete_admin(&mut self, idx: usize, sent_any: bool, ok: bool, tick_us: u64) {
        let mut task = self.admin_tasks.remove(idx);
        let _ = task.conn.force_close(tick_us, 0);
        if let Some(req_id) = task.req_id {
            self.with_director(tick_us, |dir, env| {
                dir.on_admin_done(req_id, sent_any, ok, env)
            });
        }
    }

    fn handle_simdisk_sub_io(&mut self, rev: i16, tick_us: u64) {
        let mut events = Vec::new();
        if let Some(sub) = self.simdisk_sub.as_mut() {
            if sub.state == SubState::Connecting {
                if (rev & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP)) != 0 {
                    sub.finish_connect(tick_us);
                }
                return;
            }
            if (rev & libc::POLLOUT) != 0 && !sub.flush_writes() {
                sub.close(tick_us);
                return;
            }
            if (rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                sub.read_events(tick_us, &mut events);
            }
        }
        for ev in &events {
            self.with_director(tick_us, |dir, env| dir.on_disk_event(ev, env));
        }
    }

    fn check_timeouts_and_abrupt_closes(&mut self, tick_us: u64) {
        for w_idx in 0..self.workers.len() {
            for n_idx in 0..self.workers[w_idx].node_conns.len() {
                if tick_us >= self.drain_start_us {
                    let nc = &mut self.workers[w_idx].node_conns[n_idx];
                    nc.read_paused_until_us = None;
                    if nc.conn.next_fragment_write_at_us().is_some() {
                        nc.conn.clear_write_fragment();
                        if let Some(err) = nc.flush_and_stamp(tick_us) {
                            self.close_worker_conn(w_idx, n_idx, tick_us, &err);
                            continue;
                        }
                    }
                } else {
                    let nc = &mut self.workers[w_idx].node_conns[n_idx];
                    if nc.read_paused_until_us.is_some_and(|t| tick_us >= t) {
                        nc.read_paused_until_us = None;
                    }
                    if nc
                        .conn
                        .next_fragment_write_at_us()
                        .is_some_and(|t| tick_us >= t)
                    {
                        if let Some(err) = nc.flush_and_stamp(tick_us) {
                            self.close_worker_conn(w_idx, n_idx, tick_us, &err);
                            continue;
                        }
                    }
                }
                let nc = &self.workers[w_idx].node_conns[n_idx];
                let reason = if nc
                    .conn
                    .is_connect_timed_out(tick_us, self.connect_timeout_us)
                {
                    Some("connect_timeout")
                } else if nc.abrupt_close_at_us.is_some_and(|t| tick_us >= t) {
                    Some("abrupt_disconnect_fin")
                } else if nc.has_timed_out(tick_us) {
                    Some("op_timeout")
                } else {
                    None
                };
                if let Some(r) = reason {
                    self.close_worker_conn(w_idx, n_idx, tick_us, r);
                }
            }
        }
        for o_idx in 0..self.observers.len() {
            let obs = &self.observers[o_idx];
            let reason = if obs
                .queue
                .conn
                .is_connect_timed_out(tick_us, self.connect_timeout_us)
            {
                Some("connect_timeout")
            } else if match &obs.kind {
                ObserverKind::InfoSampler {
                    in_flight: Some(inf),
                    ..
                } => tick_us >= inf.deadline_us,
                ObserverKind::ScanPttlReader { .. } => obs.queue.has_timed_out(tick_us),
                _ => false,
            } {
                Some("op_timeout")
            } else {
                None
            };
            if let Some(r) = reason {
                self.on_observer_disconnected(o_idx, tick_us, r);
            }
        }
        if !matches!(self.bootstrap.phase, BootstrapPhase::Done) {
            for n_idx in 0..self.bootstrap.conns.len() {
                if self.bootstrap.conns[n_idx]
                    .is_connect_timed_out(tick_us, self.connect_timeout_us)
                {
                    self.close_bootstrap_conn(n_idx, tick_us);
                }
            }
        }
        if !self.preload.done {
            for n_idx in 0..self.preload.conns.len() {
                let nc = &self.preload.conns[n_idx];
                if nc
                    .conn
                    .is_connect_timed_out(tick_us, self.connect_timeout_us)
                {
                    self.close_preload_conn(n_idx, tick_us, "connect_timeout");
                } else if nc.has_timed_out(tick_us) {
                    self.close_preload_conn(n_idx, tick_us, "op_timeout");
                }
            }
        }
        let mut idx = 0;
        while idx < self.admin_tasks.len() {
            let t = &self.admin_tasks[idx];
            if matches!(t.phase, AdminPhase::DeferredFail)
                || tick_us >= t.deadline_us
                || t.conn
                    .is_connect_timed_out(tick_us, self.connect_timeout_us)
            {
                self.finish_admin_task(idx, false, tick_us);
            } else {
                idx += 1;
            }
        }
        if let Some(sub) = self.simdisk_sub.as_mut() {
            if matches!(sub.state, SubState::Connecting | SubState::AwaitingAck)
                && tick_us.saturating_sub(sub.connect_start_us) >= self.connect_timeout_us
            {
                sub.close(tick_us);
            }
        }
    }

    fn ensure_connections(&mut self, now_us: u64) {
        let bootstrap_done = matches!(self.bootstrap.phase, BootstrapPhase::Done);
        for w in &mut self.workers {
            for nc in &mut w.node_conns {
                if nc.touched
                    && (nc.conn.handshake.auth.is_none() || bootstrap_done)
                    && nc.conn.can_reconnect(now_us)
                {
                    let cid = next_prefixed_id(&mut self.next_conn_ids[0], "c");
                    let _ = nc.conn.start_connect(cid, now_us);
                }
            }
        }
        for obs in &mut self.observers {
            if obs.queue.conn.can_reconnect(now_us) {
                let cid = next_prefixed_id(&mut self.next_conn_ids[1], "obs");
                if let Err(err) = obs.queue.conn.start_connect(cid, now_us) {
                    if let ObserverKind::InfoSampler { connect_failed, .. } = &mut obs.kind {
                        *connect_failed = Some(err);
                    }
                }
            }
        }
        if !matches!(self.bootstrap.phase, BootstrapPhase::Done) {
            for c in &mut self.bootstrap.conns {
                if c.can_reconnect(now_us) {
                    let cid = next_prefixed_id(&mut self.next_conn_ids[2], "boot");
                    let _ = c.start_connect(cid, now_us);
                }
            }
        }
        if matches!(self.bootstrap.phase, BootstrapPhase::Done) && !self.preload.done {
            for nc in &mut self.preload.conns {
                if nc.touched && nc.conn.can_reconnect(now_us) {
                    let cid = next_prefixed_id(&mut self.next_conn_ids[3], "pre");
                    let _ = nc.conn.start_connect(cid, now_us);
                }
            }
        }
        if let Some(sub) = self.simdisk_sub.as_mut() {
            if sub.state == SubState::Disconnected && now_us >= sub.reconnect_after_us {
                sub.start_connect(now_us);
            }
        }
    }

    fn step_bootstrap(&mut self, now_us: u64) {
        if matches!(self.bootstrap.phase, BootstrapPhase::Done) {
            return;
        }
        if now_us >= self.bootstrap.deadline_us {
            self.finish_bootstrap(now_us);
            return;
        }
        let is_cluster = self.wl.bootstrap.wait_cluster_ok;
        loop {
            let make_wait_repl = |now_us: u64| -> BootstrapPhase {
                let ready = self
                    .nodes
                    .iter()
                    .map(|n| n.spec.role_hint != NodeRoleHint::Replica)
                    .collect();
                BootstrapPhase::WaitRepl {
                    next_poll_us: now_us,
                    waiting: 0,
                    ready,
                }
            };
            let make_init_cmds = || -> BootstrapPhase {
                BootstrapPhase::InitCmds {
                    cmd_idx: 0,
                    waiting: 0,
                    dispatched: false,
                    had_transient_err: false,
                    retry_at_us: 0,
                }
            };
            let make_wait_cluster = |now_us: u64| -> BootstrapPhase {
                BootstrapPhase::WaitCluster {
                    next_poll_us: now_us,
                    waiting: 0,
                    ready: vec![false; self.nodes.len()],
                }
            };
            match &mut self.bootstrap.phase {
                BootstrapPhase::Connecting => {
                    if !self.bootstrap.conns.iter().all(RespConn::is_ready) {
                        break;
                    }
                    let next = if is_cluster {
                        BootstrapPhase::FetchClusterIds {
                            next_poll_us: now_us,
                            waiting: 0,
                            ready: vec![false; self.nodes.len()],
                        }
                    } else if self.wl.bootstrap.wait_repl_connected {
                        make_wait_repl(now_us)
                    } else if !self.wl.bootstrap.init_commands.is_empty() {
                        make_init_cmds()
                    } else {
                        BootstrapPhase::Done
                    };
                    if matches!(next, BootstrapPhase::Done) {
                        self.finish_bootstrap(now_us);
                        break;
                    }
                    self.bootstrap.phase = next;
                }
                BootstrapPhase::FetchClusterIds {
                    next_poll_us,
                    waiting,
                    ready,
                } => {
                    if ready.iter().all(|&r| r) {
                        self.bootstrap.phase = if !self.wl.bootstrap.init_commands.is_empty() {
                            make_init_cmds()
                        } else {
                            make_wait_cluster(now_us)
                        };
                        continue;
                    }
                    if *waiting == 0 && now_us >= *next_poll_us {
                        *next_poll_us = now_us.saturating_add(BOOTSTRAP_POLL_US);
                        let cmd = [ByteStr::from("CLUSTER"), ByteStr::from("MYID")];
                        for (i, c) in self.bootstrap.conns.iter_mut().enumerate() {
                            if !ready[i] && c.is_ready() {
                                c.queue_command(&cmd);
                                let _ = c.flush_writes(now_us);
                                self.bootstrap.awaiting[i] = true;
                                *waiting += 1;
                            }
                        }
                    }
                    break;
                }
                BootstrapPhase::WaitRepl {
                    next_poll_us,
                    waiting,
                    ready,
                } => {
                    if ready.iter().all(|&r| r) {
                        let next = if is_cluster || self.wl.bootstrap.init_commands.is_empty() {
                            BootstrapPhase::Done
                        } else {
                            make_init_cmds()
                        };
                        if matches!(next, BootstrapPhase::Done) {
                            self.finish_bootstrap(now_us);
                            break;
                        }
                        self.bootstrap.phase = next;
                        continue;
                    }
                    if *waiting == 0 && now_us >= *next_poll_us {
                        *next_poll_us = now_us.saturating_add(BOOTSTRAP_POLL_US);
                        let cmd = [ByteStr::from("INFO"), ByteStr::from("replication")];
                        for (i, c) in self.bootstrap.conns.iter_mut().enumerate() {
                            if !ready[i] && c.is_ready() {
                                c.queue_command(&cmd);
                                let _ = c.flush_writes(now_us);
                                self.bootstrap.awaiting[i] = true;
                                *waiting += 1;
                            }
                        }
                    }
                    break;
                }
                BootstrapPhase::WaitCluster {
                    next_poll_us,
                    waiting,
                    ready,
                } => {
                    if ready.iter().all(|&r| r) {
                        self.bootstrap.phase = BootstrapPhase::FetchSlotTable {
                            next_poll_us: now_us,
                            waiting: false,
                            done: false,
                        };
                        continue;
                    }
                    if *waiting == 0 && now_us >= *next_poll_us {
                        *next_poll_us = now_us.saturating_add(BOOTSTRAP_POLL_US);
                        let cmd = [ByteStr::from("CLUSTER"), ByteStr::from("INFO")];
                        for (i, c) in self.bootstrap.conns.iter_mut().enumerate() {
                            if !ready[i] && c.is_ready() {
                                c.queue_command(&cmd);
                                let _ = c.flush_writes(now_us);
                                self.bootstrap.awaiting[i] = true;
                                *waiting += 1;
                            }
                        }
                    }
                    break;
                }
                BootstrapPhase::FetchSlotTable {
                    next_poll_us,
                    waiting,
                    done,
                } => {
                    if *done {
                        if self.wl.bootstrap.wait_repl_connected {
                            self.bootstrap.phase = make_wait_repl(now_us);
                            continue;
                        }
                        self.finish_bootstrap(now_us);
                        break;
                    }
                    if !*waiting && now_us >= *next_poll_us {
                        *next_poll_us = now_us.saturating_add(BOOTSTRAP_POLL_US);
                        if let Some((i, c)) = self
                            .bootstrap
                            .conns
                            .iter_mut()
                            .enumerate()
                            .find(|(_, c)| c.is_ready())
                        {
                            let cmd = [ByteStr::from("CLUSTER"), ByteStr::from("SLOTS")];
                            c.queue_command(&cmd);
                            let _ = c.flush_writes(now_us);
                            self.bootstrap.awaiting[i] = true;
                            *waiting = true;
                        }
                    }
                    break;
                }
                BootstrapPhase::InitCmds {
                    cmd_idx,
                    waiting,
                    dispatched,
                    had_transient_err,
                    retry_at_us,
                } => {
                    if *waiting > 0 {
                        break;
                    }
                    if *dispatched {
                        *dispatched = false;
                        if *had_transient_err {
                            *had_transient_err = false;
                            *retry_at_us = now_us.saturating_add(BOOTSTRAP_POLL_US);
                            break;
                        }
                        *cmd_idx += 1;
                    }
                    if *cmd_idx >= self.wl.bootstrap.init_commands.len() {
                        if is_cluster {
                            self.bootstrap.phase = make_wait_cluster(now_us);
                            continue;
                        }
                        self.finish_bootstrap(now_us);
                        break;
                    }
                    if now_us < *retry_at_us {
                        break;
                    }
                    let spec = &self.wl.bootstrap.init_commands[*cmd_idx];
                    let matching_indices: Vec<usize> = self
                        .nodes
                        .iter()
                        .enumerate()
                        .filter(|(_, n)| selector_matches(&spec.target, &n.spec))
                        .map(|(i, _)| i)
                        .collect();
                    if is_cluster
                        && matching_indices
                            .iter()
                            .any(|&i| !self.bootstrap.conns[i].is_ready())
                    {
                        *retry_at_us = now_us.saturating_add(BOOTSTRAP_POLL_US);
                        break;
                    }
                    let argv: Vec<ByteStr> = spec
                        .argv
                        .iter()
                        .map(|s| expand_cluster_placeholder_str(&self.nodes, s))
                        .collect();
                    for &i in &matching_indices {
                        let c = &mut self.bootstrap.conns[i];
                        if c.is_ready() {
                            c.queue_command(&argv);
                            let _ = c.flush_writes(now_us);
                            self.bootstrap.awaiting[i] = true;
                            *waiting += 1;
                        }
                    }
                    *dispatched = true;
                    if *waiting > 0 {
                        break;
                    }
                }
                BootstrapPhase::Done => break,
            }
        }
    }

    fn finish_bootstrap(&mut self, now_us: u64) {
        self.bootstrap.phase = BootstrapPhase::Done;
        for c in &mut self.bootstrap.conns {
            let _ = c.force_close(now_us, 0);
        }
        self.bootstrap.conns.clear();
        self.bootstrap.awaiting.clear();
    }

    fn step_preload(&mut self, now_us: u64) {
        if !matches!(self.bootstrap.phase, BootstrapPhase::Done) || self.preload.done {
            return;
        }
        if now_us >= self.drain_start_us {
            self.finish_preload(now_us);
            return;
        }
        if self.preload.conns.iter().any(ConnQueue::has_in_flight) {
            return;
        }
        if let Some(retry) = self.preload.pending_retry.take() {
            let n_idx = retry.target_node_idx;
            if !self.preload.conns[n_idx].conn.is_ready() {
                self.preload.pending_retry = Some(retry);
                return;
            }
            if let RetryPayload::Single(argv) = retry.payload {
                let meta = OpMeta {
                    op_id: retry.op_id,
                    attempt: retry.attempt,
                    worker_id: self.preload.worker_id,
                    pipe_id: None,
                    target_node: &self.nodes[n_idx].spec.node_id,
                    slot: retry.slot,
                    db: retry.db,
                    now_us,
                    timeout_us: self.op_timeout_us,
                };
                let nc = &mut self.preload.conns[n_idx];
                nc.ensure_db(retry.db);
                if retry.need_asking {
                    nc.queue_asking();
                }
                nc.queue_single(meta, &argv);
                if let Some(err) = nc.flush_and_stamp(now_us) {
                    self.close_preload_conn(n_idx, now_us, &err);
                }
            }
            return;
        }
        if self.preload.next_key_idx < self.wl.preload.key_count {
            let key = format_preload_key(
                &self.wl.preload,
                self.preload.next_key_idx,
                HashTagTable::global(),
            );
            let slot = Some(key_hash_slot(key.as_bytes()));
            let n_idx = if self.preload.by_slot
                || self.wl.redirect_policy.mode == RedirectMode::FollowMovedAsk
            {
                slot.and_then(|s| self.slot_owner[s as usize])
                    .unwrap_or(self.preload.target_node_idx)
            } else {
                self.preload.target_node_idx
            };
            self.preload.conns[n_idx].touched = true;
            if !self.preload.conns[n_idx].conn.is_ready() {
                return;
            }
            let val = format_preload_value(self.preload.next_key_idx, self.wl.preload.value_bytes);
            let argv = [ByteStr::from("SET"), key, val];
            let op_id = self.alloc_op_id();
            self.preload.next_key_idx += 1;
            let meta = OpMeta {
                op_id,
                attempt: 1,
                worker_id: self.preload.worker_id,
                pipe_id: None,
                target_node: &self.nodes[n_idx].spec.node_id,
                slot,
                db: self.wl.preload.db,
                now_us,
                timeout_us: self.op_timeout_us,
            };
            let nc = &mut self.preload.conns[n_idx];
            nc.ensure_db(meta.db);
            nc.queue_single(meta, &argv);
            if let Some(err) = nc.flush_and_stamp(now_us) {
                self.close_preload_conn(n_idx, now_us, &err);
            }
            return;
        }
        if !self.preload.bgrewrite_sent {
            self.preload.bgrewrite_sent = true;
            let want_bg = self
                .wl
                .preload
                .trigger_bgrewriteaof_min_bytes
                .is_some_and(|min_b| self.preload.bytes_written >= min_b);
            let n_idx = self.preload.target_node_idx;
            if want_bg && self.preload.conns[n_idx].conn.is_ready() {
                let nc = &mut self.preload.conns[n_idx];
                nc.conn.queue_command(&[ByteStr::from("BGREWRITEAOF")]);
                nc.pending.push_back(PendingEntry::InternalCmd);
                if let Some(err) = nc.flush_and_stamp(now_us) {
                    self.close_preload_conn(n_idx, now_us, &err);
                }
                return;
            }
            self.preload.bgrewrite_done = true;
        }
        if self.preload.bgrewrite_done {
            self.finish_preload(now_us);
        }
    }

    fn finish_preload(&mut self, now_us: u64) {
        self.preload.done = true;
        for nc in &mut self.preload.conns {
            nc.close_and_drain(now_us, 0, "preload_end", &mut self.writers);
        }
        self.preload.conns.clear();
    }

    fn step_observers(&mut self, now_us: u64) {
        for o_idx in 0..self.observers.len() {
            if matches!(
                self.observers[o_idx].kind,
                ObserverKind::ScanPttlReader { .. }
            ) {
                self.step_scan_observer(o_idx, now_us);
                continue;
            }
            let is_ready = self.observers[o_idx].queue.conn.is_ready();
            let mut disc_err = None;
            let mut unreach = None;
            {
                let obs = &mut self.observers[o_idx];
                let conn = &mut obs.queue.conn;
                match &mut obs.kind {
                    ObserverKind::Monitor { state }
                        if is_ready && *state == MonitorState::NeedSend =>
                    {
                        conn.queue_command(&[ByteStr::from("MONITOR")]);
                        *state = MonitorState::AwaitingOk;
                        disc_err = conn.flush_writes(now_us).closed_err;
                    }
                    ObserverKind::PubSub {
                        patterns,
                        channels,
                        sharded_channels,
                        sub_sent,
                    } if is_ready && !*sub_sent => {
                        *sub_sent = true;
                        for (cmd, list) in [
                            ("PSUBSCRIBE", patterns.as_slice()),
                            ("SUBSCRIBE", channels.as_slice()),
                            ("SSUBSCRIBE", sharded_channels.as_slice()),
                        ] {
                            if !list.is_empty() {
                                let mut argv = vec![ByteStr::from(cmd)];
                                argv.extend(list.iter().map(|s| ByteStr::from(s.as_str())));
                                conn.queue_command(&argv);
                            }
                        }
                        disc_err = conn.flush_writes(now_us).closed_err;
                    }
                    ObserverKind::TrackingProbe {
                        mode,
                        arm_interval_us,
                        probe_keyspaces,
                        optin,
                        next_arm_us,
                        pending_arm_replies,
                        ..
                    } if is_ready
                        && *mode == ClientTrackingMode::Standard
                        && *arm_interval_us > 0
                        && pending_arm_replies.is_empty()
                        && !probe_keyspaces.is_empty()
                        && now_us >= *next_arm_us
                        && now_us < self.drain_start_us =>
                    {
                        *next_arm_us = now_us.saturating_add(*arm_interval_us);
                        let keys = collect_probe_keys(&self.wl, probe_keyspaces);
                        if !keys.is_empty() {
                            let batches =
                                if self.wl.redirect_policy.mode == RedirectMode::FollowMovedAsk {
                                    let mut by_slot: BTreeMap<u16, Vec<ByteStr>> = BTreeMap::new();
                                    for k in keys {
                                        by_slot
                                            .entry(key_hash_slot(k.as_bytes()))
                                            .or_default()
                                            .push(k);
                                    }
                                    by_slot.into_values().collect::<Vec<_>>()
                                } else {
                                    vec![keys]
                                };
                            for batch in batches {
                                if *optin {
                                    conn.queue_command(&[
                                        ByteStr::from("CLIENT"),
                                        ByteStr::from("CACHING"),
                                        ByteStr::from("YES"),
                                    ]);
                                    pending_arm_replies.push_back(PendingArmReply::CachingYes);
                                }
                                let mut argv = Vec::with_capacity(1 + batch.len());
                                argv.push(ByteStr::from("MGET"));
                                argv.extend(batch.iter().cloned());
                                conn.queue_command(&argv);
                                pending_arm_replies
                                    .push_back(PendingArmReply::ReadKeys { db: 0, keys: batch });
                            }
                            disc_err = conn.flush_writes(now_us).closed_err;
                        }
                    }
                    ObserverKind::InfoSampler {
                        interval_us,
                        sections,
                        next_sample_us,
                        in_flight,
                        connect_failed,
                        ..
                    } if in_flight.is_none() && now_us >= *next_sample_us => {
                        if is_ready {
                            *connect_failed = None;
                            *next_sample_us = now_us.saturating_add(*interval_us);
                            let expected = if sections.is_empty() {
                                conn.queue_command(&[ByteStr::from("INFO")]);
                                1
                            } else {
                                for sec in sections.iter() {
                                    if sec.eq_ignore_ascii_case("cluster_info") {
                                        conn.queue_command(&[
                                            ByteStr::from("CLUSTER"),
                                            ByteStr::from("INFO"),
                                        ]);
                                    } else {
                                        conn.queue_command(&[
                                            ByteStr::from("INFO"),
                                            ByteStr::from(sec.as_str()),
                                        ]);
                                    }
                                }
                                sections.len()
                            };
                            *in_flight = Some(InfoInFlight {
                                invoke_us: now_us,
                                deadline_us: now_us.saturating_add(self.op_timeout_us),
                                expected,
                                received: 0,
                                fields: BTreeMap::new(),
                            });
                            disc_err = conn.flush_writes(now_us).closed_err;
                        } else if let Some(err) = connect_failed.take() {
                            *next_sample_us = now_us.saturating_add(*interval_us);
                            unreach = Some((obs.node_id.clone(), err));
                        }
                    }
                    _ => {}
                }
            }
            if let Some(err) = disc_err {
                self.on_observer_disconnected(o_idx, now_us, &err);
            } else if let Some((nid, err)) = unreach {
                self.emit_unreachable_sample(&nid, now_us, now_us, err);
            }
        }
    }

    fn step_scan_observer(&mut self, o_idx: usize, now_us: u64) {
        if !self.observers[o_idx].queue.conn.is_ready()
            || self.observers[o_idx].queue.has_in_flight()
        {
            return;
        }
        let (node_id, timeout_us, drain_us) = (
            self.observers[o_idx].node_id.clone(),
            self.op_timeout_us,
            self.drain_start_us,
        );
        // Compute the batch of commands to send and the next ScanState.
        let plan: Option<ScanPlan> = match &self.observers[o_idx].kind {
            ObserverKind::ScanPttlReader {
                worker_id,
                dbs,
                interval_us,
                count_hint,
                next_run_us,
                state,
            } => match state {
                ScanState::Idle
                    if now_us >= *next_run_us && now_us < drain_us && !dbs.is_empty() =>
                {
                    Some((
                        *worker_id,
                        dbs[0],
                        vec![(scan_argv("0", *count_hint), None)],
                        ScanState::Scanning { db_idx: 0 },
                    ))
                }
                ScanState::Inspecting {
                    db_idx,
                    next_cursor,
                    keys,
                    types,
                    expect,
                    recv,
                } => {
                    if *expect == 0 && !keys.is_empty() {
                        let mut cmds = Vec::with_capacity(keys.len() * 2);
                        for k in keys {
                            let s = Some(key_hash_slot(k.as_bytes()));
                            cmds.push((vec![ByteStr::from("TYPE"), k.clone()], s));
                            cmds.push((vec![ByteStr::from("PTTL"), k.clone()], s));
                        }
                        Some((
                            *worker_id,
                            dbs[*db_idx],
                            cmds,
                            ScanState::Inspecting {
                                db_idx: *db_idx,
                                next_cursor: next_cursor.clone(),
                                keys: keys.clone(),
                                types: types.clone(),
                                expect: keys.len() * 2,
                                recv: 0,
                            },
                        ))
                    } else if *expect > 0 && *recv >= *expect {
                        let cmds: Vec<(Vec<ByteStr>, Option<u16>)> = keys
                            .iter()
                            .zip(types.iter())
                            .filter_map(|(k, t)| {
                                let argv = build_type_read_cmd(k, t.as_deref()?)?;
                                let slot = compute_cmd_slot(&argv);
                                Some((argv, slot))
                            })
                            .collect();
                        if !cmds.is_empty() {
                            let expect = cmds.len();
                            Some((
                                *worker_id,
                                dbs[*db_idx],
                                cmds,
                                ScanState::ReadingValues {
                                    db_idx: *db_idx,
                                    next_cursor: next_cursor.clone(),
                                    expect,
                                    recv: 0,
                                },
                            ))
                        } else {
                            next_scan_step(
                                *worker_id,
                                dbs,
                                *db_idx,
                                next_cursor,
                                *count_hint,
                                now_us,
                                drain_us,
                                *interval_us,
                            )
                        }
                    } else if *expect == 0 {
                        next_scan_step(
                            *worker_id,
                            dbs,
                            *db_idx,
                            next_cursor,
                            *count_hint,
                            now_us,
                            drain_us,
                            *interval_us,
                        )
                    } else {
                        None
                    }
                }
                ScanState::ReadingValues {
                    db_idx,
                    next_cursor,
                    expect,
                    recv,
                } if *recv >= *expect => next_scan_step(
                    *worker_id,
                    dbs,
                    *db_idx,
                    next_cursor,
                    *count_hint,
                    now_us,
                    drain_us,
                    *interval_us,
                ),
                _ => None,
            },
            _ => return,
        };

        let Some((worker_id, db, cmds, next_state)) = plan else {
            return;
        };
        if cmds.is_empty() {
            if let ObserverKind::ScanPttlReader {
                state,
                next_run_us,
                interval_us,
                ..
            } = &mut self.observers[o_idx].kind
            {
                *state = next_state;
                *next_run_us = now_us.saturating_add(*interval_us);
            }
            return;
        }
        let first_op_id = self.next_op_id;
        let pipe_id = (cmds.len() >= 2).then_some(first_op_id);
        let op_ids: Vec<u64> = (0..cmds.len()).map(|_| self.alloc_op_id()).collect();
        let obs = &mut self.observers[o_idx];
        obs.queue.ensure_db(db);
        for ((argv, slot), op_id) in cmds.iter().zip(op_ids) {
            obs.queue.queue_single(
                OpMeta {
                    op_id,
                    attempt: 1,
                    worker_id,
                    pipe_id,
                    target_node: &node_id,
                    slot: *slot,
                    db,
                    now_us,
                    timeout_us,
                },
                argv,
            );
        }
        if let ObserverKind::ScanPttlReader { state, .. } = &mut obs.kind {
            *state = next_state;
        }
        if let Some(err) = obs.queue.flush_and_stamp(now_us) {
            self.on_observer_disconnected(o_idx, now_us, &err);
        }
    }

    fn step_workers(&mut self, now_us: u64) -> Result<(), String> {
        if !matches!(self.bootstrap.phase, BootstrapPhase::Done)
            || !self.preload.done
            || now_us < self.start_us
        {
            return Ok(());
        }
        for w_idx in 0..self.workers.len() {
            self.dispatch_worker_retries(w_idx, now_us);
            if now_us >= self.drain_start_us
                || self.workers[w_idx].has_in_flight()
                || !self.workers[w_idx].pending_retries.is_empty()
                || self.workers[w_idx].pending_dump_restore.is_some()
            {
                continue;
            }
            if matches!(self.workers[w_idx].kind, WorkerKind::Explicit { .. }) {
                self.step_explicit_worker(w_idx, now_us);
            } else {
                self.step_generative_worker(w_idx, now_us)?;
            }
        }
        Ok(())
    }

    fn dispatch_worker_retries(&mut self, w_idx: usize, now_us: u64) {
        let mut remaining = VecDeque::new();
        let retries = std::mem::take(&mut self.workers[w_idx].pending_retries);
        let worker_id = self.workers[w_idx].worker_id;
        let timeout_us = self.workers[w_idx].op_timeout_us;
        for retry in retries {
            let n_idx = retry.target_node_idx;
            self.workers[w_idx].node_conns[n_idx].touched = true;
            if !self.workers[w_idx].node_conns[n_idx].conn.is_ready() {
                remaining.push_back(retry);
                continue;
            }
            let meta = OpMeta {
                op_id: retry.op_id,
                attempt: retry.attempt,
                worker_id,
                pipe_id: None,
                target_node: &self.nodes[n_idx].spec.node_id,
                slot: retry.slot,
                db: retry.db,
                now_us,
                timeout_us,
            };
            let nc = &mut self.workers[w_idx].node_conns[n_idx];
            nc.ensure_db(retry.db);
            if retry.need_asking {
                nc.queue_asking();
            }
            match retry.payload {
                RetryPayload::Single(argv) => nc.queue_single(meta, &argv),
                RetryPayload::MultiExec {
                    watch_keys,
                    sub_commands,
                } => {
                    nc.queue_multi(meta, &watch_keys, &sub_commands);
                }
            }
            if let Some(err) = nc.flush_and_stamp(now_us) {
                self.close_worker_conn(w_idx, n_idx, now_us, &err);
            }
        }
        self.workers[w_idx].pending_retries = remaining;
    }

    fn step_explicit_worker(&mut self, w_idx: usize, now_us: u64) {
        loop {
            let (default_n, step) = match &self.workers[w_idx].kind {
                WorkerKind::Explicit {
                    target_node_idx,
                    steps,
                    step_idx,
                } => {
                    let Some(s) = steps.get(*step_idx) else {
                        return;
                    };
                    (*target_node_idx, s.clone())
                }
                WorkerKind::Generative { .. } => return,
            };
            let advance = |w: &mut WorkerState| {
                if let WorkerKind::Explicit { step_idx, .. } = &mut w.kind {
                    *step_idx += 1;
                }
            };
            let route = |slot: Option<u16>| {
                if self.wl.redirect_policy.mode == RedirectMode::FollowMovedAsk {
                    slot.and_then(|s| self.slot_owner[s as usize])
                        .unwrap_or(default_n)
                } else {
                    default_n
                }
            };
            match step {
                ExplicitOpStep::WaitUntilUs { t_us } => {
                    if now_us < t_us {
                        return;
                    }
                    advance(&mut self.workers[w_idx]);
                }
                ExplicitOpStep::SelectDb { db } => {
                    self.workers[w_idx].desired_db = db;
                    advance(&mut self.workers[w_idx]);
                }
                ExplicitOpStep::Single { argv, .. } => {
                    let b: Vec<ByteStr> = argv.iter().map(|s| ByteStr::from(s.as_str())).collect();
                    let slot = compute_cmd_slot(&b);
                    let n_idx = route(slot);
                    if !self.submit_single(w_idx, n_idx, slot, &b, now_us, None) {
                        return;
                    }
                    advance(&mut self.workers[w_idx]);
                    return;
                }
                ExplicitOpStep::Pipeline {
                    commands,
                    abrupt_close,
                    ..
                } => {
                    if commands.is_empty() {
                        advance(&mut self.workers[w_idx]);
                        continue;
                    }
                    let batch: Vec<(Vec<ByteStr>, Option<u16>)> = commands
                        .iter()
                        .map(|c| {
                            let b: Vec<ByteStr> =
                                c.iter().map(|s| ByteStr::from(s.as_str())).collect();
                            let s = compute_cmd_slot(&b);
                            (b, s)
                        })
                        .collect();
                    let delay = abrupt_close.map(|_| 0);
                    if !self.submit_pipeline(w_idx, default_n, &batch, now_us, delay) {
                        return;
                    }
                    advance(&mut self.workers[w_idx]);
                    return;
                }
                ExplicitOpStep::MultiExec {
                    watch_keys,
                    sub_commands,
                } => {
                    let bw: Vec<ByteStr> = watch_keys
                        .iter()
                        .map(|s| ByteStr::from(s.as_str()))
                        .collect();
                    let bs: Vec<(Vec<ByteStr>, Option<u16>)> = sub_commands
                        .iter()
                        .map(|c| {
                            let b: Vec<ByteStr> =
                                c.iter().map(|s| ByteStr::from(s.as_str())).collect();
                            let s = compute_cmd_slot(&b);
                            (b, s)
                        })
                        .collect();
                    let slot = uniform_multi_slot(&bw, &bs);
                    let n_idx = route(slot);
                    if !self.submit_multi(w_idx, n_idx, slot, &bw, &bs, now_us, None) {
                        return;
                    }
                    advance(&mut self.workers[w_idx]);
                    return;
                }
            }
        }
    }

    fn roll_fragment_plan(
        wf: Option<WireFramingSpec>,
        op_timeout_us: u64,
        now_us: u64,
        drain_start_us: u64,
        rng: &mut WorkerRng,
    ) -> Option<(usize, u64, u16)> {
        let wf = wf?;
        if wf.fragment_prob_pct == 0 || now_us >= drain_start_us {
            return None;
        }
        if rng.range_u64(0, 99) >= wf.fragment_prob_pct as u64 {
            return None;
        }
        let min_c = wf.min_chunk_bytes.max(1) as u64;
        let max_c = wf.max_chunk_bytes.max(min_c as u16) as u64;
        let chunk_bytes = rng.range_u64(min_c, max_c) as usize;
        let max_chunks: u16 = 24;
        let raw_delay = rng.range_u64(wf.inter_chunk_delay_us.min, wf.inter_chunk_delay_us.max);
        let max_safe_delay = (op_timeout_us / 4) / (max_chunks as u64);
        let delay_us = raw_delay.min(max_safe_delay);
        Some((chunk_bytes, delay_us, max_chunks))
    }

    fn roll_slow_reader_pause(
        sr: Option<SlowReaderSpec>,
        is_read_candidate: bool,
        now_us: u64,
        drain_start_us: u64,
        rng: &mut WorkerRng,
    ) -> Option<u64> {
        let sr = sr?;
        if !is_read_candidate || sr.pause_prob_pct == 0 || now_us >= drain_start_us {
            return None;
        }
        if rng.range_u64(0, 99) >= sr.pause_prob_pct as u64 {
            return None;
        }
        let dur = rng.range_u64(sr.pause_duration_us.min, sr.pause_duration_us.max);
        let until = now_us.saturating_add(dur).min(drain_start_us);
        (until > now_us).then_some(until)
    }

    fn build_stateful_scan_argv(
        &self,
        kind: StatefulScanKind,
        key: Option<&ByteStr>,
        cursor: &ByteStr,
    ) -> Vec<ByteStr> {
        let mut argv = Vec::with_capacity(5);
        argv.push(ByteStr::from(kind.cmd_name()));
        if let Some(k) = key {
            argv.push(k.clone());
        }
        argv.push(cursor.clone());
        argv.push(ByteStr::from("COUNT"));
        argv.push(ByteStr::from("16"));
        argv
    }

    fn draw_key_for_data_type(
        &self,
        data_type: KeyDataType,
        ctx: &EvalContext<'_>,
        rng: &mut WorkerRng,
    ) -> Result<Option<(ByteStr, Option<u16>)>, String> {
        let matching: Vec<&str> = self
            .wl
            .keyspaces
            .iter()
            .filter(|ks| ks.data_type == data_type)
            .map(|ks| ks.id.as_str())
            .collect();
        if matching.is_empty() {
            return Ok(None);
        }
        let ks_id = matching[(rng.next_u64() as usize) % matching.len()];
        let expr = [ArgExpr::Key {
            keyspace: ks_id.to_owned(),
            bind: None,
            same_slot_as: None,
            distinct_from: None,
        }];
        let (argv, slot) = eval_argv(&expr, ctx, rng, &mut BTreeMap::new())?;
        Ok(argv.into_iter().next().map(|k| (k, slot)))
    }

    #[allow(clippy::too_many_arguments)]
    fn try_step_stateful_workflow(
        &mut self,
        w_idx: usize,
        pool_idx: usize,
        desired_db: u32,
        allowed_dbs: &[u32],
        now_us: u64,
        abrupt_delay: Option<u64>,
        active_scan: &mut Option<ActiveScanState>,
        stream_claim: &mut Option<StreamClaimPhase>,
        rng: &mut WorkerRng,
    ) -> Result<Option<bool>, String> {
        let Some(sw) = self.wl.worker_pools[pool_idx].stateful_workflow else {
            return Ok(None);
        };
        let wire_framing = self.wl.worker_pools[pool_idx].wire_framing;
        let slow_reader = self.wl.worker_pools[pool_idx].slow_reader;
        let op_timeout_us = self.workers[w_idx].op_timeout_us;
        let worker_id = self.workers[w_idx].worker_id;
        let hash_tags = HashTagTable::global();

        // 1. Continue an in-progress stream claim/ack workflow first.
        match stream_claim.clone() {
            Some(StreamClaimPhase::ReadyToAck {
                key,
                slot,
                db,
                entry_id,
            }) => {
                let argv = vec![ByteStr::from("XACK"), key, ByteStr::from("g1"), entry_id];
                let Some(n_idx) = self.pick_target_node(w_idx, pool_idx, slot, rng) else {
                    return Ok(Some(false));
                };
                let frag = Self::roll_fragment_plan(
                    wire_framing,
                    op_timeout_us,
                    now_us,
                    self.drain_start_us,
                    rng,
                );
                let opts = SubmitWireOpts {
                    inline: false,
                    fragment: frag,
                    read_pause_until_us: None,
                };
                self.workers[w_idx].desired_db = db;
                if self
                    .submit_single_opts(w_idx, n_idx, slot, &argv, now_us, abrupt_delay, opts)
                    .is_some()
                {
                    *stream_claim = None;
                    return Ok(Some(true));
                }
                return Ok(Some(false));
            }
            Some(StreamClaimPhase::ReadyToAutoClaim {
                key,
                slot,
                db,
                dangling,
            }) => {
                let consumer = if dangling && (rng.next_u64() & 1) == 0 {
                    "c3"
                } else {
                    "c2"
                };
                let mut argv = vec![
                    ByteStr::from("XAUTOCLAIM"),
                    key.clone(),
                    ByteStr::from("g1"),
                    ByteStr::from(consumer),
                    ByteStr::from("0"),
                    ByteStr::from("0-0"),
                    ByteStr::from("COUNT"),
                    ByteStr::from("2"),
                ];
                if (rng.next_u64() & 1) == 0 {
                    argv.push(ByteStr::from("JUSTID"));
                }
                let Some(n_idx) = self.pick_target_node(w_idx, pool_idx, slot, rng) else {
                    return Ok(Some(false));
                };
                let frag = Self::roll_fragment_plan(
                    wire_framing,
                    op_timeout_us,
                    now_us,
                    self.drain_start_us,
                    rng,
                );
                let opts = SubmitWireOpts {
                    inline: false,
                    fragment: frag,
                    read_pause_until_us: None,
                };
                self.workers[w_idx].desired_db = db;
                if let Some(op_id) =
                    self.submit_single_opts(w_idx, n_idx, slot, &argv, now_us, abrupt_delay, opts)
                {
                    *stream_claim = Some(StreamClaimPhase::AutoClaimInFlight {
                        op_id,
                        key,
                        slot,
                        db,
                    });
                    return Ok(Some(true));
                }
                return Ok(Some(false));
            }
            Some(StreamClaimPhase::ReadyToClaim {
                key,
                slot,
                db,
                entry_id,
            }) => {
                let Some(n_idx) = self.pick_target_node(w_idx, pool_idx, slot, rng) else {
                    return Ok(Some(false));
                };
                let frag = Self::roll_fragment_plan(
                    wire_framing,
                    op_timeout_us,
                    now_us,
                    self.drain_start_us,
                    rng,
                );
                let opts = SubmitWireOpts {
                    inline: false,
                    fragment: frag,
                    read_pause_until_us: None,
                };
                self.workers[w_idx].desired_db = db;
                let mode = rng.range_u64(0, 99);
                if mode < 35 {
                    let argv = vec![
                        ByteStr::from("XCLAIM"),
                        key.clone(),
                        ByteStr::from("g1"),
                        ByteStr::from("c2"),
                        ByteStr::from("0"),
                        entry_id.clone(),
                    ];
                    if let Some(op_id) = self.submit_single_opts(
                        w_idx,
                        n_idx,
                        slot,
                        &argv,
                        now_us,
                        abrupt_delay,
                        opts,
                    ) {
                        *stream_claim = Some(StreamClaimPhase::ClaimInFlight {
                            op_id,
                            key,
                            slot,
                            db,
                            entry_id,
                        });
                        return Ok(Some(true));
                    }
                } else if mode < 70 {
                    // Delete the pending entry first so the follow-up `XAUTOCLAIM` cleans up a
                    // dangling PEL entry owned by another consumer (and exercises #4961).
                    let argv = vec![ByteStr::from("XDEL"), key.clone(), entry_id.clone()];
                    if let Some(op_id) = self.submit_single_opts(
                        w_idx,
                        n_idx,
                        slot,
                        &argv,
                        now_us,
                        abrupt_delay,
                        opts,
                    ) {
                        *stream_claim = Some(StreamClaimPhase::DeleteInFlight {
                            op_id,
                            key,
                            slot,
                            db,
                        });
                        return Ok(Some(true));
                    }
                } else {
                    let mut argv = vec![
                        ByteStr::from("XAUTOCLAIM"),
                        key.clone(),
                        ByteStr::from("g1"),
                        ByteStr::from("c2"),
                        ByteStr::from("0"),
                        ByteStr::from("0-0"),
                        ByteStr::from("COUNT"),
                        ByteStr::from("2"),
                    ];
                    if (rng.next_u64() & 1) == 0 {
                        argv.push(ByteStr::from("JUSTID"));
                    }
                    if let Some(op_id) = self.submit_single_opts(
                        w_idx,
                        n_idx,
                        slot,
                        &argv,
                        now_us,
                        abrupt_delay,
                        opts,
                    ) {
                        *stream_claim = Some(StreamClaimPhase::AutoClaimInFlight {
                            op_id,
                            key,
                            slot,
                            db,
                        });
                        return Ok(Some(true));
                    }
                }
                return Ok(Some(false));
            }
            _ => {}
        }

        // 2. Continue an active non-zero cursor scan on the current DB.
        if let Some(scan) = active_scan.as_mut() {
            if scan.db != desired_db {
                *active_scan = None;
            } else if scan.inflight_op_id.is_none() && scan.cursor.as_bytes() != b"0" {
                let argv =
                    self.build_stateful_scan_argv(scan.kind, scan.key.as_ref(), &scan.cursor);
                let slot = scan.slot;
                let db = scan.db;
                let Some(n_idx) = self.pick_target_node(w_idx, pool_idx, slot, rng) else {
                    return Ok(Some(false));
                };
                let frag = Self::roll_fragment_plan(
                    wire_framing,
                    op_timeout_us,
                    now_us,
                    self.drain_start_us,
                    rng,
                );
                let pause_until = Self::roll_slow_reader_pause(
                    slow_reader,
                    true,
                    now_us,
                    self.drain_start_us,
                    rng,
                );
                let opts = SubmitWireOpts {
                    inline: false,
                    fragment: frag,
                    read_pause_until_us: pause_until,
                };
                self.workers[w_idx].desired_db = db;
                if let Some(op_id) =
                    self.submit_single_opts(w_idx, n_idx, slot, &argv, now_us, abrupt_delay, opts)
                {
                    scan.inflight_op_id = Some(op_id);
                    return Ok(Some(true));
                }
                return Ok(Some(false));
            }
        }

        // 3. Start a new stateful cursor scan or XPENDING -> XCLAIM -> XACK workflow.
        let total_prob = sw.scan_prob_pct.saturating_add(sw.stream_claim_prob_pct);
        if total_prob == 0 {
            return Ok(None);
        }
        let roll = rng.range_u64(0, 99);
        let ctx = EvalContext {
            workload: &self.wl,
            worker_id,
            op_id: self.next_op_id,
            sub_idx: 0,
            cur_db: desired_db,
            allowed_dbs,
            hot_keys: &self.hot_keys,
            hash_tags,
            recent_stream_ids: Some(&self.recent_stream_ids),
        };

        if sw.scan_prob_pct > 0 && roll < sw.scan_prob_pct as u64 {
            let mut kinds = vec![StatefulScanKind::Scan];
            if self
                .wl
                .keyspaces
                .iter()
                .any(|ks| ks.data_type == KeyDataType::Hash)
            {
                kinds.push(StatefulScanKind::Hscan);
            }
            if self
                .wl
                .keyspaces
                .iter()
                .any(|ks| ks.data_type == KeyDataType::Set)
            {
                kinds.push(StatefulScanKind::Sscan);
            }
            if self
                .wl
                .keyspaces
                .iter()
                .any(|ks| ks.data_type == KeyDataType::ZSet)
            {
                kinds.push(StatefulScanKind::Zscan);
            }
            let kind = kinds[(rng.next_u64() as usize) % kinds.len()];
            let (key, slot) = match kind {
                StatefulScanKind::Scan => (None, None),
                StatefulScanKind::Hscan => {
                    match self.draw_key_for_data_type(KeyDataType::Hash, &ctx, rng)? {
                        Some((k, s)) => (Some(k), s),
                        None => (None, None),
                    }
                }
                StatefulScanKind::Sscan => {
                    match self.draw_key_for_data_type(KeyDataType::Set, &ctx, rng)? {
                        Some((k, s)) => (Some(k), s),
                        None => (None, None),
                    }
                }
                StatefulScanKind::Zscan => {
                    match self.draw_key_for_data_type(KeyDataType::ZSet, &ctx, rng)? {
                        Some((k, s)) => (Some(k), s),
                        None => (None, None),
                    }
                }
            };
            let eff_kind = if kind != StatefulScanKind::Scan && key.is_none() {
                StatefulScanKind::Scan
            } else {
                kind
            };
            let cursor = ByteStr::from("0");
            let argv = self.build_stateful_scan_argv(eff_kind, key.as_ref(), &cursor);
            let Some(n_idx) = self.pick_target_node(w_idx, pool_idx, slot, rng) else {
                return Ok(Some(false));
            };
            let frag = Self::roll_fragment_plan(
                wire_framing,
                op_timeout_us,
                now_us,
                self.drain_start_us,
                rng,
            );
            let pause_until =
                Self::roll_slow_reader_pause(slow_reader, true, now_us, self.drain_start_us, rng);
            let opts = SubmitWireOpts {
                inline: false,
                fragment: frag,
                read_pause_until_us: pause_until,
            };
            self.workers[w_idx].desired_db = desired_db;
            if let Some(op_id) =
                self.submit_single_opts(w_idx, n_idx, slot, &argv, now_us, abrupt_delay, opts)
            {
                *active_scan = Some(ActiveScanState {
                    kind: eff_kind,
                    key,
                    slot,
                    db: desired_db,
                    cursor,
                    inflight_op_id: Some(op_id),
                });
                return Ok(Some(true));
            }
            return Ok(Some(false));
        } else if sw.stream_claim_prob_pct > 0 && roll < total_prob as u64 {
            if let Some((key, slot)) =
                self.draw_key_for_data_type(KeyDataType::Stream, &ctx, rng)?
            {
                let claim_db = if allowed_dbs.contains(&0) {
                    0
                } else {
                    desired_db
                };
                let argv = vec![
                    ByteStr::from("XPENDING"),
                    key.clone(),
                    ByteStr::from("g1"),
                    ByteStr::from("-"),
                    ByteStr::from("+"),
                    ByteStr::from("4"),
                ];
                let Some(n_idx) = self.pick_target_node(w_idx, pool_idx, slot, rng) else {
                    return Ok(Some(false));
                };
                let frag = Self::roll_fragment_plan(
                    wire_framing,
                    op_timeout_us,
                    now_us,
                    self.drain_start_us,
                    rng,
                );
                let opts = SubmitWireOpts {
                    inline: false,
                    fragment: frag,
                    read_pause_until_us: None,
                };
                self.workers[w_idx].desired_db = claim_db;
                if let Some(op_id) =
                    self.submit_single_opts(w_idx, n_idx, slot, &argv, now_us, abrupt_delay, opts)
                {
                    *stream_claim = Some(StreamClaimPhase::PendingLookup {
                        op_id,
                        key,
                        slot,
                        db: claim_db,
                    });
                    return Ok(Some(true));
                }
                return Ok(Some(false));
            }
        }
        Ok(None)
    }

    fn step_generative_worker(&mut self, w_idx: usize, now_us: u64) -> Result<(), String> {
        let (
            pool_idx,
            next_op_us,
            burst,
            forced_pipe,
            forced_abrupt,
            mut active_scan,
            mut stream_claim,
            mut rng,
        ) = match &self.workers[w_idx].kind {
            WorkerKind::Generative {
                pool_idx,
                rng,
                next_op_us,
                load_burst_until_us,
                forced_pipeline,
                forced_abrupt_disconnects,
                active_scan,
                stream_claim,
            } => (
                *pool_idx,
                *next_op_us,
                now_us < *load_burst_until_us,
                *forced_pipeline,
                *forced_abrupt_disconnects,
                active_scan.clone(),
                stream_claim.clone(),
                rng.clone(),
            ),
            WorkerKind::Explicit { .. } => return Ok(()),
        };
        if !burst && now_us < next_op_us {
            return Ok(());
        }
        let pool = &self.wl.worker_pools[pool_idx];
        if pool.weights.is_empty() {
            return Ok(());
        }
        let active_phase = if pool.traffic_phases.is_empty() {
            None
        } else {
            let elapsed_ms = now_us.saturating_sub(self.start_us) / 1_000;
            pool.traffic_phases
                .iter()
                .find(|ph| elapsed_ms >= ph.start_offset_ms && elapsed_ms < ph.end_offset_ms)
                .copied()
        };
        let eff_pacing = active_phase.map_or(pool.pacing_us, |ph| ph.pacing_us);
        let eff_pipeline = active_phase.map_or(pool.pipeline, |ph| ph.pipeline);
        let wire_framing = pool.wire_framing;
        let slow_reader = pool.slow_reader;
        let has_stateful_wf = pool.stateful_workflow.is_some();

        let allowed_dbs: Vec<u32> = if pool.dbs.is_empty() {
            vec![0]
        } else {
            pool.dbs.clone()
        };
        let mut desired_db = self.workers[w_idx].desired_db;
        if allowed_dbs.len() > 1
            && pool.db_switch_prob_pct > 0
            && rng.range_u64(0, 99) < pool.db_switch_prob_pct as u64
        {
            desired_db = allowed_dbs[(rng.next_u64() as usize) % allowed_dbs.len()];
        }

        let pipe_weights: Vec<(usize, u32)> = pool
            .weights
            .iter()
            .filter_map(|tw| {
                let &t_idx = self.template_by_id.get(&tw.template_id)?;
                let tpl = &self.wl.command_templates[t_idx];
                (tw.weight > 0 && tpl.pipeline_eligible && tpl.mode == TemplateMode::Single)
                    .then_some((t_idx, tw.weight))
            })
            .collect();

        let (depth, used_forced_pipe) = if let Some((d, rem)) = forced_pipe {
            if rem > 0 && !pipe_weights.is_empty() {
                (d.max(2) as usize, true)
            } else {
                (1, false)
            }
        } else if !pipe_weights.is_empty()
            && eff_pipeline.prob_pct > 0
            && eff_pipeline.max_depth >= 2
            && rng.range_u64(0, 99) < eff_pipeline.prob_pct as u64
        {
            let min_d = eff_pipeline.min_depth.max(2) as u64;
            let max_d = eff_pipeline.max_depth.max(min_d as u8) as u64;
            (rng.range_u64(min_d, max_d) as usize, false)
        } else {
            (1, false)
        };

        let do_abrupt = forced_abrupt > 0
            || (pool.abrupt_disconnect.prob_pct > 0
                && rng.range_u64(0, 99) < pool.abrupt_disconnect.prob_pct as u64);
        let abrupt_delay = do_abrupt.then(|| {
            rng.range_u64(
                pool.abrupt_disconnect.delay_after_send_us.min,
                pool.abrupt_disconnect.delay_after_send_us.max,
            )
        });

        let worker_id = self.workers[w_idx].worker_id;
        let op_timeout_us = self.workers[w_idx].op_timeout_us;
        let hash_tags = HashTagTable::global();

        let mut stateful_submitted = false;
        if depth == 1 && has_stateful_wf {
            match self.try_step_stateful_workflow(
                w_idx,
                pool_idx,
                desired_db,
                &allowed_dbs,
                now_us,
                abrupt_delay,
                &mut active_scan,
                &mut stream_claim,
                &mut rng,
            )? {
                Some(true) => stateful_submitted = true,
                Some(false) => return Ok(()),
                None => {}
            }
        }

        if stateful_submitted {
            // Handled above; commit rng/state and pacing below.
        } else if depth >= 2 {
            let Some(n_idx) = self.pick_target_node(w_idx, pool_idx, None, &mut rng) else {
                return Ok(());
            };
            self.workers[w_idx].node_conns[n_idx].touched = true;
            if !self.workers[w_idx].node_conns[n_idx].conn.is_ready() {
                return Ok(());
            }
            let base_op = self.next_op_id;
            let mut batch = Vec::with_capacity(depth);
            for i in 0..depth {
                let Some(t_idx) = pick_weighted(&pipe_weights, &mut rng) else {
                    return Ok(());
                };
                let ctx = EvalContext {
                    workload: &self.wl,
                    worker_id,
                    op_id: base_op + i as u64,
                    sub_idx: 0,
                    cur_db: desired_db,
                    allowed_dbs: &allowed_dbs,
                    hot_keys: &self.hot_keys,
                    hash_tags,
                    recent_stream_ids: Some(&self.recent_stream_ids),
                };
                batch.push(eval_argv(
                    &self.wl.command_templates[t_idx].argv,
                    &ctx,
                    &mut rng,
                    &mut BTreeMap::new(),
                )?);
            }
            let frag = Self::roll_fragment_plan(
                wire_framing,
                op_timeout_us,
                now_us,
                self.drain_start_us,
                &mut rng,
            );
            let has_read = batch.iter().any(|(argv, _)| {
                argv.first()
                    .is_some_and(|c| is_slow_reader_candidate_cmd(c.as_bytes()))
            });
            let pause_until = Self::roll_slow_reader_pause(
                slow_reader,
                has_read,
                now_us,
                self.drain_start_us,
                &mut rng,
            );
            let opts = SubmitWireOpts {
                inline: false,
                fragment: frag,
                read_pause_until_us: pause_until,
            };
            self.workers[w_idx].desired_db = desired_db;
            self.submit_pipeline_opts(w_idx, n_idx, &batch, now_us, abrupt_delay, opts);
        } else {
            let pool = &self.wl.worker_pools[pool_idx];
            let mut dynamic_submitted = false;
            let dyn_multi = pool.dynamic_multi;
            let dyn_eval = pool.dynamic_eval;
            let dm_prob = dyn_multi.map_or(0, |d| d.prob_pct);
            let de_prob = dyn_eval.map_or(0, |d| d.prob_pct);
            if dm_prob > 0 || de_prob > 0 {
                let roll = rng.range_u64(0, 99);
                let is_cluster_target =
                    matches!(pool.target, WorkerTargetPolicy::ClusterSlotMap { .. });
                let ctx = EvalContext {
                    workload: &self.wl,
                    worker_id,
                    op_id: self.next_op_id,
                    sub_idx: 0,
                    cur_db: desired_db,
                    allowed_dbs: &allowed_dbs,
                    hot_keys: &self.hot_keys,
                    hash_tags,
                    recent_stream_ids: Some(&self.recent_stream_ids),
                };
                if dm_prob > 0 && roll < dm_prob as u64 {
                    if let Some(dm) = dyn_multi {
                        let dm_weights: Vec<(usize, u32)> = pool
                            .weights
                            .iter()
                            .filter_map(|tw| {
                                let &t_idx = self.template_by_id.get(&tw.template_id)?;
                                let tpl = &self.wl.command_templates[t_idx];
                                (tw.weight > 0
                                    && is_dynamic_multi_eligible(tpl, dm.allow_blocking_cmds))
                                .then_some((t_idx, tw.weight))
                            })
                            .collect();
                        if let Some(ev) =
                            eval_dynamic_multi(&dm, &dm_weights, is_cluster_target, &ctx, &mut rng)?
                        {
                            let slot = uniform_multi_slot(&ev.watch_keys, &ev.sub_commands);
                            let Some(n_idx) =
                                self.pick_target_node(w_idx, pool_idx, slot, &mut rng)
                            else {
                                return Ok(());
                            };
                            let frag = Self::roll_fragment_plan(
                                wire_framing,
                                op_timeout_us,
                                now_us,
                                self.drain_start_us,
                                &mut rng,
                            );
                            let opts = SubmitWireOpts {
                                inline: false,
                                fragment: frag,
                                read_pause_until_us: None,
                            };
                            self.workers[w_idx].desired_db = desired_db;
                            if !self.submit_multi_opts(
                                w_idx,
                                n_idx,
                                slot,
                                &ev.watch_keys,
                                &ev.sub_commands,
                                now_us,
                                abrupt_delay,
                                opts,
                            ) {
                                return Ok(());
                            }
                            dynamic_submitted = true;
                        }
                    }
                } else if de_prob > 0 && roll < dm_prob.saturating_add(de_prob) as u64 {
                    if let Some(de) = dyn_eval {
                        let rw_weights: Vec<(usize, u32)> = pool
                            .weights
                            .iter()
                            .filter_map(|tw| {
                                let &t_idx = self.template_by_id.get(&tw.template_id)?;
                                let tpl = &self.wl.command_templates[t_idx];
                                (tw.weight > 0
                                    && is_dynamic_eval_eligible(tpl, false, de.allow_blocking_cmds))
                                .then_some((t_idx, tw.weight))
                            })
                            .collect();
                        let ro_weights: Vec<(usize, u32)> = pool
                            .weights
                            .iter()
                            .filter_map(|tw| {
                                let &t_idx = self.template_by_id.get(&tw.template_id)?;
                                let tpl = &self.wl.command_templates[t_idx];
                                (tw.weight > 0
                                    && is_dynamic_eval_eligible(tpl, true, de.allow_blocking_cmds))
                                .then_some((t_idx, tw.weight))
                            })
                            .collect();
                        if let Some(ev) = eval_dynamic_eval(
                            &de,
                            &rw_weights,
                            &ro_weights,
                            is_cluster_target,
                            &ctx,
                            &mut rng,
                        )? {
                            let Some(n_idx) =
                                self.pick_target_node(w_idx, pool_idx, ev.slot, &mut rng)
                            else {
                                return Ok(());
                            };
                            let frag = Self::roll_fragment_plan(
                                wire_framing,
                                op_timeout_us,
                                now_us,
                                self.drain_start_us,
                                &mut rng,
                            );
                            let is_read = ev
                                .argv
                                .first()
                                .is_some_and(|c| is_slow_reader_candidate_cmd(c.as_bytes()));
                            let pause_until = Self::roll_slow_reader_pause(
                                slow_reader,
                                is_read,
                                now_us,
                                self.drain_start_us,
                                &mut rng,
                            );
                            let opts = SubmitWireOpts {
                                inline: false,
                                fragment: frag,
                                read_pause_until_us: pause_until,
                            };
                            self.workers[w_idx].desired_db = desired_db;
                            if self
                                .submit_single_opts(
                                    w_idx,
                                    n_idx,
                                    ev.slot,
                                    &ev.argv,
                                    now_us,
                                    abrupt_delay,
                                    opts,
                                )
                                .is_none()
                            {
                                return Ok(());
                            }
                            dynamic_submitted = true;
                        }
                    }
                }
            }
            if !dynamic_submitted {
                let pool = &self.wl.worker_pools[pool_idx];
                let weights: Vec<(usize, u32)> = pool
                    .weights
                    .iter()
                    .filter_map(|tw| Some((*self.template_by_id.get(&tw.template_id)?, tw.weight)))
                    .filter(|&(_, w)| w > 0)
                    .collect();
                let Some(t_idx) = pick_weighted(&weights, &mut rng) else {
                    return Ok(());
                };
                let tpl = &self.wl.command_templates[t_idx];
                let ctx = EvalContext {
                    workload: &self.wl,
                    worker_id,
                    op_id: self.next_op_id,
                    sub_idx: 0,
                    cur_db: desired_db,
                    allowed_dbs: &allowed_dbs,
                    hot_keys: &self.hot_keys,
                    hash_tags,
                    recent_stream_ids: Some(&self.recent_stream_ids),
                };
                let submitted = match tpl.mode {
                    TemplateMode::Single => {
                        let (argv, slot) =
                            eval_argv(&tpl.argv, &ctx, &mut rng, &mut BTreeMap::new())?;
                        let Some(n_idx) = self.pick_target_node(w_idx, pool_idx, slot, &mut rng)
                        else {
                            return Ok(());
                        };
                        let inline = wire_framing.is_some_and(|wf| {
                            wf.inline_prob_pct > 0
                                && can_encode_inline(&argv)
                                && rng.range_u64(0, 99) < wf.inline_prob_pct as u64
                        });
                        let frag = Self::roll_fragment_plan(
                            wire_framing,
                            op_timeout_us,
                            now_us,
                            self.drain_start_us,
                            &mut rng,
                        );
                        let is_read = argv
                            .first()
                            .is_some_and(|c| is_slow_reader_candidate_cmd(c.as_bytes()));
                        let pause_until = Self::roll_slow_reader_pause(
                            slow_reader,
                            is_read,
                            now_us,
                            self.drain_start_us,
                            &mut rng,
                        );
                        let opts = SubmitWireOpts {
                            inline,
                            fragment: frag,
                            read_pause_until_us: pause_until,
                        };
                        self.workers[w_idx].desired_db = desired_db;
                        self.submit_single_opts(
                            w_idx,
                            n_idx,
                            slot,
                            &argv,
                            now_us,
                            abrupt_delay,
                            opts,
                        )
                        .is_some()
                    }
                    TemplateMode::MultiExec => {
                        let ev = eval_multi_exec(tpl, &ctx, &mut rng)?;
                        let slot = uniform_multi_slot(&ev.watch_keys, &ev.sub_commands);
                        let Some(n_idx) = self.pick_target_node(w_idx, pool_idx, slot, &mut rng)
                        else {
                            return Ok(());
                        };
                        let frag = Self::roll_fragment_plan(
                            wire_framing,
                            op_timeout_us,
                            now_us,
                            self.drain_start_us,
                            &mut rng,
                        );
                        let opts = SubmitWireOpts {
                            inline: false,
                            fragment: frag,
                            read_pause_until_us: None,
                        };
                        self.workers[w_idx].desired_db = desired_db;
                        self.submit_multi_opts(
                            w_idx,
                            n_idx,
                            slot,
                            &ev.watch_keys,
                            &ev.sub_commands,
                            now_us,
                            abrupt_delay,
                            opts,
                        )
                    }
                    TemplateMode::DumpRestore => {
                        let ev = eval_dump_restore(tpl, &ctx, &mut rng)?;
                        let Some(n_idx) =
                            self.pick_target_node(w_idx, pool_idx, ev.dump_slot, &mut rng)
                        else {
                            return Ok(());
                        };
                        self.workers[w_idx].desired_db = desired_db;
                        if let Some(dump_op_id) = self.submit_single_with_op_id(
                            w_idx,
                            n_idx,
                            ev.dump_slot,
                            &ev.dump_argv,
                            now_us,
                            None,
                        ) {
                            self.workers[w_idx].pending_dump_restore = Some(PendingDumpRestore {
                                dump_op_id,
                                target_node_idx: n_idx,
                                db: desired_db,
                                restore_argv: ev.restore_argv,
                                restore_slot: ev.restore_slot,
                                abrupt_delay,
                            });
                            true
                        } else {
                            false
                        }
                    }
                };
                if !submitted {
                    return Ok(());
                }
            }
        }

        let delay = if burst {
            0
        } else {
            rng.range_u64(eff_pacing.min, eff_pacing.max)
        };
        if let WorkerKind::Generative {
            rng: w_rng,
            next_op_us,
            forced_pipeline,
            forced_abrupt_disconnects,
            active_scan: w_scan,
            stream_claim: w_claim,
            ..
        } = &mut self.workers[w_idx].kind
        {
            *w_rng = rng;
            *next_op_us = now_us.saturating_add(delay);
            *w_scan = active_scan;
            *w_claim = stream_claim;
            if used_forced_pipe {
                if let Some((_, rem)) = forced_pipeline.as_mut() {
                    *rem = rem.saturating_sub(1);
                    if *rem == 0 {
                        *forced_pipeline = None;
                    }
                }
            }
            if forced_abrupt > 0 {
                *forced_abrupt_disconnects = forced_abrupt_disconnects.saturating_sub(1);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_single_opts(
        &mut self,
        w_idx: usize,
        n_idx: usize,
        slot: Option<u16>,
        argv: &[ByteStr],
        now_us: u64,
        abrupt_delay: Option<u64>,
        opts: SubmitWireOpts,
    ) -> Option<u64> {
        self.workers[w_idx].node_conns[n_idx].touched = true;
        if !self.workers[w_idx].node_conns[n_idx].conn.is_ready() {
            return None;
        }
        let op_id = self.alloc_op_id();
        let meta = OpMeta {
            op_id,
            attempt: 1,
            worker_id: self.workers[w_idx].worker_id,
            pipe_id: None,
            target_node: &self.nodes[n_idx].spec.node_id,
            slot,
            db: self.workers[w_idx].desired_db,
            now_us,
            timeout_us: self.workers[w_idx].op_timeout_us,
        };
        let stop_time_us = self.stop_time_us;
        let nc = &mut self.workers[w_idx].node_conns[n_idx];
        nc.ensure_db(meta.db);
        nc.queue_single_framed(meta, argv, opts.inline);
        if let Some((chunk_bytes, delay_us, max_chunks)) = opts.fragment {
            nc.conn
                .arm_write_fragment(chunk_bytes, delay_us, max_chunks, now_us);
        }
        if let Some(pause_until) = opts.read_pause_until_us {
            nc.read_paused_until_us = Some(pause_until);
            nc.bump_deadlines_for_pause(pause_until, stop_time_us);
        }
        self.flush_and_arm_abrupt(w_idx, n_idx, now_us, abrupt_delay);
        Some(op_id)
    }

    fn submit_single_with_op_id(
        &mut self,
        w_idx: usize,
        n_idx: usize,
        slot: Option<u16>,
        argv: &[ByteStr],
        now_us: u64,
        abrupt_delay: Option<u64>,
    ) -> Option<u64> {
        self.submit_single_opts(
            w_idx,
            n_idx,
            slot,
            argv,
            now_us,
            abrupt_delay,
            SubmitWireOpts::default(),
        )
    }

    fn submit_single(
        &mut self,
        w_idx: usize,
        n_idx: usize,
        slot: Option<u16>,
        argv: &[ByteStr],
        now_us: u64,
        abrupt_delay: Option<u64>,
    ) -> bool {
        self.submit_single_with_op_id(w_idx, n_idx, slot, argv, now_us, abrupt_delay)
            .is_some()
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_multi_opts(
        &mut self,
        w_idx: usize,
        n_idx: usize,
        slot: Option<u16>,
        watch_keys: &[ByteStr],
        subs: &[(Vec<ByteStr>, Option<u16>)],
        now_us: u64,
        abrupt_delay: Option<u64>,
        opts: SubmitWireOpts,
    ) -> bool {
        self.workers[w_idx].node_conns[n_idx].touched = true;
        if !self.workers[w_idx].node_conns[n_idx].conn.is_ready() {
            return false;
        }
        let op_id = self.alloc_op_id();
        let meta = OpMeta {
            op_id,
            attempt: 1,
            worker_id: self.workers[w_idx].worker_id,
            pipe_id: None,
            target_node: &self.nodes[n_idx].spec.node_id,
            slot,
            db: self.workers[w_idx].desired_db,
            now_us,
            timeout_us: self.workers[w_idx].op_timeout_us,
        };
        let nc = &mut self.workers[w_idx].node_conns[n_idx];
        nc.ensure_db(meta.db);
        nc.queue_multi(meta, watch_keys, subs);
        if let Some((chunk_bytes, delay_us, max_chunks)) = opts.fragment {
            nc.conn
                .arm_write_fragment(chunk_bytes, delay_us, max_chunks, now_us);
        }
        self.flush_and_arm_abrupt(w_idx, n_idx, now_us, abrupt_delay);
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_multi(
        &mut self,
        w_idx: usize,
        n_idx: usize,
        slot: Option<u16>,
        watch_keys: &[ByteStr],
        subs: &[(Vec<ByteStr>, Option<u16>)],
        now_us: u64,
        abrupt_delay: Option<u64>,
    ) -> bool {
        self.submit_multi_opts(
            w_idx,
            n_idx,
            slot,
            watch_keys,
            subs,
            now_us,
            abrupt_delay,
            SubmitWireOpts::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_pipeline_opts(
        &mut self,
        w_idx: usize,
        n_idx: usize,
        batch: &[(Vec<ByteStr>, Option<u16>)],
        now_us: u64,
        abrupt_delay: Option<u64>,
        opts: SubmitWireOpts,
    ) -> bool {
        self.workers[w_idx].node_conns[n_idx].touched = true;
        if !self.workers[w_idx].node_conns[n_idx].conn.is_ready() {
            return false;
        }
        let first_op_id = self.next_op_id;
        let pipe_id = (batch.len() >= 2).then_some(first_op_id);
        let op_ids: Vec<u64> = (0..batch.len()).map(|_| self.alloc_op_id()).collect();
        let wid = self.workers[w_idx].worker_id;
        let db = self.workers[w_idx].desired_db;
        let timeout_us = self.workers[w_idx].op_timeout_us;
        let stop_time_us = self.stop_time_us;
        let target_node = self.nodes[n_idx].spec.node_id.clone();
        let nc = &mut self.workers[w_idx].node_conns[n_idx];
        nc.ensure_db(db);
        for ((argv, slot), op_id) in batch.iter().zip(op_ids) {
            nc.queue_single(
                OpMeta {
                    op_id,
                    attempt: 1,
                    worker_id: wid,
                    pipe_id,
                    target_node: &target_node,
                    slot: *slot,
                    db,
                    now_us,
                    timeout_us,
                },
                argv,
            );
        }
        if let Some((chunk_bytes, delay_us, max_chunks)) = opts.fragment {
            nc.conn
                .arm_write_fragment(chunk_bytes, delay_us, max_chunks, now_us);
        }
        if let Some(pause_until) = opts.read_pause_until_us {
            nc.read_paused_until_us = Some(pause_until);
            nc.bump_deadlines_for_pause(pause_until, stop_time_us);
        }
        self.flush_and_arm_abrupt(w_idx, n_idx, now_us, abrupt_delay);
        true
    }

    fn submit_pipeline(
        &mut self,
        w_idx: usize,
        n_idx: usize,
        batch: &[(Vec<ByteStr>, Option<u16>)],
        now_us: u64,
        abrupt_delay: Option<u64>,
    ) -> bool {
        self.submit_pipeline_opts(
            w_idx,
            n_idx,
            batch,
            now_us,
            abrupt_delay,
            SubmitWireOpts::default(),
        )
    }

    fn flush_and_arm_abrupt(
        &mut self,
        w_idx: usize,
        n_idx: usize,
        now_us: u64,
        abrupt_delay: Option<u64>,
    ) {
        if let Some(err) = self.workers[w_idx].node_conns[n_idx].flush_and_stamp(now_us) {
            self.close_worker_conn(w_idx, n_idx, now_us, &err);
        } else if let Some(delay) = abrupt_delay {
            if delay == 0 {
                self.close_worker_conn(w_idx, n_idx, now_us, "abrupt_disconnect_fin");
            } else {
                self.workers[w_idx].node_conns[n_idx].abrupt_close_at_us =
                    Some(now_us.saturating_add(delay));
            }
        }
    }

    fn pick_target_node(
        &self,
        w_idx: usize,
        pool_idx: usize,
        slot: Option<u16>,
        rng: &mut WorkerRng,
    ) -> Option<usize> {
        match &self.wl.worker_pools[pool_idx].target {
            WorkerTargetPolicy::FixedNode { node_id } => {
                self.nodes.iter().position(|n| n.spec.node_id == *node_id)
            }
            WorkerTargetPolicy::Role { role } => {
                let matching: Vec<usize> = self
                    .nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| n.observed_role == *role)
                    .map(|(i, _)| i)
                    .collect();
                let ready: Vec<usize> = matching
                    .iter()
                    .copied()
                    .filter(|&i| self.workers[w_idx].node_conns[i].conn.is_ready())
                    .collect();
                let set = if !ready.is_empty() { &ready } else { &matching };
                (!set.is_empty()).then(|| set[(rng.next_u64() as usize) % set.len()])
            }
            WorkerTargetPolicy::ClusterSlotMap { seed_nodes } => {
                if let Some(owner) = slot.and_then(|s| self.slot_owner[s as usize]) {
                    if self.workers[w_idx].node_conns[owner].conn.is_ready() {
                        return Some(owner);
                    }
                }
                let cands: Vec<usize> = self
                    .nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| seed_nodes.is_empty() || seed_nodes.contains(&n.spec.node_id))
                    .map(|(i, _)| i)
                    .collect();
                let ready: Vec<usize> = cands
                    .iter()
                    .copied()
                    .filter(|&i| self.workers[w_idx].node_conns[i].conn.is_ready())
                    .collect();
                let set = if !ready.is_empty() { &ready } else { &cands };
                (!set.is_empty()).then(|| set[(rng.next_u64() as usize) % set.len()])
            }
        }
    }

    fn step_admins(&mut self, now_us: u64) {
        let ready_ids: Vec<u64> = self
            .admin_tasks
            .iter()
            .filter(|t| matches!(t.phase, AdminPhase::Connecting) && t.conn.is_ready())
            .map(|t| t.task_id)
            .collect();
        for tid in ready_ids {
            if let Some(idx) = self.admin_tasks.iter().position(|t| t.task_id == tid) {
                self.on_admin_conn_ready(idx, now_us);
            }
        }
    }

    fn drain_director_side_outputs(&mut self, now_us: u64) {
        for req in std::mem::take(&mut self.pending_new_admins) {
            let task_id = self.next_admin_task_id;
            self.next_admin_task_id += 1;
            let addr = self
                .nodes
                .iter()
                .find(|n| n.spec.node_id == req.node_id)
                .map(|n| n.addr)
                .or_else(|| self.extra_admin_addrs.get(&req.node_id).copied());
            let (conn, phase, deadline_us) = match addr {
                Some(a) => {
                    let mut c = RespConn::new(a, HandshakeConfig::default());
                    let cid = next_prefixed_id(&mut self.next_conn_ids[4], "adm");
                    let p = if c.start_connect(cid, now_us).is_ok() {
                        AdminPhase::Connecting
                    } else {
                        AdminPhase::DeferredFail
                    };
                    (
                        c,
                        p,
                        now_us.saturating_add(self.op_timeout_us.max(self.connect_timeout_us)),
                    )
                }
                None => (
                    RespConn::new(
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                        HandshakeConfig::default(),
                    ),
                    AdminPhase::DeferredFail,
                    now_us,
                ),
            };
            self.admin_tasks.push(AdminTask {
                task_id,
                req_id: req.req_id,
                bound_run_id: req.bound_run_id,
                pipeline: req.pipeline,
                conn,
                phase,
                deadline_us,
            });
        }
        for dir in std::mem::take(&mut self.pending_directives) {
            let target_pool = dir.pool_id();
            for w in &mut self.workers {
                let WorkerKind::Generative {
                    pool_idx,
                    next_op_us,
                    load_burst_until_us,
                    forced_pipeline,
                    forced_abrupt_disconnects,
                    ..
                } = &mut w.kind
                else {
                    continue;
                };
                if target_pool.is_some_and(|p| self.wl.worker_pools[*pool_idx].pool_id != p) {
                    continue;
                }
                match &dir {
                    ClientDirectiveSpec::LoadBurst { duration_ms, .. } => {
                        *load_burst_until_us = (*load_burst_until_us)
                            .max(now_us.saturating_add(duration_ms.saturating_mul(1_000)));
                        *next_op_us = (*next_op_us).min(now_us);
                    }
                    ClientDirectiveSpec::ForcePipeline { depth, count, .. } => {
                        let prev = forced_pipeline.map_or(0, |(_, c)| c);
                        *forced_pipeline = Some(((*depth).max(2), prev.saturating_add(*count)));
                    }
                    ClientDirectiveSpec::AbruptDisconnect { count, .. } => {
                        *forced_abrupt_disconnects =
                            forced_abrupt_disconnects.saturating_add(*count);
                    }
                }
            }
        }
    }

    fn clean_shutdown(&mut self) {
        let end_us = self.clock.now_us();
        self.tls_faults.close_all();
        for w_idx in 0..self.workers.len() {
            for n_idx in 0..self.workers[w_idx].node_conns.len() {
                self.close_worker_conn(w_idx, n_idx, end_us, "sim_end");
            }
        }
        // Final non-blocking drain pass on ready TrackingProbe / PubSub observers so any
        // buffered invalidation or PubSub frames delivered before shutdown are recorded before
        // closing sockets.
        for o_idx in 0..self.observers.len() {
            if self.observers[o_idx].queue.conn.is_ready()
                && matches!(
                    self.observers[o_idx].kind,
                    ObserverKind::TrackingProbe { .. } | ObserverKind::PubSub { .. }
                )
            {
                self.handle_observer_io(o_idx, libc::POLLIN, end_us);
            }
        }
        // Flush ScanPttlReader ops honestly; close all other observers silently (suppressing
        // spurious sim_end InfoSampler samples and director callbacks during teardown).
        for obs in &mut self.observers {
            if matches!(obs.kind, ObserverKind::ScanPttlReader { .. }) {
                obs.queue
                    .close_and_drain(end_us, 0, "sim_end", &mut self.writers);
            } else {
                let _ = obs.queue.conn.force_close(end_us, 0);
            }
        }
        self.finish_bootstrap(end_us);
        if !self.preload.done {
            self.finish_preload(end_us);
        }
        for adm in &mut self.admin_tasks {
            let _ = adm.conn.force_close(end_us, 0);
        }
        self.admin_tasks.clear();
        if let Some(sub) = self.simdisk_sub.as_mut() {
            sub.close(end_us);
        }
        if let Some(addr) = self.simdisk_ctrl_addr {
            if let Ok(mut payload) = serde_json::to_string(&SimDiskCtrlCmd::Finalize) {
                payload.push('\n');
                if HostEnv::rpc_once(addr, &mut self.simdisk_rpc_stream, &payload).is_err() {
                    self.simdisk_rpc_stream = None;
                    let _ = HostEnv::rpc_once(addr, &mut self.simdisk_rpc_stream, &payload);
                }
            }
        }
        self.simdisk_rpc_stream = None;
        self.writers.flush_all();
    }
}

fn advance_scan_state(state: &mut ScanState, reply: RespValue) {
    match state {
        ScanState::Scanning { db_idx } => {
            let cur_db = *db_idx;
            if let RespValue::Array { elements } = reply {
                if elements.len() >= 2 {
                    let next_cursor =
                        resp_bytes(&elements[0]).unwrap_or_else(|| ByteStr::from("0"));
                    let keys: Vec<ByteStr> = match &elements[1] {
                        RespValue::Array { elements: ks } => {
                            ks.iter().filter_map(resp_bytes).collect()
                        }
                        _ => Vec::new(),
                    };
                    let n = keys.len();
                    *state = ScanState::Inspecting {
                        db_idx: cur_db,
                        next_cursor,
                        keys,
                        types: vec![None; n],
                        expect: 0,
                        recv: 0,
                    };
                    return;
                }
            }
            *state = ScanState::Idle;
        }
        ScanState::Inspecting { types, recv, .. } => {
            if recv.is_multiple_of(2) {
                if let Some(slot) = types.get_mut(*recv / 2) {
                    *slot =
                        resp_bytes(&reply).and_then(|b| b.as_str().map(str::to_ascii_lowercase));
                }
            }
            *recv += 1;
        }
        ScanState::ReadingValues { recv, .. } => *recv += 1,
        ScanState::Idle => {}
    }
}

fn scan_argv(cursor: &str, count_hint: u32) -> Vec<ByteStr> {
    vec![
        ByteStr::from("SCAN"),
        ByteStr::from(cursor),
        ByteStr::from("COUNT"),
        ByteStr::from(count_hint.to_string()),
    ]
}

#[allow(clippy::too_many_arguments)]
fn next_scan_step(
    worker_id: u32,
    dbs: &[u32],
    db_idx: usize,
    next_cursor: &ByteStr,
    count_hint: u32,
    now_us: u64,
    drain_us: u64,
    _interval_us: u64,
) -> Option<ScanPlan> {
    if next_cursor.as_bytes() != b"0" && now_us < drain_us {
        let mut argv = scan_argv("0", count_hint);
        argv[1] = next_cursor.clone();
        Some((
            worker_id,
            dbs[db_idx],
            vec![(argv, None)],
            ScanState::Scanning { db_idx },
        ))
    } else if db_idx + 1 < dbs.len() && now_us < drain_us {
        Some((
            worker_id,
            dbs[db_idx + 1],
            vec![(scan_argv("0", count_hint), None)],
            ScanState::Scanning { db_idx: db_idx + 1 },
        ))
    } else {
        Some((worker_id, 0, Vec::new(), ScanState::Idle))
    }
}

fn pick_weighted(weights: &[(usize, u32)], rng: &mut WorkerRng) -> Option<usize> {
    let total: u64 = weights.iter().map(|&(_, w)| w as u64).sum();
    if total == 0 {
        return None;
    }
    let mut r = rng.next_u64() % total;
    for &(idx, w) in weights {
        if r < w as u64 {
            return Some(idx);
        }
        r -= w as u64;
    }
    weights.last().map(|&(idx, _)| idx)
}

fn format_preload_value(idx: u32, value_bytes: u32) -> ByteStr {
    let target = value_bytes as usize;
    let mut out = format!("pre:{idx}:").into_bytes();
    if out.len() >= target {
        out.truncate(target);
    } else {
        let mut i = (idx as usize) % PRELOAD_PAD.len();
        while out.len() < target {
            out.push(PRELOAD_PAD[i % PRELOAD_PAD.len()]);
            i += 1;
        }
    }
    ByteStr::from(out)
}

fn collect_probe_keys(wl: &WorkloadSpec, ks_ids: &[String]) -> Vec<ByteStr> {
    let tags = HashTagTable::global();
    let mut keys = Vec::new();
    for ks_id in ks_ids {
        let Some(ks) = wl.keyspaces.iter().find(|k| k.id == *ks_id) else {
            continue;
        };
        for idx in 0..ks.count.min(32) {
            let key = match &ks.slot_spec {
                KeySlotSpec::Untagged => ByteStr::from(format!("{}{idx}", ks.prefix)),
                KeySlotSpec::HashTaggedSlots { slots } => {
                    let slot = if slots.is_empty() {
                        0
                    } else {
                        slots[(idx as usize) % slots.len()]
                    };
                    ByteStr::from(format!(
                        "{{{}}}:{}{idx}",
                        tags.tag_for_slot(slot),
                        ks.prefix
                    ))
                }
            };
            keys.push(key);
        }
    }
    keys
}

fn build_type_read_cmd(key: &ByteStr, key_type: &str) -> Option<Vec<ByteStr>> {
    match key_type {
        "string" => Some(vec![ByteStr::from("GET"), key.clone()]),
        "list" => Some(vec![
            ByteStr::from("LRANGE"),
            key.clone(),
            ByteStr::from("0"),
            ByteStr::from("-1"),
        ]),
        "hash" => Some(vec![ByteStr::from("HGETALL"), key.clone()]),
        "set" => Some(vec![ByteStr::from("SMEMBERS"), key.clone()]),
        "zset" => Some(vec![
            ByteStr::from("ZRANGE"),
            key.clone(),
            ByteStr::from("0"),
            ByteStr::from("-1"),
            ByteStr::from("WITHSCORES"),
        ]),
        "stream" => Some(vec![
            ByteStr::from("XRANGE"),
            key.clone(),
            ByteStr::from("-"),
            ByteStr::from("+"),
        ]),
        _ => None,
    }
}

/// Expands `@cluster_id:<node_id>` tokens using the 40-hex `CLUSTER MYID` captured
/// during bootstrap; leaves all other tokens unchanged.
fn expand_cluster_placeholder_str(nodes: &[NodeRuntime], raw: &str) -> ByteStr {
    if let Some(target_id) = raw.strip_prefix("@cluster_id:") {
        if let Some(node) = nodes.iter().find(|n| n.spec.node_id == target_id) {
            if let Some(ref cid) = node.cluster_node_id {
                return ByteStr::from(cid.as_str());
            }
        }
    }
    ByteStr::from(raw)
}

fn expand_cluster_placeholder_bytestr(nodes: &[NodeRuntime], raw: &ByteStr) -> ByteStr {
    if let Some(s) = raw.as_str() {
        if s.starts_with("@cluster_id:") {
            return expand_cluster_placeholder_str(nodes, s);
        }
    }
    raw.clone()
}

fn is_transient_cluster_init_err(frame: &RespValue) -> bool {
    match frame {
        RespValue::Error { code, val } => {
            let msg = val.as_str().unwrap_or("");
            matches!(code.as_str(), "CLUSTERDOWN" | "TRYAGAIN" | "LOADING")
                || msg.contains("Unknown node")
                || msg.contains("I don't know about node")
        }
        _ => false,
    }
}

/// Populates `slot_owner[start..=end]` from a `CLUSTER SLOTS` RESP array reply and returns
/// the number of slots assigned.
fn parse_cluster_slots_frame(
    frame: &RespValue,
    nodes: &[NodeRuntime],
    slot_owner: &mut [Option<usize>; 16384],
) -> usize {
    let RespValue::Array { elements: entries } = frame else {
        return 0;
    };
    let mut assigned = 0usize;
    for entry in entries {
        let RespValue::Array { elements: parts } = entry else {
            continue;
        };
        if parts.len() < 3 {
            continue;
        }
        let (RespValue::Int { val: start }, RespValue::Int { val: end }) = (&parts[0], &parts[1])
        else {
            continue;
        };
        if *start < 0 || *end < *start || *end >= 16384 {
            continue;
        }
        let RespValue::Array { elements: primary } = &parts[2] else {
            continue;
        };
        if primary.len() < 2 {
            continue;
        }
        let ip = match &primary[0] {
            RespValue::Bulk { val } | RespValue::Status { val } => val.as_str(),
            _ => None,
        };
        let RespValue::Int { val: port } = &primary[1] else {
            continue;
        };
        let Some(ip_str) = ip else {
            continue;
        };
        let Ok(port_u16) = u16::try_from(*port) else {
            continue;
        };
        if let Some(n_idx) = nodes
            .iter()
            .position(|n| n.spec.ip == ip_str && n.spec.port == port_u16)
        {
            for owner in &mut slot_owner[(*start as usize)..=(*end as usize)] {
                *owner = Some(n_idx);
                assigned += 1;
            }
        }
    }
    assigned
}

/// Runs the deterministic single-threaded simulation client until `timing.stop_time_ms`.
pub fn run_sim_client(cfg: &SimClientConfig) -> Result<(), String> {
    ignore_sigpipe();
    Engine::new(cfg)?.run()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_node(id: &str, ip: &str, port: u16, cluster_id: Option<&str>) -> NodeRuntime {
        NodeRuntime {
            spec: ClientNodeEndpoint {
                node_id: id.to_owned(),
                ip: ip.to_owned(),
                port,
                tls_port: None,
                role_hint: NodeRoleHint::ClusterMember,
            },
            addr: format!("{ip}:{port}").parse().expect("valid addr"),
            tls_addr: None,
            observed_role: NodeRoleHint::ClusterMember,
            cluster_node_id: cluster_id.map(str::to_owned),
        }
    }

    #[test]
    fn expands_cluster_id_placeholders_and_preserves_literals() {
        let nodes = vec![
            test_node(
                "n1",
                "11.0.0.1",
                6379,
                Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
            test_node("n2", "11.0.0.2", 6379, None),
        ];
        assert_eq!(
            expand_cluster_placeholder_str(&nodes, "@cluster_id:n1"),
            ByteStr::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            expand_cluster_placeholder_str(&nodes, "@cluster_id:n2"),
            ByteStr::from("@cluster_id:n2")
        );
        assert_eq!(
            expand_cluster_placeholder_bytestr(&nodes, &ByteStr::from("@cluster_id:n1")),
            ByteStr::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            expand_cluster_placeholder_str(&nodes, "SLOTSRANGE"),
            ByteStr::from("SLOTSRANGE")
        );
    }

    #[test]
    fn parses_cluster_slots_reply_into_slot_owner_table() {
        let nodes = vec![
            test_node("n1", "11.0.0.1", 6379, None),
            test_node("n2", "11.0.0.2", 6379, None),
        ];
        let frame = RespValue::Array {
            elements: vec![
                RespValue::Array {
                    elements: vec![
                        RespValue::Int { val: 0 },
                        RespValue::Int { val: 8191 },
                        RespValue::Array {
                            elements: vec![
                                RespValue::Bulk {
                                    val: ByteStr::from("11.0.0.1"),
                                },
                                RespValue::Int { val: 6379 },
                            ],
                        },
                    ],
                },
                RespValue::Array {
                    elements: vec![
                        RespValue::Int { val: 8192 },
                        RespValue::Int { val: 16383 },
                        RespValue::Array {
                            elements: vec![
                                RespValue::Bulk {
                                    val: ByteStr::from("11.0.0.2"),
                                },
                                RespValue::Int { val: 6379 },
                            ],
                        },
                    ],
                },
            ],
        };
        let mut table = [None; 16384];
        let assigned = parse_cluster_slots_frame(&frame, &nodes, &mut table);
        assert_eq!(assigned, 16384);
        assert_eq!(table[0], Some(0));
        assert_eq!(table[8191], Some(0));
        assert_eq!(table[8192], Some(1));
        assert_eq!(table[16383], Some(1));
    }

    #[test]
    fn mid_script_noreplicas_classifies_as_unknown_while_preexec_stays_failed() {
        let rules = PreExecErrorRules::default_v1();
        // Mid-script error (carries Lua stack location) -> Unknown("script_runtime_err").
        let (out_mid, err_mid) = classify_error_reply(
            b"EVAL",
            "NOREPLICAS",
            &ByteStr::from(
                "NOREPLICAS Not enough good replicas to write. script: on @user_script:4.",
            ),
            &rules,
        );
        assert_eq!(out_mid, ClientOutcome::Unknown);
        assert_eq!(err_mid.as_deref(), Some("script_runtime_err"));

        // Pre-exec EVAL rejection (no Lua stack location) -> Failed("preexec:NOREPLICAS").
        let (out_pre, err_pre) = classify_error_reply(
            b"EVAL",
            "NOREPLICAS",
            &ByteStr::from("NOREPLICAS Not enough good replicas to write."),
            &rules,
        );
        assert_eq!(out_pre, ClientOutcome::Failed);
        assert_eq!(err_pre.as_deref(), Some("preexec:NOREPLICAS"));

        // MULTI rejection -> Failed("preexec:NOREPLICAS").
        let (out_multi, err_multi) = classify_error_reply(
            b"MULTI",
            "NOREPLICAS",
            &ByteStr::from("NOREPLICAS Not enough good replicas to write."),
            &rules,
        );
        assert_eq!(out_multi, ClientOutcome::Failed);
        assert_eq!(err_multi.as_deref(), Some("preexec:NOREPLICAS"));
    }

    #[test]
    fn update_conf_replicaof_updates_and_strips_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("n1.conf");
        fs::write(
            &conf,
            "port 6379\ndir /tmp/work/data/n1\nreplicaof 11.0.0.1 6380\nappendonly yes\n",
        )
        .unwrap();

        // Demote to new primary -> replaces old replicaof while preserving dir and other directives.
        update_conf_replicaof(&conf, Some(("11.0.0.3", 6380))).unwrap();
        let updated = fs::read_to_string(&conf).unwrap();
        assert!(updated.contains("dir /tmp/work/data/n1\n"));
        assert!(updated.contains("appendonly yes\n"));
        assert!(!updated.contains("replicaof 11.0.0.1 6380"));
        assert!(updated.contains("replicaof 11.0.0.3 6380\n"));

        // Promote to primary -> removes replicaof completely.
        update_conf_replicaof(&conf, None).unwrap();
        let promoted = fs::read_to_string(&conf).unwrap();
        assert!(promoted.contains("dir /tmp/work/data/n1\n"));
        assert!(!promoted.contains("replicaof "));
    }
}
