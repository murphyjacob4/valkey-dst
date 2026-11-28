// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Compact shared test harness for `dst-oracle` guardrails, negative controls, and property tests.

pub mod ref_repl_sim;
pub mod ref_sim;

use dst_oracle::clock::SHADOW_EPOCH_MS as ORACLE_SHADOW_EPOCH_MS;
use dst_oracle::plugin::{PluginRegistry, Violation};
use dst_oracle::snapshot_verifier::{resolve_verifier_bins, scan_aof_bytes, SnapshotVerifierBins};
use dst_oracle::{
    check_run_dir, check_run_dir_with_projection, CheckReport, OracleConfig, OracleError,
};
use dst_schema::{
    AofAnchor, BootMode, ByteStr, ClientHistoryRecord, ClientOutcome, ClockTarget, CrashPolicy,
    DirectorEventKind, DirectorTraceRecord, DurableFileEntry, FaultSchedule, ForkPurpose,
    LifecycleEvent, MutateCause, MutateRecord, NodeRole, NodeSampleRecord, NodeTracePayload,
    NodeTraceRecord, PreExecErrorRules, ProtocolEvent, ReplAnchor, RespValue, SideEffectKind,
    SideEffectRecord, SimDiskEventRecord, SimDiskOp, SimDiskPhase, SimFaultsEventKind,
    SimFaultsTraceRecord, SubOpRecord, SupervisorEventKind, SupervisorEventRecord, TraceAofState,
    TrackingInvalidationMode, WorkloadSpec, SCHEMA_VERSION_V1,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sim_client::resp::encode_command;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub const SHADOW_EPOCH_MS: i64 = ORACLE_SHADOW_EPOCH_MS;
pub const NODE_ID: &str = "n1";
pub const AOF_DIR: &str = "appendonlydir";
pub const AOF_MANIFEST: &str = "appendonlydir/appendonly.aof.manifest";
pub const AOF_BASE_1: &str = "appendonlydir/appendonly.aof.1.base.rdb";
pub const AOF_INCR_1: &str = "appendonlydir/appendonly.aof.1.incr.aof";
pub const RDB_FILE: &str = "dump.rdb";
pub const ZERO_REPLID: &str = "0000000000000000000000000000000000000000";

const ROOT_INO: u64 = 1;
const AOF_DIR_INO: u64 = 2;

const DEFAULT_WORKLOAD_JSON: &str = r#"{
  "schema_version":1,"seed":16001,"suite":"dst_oracle_synthetic",
  "timing":{"start_ms":1500,"fault_start_ms":2500,"fault_stop_ms":6000,"stop_time_ms":9000,"drain_lead_ms":500,"op_timeout_ms":1500,"no_quiesce":false},
  "nodes":[{"node_id":"n1","ip":"11.0.0.2","port":6379,"role_hint":"primary"}],
  "bootstrap":{"ready_timeout_ms":4000,"wait_repl_connected":false,"wait_cluster_ok":false,"init_commands":[]},
  "preload":{"enabled":false,"target_node":"n1","db":0,"key_prefix":"p:","key_count":0,"hash_tag_mode":{"mode":"none"},"value_bytes":16,"stop_on_oom":false},
  "redirect_policy":{"mode":"none","max_hops":0,"update_slot_table_on_moved":false,"send_readonly_on_replica":false},
  "preexec_error_rules":{"process_command_codes":[],"single_command_codes":[]},
  "keyspaces":[],"value_generators":{},"command_templates":[],"worker_pools":[],"observer_pools":[],
  "explicit_worker_ops":[{"worker_id":0,"target_node":"n1","protocol":"resp2","tracking":"off","steps":[{"step":"single","argv":["PING"],"mutates_hint":false}]}]
}"#;

const DEFAULT_SCHEDULE_JSON: &str = r#"{
  "schema_version":1,"seed":16001,"scenario":"dst_oracle_synthetic",
  "topology":{"mode":"standalone","switch_latency_us":1000,"simdisk":{"ip":"11.0.0.1","data_port":19001,"ctrl_port":19002},"client_ip":"11.0.0.3",
    "nodes":[{"node_id":"n1","ip":"11.0.0.2","port":6379,"bandwidth_mbps":1000,"initial_role":"primary","simdisk_enabled":true,"auto_restart_ms":100,"valkey_config":{}}]},
  "quiesce":{"fault_start_ms":2500,"fault_stop_ms":6000,"settle_ms":300,"quiesce_lead_ms":500,"liveness_bound_ms":1000,"liveness_sustain_ms":400,"stop_time_ms":9000,"no_quiesce":false},
  "expected_violations":[],"sometimes_assertions":[],"atoms":[]
}"#;

const WORKER_POOL_JSON: &str = r#"{
  "keyspaces":[{"id":"ks","data_type":"string","prefix":"k:","count":8,"hot_key_bias_pct":0,"slot_spec":{"mode":"untagged"}}],
  "value_generators":{"v":{"kind":"tagged_ascii","min_bytes":4,"max_bytes":16}},
  "command_templates":[{"id":"set_k","mode":"single","mutates_state_hint":true,"pipeline_eligible":true,"argv":[{"kind":"lit","val":"SET"},{"kind":"key","keyspace":"ks"},{"kind":"val","gen":"v"}]}],
  "worker_pools":[{"pool_id":"w0","count":1,"target":{"kind":"fixed_node","node_id":"n1"},"protocol":"resp2","tracking":"off","dbs":[0],"db_switch_prob_pct":0,"pacing_us":{"min":100,"max":200},"pipeline":{"prob_pct":0,"min_depth":0,"max_depth":0},"abrupt_disconnect":{"prob_pct":0,"mechanism":"close_fin","delay_after_send_us":{"min":0,"max":0}},"weights":[{"template_id":"set_k","weight":1}]}]
}"#;

fn from_json<T: DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).expect("valid synthetic json")
}

pub fn bs(s: &str) -> ByteStr {
    ByteStr::from(s)
}
pub fn status_ok() -> RespValue {
    RespValue::Status { val: bs("OK") }
}
pub fn bulk(s: &str) -> RespValue {
    RespValue::Bulk { val: bs(s) }
}
pub fn resp_int(val: i64) -> RespValue {
    RespValue::Int { val }
}
pub fn resp_array(elements: Vec<RespValue>) -> RespValue {
    RespValue::Array { elements }
}
pub fn resp_err(code: &str, msg: &str) -> RespValue {
    RespValue::Error {
        code: code.into(),
        val: bs(msg),
    }
}

pub fn resp_cmd(parts: &[&str]) -> Vec<u8> {
    let raw: Vec<&[u8]> = parts.iter().map(|s| s.as_bytes()).collect();
    resp_cmd_bytes(&raw)
}

pub fn resp_cmd_bytes(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_command(parts, &mut out);
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Reflected CRC64-Jones matching `src/crc64.c` (`poly = 0x95AC9329AC4BC9B5`, init `0`).
pub fn crc64_jones(data: &[u8]) -> u64 {
    const POLY: u64 = 0x95AC_9329_AC4B_C9B5;
    let mut crc = 0u64;
    for &byte in data {
        crc ^= u64::from(byte);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ POLY
            } else {
                crc >> 1
            };
        }
    }
    crc
}

pub fn rdb_push_len(out: &mut Vec<u8>, len: u64) {
    if len < 64 {
        out.push(len as u8);
    } else if len < 16_384 {
        out.extend_from_slice(&[((len >> 8) as u8) | 0x40, (len & 0xff) as u8]);
    } else if len <= u64::from(u32::MAX) {
        out.push(0x80);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    } else {
        out.push(0x81);
        out.extend_from_slice(&len.to_be_bytes());
    }
}

pub fn rdb_push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    rdb_push_len(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

pub fn rdb_finish(out: &mut Vec<u8>) {
    out.push(0xFF);
    out.extend_from_slice(&crc64_jones(out).to_le_bytes());
}

/// Builds a minimal valid RDB v11 binary file of string entries verified by `valkey-check-rdb`.
#[allow(clippy::type_complexity)]
pub fn build_minimal_rdb(entries: &[(u32, &[u8], &[u8], Option<i64>)]) -> Vec<u8> {
    let mut by_db: BTreeMap<u32, Vec<(&[u8], &[u8], Option<i64>)>> = BTreeMap::new();
    for &(db, k, v, exp) in entries {
        by_db.entry(db).or_default().push((k, v, exp));
    }
    let mut out = Vec::from(&b"REDIS0011"[..]);
    for (db, kvs) in by_db {
        out.push(0xFE);
        rdb_push_len(&mut out, u64::from(db));
        for (k, v, exp) in kvs {
            if let Some(ms) = exp {
                out.push(0xFC);
                out.extend_from_slice(&ms.to_le_bytes());
            }
            out.push(0x00);
            rdb_push_bytes(&mut out, k);
            rdb_push_bytes(&mut out, v);
        }
    }
    rdb_finish(&mut out);
    out
}

/// Exact-witness expectation matched conjunctively against [`Violation`] records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedViolation {
    pub invariant: &'static str,
    pub op_id: Option<u64>,
    pub node_id: Option<String>,
    pub msg_contains: Option<String>,
}

impl ExpectedViolation {
    pub fn new(invariant: &'static str) -> Self {
        Self {
            invariant,
            op_id: None,
            node_id: None,
            msg_contains: None,
        }
    }
    pub fn op_id(mut self, id: u64) -> Self {
        self.op_id = Some(id);
        self
    }
    pub fn node(mut self, n: impl Into<String>) -> Self {
        self.node_id = Some(n.into());
        self
    }
    pub fn msg_contains(mut self, s: impl Into<String>) -> Self {
        self.msg_contains = Some(s.into());
        self
    }
    pub fn matches(&self, v: &Violation) -> bool {
        v.invariant == self.invariant
            && self.op_id.is_none_or(|id| v.op_id == Some(id))
            && self
                .node_id
                .as_deref()
                .is_none_or(|n| v.node_id.as_deref() == Some(n))
            && self
                .msg_contains
                .as_deref()
                .is_none_or(|s| v.message.contains(s))
    }
}

pub fn format_violations(vs: &[Violation]) -> String {
    if vs.is_empty() {
        return "<none>".into();
    }
    vs.iter().enumerate().fold(String::new(), |mut s, (i, v)| {
        let _ = writeln!(
            s,
            "  [{i}] inv={} node={:?} op={:?} eu={:?} msg={}",
            v.invariant, v.node_id, v.op_id, v.eu_id, v.message
        );
        s
    })
}

pub fn assert_ok(report: &CheckReport) {
    assert!(
        report.ok && report.violations.is_empty(),
        "expected clean report, got:\n{}",
        format_violations(&report.violations)
    );
}

/// Asserts exact invariant-set equality AND conjunctive matching for every [`ExpectedViolation`].
pub fn assert_violations_exact(report: &CheckReport, expected: &[ExpectedViolation]) {
    assert_has_violations(report, expected);
    let actual: BTreeSet<&str> = report.violations.iter().map(|v| v.invariant).collect();
    let want: BTreeSet<&str> = expected.iter().map(|e| e.invariant).collect();
    assert_eq!(
        actual,
        want,
        "invariant set mismatch.\nActual:\n{}",
        format_violations(&report.violations)
    );
}

/// Conjunctive subset assertion: EVERY required [`ExpectedViolation`] must match a witness.
pub fn assert_has_violations(report: &CheckReport, required: &[ExpectedViolation]) {
    assert!(
        !required.is_empty(),
        "required violation list must not be empty"
    );
    assert!(
        !report.ok && !report.violations.is_empty(),
        "expected {required:?}, but report was clean"
    );
    for req in required {
        assert!(
            report.violations.iter().any(|v| req.matches(v)),
            "missing witness {req:?}.\nActual:\n{}",
            format_violations(&report.violations)
        );
    }
}

/// Resolves live Valkey binaries and `libsimfaults_preload.so`, panicking if
/// `VALKEY_DST_REQUIRE_LIVE_BINS=1` and any binary/shim is absent.
pub fn locate_live_bins() -> Option<(PathBuf, PathBuf, SnapshotVerifierBins)> {
    let m = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bin = std::env::var_os("VALKEY_BIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let sibling = m.join("../../../valkey/src");
            if sibling.join("valkey-server").is_file() {
                sibling
            } else {
                m.join("../../../../src")
            }
        });
    let shim = std::env::var_os("SIMFAULTS_PRELOAD_DIR")
        .or_else(|| std::env::var_os("VALKEY_DST_SHIM_DIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| m.join("../../c/build"));
    let req = std::env::var("VALKEY_DST_REQUIRE_LIVE_BINS")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    match resolve_verifier_bins(&bin, &shim) {
        Ok(bins) => Some((bin, shim, bins)),
        Err(err) => {
            assert!(
                !req,
                "VALKEY_DST_REQUIRE_LIVE_BINS=1 set, missing live bins: {err}"
            );
            None
        }
    }
}

#[derive(Clone, Debug)]
struct TrackedFile {
    inode: u64,
    dir_inode: u64,
    staged: Vec<u8>,
    durable: Vec<u8>,
    dir_durable: bool,
}

#[derive(Clone, Debug, Default)]
struct BuilderState {
    appendonly: bool,
    boot_id: u32,
    pid: u32,
    crash_count: u32,
    aof_seq: u64,
    next_inode: u64,
    next_op_id: u64,
    next_disk_seq: u64,
    trace_seq_by_boot: BTreeMap<u32, u64>,
    wire_seq_by_conn: BTreeMap<String, u64>,
    repl_off: i64,
    cur_replid: String,
    active_base: Option<String>,
    active_incr: Option<String>,
    active_aof_db: Option<u32>,
    aof_dir_durable: bool,
    files: BTreeMap<String, TrackedFile>,
}

/// Fluent builder for schema-valid single-node (`n1`) DST simulation run directories.
#[derive(Clone, Debug)]
pub struct SyntheticRunBuilder {
    pub workload: WorkloadSpec,
    pub schedule: FaultSchedule,
    pub client_ops: Vec<ClientHistoryRecord>,
    pub node_traces: Vec<NodeTraceRecord>,
    pub simdisk_events: Vec<SimDiskEventRecord>,
    pub side_effects: Vec<SideEffectRecord>,
    pub node_samples: Vec<NodeSampleRecord>,
    pub supervisor_events: Vec<SupervisorEventRecord>,
    pub simfaults_traces: Vec<SimFaultsTraceRecord>,
    pub director_trace: Vec<DirectorTraceRecord>,
    pub snapshots: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    pub extra_snapshots: BTreeMap<(String, String), BTreeMap<String, Vec<u8>>>,
    pub raw_file_overrides: BTreeMap<String, Vec<u8>>,
    st: BuilderState,
}

impl SyntheticRunBuilder {
    pub fn new_aof_always() -> Self {
        Self::new_inner(true, "always")
    }
    pub fn new_aof_everysec() -> Self {
        Self::new_inner(true, "everysec")
    }
    pub fn new_rdb_only() -> Self {
        Self::new_inner(false, "everysec")
    }

    fn new_inner(appendonly: bool, appendfsync: &str) -> Self {
        let mut workload: WorkloadSpec = serde_json::from_str(DEFAULT_WORKLOAD_JSON).unwrap();
        workload.preexec_error_rules = PreExecErrorRules::default_v1();
        let mut schedule: FaultSchedule = serde_json::from_str(DEFAULT_SCHEDULE_JSON).unwrap();
        let cfg = &mut schedule.topology.nodes[0].valkey_config;
        cfg.insert(
            "appendonly".into(),
            vec![if appendonly { "yes" } else { "no" }.into()],
        );
        cfg.insert("appendfsync".into(), vec![appendfsync.into()]);
        cfg.insert("databases".into(), vec!["16".into()]);
        if appendonly {
            cfg.insert("save".into(), vec![String::new()]);
        }
        Self {
            workload,
            schedule,
            client_ops: Vec::new(),
            node_traces: Vec::new(),
            simdisk_events: Vec::new(),
            side_effects: Vec::new(),
            node_samples: Vec::new(),
            supervisor_events: Vec::new(),
            simfaults_traces: Vec::new(),
            director_trace: Vec::new(),
            snapshots: BTreeMap::new(),
            extra_snapshots: BTreeMap::new(),
            raw_file_overrides: BTreeMap::new(),
            st: BuilderState {
                appendonly,
                boot_id: 1,
                pid: 1001,
                aof_seq: 1,
                next_inode: 3,
                next_op_id: 1,
                next_disk_seq: 1,
                cur_replid: format!("{:040x}", 1u32),
                ..Default::default()
            },
        }
    }

    pub fn with_config(&mut self, key: &str, val: &str) -> &mut Self {
        self.schedule.topology.nodes[0]
            .valkey_config
            .insert(key.into(), vec![val.into()]);
        if key.eq_ignore_ascii_case("appendonly") {
            self.st.appendonly = val.eq_ignore_ascii_case("yes");
        }
        self
    }

    pub fn with_maxmemory(&mut self, bytes: u64) -> &mut Self {
        self.with_config("maxmemory", &bytes.to_string())
    }

    pub fn with_preload(&mut self, prefix: &str, count: u32, val_bytes: u32) -> &mut Self {
        let p = &mut self.workload.preload;
        (p.enabled, p.key_prefix, p.key_count, p.value_bytes) =
            (true, prefix.into(), count, val_bytes);
        self
    }

    pub fn with_no_quiesce(&mut self, v: bool) -> &mut Self {
        self.workload.timing.no_quiesce = v;
        self.schedule.quiesce.no_quiesce = v;
        self
    }

    pub fn with_worker_pool_enabled(&mut self, enabled: bool) -> &mut Self {
        if enabled {
            let v: Value = serde_json::from_str(WORKER_POOL_JSON).unwrap();
            self.workload.keyspaces = from_json(v["keyspaces"].clone());
            self.workload.value_generators = from_json(v["value_generators"].clone());
            self.workload.command_templates = from_json(v["command_templates"].clone());
            self.workload.worker_pools = from_json(v["worker_pools"].clone());
            self.workload.explicit_worker_ops = None;
        } else {
            self.workload.worker_pools.clear();
            let def: WorkloadSpec = serde_json::from_str(DEFAULT_WORKLOAD_JSON).unwrap();
            self.workload.explicit_worker_ops = def.explicit_worker_ops;
        }
        self
    }

    pub fn wall_ms_at(&self, t_us: u64) -> i64 {
        let mut us = i128::from(SHADOW_EPOCH_MS) * 1_000 + i128::from(t_us);
        for ev in &self.simfaults_traces {
            if ev.t_us <= t_us
                && ev.event == SimFaultsEventKind::ClockStep
                && matches!(ev.clock, Some(ClockTarget::Realtime | ClockTarget::Both))
            {
                us += i128::from(ev.delta_us.unwrap_or(0));
            }
        }
        us.div_euclid(1_000) as i64
    }

    pub fn active_aof_offsets(&self) -> (u64, u64) {
        self.st
            .active_incr
            .as_ref()
            .and_then(|p| self.st.files.get(p))
            .map_or((0, 0), |f| (f.staged.len() as u64, f.durable.len() as u64))
    }

    pub fn boot_id(&self) -> u32 {
        self.st.boot_id
    }

    fn alloc_wire(&mut self, conn: &str) -> u64 {
        let e = self.st.wire_seq_by_conn.entry(conn.into()).or_insert(0);
        *e += 1;
        *e
    }

    fn push_disk_base(
        &mut self,
        t: u64,
        phase: SimDiskPhase,
        op: SimDiskOp,
    ) -> &mut SimDiskEventRecord {
        let seq = self.st.next_disk_seq;
        self.st.next_disk_seq += 1;
        let ev: SimDiskEventRecord = from_json(json!({
            "seq": seq, "node_id": NODE_ID, "t_us": t, "submit_us": t, "phase": phase, "op": op, "errno": 0
        }));
        self.simdisk_events.push(ev);
        self.simdisk_events.last_mut().unwrap()
    }

    fn disk_op(&mut self, t: u64, op: SimDiskOp, tgt: (u64, u64, &str)) -> &mut SimDiskEventRecord {
        let e = self.push_disk_base(t, SimDiskPhase::Complete, op);
        (e.inode, e.dir_inode, e.path) = (Some(tgt.0), Some(tgt.1), Some(tgt.2.into()));
        e
    }

    fn disk_sized(&mut self, t: u64, op: SimDiskOp, tgt: (u64, u64, &str), sz: u64) {
        let e = self.disk_op(t, op, tgt);
        (e.staged_size, e.durable_size) = (Some(sz), Some(sz));
    }

    fn disk_trunc(
        &mut self,
        t: u64,
        op: SimDiskOp,
        tgt: (u64, u64, &str),
        new_sz: u64,
        old_dur: u64,
    ) {
        let e = self.disk_op(t, op, tgt);
        (e.write_len, e.staged_size, e.durable_size) = (Some(new_sz), Some(new_sz), Some(old_dur));
    }

    fn emit_create_durable(
        &mut self,
        t: u64,
        dir: u64,
        path: &str,
        tmp: Option<&str>,
        data: Vec<u8>,
    ) {
        let ino = self.st.next_inode;
        self.st.next_inode += 1;
        let (len, tgt) = (data.len() as u64, tmp.unwrap_or(path));
        self.disk_sized(t, SimDiskOp::Open, (ino, dir, tgt), 0);
        if len > 0 {
            let e = self.disk_op(t + 1, SimDiskOp::Write, (ino, dir, tgt));
            (e.write_off, e.write_len, e.staged_size, e.durable_size) =
                (Some(0), Some(len), Some(len), Some(0));
        }
        self.disk_sized(t + 2, SimDiskOp::Fsync, (ino, dir, tgt), len);
        if let Some(old) = tmp {
            let e = self.disk_op(t + 3, SimDiskOp::Rename, (ino, dir, path));
            (e.old_path, e.staged_size, e.durable_size) = (Some(old.into()), Some(len), Some(len));
        }
        self.st.files.insert(
            path.into(),
            TrackedFile {
                inode: ino,
                dir_inode: dir,
                staged: data.clone(),
                durable: data,
                dir_durable: true,
            },
        );
    }

    fn push_trace(&mut self, t_us: u64, payload: NodeTracePayload) {
        let e = self
            .st
            .trace_seq_by_boot
            .entry(self.st.boot_id)
            .or_insert(0);
        *e += 1;
        let (seq, wall_ms) = (*e, self.wall_ms_at(t_us));
        self.node_traces.push(NodeTraceRecord {
            node_id: NODE_ID.into(),
            boot_id: self.st.boot_id,
            seq,
            t_us,
            wall_ms,
            payload,
        });
    }

    fn push_mutate(
        &mut self,
        t: u64,
        cause: MutateCause,
        cli: Option<(&str, u64, u32)>,
        db: u32,
        argv: &[&str],
        aof: Option<AofAnchor>,
    ) {
        self.push_trace(
            t,
            NodeTracePayload::Mutate(MutateRecord {
                conn_id: cli.map(|(c, _, _)| c.into()),
                wire_seq: cli.map(|(_, w, _)| w),
                tx_index: cli.map_or(0, |(_, _, i)| i),
                cause,
                db: db as i32,
                slot: if cause == MutateCause::Internal {
                    0
                } else {
                    -1
                },
                argv: argv.iter().map(|s| bs(s)).collect(),
                aof,
                repl: Some(ReplAnchor {
                    replid: self.st.cur_replid.clone(),
                    end_off: self.st.repl_off,
                }),
                migration_job: None,
            }),
        );
    }

    fn push_client_op(
        &mut self,
        cli: (&str, u64),
        db: u32,
        argv: &[&str],
        sub: Option<Vec<SubOpRecord>>,
        reply: RespValue,
        win: (u64, u64),
    ) -> u64 {
        let op_id = self.st.next_op_id;
        self.st.next_op_id += 1;
        self.client_ops.push(ClientHistoryRecord {
            op_id,
            attempt: 1,
            worker_id: 0,
            pipe_id: None,
            target_node: NODE_ID.into(),
            conn_id: cli.0.into(),
            wire_seq: Some(cli.1),
            slot: None,
            db,
            cmd: bs(argv[0]),
            args: argv[1..].iter().map(|s| bs(s)).collect(),
            sub_ops: sub,
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(reply),
            invoke_us: win.0,
            complete_us: Some(win.1),
            disconnect_us: None,
        });
        op_id
    }

    fn emit_supervisor(
        &mut self,
        t_us: u64,
        event: SupervisorEventKind,
        signal: Option<i32>,
        crash_id: Option<u32>,
    ) {
        self.supervisor_events.push(SupervisorEventRecord {
            t_us,
            node_id: NODE_ID.into(),
            boot_id: self.st.boot_id,
            event,
            pid: self.st.pid,
            expected: true,
            exit_code: None,
            signal,
            crash_id,
        });
    }

    fn emit_boot(&mut self, spawn_us: u64, boot_us: u64, mode: BootMode) {
        self.emit_supervisor(spawn_us, SupervisorEventKind::BootSpawn, None, None);
        self.push_trace(
            boot_us,
            NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                schema_version: Some(SCHEMA_VERSION_V1),
                mode,
                run_id: format!("run-{NODE_ID}-b{}", self.st.boot_id),
                role: NodeRole::Primary,
                aof_state: if self.st.appendonly {
                    TraceAofState::On
                } else {
                    TraceAofState::Off
                },
                replid: self.st.cur_replid.clone(),
                repl_offset: self.st.repl_off,
                replid2: ZERO_REPLID.into(),
                second_replid_offset: -1,
                aof_base_file: self.st.active_base.clone(),
                aof_incr_files: self.st.active_incr.iter().cloned().collect(),
            }),
        );
    }

    /// Initializes `appendonlydir`, base empty RDB, incr AOF, manifest, dir fsyncs, and boot 1.
    pub fn add_bootstrap_aof_init(&mut self) -> &mut Self {
        self.disk_op(100_000, SimDiskOp::Mkdir, (AOF_DIR_INO, ROOT_INO, AOF_DIR));
        self.emit_create_durable(
            101_000,
            AOF_DIR_INO,
            AOF_BASE_1,
            None,
            build_minimal_rdb(&[]),
        );
        self.emit_create_durable(104_000, AOF_DIR_INO, AOF_INCR_1, None, Vec::new());
        let man = b"file appendonly.aof.1.base.rdb seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\n".to_vec();
        self.emit_create_durable(107_000, AOF_DIR_INO, AOF_MANIFEST, None, man);
        self.disk_op(
            110_000,
            SimDiskOp::FsyncDir,
            (AOF_DIR_INO, ROOT_INO, AOF_DIR),
        );
        self.disk_op(111_000, SimDiskOp::FsyncDir, (ROOT_INO, ROOT_INO, ""));
        self.st.aof_dir_durable = true;
        (
            self.st.active_base,
            self.st.active_incr,
            self.st.active_aof_db,
        ) = (Some(AOF_BASE_1.into()), Some(AOF_INCR_1.into()), None);
        self.emit_boot(90_000, 200_000, BootMode::Empty);
        self
    }

    /// Initializes boot 1 for RDB-only runs (`appendonly no`).
    pub fn add_bootstrap_rdb_init(&mut self) -> &mut Self {
        self.emit_boot(90_000, 200_000, BootMode::Empty);
        self
    }

    fn append_aof(
        &mut self,
        db: u32,
        payload: &[u8],
        write_us: u64,
        fsync_us: Option<u64>,
    ) -> Option<AofAnchor> {
        if !self.st.appendonly {
            return None;
        }
        let path = self.st.active_incr.clone()?;
        let mut chunk = Vec::new();
        if self.st.active_aof_db != Some(db) {
            chunk.extend_from_slice(&resp_cmd(&["SELECT", &db.to_string()]));
            self.st.active_aof_db = Some(db);
        }
        chunk.extend_from_slice(payload);
        let (ino, dino, off, st, dur) = {
            let f = self.st.files.get_mut(&path)?;
            let off = f.staged.len() as u64;
            f.staged.extend_from_slice(&chunk);
            (
                f.inode,
                f.dir_inode,
                off,
                f.staged.len() as u64,
                f.durable.len() as u64,
            )
        };
        let e = self.disk_op(
            fsync_us.map_or(write_us, |fs| write_us.min(fs)),
            SimDiskOp::Write,
            (ino, dino, &path),
        );
        (e.write_off, e.write_len, e.staged_size, e.durable_size) =
            (Some(off), Some(chunk.len() as u64), Some(st), Some(dur));
        if let Some(fs_us) = fsync_us {
            if let Some(f) = self.st.files.get_mut(&path) {
                f.durable = f.staged.clone();
            }
            self.disk_sized(fs_us, SimDiskOp::Fdatasync, (ino, dino, &path), st);
        }
        Some(AofAnchor {
            file: path,
            end_off: st,
        })
    }

    fn record_single_mutate(
        &mut self,
        t: u64,
        cause: MutateCause,
        cli: Option<(&str, u64)>,
        db: u32,
        argv: &[&str],
        fsync: Option<u64>,
    ) -> u64 {
        let bytes = resp_cmd(argv);
        let aof = self.append_aof(db, &bytes, t, fsync);
        let end_off = aof.as_ref().map_or(0, |a| a.end_off);
        self.st.repl_off += bytes.len().max(1) as i64;
        self.push_mutate(t, cause, cli.map(|(c, w)| (c, w, 0)), db, argv, aof);
        end_off
    }

    #[allow(clippy::too_many_arguments)]
    pub fn exec_write(
        &mut self,
        conn_id: &str,
        db: u32,
        argv: &[&str],
        reply: RespValue,
        invoke_us: u64,
        exec_us: u64,
        fsync_us_opt: Option<u64>,
        complete_us: u64,
    ) -> (u64, u64) {
        self.exec_write_propagated(
            conn_id,
            db,
            argv,
            argv,
            reply,
            invoke_us,
            exec_us,
            fsync_us_opt,
            complete_us,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn exec_write_propagated(
        &mut self,
        conn_id: &str,
        db: u32,
        client_argv: &[&str],
        prop_argv: &[&str],
        reply: RespValue,
        invoke_us: u64,
        exec_us: u64,
        fsync_us_opt: Option<u64>,
        complete_us: u64,
    ) -> (u64, u64) {
        let wseq = self.alloc_wire(conn_id);
        let end_off = self.record_single_mutate(
            exec_us,
            MutateCause::Client,
            Some((conn_id, wseq)),
            db,
            prop_argv,
            fsync_us_opt,
        );
        let op_id = self.push_client_op(
            (conn_id, wseq),
            db,
            client_argv,
            None,
            reply,
            (invoke_us, complete_us),
        );
        (op_id, end_off)
    }

    pub fn exec_read(
        &mut self,
        conn_id: &str,
        db: u32,
        argv: &[&str],
        reply: RespValue,
        invoke_us: u64,
        complete_us: u64,
    ) -> u64 {
        let wseq = self.alloc_wire(conn_id);
        self.push_client_op(
            (conn_id, wseq),
            db,
            argv,
            None,
            reply,
            (invoke_us, complete_us),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn exec_multi(
        &mut self,
        conn_id: &str,
        db: u32,
        sub_cmds: &[&[&str]],
        propagated_sub_cmds: &[&[&str]],
        reply: RespValue,
        invoke_us: u64,
        exec_us: u64,
        fsync_us_opt: Option<u64>,
        complete_us: u64,
    ) -> u64 {
        let _multi_wseq = self.alloc_wire(conn_id);
        let sub_ops = sub_cmds
            .iter()
            .map(|sub| SubOpRecord {
                wire_seq: self.alloc_wire(conn_id),
                cmd: bs(sub[0]),
                args: sub[1..].iter().map(|s| bs(s)).collect(),
                slot: None,
                queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
            })
            .collect();
        let exec_wseq = self.alloc_wire(conn_id);
        if !propagated_sub_cmds.is_empty() {
            let mut payload = resp_cmd(&["MULTI"]);
            propagated_sub_cmds
                .iter()
                .for_each(|p| payload.extend_from_slice(&resp_cmd(p)));
            payload.extend_from_slice(&resp_cmd(&["EXEC"]));
            let aof = self.append_aof(db, &payload, exec_us, fsync_us_opt);
            self.st.repl_off += payload.len().max(1) as i64;
            for (i, prop) in propagated_sub_cmds.iter().enumerate() {
                self.push_mutate(
                    exec_us,
                    MutateCause::Client,
                    Some((conn_id, exec_wseq, i as u32)),
                    db,
                    prop,
                    aof.clone(),
                );
            }
        }
        self.push_client_op(
            (conn_id, exec_wseq),
            db,
            &["MULTI"],
            Some(sub_ops),
            reply,
            (invoke_us, complete_us),
        )
    }

    pub fn record_internal_mutate(
        &mut self,
        db: u32,
        argv: &[&str],
        t_us: u64,
        fsync_us_opt: Option<u64>,
    ) -> &mut Self {
        self.record_single_mutate(t_us, MutateCause::Internal, None, db, argv, fsync_us_opt);
        self
    }

    pub fn record_fsync_aof(&mut self, fsync_us: u64) -> &mut Self {
        if let Some(path) = self.st.active_incr.clone() {
            if let Some(f) = self.st.files.get_mut(&path) {
                f.durable = f.staged.clone();
                let (ino, dino, sz) = (f.inode, f.dir_inode, f.durable.len() as u64);
                self.disk_sized(fsync_us, SimDiskOp::Fdatasync, (ino, dino, &path), sz);
            }
        }
        self
    }

    pub fn record_rdb_save(&mut self, t_us: u64, rdb_bytes: Vec<u8>) -> &mut Self {
        let cut_seq = self
            .st
            .trace_seq_by_boot
            .get(&self.st.boot_id)
            .copied()
            .unwrap_or(0);
        let tmp = format!("temp-{}.rdb", self.st.pid);
        self.emit_create_durable(
            t_us.saturating_sub(4),
            ROOT_INO,
            RDB_FILE,
            Some(&tmp),
            rdb_bytes,
        );
        self.disk_op(t_us, SimDiskOp::FsyncDir, (ROOT_INO, ROOT_INO, ""));
        self.push_trace(
            t_us,
            NodeTracePayload::Lifecycle(LifecycleEvent::RdbSave {
                cut_seq,
                temp_file: tmp,
                filename: RDB_FILE.into(),
                req: 0,
                rdbflags: 0,
                repl_offset: self.st.repl_off,
                ok: true,
            }),
        );
        self
    }

    pub fn record_bgrewriteaof(
        &mut self,
        fork_us: u64,
        finish_us: u64,
        base_rdb_bytes: Vec<u8>,
    ) -> &mut Self {
        let cut_seq = self
            .st
            .trace_seq_by_boot
            .get(&self.st.boot_id)
            .copied()
            .unwrap_or(0);
        self.st.aof_seq += 1;
        let s = self.st.aof_seq;
        let child_pid = 2000 + s as u32;
        let tmp_base = format!("{AOF_DIR}/temp-rewriteaof-bg-{child_pid}.aof");
        let new_base = format!("{AOF_DIR}/appendonly.aof.{s}.base.rdb");
        let new_incr = format!("{AOF_DIR}/appendonly.aof.{s}.incr.aof");
        let man = format!("file appendonly.aof.{s}.base.rdb seq {s} type b\nfile appendonly.aof.{s}.incr.aof seq {s} type i\n").into_bytes();
        self.push_trace(
            fork_us,
            NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                purpose: ForkPurpose::Aof,
                child_pid,
                cut_seq,
                repl_offset: self.st.repl_off,
                temp_file: Some(tmp_base.clone()),
                final_file: Some(new_base.clone()),
            }),
        );
        let t = fork_us.saturating_add(1);
        self.emit_create_durable(t, AOF_DIR_INO, &new_base, Some(&tmp_base), base_rdb_bytes);
        self.emit_create_durable(t + 4, AOF_DIR_INO, &new_incr, None, Vec::new());
        self.emit_create_durable(
            t + 7,
            AOF_DIR_INO,
            AOF_MANIFEST,
            Some(&format!("{AOF_DIR}/temp-appendonly.aof.manifest")),
            man,
        );
        for old_p in [self.st.active_base.take(), self.st.active_incr.take()]
            .into_iter()
            .flatten()
        {
            if let Some(f) = self.st.files.remove(&old_p) {
                self.disk_op(t + 11, SimDiskOp::Unlink, (f.inode, f.dir_inode, &old_p));
            }
        }
        self.disk_op(
            finish_us.max(t + 12),
            SimDiskOp::FsyncDir,
            (AOF_DIR_INO, ROOT_INO, AOF_DIR),
        );
        (
            self.st.active_base,
            self.st.active_incr,
            self.st.active_aof_db,
        ) = (Some(new_base), Some(new_incr), None);
        self
    }

    fn collect_durable_snapshot(&self) -> (BTreeMap<String, Vec<u8>>, Vec<DurableFileEntry>) {
        let mut snap = BTreeMap::new();
        let mut entries = Vec::new();
        for (path, f) in &self.st.files {
            if !f.dir_durable || (f.dir_inode == AOF_DIR_INO && !self.st.aof_dir_durable) {
                continue;
            }
            snap.insert(path.clone(), f.durable.clone());
            entries.push(DurableFileEntry {
                path: path.clone(),
                inode: f.inode,
                size: f.durable.len() as u64,
                sha256: sha256_hex(&f.durable),
            });
        }
        (snap, entries)
    }

    pub fn record_crash_and_reboot(
        &mut self,
        crash_t_us: u64,
        policy: CrashPolicy,
        reboot_t_us: u64,
        boot_mode: BootMode,
    ) -> &mut Self {
        match policy {
            CrashPolicy::Drop => {}
            CrashPolicy::Land => {
                let dirty: Vec<_> = self
                    .st
                    .files
                    .iter()
                    .filter(|(_, f)| f.staged.len() != f.durable.len())
                    .map(|(p, _)| p.clone())
                    .collect();
                for path in dirty {
                    if let Some(f) = self.st.files.get_mut(&path) {
                        f.durable = f.staged.clone();
                        let (ino, dino, sz) = (f.inode, f.dir_inode, f.durable.len() as u64);
                        self.disk_sized(
                            crash_t_us.saturating_sub(1),
                            SimDiskOp::Fsync,
                            (ino, dino, &path),
                            sz,
                        );
                    }
                }
            }
            CrashPolicy::UnsyncedPrefix => {
                if let Some(path) = self.st.active_incr.clone() {
                    let cut_info = self.st.files.get_mut(&path).and_then(|f| {
                        (f.staged.len() > f.durable.len()).then(|| {
                            let (od, os) = (f.durable.len(), f.staged.len());
                            let mut cut = od + (os - od).div_ceil(2);
                            if cut == os && cut > od + 1 {
                                cut -= 1;
                            }
                            f.durable = f.staged[..cut].to_vec();
                            (f.inode, f.dir_inode, od as u64, os as u64, cut as u64)
                        })
                    });
                    if let Some((ino, dino, od, os, cut)) = cut_info {
                        if cut != os {
                            self.disk_trunc(
                                crash_t_us,
                                SimDiskOp::Truncate,
                                (ino, dino, &path),
                                cut,
                                od,
                            );
                        }
                        self.disk_sized(crash_t_us, SimDiskOp::Fsync, (ino, dino, &path), cut);
                    }
                }
            }
            CrashPolicy::SabotageDropDurableBytes { max_bytes } => {
                let tgt = if self.st.appendonly {
                    self.st.active_incr.clone()
                } else {
                    Some(RDB_FILE.into())
                };
                if let Some(f) = tgt.and_then(|p| self.st.files.get_mut(&p)) {
                    f.durable
                        .truncate(f.durable.len().saturating_sub(max_bytes as usize));
                }
            }
        }
        self.st.files.retain(|_, f| {
            f.dir_durable && (f.dir_inode != AOF_DIR_INO || self.st.aof_dir_durable)
        });
        self.st
            .files
            .values_mut()
            .for_each(|f| f.staged = f.durable.clone());
        self.st.crash_count += 1;
        let crash_id = self.st.crash_count;
        let (snap_files, entries) = self.collect_durable_snapshot();
        self.snapshots
            .insert(format!("crash_{crash_id}"), snap_files);
        let cev = self.push_disk_base(crash_t_us, SimDiskPhase::Crash, SimDiskOp::Crash);
        (cev.crash_id, cev.crash_policy, cev.durable_files) =
            (Some(crash_id), Some(policy), Some(entries));
        self.emit_supervisor(
            crash_t_us,
            SupervisorEventKind::ScheduledCrash,
            Some(9),
            Some(crash_id),
        );
        self.st.boot_id += 1;
        self.st.pid += 1;
        self.st.repl_off = 0;
        self.st.cur_replid = format!("{:040x}", self.st.boot_id);
        self.st.active_aof_db = None;

        // Mirror Valkey `aof-load-truncated yes` on startup if `UnsyncedPrefix` left a torn tail.
        if let Some(path) = self.st.active_incr.clone() {
            let info = self.st.files.get_mut(&path).map(|f| {
                let (cur, scan) = (f.durable.len(), scan_aof_bytes(&f.durable));
                let tr = (scan.has_torn_tail && scan.valid_up_to < cur).then(|| {
                    f.staged.truncate(scan.valid_up_to);
                    f.durable.truncate(scan.valid_up_to);
                    scan.valid_up_to as u64
                });
                (f.inode, f.dir_inode, cur as u64, tr)
            });
            if let Some((ino, dino, cur, tr)) = info {
                let open_t = reboot_t_us.saturating_sub(1_000);
                self.disk_sized(open_t, SimDiskOp::Open, (ino, dino, &path), cur);
                if let Some(valid) = tr {
                    self.disk_trunc(
                        open_t + 100,
                        SimDiskOp::Ftruncate,
                        (ino, dino, &path),
                        valid,
                        cur,
                    );
                    self.disk_sized(open_t + 200, SimDiskOp::Fsync, (ino, dino, &path), valid);
                }
            }
        }
        self.emit_boot(reboot_t_us.saturating_sub(10_000), reboot_t_us, boot_mode);
        self
    }

    pub fn record_final_snapshot(&mut self, final_t_us: u64) -> &mut Self {
        let (snap_files, entries) = self.collect_durable_snapshot();
        self.snapshots.insert("final".into(), snap_files);
        self.push_disk_base(
            final_t_us,
            SimDiskPhase::FinalSnapshot,
            SimDiskOp::FinalSnapshot,
        )
        .durable_files = Some(entries);
        self
    }

    fn push_side_effect(&mut self, obs_id: &str, recv_us: u64, kind: SideEffectKind) -> &mut Self {
        let seq = self.side_effects.len() as u64 + 1;
        self.side_effects.push(SideEffectRecord {
            seq,
            recv_us,
            observer_id: obs_id.into(),
            node_id: NODE_ID.into(),
            conn_id: format!("conn-{obs_id}"),
            kind,
        });
        self
    }

    pub fn add_monitor(&mut self, obs_id: &str, db: u32, argv: &[&str], recv_us: u64) -> &mut Self {
        let w = self.wall_ms_at(recv_us);
        self.push_side_effect(
            obs_id,
            recv_us,
            SideEffectKind::Monitor {
                server_ts_raw: format!("{}.{:06}", w / 1_000, w.rem_euclid(1_000) * 1_000),
                db,
                client_addr: "11.0.0.3:50000".into(),
                argv: argv.iter().map(|s| bs(s)).collect(),
            },
        )
    }

    pub fn add_keyspace_notify(
        &mut self,
        obs_id: &str,
        db: u32,
        key: &str,
        event: &str,
        recv_us: u64,
    ) -> &mut Self {
        self.push_side_effect(
            obs_id,
            recv_us,
            SideEffectKind::KeyspaceNotify {
                db,
                channel: bs(&format!("__keyspace@{db}__:{key}")),
                key: bs(key),
                event: bs(event),
            },
        )
    }

    pub fn add_tracking(&mut self, obs_id: &str, keys: &[&str], recv_us: u64) -> &mut Self {
        self.push_side_effect(
            obs_id,
            recv_us,
            SideEffectKind::TrackingInvalidation {
                mode: TrackingInvalidationMode::Standard,
                flush: false,
                keys: Some(keys.iter().map(|s| bs(s)).collect()),
            },
        )
    }

    pub fn add_sample(&mut self, t_us: u64, reachable: bool) -> &mut Self {
        let seq = self.node_samples.len() as u64 + 1;
        self.node_samples.push(NodeSampleRecord {
            seq,
            node_id: NODE_ID.into(),
            invoke_us: t_us.saturating_sub(1_000),
            t_us,
            reachable,
            error: (!reachable).then(|| "eof".into()),
            fields: BTreeMap::new(),
        });
        self
    }

    pub fn add_clock_step(&mut self, t_us: u64, delta_us: i64) -> &mut Self {
        self.simfaults_traces.push(from_json(json!({
            "t_us": t_us, "node_id": NODE_ID, "event": "clock_step", "clock": "realtime", "delta_us": delta_us
        })));
        self
    }

    pub fn add_director_quiesce(&mut self, t_us: u64) -> &mut Self {
        for event in [
            DirectorEventKind::QuiesceStart,
            DirectorEventKind::QuiesceComplete,
        ] {
            let seq = self.director_trace.len() as u64 + 1;
            self.director_trace
                .push(from_json(json!({"seq": seq, "t_us": t_us, "event": event})));
        }
        self
    }

    pub fn add_stderr_text(&mut self, filename: &str, text: &str) -> &mut Self {
        self.raw_file_overrides.insert(
            format!("traces/{NODE_ID}/{filename}"),
            text.as_bytes().to_vec(),
        );
        self
    }

    pub fn build_dir(&self) -> TempDir {
        let dir = TempDir::new().expect("create temp run dir");
        let root = dir.path();
        write_raw(
            &root.join("workload.json"),
            serde_json::to_string_pretty(&self.workload)
                .unwrap()
                .as_bytes(),
        );
        write_raw(
            &root.join("fault_schedule.json"),
            serde_json::to_string_pretty(&self.schedule)
                .unwrap()
                .as_bytes(),
        );
        write_jsonl(&root.join("client_history.jsonl"), &self.client_ops, false);

        let mut traces_by_node: BTreeMap<&str, Vec<&NodeTraceRecord>> = BTreeMap::new();
        for rec in &self.node_traces {
            traces_by_node
                .entry(rec.node_id.as_str())
                .or_default()
                .push(rec);
        }
        for (nid, recs) in traces_by_node {
            write_jsonl(
                &root.join("traces").join(nid).join("node_trace.jsonl"),
                &recs,
                true,
            );
        }

        write_jsonl(
            &root.join("simdisk_history.jsonl"),
            &self.simdisk_events,
            true,
        );
        write_jsonl(&root.join("side_effects.jsonl"), &self.side_effects, true);
        write_jsonl(&root.join("node_samples.jsonl"), &self.node_samples, true);

        let mut sup_by_node: BTreeMap<&str, Vec<&SupervisorEventRecord>> = BTreeMap::new();
        for ev in &self.supervisor_events {
            sup_by_node.entry(ev.node_id.as_str()).or_default().push(ev);
        }
        for (nid, evs) in sup_by_node {
            write_jsonl(
                &root
                    .join("traces")
                    .join(nid)
                    .join("supervisor_events.jsonl"),
                &evs,
                true,
            );
        }

        let mut sf_by_node: BTreeMap<&str, Vec<&SimFaultsTraceRecord>> = BTreeMap::new();
        for ev in &self.simfaults_traces {
            sf_by_node.entry(ev.node_id.as_str()).or_default().push(ev);
        }
        for (nid, evs) in sf_by_node {
            write_jsonl(
                &root.join("traces").join(nid).join("simfaults_trace.jsonl"),
                &evs,
                true,
            );
        }

        write_jsonl(
            &root.join("director_trace.jsonl"),
            &self.director_trace,
            true,
        );
        for (snap_id, files) in &self.snapshots {
            let snap_dir = root.join("snapshots").join(NODE_ID).join(snap_id);
            fs::create_dir_all(&snap_dir).unwrap();
            files
                .iter()
                .for_each(|(rel, bytes)| write_raw(&snap_dir.join(rel), bytes));
        }
        for ((nid, snap_id), files) in &self.extra_snapshots {
            let snap_dir = root.join("snapshots").join(nid).join(snap_id);
            fs::create_dir_all(&snap_dir).unwrap();
            files
                .iter()
                .for_each(|(rel, bytes)| write_raw(&snap_dir.join(rel), bytes));
        }
        self.raw_file_overrides
            .iter()
            .for_each(|(rel, bytes)| write_raw(&root.join(rel), bytes));
        dir
    }

    pub fn check_fast_with_lean(&self) -> (CheckReport, Vec<ProtocolEvent>) {
        let dir = self.build_dir();
        let out_path = dir.path().join("protocol_events.jsonl");
        let (report, count) = check_run_dir_with_projection(
            dir.path(),
            &OracleConfig {
                verify_snapshots: false,
                ..Default::default()
            },
            &PluginRegistry::new(),
            Some(out_path.as_path()),
        )
        .expect("check_run_dir_with_projection returned OracleError");
        let text = fs::read_to_string(&out_path).expect("read protocol_events.jsonl");
        let events: Vec<ProtocolEvent> = text
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("parse ProtocolEvent"))
            .collect();
        assert_eq!(events.len(), count);
        (report, events)
    }

    pub fn check_fast_result(&self) -> Result<CheckReport, OracleError> {
        let dir = self.build_dir();
        check_run_dir(
            dir.path(),
            &OracleConfig {
                verify_snapshots: false,
                ..Default::default()
            },
            &PluginRegistry::new(),
        )
    }

    pub fn check_fast(&self) -> CheckReport {
        self.check_fast_result()
            .expect("check_run_dir (fast) returned OracleError")
    }

    pub fn check_live(&self) -> Option<CheckReport> {
        let (bin_dir, shim_dir, _) = locate_live_bins()?;
        let dir = self.build_dir();
        let cfg = OracleConfig {
            valkey_bin_dir: Some(bin_dir),
            preload_shim_dir: Some(shim_dir),
            verify_snapshots: true,
            enabled_plugins: Vec::new(),
        };
        Some(
            check_run_dir(dir.path(), &cfg, &PluginRegistry::new())
                .expect("check_run_dir (live) returned OracleError"),
        )
    }
}

fn write_raw(path: &Path, bytes: &[u8]) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn write_jsonl<T: Serialize>(path: &Path, records: &[T], skip_empty: bool) {
    if skip_empty && records.is_empty() {
        return;
    }
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    let mut f = File::create(path).unwrap();
    for rec in records {
        writeln!(f, "{}", serde_json::to_string(rec).unwrap()).unwrap();
    }
}
