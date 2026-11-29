// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! End-to-end integration tests exercising `dst_oracle::check_run_dir`, the `dst-oracle` CLI,
//! all 6 Valkey data types, multi-DB, semantic error replies, Blind Spots #1–#5, Findings
//! #8/#12/#16, custom `FeaturePlugin`s, and live `valkey-server` snapshot verification.

use dst_oracle::clock::SHADOW_EPOCH_MS;
use dst_oracle::plugin::{
    CheckContext, FeaturePlugin, Invariant, InvariantCategory, PluginRegistry, Violation,
    ViolationSink,
};
use dst_oracle::snapshot_verifier::{
    resolve_verifier_bins, SnapshotVerifierBins, VERIFY_FIXED_REALTIME_MS,
};
use dst_oracle::{check_run_dir, CheckReport, OracleConfig};
use dst_schema::{
    AofAnchor, BootMode, BootstrapSpec, ByteStr, ClientHistoryRecord, ClientNodeEndpoint,
    ClientOutcome, CrashPolicy, DirectorTraceRecord, DurableFileEntry, FaultSchedule, InitialRole,
    LifecycleEvent, MutateCause, MutateRecord, NodeRole, NodeRoleHint, NodeSampleRecord,
    NodeTracePayload, NodeTraceRecord, PreExecErrorRules, PreloadHashTagMode, PreloadSpec,
    QuiesceEnvelope, RedirectMode, RedirectPolicy, ReplAnchor, RespValue, ServerNodeSpec,
    SideEffectKind, SideEffectRecord, SimDiskEndpointSpec, SimDiskEventRecord, SimDiskOp,
    SimDiskPhase, SubOpRecord, SupervisorEventKind, SupervisorEventRecord, TopologyMode,
    TopologySpec, TraceAofState, TrackingInvalidationMode, WorkloadSpec, WorkloadTiming,
    SCHEMA_VERSION_V1,
};
use sha2::{Digest, Sha256};
use sim_client::resp::{encode_command, RespDecoder};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::{Builder, TempDir};

const ZERO_REPLID: &str = "0000000000000000000000000000000000000000";
const REPLID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn bs(s: &str) -> ByteStr {
    ByteStr::from(s)
}

fn bulk(s: &str) -> RespValue {
    RespValue::Bulk { val: bs(s) }
}

fn status_ok() -> RespValue {
    RespValue::Status { val: bs("OK") }
}

fn resp_int(v: i64) -> RespValue {
    RespValue::Int { val: v }
}

fn resp_err(code: &str, msg: &str) -> RespValue {
    RespValue::Error {
        code: code.to_owned(),
        val: bs(msg),
    }
}

fn resp_array(elements: Vec<RespValue>) -> RespValue {
    RespValue::Array { elements }
}

fn encode_aof_cmd(argv: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_command(argv, &mut out);
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Helper builder that writes schema-valid v1 run directories for `check_run_dir`.
struct SyntheticRunBuilder {
    dir: TempDir,
    workload: WorkloadSpec,
    schedule: FaultSchedule,
    client_ops: Vec<ClientHistoryRecord>,
    node_traces: BTreeMap<String, Vec<NodeTraceRecord>>,
    simdisk_events: Vec<SimDiskEventRecord>,
    side_effects: Vec<SideEffectRecord>,
    node_samples: Vec<NodeSampleRecord>,
    supervisor_events: Vec<SupervisorEventRecord>,
    director_trace: Vec<DirectorTraceRecord>,
    next_op_id: u64,
    next_wire_seq: BTreeMap<String, u64>,
    next_node_seq: BTreeMap<(String, u32), u64>,
    next_disk_seq: u64,
    next_se_seq: u64,
    next_sample_seq: u64,
    repl_off: i64,
}

impl SyntheticRunBuilder {
    fn new(appendonly: bool, appendfsync: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let mut valkey_config = BTreeMap::new();
        valkey_config.insert(
            "appendonly".into(),
            vec![if appendonly { "yes" } else { "no" }.into()],
        );
        valkey_config.insert("appendfsync".into(), vec![appendfsync.into()]);
        valkey_config.insert("databases".into(), vec!["16".into()]);

        let workload = WorkloadSpec {
            schema_version: SCHEMA_VERSION_V1,
            seed: 42,
            suite: "command_families".into(),
            timing: WorkloadTiming {
                start_ms: 0,
                fault_start_ms: 2500,
                fault_stop_ms: 5000,
                stop_time_ms: 8000,
                drain_lead_ms: 500,
                op_timeout_ms: 1000,
                no_quiesce: false,
            },
            nodes: vec![ClientNodeEndpoint {
                node_id: "n1".into(),
                ip: "11.0.0.1".into(),
                port: 6379,
                role_hint: NodeRoleHint::Primary,
            }],
            bootstrap: BootstrapSpec {
                ready_timeout_ms: 5000,
                wait_repl_connected: false,
                wait_cluster_ok: false,
                init_commands: vec![],
            },
            preload: PreloadSpec {
                enabled: false,
                target_node: "n1".into(),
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
            explicit_worker_ops: Some(vec![dst_schema::ExplicitWorkerScript {
                worker_id: 0,
                target_node: "n1".into(),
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
            seed: 42,
            scenario: "command_families".into(),
            topology: TopologySpec {
                mode: TopologyMode::Standalone,
                switch_latency_us: 100,
                simdisk: SimDiskEndpointSpec {
                    ip: "11.0.0.100".into(),
                    data_port: 19001,
                    ctrl_port: 19002,
                },
                client_ip: "11.0.0.10".into(),
                nodes: vec![ServerNodeSpec {
                    node_id: "n1".into(),
                    ip: "11.0.0.1".into(),
                    port: 6379,
                    cluster_bus_port: None,
                    bandwidth_mbps: 1000,
                    initial_role: InitialRole::Primary,
                    initial_primary_node: None,
                    initial_slots: None,
                    simdisk_enabled: true,
                    auto_restart_ms: Some(100),
                    valkey_config,
                }],
            },
            quiesce: QuiesceEnvelope {
                fault_start_ms: 2500,
                fault_stop_ms: 5000,
                settle_ms: 500,
                quiesce_lead_ms: 200,
                liveness_bound_ms: 1000,
                liveness_sustain_ms: 500,
                stop_time_ms: 8000,
                no_quiesce: false,
            },
            expected_violations: vec![],
            sometimes_assertions: vec![],
            atoms: vec![],
        };

        Self {
            dir,
            workload,
            schedule,
            client_ops: Vec::new(),
            node_traces: BTreeMap::new(),
            simdisk_events: Vec::new(),
            side_effects: Vec::new(),
            node_samples: Vec::new(),
            supervisor_events: Vec::new(),
            director_trace: Vec::new(),
            next_op_id: 1,
            next_wire_seq: BTreeMap::new(),
            next_node_seq: BTreeMap::new(),
            next_disk_seq: 1,
            next_se_seq: 1,
            next_sample_seq: 1,
            repl_off: 0,
        }
    }

    fn set_node_conf(&mut self, key: &str, val: &str) {
        self.schedule.topology.nodes[0]
            .valkey_config
            .insert(key.to_owned(), vec![val.to_owned()]);
    }

    fn alloc_wire_seq(&mut self, conn_id: &str) -> u64 {
        let e = self.next_wire_seq.entry(conn_id.to_owned()).or_insert(1);
        let cur = *e;
        *e += 1;
        cur
    }

    fn alloc_node_seq(&mut self, node_id: &str, boot_id: u32) -> u64 {
        let e = self
            .next_node_seq
            .entry((node_id.to_owned(), boot_id))
            .or_insert(1);
        let cur = *e;
        *e += 1;
        cur
    }

    fn push_boot(
        &mut self,
        node_id: &str,
        boot_id: u32,
        t_us: u64,
        mode: BootMode,
        aof_state: TraceAofState,
        aof_base_file: Option<&str>,
    ) {
        let seq = self.alloc_node_seq(node_id, boot_id);
        let wall_ms = SHADOW_EPOCH_MS + (t_us / 1_000) as i64;
        self.node_traces
            .entry(node_id.to_owned())
            .or_default()
            .push(NodeTraceRecord {
                node_id: node_id.to_owned(),
                boot_id,
                seq,
                t_us,
                wall_ms,
                payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                    schema_version: Some(SCHEMA_VERSION_V1),
                    mode,
                    run_id: format!("run-{node_id}-b{boot_id}"),
                    role: NodeRole::Primary,
                    aof_state,
                    replid: REPLID_A.to_owned(),
                    repl_offset: self.repl_off,
                    replid2: ZERO_REPLID.to_owned(),
                    second_replid_offset: -1,
                    aof_base_file: aof_base_file.map(str::to_owned),
                    aof_incr_files: vec![],
                }),
            });
    }

    #[allow(clippy::too_many_arguments)]
    fn push_write_op(
        &mut self,
        node_id: &str,
        boot_id: u32,
        conn_id: &str,
        db: u32,
        cmd: &str,
        args: &[&str],
        prop_argv: Option<&[&str]>,
        reply: RespValue,
        invoke_us: u64,
        exec_us: u64,
        complete_us: u64,
        aof: Option<AofAnchor>,
    ) -> u64 {
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        let wseq = self.alloc_wire_seq(conn_id);
        let seq = self.alloc_node_seq(node_id, boot_id);
        let wall_ms = SHADOW_EPOCH_MS + (exec_us / 1_000) as i64;

        let argv_bs: Vec<ByteStr> = match prop_argv {
            Some(p) => p.iter().map(|s| bs(s)).collect(),
            None => std::iter::once(bs(cmd))
                .chain(args.iter().map(|s| bs(s)))
                .collect(),
        };

        self.repl_off += 40;
        self.node_traces
            .entry(node_id.to_owned())
            .or_default()
            .push(NodeTraceRecord {
                node_id: node_id.to_owned(),
                boot_id,
                seq,
                t_us: exec_us,
                wall_ms,
                payload: NodeTracePayload::Mutate(MutateRecord {
                    conn_id: Some(conn_id.to_owned()),
                    wire_seq: Some(wseq),
                    tx_index: 0,
                    cause: MutateCause::Client,
                    db: db as i32,
                    slot: -1,
                    argv: argv_bs,
                    aof,
                    repl: Some(ReplAnchor {
                        replid: REPLID_A.to_owned(),
                        end_off: self.repl_off,
                    }),
                    migration_job: None,
                }),
            });

        self.client_ops.push(ClientHistoryRecord {
            op_id,
            attempt: 1,
            worker_id: 0,
            pipe_id: None,
            target_node: node_id.to_owned(),
            conn_id: conn_id.to_owned(),
            wire_seq: Some(wseq),
            slot: None,
            db,
            cmd: bs(cmd),
            args: args.iter().map(|s| bs(s)).collect(),
            sub_ops: None,
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(reply),
            invoke_us,
            complete_us: Some(complete_us),
            disconnect_us: None,
        });

        op_id
    }

    #[allow(clippy::too_many_arguments)]
    fn push_unpinned_op(
        &mut self,
        node_id: &str,
        conn_id: &str,
        db: u32,
        cmd: &str,
        args: &[&str],
        outcome: ClientOutcome,
        reply: Option<RespValue>,
        error: Option<&str>,
        invoke_us: u64,
        complete_us: Option<u64>,
    ) -> u64 {
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        let wseq = self.alloc_wire_seq(conn_id);
        self.client_ops.push(ClientHistoryRecord {
            op_id,
            attempt: 1,
            worker_id: 0,
            pipe_id: None,
            target_node: node_id.to_owned(),
            conn_id: conn_id.to_owned(),
            wire_seq: Some(wseq),
            slot: None,
            db,
            cmd: bs(cmd),
            args: args.iter().map(|s| bs(s)).collect(),
            sub_ops: None,
            outcome,
            error: error.map(str::to_owned),
            reply,
            invoke_us,
            complete_us,
            disconnect_us: None,
        });
        op_id
    }

    #[allow(clippy::too_many_arguments)]
    fn push_multi_op(
        &mut self,
        node_id: &str,
        boot_id: u32,
        conn_id: &str,
        db: u32,
        sub_cmds: &[(&str, &[&str])],
        mutated_indices: &[usize],
        reply: RespValue,
        invoke_us: u64,
        exec_us: u64,
        complete_us: u64,
    ) -> u64 {
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        let _multi_wseq = self.alloc_wire_seq(conn_id);
        let mut sub_ops = Vec::new();
        for &(scmd, sargs) in sub_cmds {
            let sw = self.alloc_wire_seq(conn_id);
            sub_ops.push(SubOpRecord {
                wire_seq: sw,
                cmd: bs(scmd),
                args: sargs.iter().map(|s| bs(s)).collect(),
                slot: None,
                queue_reply: Some(RespValue::Status { val: bs("QUEUED") }),
            });
        }
        let exec_wseq = self.alloc_wire_seq(conn_id);

        if !mutated_indices.is_empty() {
            let wall_ms = SHADOW_EPOCH_MS + (exec_us / 1_000) as i64;
            self.repl_off += 60;
            for (tx_i, &sub_idx) in mutated_indices.iter().enumerate() {
                let (scmd, sargs) = sub_cmds[sub_idx];
                let seq = self.alloc_node_seq(node_id, boot_id);
                let argv: Vec<ByteStr> = std::iter::once(bs(scmd))
                    .chain(sargs.iter().map(|s| bs(s)))
                    .collect();
                self.node_traces
                    .entry(node_id.to_owned())
                    .or_default()
                    .push(NodeTraceRecord {
                        node_id: node_id.to_owned(),
                        boot_id,
                        seq,
                        t_us: exec_us,
                        wall_ms,
                        payload: NodeTracePayload::Mutate(MutateRecord {
                            conn_id: Some(conn_id.to_owned()),
                            wire_seq: Some(exec_wseq),
                            tx_index: tx_i as u32,
                            cause: MutateCause::Client,
                            db: db as i32,
                            slot: -1,
                            argv,
                            aof: None,
                            repl: Some(ReplAnchor {
                                replid: REPLID_A.to_owned(),
                                end_off: self.repl_off,
                            }),
                            migration_job: None,
                        }),
                    });
            }
        }

        self.client_ops.push(ClientHistoryRecord {
            op_id,
            attempt: 1,
            worker_id: 0,
            pipe_id: None,
            target_node: node_id.to_owned(),
            conn_id: conn_id.to_owned(),
            wire_seq: Some(exec_wseq),
            slot: None,
            db,
            cmd: bs("MULTI"),
            args: vec![],
            sub_ops: Some(sub_ops),
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(reply),
            invoke_us,
            complete_us: Some(complete_us),
            disconnect_us: None,
        });

        op_id
    }

    fn push_disk_event(&mut self, mut ev: SimDiskEventRecord) {
        ev.seq = self.next_disk_seq;
        self.next_disk_seq += 1;
        self.simdisk_events.push(ev);
    }

    fn push_monitor(&mut self, node_id: &str, recv_us: u64, db: u32, argv: &[&str]) {
        let seq = self.next_se_seq;
        self.next_se_seq += 1;
        self.side_effects.push(SideEffectRecord {
            seq,
            recv_us,
            observer_id: "mon1".into(),
            node_id: node_id.to_owned(),
            conn_id: "mon-conn-1".into(),
            kind: SideEffectKind::Monitor {
                server_ts_raw: format!("{}.000000", 946684800 + recv_us / 1_000_000),
                db,
                client_addr: "11.0.0.10:50000".into(),
                argv: argv.iter().map(|s| bs(s)).collect(),
            },
        });
    }

    fn push_keyspace_notify(&mut self, node_id: &str, recv_us: u64, db: u32, key: &str, ev: &str) {
        let seq = self.next_se_seq;
        self.next_se_seq += 1;
        self.side_effects.push(SideEffectRecord {
            seq,
            recv_us,
            observer_id: "ps1".into(),
            node_id: node_id.to_owned(),
            conn_id: "ps-conn-1".into(),
            kind: SideEffectKind::KeyspaceNotify {
                db,
                channel: bs(&format!("__keyspace@{db}__:{key}")),
                key: bs(key),
                event: bs(ev),
            },
        });
    }

    fn push_tracking_invalidation(&mut self, node_id: &str, recv_us: u64, keys: &[&str]) {
        let seq = self.next_se_seq;
        self.next_se_seq += 1;
        self.side_effects.push(SideEffectRecord {
            seq,
            recv_us,
            observer_id: "trk1".into(),
            node_id: node_id.to_owned(),
            conn_id: "trk-conn-1".into(),
            kind: SideEffectKind::TrackingInvalidation {
                mode: TrackingInvalidationMode::Standard,
                flush: false,
                keys: Some(keys.iter().map(|s| bs(s)).collect()),
            },
        });
    }

    fn push_node_sample(&mut self, node_id: &str, t_us: u64, reachable: bool, err: Option<&str>) {
        let seq = self.next_sample_seq;
        self.next_sample_seq += 1;
        self.node_samples.push(NodeSampleRecord {
            seq,
            node_id: node_id.to_owned(),
            invoke_us: t_us.saturating_sub(50),
            t_us,
            reachable,
            error: err.map(str::to_owned),
            fields: BTreeMap::new(),
        });
    }

    fn write_to_disk(&self) -> PathBuf {
        let root = self.dir.path();
        fs::write(
            root.join("workload.json"),
            serde_json::to_string_pretty(&self.workload).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("fault_schedule.json"),
            serde_json::to_string_pretty(&self.schedule).unwrap(),
        )
        .unwrap();

        write_jsonl(&root.join("client_history.jsonl"), &self.client_ops);
        for (nid, recs) in &self.node_traces {
            let p = root.join("traces").join(nid).join("node_trace.jsonl");
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            write_jsonl(&p, recs);
        }
        if !self.simdisk_events.is_empty() {
            write_jsonl(&root.join("simdisk_history.jsonl"), &self.simdisk_events);
        }
        if !self.side_effects.is_empty() {
            write_jsonl(&root.join("side_effects.jsonl"), &self.side_effects);
        }
        if !self.node_samples.is_empty() {
            write_jsonl(&root.join("node_samples.jsonl"), &self.node_samples);
        }
        if !self.supervisor_events.is_empty() {
            write_jsonl(
                &root.join("supervisor_events.jsonl"),
                &self.supervisor_events,
            );
        }
        if !self.director_trace.is_empty() {
            write_jsonl(&root.join("director_trace.jsonl"), &self.director_trace);
        }

        root.to_path_buf()
    }

    fn check_no_snapshots(&self) -> CheckReport {
        let path = self.write_to_disk();
        let cfg = OracleConfig {
            verify_snapshots: false,
            ..Default::default()
        };
        check_run_dir(&path, &cfg, &PluginRegistry::new()).unwrap()
    }
}

fn write_jsonl<T: serde::Serialize>(path: &Path, items: &[T]) {
    let mut f = File::create(path).unwrap();
    for item in items {
        writeln!(f, "{}", serde_json::to_string(item).unwrap()).unwrap();
    }
}

fn mk_disk_ev(
    node_id: &str,
    t_us: u64,
    phase: SimDiskPhase,
    op: SimDiskOp,
    inode: Option<u64>,
    dir_inode: Option<u64>,
    path: Option<&str>,
) -> SimDiskEventRecord {
    SimDiskEventRecord {
        seq: 0,
        node_id: node_id.to_owned(),
        t_us,
        submit_us: t_us.saturating_sub(5),
        phase,
        op,
        inode,
        dir_inode,
        path: path.map(str::to_owned),
        old_path: None,
        write_off: None,
        write_len: None,
        staged_size: None,
        durable_size: None,
        errno: 0,
        crash_id: None,
        crash_policy: None,
        durable_files: None,
    }
}

fn setup_aof_dir_simdisk(
    b: &mut SyntheticRunBuilder,
    node_id: &str,
    t_us: u64,
    manifest_bytes: &[u8],
    base_bytes: &[u8],
) {
    // inode 2 = appendonlydir, inode 3 = appendonly.aof.1.base.rdb,
    // inode 4 = appendonly.aof.1.incr.aof, inode 5 = appendonly.aof.manifest
    b.push_disk_event(mk_disk_ev(
        node_id,
        t_us,
        SimDiskPhase::Complete,
        SimDiskOp::Mkdir,
        Some(2),
        Some(1),
        Some("appendonlydir"),
    ));
    let mut open_base = mk_disk_ev(
        node_id,
        t_us + 1,
        SimDiskPhase::Complete,
        SimDiskOp::Open,
        Some(3),
        Some(2),
        Some("appendonlydir/appendonly.aof.1.base.rdb"),
    );
    open_base.staged_size = Some(0);
    b.push_disk_event(open_base);

    let mut wr_base = mk_disk_ev(
        node_id,
        t_us + 2,
        SimDiskPhase::Complete,
        SimDiskOp::Write,
        Some(3),
        None,
        None,
    );
    wr_base.write_off = Some(0);
    wr_base.write_len = Some(base_bytes.len() as u64);
    wr_base.staged_size = Some(base_bytes.len() as u64);
    b.push_disk_event(wr_base);

    let mut fs_base = mk_disk_ev(
        node_id,
        t_us + 3,
        SimDiskPhase::Complete,
        SimDiskOp::Fsync,
        Some(3),
        None,
        None,
    );
    fs_base.staged_size = Some(base_bytes.len() as u64);
    fs_base.durable_size = Some(base_bytes.len() as u64);
    b.push_disk_event(fs_base);

    let mut open_incr = mk_disk_ev(
        node_id,
        t_us + 4,
        SimDiskPhase::Complete,
        SimDiskOp::Open,
        Some(4),
        Some(2),
        Some("appendonlydir/appendonly.aof.1.incr.aof"),
    );
    open_incr.staged_size = Some(0);
    b.push_disk_event(open_incr);

    let mut open_man = mk_disk_ev(
        node_id,
        t_us + 5,
        SimDiskPhase::Complete,
        SimDiskOp::Open,
        Some(5),
        Some(2),
        Some("appendonlydir/appendonly.aof.manifest"),
    );
    open_man.staged_size = Some(0);
    b.push_disk_event(open_man);

    let mut wr_man = mk_disk_ev(
        node_id,
        t_us + 6,
        SimDiskPhase::Complete,
        SimDiskOp::Write,
        Some(5),
        None,
        None,
    );
    wr_man.write_off = Some(0);
    wr_man.write_len = Some(manifest_bytes.len() as u64);
    wr_man.staged_size = Some(manifest_bytes.len() as u64);
    b.push_disk_event(wr_man);

    let mut fs_man = mk_disk_ev(
        node_id,
        t_us + 7,
        SimDiskPhase::Complete,
        SimDiskOp::Fsync,
        Some(5),
        None,
        None,
    );
    fs_man.staged_size = Some(manifest_bytes.len() as u64);
    fs_man.durable_size = Some(manifest_bytes.len() as u64);
    b.push_disk_event(fs_man);

    // Finding #3: fsync_dir uses `inode = synced_dir`, `dir_inode = parent`.
    b.push_disk_event(mk_disk_ev(
        node_id,
        t_us + 8,
        SimDiskPhase::Complete,
        SimDiskOp::FsyncDir,
        Some(2),
        Some(1),
        Some("appendonlydir"),
    ));
    b.push_disk_event(mk_disk_ev(
        node_id,
        t_us + 9,
        SimDiskPhase::Complete,
        SimDiskOp::FsyncDir,
        Some(1),
        Some(1),
        Some(""),
    ));
}

fn invariant_names(report: &CheckReport) -> BTreeSet<&'static str> {
    report.violations.iter().map(|v| v.invariant).collect()
}

// ============================================================================
// 1. All 6 data types + multi-DB + semantic -WRONGTYPE / -ERR replies
// ============================================================================

#[test]
fn all_six_types_multidb_and_semantic_errors_valid_and_mutated() {
    let mut b = SyntheticRunBuilder::new(false, "no");
    b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);

    // String
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SET",
        &["s1", "hello"],
        None,
        status_ok(),
        200,
        210,
        220,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "APPEND",
        &["s1", "_world"],
        None,
        resp_int(11),
        230,
        240,
        250,
        None,
    );
    b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "GET",
        &["s1"],
        ClientOutcome::Ok,
        Some(bulk("hello_world")),
        None,
        260,
        Some(270),
    );
    // Semantic -ERR: INCR on non-integer string
    b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "INCR",
        &["s1"],
        ClientOutcome::Ok,
        Some(resp_err(
            "ERR",
            "ERR value is not an integer or out of range",
        )),
        None,
        280,
        Some(290),
    );
    // Semantic -WRONGTYPE: LPUSH on string key
    b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "LPUSH",
        &["s1", "x"],
        ClientOutcome::Ok,
        Some(resp_err(
            "WRONGTYPE",
            "WRONGTYPE Operation against a key holding the wrong kind of value",
        )),
        None,
        300,
        Some(310),
    );

    // List
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "RPUSH",
        &["l1", "a", "b", "c"],
        None,
        resp_int(3),
        320,
        330,
        340,
        None,
    );
    b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "LRANGE",
        &["l1", "0", "-1"],
        ClientOutcome::Ok,
        Some(resp_array(vec![bulk("a"), bulk("b"), bulk("c")])),
        None,
        350,
        Some(360),
    );

    // Hash
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "HSET",
        &["h1", "f1", "v1", "f2", "10"],
        None,
        resp_int(2),
        370,
        380,
        390,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "HINCRBY",
        &["h1", "f2", "5"],
        None,
        resp_int(15),
        400,
        410,
        420,
        None,
    );
    b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "HGET",
        &["h1", "f2"],
        ClientOutcome::Ok,
        Some(bulk("15")),
        None,
        430,
        Some(440),
    );

    // Set
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SADD",
        &["set1", "m1", "m2"],
        None,
        resp_int(2),
        450,
        460,
        470,
        None,
    );
    b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "SISMEMBER",
        &["set1", "m2"],
        ClientOutcome::Ok,
        Some(resp_int(1)),
        None,
        480,
        Some(490),
    );

    // ZSet including -0.0, -inf, +inf, BYSCORE, BYLEX
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "ZADD",
        &["z1", "-inf", "a", "-0.0", "b", "0", "c", "+inf", "d"],
        None,
        resp_int(4),
        500,
        510,
        520,
        None,
    );
    b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "ZRANGE",
        &["z1", "-inf", "0", "BYSCORE"],
        ClientOutcome::Ok,
        Some(resp_array(vec![bulk("a"), bulk("b"), bulk("c")])),
        None,
        530,
        Some(540),
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "ZADD",
        &["zlex", "0", "alpha", "0", "beta", "0", "gamma"],
        None,
        resp_int(3),
        550,
        560,
        570,
        None,
    );
    b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "ZRANGE",
        &["zlex", "[alpha", "(gamma", "BYLEX"],
        ClientOutcome::Ok,
        Some(resp_array(vec![bulk("alpha"), bulk("beta")])),
        None,
        580,
        Some(590),
    );

    // Stream + consumer group + PEL + XACK
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "XADD",
        &["st1", "*", "k", "v"],
        Some(&["XADD", "st1", "1000-0", "k", "v"]),
        bulk("1000-0"),
        600,
        610,
        620,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "XGROUP",
        &["CREATE", "st1", "g1", "0"],
        None,
        status_ok(),
        630,
        640,
        650,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "XREADGROUP",
        &["GROUP", "g1", "con1", "STREAMS", "st1", ">"],
        Some(&[
            "XCLAIM",
            "st1",
            "g1",
            "con1",
            "0",
            "1000-0",
            "TIME",
            "946684800660",
            "RETRYCOUNT",
            "1",
            "FORCE",
            "JUSTID",
            "LASTID",
            "1000-0",
        ]),
        resp_array(vec![resp_array(vec![
            bulk("st1"),
            resp_array(vec![resp_array(vec![
                bulk("1000-0"),
                resp_array(vec![bulk("k"), bulk("v")]),
            ])]),
        ])]),
        660,
        670,
        680,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "XACK",
        &["st1", "g1", "1000-0"],
        None,
        resp_int(1),
        690,
        700,
        710,
        None,
    );

    // Multi-DB: COPY, MOVE, SWAPDB, FLUSHDB
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "COPY",
        &["s1", "s1_copy", "DB", "2"],
        None,
        resp_int(1),
        720,
        730,
        740,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        2,
        "MOVE",
        &["s1_copy", "3"],
        None,
        resp_int(1),
        750,
        760,
        770,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SWAPDB",
        &["3", "4"],
        None,
        status_ok(),
        780,
        790,
        800,
        None,
    );
    b.push_unpinned_op(
        "n1",
        "c1",
        4,
        "GET",
        &["s1_copy"],
        ClientOutcome::Ok,
        Some(bulk("hello_world")),
        None,
        810,
        Some(820),
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        4,
        "FLUSHDB",
        &[],
        None,
        status_ok(),
        830,
        840,
        850,
        None,
    );
    let final_get_id = b.push_unpinned_op(
        "n1",
        "c1",
        4,
        "GET",
        &["s1_copy"],
        ClientOutcome::Ok,
        Some(RespValue::Nil),
        None,
        860,
        Some(870),
    );

    let report = b.check_no_snapshots();
    assert!(
        report.ok,
        "expected 0 violations on valid 6-type/multi-DB trace, got: {:?}",
        report.violations
    );

    // Mutate final GET reply from Nil to stale value -> must trip Linearizable on final_get_id.
    let last_op = b.client_ops.last_mut().unwrap();
    last_op.reply = Some(bulk("hello_world"));
    let mutated_report = b.check_no_snapshots();
    assert!(!mutated_report.ok);
    assert_eq!(
        invariant_names(&mutated_report),
        BTreeSet::from(["Linearizable"])
    );
    assert!(mutated_report
        .violations
        .iter()
        .any(|v| v.op_id == Some(final_get_id)));

    // Restore final GET and mutate -WRONGTYPE against a valid List -> must trip Linearizable (Finding #12).
    b.client_ops.last_mut().unwrap().reply = Some(RespValue::Nil);
    let bad_wt_id = b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "LPUSH",
        &["l1", "z"],
        ClientOutcome::Ok,
        Some(resp_err(
            "WRONGTYPE",
            "WRONGTYPE Operation against a key holding the wrong kind of value",
        )),
        None,
        880,
        Some(890),
    );
    let wt_report = b.check_no_snapshots();
    assert!(!wt_report.ok);
    assert_eq!(
        invariant_names(&wt_report),
        BTreeSet::from(["Linearizable"])
    );
    assert!(wt_report
        .violations
        .iter()
        .any(|v| v.op_id == Some(bad_wt_id)));
}

// ============================================================================
// 2. Blind Spot #1: Numeric PTTL out-of-bounds
// ============================================================================

#[test]
fn pttl_numeric_out_of_bounds_fails_linearizable() {
    let mut b = SyntheticRunBuilder::new(false, "no");
    b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);

    // SET k v PX 50 at t=100_000us (wall_ms = SHADOW_EPOCH_MS + 100, exp_ms = +150).
    let exp_ms = SHADOW_EPOCH_MS + 150;
    let exp_str = exp_ms.to_string();
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SET",
        &["k", "v", "PX", "50"],
        Some(&["SET", "k", "v", "PXAT", &exp_str]),
        status_ok(),
        95_000,
        100_000,
        105_000,
        None,
    );

    // Valid PTTL at t=110_000us -> ~40ms.
    let pttl_op = b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "PTTL",
        &["k"],
        ClientOutcome::Ok,
        Some(resp_int(40)),
        None,
        108_000,
        Some(112_000),
    );

    let ok_report = b.check_no_snapshots();
    assert!(
        ok_report.ok,
        "expected valid PTTL=40 to pass, got: {:?}",
        ok_report.violations
    );

    // Mutate PTTL reply to +999999 -> must trip Linearizable!
    b.client_ops.last_mut().unwrap().reply = Some(resp_int(999_999));
    let bad_report = b.check_no_snapshots();
    assert!(!bad_report.ok);
    assert_eq!(
        invariant_names(&bad_report),
        BTreeSet::from(["Linearizable"])
    );
    assert!(bad_report
        .violations
        .iter()
        .any(|v| v.op_id == Some(pttl_op)));
}

// ============================================================================
// 3. Blind Spot #2: Lossless MONITOR (DEL/PEXPIRE/COPY/MOVE/EXEC & 8-key MGET)
// ============================================================================

#[test]
fn monitor_uncommitted_del_pexpire_copy_move_exec_fails() {
    let bad_cases: &[(&str, &[&str])] = &[
        ("DEL", &["DEL", "k1"]),
        ("PEXPIRE", &["PEXPIRE", "k1", "5000"]),
        ("COPY", &["COPY", "k1", "k2"]),
        ("MOVE", &["MOVE", "k1", "1"]),
        ("EXEC", &["EXEC"]),
    ];

    for &(label, bad_argv) in bad_cases {
        let mut b = SyntheticRunBuilder::new(false, "no");
        b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);
        b.push_write_op(
            "n1",
            1,
            "c1",
            0,
            "SET",
            &["k1", "v1"],
            None,
            status_ok(),
            200,
            210,
            220,
            None,
        );
        b.push_monitor("n1", 215, 0, &["SET", "k1", "v1"]);

        // Clean baseline passes.
        let clean = b.check_no_snapshots();
        assert!(
            clean.ok,
            "baseline failed before injecting {label}: {:?}",
            clean.violations
        );

        // Inject uncommitted/phantom MONITOR frame for `bad_argv`.
        b.push_monitor("n1", 300, 0, bad_argv);
        let bad = b.check_no_snapshots();
        assert!(
            !bad.ok,
            "expected {label} uncommitted MONITOR frame to fail"
        );
        assert_eq!(
            invariant_names(&bad),
            BTreeSet::from(["NoLostVisibility"]),
            "unexpected invariants for {label}: {:?}",
            bad.violations
        );
    }

    // Also verify MONITOR frame from a Failed pre-exec op, phantom KeyspaceNotify,
    // and phantom TrackingInvalidation all trip NoLostVisibility.
    let mut b = SyntheticRunBuilder::new(false, "no");
    b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);
    let failed_op = b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "DEL",
        &["k1"],
        ClientOutcome::Failed,
        Some(resp_err(
            "READONLY",
            "READONLY You can't write against a read only replica.",
        )),
        Some("READONLY"),
        200,
        Some(220),
    );
    b.push_monitor("n1", 215, 0, &["DEL", "k1"]);
    b.push_keyspace_notify("n1", 250, 0, "ghost_key", "set");
    b.push_tracking_invalidation("n1", 260, &["ghost_tracked"]);

    let report = b.check_no_snapshots();
    assert!(!report.ok);
    assert_eq!(
        invariant_names(&report),
        BTreeSet::from(["NoLostVisibility"])
    );
    assert_eq!(report.violations.len(), 3);
    assert!(report.violations.iter().any(|v| v.op_id == Some(failed_op)));
}

#[test]
fn monitor_8key_mget_lossless() {
    let mut b = SyntheticRunBuilder::new(false, "no");
    b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);

    let keys = ["k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7"];
    let mut t = 200u64;
    for k in keys {
        b.push_write_op(
            "n1",
            1,
            "c1",
            0,
            "SET",
            &[k, k],
            None,
            status_ok(),
            t,
            t + 5,
            t + 10,
            None,
        );
        t += 20;
    }

    // Valid MULTI/EXEC + 8-key MGET observed via MONITOR.
    b.push_multi_op(
        "n1",
        1,
        "c1",
        0,
        &[("SET", &["k0", "k0"]), ("GET", &["k1"])],
        &[0],
        resp_array(vec![status_ok(), bulk("k1")]),
        t,
        t + 5,
        t + 10,
    );
    b.push_monitor("n1", t + 8, 0, &["SET", "k0", "k0"]);
    b.push_monitor("n1", t + 9, 0, &["GET", "k1"]);
    b.push_monitor("n1", t + 10, 0, &["EXEC"]);
    t += 30;

    b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "MGET",
        &keys,
        ClientOutcome::Ok,
        Some(resp_array(keys.iter().map(|k| bulk(k)).collect())),
        None,
        t,
        Some(t + 10),
    );
    b.push_monitor(
        "n1",
        t + 5,
        0,
        &["MGET", "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7"],
    );

    let ok_report = b.check_no_snapshots();
    assert!(
        ok_report.ok,
        "expected lossless 8-key MGET + MULTI/EXEC MONITOR to pass, got: {:?}",
        ok_report.violations
    );

    // Mutate only the 8th key (`k7` -> `k999`) in MONITOR -> must trip NoLostVisibility!
    if let SideEffectKind::Monitor { ref mut argv, .. } = b.side_effects.last_mut().unwrap().kind {
        argv[8] = bs("k999");
    }
    let bad_report = b.check_no_snapshots();
    assert!(!bad_report.ok);
    assert_eq!(
        invariant_names(&bad_report),
        BTreeSet::from(["NoLostVisibility"])
    );
}

// ============================================================================
// 4. Blind Spot #3: SWAPDB-aware per-DB/per-key preload timeline
// ============================================================================

#[test]
fn preload_db0_checked_despite_flushdb_db1() {
    let manifest = b"file appendonly.aof.1.base.rdb seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\n";
    let base_rdb = b"REDIS0012\xff";
    let cmd_preload = encode_aof_cmd(&[b"SET", b"p:0", b"preloaded_value_0000"]);
    let cmd_flushdb1 = encode_aof_cmd(&[b"FLUSHDB"]);

    let mut b = SyntheticRunBuilder::new(true, "everysec");
    b.workload.preload.enabled = true;
    b.workload.preload.db = 0;
    b.workload.preload.key_prefix = "p:".into();
    b.workload.preload.key_count = 1;
    b.workload.preload.value_bytes = 20;
    b.schedule
        .expected_violations
        .push("AckedDurable".to_owned());

    setup_aof_dir_simdisk(&mut b, "n1", 10, manifest, base_rdb);
    b.push_boot(
        "n1",
        1,
        50,
        BootMode::Empty,
        TraceAofState::On,
        Some("appendonlydir/appendonly.aof.1.base.rdb"),
    );

    // Preload SET p:0 in db=0 and fsync it at t=150.
    let end1 = cmd_preload.len() as u64;
    let preload_op = b.push_write_op(
        "n1",
        1,
        "preload",
        0,
        "SET",
        &["p:0", "preloaded_value_0000"],
        None,
        status_ok(),
        100,
        110,
        120,
        Some(AofAnchor {
            file: "appendonlydir/appendonly.aof.1.incr.aof".into(),
            end_off: end1,
        }),
    );
    let mut w1 = mk_disk_ev(
        "n1",
        115,
        SimDiskPhase::Complete,
        SimDiskOp::Write,
        Some(4),
        None,
        None,
    );
    w1.write_off = Some(0);
    w1.write_len = Some(end1);
    w1.staged_size = Some(end1);
    b.push_disk_event(w1);

    let mut fs1 = mk_disk_ev(
        "n1",
        150,
        SimDiskPhase::Complete,
        SimDiskOp::Fdatasync,
        Some(4),
        None,
        None,
    );
    fs1.staged_size = Some(end1);
    fs1.durable_size = Some(end1);
    b.push_disk_event(fs1);

    // FLUSHDB on db=1 (must NOT disable db=0 preload checking!).
    let end2 = end1 + cmd_flushdb1.len() as u64;
    b.push_write_op(
        "n1",
        1,
        "c1",
        1,
        "FLUSHDB",
        &[],
        None,
        status_ok(),
        200,
        210,
        220,
        Some(AofAnchor {
            file: "appendonlydir/appendonly.aof.1.incr.aof".into(),
            end_off: end2,
        }),
    );
    let mut w2 = mk_disk_ev(
        "n1",
        215,
        SimDiskPhase::Complete,
        SimDiskOp::Write,
        Some(4),
        None,
        None,
    );
    w2.write_off = Some(end1);
    w2.write_len = Some(cmd_flushdb1.len() as u64);
    w2.staged_size = Some(end2);
    b.push_disk_event(w2);

    let mut fs2 = mk_disk_ev(
        "n1",
        250,
        SimDiskPhase::Complete,
        SimDiskOp::Fdatasync,
        Some(4),
        None,
        None,
    );
    fs2.staged_size = Some(end2);
    fs2.durable_size = Some(end2);
    b.push_disk_event(fs2);

    // Case 1: Clean final snapshot -> p:0 intact -> 0 violations.
    let mut clean_final = mk_disk_ev(
        "n1",
        400,
        SimDiskPhase::FinalSnapshot,
        SimDiskOp::FinalSnapshot,
        None,
        None,
        None,
    );
    clean_final.durable_files = Some(vec![
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.1.base.rdb".into(),
            inode: 3,
            size: base_rdb.len() as u64,
            sha256: sha256_hex(base_rdb),
        },
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.1.incr.aof".into(),
            inode: 4,
            size: end2,
            sha256: sha256_hex(&[cmd_preload.as_slice(), cmd_flushdb1.as_slice()].concat()),
        },
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.manifest".into(),
            inode: 5,
            size: manifest.len() as u64,
            sha256: sha256_hex(manifest),
        },
    ]);
    b.push_disk_event(clean_final);

    let ok_report = b.check_no_snapshots();
    assert!(
        ok_report.ok,
        "expected intact db=0 preload despite db=1 FLUSHDB to pass, got: {:?}",
        ok_report.violations
    );

    // Case 2: Sabotage crash drops incr.aof back to 0 bytes (losing p:0) even with FLUSHDB on db=1
    // and even if a LATE FLUSHALL occurs in boot 2!
    b.simdisk_events.pop();
    let mut crash_ev = mk_disk_ev(
        "n1",
        300,
        SimDiskPhase::Crash,
        SimDiskOp::Crash,
        None,
        None,
        None,
    );
    crash_ev.crash_id = Some(1);
    crash_ev.crash_policy = Some(CrashPolicy::SabotageDropDurableBytes { max_bytes: 1024 });
    crash_ev.durable_files = Some(vec![
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.1.base.rdb".into(),
            inode: 3,
            size: base_rdb.len() as u64,
            sha256: sha256_hex(base_rdb),
        },
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.1.incr.aof".into(),
            inode: 4,
            size: 0,
            sha256: sha256_hex(&[]),
        },
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.manifest".into(),
            inode: 5,
            size: manifest.len() as u64,
            sha256: sha256_hex(manifest),
        },
    ]);
    b.push_disk_event(crash_ev);

    // Late FLUSHALL in boot 2 must NOT excuse the pre-crash loss of p:0 at crash_1!
    b.push_boot(
        "n1",
        2,
        500,
        BootMode::Aof,
        TraceAofState::On,
        Some("appendonlydir/appendonly.aof.1.base.rdb"),
    );
    b.push_write_op(
        "n1",
        2,
        "c2",
        0,
        "FLUSHALL",
        &[],
        None,
        status_ok(),
        600,
        610,
        620,
        None,
    );

    let bad_report = b.check_no_snapshots();
    assert!(!bad_report.ok);
    assert!(
        bad_report
            .violations
            .iter()
            .any(|v| v.invariant == "AckedDurable" && v.op_id == Some(preload_op)),
        "expected AckedDurable violation for lost preload p:0, got: {:?}",
        bad_report.violations
    );
}

#[test]
fn preload_tracks_swapdb_permutation_across_flushdb() {
    let manifest = b"file appendonly.aof.1.base.rdb seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\n";
    let base_rdb = b"REDIS0012\xff";
    let cmd_preload = encode_aof_cmd(&[b"SET", b"p:0", b"preloaded_value_0000"]);
    let cmd_swap = encode_aof_cmd(&[b"SWAPDB", b"0", b"1"]);
    let cmd_flush0 = encode_aof_cmd(&[b"FLUSHDB"]);

    let mut b = SyntheticRunBuilder::new(true, "everysec");
    b.workload.preload.enabled = true;
    b.workload.preload.db = 0;
    b.workload.preload.key_prefix = "p:".into();
    b.workload.preload.key_count = 1;
    b.workload.preload.value_bytes = 20;

    setup_aof_dir_simdisk(&mut b, "n1", 10, manifest, base_rdb);
    b.push_boot(
        "n1",
        1,
        50,
        BootMode::Empty,
        TraceAofState::On,
        Some("appendonlydir/appendonly.aof.1.base.rdb"),
    );

    let e1 = cmd_preload.len() as u64;
    b.push_write_op(
        "n1",
        1,
        "preload",
        0,
        "SET",
        &["p:0", "preloaded_value_0000"],
        None,
        status_ok(),
        100,
        110,
        120,
        Some(AofAnchor {
            file: "appendonlydir/appendonly.aof.1.incr.aof".into(),
            end_off: e1,
        }),
    );

    // SWAPDB 0 1 moves p:0 into db=1; subsequent FLUSHDB on db=0 leaves p:0 intact in db=1.
    let e2 = e1 + cmd_swap.len() as u64;
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SWAPDB",
        &["0", "1"],
        None,
        status_ok(),
        150,
        160,
        170,
        Some(AofAnchor {
            file: "appendonlydir/appendonly.aof.1.incr.aof".into(),
            end_off: e2,
        }),
    );

    let e3 = e2 + cmd_flush0.len() as u64;
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "FLUSHDB",
        &[],
        None,
        status_ok(),
        200,
        210,
        220,
        Some(AofAnchor {
            file: "appendonlydir/appendonly.aof.1.incr.aof".into(),
            end_off: e3,
        }),
    );

    let all_incr = [
        cmd_preload.as_slice(),
        cmd_swap.as_slice(),
        cmd_flush0.as_slice(),
    ]
    .concat();
    let mut wr = mk_disk_ev(
        "n1",
        230,
        SimDiskPhase::Complete,
        SimDiskOp::Write,
        Some(4),
        None,
        None,
    );
    wr.write_off = Some(0);
    wr.write_len = Some(e3);
    wr.staged_size = Some(e3);
    b.push_disk_event(wr);

    let mut fs = mk_disk_ev(
        "n1",
        240,
        SimDiskPhase::Complete,
        SimDiskOp::Fdatasync,
        Some(4),
        None,
        None,
    );
    fs.staged_size = Some(e3);
    fs.durable_size = Some(e3);
    b.push_disk_event(fs);

    let mut fin = mk_disk_ev(
        "n1",
        300,
        SimDiskPhase::FinalSnapshot,
        SimDiskOp::FinalSnapshot,
        None,
        None,
        None,
    );
    fin.durable_files = Some(vec![
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.1.base.rdb".into(),
            inode: 3,
            size: base_rdb.len() as u64,
            sha256: sha256_hex(base_rdb),
        },
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.1.incr.aof".into(),
            inode: 4,
            size: e3,
            sha256: sha256_hex(&all_incr),
        },
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.manifest".into(),
            inode: 5,
            size: manifest.len() as u64,
            sha256: sha256_hex(manifest),
        },
    ]);
    b.push_disk_event(fin);

    let report = b.check_no_snapshots();
    assert!(
        report.ok,
        "expected SWAPDB 0 1 + FLUSHDB 0 to keep p:0 intact in db=1, got: {:?}",
        report.violations
    );
}

// ============================================================================
// 5. Blind Spot #4: CLI exits with code 2 when valkey-check-aof is missing
// ============================================================================

#[test]
fn missing_check_tool_returns_exit_2() {
    let mut b = SyntheticRunBuilder::new(false, "no");
    b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);
    let run_dir = b.write_to_disk();

    let fake_bins = TempDir::new().unwrap();
    let fake_shims = TempDir::new().unwrap();
    for name in ["valkey-server", "valkey-check-rdb"] {
        let p = fake_bins.path().join(name);
        fs::write(&p, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(fake_shims.path().join("libsimfaults_preload.so"), b"elf").unwrap();

    let oracle_bin = env!("CARGO_BIN_EXE_dst-oracle");
    let output = Command::new(oracle_bin)
        .args(["check"])
        .arg(&run_dir)
        .arg("--valkey-bin-dir")
        .arg(fake_bins.path())
        .arg("--preload-shim-dir")
        .arg(fake_shims.path())
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(2),
        "expected exit code 2 when valkey-check-aof is missing; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("valkey-check-aof"),
        "expected missing valkey-check-aof error, got: {stderr}"
    );

    // Unknown --plugin also exits with code 2.
    let unknown_plugin_out = Command::new(oracle_bin)
        .args(["check"])
        .arg(&run_dir)
        .arg("--valkey-bin-dir")
        .arg(fake_bins.path())
        .args(["--plugin", "nonexistent_plugin"])
        .output()
        .unwrap();
    assert_eq!(unknown_plugin_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&unknown_plugin_out.stderr).contains("nonexistent_plugin"));

    // project-lean CLI subcommand emits valid NDJSON ProtocolEvents.
    let proto_out = fake_bins.path().join("protocol_events.jsonl");
    let proj_status = Command::new(oracle_bin)
        .args(["project-lean", "--run-dir"])
        .arg(&run_dir)
        .arg("--out")
        .arg(&proto_out)
        .status()
        .unwrap();
    assert!(proj_status.success());
    let lines = fs::read_to_string(&proto_out).unwrap();
    assert!(!lines.trim().is_empty());
    for line in lines.lines() {
        let _: dst_schema::ProtocolEvent = serde_json::from_str(line).unwrap();
    }
}

// ============================================================================
// 6. Blind Spot #5: Phantom client DEL vs Internal eviction DEL under maxmemory
// ============================================================================

#[test]
fn phantom_client_del_under_maxmemory_fails_linearizable() {
    let mut b = SyntheticRunBuilder::new(false, "no");
    b.set_node_conf("maxmemory", "1048576");
    b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SET",
        &["k1", "v1"],
        None,
        status_ok(),
        200,
        210,
        220,
        None,
    );

    // Inject an unmatched `cause: Client` DEL k1 with no matching client_op despite maxmemory > 0.
    let seq = b.alloc_node_seq("n1", 1);
    b.node_traces.get_mut("n1").unwrap().push(NodeTraceRecord {
        node_id: "n1".into(),
        boot_id: 1,
        seq,
        t_us: 300,
        wall_ms: SHADOW_EPOCH_MS,
        payload: NodeTracePayload::Mutate(MutateRecord {
            conn_id: Some("phantom-conn".into()),
            wire_seq: Some(99),
            tx_index: 0,
            cause: MutateCause::Client,
            db: 0,
            slot: -1,
            argv: vec![bs("DEL"), bs("k1")],
            aof: None,
            repl: None,
            migration_job: None,
        }),
    });

    let report = b.check_no_snapshots();
    assert!(!report.ok);
    assert_eq!(invariant_names(&report), BTreeSet::from(["Linearizable"]));
}

#[test]
fn internal_eviction_del_passes() {
    let mut b = SyntheticRunBuilder::new(false, "no");
    b.set_node_conf("maxmemory", "1048576");
    b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SET",
        &["k1", "v1"],
        None,
        status_ok(),
        200,
        210,
        220,
        None,
    );

    // Legitimate server-side eviction DEL (`cause: Internal`, `conn_id: None`, `wire_seq: None`).
    let seq = b.alloc_node_seq("n1", 1);
    b.node_traces.get_mut("n1").unwrap().push(NodeTraceRecord {
        node_id: "n1".into(),
        boot_id: 1,
        seq,
        t_us: 300,
        wall_ms: SHADOW_EPOCH_MS,
        payload: NodeTracePayload::Mutate(MutateRecord {
            conn_id: None,
            wire_seq: None,
            tx_index: 0,
            cause: MutateCause::Internal,
            db: 0,
            slot: -1,
            argv: vec![bs("DEL"), bs("k1")],
            aof: None,
            repl: None,
            migration_job: None,
        }),
    });
    b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "GET",
        &["k1"],
        ClientOutcome::Ok,
        Some(RespValue::Nil),
        None,
        350,
        Some(360),
    );

    let report = b.check_no_snapshots();
    assert!(
        report.ok,
        "expected internal maxmemory eviction DEL to pass, got: {:?}",
        report.violations
    );
}

// ============================================================================
// 7. Finding #16: WAITAOF local durability before fdatasync trips WaitDurability
// ============================================================================

#[test]
fn waitaof_local_unfsynced_fails_wait_durability() {
    let manifest = b"file appendonly.aof.1.base.rdb seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\n";
    let base_rdb = b"REDIS0012\xff";
    let cmd_set = encode_aof_cmd(&[b"SET", b"wkey", b"wval"]);
    let end1 = cmd_set.len() as u64;

    let mut b = SyntheticRunBuilder::new(true, "everysec");
    setup_aof_dir_simdisk(&mut b, "n1", 10, manifest, base_rdb);
    b.push_boot(
        "n1",
        1,
        50,
        BootMode::Empty,
        TraceAofState::On,
        Some("appendonlydir/appendonly.aof.1.base.rdb"),
    );

    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SET",
        &["wkey", "wval"],
        None,
        status_ok(),
        100,
        110,
        120,
        Some(AofAnchor {
            file: "appendonlydir/appendonly.aof.1.incr.aof".into(),
            end_off: end1,
        }),
    );

    let mut wr = mk_disk_ev(
        "n1",
        115,
        SimDiskPhase::Complete,
        SimDiskOp::Write,
        Some(4),
        None,
        None,
    );
    wr.write_off = Some(0);
    wr.write_len = Some(end1);
    wr.staged_size = Some(end1);
    b.push_disk_event(wr);

    // Local fdatasync completes at t = 500.
    let mut fs = mk_disk_ev(
        "n1",
        500,
        SimDiskPhase::Complete,
        SimDiskOp::Fdatasync,
        Some(4),
        None,
        None,
    );
    fs.staged_size = Some(end1);
    fs.durable_size = Some(end1);
    b.push_disk_event(fs);

    // Buggy WAITAOF completes at t = 400 (< 500!) claiming [1, 0].
    let wait_op = b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "WAITAOF",
        &["1", "0", "1000"],
        ClientOutcome::Ok,
        Some(resp_array(vec![resp_int(1), resp_int(0)])),
        None,
        200,
        Some(400),
    );

    let bad_report = b.check_no_snapshots();
    assert!(!bad_report.ok);
    assert_eq!(
        invariant_names(&bad_report),
        BTreeSet::from(["WaitDurability"])
    );
    assert!(bad_report
        .violations
        .iter()
        .any(|v| v.op_id == Some(wait_op)));

    // Fix WAITAOF completion time to t = 500 (== durable_us) -> passes with 0 violations!
    b.client_ops.last_mut().unwrap().complete_us = Some(500);
    let ok_report = b.check_no_snapshots();
    assert!(
        ok_report.ok,
        "expected WAITAOF completing at fdatasync time to pass, got: {:?}",
        ok_report.violations
    );
}

// ============================================================================
// 8. Finding #8: Uncorroborated SelfExit trips ProcessCrash while EIO exit is excused
// ============================================================================

#[test]
fn uncorroborated_self_exit_fails_process_crash_while_eio_exit_excused() {
    // Case A: Uncorroborated exit(1) -> trips ProcessCrash.
    let mut b = SyntheticRunBuilder::new(false, "no");
    b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);
    b.supervisor_events.push(SupervisorEventRecord {
        t_us: 50,
        node_id: "n1".into(),
        boot_id: 1,
        event: SupervisorEventKind::BootSpawn,
        pid: 1001,
        expected: true,
        exit_code: None,
        signal: None,
        crash_id: None,
    });
    b.supervisor_events.push(SupervisorEventRecord {
        t_us: 500,
        node_id: "n1".into(),
        boot_id: 1,
        event: SupervisorEventKind::SelfExit,
        pid: 1001,
        expected: false,
        exit_code: Some(1),
        signal: None,
        crash_id: None,
    });

    let bad = b.check_no_snapshots();
    assert!(!bad.ok);
    assert_eq!(invariant_names(&bad), BTreeSet::from(["ProcessCrash"]));

    // Case B: Same boot_id=1 has an injected EIO (errno=5) at t=450 -> excused!
    let mut eio_ev = mk_disk_ev(
        "n1",
        450,
        SimDiskPhase::Complete,
        SimDiskOp::Fdatasync,
        Some(4),
        None,
        Some("appendonlydir/appendonly.aof.1.incr.aof"),
    );
    eio_ev.errno = 5; // EIO
    b.push_disk_event(eio_ev);

    let excused = b.check_no_snapshots();
    assert!(
        excused.ok,
        "expected EIO-corroborated exit(1) on same boot to pass, got: {:?}",
        excused.violations
    );

    // Case C: boot_id=2 exits with exit(1) with NO EIO on boot_id=2 (Stock Bug 2 reboot!) -> trips ProcessCrash!
    b.supervisor_events.push(SupervisorEventRecord {
        t_us: 600,
        node_id: "n1".into(),
        boot_id: 2,
        event: SupervisorEventKind::BootSpawn,
        pid: 1002,
        expected: true,
        exit_code: None,
        signal: None,
        crash_id: None,
    });
    b.supervisor_events.push(SupervisorEventRecord {
        t_us: 700,
        node_id: "n1".into(),
        boot_id: 2,
        event: SupervisorEventKind::SelfExit,
        pid: 1002,
        expected: false,
        exit_code: Some(1),
        signal: None,
        crash_id: None,
    });

    let boot2_bad = b.check_no_snapshots();
    assert!(!boot2_bad.ok);
    assert_eq!(
        invariant_names(&boot2_bad),
        BTreeSet::from(["ProcessCrash"])
    );
}

// ============================================================================
// 9. RecoveryLiveness (permanent stall under no_quiesce) + Custom FeaturePlugin
// ============================================================================

struct DummyPluginInvariant;
impl Invariant for DummyPluginInvariant {
    fn name(&self) -> &'static str {
        "DummyCustomSafety"
    }
    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }
    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        if ctx.client_ops.is_empty() {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: "dummy plugin observed zero client ops".to_owned(),
                node_id: None,
                op_id: None,
                eu_id: None,
                evidence: serde_json::json!({}),
            });
        }
    }
}

struct DummyFeaturePlugin;
impl FeaturePlugin for DummyFeaturePlugin {
    fn plugin_id(&self) -> &'static str {
        "dummy_plugin"
    }
    fn invariants(&self) -> Vec<Box<dyn Invariant>> {
        vec![Box::new(DummyPluginInvariant)]
    }
    fn reachability_counters(&self, ctx: &CheckContext<'_>) -> BTreeMap<String, u64> {
        BTreeMap::from([("dummy_nodes".to_owned(), ctx.nodes.len() as u64)])
    }
}

#[test]
fn permanent_stall_trips_recovery_liveness_and_plugin_registry_runs() {
    let mut b = SyntheticRunBuilder::new(false, "no");
    b.schedule.quiesce.no_quiesce = true;
    b.workload.timing.no_quiesce = true;
    b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);
    // Node remains unreachable across [fault_stop_ms + liveness_bound_ms = 6_000_000us, 8_000_000us].
    b.push_node_sample("n1", 6_500_000, false, Some("timeout"));
    b.push_node_sample("n1", 7_500_000, false, Some("timeout"));

    let path = b.write_to_disk();
    let mut registry = PluginRegistry::new();
    registry.register(Box::new(DummyFeaturePlugin));

    let cfg = OracleConfig {
        verify_snapshots: false,
        enabled_plugins: vec!["dummy_plugin".into()],
        ..Default::default()
    };
    let report = check_run_dir(&path, &cfg, &registry).unwrap();
    assert!(!report.ok);
    assert_eq!(
        invariant_names(&report),
        BTreeSet::from(["RecoveryLiveness", "DummyCustomSafety"])
    );
    assert_eq!(report.stats.liveness_violations, 1);
    assert_eq!(report.stats.safety_violations, 1);
    assert_eq!(report.reachability.get("dummy_nodes"), Some(&1));
}

// ============================================================================
// 10. Live real-server snapshot verification (AOF-only, RDB-only, Hybrid AOF+RDB)
// ============================================================================

fn locate_live_bins() -> Option<SnapshotVerifierBins> {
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
    let shim_dir = std::env::var_os("SIMFAULTS_PRELOAD_DIR")
        .or_else(|| std::env::var_os("VALKEY_DST_SHIM_DIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.join("../../c/build"));
    let require = std::env::var("VALKEY_DST_REQUIRE_LIVE_BINS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    match resolve_verifier_bins(&bin_dir, &shim_dir) {
        Ok(bins) => Some(bins),
        Err(err) => {
            assert!(
                !require,
                "VALKEY_DST_REQUIRE_LIVE_BINS=1 set, but live verifier binaries are missing: {err}"
            );
            None
        }
    }
}

struct LiveChildGuard(Option<Child>);
impl Drop for LiveChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

struct LiveRespClient {
    stream: UnixStream,
    buf: Vec<u8>,
}

impl LiveRespClient {
    fn connect_with_retry(sock: &Path, child: &mut Child) -> Self {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                child.try_wait().unwrap().is_none(),
                "seed valkey-server exited early"
            );
            if let Ok(stream) = UnixStream::connect(sock) {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let mut client = Self {
                    stream,
                    buf: Vec::new(),
                };
                if matches!(
                    client.cmd(&[b"PING"]),
                    Ok(RespValue::Status { ref val }) if val.as_bytes() == b"PONG"
                ) {
                    return client;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out connecting to seed valkey-server"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn cmd(&mut self, argv: &[&[u8]]) -> Result<RespValue, String> {
        let mut out = Vec::new();
        encode_command(argv, &mut out);
        self.stream
            .write_all(&out)
            .map_err(|e| format!("write error: {e}"))?;
        let mut chunk = [0u8; 4096];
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

    fn shutdown_nosave(mut self) {
        let mut out = Vec::new();
        encode_command(&[b"SHUTDOWN", b"NOSAVE"], &mut out);
        let _ = self.stream.write_all(&out);
        let _ = self.stream.shutdown(Shutdown::Write);
    }
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &to);
        } else if ty.is_file() {
            fs::copy(entry.path(), to).unwrap();
        }
    }
}

fn seed_real_valkey_snapshot(
    bins: &SnapshotVerifierBins,
    appendonly: bool,
    rewrite_hybrid: bool,
) -> TempDir {
    let dir = Builder::new()
        .prefix("valkey-dst-live-")
        .tempdir_in("/tmp")
        .unwrap();
    let sock = dir.path().join("seed.sock");
    let log_path = dir.path().join("seed.log");
    let log_f = File::create(&log_path).unwrap();
    let log_f2 = log_f.try_clone().unwrap();

    let mut cmd = Command::new(&bins.valkey_server);
    cmd.env("LD_PRELOAD", &bins.simfaults_preload)
        .env("SIMFAULTS_FIXED_REALTIME_MS", "946684800000")
        .arg("--dir")
        .arg(dir.path())
        .args(["--port", "0", "--unixsocket"])
        .arg(&sock)
        .args([
            "--unixsocketperm",
            "700",
            "--databases",
            "16",
            "--appendonly",
            if appendonly { "yes" } else { "no" },
            "--appenddirname",
            "appendonlydir",
            "--dbfilename",
            "dump.rdb",
            "--appendfsync",
            "always",
            "--aof-use-rdb-preamble",
            if rewrite_hybrid { "yes" } else { "no" },
            "--auto-aof-rewrite-percentage",
            "0",
            "--save",
            "",
            "--loglevel",
            "warning",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_f2))
        .stderr(Stdio::from(log_f));

    let mut guard = LiveChildGuard(Some(cmd.spawn().unwrap()));
    let mut client = LiveRespClient::connect_with_retry(&sock, guard.0.as_mut().unwrap());

    // Populate all 6 data types + year-2000 PEXPIREAT + multi-DB (db=3).
    let y2k_exp = b"946684805000";
    client.cmd(&[b"SET", b"str:1", b"val_str"]).unwrap();
    client.cmd(&[b"PEXPIREAT", b"str:1", y2k_exp]).unwrap();
    client
        .cmd(&[b"RPUSH", b"list:1", b"e1", b"e2", b"e3"])
        .unwrap();
    client
        .cmd(&[b"HSET", b"hash:1", b"f1", b"v1", b"f2", b"v2"])
        .unwrap();
    client
        .cmd(&[b"SADD", b"set:1", b"m1", b"m2", b"m3"])
        .unwrap();
    client
        .cmd(&[
            b"ZADD", b"zset:1", b"-inf", b"neg", b"-0.0", b"zero", b"3.5", b"pos", b"+inf", b"top",
        ])
        .unwrap();
    client
        .cmd(&[b"XADD", b"stream:1", b"1000-0", b"k1", b"v1"])
        .unwrap();
    client
        .cmd(&[b"XADD", b"stream:1", b"1000-1", b"k2", b"v2"])
        .unwrap();
    client
        .cmd(&[b"XGROUP", b"CREATE", b"stream:1", b"g1", b"0"])
        .unwrap();
    client
        .cmd(&[
            b"XREADGROUP",
            b"GROUP",
            b"g1",
            b"c1",
            b"COUNT",
            b"1",
            b"STREAMS",
            b"stream:1",
            b">",
        ])
        .unwrap();
    client.cmd(&[b"XDEL", b"stream:1", b"1000-1"]).unwrap();
    client.cmd(&[b"SELECT", b"3"]).unwrap();
    client.cmd(&[b"SET", b"db3:k", b"db3:v"]).unwrap();
    client.cmd(&[b"PEXPIREAT", b"db3:k", y2k_exp]).unwrap();

    if rewrite_hybrid {
        client.cmd(&[b"BGREWRITEAOF"]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(RespValue::Bulk { val }) = client.cmd(&[b"INFO", b"persistence"]) {
                if val.to_lossy_string().contains("aof_rewrite_in_progress:0") {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // Write one extra post-rewrite incremental command so both base.rdb AND incr.aof carry data.
        client.cmd(&[b"SELECT", b"0"]).unwrap();
        client.cmd(&[b"SET", b"post_rw:k", b"post_rw:v"]).unwrap();
    }

    if !appendonly {
        assert!(matches!(
            client.cmd(&[b"SAVE"]).unwrap(),
            RespValue::Status { .. }
        ));
    }

    client.shutdown_nosave();
    if let Some(mut c) = guard.0.take() {
        let _ = c.wait();
    }
    let _ = fs::remove_file(&sock);
    let _ = fs::remove_file(&log_path);
    let _ = VERIFY_FIXED_REALTIME_MS;

    dir
}

fn build_matching_trace_for_live_snapshot(
    appendonly: bool,
    include_post_rw: bool,
) -> SyntheticRunBuilder {
    let mut b = SyntheticRunBuilder::new(appendonly, if appendonly { "always" } else { "no" });
    b.push_boot(
        "n1",
        1,
        100,
        BootMode::Empty,
        if appendonly {
            TraceAofState::On
        } else {
            TraceAofState::Off
        },
        None,
    );

    let y2k_exp = "946684805000";
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SET",
        &["str:1", "val_str"],
        None,
        status_ok(),
        200,
        210,
        220,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "PEXPIREAT",
        &["str:1", y2k_exp],
        None,
        resp_int(1),
        230,
        240,
        250,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "RPUSH",
        &["list:1", "e1", "e2", "e3"],
        None,
        resp_int(3),
        260,
        270,
        280,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "HSET",
        &["hash:1", "f1", "v1", "f2", "v2"],
        None,
        resp_int(2),
        290,
        300,
        310,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SADD",
        &["set:1", "m1", "m2", "m3"],
        None,
        resp_int(3),
        320,
        330,
        340,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "ZADD",
        &[
            "zset:1", "-inf", "neg", "-0.0", "zero", "3.5", "pos", "+inf", "top",
        ],
        None,
        resp_int(4),
        350,
        360,
        370,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "XADD",
        &["stream:1", "1000-0", "k1", "v1"],
        None,
        bulk("1000-0"),
        380,
        390,
        400,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "XADD",
        &["stream:1", "1000-1", "k2", "v2"],
        None,
        bulk("1000-1"),
        410,
        420,
        430,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "XGROUP",
        &["CREATE", "stream:1", "g1", "0"],
        None,
        status_ok(),
        440,
        450,
        460,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "XREADGROUP",
        &[
            "GROUP", "g1", "c1", "COUNT", "1", "STREAMS", "stream:1", ">",
        ],
        Some(&[
            "XCLAIM",
            "stream:1",
            "g1",
            "c1",
            "0",
            "1000-0",
            "TIME",
            "946684800000",
            "RETRYCOUNT",
            "1",
            "FORCE",
            "JUSTID",
            "LASTID",
            "1000-0",
        ]),
        resp_array(vec![resp_array(vec![
            bulk("stream:1"),
            resp_array(vec![resp_array(vec![
                bulk("1000-0"),
                resp_array(vec![bulk("k1"), bulk("v1")]),
            ])]),
        ])]),
        470,
        480,
        490,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "XDEL",
        &["stream:1", "1000-1"],
        None,
        resp_int(1),
        500,
        510,
        520,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        3,
        "SET",
        &["db3:k", "db3:v"],
        None,
        status_ok(),
        530,
        540,
        550,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        3,
        "PEXPIREAT",
        &["db3:k", y2k_exp],
        None,
        resp_int(1),
        560,
        570,
        580,
        None,
    );

    if include_post_rw {
        b.push_write_op(
            "n1",
            1,
            "c1",
            0,
            "SET",
            &["post_rw:k", "post_rw:v"],
            None,
            status_ok(),
            600,
            610,
            620,
            None,
        );
    }

    b
}

#[test]
fn live_real_server_snapshot_verification_aof_rdb_hybrid_and_mismatch() {
    let Some(bins) = locate_live_bins() else {
        return;
    };

    let bin_dir = bins.valkey_server.parent().unwrap().to_path_buf();
    let shim_dir = bins.simfaults_preload.parent().unwrap().to_path_buf();
    let live_cfg = OracleConfig {
        valkey_bin_dir: Some(bin_dir.clone()),
        preload_shim_dir: Some(shim_dir.clone()),
        verify_snapshots: true,
        enabled_plugins: vec![],
    };

    // 1. Verify AOF-only, RDB-only (SAVE), and Hybrid AOF+RDB (BGREWRITEAOF + post-rewrite incr).
    for (label, appendonly, rewrite_hybrid) in [
        ("aof_only", true, false),
        ("rdb_only", false, false),
        ("hybrid_aof_rdb", true, true),
    ] {
        let seeded = seed_real_valkey_snapshot(&bins, appendonly, rewrite_hybrid);
        let builder = build_matching_trace_for_live_snapshot(appendonly, rewrite_hybrid);
        let run_dir = builder.write_to_disk();
        copy_dir_all(seeded.path(), &run_dir.join("snapshots/n1/final"));

        let report = check_run_dir(&run_dir, &live_cfg, &PluginRegistry::new()).unwrap();
        assert!(
            report.ok,
            "live snapshot verification failed for mode `{label}`: {:?}",
            report.violations
        );
        assert_eq!(report.stats.snapshots_verified, 1);

        // Also verify CLI returns exit code 0 with --json on the hybrid snapshot.
        if rewrite_hybrid {
            let cli_out = Command::new(env!("CARGO_BIN_EXE_dst-oracle"))
                .args(["check"])
                .arg(&run_dir)
                .arg("--valkey-bin-dir")
                .arg(&bin_dir)
                .arg("--preload-shim-dir")
                .arg(&shim_dir)
                .arg("--json")
                .output()
                .unwrap();
            assert_eq!(
                cli_out.status.code(),
                Some(0),
                "CLI check failed: stderr={}",
                String::from_utf8_lossy(&cli_out.stderr)
            );
            let parsed: serde_json::Value = serde_json::from_slice(&cli_out.stdout).unwrap();
            assert_eq!(parsed["ok"], serde_json::Value::Bool(true));
        }
    }

    // 2. Inject a 1-key mismatch between KvModel and live valkey-server -> PersistenceIntegrity!
    let seeded_rdb = seed_real_valkey_snapshot(&bins, false, false);
    let mut bad_builder = build_matching_trace_for_live_snapshot(false, false);
    // Add an extra SET in node_trace that is NOT in dump.rdb.
    bad_builder.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SET",
        &["missing_from_rdb", "expected_val"],
        None,
        status_ok(),
        700,
        710,
        720,
        None,
    );
    let bad_run_dir = bad_builder.write_to_disk();
    copy_dir_all(seeded_rdb.path(), &bad_run_dir.join("snapshots/n1/final"));

    let bad_report = check_run_dir(&bad_run_dir, &live_cfg, &PluginRegistry::new()).unwrap();
    assert!(!bad_report.ok);
    assert_eq!(
        invariant_names(&bad_report),
        BTreeSet::from(["PersistenceIntegrity"])
    );
    assert!(bad_report
        .violations
        .iter()
        .any(|v| v.message.contains("missing_from_rdb")));
}

// ============================================================================
// 11. Additional invariant & differ coverage (1-to-1 MONITOR, HistoryIntegrity,
//     MultiAtomic, ProcessCrash stderr, AckedDurable/NoLostVisibility Part A,
//     and diff_observed_vs_expected across all 6 data types)
// ============================================================================

#[test]
fn duplicate_monitor_frame_rejected_1_to_1() {
    let mut b = SyntheticRunBuilder::new(false, "no");
    b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SET",
        &["k1", "v1"],
        None,
        status_ok(),
        200,
        210,
        220,
        None,
    );
    b.push_monitor("n1", 215, 0, &["SET", "k1", "v1"]);
    assert!(b.check_no_snapshots().ok);

    // Inject a second duplicate MONITOR frame when only one SET occurred -> must fail 1-to-1 check.
    b.push_monitor("n1", 225, 0, &["SET", "k1", "v1"]);
    let bad = b.check_no_snapshots();
    assert!(!bad.ok);
    assert_eq!(invariant_names(&bad), BTreeSet::from(["NoLostVisibility"]));
}

#[test]
fn history_integrity_multi_atomic_and_stderr_assertion() {
    // 1. Torn MGET -> MultiAtomic + stderr assertion -> ProcessCrash.
    let mut b = SyntheticRunBuilder::new(false, "no");
    b.push_boot("n1", 1, 100, BootMode::Empty, TraceAofState::Off, None);
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SET",
        &["a", "1"],
        None,
        status_ok(),
        200,
        210,
        220,
        None,
    );
    b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SET",
        &["b", "1"],
        None,
        status_ok(),
        230,
        240,
        250,
        None,
    );
    b.push_multi_op(
        "n1",
        1,
        "c1",
        0,
        &[("SET", &["a", "2"]), ("SET", &["b", "2"])],
        &[0, 1],
        resp_array(vec![status_ok(), status_ok()]),
        300,
        310,
        320,
    );
    // Torn MGET observing a="2" (post-MULTI) and b="1" (pre-MULTI) -> MultiAtomic!
    b.push_unpinned_op(
        "n1",
        "c1",
        0,
        "MGET",
        &["a", "b"],
        ClientOutcome::Ok,
        Some(resp_array(vec![bulk("2"), bulk("1")])),
        None,
        290,
        Some(330),
    );

    let run_dir = b.write_to_disk();
    fs::write(
        run_dir.join("n1.stderr"),
        "1:M 01 Jan 2000 00:00:01.000 # === ASSERTION FAILED ===\n",
    )
    .unwrap();

    // Append malformed JSONL line to client_history.jsonl -> HistoryIntegrity!
    let mut hist = fs::OpenOptions::new()
        .append(true)
        .open(run_dir.join("client_history.jsonl"))
        .unwrap();
    writeln!(hist, "{{not valid json").unwrap();

    let cfg = OracleConfig {
        verify_snapshots: false,
        ..Default::default()
    };
    let report = check_run_dir(&run_dir, &cfg, &PluginRegistry::new()).unwrap();
    assert!(!report.ok);
    assert_eq!(
        invariant_names(&report),
        BTreeSet::from(["HistoryIntegrity", "MultiAtomic", "ProcessCrash"])
    );
}

#[test]
fn acked_durable_always_and_no_lost_visibility_read_survival() {
    let manifest = b"file appendonly.aof.1.base.rdb seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\n";
    let base_rdb = b"REDIS0012\xff";
    let cmd_set = encode_aof_cmd(&[b"SET", b"k_dur", b"v_dur"]);
    let end1 = cmd_set.len() as u64;

    let mut b = SyntheticRunBuilder::new(true, "always");
    b.schedule
        .expected_violations
        .push("AckedDurable".to_owned());
    setup_aof_dir_simdisk(&mut b, "n1", 10, manifest, base_rdb);
    b.push_boot(
        "n1",
        1,
        50,
        BootMode::Empty,
        TraceAofState::On,
        Some("appendonlydir/appendonly.aof.1.base.rdb"),
    );

    let write_op = b.push_write_op(
        "n1",
        1,
        "c1",
        0,
        "SET",
        &["k_dur", "v_dur"],
        None,
        status_ok(),
        100,
        110,
        120,
        Some(AofAnchor {
            file: "appendonlydir/appendonly.aof.1.incr.aof".into(),
            end_off: end1,
        }),
    );

    let mut wr = mk_disk_ev(
        "n1",
        112,
        SimDiskPhase::Complete,
        SimDiskOp::Write,
        Some(4),
        None,
        None,
    );
    wr.write_off = Some(0);
    wr.write_len = Some(end1);
    wr.staged_size = Some(end1);
    b.push_disk_event(wr);

    let mut fs_ev = mk_disk_ev(
        "n1",
        118,
        SimDiskPhase::Complete,
        SimDiskOp::Fdatasync,
        Some(4),
        None,
        None,
    );
    fs_ev.staged_size = Some(end1);
    fs_ev.durable_size = Some(end1);
    b.push_disk_event(fs_ev);

    // Client read observes `v_dur` after fsync at t=150.
    let read_op = b.push_unpinned_op(
        "n1",
        "c2",
        0,
        "GET",
        &["k_dur"],
        ClientOutcome::Ok,
        Some(bulk("v_dur")),
        None,
        140,
        Some(150),
    );

    // Sabotage crash drops the fsynced write at t=200.
    let mut crash = mk_disk_ev(
        "n1",
        200,
        SimDiskPhase::Crash,
        SimDiskOp::Crash,
        None,
        None,
        None,
    );
    crash.crash_id = Some(1);
    crash.crash_policy = Some(CrashPolicy::SabotageDropDurableBytes { max_bytes: 512 });
    crash.durable_files = Some(vec![
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.1.base.rdb".into(),
            inode: 3,
            size: base_rdb.len() as u64,
            sha256: sha256_hex(base_rdb),
        },
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.1.incr.aof".into(),
            inode: 4,
            size: 0,
            sha256: sha256_hex(&[]),
        },
        DurableFileEntry {
            path: "appendonlydir/appendonly.aof.manifest".into(),
            inode: 5,
            size: manifest.len() as u64,
            sha256: sha256_hex(manifest),
        },
    ]);
    b.push_disk_event(crash);

    let report = b.check_no_snapshots();
    assert!(!report.ok);
    assert_eq!(
        invariant_names(&report),
        BTreeSet::from(["AckedDurable", "NoLostVisibility"])
    );
    assert!(report
        .violations
        .iter()
        .any(|v| v.invariant == "AckedDurable" && v.op_id == Some(write_op)));
    assert!(report
        .violations
        .iter()
        .any(|v| v.invariant == "NoLostVisibility" && v.op_id == Some(read_op)));
}

#[test]
fn diff_observed_vs_expected_covers_all_types_expiry_and_streams() {
    use dst_oracle::diff_observed_vs_expected;
    use dst_oracle::kv_model::{
        ConsumerGroupModel, KvState, KvValue, OrderedF64, StreamId, StreamModel, ZSetModel,
    };
    use dst_oracle::snapshot_verifier::{
        ObservedConsumerGroup, ObservedEntry, ObservedSnapshot, ObservedStream, ObservedValue,
    };
    use std::collections::VecDeque;

    let mut expected = KvState::new(4);
    expected.set_value(
        0,
        b"s".to_vec(),
        KvValue::String(b"v".to_vec()),
        Some(12345),
    );
    expected.set_value(
        0,
        b"l".to_vec(),
        KvValue::List(VecDeque::from([b"a".to_vec(), b"b".to_vec()])),
        None,
    );
    expected.set_value(
        0,
        b"h".to_vec(),
        KvValue::Hash(BTreeMap::from([(b"f".to_vec(), b"v".to_vec())])),
        None,
    );
    expected.set_value(
        0,
        b"set".to_vec(),
        KvValue::Set(BTreeSet::from([b"m".to_vec()])),
        None,
    );
    let mut z = ZSetModel::new();
    z.insert(b"zero".to_vec(), OrderedF64::new(-0.0).unwrap());
    z.insert(b"inf".to_vec(), OrderedF64::new(f64::INFINITY).unwrap());
    expected.set_value(0, b"z".to_vec(), KvValue::ZSet(z), None);

    let mut st = StreamModel::new();
    let id1 = StreamId::new(1000, 0);
    st.entries.insert(id1, vec![(b"k".to_vec(), b"v".to_vec())]);
    st.last_generated_id = id1;
    st.entries_added = 1;
    let mut cg = ConsumerGroupModel::new(id1, Some(1));
    cg.upsert_pel(id1, b"c1".to_vec(), 1000, 1);
    st.groups.insert(b"g1".to_vec(), cg);
    expected.set_value(0, b"st".to_vec(), KvValue::Stream(st), None);

    let mut db0 = BTreeMap::new();
    db0.insert(
        b"s".to_vec(),
        ObservedEntry {
            value: ObservedValue::String(b"v".to_vec()),
            expire_at_ms: Some(12345),
        },
    );
    db0.insert(
        b"l".to_vec(),
        ObservedEntry {
            value: ObservedValue::List(vec![b"a".to_vec(), b"b".to_vec()]),
            expire_at_ms: None,
        },
    );
    db0.insert(
        b"h".to_vec(),
        ObservedEntry {
            value: ObservedValue::Hash(BTreeMap::from([(b"f".to_vec(), b"v".to_vec())])),
            expire_at_ms: None,
        },
    );
    db0.insert(
        b"set".to_vec(),
        ObservedEntry {
            value: ObservedValue::Set(BTreeSet::from([b"m".to_vec()])),
            expire_at_ms: None,
        },
    );
    db0.insert(
        b"z".to_vec(),
        ObservedEntry {
            value: ObservedValue::ZSet(vec![
                (b"zero".to_vec(), 0.0),
                (b"inf".to_vec(), f64::INFINITY),
            ]),
            expire_at_ms: None,
        },
    );
    db0.insert(
        b"st".to_vec(),
        ObservedEntry {
            value: ObservedValue::Stream(ObservedStream {
                entries: vec![("1000-0".to_owned(), vec![(b"k".to_vec(), b"v".to_vec())])],
                last_generated_id: "1000-0".to_owned(),
                max_deleted_entry_id: Some("0-0".to_owned()),
                entries_added: Some(1),
                groups: BTreeMap::from([(
                    b"g1".to_vec(),
                    ObservedConsumerGroup {
                        last_delivered_id: "1000-0".to_owned(),
                        entries_read: Some(1),
                        pel_ids: BTreeSet::from(["1000-0".to_owned()]),
                        consumers: BTreeMap::from([(
                            b"c1".to_vec(),
                            BTreeSet::from(["1000-0".to_owned()]),
                        )]),
                    },
                )]),
            }),
            expire_at_ms: None,
        },
    );

    let mut observed = ObservedSnapshot {
        dbs: BTreeMap::from([(0, db0)]),
        nodes_conf: None,
        issues: vec![],
    };

    assert!(diff_observed_vs_expected(&observed, &expected).is_empty());

    // Mutate expiry on `s` and PEL on `st` -> both caught precisely.
    observed
        .dbs
        .get_mut(&0)
        .unwrap()
        .get_mut(b"s".as_slice())
        .unwrap()
        .expire_at_ms = Some(99999);
    if let ObservedValue::Stream(ref mut obs_st) = observed
        .dbs
        .get_mut(&0)
        .unwrap()
        .get_mut(b"st".as_slice())
        .unwrap()
        .value
    {
        obs_st
            .groups
            .get_mut(b"g1".as_slice())
            .unwrap()
            .pel_ids
            .clear();
    }
    let diffs = diff_observed_vs_expected(&observed, &expected);
    let kinds: BTreeSet<&'static str> = diffs.iter().map(|d| d.kind).collect();
    assert_eq!(
        kinds,
        BTreeSet::from(["expiry_mismatch", "stream_pel_mismatch"])
    );
}
