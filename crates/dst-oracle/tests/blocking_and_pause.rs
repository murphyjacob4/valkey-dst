// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! M4 unit tests and negative controls for all 8 blocking commands (`BLPOP`, `BRPOP`, `BLMOVE`,
//! `BZPOPMIN`, `BZPOPMAX`, `BZMPOP`, `XREAD BLOCK`, `XREADGROUP BLOCK`), blocking `MONITOR`
//! corroboration in `NoLostVisibility`, and `ClientPauseSafety` (`CLIENT PAUSE WRITE`/`ALL`,
//! `CLIENT UNPAUSE`, `ClockJump`/`ClockSkew`, and blocking timeout soundness).

use dst_oracle::clock::SHADOW_EPOCH_MS;
use dst_oracle::invariants::stock_invariants;
use dst_oracle::plugin::InvariantCategory;
use dst_oracle::{check_run_dir, CheckReport, OracleConfig, PluginRegistry};
use dst_schema::{
    AofAnchor, AtomTrigger, AtomWindow, BootMode, BootstrapSpec, ByteStr, ClientHistoryRecord,
    ClientNodeEndpoint, ClientOutcome, ClientTrackingMode, ClockTarget, CrashPolicy,
    DirectorEventKind, DirectorTraceRecord, DurableFileEntry, ExplicitOpStep, ExplicitWorkerScript,
    FaultAction, FaultAtom, FaultNodeRef, FaultSchedule, InitialRole, LifecycleEvent, MutateCause,
    MutateRecord, NodeRole, NodeRoleHint, NodeTracePayload, NodeTraceRecord, PreExecErrorRules,
    PreloadHashTagMode, PreloadSpec, QuiesceEnvelope, RedirectMode, RedirectPolicy,
    RespProtocolVersion, RespValue, ServerNodeSpec, SideEffectKind, SideEffectRecord,
    SimDiskEndpointSpec, SimDiskEventRecord, SimDiskOp, SimDiskPhase, SimFaultsEventKind,
    SimFaultsTraceRecord, SubOpRecord, TopologyMode, TopologySpec, TraceAofState, WorkloadSpec,
    WorkloadTiming, SCHEMA_VERSION_V1,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

const ZERO_REPLID: &str = "0000000000000000000000000000000000000000";
const REPLID_1: &str = "1111111111111111111111111111111111111111";

fn bs(s: &str) -> ByteStr {
    ByteStr::from(s)
}

fn bulk(s: &str) -> RespValue {
    RespValue::Bulk { val: bs(s) }
}

fn double(s: &str) -> RespValue {
    RespValue::Double { raw: s.to_owned() }
}

fn status_ok() -> RespValue {
    RespValue::Status { val: bs("OK") }
}

fn resp_int(val: i64) -> RespValue {
    RespValue::Int { val }
}

fn resp_array(elements: Vec<RespValue>) -> RespValue {
    RespValue::Array { elements }
}

fn resp_err(code: &str, msg: &str) -> RespValue {
    RespValue::Error {
        code: code.to_owned(),
        val: bs(msg),
    }
}

fn wall_ms(t_us: u64) -> i64 {
    SHADOW_EPOCH_MS + (t_us / 1_000) as i64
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

fn stock_cfg() -> OracleConfig {
    OracleConfig {
        valkey_bin_dir: None,
        preload_shim_dir: None,
        verify_snapshots: false,
        enabled_plugins: vec![],
    }
}

struct M4RunBuilder {
    dir: TempDir,
    workload: WorkloadSpec,
    schedule: FaultSchedule,
    client_ops: Vec<ClientHistoryRecord>,
    node_traces: Vec<NodeTraceRecord>,
    side_effects: Vec<SideEffectRecord>,
    director_trace: Vec<DirectorTraceRecord>,
    simfaults_trace: Vec<SimFaultsTraceRecord>,
    simdisk_events: Vec<SimDiskEventRecord>,
    next_op_id: u64,
    next_wire_seq: BTreeMap<String, u64>,
    next_node_seq: BTreeMap<u32, u64>,
    next_se_seq: u64,
    next_dir_seq: u64,
}

impl M4RunBuilder {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let mut cfg = BTreeMap::new();
        cfg.insert("appendonly".to_owned(), vec!["no".to_owned()]);
        cfg.insert("save".to_owned(), vec![String::new()]);
        cfg.insert("databases".to_owned(), vec!["16".to_owned()]);

        let workload = WorkloadSpec {
            schema_version: SCHEMA_VERSION_V1,
            seed: 4040,
            suite: "m4_blocking_pause_unit".to_owned(),
            timing: WorkloadTiming {
                start_ms: 1000,
                fault_start_ms: 1500,
                fault_stop_ms: 9000,
                stop_time_ms: 12_000,
                drain_lead_ms: 200,
                op_timeout_ms: 2000,
                no_quiesce: true,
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
                init_commands: vec![],
            },
            preload: PreloadSpec {
                enabled: false,
                target_node: "n1".to_owned(),
                db: 0,
                key_prefix: "pre:".to_owned(),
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

        let schedule = FaultSchedule {
            schema_version: SCHEMA_VERSION_V1,
            seed: 4040,
            scenario: "m4_unit".to_owned(),
            topology: TopologySpec {
                mode: TopologyMode::Standalone,
                switch_latency_us: 100,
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
                    simdisk_enabled: false,
                    auto_restart_ms: Some(200),
                    valkey_config: cfg,
                }],
            },
            quiesce: QuiesceEnvelope {
                fault_start_ms: 1500,
                fault_stop_ms: 9000,
                settle_ms: 400,
                quiesce_lead_ms: 300,
                liveness_bound_ms: 1000,
                liveness_sustain_ms: 500,
                stop_time_ms: 12_000,
                no_quiesce: true,
            },
            expected_violations: vec![],
            sometimes_assertions: vec![],
            atoms: vec![],
        };

        let mut b = Self {
            dir,
            workload,
            schedule,
            client_ops: vec![],
            node_traces: vec![],
            side_effects: vec![],
            director_trace: vec![],
            simfaults_trace: vec![],
            simdisk_events: vec![],
            next_op_id: 1,
            next_wire_seq: BTreeMap::new(),
            next_node_seq: BTreeMap::new(),
            next_se_seq: 1,
            next_dir_seq: 1,
        };
        b.add_boot(1, 100_000);
        b
    }

    fn alloc_node_seq(&mut self, boot_id: u32) -> u64 {
        let e = self.next_node_seq.entry(boot_id).or_insert(1);
        let s = *e;
        *e += 1;
        s
    }

    fn alloc_wire_seq(&mut self, conn_id: &str) -> u64 {
        let e = self.next_wire_seq.entry(conn_id.to_owned()).or_insert(0);
        let s = *e;
        *e += 1;
        s
    }

    fn add_boot(&mut self, boot_id: u32, t_us: u64) {
        let seq = self.alloc_node_seq(boot_id);
        self.node_traces.push(NodeTraceRecord {
            node_id: "n1".to_owned(),
            boot_id,
            seq,
            t_us,
            wall_ms: wall_ms(t_us),
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                schema_version: Some(SCHEMA_VERSION_V1),
                mode: BootMode::Empty,
                run_id: format!("run-n1-b{boot_id}"),
                role: NodeRole::Primary,
                aof_state: TraceAofState::Off,
                replid: REPLID_1.to_owned(),
                repl_offset: 0,
                replid2: ZERO_REPLID.to_owned(),
                second_replid_offset: -1,
                aof_base_file: None,
                aof_incr_files: vec![],
            }),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn add_mutate(
        &mut self,
        boot_id: u32,
        t_us: u64,
        wall_ms_override: Option<i64>,
        conn_id: Option<&str>,
        wire_seq: Option<u64>,
        tx_index: u32,
        cause: MutateCause,
        argv: &[&str],
    ) {
        let seq = self.alloc_node_seq(boot_id);
        self.node_traces.push(NodeTraceRecord {
            node_id: "n1".to_owned(),
            boot_id,
            seq,
            t_us,
            wall_ms: wall_ms_override.unwrap_or_else(|| wall_ms(t_us)),
            payload: NodeTracePayload::Mutate(MutateRecord {
                conn_id: conn_id.map(ToOwned::to_owned),
                wire_seq,
                tx_index,
                cause,
                db: 0,
                slot: -1,
                argv: argv.iter().map(|s| bs(s)).collect(),
                aof: None,
                repl: None,
                migration_job: None,
            }),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn add_ok_pinned_write(
        &mut self,
        boot_id: u32,
        conn_id: &str,
        cmd: &str,
        args: &[&str],
        propagated_sub_ops: &[&[&str]],
        reply: RespValue,
        invoke_us: u64,
        eu_t_us: u64,
        complete_us: u64,
    ) -> u64 {
        let wseq = self.alloc_wire_seq(conn_id);
        for (idx, sub_argv) in propagated_sub_ops.iter().enumerate() {
            self.add_mutate(
                boot_id,
                eu_t_us,
                None,
                Some(conn_id),
                Some(wseq),
                idx as u32,
                MutateCause::Client,
                sub_argv,
            );
        }
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        self.client_ops.push(ClientHistoryRecord {
            op_id,
            attempt: 0,
            worker_id: 1,
            pipe_id: None,
            target_node: "n1".to_owned(),
            conn_id: conn_id.to_owned(),
            wire_seq: Some(wseq),
            slot: None,
            db: 0,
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

    fn add_ok_unpinned_op(
        &mut self,
        conn_id: &str,
        cmd: &str,
        args: &[&str],
        reply: RespValue,
        invoke_us: u64,
        complete_us: u64,
    ) -> u64 {
        let wseq = self.alloc_wire_seq(conn_id);
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        self.client_ops.push(ClientHistoryRecord {
            op_id,
            attempt: 0,
            worker_id: 1,
            pipe_id: None,
            target_node: "n1".to_owned(),
            conn_id: conn_id.to_owned(),
            wire_seq: Some(wseq),
            slot: None,
            db: 0,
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

    fn add_multi_op(
        &mut self,
        conn_id: &str,
        subs: &[(&str, &[&str])],
        reply: RespValue,
        invoke_us: u64,
        complete_us: u64,
    ) -> u64 {
        let _multi_wseq = self.alloc_wire_seq(conn_id);
        let mut sub_ops = Vec::with_capacity(subs.len());
        for &(scmd, sargs) in subs {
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
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        self.client_ops.push(ClientHistoryRecord {
            op_id,
            attempt: 0,
            worker_id: 1,
            pipe_id: None,
            target_node: "n1".to_owned(),
            conn_id: conn_id.to_owned(),
            wire_seq: Some(exec_wseq),
            slot: None,
            db: 0,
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

    #[allow(clippy::too_many_arguments)]
    fn add_failed_op(
        &mut self,
        conn_id: &str,
        cmd: &str,
        args: &[&str],
        err_code: &str,
        err_msg: &str,
        invoke_us: u64,
        complete_us: u64,
    ) -> u64 {
        let wseq = self.alloc_wire_seq(conn_id);
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        self.client_ops.push(ClientHistoryRecord {
            op_id,
            attempt: 0,
            worker_id: 1,
            pipe_id: None,
            target_node: "n1".to_owned(),
            conn_id: conn_id.to_owned(),
            wire_seq: Some(wseq),
            slot: None,
            db: 0,
            cmd: bs(cmd),
            args: args.iter().map(|s| bs(s)).collect(),
            sub_ops: None,
            outcome: ClientOutcome::Failed,
            error: Some(format!("preexec:{err_code}")),
            reply: Some(resp_err(err_code, err_msg)),
            invoke_us,
            complete_us: Some(complete_us),
            disconnect_us: None,
        });
        op_id
    }

    fn add_unknown_op(
        &mut self,
        conn_id: &str,
        cmd: &str,
        args: &[&str],
        invoke_us: u64,
        disconnect_us: u64,
    ) -> u64 {
        let wseq = self.alloc_wire_seq(conn_id);
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        self.client_ops.push(ClientHistoryRecord {
            op_id,
            attempt: 0,
            worker_id: 1,
            pipe_id: None,
            target_node: "n1".to_owned(),
            conn_id: conn_id.to_owned(),
            wire_seq: Some(wseq),
            slot: None,
            db: 0,
            cmd: bs(cmd),
            args: args.iter().map(|s| bs(s)).collect(),
            sub_ops: None,
            outcome: ClientOutcome::Unknown,
            error: Some("connection_closed".to_owned()),
            reply: None,
            invoke_us,
            complete_us: None,
            disconnect_us: Some(disconnect_us),
        });
        op_id
    }

    fn add_monitor(&mut self, recv_us: u64, client_addr: &str, argv: &[&str]) {
        let seq = self.next_se_seq;
        self.next_se_seq += 1;
        self.side_effects.push(SideEffectRecord {
            seq,
            recv_us,
            observer_id: "obs_mon".to_owned(),
            node_id: "n1".to_owned(),
            conn_id: "obs1".to_owned(),
            kind: SideEffectKind::Monitor {
                server_ts_raw: format!("{}.000000", wall_ms(recv_us) / 1000),
                db: 0,
                client_addr: client_addr.to_owned(),
                argv: argv.iter().map(|s| bs(s)).collect(),
            },
        });
    }

    fn add_admin_atom(
        &mut self,
        atom_id: u32,
        pipeline: &[&[&str]],
        quiesce_undo: Option<&[&[&str]]>,
        fired_us: u64,
        reply_us: u64,
    ) {
        self.schedule.atoms.push(FaultAtom {
            id: atom_id,
            rng_seed: u64::from(atom_id),
            trigger: AtomTrigger::Time {
                at_ms: fired_us / 1_000,
            },
            window: AtomWindow {
                after_ms: 0,
                until_ms: 12_000,
                delay_ms: 0,
            },
            action: FaultAction::ValkeyAdmin {
                target: FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                bind_to_current_run_id: false,
                settle_sensitive: false,
                pipeline: pipeline
                    .iter()
                    .map(|cmd| cmd.iter().map(|s| (*s).to_owned()).collect())
                    .collect(),
                undo_after_ms: None,
                quiesce_undo: quiesce_undo.map(|undo| {
                    undo.iter()
                        .map(|cmd| cmd.iter().map(|s| (*s).to_owned()).collect())
                        .collect()
                }),
            },
        });
        let seq1 = self.next_dir_seq;
        self.next_dir_seq += 1;
        self.director_trace.push(DirectorTraceRecord {
            seq: seq1,
            t_us: fired_us,
            event: DirectorEventKind::AtomFired,
            atom_id: Some(atom_id),
            action_kind: Some("valkey_admin".to_owned()),
            resolved_target: Some("n1".to_owned()),
            detail: None,
        });
        let seq2 = self.next_dir_seq;
        self.next_dir_seq += 1;
        self.director_trace.push(DirectorTraceRecord {
            seq: seq2,
            t_us: reply_us,
            event: DirectorEventKind::AdminReply,
            atom_id: Some(atom_id),
            action_kind: Some("valkey_admin".to_owned()),
            resolved_target: Some("n1".to_owned()),
            detail: Some("ok=true is_undo=false".to_owned()),
        });
    }

    fn add_admin_undo(&mut self, atom_id: u32, ended_us: u64, reply_us: u64) {
        let seq1 = self.next_dir_seq;
        self.next_dir_seq += 1;
        self.director_trace.push(DirectorTraceRecord {
            seq: seq1,
            t_us: ended_us,
            event: DirectorEventKind::AtomEnded,
            atom_id: Some(atom_id),
            action_kind: Some("valkey_admin".to_owned()),
            resolved_target: Some("n1".to_owned()),
            detail: None,
        });
        let seq2 = self.next_dir_seq;
        self.next_dir_seq += 1;
        self.director_trace.push(DirectorTraceRecord {
            seq: seq2,
            t_us: reply_us,
            event: DirectorEventKind::AdminReply,
            atom_id: Some(atom_id),
            action_kind: Some("valkey_admin".to_owned()),
            resolved_target: Some("n1".to_owned()),
            detail: Some("ok=true is_undo=true".to_owned()),
        });
    }

    fn add_clock_step(&mut self, t_us: u64, delta_us: i64) {
        self.simfaults_trace.push(SimFaultsTraceRecord {
            t_us,
            node_id: "n1".to_owned(),
            event: SimFaultsEventKind::ClockStep,
            clock: Some(ClockTarget::Realtime),
            wall_ms: None,
            delta_us: Some(delta_us),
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
            open_accepted_tcp_fds: None,
            open_connect_tcp_fds: None,
            epoll_registered_fds: None,
            total_accepts: None,
            total_closes: None,
            close_while_in_epoll_count: None,
        });
    }

    fn check(self) -> CheckReport {
        let root = self.dir.path();
        fs::write(
            root.join("workload.json"),
            serde_json::to_vec_pretty(&self.workload).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("fault_schedule.json"),
            serde_json::to_vec_pretty(&self.schedule).unwrap(),
        )
        .unwrap();
        write_jsonl(&root.join("client_history.jsonl"), &self.client_ops);
        write_jsonl(&root.join("traces/n1/node_trace.jsonl"), &self.node_traces);
        write_jsonl(&root.join("side_effects.jsonl"), &self.side_effects);
        write_jsonl(&root.join("director_trace.jsonl"), &self.director_trace);
        write_jsonl(&root.join("simfaults_trace.jsonl"), &self.simfaults_trace);
        if !self.simdisk_events.is_empty() {
            write_jsonl(&root.join("simdisk_history.jsonl"), &self.simdisk_events);
        }

        check_run_dir(root, &stock_cfg(), &PluginRegistry::new()).unwrap()
    }
}

#[test]
fn stock_invariants_includes_client_pause_safety() {
    let invs = stock_invariants();
    let found = invs
        .iter()
        .find(|i| i.name() == "ClientPauseSafety")
        .expect("ClientPauseSafety must be registered in stock_invariants()");
    assert_eq!(found.category(), InvariantCategory::Safety);
}

#[test]
fn blocking_list_commands_wakeup_priority_timeout_and_errors() {
    // Positive end-to-end run covering BLPOP, BRPOP, BLMOVE, Nil timeouts, WRONGTYPE, ERR.
    let mut b = M4RunBuilder::new();
    // Seed a string key for WRONGTYPE checks.
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "SET",
        &["str_k", "hello"],
        &[&["SET", "str_k", "hello"]],
        status_ok(),
        1_000_000,
        1_001_000,
        1_002_000,
    );
    // BLPOP k1 k2 1 invokes while both empty, wakes after RPUSH k2 v1.
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "RPUSH",
        &["k2", "v1"],
        &[&["RPUSH", "k2", "v1"]],
        resp_int(1),
        1_110_000,
        1_111_000,
        1_112_000,
    );
    b.add_ok_pinned_write(
        1,
        "c_cons",
        "BLPOP",
        &["k1", "k2", "1"],
        &[&["LPOP", "k2"]],
        resp_array(vec![bulk("k2"), bulk("v1")]),
        1_100_000,
        1_111_500,
        1_113_000,
    );
    // BRPOP k1 k2 1 pops from right of k1 (left-to-right priority when k1 & k2 both exist).
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "RPUSH",
        &["k1", "a", "b"],
        &[&["RPUSH", "k1", "a", "b"]],
        resp_int(2),
        1_200_000,
        1_201_000,
        1_202_000,
    );
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "RPUSH",
        &["k2", "z"],
        &[&["RPUSH", "k2", "z"]],
        resp_int(1),
        1_205_000,
        1_206_000,
        1_207_000,
    );
    b.add_ok_pinned_write(
        1,
        "c_cons",
        "BRPOP",
        &["k1", "k2", "1"],
        &[&["RPOP", "k1"]],
        resp_array(vec![bulk("k1"), bulk("b")]),
        1_210_000,
        1_211_000,
        1_212_000,
    );
    // BLMOVE k1 dst LEFT RIGHT 1 moves remaining "a" from k1 to dst.
    b.add_ok_pinned_write(
        1,
        "c_cons",
        "BLMOVE",
        &["k1", "dst", "LEFT", "RIGHT", "1"],
        &[&["LMOVE", "k1", "dst", "LEFT", "RIGHT"]],
        bulk("a"),
        1_300_000,
        1_301_000,
        1_302_000,
    );
    // BLPOP & BLMOVE Nil timeouts after full timeout duration.
    b.add_ok_unpinned_op(
        "c_cons",
        "BLPOP",
        &["k1", "empty_k", "0.2"],
        RespValue::Nil,
        1_400_000,
        1_605_000,
    );
    b.add_ok_unpinned_op(
        "c_cons",
        "BLMOVE",
        &["k1", "dst", "LEFT", "RIGHT", "0.1"],
        RespValue::Nil,
        1_700_000,
        1_805_000,
    );
    // Semantic errors: WRONGTYPE and invalid negative timeout -ERR.
    b.add_ok_unpinned_op(
        "c_cons",
        "BLPOP",
        &["str_k", "1"],
        resp_err(
            "WRONGTYPE",
            "Operation against a key holding the wrong kind of value",
        ),
        1_900_000,
        1_902_000,
    );
    b.add_ok_unpinned_op(
        "c_cons",
        "BLPOP",
        &["k1", "-1"],
        resp_err("ERR", "timeout is negative"),
        1_910_000,
        1_912_000,
    );

    let report = b.check();
    assert!(
        report.ok,
        "expected clean blocking list run, got violations: {:?}",
        report.violations
    );

    // Negative control 1: BLPOP violates left-to-right priority (pops k2 when k1 is non-empty).
    let mut nc1 = M4RunBuilder::new();
    nc1.add_ok_pinned_write(
        1,
        "c_prod",
        "RPUSH",
        &["k1", "first"],
        &[&["RPUSH", "k1", "first"]],
        resp_int(1),
        1_000_000,
        1_001_000,
        1_002_000,
    );
    nc1.add_ok_pinned_write(
        1,
        "c_prod",
        "RPUSH",
        &["k2", "second"],
        &[&["RPUSH", "k2", "second"]],
        resp_int(1),
        1_005_000,
        1_006_000,
        1_007_000,
    );
    nc1.add_ok_pinned_write(
        1,
        "c_cons",
        "BLPOP",
        &["k1", "k2", "1"],
        &[&["LPOP", "k2"]],
        resp_array(vec![bulk("k2"), bulk("second")]),
        1_010_000,
        1_011_000,
        1_012_000,
    );
    let r1 = nc1.check();
    assert!(
        r1.violations.iter().any(|v| v.invariant == "Linearizable"),
        "expected Linearizable violation on BLPOP priority inversion, got {:?}",
        r1.violations
    );

    // Negative control 2: BLPOP returns Nil while key is definitely non-empty.
    let mut nc2 = M4RunBuilder::new();
    nc2.add_ok_pinned_write(
        1,
        "c_prod",
        "RPUSH",
        &["k1", "item"],
        &[&["RPUSH", "k1", "item"]],
        resp_int(1),
        1_000_000,
        1_001_000,
        1_002_000,
    );
    nc2.add_ok_unpinned_op(
        "c_cons",
        "BLPOP",
        &["k1", "0.2"],
        RespValue::Nil,
        1_100_000,
        1_310_000,
    );
    let r2 = nc2.check();
    assert!(
        r2.violations.iter().any(|v| v.invariant == "Linearizable"),
        "expected Linearizable violation on BLPOP Nil against non-empty list, got {:?}",
        r2.violations
    );

    // Negative control 3: BLMOVE -WRONGTYPE when src is absent (dst is never inspected).
    let mut nc3 = M4RunBuilder::new();
    nc3.add_ok_pinned_write(
        1,
        "c_prod",
        "SET",
        &["dst_str", "v"],
        &[&["SET", "dst_str", "v"]],
        status_ok(),
        1_000_000,
        1_001_000,
        1_002_000,
    );
    nc3.add_ok_unpinned_op(
        "c_cons",
        "BLMOVE",
        &["missing_src", "dst_str", "LEFT", "RIGHT", "1"],
        resp_err("WRONGTYPE", "wrong type"),
        1_100_000,
        1_105_000,
    );
    let r3 = nc3.check();
    assert!(
        r3.violations.iter().any(|v| v.invariant == "Linearizable"),
        "expected Linearizable violation on bogus BLMOVE -WRONGTYPE with absent src, got {:?}",
        r3.violations
    );
}

#[test]
fn blocking_zset_commands_resp2_resp3_wakeup_timeout_and_errors() {
    let mut b = M4RunBuilder::new();
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "SET",
        &["str_k", "v"],
        &[&["SET", "str_k", "v"]],
        status_ok(),
        1_000_000,
        1_001_000,
        1_002_000,
    );
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "ZADD",
        &["z2", "1.5", "m1", "9.5", "m2", "3.0", "m3"],
        &[&["ZADD", "z2", "1.5", "m1", "9.5", "m2", "3.0", "m3"]],
        resp_int(3),
        1_100_000,
        1_101_000,
        1_102_000,
    );
    // BZPOPMIN (RESP2 bulk score).
    b.add_ok_pinned_write(
        1,
        "c_cons",
        "BZPOPMIN",
        &["z1", "z2", "1"],
        &[&["ZPOPMIN", "z2"]],
        resp_array(vec![bulk("z2"), bulk("m1"), bulk("1.5")]),
        1_090_000,
        1_101_500,
        1_103_000,
    );
    // BZPOPMAX (RESP3 Double score).
    b.add_ok_pinned_write(
        1,
        "c_cons",
        "BZPOPMAX",
        &["z1", "z2", "1"],
        &[&["ZPOPMAX", "z2"]],
        resp_array(vec![bulk("z2"), bulk("m2"), double("9.5")]),
        1_110_000,
        1_111_000,
        1_112_000,
    );
    // BZMPOP multi-count (propagated as ZPOPMIN z2 2) with RESP3 Double score.
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "ZADD",
        &["z2", "2.5", "a", "4.0", "b"],
        &[&["ZADD", "z2", "2.5", "a", "4.0", "b"]],
        resp_int(2),
        1_200_000,
        1_201_000,
        1_202_000,
    );
    b.add_ok_pinned_write(
        1,
        "c_cons",
        "BZMPOP",
        &["1", "2", "z1", "z2", "MIN", "COUNT", "2"],
        &[&["ZPOPMIN", "z2", "2"]],
        resp_array(vec![
            bulk("z2"),
            resp_array(vec![
                resp_array(vec![bulk("a"), bulk("2.5")]),
                resp_array(vec![bulk("m3"), double("3")]),
            ]),
        ]),
        1_210_000,
        1_211_000,
        1_212_000,
    );
    // Timeouts & semantic errors.
    b.add_ok_unpinned_op(
        "c_cons",
        "BZPOPMIN",
        &["empty_z", "0.2"],
        RespValue::Nil,
        1_300_000,
        1_505_000,
    );
    b.add_ok_unpinned_op(
        "c_cons",
        "BZMPOP",
        &["0.2", "1", "empty_z", "MAX", "COUNT", "3"],
        RespValue::Nil,
        1_600_000,
        1_805_000,
    );
    b.add_ok_unpinned_op(
        "c_cons",
        "BZMPOP",
        &["1", "1", "str_k", "MIN"],
        resp_err("WRONGTYPE", "wrong type"),
        1_900_000,
        1_902_000,
    );
    b.add_ok_unpinned_op(
        "c_cons",
        "BZMPOP",
        &["1", "0", "z1", "MIN"],
        resp_err("ERR", "numkeys should be greater than 0"),
        1_910_000,
        1_912_000,
    );

    let report = b.check();
    assert!(
        report.ok,
        "expected clean blocking zset run, got violations: {:?}",
        report.violations
    );

    // Negative control: BZPOPMIN replies with wrong member (max instead of min).
    let mut nc = M4RunBuilder::new();
    nc.add_ok_pinned_write(
        1,
        "c_prod",
        "ZADD",
        &["z1", "1", "lo", "9", "hi"],
        &[&["ZADD", "z1", "1", "lo", "9", "hi"]],
        resp_int(2),
        1_000_000,
        1_001_000,
        1_002_000,
    );
    nc.add_ok_pinned_write(
        1,
        "c_cons",
        "BZPOPMIN",
        &["z1", "1"],
        &[&["ZPOPMIN", "z1"]],
        resp_array(vec![bulk("z1"), bulk("hi"), bulk("9")]),
        1_010_000,
        1_011_000,
        1_012_000,
    );
    let r_nc = nc.check();
    assert!(
        r_nc.violations
            .iter()
            .any(|v| v.invariant == "Linearizable"),
        "expected Linearizable violation on BZPOPMIN wrong member, got {:?}",
        r_nc.violations
    );
}

#[test]
fn blocking_stream_xread_dollar_and_xreadgroup_wakeup_timeout_and_negative_control() {
    let mut b = M4RunBuilder::new();
    // Seed stream s1 with entry 100-0 and group g1 at 100-0.
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "XADD",
        &["s1", "100-0", "f", "old"],
        &[&["XADD", "s1", "100-0", "f", "old"]],
        bulk("100-0"),
        1_000_000,
        1_001_000,
        1_002_000,
    );
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "XGROUP",
        &["CREATE", "s1", "g1", "$"],
        &[&["XGROUP", "CREATE", "s1", "g1", "100-0"]],
        status_ok(),
        1_010_000,
        1_011_000,
        1_012_000,
    );

    // XREAD BLOCK 500 STREAMS s1 $ invokes at 1_100_000 (snapshots $=100-0), wakes after XADD 200-0.
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "XADD",
        &["s1", "200-0", "f", "new1"],
        &[&["XADD", "s1", "200-0", "f", "new1"]],
        bulk("200-0"),
        1_150_000,
        1_151_000,
        1_152_000,
    );
    b.add_ok_unpinned_op(
        "c_cons",
        "XREAD",
        &["BLOCK", "500", "STREAMS", "s1", "$"],
        resp_array(vec![resp_array(vec![
            bulk("s1"),
            resp_array(vec![resp_array(vec![
                bulk("200-0"),
                resp_array(vec![bulk("f"), bulk("new1")]),
            ])]),
        ])]),
        1_100_000,
        1_155_000,
    );

    // XREAD BLOCK 200 STREAMS s1 $ times out with Nil after 205ms.
    b.add_ok_unpinned_op(
        "c_cons",
        "XREAD",
        &["BLOCK", "200", "STREAMS", "s1", "$"],
        RespValue::Nil,
        1_200_000,
        1_405_000,
    );

    // XREADGROUP BLOCK 500 wakes up and delivers 200-0 (propagating XCLAIM + XGROUP SETID).
    b.add_ok_pinned_write(
        1,
        "c_cons",
        "XREADGROUP",
        &[
            "GROUP", "g1", "c1", "COUNT", "1", "BLOCK", "500", "STREAMS", "s1", ">",
        ],
        &[
            &[
                "XCLAIM",
                "s1",
                "g1",
                "c1",
                "0",
                "200-0",
                "TIME",
                "946684801500",
                "RETRYCOUNT",
                "1",
                "FORCE",
                "JUSTID",
                "LASTID",
                "200-0",
            ],
            &["XGROUP", "SETID", "s1", "g1", "200-0", "ENTRIESREAD", "1"],
        ],
        resp_array(vec![resp_array(vec![
            bulk("s1"),
            resp_array(vec![resp_array(vec![
                bulk("200-0"),
                resp_array(vec![bulk("f"), bulk("new1")]),
            ])]),
        ])]),
        1_500_000,
        1_501_000,
        1_502_000,
    );

    // XREADGROUP BLOCK 200 times out with Nil when no newer entries exist.
    b.add_ok_unpinned_op(
        "c_cons",
        "XREADGROUP",
        &["GROUP", "g1", "c1", "BLOCK", "200", "STREAMS", "s1", ">"],
        RespValue::Nil,
        1_600_000,
        1_805_000,
    );

    // XREADGROUP NOACK BLOCK 200 on brand-new consumer propagates XGROUP CREATECONSUMER and times out Nil.
    b.add_ok_pinned_write(
        1,
        "c_cons",
        "XREADGROUP",
        &[
            "GROUP", "g1", "c_new", "BLOCK", "200", "NOACK", "STREAMS", "s1", ">",
        ],
        &[&["XGROUP", "CREATECONSUMER", "s1", "g1", "c_new"]],
        RespValue::Nil,
        1_900_000,
        1_901_000,
        2_105_000,
    );

    // XREADGROUP BLOCK unblocks with -NOGROUP on absent stream/group.
    b.add_ok_unpinned_op(
        "c_cons",
        "XREADGROUP",
        &[
            "GROUP",
            "g1",
            "c1",
            "BLOCK",
            "500",
            "STREAMS",
            "missing_s",
            ">",
        ],
        resp_err("NOGROUP", "No such key or consumer group"),
        2_200_000,
        2_205_000,
    );

    let report = b.check();
    assert!(
        report.ok,
        "expected clean blocking stream run, got violations: {:?}",
        report.violations
    );

    // Negative control: XREAD BLOCK 500 STREAMS s1 $ invoked strictly AFTER XADD 100-0 completed,
    // illegally returning stale entry 100-0 (which was <= $ at block time!).
    let mut nc = M4RunBuilder::new();
    nc.add_ok_pinned_write(
        1,
        "c_prod",
        "XADD",
        &["s1", "100-0", "f", "old"],
        &[&["XADD", "s1", "100-0", "f", "old"]],
        bulk("100-0"),
        1_000_000,
        1_001_000,
        1_002_000,
    );
    nc.add_ok_unpinned_op(
        "c_cons",
        "XREAD",
        &["BLOCK", "500", "STREAMS", "s1", "$"],
        resp_array(vec![resp_array(vec![
            bulk("s1"),
            resp_array(vec![resp_array(vec![
                bulk("100-0"),
                resp_array(vec![bulk("f"), bulk("old")]),
            ])]),
        ])]),
        1_100_000,
        1_150_000,
    );
    let r_nc = nc.check();
    assert!(
        r_nc.violations
            .iter()
            .any(|v| v.invariant == "Linearizable"),
        "expected Linearizable violation when XREAD BLOCK $ returns pre-invoke entry, got {:?}",
        r_nc.violations
    );
}

#[test]
fn blocking_monitor_long_lead_unblocked_and_abrupt_disconnect_corroboration() {
    // Positive: MONITOR fires on initial block; EU commits 600ms later; -UNBLOCKED failed op;
    // Unknown abrupt disconnect while blocked on empty key.
    let mut b = M4RunBuilder::new();
    b.add_monitor(1_000_500, "11.0.0.10:50001", &["BLPOP", "k_wait", "2"]);
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "RPUSH",
        &["k_wait", "hello"],
        &[&["RPUSH", "k_wait", "hello"]],
        resp_int(1),
        1_600_000,
        1_600_500,
        1_601_000,
    );
    b.add_monitor(1_600_400, "11.0.0.11:50002", &["RPUSH", "k_wait", "hello"]);
    b.add_ok_pinned_write(
        1,
        "c_cons",
        "BLPOP",
        &["k_wait", "2"],
        &[&["LPOP", "k_wait"]],
        resp_array(vec![bulk("k_wait"), bulk("hello")]),
        1_000_000,
        1_600_800,
        1_602_000,
    );

    // Failed op with preexec:UNBLOCKED (demotion while blocked) after MONITOR fired at block time.
    b.add_failed_op(
        "c_cons",
        "BLPOP",
        &["k_wait", "2"],
        "UNBLOCKED",
        "force unblock from blocking operation",
        2_000_000,
        2_300_000,
    );
    b.add_monitor(2_000_500, "11.0.0.10:50001", &["BLPOP", "k_wait", "2"]);

    // Unknown abrupt disconnect while blocked on empty key.
    b.add_unknown_op("c_cons", "BLPOP", &["k_empty", "2"], 3_000_000, 3_050_000);
    b.add_monitor(3_000_500, "11.0.0.10:50001", &["BLPOP", "k_empty", "2"]);

    let report = b.check();
    assert!(
        report.ok,
        "expected clean blocking MONITOR corroboration, got violations: {:?}",
        report.violations
    );

    // Negative control: MONITOR observes BLPOP on a definitely populated list with Unknown outcome
    // and ZERO ExecutionUnit (phantom/uncommitted blocking pop).
    let mut nc = M4RunBuilder::new();
    nc.add_ok_pinned_write(
        1,
        "c_prod",
        "RPUSH",
        &["k_full", "v1"],
        &[&["RPUSH", "k_full", "v1"]],
        resp_int(1),
        1_000_000,
        1_001_000,
        1_002_000,
    );
    nc.add_unknown_op("c_cons", "BLPOP", &["k_full", "2"], 1_100_000, 1_150_000);
    nc.add_monitor(1_100_500, "11.0.0.10:50001", &["BLPOP", "k_full", "2"]);

    let r_nc = nc.check();
    assert!(
        r_nc.violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility"),
        "expected NoLostVisibility violation on uncommitted BLPOP over non-empty key, got {:?}",
        r_nc.violations
    );
}

#[test]
fn client_pause_write_and_all_positive_scenarios() {
    let mut b = M4RunBuilder::new();
    // Seed key before pauses.
    b.add_ok_pinned_write(
        1,
        "c1",
        "SET",
        &["k", "v0"],
        &[&["SET", "k", "v0"]],
        status_ok(),
        900_000,
        901_000,
        902_000,
    );

    // 1. CLIENT PAUSE 500 WRITE active from acked=1_002_000 to ~1_500_000.
    b.add_admin_atom(
        1,
        &[&["CLIENT", "PAUSE", "500", "WRITE"]],
        None,
        1_000_000,
        1_002_000,
    );
    // Reads allowed during CLIENT PAUSE WRITE.
    b.add_ok_unpinned_op("c1", "GET", &["k"], bulk("v0"), 1_100_000, 1_105_000);
    // Internal and Repl mutations allowed during CLIENT PAUSE WRITE.
    b.add_mutate(
        1,
        1_120_000,
        None,
        None,
        None,
        0,
        MutateCause::Repl,
        &["SET", "k_repl", "vr"],
    );
    // Admin connection writes allowed during CLIENT PAUSE WRITE.
    b.add_ok_pinned_write(
        1,
        "adm1",
        "SET",
        &["k_adm", "va"],
        &[&["SET", "k_adm", "va"]],
        status_ok(),
        1_130_000,
        1_131_000,
        1_132_000,
    );
    // Regular client write postponed during pause, executes strictly AFTER pause expires.
    b.add_ok_pinned_write(
        1,
        "c1",
        "SET",
        &["k", "v1"],
        &[&["SET", "k", "v1"]],
        status_ok(),
        1_150_000,
        1_505_000,
        1_510_000,
    );

    // 2. CLIENT PAUSE 500 ALL active from acked=2_002_000 to ~2_500_000.
    b.add_admin_atom(
        2,
        &[&["CLIENT", "PAUSE", "500", "ALL"]],
        None,
        2_000_000,
        2_002_000,
    );
    // Read invoked BEFORE pause was acked is allowed to complete just after.
    b.add_ok_unpinned_op("c1", "GET", &["k"], bulk("v1"), 1_995_000, 2_005_000);
    // Read invoked during pause completes AFTER pause expires.
    b.add_ok_unpinned_op("c1", "GET", &["k"], bulk("v1"), 2_100_000, 2_510_000);

    // 3. CLIENT PAUSE 1000 WRITE lifted early by CLIENT UNPAUSE (via quiesce_undo / AtomEnded).
    b.add_admin_atom(
        3,
        &[&["CLIENT", "PAUSE", "1000", "WRITE"]],
        Some(&[&["CLIENT", "UNPAUSE"]]),
        3_000_000,
        3_002_000,
    );
    b.add_admin_undo(3, 3_200_000, 3_202_000);
    b.add_ok_pinned_write(
        1,
        "c1",
        "SET",
        &["k", "v2"],
        &[&["SET", "k", "v2"]],
        status_ok(),
        3_210_000,
        3_215_000,
        3_220_000,
    );

    // 4. CLIENT PAUSE 1000 ALL ended early by forward ClockStep(+2000ms) at 4_100_000.
    b.add_admin_atom(
        4,
        &[&["CLIENT", "PAUSE", "1000", "ALL"]],
        None,
        4_000_000,
        4_002_000,
    );
    b.add_clock_step(4_100_000, 2_000_000);
    b.add_ok_unpinned_op("c1", "GET", &["k"], bulk("v2"), 4_150_000, 4_155_000);
    b.add_ok_pinned_write(
        1,
        "c1",
        "SET",
        &["k", "v3"],
        &[&["SET", "k", "v3"]],
        status_ok(),
        4_160_000,
        4_165_000,
        4_170_000,
    );

    // 5. CLIENT PAUSE 1000 ALL ended early by node crash & reboot into boot 2.
    b.add_admin_atom(
        5,
        &[&["CLIENT", "PAUSE", "1000", "ALL"]],
        None,
        5_000_000,
        5_002_000,
    );
    b.add_boot(2, 5_200_000);
    b.add_ok_pinned_write(
        2,
        "c2",
        "SET",
        &["k_b2", "vb2"],
        &[&["SET", "k_b2", "vb2"]],
        status_ok(),
        5_250_000,
        5_255_000,
        5_260_000,
    );
    b.add_ok_unpinned_op("c2", "GET", &["k_b2"], bulk("vb2"), 5_270_000, 5_275_000);

    let report = b.check();
    assert!(
        report.ok,
        "expected clean CLIENT PAUSE positive run, got violations: {:?}",
        report.violations
    );
}

#[test]
fn client_pause_negative_controls_catch_leaked_writes_reads_and_merged_pauses() {
    // NC1: Regular client write executes inside CLIENT PAUSE 500 WRITE.
    let mut nc1 = M4RunBuilder::new();
    nc1.add_admin_atom(
        1,
        &[&["CLIENT", "PAUSE", "500", "WRITE"]],
        None,
        1_000_000,
        1_002_000,
    );
    nc1.add_ok_pinned_write(
        1,
        "c1",
        "SET",
        &["k", "leaked"],
        &[&["SET", "k", "leaked"]],
        status_ok(),
        1_100_000,
        1_110_000,
        1_120_000,
    );
    let r1 = nc1.check();
    assert!(
        r1.violations
            .iter()
            .any(|v| v.invariant == "ClientPauseSafety"),
        "expected ClientPauseSafety violation on leaked write during PAUSE WRITE, got {:?}",
        r1.violations
    );

    // NC2: Regular client read executes inside CLIENT PAUSE 500 ALL.
    let mut nc2 = M4RunBuilder::new();
    nc2.add_ok_pinned_write(
        1,
        "c1",
        "SET",
        &["k", "v0"],
        &[&["SET", "k", "v0"]],
        status_ok(),
        900_000,
        901_000,
        902_000,
    );
    nc2.add_admin_atom(
        1,
        &[&["CLIENT", "PAUSE", "500", "ALL"]],
        None,
        1_000_000,
        1_002_000,
    );
    nc2.add_ok_unpinned_op("c1", "GET", &["k"], bulk("v0"), 1_100_000, 1_110_000);
    let r2 = nc2.check();
    assert!(
        r2.violations
            .iter()
            .any(|v| v.invariant == "ClientPauseSafety"),
        "expected ClientPauseSafety violation on leaked read during PAUSE ALL, got {:?}",
        r2.violations
    );

    // NC3: Merged overlapping pauses (PAUSE 200 ALL then PAUSE 800 WRITE retains ALL for 800ms).
    let mut nc3 = M4RunBuilder::new();
    nc3.add_ok_pinned_write(
        1,
        "c1",
        "SET",
        &["k", "v0"],
        &[&["SET", "k", "v0"]],
        status_ok(),
        900_000,
        901_000,
        902_000,
    );
    nc3.add_admin_atom(
        1,
        &[&["CLIENT", "PAUSE", "200", "ALL"]],
        None,
        1_000_000,
        1_002_000,
    );
    nc3.add_admin_atom(
        2,
        &[&["CLIENT", "PAUSE", "800", "WRITE"]],
        None,
        1_050_000,
        1_052_000,
    );
    // At t=1_400_000, original 200ms ALL expired, but merged pause still enforces ALL until ~1_850_000!
    nc3.add_ok_unpinned_op("c1", "GET", &["k"], bulk("v0"), 1_400_000, 1_410_000);
    let r3 = nc3.check();
    assert!(
        r3.violations
            .iter()
            .any(|v| v.invariant == "ClientPauseSafety"),
        "expected ClientPauseSafety violation on leaked read during merged ALL+WRITE pause, got {:?}",
        r3.violations
    );

    // NC4: Backward ClockStep(-1000ms) extends CLIENT PAUSE 500 WRITE; write at +600ms sim time is still paused!
    let mut nc4 = M4RunBuilder::new();
    nc4.add_admin_atom(
        1,
        &[&["CLIENT", "PAUSE", "500", "WRITE"]],
        None,
        1_000_000,
        1_002_000,
    );
    nc4.add_clock_step(1_100_000, -1_000_000);
    let wseq = nc4.alloc_wire_seq("c1");
    // Wall clock at 1_600_000 is SHADOW_EPOCH_MS + 600 (1_600 - 1_000), well below min_end (~1_499).
    nc4.add_mutate(
        1,
        1_600_000,
        Some(SHADOW_EPOCH_MS + 600),
        Some("c1"),
        Some(wseq),
        0,
        MutateCause::Client,
        &["SET", "k", "leaked_bwd"],
    );
    nc4.client_ops.push(ClientHistoryRecord {
        op_id: 99,
        attempt: 0,
        worker_id: 1,
        pipe_id: None,
        target_node: "n1".to_owned(),
        conn_id: "c1".to_owned(),
        wire_seq: Some(wseq),
        slot: None,
        db: 0,
        cmd: bs("SET"),
        args: vec![bs("k"), bs("leaked_bwd")],
        sub_ops: None,
        outcome: ClientOutcome::Ok,
        error: None,
        reply: Some(status_ok()),
        invoke_us: 1_590_000,
        complete_us: Some(1_610_000),
        disconnect_us: None,
    });
    let r4 = nc4.check();
    assert!(
        r4.violations
            .iter()
            .any(|v| v.invariant == "ClientPauseSafety"),
        "expected ClientPauseSafety violation on leaked write during backward-clock-extended pause, got {:?}",
        r4.violations
    );
}

#[test]
fn blocking_timeout_soundness_positive_and_negative_controls() {
    // Positive scenarios:
    // 1. Normal full-duration timeouts (BLPOP 0.2, XREAD BLOCK 200).
    // 2. Forward ClockStep(+2000ms) expiring BLPOP 1 early.
    // 3. BLPOP inside MULTI (deny_blocking returns immediate Nil).
    // 4. CLIENT UNBLOCK atom allowing early Nil.
    let mut b = M4RunBuilder::new();
    b.add_ok_unpinned_op(
        "c1",
        "BLPOP",
        &["k", "0.2"],
        RespValue::Nil,
        1_000_000,
        1_205_000,
    );
    b.add_ok_unpinned_op(
        "c1",
        "XREAD",
        &["BLOCK", "200", "STREAMS", "s", "$"],
        RespValue::Nil,
        1_300_000,
        1_505_000,
    );
    // Forward clock step expires BLPOP 1 after 20ms sim time.
    b.add_clock_step(2_010_000, 2_000_000);
    b.add_ok_unpinned_op(
        "c1",
        "BLPOP",
        &["k", "1"],
        RespValue::Nil,
        2_000_000,
        2_020_000,
    );
    // Inside MULTI: deny_blocking returns Nil immediately without waiting 5s.
    b.add_multi_op(
        "c1",
        &[("BLPOP", &["k", "5"])],
        resp_array(vec![RespValue::Nil]),
        3_000_000,
        3_005_000,
    );
    // Explicit CLIENT UNBLOCK admin atom overlaps [4_000_000, 4_025_000].
    b.add_admin_atom(
        1,
        &[&["CLIENT", "UNBLOCK", "42", "TIMEOUT"]],
        None,
        4_010_000,
        4_015_000,
    );
    b.add_ok_unpinned_op(
        "c1",
        "BLPOP",
        &["k", "5"],
        RespValue::Nil,
        4_000_000,
        4_025_000,
    );

    let report = b.check();
    assert!(
        report.ok,
        "expected clean blocking timeout positive run, got violations: {:?}",
        report.violations
    );

    // NC1: Premature BLPOP 0.5 timeout (returned Nil after 50ms).
    let mut nc1 = M4RunBuilder::new();
    nc1.add_ok_unpinned_op(
        "c1",
        "BLPOP",
        &["k", "0.5"],
        RespValue::Nil,
        1_000_000,
        1_050_000,
    );
    let r1 = nc1.check();
    assert!(
        r1.violations
            .iter()
            .any(|v| v.invariant == "ClientPauseSafety"),
        "expected ClientPauseSafety violation on premature BLPOP timeout, got {:?}",
        r1.violations
    );

    // NC2: Premature BZMPOP 0.5 timeout (returned Nil after 50ms).
    let mut nc2 = M4RunBuilder::new();
    nc2.add_ok_unpinned_op(
        "c1",
        "BZMPOP",
        &["0.5", "1", "z1", "MIN"],
        RespValue::Nil,
        1_000_000,
        1_050_000,
    );
    let r2 = nc2.check();
    assert!(
        r2.violations
            .iter()
            .any(|v| v.invariant == "ClientPauseSafety"),
        "expected ClientPauseSafety violation on premature BZMPOP timeout, got {:?}",
        r2.violations
    );

    // NC3: Premature XREADGROUP BLOCK 500 timeout (returned Nil after 50ms).
    let mut nc3 = M4RunBuilder::new();
    nc3.add_ok_pinned_write(
        1,
        "c_prod",
        "XGROUP",
        &["CREATE", "s1", "g1", "0", "MKSTREAM"],
        &[&["XGROUP", "CREATE", "s1", "g1", "0", "MKSTREAM"]],
        status_ok(),
        900_000,
        901_000,
        902_000,
    );
    nc3.add_ok_unpinned_op(
        "c1",
        "XREADGROUP",
        &["GROUP", "g1", "c1", "BLOCK", "500", "STREAMS", "s1", ">"],
        RespValue::Nil,
        1_000_000,
        1_050_000,
    );
    let r3 = nc3.check();
    assert!(
        r3.violations
            .iter()
            .any(|v| v.invariant == "ClientPauseSafety"),
        "expected ClientPauseSafety violation on premature XREADGROUP BLOCK timeout, got {:?}",
        r3.violations
    );

    // NC4: Premature BLPOP 0.5 timeout during a backward ClockStep(-2000ms) MUST STILL FAIL!
    let mut nc4 = M4RunBuilder::new();
    nc4.add_clock_step(1_020_000, -2_000_000);
    nc4.add_ok_unpinned_op(
        "c1",
        "BLPOP",
        &["k", "0.5"],
        RespValue::Nil,
        1_000_000,
        1_050_000,
    );
    let r4 = nc4.check();
    assert!(
        r4.violations
            .iter()
            .any(|v| v.invariant == "ClientPauseSafety"),
        "expected ClientPauseSafety violation on premature BLPOP timeout across backward ClockStep, got {:?}",
        r4.violations
    );
}

#[test]
fn blocking_monitor_does_not_steal_slot_via_rewritten_propagated_argv() {
    // Regression for M4 sweep seed_1014 & seed_1026:
    // 1. `MON ['ZPOPMIN', 'z:0']` (from `op_zpop`) arrives before `MON ['BZPOPMIN', 'z:0', '0.5']`
    //    (from `op_bzpop` whose EU is rewritten to `['ZPOPMIN', 'z:0']`), even when `op_bzpop`
    //    appears earlier in `client_history.jsonl` than `op_zpop`.
    // 2. `MON ['LPOP', 'l:0']` (from no-op `LPOP -> Nil`, zero EU) arrives before
    //    `MON ['BLPOP', 'l:0', 'l:1', '0.5']` (whose EU is rewritten to `['LPOP', 'l:0']`).
    let mut b = M4RunBuilder::new();

    // Case 1 (seed_1014): seed z:0 with two members, record BZPOPMIN earlier in client_history
    // than ZPOPMIN, while MONITOR observes ZPOPMIN first and BZPOPMIN second.
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "ZADD",
        &["z:0", "1", "a", "2", "b"],
        &[&["ZADD", "z:0", "1", "a", "2", "b"]],
        resp_int(2),
        1_000_000,
        1_001_000,
        1_002_000,
    );
    b.add_monitor(
        1_000_900,
        "11.0.0.10:50001",
        &["ZADD", "z:0", "1", "a", "2", "b"],
    );

    // Record BZPOPMIN first in `client_ops` (invoked at 1_010_000, woke at 1_020_000)...
    b.add_ok_pinned_write(
        1,
        "c_bz",
        "BZPOPMIN",
        &["z:0", "0.5"],
        &[&["ZPOPMIN", "z:0"]],
        resp_array(vec![bulk("z:0"), bulk("b"), bulk("2")]),
        1_010_000,
        1_020_000,
        1_025_000,
    );
    // ...then ZPOPMIN later in `client_ops` (invoked at 1_012_000, executed at 1_015_000).
    // Swap their node_trace execution order so ZPOPMIN runs before BZPOPMIN!
    b.add_ok_pinned_write(
        1,
        "c_z",
        "ZPOPMIN",
        &["z:0"],
        &[&["ZPOPMIN", "z:0"]],
        resp_array(vec![bulk("a"), bulk("1")]),
        1_012_000,
        1_015_000,
        1_016_000,
    );
    // Reorder the last two node_trace mutate records by ascending `t_us` and sequential `seq`.
    let n = b.node_traces.len();
    b.node_traces.swap(n - 2, n - 1);
    let seq_prev = b.node_traces[n - 1].seq;
    let seq_curr = b.node_traces[n - 2].seq;
    b.node_traces[n - 2].seq = seq_prev;
    b.node_traces[n - 1].seq = seq_curr;

    // MONITOR receives ZPOPMIN first (1_015_000) and BZPOPMIN second (1_020_000).
    b.add_monitor(1_015_000, "11.0.0.10:50002", &["ZPOPMIN", "z:0"]);
    b.add_monitor(1_020_000, "11.0.0.10:50003", &["BZPOPMIN", "z:0", "0.5"]);

    // Case 2 (seed_1026): no-op LPOP l:0 (-> Nil, no EU) arrives at MONITOR BEFORE BLPOP l:0 l:1 0.5
    // (which woke up after RPUSH and emitted rewritten EU `['LPOP', 'l:0']`).
    b.add_ok_unpinned_op(
        "c_noop",
        "LPOP",
        &["l:0"],
        RespValue::Nil,
        2_000_000,
        2_002_000,
    );
    b.add_ok_pinned_write(
        1,
        "c_prod",
        "RPUSH",
        &["l:0", "item"],
        &[&["RPUSH", "l:0", "item"]],
        resp_int(1),
        2_050_000,
        2_051_000,
        2_052_000,
    );
    b.add_ok_pinned_write(
        1,
        "c_bl",
        "BLPOP",
        &["l:0", "l:1", "0.5"],
        &[&["LPOP", "l:0"]],
        resp_array(vec![bulk("l:0"), bulk("item")]),
        2_000_500,
        2_051_500,
        2_053_000,
    );
    b.add_monitor(2_001_000, "11.0.0.10:50004", &["LPOP", "l:0"]);
    b.add_monitor(
        2_001_500,
        "11.0.0.10:50005",
        &["BLPOP", "l:0", "l:1", "0.5"],
    );
    b.add_monitor(2_051_000, "11.0.0.10:50001", &["RPUSH", "l:0", "item"]);

    let report = b.check();
    assert!(
        report.ok,
        "expected zero slot-stealing NoLostVisibility violations, got: {:?}",
        report.violations
    );
}

#[test]
fn blocking_monitor_pre_wakeup_does_not_require_appendfsync_always_survival_while_immediate_does() {
    let make_aof_always_builder = |pre_wakeup_mon_us: u64, eu_t_us: u64| {
        let mut b = M4RunBuilder::new();
        b.schedule.topology.nodes[0].simdisk_enabled = true;
        b.schedule.topology.nodes[0]
            .valkey_config
            .insert("appendonly".to_owned(), vec!["yes".to_owned()]);
        b.schedule.topology.nodes[0]
            .valkey_config
            .insert("appendfsync".to_owned(), vec!["always".to_owned()]);
        // Replace boot 1 with AOF=On + base/incr files.
        b.node_traces.clear();
        b.next_node_seq.clear();
        let seq1 = b.alloc_node_seq(1);
        b.node_traces.push(NodeTraceRecord {
            node_id: "n1".to_owned(),
            boot_id: 1,
            seq: seq1,
            t_us: 100_000,
            wall_ms: wall_ms(100_000),
            payload: NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                schema_version: Some(SCHEMA_VERSION_V1),
                mode: BootMode::Empty,
                run_id: "run-n1-b1".to_owned(),
                role: NodeRole::Primary,
                aof_state: TraceAofState::On,
                replid: REPLID_1.to_owned(),
                repl_offset: 0,
                replid2: ZERO_REPLID.to_owned(),
                second_replid_offset: -1,
                aof_base_file: Some("appendonlydir/appendonly.aof.1.base.rdb".to_owned()),
                aof_incr_files: vec!["appendonlydir/appendonly.aof.1.incr.aof".to_owned()],
            }),
        });

        // Durable RPUSH seeds l:0 at t=1_000_000 (fsynced at t=1_002_000, end_off=40).
        let w_push = b.alloc_wire_seq("c_prod");
        let seq_push = b.alloc_node_seq(1);
        b.node_traces.push(NodeTraceRecord {
            node_id: "n1".to_owned(),
            boot_id: 1,
            seq: seq_push,
            t_us: 1_001_000,
            wall_ms: wall_ms(1_001_000),
            payload: NodeTracePayload::Mutate(MutateRecord {
                conn_id: Some("c_prod".to_owned()),
                wire_seq: Some(w_push),
                tx_index: 0,
                cause: MutateCause::Client,
                db: 0,
                slot: -1,
                argv: vec![bs("RPUSH"), bs("l:0"), bs("v1")],
                aof: Some(AofAnchor {
                    file: "appendonlydir/appendonly.aof.1.incr.aof".to_owned(),
                    end_off: 40,
                }),
                repl: None,
                migration_job: None,
            }),
        });
        b.client_ops.push(ClientHistoryRecord {
            op_id: 1,
            attempt: 0,
            worker_id: 1,
            pipe_id: None,
            target_node: "n1".to_owned(),
            conn_id: "c_prod".to_owned(),
            wire_seq: Some(w_push),
            slot: None,
            db: 0,
            cmd: bs("RPUSH"),
            args: vec![bs("l:0"), bs("v1")],
            sub_ops: None,
            outcome: ClientOutcome::Ok,
            error: None,
            reply: Some(resp_int(1)),
            invoke_us: 1_000_000,
            complete_us: Some(1_003_000),
            disconnect_us: None,
        });

        // Blocking BRPOP whose EU runs at `eu_t_us` (end_off=80, NEVER fsynced due to disk_stall
        // + SIGKILL -> Unknown outcome, durable_us = None).
        let w_pop = b.alloc_wire_seq("c_cons");
        let seq_pop = b.alloc_node_seq(1);
        b.node_traces.push(NodeTraceRecord {
            node_id: "n1".to_owned(),
            boot_id: 1,
            seq: seq_pop,
            t_us: eu_t_us,
            wall_ms: wall_ms(eu_t_us),
            payload: NodeTracePayload::Mutate(MutateRecord {
                conn_id: Some("c_cons".to_owned()),
                wire_seq: Some(w_pop),
                tx_index: 0,
                cause: MutateCause::Client,
                db: 0,
                slot: -1,
                argv: vec![bs("RPOP"), bs("l:0")],
                aof: Some(AofAnchor {
                    file: "appendonlydir/appendonly.aof.1.incr.aof".to_owned(),
                    end_off: 80,
                }),
                repl: None,
                migration_job: None,
            }),
        });
        b.client_ops.push(ClientHistoryRecord {
            op_id: 2,
            attempt: 0,
            worker_id: 2,
            pipe_id: None,
            target_node: "n1".to_owned(),
            conn_id: "c_cons".to_owned(),
            wire_seq: Some(w_pop),
            slot: None,
            db: 0,
            cmd: bs("BRPOP"),
            args: vec![bs("l:0"), bs("2")],
            sub_ops: None,
            outcome: ClientOutcome::Unknown,
            error: Some("eof".to_owned()),
            reply: None,
            invoke_us: pre_wakeup_mon_us.min(eu_t_us) - 5_000,
            complete_us: None,
            disconnect_us: Some(3_400_000),
        });
        b.add_monitor(pre_wakeup_mon_us, "11.0.0.10:50002", &["BRPOP", "l:0", "2"]);

        // SimDisk: initialize appendonlydir (inodes 2/3/4/5), fsync RPUSH (40 bytes), then crash
        // before BRPOP (bytes 40..80) finishes fdatasync.
        let mk_ev = |seq: u64,
                     t_us: u64,
                     phase: SimDiskPhase,
                     op: SimDiskOp,
                     inode: Option<u64>,
                     dir_inode: Option<u64>,
                     path: Option<&str>| SimDiskEventRecord {
            seq,
            node_id: "n1".to_owned(),
            t_us,
            submit_us: t_us,
            phase,
            op,
            inode,
            dir_inode,
            path: path.map(ToOwned::to_owned),
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: None,
            durable_size: None,
            errno: 0,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        };
        let manifest_len = 90u64;
        b.simdisk_events.push(mk_ev(
            1,
            50_000,
            SimDiskPhase::Complete,
            SimDiskOp::Mkdir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
        ));
        let mut open_base = mk_ev(
            2,
            50_001,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(3),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.base.rdb"),
        );
        open_base.staged_size = Some(0);
        b.simdisk_events.push(open_base);
        let mut fs_base = mk_ev(
            3,
            50_002,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(3),
            None,
            None,
        );
        fs_base.staged_size = Some(0);
        fs_base.durable_size = Some(0);
        b.simdisk_events.push(fs_base);
        let mut open_incr = mk_ev(
            4,
            50_003,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(4),
            Some(2),
            Some("appendonlydir/appendonly.aof.1.incr.aof"),
        );
        open_incr.staged_size = Some(0);
        b.simdisk_events.push(open_incr);
        let mut open_man = mk_ev(
            5,
            50_004,
            SimDiskPhase::Complete,
            SimDiskOp::Open,
            Some(5),
            Some(2),
            Some("appendonlydir/appendonly.aof.manifest"),
        );
        open_man.staged_size = Some(manifest_len);
        open_man.durable_size = Some(manifest_len);
        b.simdisk_events.push(open_man);
        let mut fs_man = mk_ev(
            6,
            50_005,
            SimDiskPhase::Complete,
            SimDiskOp::Fsync,
            Some(5),
            None,
            None,
        );
        fs_man.staged_size = Some(manifest_len);
        fs_man.durable_size = Some(manifest_len);
        b.simdisk_events.push(fs_man);
        b.simdisk_events.push(mk_ev(
            7,
            50_006,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(2),
            Some(1),
            Some("appendonlydir"),
        ));
        b.simdisk_events.push(mk_ev(
            8,
            50_007,
            SimDiskPhase::Complete,
            SimDiskOp::FsyncDir,
            Some(1),
            Some(1),
            Some("."),
        ));

        let mut wr_ev = mk_ev(
            9,
            1_001_500,
            SimDiskPhase::Complete,
            SimDiskOp::Write,
            Some(4),
            None,
            None,
        );
        wr_ev.write_off = Some(0);
        wr_ev.write_len = Some(40);
        wr_ev.staged_size = Some(40);
        wr_ev.durable_size = Some(0);
        b.simdisk_events.push(wr_ev);

        let mut fs_ev = mk_ev(
            10,
            1_002_000,
            SimDiskPhase::Complete,
            SimDiskOp::Fdatasync,
            Some(4),
            None,
            None,
        );
        fs_ev.staged_size = Some(40);
        fs_ev.durable_size = Some(40);
        b.simdisk_events.push(fs_ev);

        let mut crash_ev = mk_ev(
            11,
            3_355_000,
            SimDiskPhase::Crash,
            SimDiskOp::Crash,
            None,
            None,
            None,
        );
        crash_ev.crash_id = Some(1);
        crash_ev.crash_policy = Some(CrashPolicy::Drop);
        crash_ev.durable_files = Some(vec![
            DurableFileEntry {
                path: "appendonlydir/appendonly.aof.1.base.rdb".to_owned(),
                inode: 3,
                size: 0,
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_owned(),
            },
            DurableFileEntry {
                path: "appendonlydir/appendonly.aof.1.incr.aof".to_owned(),
                inode: 4,
                size: 40,
                sha256: "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_owned(),
            },
            DurableFileEntry {
                path: "appendonlydir/appendonly.aof.manifest".to_owned(),
                inode: 5,
                size: manifest_len,
                sha256: "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_owned(),
            },
        ]);
        b.simdisk_events.push(crash_ev);
        b
    };

    // Positive (seed_1026): MONITOR arrived on initial block tick (2_550_000 < eu 3_021_000),
    // so MONITOR never saw `eu` survive `fdatasync`. Unsynced loss on SIGKILL is NOT a violation!
    let r_pos = make_aof_always_builder(2_550_000, 3_021_000).check();
    assert!(
        r_pos.ok,
        "pre-wakeup blocking MONITOR before disk_stall+SIGKILL must pass, got: {:?}",
        r_pos.violations
    );

    // Negative control: immediate non-blocked BRPOP where MONITOR arrived AFTER `eu`
    // (3_025_000 >= eu 3_021_000) under `appendfsync always`, then EU vanished in crash_1 ->
    // MUST FAIL `NoLostVisibility`!
    let r_neg = make_aof_always_builder(3_025_000, 3_021_000).check();
    assert!(
        r_neg
            .violations
            .iter()
            .any(|v| v.invariant == "NoLostVisibility"),
        "post-execution blocking MONITOR under appendfsync always must still catch lost EU, got: {:?}",
        r_neg.violations
    );
}

#[test]
fn client_pause_unacked_sent_unpause_ends_window_while_unsent_or_earlier_write_still_fails() {
    // Regression for wave3b dynamic_tx_lua seed_320089:
    // Director sends `CLIENT UNPAUSE` (`sent_any_bytes=true`) at 4_435_000us; Valkey executes
    // `CLIENT UNPAUSE` and immediately unblocks queued client writes at 4_445_000us, then hits
    // an AOF write EIO under `appendfsync always` at 4_449_000us and exits before flushing `+OK`
    // to the director (`AdminReply detail: "is_undo=true sent_any_bytes=true ok=false"`).
    let run_case = |undo_detail: &str, write_t_us: u64| {
        let mut b = M4RunBuilder::new();
        b.add_admin_atom(
            5,
            &[&["CLIENT", "PAUSE", "320", "WRITE"]],
            Some(&[&["CLIENT", "UNPAUSE"]]),
            4_219_000,
            4_231_000,
        );
        let seq1 = b.next_dir_seq;
        b.next_dir_seq += 1;
        b.director_trace.push(DirectorTraceRecord {
            seq: seq1,
            t_us: 4_435_000,
            event: DirectorEventKind::AtomEnded,
            atom_id: Some(5),
            action_kind: Some("valkey_admin".to_owned()),
            resolved_target: Some("n1".to_owned()),
            detail: None,
        });
        let seq2 = b.next_dir_seq;
        b.next_dir_seq += 1;
        b.director_trace.push(DirectorTraceRecord {
            seq: seq2,
            t_us: 4_451_000,
            event: DirectorEventKind::AdminReply,
            atom_id: Some(5),
            action_kind: Some("valkey_admin".to_owned()),
            resolved_target: Some("n1".to_owned()),
            detail: Some(undo_detail.to_owned()),
        });
        b.add_mutate(
            1,
            write_t_us,
            None,
            Some("c13"),
            Some(1),
            0,
            MutateCause::Client,
            &["LPUSH", "l:0", "e0"],
        );
        b.check()
    };

    // Positive: `sent_any_bytes=true ok=false` UNPAUSE at 4_435_000 lifts the pause before 4_445_000.
    let r_pos = run_case(
        "req_id=3 is_undo=true sent_any_bytes=true ok=false",
        4_445_000,
    );
    assert!(
        !r_pos
            .violations
            .iter()
            .any(|v| v.invariant == "ClientPauseSafety"),
        "sent-but-unacked CLIENT UNPAUSE must end pause window at AtomEnded: {:?}",
        r_pos.violations
    );

    // Negative control 1: UNPAUSE failed before writing any bytes (`sent_any_bytes=false ok=false`) ->
    // write at 4_445_000 must STILL fail `ClientPauseSafety`!
    let r_unsent = run_case(
        "req_id=3 is_undo=true sent_any_bytes=false ok=false",
        4_445_000,
    );
    assert!(
        r_unsent
            .violations
            .iter()
            .any(|v| v.invariant == "ClientPauseSafety"),
        "unsent CLIENT UNPAUSE (`sent_any_bytes=false`) must NOT end pause window: {:?}",
        r_unsent.violations
    );

    // Negative control 2: write executed at 4_350_000 STRICTLY BEFORE UNPAUSE was sent at 4_435_000 ->
    // must STILL fail `ClientPauseSafety`!
    let r_early = run_case(
        "req_id=3 is_undo=true sent_any_bytes=true ok=false",
        4_350_000,
    );
    assert!(
        r_early
            .violations
            .iter()
            .any(|v| v.invariant == "ClientPauseSafety"),
        "write executed before sent-but-unacked UNPAUSE must still fail ClientPauseSafety: {:?}",
        r_early.violations
    );
}
