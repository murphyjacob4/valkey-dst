// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Property-based completeness (mutation) suite for `dst-oracle`: injects 10 deterministic
//! single-bug mutations into `proptest`-generated `RefSim` traces and asserts 100% detection
//! with exact invariant / `op_id` / `node_id` witnesses and zero silent skips.

mod common;

use common::ref_repl_sim::{arb_repl_scenario, simulate_repl, ReplAction, ReplScenario};
use common::ref_sim::{
    arb_ref_scenario, simulate, RefAction, RefCrashPolicy, RefScenario, SimulatedRun,
};
use common::{
    assert_has_violations, assert_violations_exact, bs, bulk, resp_array, sha256_hex, status_ok,
    ExpectedViolation, SyntheticRunBuilder, NODE_ID,
};
use dst_schema::{
    LifecycleEvent, MutateCause, MutateRecord, NodeTracePayload, NodeTraceRecord, RespValue,
    SimDiskEventRecord, SimDiskOp, SimDiskPhase, SupervisorEventKind, SupervisorEventRecord,
};
use proptest::prelude::*;

fn proptest_cfg(default_cases: u32) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_cases);
    ProptestConfig::with_cases(cases)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BugMutator {
    DropAckedWriteOnCrash,
    CorruptFinalIncrAofTail,
    ReturnStaleOrRolledBackRead,
    InvertRealTimeWriteOrder,
    TearMgetOrMultiRead,
    FalsifyPttlNumeric,
    EarlyWaitAofAckBeforeFdatasync,
    InjectPhantomClientDelUnderMaxmemory,
    InjectUncorroboratedSelfExit1,
    InjectPhantomMonitorFrame,
}

struct Expectation {
    exact: bool,
    witnesses: Vec<ExpectedViolation>,
}

fn exact(w: ExpectedViolation) -> Expectation {
    Expectation {
        exact: true,
        witnesses: vec![w],
    }
}

fn has(witnesses: Vec<ExpectedViolation>) -> Expectation {
    Expectation {
        exact: false,
        witnesses,
    }
}

fn expect_node(inv: &'static str) -> ExpectedViolation {
    ExpectedViolation::new(inv).node(NODE_ID)
}

fn expect_op(inv: &'static str, op_id: u64) -> ExpectedViolation {
    ExpectedViolation::new(inv).op_id(op_id).node(NODE_ID)
}

fn set_k7(val: u16, ttl_ms: Option<u32>) -> RefAction {
    RefAction::SetStr {
        client: 0,
        db: 0,
        key: 7,
        val,
        ttl_ms,
    }
}

fn get_k7() -> RefAction {
    RefAction::GetStr {
        client: 0,
        db: 0,
        key: 7,
    }
}

fn prepare_scenario(mutator: BugMutator, mut sc: RefScenario) -> RefScenario {
    sc.ops.truncate(match mutator {
        BugMutator::DropAckedWriteOnCrash | BugMutator::TearMgetOrMultiRead => 24,
        _ => 30,
    });
    match mutator {
        BugMutator::DropAckedWriteOnCrash => {
            (sc.appendonly, sc.appendfsync_always) = (true, true);
            sc.ops.extend([
                set_k7(65_001, None),
                RefAction::Crash {
                    policy: RefCrashPolicy::Drop,
                },
            ]);
        }
        BugMutator::CorruptFinalIncrAofTail => {
            sc.appendonly = true;
            sc.ops.push(set_k7(65_002, None));
            if !sc.appendfsync_always {
                sc.ops.push(RefAction::WaitAof { client: 0 });
            }
        }
        BugMutator::ReturnStaleOrRolledBackRead => {
            sc.ops
                .extend([set_k7(65_011, None), set_k7(65_012, None), get_k7()]);
        }
        BugMutator::InvertRealTimeWriteOrder => {
            sc.ops
                .extend([set_k7(65_021, None), set_k7(65_022, None), get_k7()]);
        }
        BugMutator::FalsifyPttlNumeric => {
            sc.ops.extend([
                set_k7(65_061, Some(2_000)),
                RefAction::Pttl {
                    client: 0,
                    db: 0,
                    key: 7,
                },
            ]);
        }
        BugMutator::EarlyWaitAofAckBeforeFdatasync => {
            (sc.appendonly, sc.appendfsync_always) = (true, false);
            sc.ops
                .extend([set_k7(65_071, None), RefAction::WaitAof { client: 0 }]);
        }
        BugMutator::InjectPhantomClientDelUnderMaxmemory => {
            sc.maxmemory_enabled = true;
            sc.ops.push(set_k7(65_081, None));
        }
        BugMutator::TearMgetOrMultiRead
        | BugMutator::InjectUncorroboratedSelfExit1
        | BugMutator::InjectPhantomMonitorFrame => {}
    }
    sc
}

fn find_mutate_idx(b: &SyntheticRunBuilder, conn_id: &str, wire_seq: u64) -> usize {
    b.node_traces
        .iter()
        .rposition(|r| match &r.payload {
            NodeTracePayload::Mutate(m) => {
                m.conn_id.as_deref() == Some(conn_id) && m.wire_seq == Some(wire_seq)
            }
            _ => false,
        })
        .expect("matching Mutate record must exist")
}

fn op_aof_anchor(b: &SyntheticRunBuilder, op_idx: usize) -> (String, u64) {
    let op = &b.client_ops[op_idx];
    let idx = find_mutate_idx(b, &op.conn_id, op.wire_seq.expect("write wire_seq"));
    match &b.node_traces[idx].payload {
        NodeTracePayload::Mutate(m) => {
            let aof = m.aof.as_ref().expect("AOF write must carry AofAnchor");
            (aof.file.clone(), aof.end_off)
        }
        _ => panic!("expected Mutate at idx={idx}"),
    }
}

fn find_write_ev<'a>(
    b: &'a SyntheticRunBuilder,
    file: &str,
    end_off: u64,
) -> &'a SimDiskEventRecord {
    b.simdisk_events
        .iter()
        .rev()
        .find(|e| {
            e.op == SimDiskOp::Write
                && e.path.as_deref() == Some(file)
                && e.staged_size == Some(end_off)
        })
        .expect("matching SimDiskOp::Write event must exist")
}

fn remove_last_fdatasync(b: &mut SyntheticRunBuilder, file: &str, end_off: u64) {
    let pos = b
        .simdisk_events
        .iter()
        .rposition(|e| {
            e.op == SimDiskOp::Fdatasync
                && e.path.as_deref() == Some(file)
                && e.durable_size == Some(end_off)
        })
        .expect("target Fdatasync must exist");
    b.simdisk_events.remove(pos);
}

fn set_durable_entry(
    b: &mut SyntheticRunBuilder,
    phase: SimDiskPhase,
    rel_path: &str,
    size: u64,
    sha: String,
) {
    let ev = b
        .simdisk_events
        .iter_mut()
        .rev()
        .find(|e| e.phase == phase)
        .expect("matching simdisk phase event");
    let df = ev
        .durable_files
        .as_mut()
        .expect("durable_files")
        .iter_mut()
        .find(|f| f.path == rel_path)
        .expect("durable_files entry");
    (df.size, df.sha256) = (size, sha);
}

fn truncate_snapshot(
    b: &mut SyntheticRunBuilder,
    snap_id: &str,
    phase: SimDiskPhase,
    rel_path: &str,
    new_len: usize,
) {
    let bytes = b
        .snapshots
        .get_mut(snap_id)
        .expect("snapshot")
        .get_mut(rel_path)
        .expect("snapshot file");
    bytes.truncate(new_len);
    let sha = sha256_hex(bytes);
    set_durable_entry(b, phase, rel_path, new_len as u64, sha);
}

fn max_activity_us(b: &SyntheticRunBuilder) -> u64 {
    [
        b.client_ops
            .iter()
            .map(|o| o.complete_us.unwrap_or(o.invoke_us))
            .max(),
        b.node_traces.iter().map(|r| r.t_us).max(),
        b.simdisk_events.iter().map(|e| e.t_us).max(),
        b.simfaults_traces.iter().map(|e| e.t_us).max(),
    ]
    .into_iter()
    .flatten()
    .max()
    .unwrap_or(1_500_000)
}

fn apply_mutation(mutator: BugMutator, sc: &RefScenario, sim: &mut SimulatedRun) -> Expectation {
    let b = &mut sim.builder;
    match mutator {
        BugMutator::DropAckedWriteOnCrash => {
            let op_idx = *sim.metadata.acked_write_op_indices.last().expect("write");
            let op_id = b.client_ops[op_idx].op_id;
            let crash_snap = sim.metadata.crash_snap_ids.last().expect("crash").clone();
            let (file, end_off) = op_aof_anchor(b, op_idx);
            let prev_off = find_write_ev(b, &file, end_off)
                .write_off
                .expect("write_off");
            remove_last_fdatasync(b, &file, end_off);
            truncate_snapshot(
                b,
                &crash_snap,
                SimDiskPhase::Crash,
                &file,
                prev_off as usize,
            );
            truncate_snapshot(
                b,
                "final",
                SimDiskPhase::FinalSnapshot,
                &file,
                prev_off as usize,
            );
            let crash_pos = b
                .simdisk_events
                .iter()
                .rposition(|e| e.phase == SimDiskPhase::Crash)
                .expect("crash");
            for ev in &mut b.simdisk_events[crash_pos + 1..] {
                if ev.op == SimDiskOp::Open && ev.path.as_deref() == Some(file.as_str()) {
                    (ev.staged_size, ev.durable_size) = (Some(prev_off), Some(prev_off));
                }
            }
            has(vec![
                expect_op("AckedDurable", op_id).msg_contains("was lost in snapshot")
            ])
        }

        BugMutator::CorruptFinalIncrAofTail => {
            let snap = b.snapshots.get_mut("final").expect("final snapshot");
            let path = snap
                .keys()
                .find(|k| k.ends_with(".incr.aof"))
                .expect("final incr AOF")
                .clone();
            let bytes = snap.get_mut(&path).expect("incr bytes");
            assert!(bytes.len() >= 2, "final incr AOF must be non-empty");
            let n = bytes.len();
            bytes[n - 2..n].copy_from_slice(b"XX");
            let sha = sha256_hex(bytes);
            set_durable_entry(b, SimDiskPhase::FinalSnapshot, &path, n as u64, sha);
            has(vec![
                expect_node("PersistenceIntegrity").msg_contains("syntax corruption")
            ])
        }

        BugMutator::ReturnStaleOrRolledBackRead => {
            let op = &mut b.client_ops[*sim.metadata.read_op_indices.last().expect("GET")];
            assert_eq!(op.reply, Some(bulk("v65012")));
            op.reply = Some(bulk("v65011"));
            exact(expect_op("Linearizable", op.op_id))
        }

        BugMutator::InvertRealTimeWriteOrder => {
            let n = sim.metadata.acked_write_op_indices.len();
            let (w1_i, w2_i) = (
                sim.metadata.acked_write_op_indices[n - 2],
                sim.metadata.acked_write_op_indices[n - 1],
            );
            let r_id = b.client_ops[*sim.metadata.read_op_indices.last().expect("GET")].op_id;
            let w2_id = b.client_ops[w2_i].op_id;
            let t1 = find_mutate_idx(
                b,
                &b.client_ops[w1_i].conn_id,
                b.client_ops[w1_i].wire_seq.expect("w1"),
            );
            let t2 = find_mutate_idx(
                b,
                &b.client_ops[w2_i].conn_id,
                b.client_ops[w2_i].wire_seq.expect("w2"),
            );
            assert!(t1 < t2, "w1 mutate must precede w2 mutate");
            let (left, right) = b.node_traces.split_at_mut(t2);
            match (&mut left[t1].payload, &mut right[0].payload) {
                (NodeTracePayload::Mutate(m1), NodeTracePayload::Mutate(m2)) => {
                    std::mem::swap(&mut m1.conn_id, &mut m2.conn_id);
                    std::mem::swap(&mut m1.wire_seq, &mut m2.wire_seq);
                    std::mem::swap(&mut m1.argv, &mut m2.argv);
                }
                _ => panic!("expected Mutate records at t1={t1}, t2={t2}"),
            }
            has(vec![
                expect_op("Linearizable", w2_id).msg_contains("real-time order inverted"),
                expect_op("Linearizable", r_id),
            ])
        }

        BugMutator::TearMgetOrMultiRead => {
            let final_ev = b.simdisk_events.pop().expect("final snapshot event");
            assert_eq!(final_ev.phase, SimDiskPhase::FinalSnapshot);
            b.snapshots.remove("final");

            let fs_always = sc.appendonly && sc.appendfsync_always;
            let conn = format!("c_tear_b{}", b.boot_id());
            let mut t = max_activity_us(b) + 100_000;
            let fs = |exec: u64| fs_always.then_some(exec + 2_000);

            for (k, v) in [("k:tear_a", "old_a"), ("k:tear_b", "old_b")] {
                b.exec_write(
                    &conn,
                    0,
                    &["SET", k, v],
                    status_ok(),
                    t,
                    t + 5_000,
                    fs(t + 5_000),
                    t + 10_000,
                );
                t += 20_000;
            }
            let cmds: &[&[&str]] = &[&["SET", "k:tear_a", "new_a"], &["SET", "k:tear_b", "new_b"]];
            b.exec_multi(
                &conn,
                0,
                cmds,
                cmds,
                resp_array(vec![status_ok(), status_ok()]),
                t,
                t + 5_000,
                fs(t + 5_000),
                t + 10_000,
            );
            t += 20_000;
            // Torn MGET: post-MULTI `k:tear_a` combined with pre-MULTI `k:tear_b`.
            let mget_id = b.exec_read(
                &conn,
                0,
                &["MGET", "k:tear_a", "k:tear_b"],
                resp_array(vec![bulk("new_a"), bulk("old_b")]),
                t,
                t + 10_000,
            );
            assert!(t + 20_000 < 8_900_000, "tearing ops must fit before final");
            b.record_final_snapshot(8_900_000);
            exact(expect_op("MultiAtomic", mget_id))
        }

        BugMutator::FalsifyPttlNumeric => {
            let op = &mut b.client_ops[*sim.metadata.pttl_op_indices.last().expect("PTTL")];
            let orig = op
                .reply
                .as_ref()
                .and_then(RespValue::as_int)
                .expect("PTTL int");
            assert!(orig > 0, "appended PTTL must be positive, got {orig}");
            op.reply = Some(RespValue::Int { val: orig + 500 });
            exact(expect_op("Linearizable", op.op_id))
        }

        BugMutator::EarlyWaitAofAckBeforeFdatasync => {
            let wait_id =
                b.client_ops[*sim.metadata.waitaof_op_indices.last().expect("WAITAOF")].op_id;
            let write_idx = *sim.metadata.acked_write_op_indices.last().expect("write");
            let (file, end_off) = op_aof_anchor(b, write_idx);
            let prev_dur = find_write_ev(b, &file, end_off)
                .durable_size
                .expect("durable_size before WAITAOF");
            assert!(prev_dur < end_off, "write must be unfsynced before WAITAOF");
            remove_last_fdatasync(b, &file, end_off);
            truncate_snapshot(
                b,
                "final",
                SimDiskPhase::FinalSnapshot,
                &file,
                prev_dur as usize,
            );
            exact(expect_op("WaitDurability", wait_id))
        }

        BugMutator::InjectPhantomClientDelUnderMaxmemory => {
            let boot_id = b.boot_id();
            let last_seq = b
                .node_traces
                .iter()
                .filter(|r| r.boot_id == boot_id)
                .map(|r| r.seq)
                .max()
                .unwrap_or(0);
            let t_us = b
                .node_traces
                .iter()
                .map(|r| r.t_us)
                .max()
                .unwrap_or(1_500_000)
                + 10_000;
            let wall_ms = b.wall_ms_at(t_us);
            b.node_traces.push(NodeTraceRecord {
                node_id: NODE_ID.into(),
                boot_id,
                seq: last_seq + 1,
                t_us,
                wall_ms,
                payload: NodeTracePayload::Mutate(MutateRecord {
                    conn_id: Some("c_phantom".into()),
                    wire_seq: Some(999_999),
                    tx_index: 0,
                    cause: MutateCause::Client,
                    db: 0,
                    slot: -1,
                    argv: vec![bs("DEL"), bs("k:7")],
                    aof: None,
                    repl: None,
                    migration_job: None,
                }),
            });
            exact(expect_node("Linearizable").msg_contains("unmatched cause=client"))
        }

        BugMutator::InjectUncorroboratedSelfExit1 => {
            let boot_id = b.boot_id();
            let (pid, last_t) = b
                .supervisor_events
                .iter()
                .rev()
                .find(|ev| ev.boot_id == boot_id)
                .map_or((1001, 2_000_000), |ev| (ev.pid, ev.t_us));
            b.supervisor_events.push(SupervisorEventRecord {
                t_us: last_t + 10_000,
                node_id: NODE_ID.into(),
                boot_id,
                event: SupervisorEventKind::SelfExit,
                pid,
                expected: false,
                exit_code: Some(1),
                signal: None,
                crash_id: None,
            });
            exact(expect_node("ProcessCrash"))
        }

        BugMutator::InjectPhantomMonitorFrame => {
            let recv_us = b
                .side_effects
                .last()
                .map_or(2_000_000, |se| se.recv_us + 10_000);
            b.add_monitor("mon0", 0, &["SET", "k:phantom", "ghost_val"], recv_us);
            exact(expect_node("NoLostVisibility"))
        }
    }
}

fn run_mutator_case(mutator: BugMutator, raw: RefScenario) {
    let scenario = prepare_scenario(mutator, raw);
    let mut sim = simulate(&scenario);
    let exp = apply_mutation(mutator, &scenario, &mut sim);
    let report = sim.builder.check_fast();
    if exp.exact {
        assert_violations_exact(&report, &exp.witnesses);
    } else {
        assert_has_violations(&report, &exp.witnesses);
    }
}

proptest! {
    #![proptest_config(proptest_cfg(64))]

    #[test]
    fn mutator_drop_acked_write_on_crash(scenario in arb_ref_scenario()) {
        run_mutator_case(BugMutator::DropAckedWriteOnCrash, scenario);
    }

    #[test]
    fn mutator_corrupt_final_incr_aof_tail(scenario in arb_ref_scenario()) {
        run_mutator_case(BugMutator::CorruptFinalIncrAofTail, scenario);
    }

    #[test]
    fn mutator_return_stale_or_rolled_back_read(scenario in arb_ref_scenario()) {
        run_mutator_case(BugMutator::ReturnStaleOrRolledBackRead, scenario);
    }

    #[test]
    fn mutator_invert_real_time_write_order(scenario in arb_ref_scenario()) {
        run_mutator_case(BugMutator::InvertRealTimeWriteOrder, scenario);
    }

    #[test]
    fn mutator_tear_mget_or_multi_read(scenario in arb_ref_scenario()) {
        run_mutator_case(BugMutator::TearMgetOrMultiRead, scenario);
    }

    #[test]
    fn mutator_falsify_pttl_numeric(scenario in arb_ref_scenario()) {
        run_mutator_case(BugMutator::FalsifyPttlNumeric, scenario);
    }

    #[test]
    fn mutator_early_waitaof_ack_before_fdatasync(scenario in arb_ref_scenario()) {
        run_mutator_case(BugMutator::EarlyWaitAofAckBeforeFdatasync, scenario);
    }

    #[test]
    fn mutator_inject_phantom_client_del_under_maxmemory(scenario in arb_ref_scenario()) {
        run_mutator_case(BugMutator::InjectPhantomClientDelUnderMaxmemory, scenario);
    }

    #[test]
    fn mutator_inject_uncorroborated_self_exit_1(scenario in arb_ref_scenario()) {
        run_mutator_case(BugMutator::InjectUncorroboratedSelfExit1, scenario);
    }

    #[test]
    fn mutator_inject_phantom_monitor_frame(scenario in arb_ref_scenario()) {
        run_mutator_case(BugMutator::InjectPhantomMonitorFrame, scenario);
    }

    #[test]
    fn mutator_repl_regress_prefix_within_boot(scenario in arb_repl_scenario()) {
        run_repl_mutator_case(ReplBugMutator::RegressReplicaPrefixInBoot, scenario);
    }

    #[test]
    fn mutator_repl_inject_phantom_replica_write(scenario in arb_repl_scenario()) {
        run_repl_mutator_case(ReplBugMutator::InjectPhantomReplicaWrite, scenario);
    }

    #[test]
    fn mutator_repl_illegal_psync_continue(scenario in arb_repl_scenario()) {
        run_repl_mutator_case(ReplBugMutator::IllegalPsyncContinueDivergent, scenario);
    }

    #[test]
    fn mutator_repl_early_waitaof_before_replica_fdatasync(scenario in arb_repl_scenario()) {
        run_repl_mutator_case(ReplBugMutator::EarlyWaitAofReplicaBeforeFdatasync, scenario);
    }

    #[test]
    fn mutator_repl_drop_waitaof_replica_durable_on_crash(scenario in arb_repl_scenario()) {
        run_repl_mutator_case(ReplBugMutator::DropWaitAofReplicaDurableOnCrash, scenario);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplBugMutator {
    RegressReplicaPrefixInBoot,
    InjectPhantomReplicaWrite,
    IllegalPsyncContinueDivergent,
    EarlyWaitAofReplicaBeforeFdatasync,
    DropWaitAofReplicaDurableOnCrash,
}

fn run_repl_mutator_case(mutator: ReplBugMutator, mut sc: ReplScenario) {
    sc.node_count = 2;
    sc.actions.truncate(12);
    // Ensure a clean, synced tail targeting whichever node (0 or 1) is currently the replica
    // after any random Failover in the prefix.
    sc.actions.extend([
        ReplAction::ReplicaFullResync { replica: 0 },
        ReplAction::ReplicaFullResync { replica: 1 },
        ReplAction::PrimarySet {
            key: 3,
            val: 9001,
            fsync_primary: true,
        },
        ReplAction::ReplicaApplyNext {
            replica: 0,
            fsync: true,
        },
        ReplAction::ReplicaApplyNext {
            replica: 1,
            fsync: true,
        },
        ReplAction::PrimarySet {
            key: 3,
            val: 9002,
            fsync_primary: true,
        },
        ReplAction::ReplicaApplyNext {
            replica: 0,
            fsync: true,
        },
        ReplAction::ReplicaApplyNext {
            replica: 1,
            fsync: true,
        },
        ReplAction::ReplicaContinue { replica: 0 },
        ReplAction::ReplicaContinue { replica: 1 },
        ReplAction::WaitAof {
            local: true,
            min_replicas: 1,
        },
    ]);
    if mutator == ReplBugMutator::DropWaitAofReplicaDurableOnCrash {
        sc.actions.push(ReplAction::ReplicaCrash { replica: 0 });
        sc.actions.push(ReplAction::ReplicaCrash { replica: 1 });
    }

    let mut sim = simulate_repl(&sc);
    let replica_node = if sim.primary_node_at_end == "n1" {
        "n2".to_owned()
    } else {
        "n1".to_owned()
    };

    let expected = match mutator {
        ReplBugMutator::RegressReplicaPrefixInBoot => {
            let &(ref nid, idx) = sim
                .replica_eu_trace_indices
                .last()
                .expect("at least one replica EU");
            if let NodeTracePayload::Mutate(m) = &mut sim.builder.node_traces[idx].payload {
                let r = m.repl.as_mut().expect("repl anchor");
                r.end_off = 1;
            }
            ExpectedViolation::new("ReplicaLineage")
                .node(nid.clone())
                .msg_contains("stale-prefix regression")
        }
        ReplBugMutator::InjectPhantomReplicaWrite => {
            let &(ref nid, idx) = sim
                .replica_eu_trace_indices
                .last()
                .expect("at least one replica EU");
            if let NodeTracePayload::Mutate(m) = &mut sim.builder.node_traces[idx].payload {
                m.argv = vec![bs("SET"), bs("k:phantom"), bs("evil")];
            }
            ExpectedViolation::new("ReplicaLineage")
                .node(nid.clone())
                .msg_contains("phantom/divergent replica write")
        }
        ReplBugMutator::IllegalPsyncContinueDivergent => {
            let &(ref nid, idx) = sim
                .continue_trace_indices
                .last()
                .expect("at least one +CONTINUE");
            if let NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                primary_initial_offset,
                ..
            }) = &mut sim.builder.node_traces[idx].payload
            {
                *primary_initial_offset += 10_000;
            }
            ExpectedViolation::new("ReplicaLineage")
                .node(nid.clone())
                .msg_contains("illegal +CONTINUE")
        }
        ReplBugMutator::EarlyWaitAofReplicaBeforeFdatasync => {
            let op_idx = *sim
                .waitaof_op_indices
                .last()
                .expect("at least one replica-acked WAITAOF");
            let wait_op_id = sim.builder.client_ops[op_idx].op_id;
            let wait_node = sim.builder.client_ops[op_idx].target_node.clone();
            let comp_us = sim.builder.client_ops[op_idx]
                .complete_us
                .expect("WAITAOF complete_us");
            // Delay the replica's last Fdatasync by 10us past WAITAOF completion.
            let pos = sim
                .builder
                .simdisk_events
                .iter()
                .rposition(|e| {
                    e.node_id == replica_node && e.op == SimDiskOp::Fdatasync && e.t_us <= comp_us
                })
                .expect("replica Fdatasync before WAITAOF");
            sim.builder.simdisk_events[pos].t_us = comp_us + 10;
            ExpectedViolation::new("WaitDurability")
                .node(wait_node)
                .op_id(wait_op_id)
                .msg_contains("durable replica(s)")
        }
        ReplBugMutator::DropWaitAofReplicaDurableOnCrash => {
            let op_idx = *sim
                .waitaof_op_indices
                .last()
                .expect("at least one replica-acked WAITAOF");
            let wait_op_id = sim.builder.client_ops[op_idx].op_id;
            let wait_node = sim.builder.client_ops[op_idx].target_node.clone();
            // Truncate the replica's final & last crash incr AOF to 0 bytes (SabotageDropDurableBytes).
            let crash_ev = sim
                .builder
                .simdisk_events
                .iter_mut()
                .rev()
                .find(|e| e.node_id == replica_node && e.phase == SimDiskPhase::Crash)
                .expect("replica crash event");
            crash_ev.crash_policy =
                Some(dst_schema::CrashPolicy::SabotageDropDurableBytes { max_bytes: 512 });
            let crash_id = crash_ev.crash_id.expect("crash_id");
            let snap_id = format!("crash_{crash_id}");
            let empty_sha = sha256_hex(&[]);
            let mut truncated_path = String::new();
            for df in crash_ev.durable_files.as_mut().expect("durable_files") {
                if df.path.ends_with(".incr.aof") {
                    df.size = 0;
                    df.sha256 = empty_sha.clone();
                    truncated_path = df.path.clone();
                }
            }
            if replica_node == "n1" {
                if let Some(files) = sim.builder.snapshots.get_mut(&snap_id) {
                    if let Some(bytes) = files.get_mut(&truncated_path) {
                        bytes.clear();
                    }
                }
            } else if let Some(files) = sim
                .builder
                .extra_snapshots
                .get_mut(&(replica_node.clone(), snap_id))
            {
                if let Some(bytes) = files.get_mut(&truncated_path) {
                    bytes.clear();
                }
            }
            ExpectedViolation::new("WaitDurability")
                .node(wait_node)
                .op_id(wait_op_id)
                .msg_contains("preserved it across subsequent snapshots")
        }
    };

    let report = sim.builder.check_fast();
    assert_has_violations(&report, &[expected]);
}
