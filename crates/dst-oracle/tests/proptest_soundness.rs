// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Property-based soundness suite for `dst-oracle`: verifies zero false positives across
//! randomly generated `RefSim` scenarios and exercises live Valkey snapshot verification
//! across all persistence, eviction, clock, multi-DB, transaction, and data-type modes.

mod common;

use common::ref_repl_sim::{arb_repl_scenario, simulate_repl, ReplAction, ReplScenario};
use common::ref_sim::{arb_ref_scenario, simulate, RefAction, RefCrashPolicy, RefScenario};
use common::{assert_ok, locate_live_bins};
use proptest::prelude::*;

fn proptest_cfg(default_cases: u32) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_cases);
    ProptestConfig::with_cases(cases)
}

proptest! {
    #![proptest_config(proptest_cfg(256))]

    #[test]
    fn ref_sim_soundness_zero_false_positives(scenario in arb_ref_scenario()) {
        assert_ok(&simulate(&scenario).builder.check_fast());
    }

    #[test]
    fn ref_repl_sim_multinode_soundness_zero_false_positives(scenario in arb_repl_scenario()) {
        assert_ok(&simulate_repl(&scenario).builder.check_fast());
    }
}

fn sc(
    appendonly: bool,
    appendfsync_always: bool,
    maxmemory_enabled: bool,
    ops: Vec<RefAction>,
) -> RefScenario {
    RefScenario {
        appendonly,
        appendfsync_always,
        maxmemory_enabled,
        ops,
    }
}
fn set(client: u8, db: u8, key: u8, val: u16, ttl_ms: Option<u32>) -> RefAction {
    RefAction::SetStr {
        client,
        db,
        key,
        val,
        ttl_ms,
    }
}
fn get(client: u8, db: u8, key: u8) -> RefAction {
    RefAction::GetStr { client, db, key }
}
fn pttl(client: u8, db: u8, key: u8) -> RefAction {
    RefAction::Pttl { client, db, key }
}
fn mget(client: u8, db: u8, keys: [u8; 3]) -> RefAction {
    RefAction::Mget { client, db, keys }
}
fn incr(client: u8, db: u8, key: u8) -> RefAction {
    RefAction::Incr { client, db, key }
}
fn list(client: u8, db: u8, key: u8, push: bool, val: u16) -> RefAction {
    RefAction::ListPushPop {
        client,
        db,
        key,
        push,
        val,
    }
}
fn hash(client: u8, db: u8, key: u8, field: u8, val: u16, read: bool) -> RefAction {
    RefAction::HashSetGet {
        client,
        db,
        key,
        field,
        val,
        read,
    }
}
fn rset(client: u8, db: u8, key: u8, member: u8, add: bool) -> RefAction {
    RefAction::SetAddRem {
        client,
        db,
        key,
        member,
        add,
    }
}
fn zset(client: u8, db: u8, key: u8, member: u8, score_tenths: i16, read: bool) -> RefAction {
    RefAction::ZSetAddRange {
        client,
        db,
        key,
        member,
        score_tenths,
        read,
    }
}
fn multi(client: u8, db: u8, k1: u8, v1: u16, k2: u8) -> RefAction {
    RefAction::MultiSetGet {
        client,
        db,
        k1,
        v1,
        k2,
    }
}

#[test]
fn ref_sim_live_snapshot_soundness_matrix() {
    use RefAction::{
        ClockJump, Crash, Del, FlushDb, SaveOrRewrite, SwapDb, WaitAof, WrongTypeAttempt,
    };
    use RefCrashPolicy::{Drop, Land, UnsyncedPrefix};
    let has_live = locate_live_bins().is_some();

    let matrix = [
        // 1. AOF always + BGREWRITEAOF + Drop crash.
        sc(
            true,
            true,
            false,
            vec![
                set(0, 0, 0, 9, Some(2_000)),
                incr(1, 0, 0),
                set(2, 0, 1, 11, None),
                SaveOrRewrite,
                set(0, 0, 2, 23, None),
                Del {
                    client: 1,
                    db: 0,
                    key: 1,
                },
                Crash { policy: Drop },
                get(0, 0, 0),
                mget(1, 0, [0, 1, 2]),
                SaveOrRewrite,
            ],
        ),
        // 2. AOF everysec + UnsyncedPrefix + WAITAOF.
        sc(
            true,
            false,
            false,
            vec![
                set(0, 0, 0, 15, None),
                WaitAof { client: 0 },
                set(1, 0, 1, 25, None),
                incr(2, 0, 0),
                list(0, 0, 2, true, 7),
                Crash {
                    policy: UnsyncedPrefix,
                },
                get(0, 0, 0),
                get(1, 0, 1),
                set(0, 0, 3, 35, None),
                WaitAof { client: 0 },
                Crash { policy: Drop },
                get(2, 0, 3),
            ],
        ),
        // 3. RDB-only + SaveOrRewrite + Land crash.
        sc(
            false,
            false,
            false,
            vec![
                set(0, 0, 0, 12, Some(4_000)),
                hash(1, 0, 1, 0, 44, false),
                rset(2, 0, 2, 1, true),
                zset(0, 0, 3, 2, -25, false),
                SaveOrRewrite,
                set(1, 0, 4, 99, None),
                Crash { policy: Land },
                get(0, 0, 0),
                get(1, 0, 4),
                hash(2, 0, 1, 0, 0, true),
                zset(0, 0, 3, 0, 0, true),
            ],
        ),
        // 4. maxmemory + TTL + ClockJump.
        sc(
            true,
            true,
            true,
            vec![
                set(0, 0, 0, 1, Some(450)),
                set(1, 0, 1, 2, Some(2_500)),
                set(2, 0, 2, 3, None),
                set(0, 0, 3, 4, None),
                set(1, 0, 4, 5, None),
                set(2, 0, 5, 6, Some(1_800)),
                pttl(0, 0, 0),
                ClockJump { delta_ms: 900 },
                set(1, 0, 6, 7, Some(1_500)),
                get(2, 0, 0),
                pttl(0, 0, 1),
                ClockJump { delta_ms: -200 },
                pttl(1, 0, 6),
                Crash { policy: Drop },
                get(0, 0, 6),
            ],
        ),
        // 5. multi-DB SWAPDB + FLUSHDB + MULTI.
        sc(
            true,
            true,
            false,
            vec![
                set(0, 0, 0, 101, None),
                set(1, 1, 1, 202, None),
                multi(2, 0, 2, 303, 0),
                multi(0, 1, 3, 404, 1),
                SwapDb,
                mget(1, 0, [0, 1, 3]),
                mget(2, 1, [0, 1, 2]),
                FlushDb { db: 0 },
                get(0, 0, 1),
                get(1, 1, 0),
                SaveOrRewrite,
                SwapDb,
                Crash { policy: Drop },
                mget(0, 0, [0, 2, 1]),
            ],
        ),
        // 6. All 5 types + WrongType.
        sc(
            true,
            false,
            false,
            vec![
                set(0, 0, 0, 10, None),
                incr(1, 0, 0),
                set(2, 0, 5, 9, None),
                incr(0, 0, 5),
                list(1, 0, 1, true, 11),
                list(2, 0, 1, true, 12),
                list(0, 0, 1, false, 0),
                hash(1, 0, 2, 1, 21, false),
                hash(2, 0, 2, 2, 22, false),
                hash(0, 0, 2, 1, 0, true),
                rset(1, 0, 3, 1, true),
                rset(2, 0, 3, 2, true),
                rset(0, 0, 3, 1, false),
                zset(1, 0, 4, 1, -15, false),
                zset(2, 0, 4, 2, 0, false),
                zset(0, 0, 4, 3, 35, false),
                zset(1, 0, 4, 0, 0, true),
                WrongTypeAttempt {
                    client: 2,
                    db: 0,
                    key: 0,
                },
                WrongTypeAttempt {
                    client: 0,
                    db: 0,
                    key: 2,
                },
                get(1, 0, 1),
                get(2, 0, 3),
                get(0, 0, 4),
                SaveOrRewrite,
                Crash { policy: Land },
                get(0, 0, 5),
                hash(1, 0, 2, 2, 0, true),
                zset(2, 0, 4, 0, 0, true),
            ],
        ),
    ];

    for scenario in matrix {
        let sim = simulate(&scenario);
        assert_ok(&sim.builder.check_fast());
        if has_live {
            assert_ok(&sim.builder.check_live().expect("live bins resolved"));
        }
    }

    // Multi-node replication live-snapshot soundness check (3 nodes, multi-hop failover,
    // FULLRESYNC, +CONTINUE, WAIT/WAITAOF, and replica crash recovery).
    let repl_sc = ReplScenario {
        node_count: 3,
        appendfsync_always: true,
        actions: vec![
            ReplAction::PrimarySet {
                key: 0,
                val: 11,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 2,
                fsync: true,
            },
            ReplAction::Wait { min_replicas: 2 },
            ReplAction::WaitAof {
                local: true,
                min_replicas: 2,
            },
            ReplAction::ReplicaRead { replica: 1, key: 0 },
            ReplAction::Failover { new_primary: 1 },
            ReplAction::ReplicaContinue { replica: 0 },
            ReplAction::ReplicaContinue { replica: 2 },
            ReplAction::PrimarySet {
                key: 1,
                val: 22,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 2,
                fsync: true,
            },
            ReplAction::WaitAof {
                local: true,
                min_replicas: 1,
            },
            ReplAction::ReplicaCrash { replica: 2 },
            ReplAction::ReplicaFullResync { replica: 2 },
            ReplAction::ReplicaRead { replica: 2, key: 1 },
            ReplAction::Failover { new_primary: 2 },
            ReplAction::ReplicaContinue { replica: 1 },
            ReplAction::PrimarySet {
                key: 2,
                val: 33,
                fsync_primary: true,
            },
            ReplAction::ReplicaApplyNext {
                replica: 1,
                fsync: true,
            },
            ReplAction::WaitAof {
                local: true,
                min_replicas: 1,
            },
        ],
    };
    let repl_sim = simulate_repl(&repl_sc);
    assert_ok(&repl_sim.builder.check_fast());
    if has_live {
        assert_ok(&repl_sim.builder.check_live().expect("live bins resolved"));
    }
}
