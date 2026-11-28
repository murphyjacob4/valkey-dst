// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Independent deterministic reference simulator (`RefSim`) for `proptest` soundness and
//! completeness suites. Deliberately avoids calling `dst_oracle::kv_model` so `RefSim`
//! independently cross-checks `kv_model`, `durability`, and `linearizability`.

use super::{
    bulk, rdb_finish, rdb_push_bytes, rdb_push_len, resp_array, resp_err, resp_int, status_ok,
    SyntheticRunBuilder,
};
use dst_schema::{BootMode, CrashPolicy, RespValue};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const WRONGTYPE_MSG: &str = "WRONGTYPE Operation against a key holding the wrong kind of value";
const NOT_INT_MSG: &str = "ERR value is not an integer or out of range";

/// Crash durability policy exercised by [`RefAction::Crash`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefCrashPolicy {
    Drop,
    Land,
    UnsyncedPrefix,
}

impl RefCrashPolicy {
    fn to_schema(self) -> CrashPolicy {
        match self {
            Self::Drop => CrashPolicy::Drop,
            Self::Land => CrashPolicy::Land,
            Self::UnsyncedPrefix => CrashPolicy::UnsyncedPrefix,
        }
    }
}

/// Single logical action in a generated [`RefScenario`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefAction {
    SetStr {
        client: u8,
        db: u8,
        key: u8,
        val: u16,
        ttl_ms: Option<u32>,
    },
    GetStr {
        client: u8,
        db: u8,
        key: u8,
    },
    Pttl {
        client: u8,
        db: u8,
        key: u8,
    },
    Mget {
        client: u8,
        db: u8,
        keys: [u8; 3],
    },
    Del {
        client: u8,
        db: u8,
        key: u8,
    },
    Incr {
        client: u8,
        db: u8,
        key: u8,
    },
    ListPushPop {
        client: u8,
        db: u8,
        key: u8,
        push: bool,
        val: u16,
    },
    HashSetGet {
        client: u8,
        db: u8,
        key: u8,
        field: u8,
        val: u16,
        read: bool,
    },
    SetAddRem {
        client: u8,
        db: u8,
        key: u8,
        member: u8,
        add: bool,
    },
    ZSetAddRange {
        client: u8,
        db: u8,
        key: u8,
        member: u8,
        score_tenths: i16,
        read: bool,
    },
    MultiSetGet {
        client: u8,
        db: u8,
        k1: u8,
        v1: u16,
        k2: u8,
    },
    SwapDb,
    FlushDb {
        db: u8,
    },
    WaitAof {
        client: u8,
    },
    ClockJump {
        delta_ms: i32,
    },
    SaveOrRewrite,
    Crash {
        policy: RefCrashPolicy,
    },
    WrongTypeAttempt {
        client: u8,
        db: u8,
        key: u8,
    },
}

/// Complete `proptest`-generatable simulation scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefScenario {
    pub appendonly: bool,
    pub appendfsync_always: bool,
    pub maxmemory_enabled: bool,
    pub ops: Vec<RefAction>,
}

/// Exact structural indices recorded by [`simulate`] for deterministic single-bug mutators.
#[derive(Debug, Clone, Default)]
pub struct RefRunMetadata {
    pub acked_write_op_indices: Vec<usize>,
    pub acked_write_op_ids: Vec<u64>,
    pub read_op_indices: Vec<usize>,
    pub pttl_op_indices: Vec<usize>,
    pub mget_op_indices: Vec<usize>,
    pub multi_op_indices: Vec<usize>,
    pub waitaof_op_indices: Vec<usize>,
    pub monitor_side_effect_indices: Vec<usize>,
    pub crash_snap_ids: Vec<String>,
    pub has_final_snapshot: bool,
}

/// Output of [`simulate`]: ready-to-verify run builder plus mutator metadata.
#[derive(Debug, Clone)]
pub struct SimulatedRun {
    pub builder: SyntheticRunBuilder,
    pub metadata: RefRunMetadata,
}

#[derive(Debug, Clone, PartialEq)]
enum RefVal {
    Str(String),
    List(VecDeque<String>),
    Hash(BTreeMap<String, String>),
    Set(BTreeSet<String>),
    ZSet(BTreeMap<String, f64>),
}

type RefKvMap = BTreeMap<(u32, String), (RefVal, Option<i64>)>;

struct OpCtx {
    conn: String,
    db: u32,
    win: (u64, u64, Option<u64>, u64),
    wall_ms: i64,
}

struct RefSimState {
    builder: SyntheticRunBuilder,
    meta: RefRunMetadata,
    appendonly: bool,
    fsync_always: bool,
    maxmemory: bool,
    kv: RefKvMap,
    base_kv: RefKvMap,
    incr_journal: Vec<(u64, RefKvMap)>,
    durable_rdb_kv: RefKvMap,
    has_durable_rdb: bool,
    cur_us: u64,
    boot_ready_us: u64,
    conn_last_complete: [u64; 3],
    max_complete_us: u64,
    crash_windows: Vec<(u64, u64)>,
}

impl RefSimState {
    fn new(sc: &RefScenario) -> Self {
        let mut builder = if !sc.appendonly {
            let mut b = SyntheticRunBuilder::new_rdb_only();
            b.add_bootstrap_rdb_init();
            b
        } else {
            let mut b = if sc.appendfsync_always {
                SyntheticRunBuilder::new_aof_always()
            } else {
                SyntheticRunBuilder::new_aof_everysec()
            };
            b.add_bootstrap_aof_init();
            b
        };
        if sc.maxmemory_enabled {
            builder.with_maxmemory(1_048_576);
        }
        Self {
            builder,
            meta: RefRunMetadata::default(),
            appendonly: sc.appendonly,
            fsync_always: sc.appendonly && sc.appendfsync_always,
            maxmemory: sc.maxmemory_enabled,
            kv: BTreeMap::new(),
            base_kv: BTreeMap::new(),
            incr_journal: Vec::new(),
            durable_rdb_kv: BTreeMap::new(),
            has_durable_rdb: false,
            cur_us: 1_550_000,
            boot_ready_us: 1_500_000,
            conn_last_complete: [1_500_000; 3],
            max_complete_us: 1_500_000,
            crash_windows: Vec::new(),
        }
    }

    fn ctx(&mut self, client: u8, db: u8, step: usize) -> OpCtx {
        let c = (client % 3) as usize;
        self.cur_us += 90_000;
        let exec = self.cur_us;
        // Cross-client overlapping windows (~120ms > 90ms step) while remaining linearizable.
        let back = if (step + c).is_multiple_of(3) {
            120_000
        } else {
            8_000
        };
        let invoke = exec
            .saturating_sub(back)
            .max(self.conn_last_complete[c] + 1_000)
            .max(self.boot_ready_us);
        let done = exec + 5_000;
        self.conn_last_complete[c] = done;
        self.max_complete_us = self.max_complete_us.max(done);
        let wall_ms = self.builder.wall_ms_at(exec);
        OpCtx {
            conn: format!("c{c}_b{}", self.builder.boot_id()),
            db: u32::from(db % 2),
            win: (
                invoke,
                exec,
                self.fsync_always.then_some(exec + 2_000),
                done,
            ),
            wall_ms,
        }
    }

    fn record_journal(&mut self) {
        if self.appendonly {
            self.incr_journal
                .push((self.builder.active_aof_offsets().0, self.kv.clone()));
        }
    }

    fn push_monitor(&mut self, db: u32, argv: &[&str], recv_us: u64) {
        self.meta
            .monitor_side_effect_indices
            .push(self.builder.side_effects.len());
        self.builder.add_monitor("mon0", db, argv, recv_us);
    }

    fn get_live(&self, db: u32, key: &str, wall_ms: i64) -> Option<&RefVal> {
        self.kv
            .get(&(db, key.into()))
            .and_then(|(v, exp)| exp.is_none_or(|e| wall_ms <= e).then_some(v))
    }

    fn lazy_expire(&mut self, c: &OpCtx, key: &str) {
        if self
            .kv
            .get(&(c.db, key.into()))
            .and_then(|(_, e)| *e)
            .is_some_and(|e| c.wall_ms > e)
        {
            self.builder.record_internal_mutate(
                c.db,
                &["UNLINK", key],
                c.win.1 - 2,
                self.fsync_always.then_some(c.win.1 - 1),
            );
            self.kv.remove(&(c.db, key.into()));
            self.record_journal();
        }
    }

    fn maybe_evict(&mut self, c: &OpCtx, skip_key: &str, step: usize) {
        if !self.maxmemory || self.kv.len() < 5 || !step.is_multiple_of(4) {
            return;
        }
        if let Some((vdb, vk)) = self
            .kv
            .keys()
            .find(|(d, k)| !(*d == c.db && k == skip_key))
            .cloned()
        {
            self.builder.record_internal_mutate(
                vdb,
                &["DEL", &vk],
                c.win.1 - 2,
                self.fsync_always.then_some(c.win.1 - 1),
            );
            self.kv.remove(&(vdb, vk));
            self.record_journal();
        }
    }

    fn write(&mut self, c: &OpCtx, argv: &[&str], reply: RespValue) {
        self.write_prop(c, argv, argv, reply);
    }

    fn write_prop(&mut self, c: &OpCtx, cli: &[&str], prop: &[&str], reply: RespValue) {
        let idx = self.builder.client_ops.len();
        let (op_id, _) = self.builder.exec_write_propagated(
            &c.conn, c.db, cli, prop, reply, c.win.0, c.win.1, c.win.2, c.win.3,
        );
        self.meta.acked_write_op_indices.push(idx);
        self.meta.acked_write_op_ids.push(op_id);
        self.push_monitor(c.db, cli, c.win.3);
        self.record_journal();
    }

    fn read(&mut self, c: &OpCtx, argv: &[&str], reply: RespValue, pure: bool) -> usize {
        let idx = self.builder.client_ops.len();
        self.builder
            .exec_read(&c.conn, c.db, argv, reply, c.win.0, c.win.3);
        if pure {
            self.meta.read_op_indices.push(idx);
        }
        self.push_monitor(c.db, argv, c.win.3);
        idx
    }

    fn wrongtype(&mut self, c: &OpCtx, argv: &[&str]) {
        self.read(c, argv, resp_err("WRONGTYPE", WRONGTYPE_MSG), false);
    }

    fn eval_get(&self, db: u32, key: &str, wall_ms: i64) -> RespValue {
        match self.get_live(db, key, wall_ms) {
            None => RespValue::Nil,
            Some(RefVal::Str(s)) => bulk(s),
            Some(_) => resp_err("WRONGTYPE", WRONGTYPE_MSG),
        }
    }

    fn lpush(&mut self, c: &OpCtx, k: &str, elem: &str) {
        self.lazy_expire(c, k);
        let len = match self
            .kv
            .entry((c.db, k.into()))
            .or_insert_with(|| (RefVal::List(VecDeque::new()), None))
        {
            (RefVal::List(l), _) => {
                l.push_front(elem.into());
                Some(l.len() as i64)
            }
            _ => None,
        };
        match len {
            Some(n) => self.write(c, &["LPUSH", k, elem], resp_int(n)),
            None => self.wrongtype(c, &["LPUSH", k, elem]),
        }
    }

    fn step(&mut self, step: usize, action: &RefAction) {
        match *action {
            RefAction::SetStr {
                client,
                db,
                key,
                val,
                ttl_ms,
            } => {
                let (c, k) = (self.ctx(client, db, step), key_name(key));
                let v = if val.is_multiple_of(3) {
                    val.to_string()
                } else {
                    format!("v{val}")
                };
                self.maybe_evict(&c, &k, step);
                let exp = ttl_ms.map(|ms| c.wall_ms + i64::from(ms.max(1)));
                self.kv
                    .insert((c.db, k.clone()), (RefVal::Str(v.clone()), exp));
                if let Some(exp_ms) = exp {
                    let (ttl_s, exp_s) = (ttl_ms.unwrap().max(1).to_string(), exp_ms.to_string());
                    self.write_prop(
                        &c,
                        &["SET", &k, &v, "PX", &ttl_s],
                        &["SET", &k, &v, "PXAT", &exp_s],
                        status_ok(),
                    );
                } else {
                    self.write(&c, &["SET", &k, &v], status_ok());
                }
            }
            RefAction::GetStr { client, db, key } => {
                let (c, k) = (self.ctx(client, db, step), key_name(key));
                let r = self.eval_get(c.db, &k, c.wall_ms);
                self.read(&c, &["GET", &k], r, true);
            }
            RefAction::Pttl { client, db, key } => {
                let (c, k) = (self.ctx(client, db, step), key_name(key));
                let r = match self.kv.get(&(c.db, k.clone())) {
                    None => resp_int(-2),
                    Some((_, None)) => resp_int(-1),
                    Some((_, Some(e))) if c.wall_ms > *e => resp_int(-2),
                    Some((_, Some(e))) => resp_int((e - c.wall_ms).max(0)),
                };
                let idx = self.read(&c, &["PTTL", &k], r, true);
                self.meta.pttl_op_indices.push(idx);
            }
            RefAction::Mget { client, db, keys } => {
                let c = self.ctx(client, db, step);
                let ks = [key_name(keys[0]), key_name(keys[1]), key_name(keys[2])];
                let elems = ks
                    .iter()
                    .map(|k| match self.eval_get(c.db, k, c.wall_ms) {
                        b @ RespValue::Bulk { .. } => b,
                        _ => RespValue::Nil,
                    })
                    .collect();
                let idx = self.read(
                    &c,
                    &["MGET", &ks[0], &ks[1], &ks[2]],
                    resp_array(elems),
                    true,
                );
                self.meta.mget_op_indices.push(idx);
            }
            RefAction::Del { client, db, key } => {
                let (c, k) = (self.ctx(client, db, step), key_name(key));
                self.lazy_expire(&c, &k);
                if self.kv.remove(&(c.db, k.clone())).is_some() {
                    self.write(&c, &["DEL", &k], resp_int(1));
                } else {
                    self.read(&c, &["DEL", &k], resp_int(0), false);
                }
            }
            RefAction::Incr { client, db, key } => {
                let (c, k) = (self.ctx(client, db, step), key_name(key));
                self.lazy_expire(&c, &k);
                let res = match self
                    .kv
                    .entry((c.db, k.clone()))
                    .or_insert_with(|| (RefVal::Str("0".into()), None))
                {
                    (RefVal::Str(s), _) => match parse_strict_i64(s).and_then(|v| v.checked_add(1))
                    {
                        Some(n) => {
                            *s = n.to_string();
                            Ok(n)
                        }
                        None => Err(false),
                    },
                    _ => Err(true),
                };
                match res {
                    Ok(n) => self.write(&c, &["INCR", &k], resp_int(n)),
                    Err(false) => {
                        self.read(&c, &["INCR", &k], resp_err("ERR", NOT_INT_MSG), false);
                    }
                    Err(true) => self.wrongtype(&c, &["INCR", &k]),
                }
            }
            RefAction::ListPushPop {
                client,
                db,
                key,
                push,
                val,
            } => {
                let (c, k) = (self.ctx(client, db, step), key_name(key));
                if push {
                    self.lpush(&c, &k, &format!("le{val}"));
                } else {
                    self.lazy_expire(&c, &k);
                    match self.kv.get_mut(&(c.db, k.clone())) {
                        None => {
                            self.read(&c, &["RPOP", &k], RespValue::Nil, false);
                        }
                        Some((RefVal::List(l), _)) => {
                            let popped = l.pop_back().expect("non-empty list");
                            if l.is_empty() {
                                self.kv.remove(&(c.db, k.clone()));
                            }
                            self.write(&c, &["RPOP", &k], bulk(&popped));
                        }
                        Some(_) => self.wrongtype(&c, &["RPOP", &k]),
                    }
                }
            }
            RefAction::HashSetGet {
                client,
                db,
                key,
                field,
                val,
                read,
            } => {
                let (c, k, f) = (
                    self.ctx(client, db, step),
                    key_name(key),
                    format!("f{}", field % 4),
                );
                if read {
                    let r = match self.get_live(c.db, &k, c.wall_ms) {
                        None => RespValue::Nil,
                        Some(RefVal::Hash(h)) => h.get(&f).map_or(RespValue::Nil, |v| bulk(v)),
                        Some(_) => resp_err("WRONGTYPE", WRONGTYPE_MSG),
                    };
                    self.read(&c, &["HGET", &k, &f], r, true);
                } else {
                    self.lazy_expire(&c, &k);
                    let v = format!("hv{val}");
                    let added = match self
                        .kv
                        .entry((c.db, k.clone()))
                        .or_insert_with(|| (RefVal::Hash(BTreeMap::new()), None))
                    {
                        (RefVal::Hash(h), _) => {
                            Some(i64::from(h.insert(f.clone(), v.clone()).is_none()))
                        }
                        _ => None,
                    };
                    match added {
                        Some(n) => self.write(&c, &["HSET", &k, &f, &v], resp_int(n)),
                        None => self.wrongtype(&c, &["HSET", &k, &f, &v]),
                    }
                }
            }
            RefAction::SetAddRem {
                client,
                db,
                key,
                member,
                add,
            } => {
                let (c, k, m, op) = (
                    self.ctx(client, db, step),
                    key_name(key),
                    format!("m{}", member % 6),
                    if add { "SADD" } else { "SREM" },
                );
                self.lazy_expire(&c, &k);
                let res = if add {
                    match self
                        .kv
                        .entry((c.db, k.clone()))
                        .or_insert_with(|| (RefVal::Set(BTreeSet::new()), None))
                    {
                        (RefVal::Set(s), _) => Some(s.insert(m.clone())),
                        _ => None,
                    }
                } else {
                    match self.kv.get_mut(&(c.db, k.clone())) {
                        None => Some(false),
                        Some((RefVal::Set(s), _)) => {
                            let ch = s.remove(&m);
                            if s.is_empty() {
                                self.kv.remove(&(c.db, k.clone()));
                            }
                            Some(ch)
                        }
                        Some(_) => None,
                    }
                };
                match res {
                    Some(true) => self.write(&c, &[op, &k, &m], resp_int(1)),
                    Some(false) => {
                        self.read(&c, &[op, &k, &m], resp_int(0), false);
                    }
                    None => self.wrongtype(&c, &[op, &k, &m]),
                }
            }
            RefAction::ZSetAddRange {
                client,
                db,
                key,
                member,
                score_tenths,
                read,
            } => {
                let (c, k) = (self.ctx(client, db, step), key_name(key));
                if read {
                    let r = match self.get_live(c.db, &k, c.wall_ms) {
                        None => resp_array(vec![]),
                        Some(RefVal::ZSet(z)) => {
                            let mut ps: Vec<(&String, f64)> =
                                z.iter().map(|(m, &s)| (m, s)).collect();
                            ps.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(b.0)));
                            resp_array(ps.into_iter().map(|(m, _)| bulk(m)).collect())
                        }
                        Some(_) => resp_err("WRONGTYPE", WRONGTYPE_MSG),
                    };
                    self.read(&c, &["ZRANGE", &k, "0", "-1"], r, true);
                } else {
                    self.lazy_expire(&c, &k);
                    let m = format!("z{}", member % 6);
                    let sc = if score_tenths == 0 {
                        0.0
                    } else {
                        f64::from(score_tenths) / 10.0
                    };
                    let sc_s = format!("{sc}");
                    let res = match self
                        .kv
                        .entry((c.db, k.clone()))
                        .or_insert_with(|| (RefVal::ZSet(BTreeMap::new()), None))
                    {
                        (RefVal::ZSet(z), _) if z.get(&m) == Some(&sc) => Some(None),
                        (RefVal::ZSet(z), _) => {
                            Some(Some(i64::from(z.insert(m.clone(), sc).is_none())))
                        }
                        _ => None,
                    };
                    match res {
                        Some(Some(n)) => self.write(&c, &["ZADD", &k, &sc_s, &m], resp_int(n)),
                        Some(None) => {
                            self.read(&c, &["ZADD", &k, &sc_s, &m], resp_int(0), false);
                        }
                        None => self.wrongtype(&c, &["ZADD", &k, &sc_s, &m]),
                    }
                }
            }
            RefAction::MultiSetGet {
                client,
                db,
                k1,
                v1,
                k2,
            } => {
                let (c, key1, key2, val1) = (
                    self.ctx(client, db, step),
                    key_name(k1),
                    key_name(k2),
                    format!("mv{v1}"),
                );
                self.kv
                    .insert((c.db, key1.clone()), (RefVal::Str(val1.clone()), None));
                let get_reply = self.eval_get(c.db, &key2, c.wall_ms);
                let idx = self.builder.client_ops.len();
                let op_id = self.builder.exec_multi(
                    &c.conn,
                    c.db,
                    &[&["SET", &key1, &val1], &["GET", &key2]],
                    &[&["SET", &key1, &val1]],
                    resp_array(vec![status_ok(), get_reply]),
                    c.win.0,
                    c.win.1,
                    c.win.2,
                    c.win.3,
                );
                self.meta.multi_op_indices.push(idx);
                self.meta.acked_write_op_indices.push(idx);
                self.meta.acked_write_op_ids.push(op_id);
                for argv in [
                    &["SET", &key1, &val1][..],
                    &["GET", &key2][..],
                    &["EXEC"][..],
                ] {
                    self.push_monitor(c.db, argv, c.win.3);
                }
                self.record_journal();
            }
            RefAction::SwapDb => {
                let c = self.ctx(0, 0, step);
                self.kv = std::mem::take(&mut self.kv)
                    .into_iter()
                    .map(|((d, k), e)| ((if d < 2 { 1 - d } else { d }, k), e))
                    .collect();
                self.write(&c, &["SWAPDB", "0", "1"], status_ok());
            }
            RefAction::FlushDb { db } => {
                let c = self.ctx(0, db, step);
                self.kv.retain(|(d, _), _| *d != c.db);
                self.write(&c, &["FLUSHDB"], status_ok());
            }
            RefAction::WaitAof { client } => {
                let c = self.ctx(client, 0, step);
                let local = if self.appendonly {
                    self.builder.record_fsync_aof(c.win.1);
                    1
                } else {
                    0
                };
                self.meta
                    .waitaof_op_indices
                    .push(self.builder.client_ops.len());
                self.builder.exec_read(
                    &c.conn,
                    0,
                    &["WAITAOF", "1", "0", "500"],
                    resp_array(vec![resp_int(local), resp_int(0)]),
                    c.win.0,
                    c.win.3,
                );
            }
            RefAction::ClockJump { delta_ms } => {
                self.cur_us += 20_000;
                self.builder.add_clock_step(
                    self.cur_us,
                    i64::from(if delta_ms == 0 { 100 } else { delta_ms }) * 1_000,
                );
            }
            RefAction::SaveOrRewrite => {
                self.cur_us += 30_000;
                let (cut_us, rdb) = (self.cur_us, encode_ref_kv_rdb(&self.kv));
                if self.appendonly {
                    self.builder
                        .record_bgrewriteaof(cut_us, cut_us + 20_000, rdb);
                    self.base_kv = self.kv.clone();
                    self.incr_journal.clear();
                    self.cur_us += 25_000;
                } else {
                    self.builder.record_rdb_save(cut_us, rdb);
                    self.durable_rdb_kv = self.kv.clone();
                    self.has_durable_rdb = true;
                }
            }
            RefAction::Crash { policy } => {
                // Keep crashes before `fault_stop_ms` (6000ms) so RecoveryLiveness tail stays clean.
                if self.cur_us >= 5_800_000 {
                    return;
                }
                let crash_t = self.cur_us.max(self.max_complete_us) + 15_000;
                let reboot_t = crash_t + 100_000;
                let mode = match (self.appendonly, self.has_durable_rdb) {
                    (true, _) => BootMode::Aof,
                    (false, true) => BootMode::Rdb,
                    (false, false) => BootMode::Empty,
                };
                self.builder
                    .record_crash_and_reboot(crash_t, policy.to_schema(), reboot_t, mode);
                self.meta
                    .crash_snap_ids
                    .push(format!("crash_{}", self.meta.crash_snap_ids.len() + 1));
                self.crash_windows.push((crash_t, reboot_t));
                if self.appendonly {
                    let valid = self.builder.active_aof_offsets().1;
                    let rec = self
                        .incr_journal
                        .iter()
                        .rev()
                        .find(|(o, _)| *o <= valid)
                        .map(|(_, s)| s.clone())
                        .unwrap_or_else(|| self.base_kv.clone());
                    (self.kv, self.base_kv) = (rec.clone(), rec);
                    self.incr_journal.clear();
                } else {
                    self.kv = self.durable_rdb_kv.clone();
                    if mode == BootMode::Rdb {
                        // Mirror Valkey `rdbLoadRio` purging expired keys on RDB primary boot.
                        let rw = self.builder.wall_ms_at(reboot_t);
                        self.kv.retain(|_, (_, exp)| exp.is_none_or(|e| e >= rw));
                    }
                }
                (self.cur_us, self.boot_ready_us, self.max_complete_us) =
                    (reboot_t + 10_000, reboot_t + 10_000, reboot_t + 10_000);
                self.conn_last_complete = [self.boot_ready_us; 3];
            }
            RefAction::WrongTypeAttempt { client, db, key } => {
                let (c, k) = (self.ctx(client, db, step), key_name(key));
                self.lpush(&c, &k, "wt");
            }
        }
    }

    fn finish(mut self) -> SimulatedRun {
        for t in (1_200_000u64..=8_800_000).step_by(400_000) {
            let ok = !self.crash_windows.iter().any(|&(c, r)| t >= c && t < r);
            self.builder.add_sample(t, ok);
        }
        self.builder.record_final_snapshot(8_900_000);
        self.meta.has_final_snapshot = true;
        SimulatedRun {
            builder: self.builder,
            metadata: self.meta,
        }
    }
}

/// Runs the independent reference simulator over `scenario` and builds a valid run directory.
pub fn simulate(scenario: &RefScenario) -> SimulatedRun {
    let mut sim = RefSimState::new(scenario);
    scenario
        .ops
        .iter()
        .enumerate()
        .for_each(|(i, a)| sim.step(i, a));
    sim.finish()
}

fn key_name(key: u8) -> String {
    format!("k:{}", key % 8)
}

fn parse_strict_i64(s: &str) -> Option<i64> {
    if s == "0" {
        return Some(0);
    }
    let d = s.strip_prefix('-').unwrap_or(s);
    if d.is_empty()
        || !matches!(d.as_bytes()[0], b'1'..=b'9')
        || !d.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

fn encode_ref_kv_rdb(kv: &RefKvMap) -> Vec<u8> {
    let mut out = Vec::from(&b"REDIS0011"[..]);
    let mut cur_db: Option<u32> = None;
    for ((db, k), (val, exp)) in kv {
        let non_empty = match val {
            RefVal::Str(_) => true,
            RefVal::List(v) => !v.is_empty(),
            RefVal::Set(v) => !v.is_empty(),
            RefVal::Hash(v) => !v.is_empty(),
            RefVal::ZSet(v) => !v.is_empty(),
        };
        if !non_empty {
            continue;
        }
        if cur_db != Some(*db) {
            out.push(0xFE);
            rdb_push_len(&mut out, u64::from(*db));
            cur_db = Some(*db);
        }
        if let Some(ms) = exp {
            out.push(0xFC);
            out.extend_from_slice(&ms.to_le_bytes());
        }
        out.push(match val {
            RefVal::Str(_) => 0x00,
            RefVal::List(_) => 0x01,
            RefVal::Set(_) => 0x02,
            RefVal::Hash(_) => 0x04,
            RefVal::ZSet(_) => 0x05,
        });
        rdb_push_bytes(&mut out, k.as_bytes());
        match val {
            RefVal::Str(s) => rdb_push_bytes(&mut out, s.as_bytes()),
            RefVal::List(xs) => {
                rdb_push_len(&mut out, xs.len() as u64);
                xs.iter()
                    .for_each(|x| rdb_push_bytes(&mut out, x.as_bytes()));
            }
            RefVal::Set(xs) => {
                rdb_push_len(&mut out, xs.len() as u64);
                xs.iter()
                    .for_each(|x| rdb_push_bytes(&mut out, x.as_bytes()));
            }
            RefVal::Hash(h) => {
                rdb_push_len(&mut out, h.len() as u64);
                h.iter().for_each(|(f, v)| {
                    rdb_push_bytes(&mut out, f.as_bytes());
                    rdb_push_bytes(&mut out, v.as_bytes());
                });
            }
            RefVal::ZSet(z) => {
                rdb_push_len(&mut out, z.len() as u64);
                for (m, &sc) in z {
                    rdb_push_bytes(&mut out, m.as_bytes());
                    out.extend_from_slice(&(if sc == 0.0 { 0.0 } else { sc }).to_le_bytes());
                }
            }
        }
    }
    rdb_finish(&mut out);
    out
}

fn arb_ref_action() -> impl Strategy<Value = RefAction> {
    let (cl, db, key) = (0u8..3, 0u8..2, 0u8..8);
    let ttl = prop_oneof![Just(None), (250u32..=2_500u32).prop_map(Some)];
    let pol = prop_oneof![
        Just(RefCrashPolicy::Drop),
        Just(RefCrashPolicy::Land),
        Just(RefCrashPolicy::UnsyncedPrefix)
    ];
    prop_oneof![
        4 => (cl.clone(), db.clone(), key.clone(), any::<u16>(), ttl)
            .prop_map(|(client, db, key, val, ttl_ms)| RefAction::SetStr { client, db, key, val, ttl_ms }),
        3 => (cl.clone(), db.clone(), key.clone()).prop_map(|(client, db, key)| RefAction::GetStr { client, db, key }),
        2 => (cl.clone(), db.clone(), key.clone()).prop_map(|(client, db, key)| RefAction::Pttl { client, db, key }),
        2 => (cl.clone(), db.clone(), prop::array::uniform3(0u8..8))
            .prop_map(|(client, db, keys)| RefAction::Mget { client, db, keys }),
        2 => (cl.clone(), db.clone(), key.clone()).prop_map(|(client, db, key)| RefAction::Del { client, db, key }),
        2 => (cl.clone(), db.clone(), key.clone()).prop_map(|(client, db, key)| RefAction::Incr { client, db, key }),
        2 => (cl.clone(), db.clone(), key.clone(), any::<bool>(), any::<u16>())
            .prop_map(|(client, db, key, push, val)| RefAction::ListPushPop { client, db, key, push, val }),
        2 => (cl.clone(), db.clone(), key.clone(), 0u8..4, any::<u16>(), any::<bool>())
            .prop_map(|(client, db, key, field, val, read)| RefAction::HashSetGet { client, db, key, field, val, read }),
        2 => (cl.clone(), db.clone(), key.clone(), 0u8..6, any::<bool>())
            .prop_map(|(client, db, key, member, add)| RefAction::SetAddRem { client, db, key, member, add }),
        2 => (cl.clone(), db.clone(), key.clone(), 0u8..6, -200i16..=200i16, any::<bool>())
            .prop_map(|(client, db, key, member, score_tenths, read)| RefAction::ZSetAddRange {
                client, db, key, member, score_tenths, read
            }),
        2 => (cl.clone(), db.clone(), key.clone(), any::<u16>(), key.clone())
            .prop_map(|(client, db, k1, v1, k2)| RefAction::MultiSetGet { client, db, k1, v1, k2 }),
        1 => Just(RefAction::SwapDb),
        1 => db.clone().prop_map(|db| RefAction::FlushDb { db }),
        2 => cl.clone().prop_map(|client| RefAction::WaitAof { client }),
        1 => (-500i32..=3_000i32).prop_map(|delta_ms| RefAction::ClockJump { delta_ms }),
        1 => Just(RefAction::SaveOrRewrite),
        1 => pol.prop_map(|policy| RefAction::Crash { policy }),
        1 => (cl, db, key).prop_map(|(client, db, key)| RefAction::WrongTypeAttempt { client, db, key }),
    ]
}

/// Generates diverse, schema-valid [`RefScenario`]s covering persistence modes, types, faults, and crashes.
pub fn arb_ref_scenario() -> impl Strategy<Value = RefScenario> {
    (
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        prop::collection::vec(arb_ref_action(), 8..=36),
    )
        .prop_map(
            |(appendonly, appendfsync_always, maxmemory_enabled, ops)| RefScenario {
                appendonly,
                appendfsync_always,
                maxmemory_enabled,
                ops,
            },
        )
}
