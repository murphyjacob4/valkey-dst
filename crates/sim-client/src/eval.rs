// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Deterministic per-worker `xorshift64*` PRNG and generic [`ArgExpr`] evaluator.

use crate::crc16::{compute_cmd_slot, key_hash_slot, HashTagTable};
use dst_schema::{
    ArgExpr, ByteStr, CommandTemplate, KeySlotSpec, KeyspaceSpec, PreloadHashTagMode, PreloadSpec,
    TemplateMode, ValueGenSpec, WorkloadSpec,
};
use std::collections::BTreeMap;

const ALNUM: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const WORKER_SEED_DOMAIN: u64 = 0x000D_57C1_1E47;

/// Standard SplitMix64 mixing function used to initialize per-worker RNG streams.
pub fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Isolated per-worker `xorshift64*` PRNG so timing shifts never perturb sibling workers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerRng {
    pub state: u64,
}

impl WorkerRng {
    /// Seeds a deterministic stream for `(seed, worker_id)`.
    pub fn new(seed: u64, worker_id: u32) -> Self {
        let s = splitmix64(seed ^ ((worker_id as u64) << 32) ^ WORKER_SEED_DOMAIN);
        Self {
            state: if s == 0 { 0x9e37_79b9_7f4a_7c15 } else { s },
        }
    }

    /// Returns the next `xorshift64*` pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Returns a uniform integer in the inclusive range `[min, max]`.
    pub fn range_u64(&mut self, min: u64, max: u64) -> u64 {
        if min >= max {
            return min;
        }
        let span = max - min;
        if span == u64::MAX {
            return self.next_u64();
        }
        min.wrapping_add(self.next_u64() % (span + 1))
    }

    /// Returns a uniform signed integer in the inclusive range `[min, max]`.
    pub fn range_i64(&mut self, min: i64, max: i64) -> i64 {
        if min >= max {
            return min;
        }
        let span = (max as i128 - min as i128) as u64;
        if span == u64::MAX {
            return self.next_u64() as i64;
        }
        let offset = self.next_u64() % (span + 1);
        (min as i128 + offset as i128) as i64
    }
}

/// Formats `scaled / 10^scale` using pure integer arithmetic (zero FP drift).
pub fn format_fixed_decimal(scaled: i64, scale: u32) -> String {
    if scale == 0 {
        return scaled.to_string();
    }
    let neg = scaled < 0;
    let abs = (scaled as i128).unsigned_abs();
    let denom = 10u128.pow(scale);
    let whole = abs / denom;
    let frac = abs % denom;
    let width = scale as usize;
    if neg {
        format!("-{whole}.{frac:0width$}")
    } else {
        format!("{whole}.{frac:0width$}")
    }
}

/// Key bound by `ArgExpr::Key { bind: Some(name), .. }` within a template or transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundKey {
    pub key: ByteStr,
    pub slot: u16,
}

/// Read-only evaluation context for one command or transaction sub-command.
pub struct EvalContext<'a> {
    pub workload: &'a WorkloadSpec,
    pub worker_id: u32,
    pub op_id: u64,
    pub sub_idx: u32,
    pub cur_db: u32,
    pub allowed_dbs: &'a [u32],
    pub hot_keys: &'a BTreeMap<String, ByteStr>,
    pub hash_tags: &'a HashTagTable,
}

/// Result of evaluating a `TemplateMode::MultiExec` template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedMultiExec {
    pub watch_keys: Vec<ByteStr>,
    pub sub_commands: Vec<(Vec<ByteStr>, Option<u16>)>,
}

/// Result of evaluating a `TemplateMode::DumpRestore` template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedDumpRestore {
    pub dump_argv: Vec<ByteStr>,
    pub dump_slot: Option<u16>,
    pub restore_argv: Vec<ByteStr>,
    pub restore_slot: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotTracker {
    Empty,
    Single(u16),
    CrossSlot,
}

impl SlotTracker {
    fn record(&mut self, slot: u16) {
        match *self {
            Self::Empty => *self = Self::Single(slot),
            Self::Single(prev) if prev == slot => {}
            Self::Single(_) | Self::CrossSlot => *self = Self::CrossSlot,
        }
    }
}

/// Evaluates an `ArgExpr` list into `(argv, single_slot)`.
pub fn eval_argv(
    exprs: &[ArgExpr],
    ctx: &EvalContext<'_>,
    rng: &mut WorkerRng,
    bindings: &mut BTreeMap<String, BoundKey>,
) -> Result<(Vec<ByteStr>, Option<u16>), String> {
    let mut argv = Vec::with_capacity(exprs.len());
    let mut slots = SlotTracker::Empty;
    for expr in exprs {
        eval_one(expr, ctx, rng, bindings, &mut argv, &mut slots)?;
    }
    let slot = match slots {
        SlotTracker::Single(s) => Some(s),
        SlotTracker::CrossSlot => None,
        SlotTracker::Empty => compute_cmd_slot(&argv),
    };
    Ok((argv, slot))
}

/// Evaluates a `TemplateMode::MultiExec` template, sharing key bindings across
/// `watch_keys` and all `sub_commands`.
pub fn eval_multi_exec(
    tpl: &CommandTemplate,
    ctx: &EvalContext<'_>,
    rng: &mut WorkerRng,
) -> Result<EvaluatedMultiExec, String> {
    if tpl.mode != TemplateMode::MultiExec {
        return Err(format!("template `{}` is not MultiExec", tpl.id));
    }
    let mut bindings = BTreeMap::new();
    let (watch_keys, _) = eval_argv(&tpl.watch_keys, ctx, rng, &mut bindings)?;
    let mut sub_commands = Vec::with_capacity(tpl.sub_commands.len());
    for (sub_i, sub_exprs) in tpl.sub_commands.iter().enumerate() {
        let sub_ctx = EvalContext {
            sub_idx: sub_i as u32,
            ..*ctx
        };
        sub_commands.push(eval_argv(sub_exprs, &sub_ctx, rng, &mut bindings)?);
    }
    Ok(EvaluatedMultiExec {
        watch_keys,
        sub_commands,
    })
}

/// Evaluates a `TemplateMode::DumpRestore` template (`sub_commands[0]` = `DUMP`,
/// `sub_commands[1]` = `RESTORE ... __DUMP_PAYLOAD__ ...`), sharing key bindings
/// across both commands.
pub fn eval_dump_restore(
    tpl: &CommandTemplate,
    ctx: &EvalContext<'_>,
    rng: &mut WorkerRng,
) -> Result<EvaluatedDumpRestore, String> {
    if tpl.mode != TemplateMode::DumpRestore {
        return Err(format!("template `{}` is not DumpRestore", tpl.id));
    }
    if tpl.sub_commands.len() != 2 {
        return Err(format!(
            "dump_restore template `{}` must have exactly 2 sub_commands",
            tpl.id
        ));
    }
    let mut bindings = BTreeMap::new();
    let dump_ctx = EvalContext { sub_idx: 0, ..*ctx };
    let (dump_argv, dump_slot) = eval_argv(&tpl.sub_commands[0], &dump_ctx, rng, &mut bindings)?;
    let restore_ctx = EvalContext { sub_idx: 1, ..*ctx };
    let (restore_argv, restore_slot) =
        eval_argv(&tpl.sub_commands[1], &restore_ctx, rng, &mut bindings)?;
    Ok(EvaluatedDumpRestore {
        dump_argv,
        dump_slot,
        restore_argv,
        restore_slot,
    })
}

/// Formats preload key `idx` according to `PreloadSpec::hash_tag_mode`.
pub fn format_preload_key(spec: &PreloadSpec, idx: u32, hash_tags: &HashTagTable) -> ByteStr {
    match spec.hash_tag_mode {
        PreloadHashTagMode::None => ByteStr::from(format!("{}{idx}", spec.key_prefix)),
        PreloadHashTagMode::UniformSlots { slot_buckets } => {
            let buckets = slot_buckets.max(1) as u32;
            let bucket = idx % buckets;
            let slot = ((bucket * 16384) / buckets) as u16;
            let tag = hash_tags.tag_for_slot(slot);
            ByteStr::from(format!("{{{tag}}}:{}{idx}", spec.key_prefix))
        }
    }
}

fn find_keyspace<'a>(workload: &'a WorkloadSpec, id: &str) -> Result<&'a KeyspaceSpec, String> {
    workload
        .keyspaces
        .iter()
        .find(|ks| ks.id == id)
        .ok_or_else(|| format!("unknown keyspace `{id}`"))
}

fn format_key(
    ks: &KeyspaceSpec,
    idx: u32,
    forced_slot: Option<u16>,
    rng: &mut WorkerRng,
    hash_tags: &HashTagTable,
) -> ByteStr {
    if let Some(slot) = forced_slot {
        let tag = hash_tags.tag_for_slot(slot);
        return ByteStr::from(format!("{{{tag}}}:{}{idx}", ks.prefix));
    }
    match &ks.slot_spec {
        KeySlotSpec::Untagged => ByteStr::from(format!("{}{idx}", ks.prefix)),
        KeySlotSpec::HashTaggedSlots { slots } => {
            let slot = if slots.is_empty() {
                0
            } else {
                slots[(rng.next_u64() as usize) % slots.len()]
            };
            let tag = hash_tags.tag_for_slot(slot);
            ByteStr::from(format!("{{{tag}}}:{}{idx}", ks.prefix))
        }
    }
}

fn draw_key(
    ks: &KeyspaceSpec,
    forced_slot: Option<u16>,
    excluded: Option<&ByteStr>,
    ctx: &EvalContext<'_>,
    rng: &mut WorkerRng,
) -> Result<ByteStr, String> {
    if ks.count == 0 {
        return Err(format!("keyspace `{}` has count == 0", ks.id));
    }

    if ks.hot_key_bias_pct > 0 {
        if let Some(hk) = ctx.hot_keys.get(&ks.id) {
            let slot_ok = forced_slot.is_none_or(|s| key_hash_slot(hk.as_bytes()) == s);
            let distinct_ok = excluded != Some(hk);
            if slot_ok && distinct_ok && rng.range_u64(0, 99) < ks.hot_key_bias_pct as u64 {
                return Ok(hk.clone());
            }
        }
    }

    let mut idx = rng.range_u64(0, (ks.count - 1) as u64) as u32;
    let mut key = format_key(ks, idx, forced_slot, rng, ctx.hash_tags);
    if excluded == Some(&key) && ks.count > 1 {
        idx = (idx + 1) % ks.count;
        key = format_key(ks, idx, forced_slot, rng, ctx.hash_tags);
    }
    Ok(key)
}

fn eval_value(
    spec: &ValueGenSpec,
    ctx: &EvalContext<'_>,
    rng: &mut WorkerRng,
) -> Result<ByteStr, String> {
    match spec {
        ValueGenSpec::TaggedAscii {
            min_bytes,
            max_bytes,
        } => {
            let target_len = rng.range_u64(*min_bytes as u64, *max_bytes as u64) as usize;
            let prefix = format!("v:{}:{}:{}:", ctx.op_id, ctx.worker_id, ctx.sub_idx);
            let mut out = prefix.into_bytes();
            if out.len() >= target_len {
                out.truncate(target_len);
            } else {
                out.reserve(target_len - out.len());
                while out.len() < target_len {
                    let ch = ALNUM[(rng.next_u64() as usize) % ALNUM.len()];
                    out.push(ch);
                }
            }
            Ok(ByteStr::from(out))
        }
        ValueGenSpec::IntRange { min, max } => {
            Ok(ByteStr::from(rng.range_i64(*min, *max).to_string()))
        }
        ValueGenSpec::FixedDecimal {
            min_scaled,
            max_scaled,
            scale,
        } => {
            let v = rng.range_i64(*min_scaled, *max_scaled);
            Ok(ByteStr::from(format_fixed_decimal(v, *scale)))
        }
        ValueGenSpec::EnumSet { values } => {
            if values.is_empty() {
                return Err("enum_set value generator has no values".into());
            }
            let idx = (rng.next_u64() as usize) % values.len();
            Ok(ByteStr::from(values[idx].as_str()))
        }
    }
}

fn eval_one(
    expr: &ArgExpr,
    ctx: &EvalContext<'_>,
    rng: &mut WorkerRng,
    bindings: &mut BTreeMap<String, BoundKey>,
    argv: &mut Vec<ByteStr>,
    slots: &mut SlotTracker,
) -> Result<(), String> {
    match expr {
        ArgExpr::Lit { val } => {
            argv.push(ByteStr::from(val.as_str()));
        }
        ArgExpr::Key {
            keyspace,
            bind,
            same_slot_as,
            distinct_from,
        } => {
            let ks = find_keyspace(ctx.workload, keyspace)?;
            let forced_slot = match same_slot_as {
                Some(name) => Some(
                    bindings
                        .get(name)
                        .ok_or_else(|| format!("same_slot_as references unbound key `{name}`"))?
                        .slot,
                ),
                None => None,
            };
            let excluded = match distinct_from {
                Some(name) => Some(
                    &bindings
                        .get(name)
                        .ok_or_else(|| format!("distinct_from references unbound key `{name}`"))?
                        .key,
                ),
                None => None,
            };
            let key = draw_key(ks, forced_slot, excluded, ctx, rng)?;
            let slot = key_hash_slot(key.as_bytes());
            if let Some(name) = bind {
                bindings.insert(
                    name.clone(),
                    BoundKey {
                        key: key.clone(),
                        slot,
                    },
                );
            }
            slots.record(slot);
            argv.push(key);
        }
        ArgExpr::KeyList {
            keyspace,
            min_count,
            max_count,
            same_slot,
        } => {
            let ks = find_keyspace(ctx.workload, keyspace)?;
            let count = rng.range_u64(*min_count as u64, *max_count as u64) as usize;
            let shared_slot = if *same_slot {
                match &ks.slot_spec {
                    KeySlotSpec::HashTaggedSlots { slots: ks_slots } if !ks_slots.is_empty() => {
                        Some(ks_slots[(rng.next_u64() as usize) % ks_slots.len()])
                    }
                    _ => Some((rng.next_u64() % 16384) as u16),
                }
            } else {
                None
            };
            for _ in 0..count {
                let key = draw_key(ks, shared_slot, None, ctx, rng)?;
                slots.record(key_hash_slot(key.as_bytes()));
                argv.push(key);
            }
        }
        ArgExpr::Val { gen } => {
            let spec = ctx
                .workload
                .value_generators
                .get(gen)
                .ok_or_else(|| format!("unknown value generator `{gen}`"))?;
            argv.push(eval_value(spec, ctx, rng)?);
        }
        ArgExpr::PairList {
            first,
            second,
            min_pairs,
            max_pairs,
        } => {
            let pairs = rng.range_u64(*min_pairs as u64, *max_pairs as u64) as usize;
            for _ in 0..pairs {
                eval_one(first, ctx, rng, bindings, argv, slots)?;
                eval_one(second, ctx, rng, bindings, argv, slots)?;
            }
        }
        ArgExpr::Int { min, max } => {
            argv.push(ByteStr::from(rng.range_i64(*min, *max).to_string()));
        }
        ArgExpr::Field { prefix, count } => {
            if *count == 0 {
                return Err("ArgExpr::Field count must be >= 1".into());
            }
            let idx = rng.range_u64(0, (*count - 1) as u64);
            argv.push(ByteStr::from(format!("{prefix}{idx}")));
        }
        ArgExpr::Seq { prefix } => {
            argv.push(ByteStr::from(format!(
                "{prefix}:{}:{}",
                ctx.worker_id, ctx.op_id
            )));
        }
        ArgExpr::OtherDb => {
            let candidates: Vec<u32> = ctx
                .allowed_dbs
                .iter()
                .copied()
                .filter(|&db| db != ctx.cur_db)
                .collect();
            if candidates.is_empty() {
                return Err(format!(
                    "OtherDb has no allowed db different from cur_db={}",
                    ctx.cur_db
                ));
            }
            let pick = candidates[(rng.next_u64() as usize) % candidates.len()];
            argv.push(ByteStr::from(pick.to_string()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dst_schema::{
        BootstrapSpec, ClientNodeEndpoint, KeyDataType, NodeRoleHint, PreExecErrorRules,
        RedirectMode, RedirectPolicy, WorkloadTiming, SCHEMA_VERSION_V1,
    };

    fn sample_workload() -> WorkloadSpec {
        let mut value_generators = BTreeMap::new();
        value_generators.insert(
            "tagged".into(),
            ValueGenSpec::TaggedAscii {
                min_bytes: 24,
                max_bytes: 48,
            },
        );
        value_generators.insert(
            "short_tagged".into(),
            ValueGenSpec::TaggedAscii {
                min_bytes: 6,
                max_bytes: 6,
            },
        );
        value_generators.insert("ints".into(), ValueGenSpec::IntRange { min: -10, max: 10 });
        value_generators.insert(
            "dec".into(),
            ValueGenSpec::FixedDecimal {
                min_scaled: -1250,
                max_scaled: 1250,
                scale: 2,
            },
        );
        value_generators.insert(
            "members".into(),
            ValueGenSpec::EnumSet {
                values: vec!["m0".into(), "m1".into(), "m2".into()],
            },
        );

        WorkloadSpec {
            schema_version: SCHEMA_VERSION_V1,
            seed: 42,
            suite: "unit".into(),
            timing: WorkloadTiming {
                start_ms: 100,
                fault_start_ms: 500,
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
            keyspaces: vec![
                KeyspaceSpec {
                    id: "str_tagged".into(),
                    data_type: KeyDataType::String,
                    prefix: "k:".into(),
                    count: 2,
                    hot_key_bias_pct: 50,
                    slot_spec: KeySlotSpec::HashTaggedSlots {
                        slots: vec![10, 200, 4096],
                    },
                },
                KeyspaceSpec {
                    id: "plain".into(),
                    data_type: KeyDataType::String,
                    prefix: "u:".into(),
                    count: 4,
                    hot_key_bias_pct: 0,
                    slot_spec: KeySlotSpec::Untagged,
                },
            ],
            value_generators,
            command_templates: vec![],
            worker_pools: vec![],
            observer_pools: vec![],
            tls: None,
            tls_fault_pools: vec![],
            explicit_worker_ops: None,
        }
    }

    #[test]
    fn fixed_decimal_formats_negatives_fractions_zero_and_extremes_purely_in_integers() {
        assert_eq!(format_fixed_decimal(-1250, 2), "-12.50");
        assert_eq!(format_fixed_decimal(-5, 2), "-0.05");
        assert_eq!(format_fixed_decimal(0, 2), "0.00");
        assert_eq!(format_fixed_decimal(7, 3), "0.007");
        assert_eq!(format_fixed_decimal(-42, 0), "-42");
        assert_eq!(format_fixed_decimal(i64::MIN, 18), "-9.223372036854775808");
    }

    #[test]
    fn worker_rng_is_deterministic_and_worker_isolated() {
        let mut r0a = WorkerRng::new(999, 0);
        let mut r0b = WorkerRng::new(999, 0);
        let mut r1 = WorkerRng::new(999, 1);

        let seq0a: Vec<u64> = (0..16).map(|_| r0a.next_u64()).collect();
        let seq0b: Vec<u64> = (0..16).map(|_| r0b.next_u64()).collect();
        let seq1: Vec<u64> = (0..16).map(|_| r1.next_u64()).collect();
        assert_eq!(seq0a, seq0b);
        assert_ne!(seq0a, seq1);
    }

    #[test]
    fn eval_same_slot_distinct_from_tagged_ascii_pairlist_and_other_db() {
        let wl = sample_workload();
        let hot = BTreeMap::new();
        let dbs = [0u32, 1, 2];
        let ctx = EvalContext {
            workload: &wl,
            worker_id: 3,
            op_id: 77,
            sub_idx: 2,
            cur_db: 1,
            allowed_dbs: &dbs,
            hot_keys: &hot,
            hash_tags: HashTagTable::global(),
        };

        let copy_expr = vec![
            ArgExpr::Lit { val: "COPY".into() },
            ArgExpr::Key {
                keyspace: "str_tagged".into(),
                bind: Some("k1".into()),
                same_slot_as: None,
                distinct_from: None,
            },
            ArgExpr::Key {
                keyspace: "str_tagged".into(),
                bind: None,
                same_slot_as: Some("k1".into()),
                distinct_from: Some("k1".into()),
            },
            ArgExpr::Lit { val: "DB".into() },
            ArgExpr::OtherDb,
        ];

        // Determinism + same_slot_as + distinct_from across 50 draws.
        let mut rng_a = WorkerRng::new(1234, 3);
        let mut rng_b = WorkerRng::new(1234, 3);
        for _ in 0..50 {
            let mut b_a = BTreeMap::new();
            let mut b_b = BTreeMap::new();
            let (argv_a, slot_a) = eval_argv(&copy_expr, &ctx, &mut rng_a, &mut b_a).unwrap();
            let (argv_b, slot_b) = eval_argv(&copy_expr, &ctx, &mut rng_b, &mut b_b).unwrap();
            assert_eq!(argv_a, argv_b);
            assert_eq!(slot_a, slot_b);
            assert_ne!(
                argv_a[1], argv_a[2],
                "distinct_from must prevent src == dst"
            );
            let s1 = key_hash_slot(argv_a[1].as_bytes());
            let s2 = key_hash_slot(argv_a[2].as_bytes());
            assert_eq!(s1, s2, "same_slot_as must match bound key slot");
            assert_eq!(slot_a, Some(s1));
            assert_ne!(argv_a[4].as_str().unwrap(), "1");
        }

        // ArgExpr::Seq produces deterministic, per-worker strictly monotonic payloads.
        let seq_expr = vec![
            ArgExpr::Lit {
                val: "PUBLISH".into(),
            },
            ArgExpr::Lit { val: "ch:0".into() },
            ArgExpr::Seq {
                prefix: "ps".into(),
            },
        ];
        let ctx2 = EvalContext { op_id: 101, ..ctx };
        let (seq_a, _) = eval_argv(&seq_expr, &ctx, &mut rng_a, &mut BTreeMap::new()).unwrap();
        let (seq_b, _) = eval_argv(&seq_expr, &ctx2, &mut rng_a, &mut BTreeMap::new()).unwrap();
        assert_eq!(seq_a[2].as_str().unwrap(), "ps:3:77");
        assert_eq!(seq_b[2].as_str().unwrap(), "ps:3:101");

        // TaggedAscii exact byte length (both padded and truncated).
        let val_expr = vec![
            ArgExpr::Lit { val: "SET".into() },
            ArgExpr::Key {
                keyspace: "plain".into(),
                bind: None,
                same_slot_as: None,
                distinct_from: None,
            },
            ArgExpr::Val {
                gen: "tagged".into(),
            },
            ArgExpr::Val {
                gen: "short_tagged".into(),
            },
        ];
        let mut rng = WorkerRng::new(55, 3);
        for _ in 0..20 {
            let (argv, slot) = eval_argv(&val_expr, &ctx, &mut rng, &mut BTreeMap::new()).unwrap();
            let long_val = argv[2].as_str().unwrap();
            assert!(long_val.starts_with("v:77:3:2:"));
            assert!((24..=48).contains(&long_val.len()));
            assert_eq!(argv[3].len(), 6);
            assert_eq!(slot, Some(key_hash_slot(argv[1].as_bytes())));
        }

        // KeyList with same_slot == true + PairList recursion.
        let list_expr = vec![
            ArgExpr::Lit { val: "MGET".into() },
            ArgExpr::KeyList {
                keyspace: "plain".into(),
                min_count: 3,
                max_count: 5,
                same_slot: true,
            },
        ];
        let (argv, slot) = eval_argv(&list_expr, &ctx, &mut rng, &mut BTreeMap::new()).unwrap();
        assert!((4..=6).contains(&argv.len()));
        assert!(slot.is_some());
        for k in &argv[1..] {
            assert_eq!(Some(key_hash_slot(k.as_bytes())), slot);
        }

        let zadd_expr = vec![
            ArgExpr::Lit { val: "ZADD".into() },
            ArgExpr::Key {
                keyspace: "plain".into(),
                bind: None,
                same_slot_as: None,
                distinct_from: None,
            },
            ArgExpr::PairList {
                first: Box::new(ArgExpr::Val { gen: "dec".into() }),
                second: Box::new(ArgExpr::Val {
                    gen: "members".into(),
                }),
                min_pairs: 2,
                max_pairs: 3,
            },
            ArgExpr::Field {
                prefix: "f".into(),
                count: 4,
            },
            ArgExpr::Int { min: -5, max: 5 },
        ];
        let (zargv, zslot) = eval_argv(&zadd_expr, &ctx, &mut rng, &mut BTreeMap::new()).unwrap();
        assert!(zargv.len() == 8 || zargv.len() == 10);
        assert!(zslot.is_some());
        assert!(zargv[zargv.len() - 2].as_str().unwrap().starts_with('f'));

        // MultiExec shares bindings across watch_keys and sub_commands.
        let tx = CommandTemplate {
            id: "tx".into(),
            mode: TemplateMode::MultiExec,
            mutates_state_hint: true,
            pipeline_eligible: false,
            argv: vec![],
            watch_keys: vec![ArgExpr::Key {
                keyspace: "str_tagged".into(),
                bind: Some("wk".into()),
                same_slot_as: None,
                distinct_from: None,
            }],
            sub_commands: vec![vec![
                ArgExpr::Lit { val: "SET".into() },
                ArgExpr::Key {
                    keyspace: "str_tagged".into(),
                    bind: None,
                    same_slot_as: Some("wk".into()),
                    distinct_from: Some("wk".into()),
                },
                ArgExpr::Val {
                    gen: "tagged".into(),
                },
            ]],
        };
        let evaluated = eval_multi_exec(&tx, &ctx, &mut rng).unwrap();
        assert_eq!(evaluated.watch_keys.len(), 1);
        let (sub_argv, sub_slot) = &evaluated.sub_commands[0];
        assert_eq!(
            Some(key_hash_slot(evaluated.watch_keys[0].as_bytes())),
            *sub_slot
        );
        assert_ne!(evaluated.watch_keys[0], sub_argv[1]);
        assert!(sub_argv[2].as_str().unwrap().starts_with("v:77:3:0:"));
    }
}
