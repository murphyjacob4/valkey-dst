// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Deterministic per-worker `xorshift64*` PRNG and generic [`ArgExpr`] evaluator.

use crate::crc16::{
    classify_cmd_slot, compute_cmd_slot, extract_cmd_key_indices, key_hash_slot, CmdSlotKind,
    HashTagTable,
};
use dst_schema::{
    ArgExpr, ByteStr, CommandTemplate, DynamicEvalSpec, DynamicMultiSpec, KeySlotSpec,
    KeyspaceSpec, PreloadHashTagMode, PreloadSpec, TemplateMode, ValueGenSpec, WorkloadSpec,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

const ALNUM: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const BULK_ALPHABET: &[u8; 64] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-";
const BINARY_HOSTILE_TOKENS: &[&[u8]] = &[
    b"\x00",
    b"\r\n",
    b"\n",
    b"\r",
    b"$3\r\n",
    b"*2\r\n",
    b":1\r\n",
    b"-ERR\r\n",
    b"+OK\r\n",
    b"\"\\",
    b"\\x00",
    b"\t\x07\x08",
    b"\x80\xfe\xff",
    b"\xc0\xaf",
    b"\xf0\x28\x8c\x28",
];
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
    /// Recently observed `XADD` entry IDs per `(db, stream_key)` for `ArgExpr::RecentStreamId`.
    pub recent_stream_ids: Option<&'a BTreeMap<(u32, ByteStr), Vec<ByteStr>>>,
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

/// Execution mode for dynamically composed `--dst_dyn:` Lua scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicEvalMode {
    /// `EVAL` with `--dst_dyn:pcall` (`server.pcall` per command; errors returned inline).
    Pcall,
    /// `EVAL` with `--dst_dyn:call` (`server.call` per command; aborts mid-script on first error).
    Call,
    /// `EVAL_RO` with `--dst_dyn:ro` (`server.pcall` per read-only command; safe on replicas).
    Ro,
}

/// Result of dynamically composing an ad-hoc `EVAL` or `EVAL_RO` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedDynamicEval {
    pub mode: DynamicEvalMode,
    pub argv: Vec<ByteStr>,
    pub slot: Option<u16>,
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

fn pick_weighted_idx(weights: &[(usize, u32)], rng: &mut WorkerRng) -> Option<usize> {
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

fn template_cmd_upper(tpl: &CommandTemplate) -> Option<String> {
    if tpl.mode != TemplateMode::Single {
        return None;
    }
    let ArgExpr::Lit { val } = tpl.argv.first()? else {
        return None;
    };
    if val.is_empty()
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(val.to_ascii_uppercase())
}

fn is_disallowed_tx_or_script_cmd(cmd: &str) -> bool {
    matches!(
        cmd,
        "MULTI"
            | "EXEC"
            | "DISCARD"
            | "WATCH"
            | "UNWATCH"
            | "SELECT"
            | "AUTH"
            | "HELLO"
            | "CLIENT"
            | "WAIT"
            | "WAITAOF"
            | "SAVE"
            | "BGSAVE"
            | "BGREWRITEAOF"
            | "SHUTDOWN"
            | "FAILOVER"
            | "REPLICAOF"
            | "SLAVEOF"
            | "SCRIPT"
            | "FUNCTION"
            | "EVAL"
            | "EVALSHA"
            | "EVAL_RO"
            | "EVALSHA_RO"
            | "FCALL"
            | "FCALL_RO"
            | "ACL"
            | "CONFIG"
            | "FLUSHDB"
            | "FLUSHALL"
            | "SUBSCRIBE"
            | "PSUBSCRIBE"
            | "SSUBSCRIBE"
            | "UNSUBSCRIBE"
            | "PUNSUBSCRIBE"
            | "SUNSUBSCRIBE"
            | "MONITOR"
            | "INFO"
            | "DUMP"
            | "RESTORE"
            | "RESET"
            | "QUIT"
            | "DEBUG"
            | "CLUSTER"
            | "MODULE"
            | "LATENCY"
            | "SYNC"
            | "PSYNC"
            | "REPLCONF"
            | "ROLE"
    )
}

fn is_blocking_template(cmd: &str, argv: &[ArgExpr]) -> bool {
    if matches!(
        cmd,
        "BLPOP" | "BRPOP" | "BLMOVE" | "BRPOPLPUSH" | "BLMPOP" | "BZPOPMIN" | "BZPOPMAX" | "BZMPOP"
    ) {
        return true;
    }
    matches!(cmd, "XREAD" | "XREADGROUP")
        && argv
            .iter()
            .any(|e| matches!(e, ArgExpr::Lit { val } if val.eq_ignore_ascii_case("BLOCK")))
}

fn expr_contains_other_db(expr: &ArgExpr) -> bool {
    match expr {
        ArgExpr::OtherDb => true,
        ArgExpr::PairList { first, second, .. } => {
            expr_contains_other_db(first) || expr_contains_other_db(second)
        }
        _ => false,
    }
}

fn is_cross_db_template(cmd: &str, argv: &[ArgExpr]) -> bool {
    if matches!(cmd, "MOVE" | "SWAPDB") || argv.iter().any(expr_contains_other_db) {
        return true;
    }
    cmd == "COPY"
        && argv
            .iter()
            .any(|e| matches!(e, ArgExpr::Lit { val } if val.eq_ignore_ascii_case("DB")))
}

fn is_nondeterministic_read_cmd(cmd: &str) -> bool {
    matches!(
        cmd,
        "HRANDFIELD" | "SRANDMEMBER" | "ZRANDMEMBER" | "RANDOMKEY"
    )
}

/// Commands rejected inside Valkey `EVAL_RO` (`CMD_WRITE | CMD_MAY_REPLICATE` in
/// `src/module.c`) even if a template sets `mutates_state_hint = false`.
fn is_eval_ro_disallowed_cmd(cmd: &str) -> bool {
    matches!(
        cmd,
        "PFCOUNT" | "HGETEX" | "GETEX" | "SORT" | "BITFIELD" | "PUBLISH" | "SPUBLISH"
    )
}

/// Returns `true` if `tpl` is eligible as an inner command of a dynamic `MULTI/EXEC` batch.
pub fn is_dynamic_multi_eligible(tpl: &CommandTemplate, allow_blocking_cmds: bool) -> bool {
    let Some(cmd) = template_cmd_upper(tpl) else {
        return false;
    };
    if is_disallowed_tx_or_script_cmd(&cmd) {
        return false;
    }
    allow_blocking_cmds || !is_blocking_template(&cmd, &tpl.argv)
}

/// Returns `true` if `tpl` is eligible as an inner command of a dynamic `EVAL` / `EVAL_RO` batch.
pub fn is_dynamic_eval_eligible(
    tpl: &CommandTemplate,
    ro_only: bool,
    allow_blocking_cmds: bool,
) -> bool {
    let Some(cmd) = template_cmd_upper(tpl) else {
        return false;
    };
    if is_disallowed_tx_or_script_cmd(&cmd)
        || is_cross_db_template(&cmd, &tpl.argv)
        || is_nondeterministic_read_cmd(&cmd)
    {
        return false;
    }
    if !allow_blocking_cmds && is_blocking_template(&cmd, &tpl.argv) {
        return false;
    }
    if ro_only && (tpl.mutates_state_hint || is_eval_ro_disallowed_cmd(&cmd)) {
        return false;
    }
    true
}

/// Builds the wire `EVAL` / `EVAL_RO` `argv` and canonical `--dst_dyn:{pcall|call|ro}`
/// Lua script from `commands`, passing every key argument in `KEYS[1..=K]` and every
/// non-key argument in `ARGV[1..=A]`.
pub fn build_dynamic_eval_argv(
    mode: DynamicEvalMode,
    commands: &[Vec<ByteStr>],
) -> Result<(Vec<ByteStr>, Option<u16>), String> {
    if commands.is_empty() {
        return Err("dynamic eval requires at least one inner command".into());
    }
    let (header, call_fn, wire_cmd) = match mode {
        DynamicEvalMode::Pcall => ("--dst_dyn:pcall", "server.pcall", "EVAL"),
        DynamicEvalMode::Call => ("--dst_dyn:call", "server.call", "EVAL"),
        DynamicEvalMode::Ro => ("--dst_dyn:ro", "server.pcall", "EVAL_RO"),
    };

    let mut script = String::new();
    let _ = writeln!(script, "{header}");
    let _ = writeln!(script, "local out = {{}}");
    let mut keys: Vec<ByteStr> = Vec::new();
    let mut args: Vec<ByteStr> = Vec::new();

    for (i, cmd_argv) in commands.iter().enumerate() {
        let cmd_raw = cmd_argv
            .first()
            .ok_or_else(|| "dynamic eval sub-command has empty argv".to_owned())?;
        let cmd_str = cmd_raw
            .as_str()
            .ok_or_else(|| "dynamic eval sub-command name must be valid UTF-8".to_owned())?;
        if cmd_str.is_empty()
            || !cmd_str
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(format!("invalid dynamic eval command name `{cmd_str}`"));
        }
        let cmd_upper = cmd_str.to_ascii_uppercase();
        let key_indices = extract_cmd_key_indices(cmd_argv);
        let mut ki = 0usize;

        let _ = write!(script, "out[{}] = {call_fn}('{cmd_upper}'", i + 1);
        for (arg_idx, arg_val) in cmd_argv.iter().enumerate().skip(1) {
            if ki < key_indices.len() && key_indices[ki] == arg_idx {
                ki += 1;
                keys.push(arg_val.clone());
                let _ = write!(script, ", KEYS[{}]", keys.len());
            } else {
                args.push(arg_val.clone());
                let _ = write!(script, ", ARGV[{}]", args.len());
            }
        }
        script.push_str(")\n");
    }
    script.push_str("return out");

    let mut out_argv = Vec::with_capacity(3 + keys.len() + args.len());
    out_argv.push(ByteStr::from(wire_cmd));
    out_argv.push(ByteStr::from(script));
    out_argv.push(ByteStr::from(keys.len().to_string()));
    out_argv.extend(keys);
    out_argv.extend(args);
    let slot = compute_cmd_slot(&out_argv);
    Ok((out_argv, slot))
}

/// Dynamically composes `N` in `[spec.min_cmds..=spec.max_cmds]` weighted eligible
/// `Single` templates into an ad-hoc `MULTI/EXEC` batch (with optional single-key `WATCH`).
///
/// When `enforce_single_slot` is `true` (Cluster mode), rejects cross-slot candidates and
/// enforces that all selected sub-commands (and the watched key) share one hash slot.
pub fn eval_dynamic_multi(
    spec: &DynamicMultiSpec,
    eligible_weights: &[(usize, u32)],
    enforce_single_slot: bool,
    ctx: &EvalContext<'_>,
    rng: &mut WorkerRng,
) -> Result<Option<EvaluatedMultiExec>, String> {
    if eligible_weights.is_empty() || spec.min_cmds == 0 {
        return Ok(None);
    }
    let min_n = spec.min_cmds as usize;
    let max_n = spec.max_cmds.max(spec.min_cmds) as usize;
    let target_n = rng.range_u64(min_n as u64, max_n as u64) as usize;
    let max_attempts = if enforce_single_slot {
        target_n.saturating_mul(24).max(32)
    } else {
        target_n
    };

    let mut sub_commands: Vec<(Vec<ByteStr>, Option<u16>)> = Vec::with_capacity(target_n);
    let mut cluster_slot: Option<u16> = None;

    for _ in 0..max_attempts {
        if sub_commands.len() >= target_n {
            break;
        }
        let Some(t_idx) = pick_weighted_idx(eligible_weights, rng) else {
            break;
        };
        let sub_ctx = EvalContext {
            sub_idx: sub_commands.len() as u32,
            ..*ctx
        };
        let (argv, slot) = eval_argv(
            &ctx.workload.command_templates[t_idx].argv,
            &sub_ctx,
            rng,
            &mut BTreeMap::new(),
        )?;
        if enforce_single_slot {
            match classify_cmd_slot(&argv) {
                CmdSlotKind::CrossSlot => continue,
                CmdSlotKind::Keyless => {}
                CmdSlotKind::SingleSlot(s) => match cluster_slot {
                    None => cluster_slot = Some(s),
                    Some(prev) if prev == s => {}
                    Some(_) => continue,
                },
            }
        }
        sub_commands.push((argv, slot));
    }

    if sub_commands.len() < min_n {
        return Ok(None);
    }

    let mut watch_keys = Vec::new();
    if spec.watch_prob_pct > 0 && rng.range_u64(0, 99) < spec.watch_prob_pct as u64 {
        let mut candidates: Vec<ByteStr> = Vec::new();
        for (argv, _) in &sub_commands {
            if argv
                .first()
                .is_some_and(|c| c.as_bytes().eq_ignore_ascii_case(b"SPUBLISH"))
            {
                continue;
            }
            for idx in extract_cmd_key_indices(argv) {
                let k = &argv[idx];
                if !candidates.contains(k) {
                    candidates.push(k.clone());
                }
            }
        }
        if !candidates.is_empty() {
            let pick = (rng.next_u64() as usize) % candidates.len();
            watch_keys.push(candidates.swap_remove(pick));
        }
    }

    Ok(Some(EvaluatedMultiExec {
        watch_keys,
        sub_commands,
    }))
}

/// Dynamically composes `N` in `[spec.min_cmds..=spec.max_cmds]` weighted eligible
/// `Single` templates into an ad-hoc `--dst_dyn:{pcall|call|ro}` `EVAL` / `EVAL_RO` command.
///
/// When `enforce_single_slot` is `true` (Cluster mode), enforces that all keys across all
/// selected sub-commands hash to one slot.
pub fn eval_dynamic_eval(
    spec: &DynamicEvalSpec,
    rw_weights: &[(usize, u32)],
    ro_weights: &[(usize, u32)],
    enforce_single_slot: bool,
    ctx: &EvalContext<'_>,
    rng: &mut WorkerRng,
) -> Result<Option<EvaluatedDynamicEval>, String> {
    if spec.min_cmds == 0 {
        return Ok(None);
    }
    let want_ro = spec.ro_prob_pct > 0 && rng.range_u64(0, 99) < spec.ro_prob_pct as u64;
    let (mode, weights) = if want_ro && !ro_weights.is_empty() {
        (DynamicEvalMode::Ro, ro_weights)
    } else if !rw_weights.is_empty() {
        let m = if spec.pcall_prob_pct > 0 && rng.range_u64(0, 99) < spec.pcall_prob_pct as u64 {
            DynamicEvalMode::Pcall
        } else {
            DynamicEvalMode::Call
        };
        (m, rw_weights)
    } else if !ro_weights.is_empty() {
        (DynamicEvalMode::Ro, ro_weights)
    } else {
        return Ok(None);
    };

    let min_n = spec.min_cmds as usize;
    let max_n = spec.max_cmds.max(spec.min_cmds) as usize;
    let target_n = rng.range_u64(min_n as u64, max_n as u64) as usize;
    let max_attempts = if enforce_single_slot {
        target_n.saturating_mul(24).max(32)
    } else {
        target_n
    };

    let mut commands: Vec<Vec<ByteStr>> = Vec::with_capacity(target_n);
    let mut cluster_slot: Option<u16> = None;

    for _ in 0..max_attempts {
        if commands.len() >= target_n {
            break;
        }
        let Some(t_idx) = pick_weighted_idx(weights, rng) else {
            break;
        };
        let sub_ctx = EvalContext {
            sub_idx: commands.len() as u32,
            ..*ctx
        };
        let (argv, _) = eval_argv(
            &ctx.workload.command_templates[t_idx].argv,
            &sub_ctx,
            rng,
            &mut BTreeMap::new(),
        )?;
        if enforce_single_slot {
            match classify_cmd_slot(&argv) {
                CmdSlotKind::CrossSlot => continue,
                CmdSlotKind::Keyless => {}
                CmdSlotKind::SingleSlot(s) => match cluster_slot {
                    None => cluster_slot = Some(s),
                    Some(prev) if prev == s => {}
                    Some(_) => continue,
                },
            }
        }
        commands.push(argv);
    }

    if commands.len() < min_n {
        return Ok(None);
    }

    let (argv, slot) = build_dynamic_eval_argv(mode, &commands)?;
    Ok(Some(EvaluatedDynamicEval { mode, argv, slot }))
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
        ValueGenSpec::Binary {
            min_bytes,
            max_bytes,
        } => {
            let target_len = if *min_bytes == 0 && rng.range_u64(0, 9) == 0 {
                0
            } else {
                rng.range_u64(*min_bytes as u64, *max_bytes as u64) as usize
            };
            if target_len == 0 {
                return Ok(ByteStr::from(Vec::new()));
            }
            let mut out = Vec::with_capacity(target_len);
            while out.len() < target_len {
                let rem = target_len - out.len();
                let r = rng.next_u64();
                if (r & 1) == 0 {
                    let tok =
                        BINARY_HOSTILE_TOKENS[((r >> 1) as usize) % BINARY_HOSTILE_TOKENS.len()];
                    let take = rem.min(tok.len());
                    out.extend_from_slice(&tok[..take]);
                } else {
                    out.push(((r >> 1) & 0xFF) as u8);
                }
            }
            Ok(ByteStr::from(out))
        }
        ValueGenSpec::LargeBulk {
            min_bytes,
            max_bytes,
        } => {
            let target_len = rng.range_u64(*min_bytes as u64, *max_bytes as u64) as usize;
            let prefix = format!("lb:{}:{}:{}:", ctx.op_id, ctx.worker_id, ctx.sub_idx);
            let mut out = Vec::with_capacity(target_len);
            let pbytes = prefix.as_bytes();
            let take_p = target_len.min(pbytes.len());
            out.extend_from_slice(&pbytes[..take_p]);
            let mut seg_idx = 0usize;
            while out.len() < target_len {
                let seg_len = (target_len - out.len()).min(4096);
                if seg_idx.is_multiple_of(2) {
                    // Repeated-run segment (stresses RDB LZF compression & bulk copy paths).
                    let fill = BULK_ALPHABET[(rng.next_u64() as usize) & 63];
                    out.resize(out.len() + seg_len, fill);
                } else {
                    // High-entropy printable segment (incompressible, fast 8-bytes-per-draw).
                    let end = out.len() + seg_len;
                    while out.len() < end {
                        let mut bits = rng.next_u64();
                        let chunk = (end - out.len()).min(8);
                        for _ in 0..chunk {
                            out.push(BULK_ALPHABET[(bits & 63) as usize]);
                            bits >>= 6;
                        }
                    }
                }
                seg_idx += 1;
            }
            Ok(ByteStr::from(out))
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
        ArgExpr::RecentStreamId { bind, fallback } => {
            let bound = bindings
                .get(bind)
                .ok_or_else(|| format!("recent_stream_id references unbound key `{bind}`"))?;
            let picked = ctx
                .recent_stream_ids
                .and_then(|m| m.get(&(ctx.cur_db, bound.key.clone())))
                .filter(|ids| !ids.is_empty())
                .map(|ids| {
                    if ids.len() == 1 || (rng.next_u64() & 1) == 0 {
                        ids.last().expect("non-empty").clone()
                    } else {
                        ids[(rng.next_u64() as usize) % ids.len()].clone()
                    }
                })
                .unwrap_or_else(|| ByteStr::from(fallback.as_str()));
            argv.push(picked);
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
            recent_stream_ids: None,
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

    fn mk_single_tpl(id: &str, mutates: bool, lits: &[&str]) -> CommandTemplate {
        CommandTemplate {
            id: id.into(),
            mode: TemplateMode::Single,
            mutates_state_hint: mutates,
            pipeline_eligible: true,
            argv: lits
                .iter()
                .map(|&s| ArgExpr::Lit { val: s.into() })
                .collect(),
            watch_keys: vec![],
            sub_commands: vec![],
        }
    }

    #[test]
    fn dynamic_multi_and_eval_eligibility_filters_accurately() {
        // Basic write and read commands are eligible everywhere (reads also in RO).
        let set_tpl = mk_single_tpl("set", true, &["SET", "k:0", "v"]);
        let get_tpl = mk_single_tpl("get", false, &["GET", "k:0"]);
        let sort_ro = mk_single_tpl("sort_ro", false, &["SORT_RO", "k:0", "ASC"]);
        let bf_ro = mk_single_tpl("bf_ro", false, &["BITFIELD_RO", "k:0", "GET", "u8", "0"]);
        assert!(is_dynamic_multi_eligible(&set_tpl, false));
        assert!(is_dynamic_eval_eligible(&set_tpl, false, false));
        assert!(!is_dynamic_eval_eligible(&set_tpl, true, false));
        assert!(is_dynamic_eval_eligible(&get_tpl, true, false));
        assert!(is_dynamic_eval_eligible(&sort_ro, true, false));
        assert!(is_dynamic_eval_eligible(&bf_ro, true, false));

        // Disallowed tx/admin/script/dump-restore commands rejected everywhere.
        for bad in [
            "MULTI",
            "EXEC",
            "WATCH",
            "SELECT",
            "AUTH",
            "CLIENT",
            "WAIT",
            "WAITAOF",
            "BGSAVE",
            "BGREWRITEAOF",
            "SCRIPT",
            "FUNCTION",
            "EVAL",
            "EVAL_RO",
            "FCALL",
            "ACL",
            "CONFIG",
            "FLUSHDB",
            "SUBSCRIBE",
            "MONITOR",
            "INFO",
            "DUMP",
            "RESTORE",
        ] {
            let tpl = mk_single_tpl("bad", true, &[bad]);
            assert!(
                !is_dynamic_multi_eligible(&tpl, true),
                "{bad} must be excluded from dynamic_multi"
            );
            assert!(
                !is_dynamic_eval_eligible(&tpl, false, true),
                "{bad} must be excluded from dynamic_eval"
            );
        }

        // Blocking commands gated strictly by allow_blocking_cmds.
        let blpop = mk_single_tpl("blpop", true, &["BLPOP", "l:0", "0.5"]);
        let xread_blk = mk_single_tpl(
            "xread_blk",
            false,
            &["XREAD", "BLOCK", "300", "STREAMS", "x:0", "$"],
        );
        let xreadgroup_noblk = mk_single_tpl(
            "xrg",
            true,
            &["XREADGROUP", "GROUP", "g1", "c1", "STREAMS", "x:0", ">"],
        );
        assert!(!is_dynamic_multi_eligible(&blpop, false));
        assert!(is_dynamic_multi_eligible(&blpop, true));
        assert!(!is_dynamic_eval_eligible(&blpop, false, false));
        assert!(is_dynamic_eval_eligible(&blpop, false, true));
        assert!(!is_dynamic_multi_eligible(&xread_blk, false));
        assert!(is_dynamic_multi_eligible(&xread_blk, true));
        assert!(!is_dynamic_eval_eligible(&xread_blk, true, false));
        assert!(is_dynamic_eval_eligible(&xread_blk, true, true));
        assert!(is_dynamic_multi_eligible(&xreadgroup_noblk, false));
        assert!(is_dynamic_eval_eligible(&xreadgroup_noblk, false, false));

        // Cross-DB COPY / MOVE / SWAPDB allowed in dynamic_multi, excluded from dynamic_eval;
        // same-DB COPY allowed everywhere.
        let copy_same = mk_single_tpl("copy_same", true, &["COPY", "k:0", "k:1", "REPLACE"]);
        let mut copy_other = mk_single_tpl("copy_other", true, &["COPY", "k:0", "k:1", "DB"]);
        copy_other.argv.push(ArgExpr::OtherDb);
        let move_tpl = mk_single_tpl("move", true, &["MOVE", "k:0", "1"]);
        let move_replace_tpl = mk_single_tpl("move_rep", true, &["MOVE", "k:0", "1", "REPLACE"]);
        let swapdb_tpl = mk_single_tpl("swapdb", true, &["SWAPDB", "0", "1"]);
        assert!(is_dynamic_eval_eligible(&copy_same, false, false));
        assert!(is_dynamic_multi_eligible(&copy_other, false));
        assert!(!is_dynamic_eval_eligible(&copy_other, false, false));
        assert!(is_dynamic_multi_eligible(&move_tpl, false));
        assert!(!is_dynamic_eval_eligible(&move_tpl, false, false));
        assert!(is_dynamic_multi_eligible(&move_replace_tpl, false));
        assert!(!is_dynamic_eval_eligible(&move_replace_tpl, false, false));
        assert!(is_dynamic_multi_eligible(&swapdb_tpl, false));
        assert!(!is_dynamic_eval_eligible(&swapdb_tpl, false, false));

        // Non-deterministic random reads excluded from dynamic_eval.
        for rnd in ["HRANDFIELD", "SRANDMEMBER", "ZRANDMEMBER", "RANDOMKEY"] {
            let tpl = mk_single_tpl("rnd", false, &[rnd, "k:0"]);
            assert!(!is_dynamic_eval_eligible(&tpl, false, false));
            assert!(!is_dynamic_eval_eligible(&tpl, true, false));
        }

        // Commands rejected by Valkey EVAL_RO (CMD_WRITE | CMD_MAY_REPLICATE) excluded from ro_only
        // even when mutates_state_hint == false, yet allowed in write EVAL.
        for ro_bad in [
            "PFCOUNT", "HGETEX", "SORT", "BITFIELD", "PUBLISH", "SPUBLISH",
        ] {
            let tpl = mk_single_tpl("ro_bad", false, &[ro_bad, "k:0"]);
            assert!(
                is_dynamic_eval_eligible(&tpl, false, false),
                "{ro_bad} should be allowed in write EVAL"
            );
            assert!(
                !is_dynamic_eval_eligible(&tpl, true, false),
                "{ro_bad} must be excluded from EVAL_RO"
            );
        }
    }

    #[test]
    fn build_dynamic_eval_argv_formats_exact_canonical_scripts_and_binary_safe_keys() {
        let bin_val = ByteStr::from(vec![0x00, 0xff, b'\'', b'\n', b'x']);
        let cmds = vec![
            vec![ByteStr::from("set"), ByteStr::from("k:1"), bin_val.clone()],
            vec![
                ByteStr::from("HSETEX"),
                ByteStr::from("h:2"),
                ByteStr::from("EX"),
                ByteStr::from("10"),
                ByteStr::from("FIELDS"),
                ByteStr::from("1"),
                ByteStr::from("f0"),
                ByteStr::from("v0"),
            ],
            vec![ByteStr::from("PING")],
        ];

        let (pcall_argv, _) = build_dynamic_eval_argv(DynamicEvalMode::Pcall, &cmds).unwrap();
        assert_eq!(pcall_argv[0].as_str().unwrap(), "EVAL");
        assert_eq!(
            pcall_argv[1].as_str().unwrap(),
            "--dst_dyn:pcall\n\
             local out = {}\n\
             out[1] = server.pcall('SET', KEYS[1], ARGV[1])\n\
             out[2] = server.pcall('HSETEX', KEYS[2], ARGV[2], ARGV[3], ARGV[4], ARGV[5], ARGV[6], ARGV[7])\n\
             out[3] = server.pcall('PING')\n\
             return out"
        );
        assert_eq!(pcall_argv[2].as_str().unwrap(), "2");
        assert_eq!(pcall_argv[3].as_str().unwrap(), "k:1");
        assert_eq!(pcall_argv[4].as_str().unwrap(), "h:2");
        assert_eq!(pcall_argv[5], bin_val);
        assert_eq!(pcall_argv[6].as_str().unwrap(), "EX");
        assert_eq!(pcall_argv[11].as_str().unwrap(), "v0");

        let (call_argv, _) = build_dynamic_eval_argv(DynamicEvalMode::Call, &cmds[..1]).unwrap();
        assert_eq!(call_argv[0].as_str().unwrap(), "EVAL");
        assert_eq!(
            call_argv[1].as_str().unwrap(),
            "--dst_dyn:call\n\
             local out = {}\n\
             out[1] = server.call('SET', KEYS[1], ARGV[1])\n\
             return out"
        );

        let ro_cmds = vec![
            vec![ByteStr::from("GET"), ByteStr::from("k:1")],
            vec![
                ByteStr::from("GEODIST"),
                ByteStr::from("g:2"),
                ByteStr::from("m0"),
                ByteStr::from("m1"),
                ByteStr::from("km"),
            ],
        ];
        let (ro_argv, _) = build_dynamic_eval_argv(DynamicEvalMode::Ro, &ro_cmds).unwrap();
        assert_eq!(ro_argv[0].as_str().unwrap(), "EVAL_RO");
        assert_eq!(
            ro_argv[1].as_str().unwrap(),
            "--dst_dyn:ro\n\
             local out = {}\n\
             out[1] = server.pcall('GET', KEYS[1])\n\
             out[2] = server.pcall('GEODIST', KEYS[2], ARGV[1], ARGV[2], ARGV[3])\n\
             return out"
        );
        assert_eq!(ro_argv[2].as_str().unwrap(), "2");
        assert_eq!(ro_argv[3].as_str().unwrap(), "k:1");
        assert_eq!(ro_argv[4].as_str().unwrap(), "g:2");
        assert_eq!(ro_argv[5].as_str().unwrap(), "m0");
    }

    #[test]
    fn eval_dynamic_multi_and_eval_enforce_single_slot_in_cluster_mode() {
        let mut wl = sample_workload();
        wl.command_templates = vec![
            CommandTemplate {
                id: "set_tagged".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: true,
                pipeline_eligible: true,
                argv: vec![
                    ArgExpr::Lit { val: "SET".into() },
                    ArgExpr::Key {
                        keyspace: "str_tagged".into(),
                        bind: None,
                        same_slot_as: None,
                        distinct_from: None,
                    },
                    ArgExpr::Val {
                        gen: "tagged".into(),
                    },
                ],
                watch_keys: vec![],
                sub_commands: vec![],
            },
            CommandTemplate {
                id: "get_tagged".into(),
                mode: TemplateMode::Single,
                mutates_state_hint: false,
                pipeline_eligible: true,
                argv: vec![
                    ArgExpr::Lit { val: "GET".into() },
                    ArgExpr::Key {
                        keyspace: "str_tagged".into(),
                        bind: None,
                        same_slot_as: None,
                        distinct_from: None,
                    },
                ],
                watch_keys: vec![],
                sub_commands: vec![],
            },
        ];
        let hot = BTreeMap::new();
        let dbs = [0u32];
        let ctx = EvalContext {
            workload: &wl,
            worker_id: 1,
            op_id: 42,
            sub_idx: 0,
            cur_db: 0,
            allowed_dbs: &dbs,
            hot_keys: &hot,
            hash_tags: HashTagTable::global(),
            recent_stream_ids: None,
        };
        let mut rng = WorkerRng::new(777, 1);

        let dm = DynamicMultiSpec {
            prob_pct: 100,
            min_cmds: 3,
            max_cmds: 4,
            watch_prob_pct: 100,
            allow_blocking_cmds: false,
        };
        let weights = vec![(0, 10), (1, 10)];
        for _ in 0..20 {
            let ev = eval_dynamic_multi(&dm, &weights, true, &ctx, &mut rng)
                .unwrap()
                .expect("must assemble single-slot dynamic multi");
            assert!((3..=4).contains(&ev.sub_commands.len()));
            assert_eq!(ev.watch_keys.len(), 1);
            let slot = key_hash_slot(ev.watch_keys[0].as_bytes());
            for (sub, sub_slot) in &ev.sub_commands {
                assert_eq!(*sub_slot, Some(slot));
                assert_eq!(compute_cmd_slot(sub), Some(slot));
            }
        }

        let de = DynamicEvalSpec {
            prob_pct: 100,
            min_cmds: 2,
            max_cmds: 4,
            pcall_prob_pct: 50,
            ro_prob_pct: 25,
            allow_blocking_cmds: false,
        };
        let ro_weights = vec![(1, 10)];
        for _ in 0..20 {
            let ev = eval_dynamic_eval(&de, &weights, &ro_weights, true, &ctx, &mut rng)
                .unwrap()
                .expect("must assemble single-slot dynamic eval");
            assert!(ev.slot.is_some());
            assert_eq!(compute_cmd_slot(&ev.argv), ev.slot);
        }
    }

    #[test]
    fn eval_binary_and_large_bulk_generators_are_deterministic_and_cover_hostile_bytes() {
        let mut wl = sample_workload();
        wl.value_generators.insert(
            "v_bin".into(),
            ValueGenSpec::Binary {
                min_bytes: 0,
                max_bytes: 64,
            },
        );
        wl.value_generators.insert(
            "v_huge".into(),
            ValueGenSpec::LargeBulk {
                min_bytes: 65_536,
                max_bytes: 131_072,
            },
        );
        let hot = BTreeMap::new();
        let dbs = [0u32];
        let ctx = EvalContext {
            workload: &wl,
            worker_id: 2,
            op_id: 99,
            sub_idx: 1,
            cur_db: 0,
            allowed_dbs: &dbs,
            hot_keys: &hot,
            hash_tags: HashTagTable::global(),
            recent_stream_ids: None,
        };

        let bin_expr = vec![
            ArgExpr::Lit { val: "SET".into() },
            ArgExpr::Lit { val: "k:b".into() },
            ArgExpr::Val {
                gen: "v_bin".into(),
            },
        ];
        let mut rng_a = WorkerRng::new(2026, 2);
        let mut rng_b = WorkerRng::new(2026, 2);
        let mut saw_empty = false;
        let mut saw_nul = false;
        let mut saw_crlf = false;
        let mut saw_high = false;
        let mut saw_resp_sigil = false;
        for _ in 0..80 {
            let (a, _) = eval_argv(&bin_expr, &ctx, &mut rng_a, &mut BTreeMap::new()).unwrap();
            let (b, _) = eval_argv(&bin_expr, &ctx, &mut rng_b, &mut BTreeMap::new()).unwrap();
            assert_eq!(a, b);
            let bytes = a[2].as_bytes();
            assert!(bytes.len() <= 64);
            if bytes.is_empty() {
                saw_empty = true;
            }
            if bytes.contains(&0) {
                saw_nul = true;
            }
            if bytes.windows(2).any(|w| w == b"\r\n") {
                saw_crlf = true;
            }
            if bytes.iter().any(|&x| x >= 0x80) {
                saw_high = true;
            }
            if bytes
                .iter()
                .any(|&x| matches!(x, b'$' | b'*' | b'"' | b'\\'))
            {
                saw_resp_sigil = true;
            }
        }
        assert!(
            saw_empty && saw_nul && saw_crlf && saw_high && saw_resp_sigil,
            "Binary generator must cover empty={saw_empty}, nul={saw_nul}, crlf={saw_crlf}, high={saw_high}, sigil={saw_resp_sigil}"
        );

        let huge_expr = vec![
            ArgExpr::Lit { val: "SET".into() },
            ArgExpr::Lit { val: "k:h".into() },
            ArgExpr::Val {
                gen: "v_huge".into(),
            },
        ];
        let (h1, _) = eval_argv(&huge_expr, &ctx, &mut rng_a, &mut BTreeMap::new()).unwrap();
        let (h2, _) = eval_argv(&huge_expr, &ctx, &mut rng_b, &mut BTreeMap::new()).unwrap();
        assert_eq!(h1, h2);
        let hb = h1[2].as_bytes();
        assert!((65_536..=131_072).contains(&hb.len()));
        assert!(hb.starts_with(b"lb:99:2:1:"));
        // Repeated-run segment vs high-entropy segment sanity check.
        assert!(hb[32..64].iter().all(|&b| b == hb[32]));
        let unique_in_hi: std::collections::BTreeSet<u8> = hb[4200..4456].iter().copied().collect();
        assert!(
            unique_in_hi.len() >= 20,
            "expected high-entropy segment, got only {} distinct bytes",
            unique_in_hi.len()
        );
    }

    #[test]
    fn eval_recent_stream_id_picks_recorded_id_or_fallback() {
        let wl = sample_workload();
        let hot = BTreeMap::new();
        let dbs = [0u32];
        let mut recent: BTreeMap<(u32, ByteStr), Vec<ByteStr>> = BTreeMap::new();
        recent.insert(
            (0, ByteStr::from("u:0")),
            vec![ByteStr::from("1000-0"), ByteStr::from("2000-0")],
        );
        let xdel_expr = vec![
            ArgExpr::Lit { val: "XDEL".into() },
            ArgExpr::Key {
                keyspace: "plain".into(),
                bind: Some("st".into()),
                same_slot_as: None,
                distinct_from: None,
            },
            ArgExpr::RecentStreamId {
                bind: "st".into(),
                fallback: "1-0".into(),
            },
        ];

        // With empty recent map -> uses fallback "1-0".
        let ctx_empty = EvalContext {
            workload: &wl,
            worker_id: 1,
            op_id: 10,
            sub_idx: 0,
            cur_db: 0,
            allowed_dbs: &dbs,
            hot_keys: &hot,
            hash_tags: HashTagTable::global(),
            recent_stream_ids: None,
        };
        let mut rng = WorkerRng::new(99, 1);
        let (argv_fb, _) =
            eval_argv(&xdel_expr, &ctx_empty, &mut rng, &mut BTreeMap::new()).unwrap();
        assert_eq!(argv_fb[2].as_str(), Some("1-0"));

        // With recorded IDs matching bound key -> returns one of the recorded IDs.
        let ctx_hit = EvalContext {
            recent_stream_ids: Some(&recent),
            ..ctx_empty
        };
        let mut saw_recorded = false;
        for _ in 0..32 {
            let (argv, _) =
                eval_argv(&xdel_expr, &ctx_hit, &mut rng, &mut BTreeMap::new()).unwrap();
            if argv[1].as_str() == Some("u:0") {
                assert!(matches!(argv[2].as_str(), Some("1000-0" | "2000-0")));
                saw_recorded = true;
            }
        }
        assert!(
            saw_recorded,
            "expected at least one hit on recorded stream key u:0"
        );
    }
}
