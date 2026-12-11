// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `ClientPauseSafety` safety invariant:
//!
//! 1. **Write pause enforcement (`CLIENT PAUSE <ms> WRITE` & `ALL`):** Zero non-admin client write
//!    `ExecutionUnit`s (`eu.cause == MutateCause::Client`, excluding `adm*`/`boot*` connections)
//!    may execute strictly inside an active `CLIENT PAUSE` window on that node incarnation.
//!    `MutateCause::Internal` (expiry/eviction) and `MutateCause::Repl` (replication stream)
//!    mutations remain permitted.
//! 2. **Full pause enforcement (`CLIENT PAUSE <ms> ALL`):** Zero non-admin, non-error `Ok` client
//!    read operations may both invoke after `CLIENT PAUSE ALL` is acknowledged and complete before
//!    the pause expires, is explicitly lifted by `CLIENT UNPAUSE`, or ends on crash/reboot. Reads
//!    remain permitted during `CLIENT PAUSE WRITE`.
//! 3. **Blocking timeout soundness:** No top-level `Ok` blocking command (`BLPOP`, `BRPOP`,
//!    `BLMOVE`, `BZPOPMIN`, `BZPOPMAX`, `BZMPOP`, `XREAD BLOCK`, `XREADGROUP BLOCK`) with a
//!    positive finite timeout `T > 0` may return `Nil` (timeout) strictly before `T` has elapsed
//!    in the node's virtual realtime wall clock (`ctx.clock`, accounting for `ClockJump` and
//!    `ClockSkew`, and excluding explicit `CLIENT UNBLOCK` actions and `MULTI`/Lua `deny_blocking`).

use crate::clock::ClockModel;
use crate::invariants::replication_safety::boot_id_at;
use crate::kv_model::bitmap::bitfield_is_pure_read;
use crate::kv_model::hash::hgetex_is_pure_read;
use crate::kv_model::script::{identify_catalog_script, is_dynamic_script, CatalogScript};
use crate::kv_model::sort::sort_is_pure_read;
use crate::kv_model::{parse_blocking_timeout_secs, parse_valkey_i64};
use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use dst_schema::{ByteStr, ClientOutcome, DirectorEventKind, FaultAction, MutateCause, RespValue};
use std::collections::{BTreeMap, BTreeSet};

/// Enforces `CLIENT PAUSE WRITE`/`ALL` execution boundaries and blocking-command timeout soundness.
pub struct ClientPauseSafety;

impl Invariant for ClientPauseSafety {
    fn name(&self) -> &'static str {
        "ClientPauseSafety"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        let (pause_windows, unblock_windows) = collect_pause_and_unblock_windows(ctx);
        check_pause_write_enforcement(ctx, &pause_windows, out);
        check_pause_all_read_enforcement(ctx, &pause_windows, out);
        check_blocking_timeout_soundness(ctx, &unblock_windows, out);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PauseMode {
    Write,
    All,
}

impl PauseMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Write => "WRITE",
            Self::All => "ALL",
        }
    }
}

#[derive(Clone, Debug)]
struct PauseWindow {
    mode: PauseMode,
    boot_id: Option<u32>,
    /// Earliest simulation timestamp at which Valkey could have executed `CLIENT PAUSE`.
    start_t_us: u64,
    /// Conservative timestamp at which `CLIENT PAUSE` was acknowledged (`+OK`).
    acked_t_us: u64,
    /// Conservative lower bound on Valkey's internal wall-clock `p->end` (`mstime + duration_ms`).
    min_end_wall_ms: i64,
    /// Earliest simulation timestamp of a subsequent `CLIENT UNPAUSE` invocation on the same boot.
    explicit_unpause_us: Option<u64>,
    duration_ms: u64,
    atom_id: Option<u32>,
}

impl PauseWindow {
    fn is_active_at(
        &self,
        clock: &ClockModel,
        node_id: &str,
        t_us: u64,
        boot_id: Option<u32>,
        eu_wall_ms: Option<i64>,
    ) -> bool {
        if t_us <= self.acked_t_us {
            return false;
        }
        if let (Some(wb), Some(eb)) = (self.boot_id, boot_id) {
            if wb != eb {
                return false;
            }
        }
        if self.explicit_unpause_us.is_some_and(|u| t_us >= u) {
            return false;
        }
        // In Valkey (`networking.c:6962`), `updatePausedActions()` keeps the pause active while
        // `p->end > server.mstime` and clears it permanently as soon as `server.mstime >= p->end`.
        // Checking the maximum wall-clock ms over `[start_t_us, t_us]` (which includes `+1ms`
        // rounding slack, paired with `-1ms` on `min_end_wall_ms`) guarantees zero false positives
        // across forward/backward `ClockJump` and `ClockSkew` transitions.
        let (_, max_wall_ms) = clock.wall_clock_range_ms(node_id, self.start_t_us, t_us);
        if max_wall_ms >= self.min_end_wall_ms {
            return false;
        }
        if let Some(w) = eu_wall_ms {
            if w > 0 && w >= self.min_end_wall_ms {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
enum AdminPauseCmd {
    Pause { duration_ms: u64, mode: PauseMode },
    Unpause,
    Unblock,
}

fn parse_admin_pause_cmd(cmd: &[String]) -> Option<AdminPauseCmd> {
    if cmd.len() < 2 || !cmd[0].eq_ignore_ascii_case("CLIENT") {
        return None;
    }
    if cmd[1].eq_ignore_ascii_case("UNPAUSE") {
        return Some(AdminPauseCmd::Unpause);
    }
    if cmd[1].eq_ignore_ascii_case("UNBLOCK") {
        return Some(AdminPauseCmd::Unblock);
    }
    if cmd[1].eq_ignore_ascii_case("PAUSE") && cmd.len() >= 3 && cmd.len() <= 4 {
        let dur = parse_valkey_i64(cmd[2].as_bytes())?;
        if dur <= 0 {
            // `CLIENT PAUSE 0` clears pause immediately (`timeout.c:183`).
            return None;
        }
        let mode = match cmd.get(3) {
            None => PauseMode::All,
            Some(m) if m.eq_ignore_ascii_case("ALL") => PauseMode::All,
            Some(m) if m.eq_ignore_ascii_case("WRITE") => PauseMode::Write,
            Some(_) => return None,
        };
        return Some(AdminPauseCmd::Pause {
            duration_ms: dur as u64,
            mode,
        });
    }
    None
}

fn parse_client_op_pause_cmd(cmd: &ByteStr, args: &[ByteStr]) -> Option<AdminPauseCmd> {
    if !cmd.as_bytes().eq_ignore_ascii_case(b"CLIENT") {
        return None;
    }
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push("CLIENT".to_owned());
    for a in args {
        parts.push(a.as_str()?.to_owned());
    }
    parse_admin_pause_cmd(&parts)
}

#[derive(Clone, Debug)]
struct RawPauseEvent {
    node_id: String,
    start_t_us: u64,
    reply_t_us: u64,
    atom_id: Option<u32>,
    cmd: AdminPauseCmd,
}

type PauseAndUnblockMaps = (
    BTreeMap<String, Vec<PauseWindow>>,
    BTreeMap<String, Vec<(u64, u64)>>,
);

fn collect_pause_and_unblock_windows(ctx: &CheckContext<'_>) -> PauseAndUnblockMaps {
    let atom_by_id: BTreeMap<u32, &FaultAction> = ctx
        .schedule
        .atoms
        .iter()
        .map(|a| (a.id, &a.action))
        .collect();

    let mut fired_t_by_atom: BTreeMap<u32, u64> = BTreeMap::new();
    let mut ended_t_by_atom: BTreeMap<u32, u64> = BTreeMap::new();
    let mut quiesce_start_t: Option<u64> = None;
    let mut seen_admin_reply: BTreeSet<u32> = BTreeSet::new();

    for ev in &ctx.run.director_trace {
        match ev.event {
            DirectorEventKind::AtomFired => {
                if let Some(atom_id) = ev.atom_id {
                    fired_t_by_atom.entry(atom_id).or_insert(ev.t_us);
                }
            }
            DirectorEventKind::AtomEnded => {
                if let Some(atom_id) = ev.atom_id {
                    ended_t_by_atom.entry(atom_id).or_insert(ev.t_us);
                }
            }
            DirectorEventKind::QuiesceStart => {
                quiesce_start_t = Some(ev.t_us);
            }
            DirectorEventKind::AdminReply => {
                if let Some(atom_id) = ev.atom_id {
                    seen_admin_reply.insert(atom_id);
                }
            }
            _ => {}
        }
    }

    let mut raw_events: Vec<RawPauseEvent> = Vec::new();

    for ev in &ctx.run.director_trace {
        let Some(node_id) = ev.resolved_target.as_deref() else {
            continue;
        };
        let Some(atom_id) = ev.atom_id else {
            continue;
        };
        let Some(FaultAction::ValkeyAdmin {
            pipeline,
            quiesce_undo,
            ..
        }) = atom_by_id.get(&atom_id)
        else {
            continue;
        };

        match ev.event {
            DirectorEventKind::AdminReply => {
                let detail = ev.detail.as_deref().unwrap_or("");
                let is_ok = !detail.contains("ok=false");
                let sent_any_bytes = detail.contains("sent_any_bytes=true");
                if !is_ok && !sent_any_bytes {
                    continue;
                }
                let is_undo = detail.contains("is_undo=true");
                let (cmds, start_t_us) = if is_undo {
                    let Some(undo_cmds) = quiesce_undo.as_deref() else {
                        continue;
                    };
                    let start = ended_t_by_atom
                        .get(&atom_id)
                        .copied()
                        .or(quiesce_start_t)
                        .unwrap_or(ev.t_us)
                        .min(ev.t_us);
                    (undo_cmds, start)
                } else {
                    let start = fired_t_by_atom
                        .get(&atom_id)
                        .copied()
                        .unwrap_or(ev.t_us)
                        .min(ev.t_us);
                    (pipeline.as_slice(), start)
                };
                for cmd in cmds {
                    if let Some(parsed) = parse_admin_pause_cmd(cmd) {
                        // A failed/unacked `CLIENT PAUSE` cannot be assumed to have taken effect,
                        // whereas a `CLIENT UNPAUSE` / `CLIENT UNBLOCK` whose bytes were written
                        // to the wire (`sent_any_bytes=true`) may execute on Valkey and release
                        // paused/blocked clients right before the server exits (e.g. AOF EIO
                        // under `appendfsync always` before flushing `+OK` back to the director).
                        if !is_ok && matches!(parsed, AdminPauseCmd::Pause { .. }) {
                            continue;
                        }
                        raw_events.push(RawPauseEvent {
                            node_id: node_id.to_owned(),
                            start_t_us,
                            reply_t_us: ev.t_us,
                            atom_id: Some(atom_id),
                            cmd: parsed,
                        });
                    }
                }
            }
            DirectorEventKind::AtomFired if !seen_admin_reply.contains(&atom_id) => {
                for cmd in pipeline {
                    if let Some(parsed) = parse_admin_pause_cmd(cmd) {
                        raw_events.push(RawPauseEvent {
                            node_id: node_id.to_owned(),
                            start_t_us: ev.t_us,
                            reply_t_us: ev.t_us,
                            atom_id: Some(atom_id),
                            cmd: parsed,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    // Also inspect `Ok` client-originated `CLIENT PAUSE` / `CLIENT UNPAUSE` / `CLIENT UNBLOCK` ops,
    // plus `Unknown` (sent-but-unacked) `CLIENT UNPAUSE` / `CLIENT UNBLOCK` ops that may have
    // executed before a crash/disconnect.
    for op in ctx.client_ops {
        let is_ok =
            op.outcome == ClientOutcome::Ok && !matches!(op.reply, Some(RespValue::Error { .. }));
        let is_unknown = op.outcome == ClientOutcome::Unknown;
        if !is_ok && !is_unknown {
            continue;
        }
        let Some(parsed) = parse_client_op_pause_cmd(&op.cmd, &op.args) else {
            continue;
        };
        if !is_ok && matches!(parsed, AdminPauseCmd::Pause { .. }) {
            continue;
        }
        let Some(comp_us) = op.complete_us.or(is_unknown.then_some(op.invoke_us)) else {
            continue;
        };
        raw_events.push(RawPauseEvent {
            node_id: op.target_node.clone(),
            start_t_us: op.invoke_us,
            reply_t_us: comp_us,
            atom_id: None,
            cmd: parsed,
        });
    }

    raw_events.sort_by_key(|ev| (ev.reply_t_us, ev.start_t_us));

    let mut pause_by_node: BTreeMap<String, Vec<PauseWindow>> = BTreeMap::new();
    let mut unblock_by_node: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();

    for ev in raw_events {
        let tl = ctx.nodes.get(&ev.node_id);
        let boot_at_start = tl.map(|t| boot_id_at(t, ev.start_t_us));
        let boot_at_reply = tl.map(|t| boot_id_at(t, ev.reply_t_us));

        match ev.cmd {
            AdminPauseCmd::Unblock => {
                unblock_by_node
                    .entry(ev.node_id)
                    .or_default()
                    .push((ev.start_t_us, ev.reply_t_us));
            }
            AdminPauseCmd::Unpause => {
                if let Some(wins) = pause_by_node.get_mut(&ev.node_id) {
                    for w in wins.iter_mut() {
                        let same_boot = match w.boot_id {
                            Some(wb) => {
                                boot_at_start.is_none_or(|b| b == wb)
                                    || boot_at_reply.is_some_and(|b| b == wb)
                            }
                            None => true,
                        };
                        if same_boot && w.start_t_us <= ev.reply_t_us {
                            w.explicit_unpause_us = Some(
                                w.explicit_unpause_us
                                    .map_or(ev.start_t_us, |prev| prev.min(ev.start_t_us)),
                            );
                        }
                    }
                }
            }
            AdminPauseCmd::Pause { duration_ms, mode } => {
                // If the node rebooted between `start_t_us` and `reply_t_us`, ignore the ambiguous
                // window rather than risking a cross-boot false positive.
                if let (Some(b0), Some(b1)) = (boot_at_start, boot_at_reply) {
                    if b0 != b1 {
                        continue;
                    }
                }
                let boot_id = boot_at_reply.or(boot_at_start);
                let (start_wall_lo, _) =
                    ctx.clock
                        .wall_clock_range_ms(&ev.node_id, ev.start_t_us, ev.reply_t_us);
                let mut min_end_wall_ms = start_wall_lo.saturating_add(duration_ms as i64);
                let mut effective_mode = mode;

                // Mirror Valkey's `pauseClientsByClient` merge rule (`networking.c:6993-7006`):
                // overlapping pauses retain the higher end time and the most restrictive mode
                // (`ALL` > `WRITE`).
                let wins = pause_by_node.entry(ev.node_id.clone()).or_default();
                for prev in wins.iter() {
                    if prev.is_active_at(ctx.clock, &ev.node_id, ev.reply_t_us, boot_id, None) {
                        effective_mode = effective_mode.max(prev.mode);
                        min_end_wall_ms = min_end_wall_ms.max(prev.min_end_wall_ms);
                    }
                }

                wins.push(PauseWindow {
                    mode: effective_mode,
                    boot_id,
                    start_t_us: ev.start_t_us,
                    acked_t_us: ev.reply_t_us,
                    min_end_wall_ms,
                    explicit_unpause_us: None,
                    duration_ms,
                    atom_id: ev.atom_id,
                });
            }
        }
    }

    (pause_by_node, unblock_by_node)
}

fn is_admin_or_bootstrap_conn(conn_id: &str) -> bool {
    conn_id.starts_with("adm") || conn_id.starts_with("boot")
}

fn check_pause_write_enforcement(
    ctx: &CheckContext<'_>,
    pause_windows: &BTreeMap<String, Vec<PauseWindow>>,
    out: &mut ViolationSink,
) {
    for (node_id, windows) in pause_windows {
        if windows.is_empty() {
            continue;
        }
        let Some(tl) = ctx.nodes.get(node_id) else {
            continue;
        };
        for eu in &tl.units {
            if eu.cause != MutateCause::Client {
                continue;
            }
            if eu
                .conn_id
                .as_deref()
                .is_some_and(is_admin_or_bootstrap_conn)
            {
                continue;
            }
            let is_readonly_pfcount_eu = crate::durability::is_readonly_pfcount_eu(eu);
            if let Some(win) = windows.iter().find(|w| {
                !(is_readonly_pfcount_eu && w.mode == PauseMode::Write)
                    && w.is_active_at(
                        ctx.clock,
                        node_id,
                        eu.t_us,
                        Some(eu.id.boot_id),
                        Some(eu.wall_ms),
                    )
            }) {
                let first_cmd = eu
                    .records
                    .first()
                    .and_then(|r| r.argv.first())
                    .map(ByteStr::to_lossy_string)
                    .unwrap_or_else(|| "<empty>".to_owned());
                out.emit(Violation {
                    invariant: "ClientPauseSafety",
                    category: InvariantCategory::Safety,
                    message: format!(
                        "client write EU {:?} ({first_cmd}, conn_id={:?}) executed at {}us during active CLIENT PAUSE {} {}ms window (acked={}us, min_end_wall_ms={})",
                        eu.id,
                        eu.conn_id,
                        eu.t_us,
                        win.mode.as_str(),
                        win.duration_ms,
                        win.acked_t_us,
                        win.min_end_wall_ms
                    ),
                    node_id: Some(node_id.clone()),
                    op_id: None,
                    eu_id: Some(eu.id.clone()),
                    evidence: serde_json::json!({
                        "pause_mode": win.mode.as_str(),
                        "pause_duration_ms": win.duration_ms,
                        "pause_atom_id": win.atom_id,
                        "pause_start_t_us": win.start_t_us,
                        "pause_acked_t_us": win.acked_t_us,
                        "pause_min_end_wall_ms": win.min_end_wall_ms,
                        "eu_t_us": eu.t_us,
                        "eu_wall_ms": eu.wall_ms,
                        "conn_id": eu.conn_id,
                        "wire_seq": eu.wire_seq,
                        "first_cmd": first_cmd,
                    }),
                });
            }
        }
    }
}

fn is_checked_pause_all_read_op(
    ctx: &CheckContext<'_>,
    op: &dst_schema::ClientHistoryRecord,
    cmd_upper: &str,
) -> bool {
    if cmd_upper == "MULTI" {
        return ctx.matched_eu_for_attempt(op.op_id, op.attempt).is_none();
    }
    if cmd_upper == "GETEX" {
        return op.args.len() == 1;
    }
    if cmd_upper == "HGETEX" {
        return hgetex_is_pure_read(&op.args);
    }
    if cmd_upper == "BITFIELD" {
        return bitfield_is_pure_read(&op.args);
    }
    if cmd_upper == "SORT" {
        return sort_is_pure_read(&op.args);
    }
    if matches!(cmd_upper, "EVAL_RO" | "EVALSHA_RO" | "FCALL_RO") {
        return true;
    }
    if matches!(cmd_upper, "EVAL" | "EVALSHA" | "FCALL") {
        if identify_catalog_script(cmd_upper, &op.args).is_some_and(CatalogScript::is_read_only) {
            return true;
        }
        if is_dynamic_script(cmd_upper, &op.args) {
            return ctx.matched_eu_for_attempt(op.op_id, op.attempt).is_none();
        }
    }
    matches!(
        cmd_upper,
        "GET"
            | "MGET"
            | "STRLEN"
            | "GETRANGE"
            | "SUBSTR"
            | "GETBIT"
            | "BITCOUNT"
            | "BITPOS"
            | "BITFIELD_RO"
            | "TYPE"
            | "TTL"
            | "PTTL"
            | "EXPIRETIME"
            | "PEXPIRETIME"
            | "EXISTS"
            | "DBSIZE"
            | "RANDOMKEY"
            | "KEYS"
            | "SCAN"
            | "DUMP"
            | "SORT_RO"
            | "PFCOUNT"
            | "LLEN"
            | "LRANGE"
            | "LINDEX"
            | "LPOS"
            | "HGET"
            | "HMGET"
            | "HGETALL"
            | "HLEN"
            | "HEXISTS"
            | "HKEYS"
            | "HVALS"
            | "HSTRLEN"
            | "HRANDFIELD"
            | "HSCAN"
            | "HTTL"
            | "HPTTL"
            | "HEXPIRETIME"
            | "HPEXPIRETIME"
            | "SISMEMBER"
            | "SMISMEMBER"
            | "SCARD"
            | "SMEMBERS"
            | "SRANDMEMBER"
            | "SUNION"
            | "SINTER"
            | "SDIFF"
            | "SINTERCARD"
            | "SSCAN"
            | "ZSCORE"
            | "ZMSCORE"
            | "ZCARD"
            | "ZCOUNT"
            | "ZLEXCOUNT"
            | "ZRANK"
            | "ZREVRANK"
            | "ZRANGE"
            | "ZREVRANGE"
            | "ZRANGEBYSCORE"
            | "ZREVRANGEBYSCORE"
            | "ZRANGEBYLEX"
            | "ZREVRANGEBYLEX"
            | "ZRANDMEMBER"
            | "ZUNION"
            | "ZINTER"
            | "ZDIFF"
            | "ZSCAN"
            | "GEODIST"
            | "GEOPOS"
            | "GEOHASH"
            | "GEOSEARCH"
            | "XLEN"
            | "XRANGE"
            | "XREVRANGE"
            | "XREAD"
            | "XPENDING"
            | "XINFO"
            | "PING"
            | "ECHO"
    )
}

fn check_pause_all_read_enforcement(
    ctx: &CheckContext<'_>,
    pause_windows: &BTreeMap<String, Vec<PauseWindow>>,
    out: &mut ViolationSink,
) {
    for op in ctx.client_ops {
        if op.outcome != ClientOutcome::Ok || is_admin_or_bootstrap_conn(&op.conn_id) {
            continue;
        }
        let Some(comp_us) = op.complete_us else {
            continue;
        };
        if matches!(op.reply, Some(RespValue::Error { .. })) {
            continue;
        }
        let Some(windows) = pause_windows.get(&op.target_node) else {
            continue;
        };
        let cmd_upper = op.cmd.to_lossy_string().to_ascii_uppercase();
        if !is_checked_pause_all_read_op(ctx, op, &cmd_upper) {
            continue;
        }
        let boot_id = ctx
            .nodes
            .get(&op.target_node)
            .map(|tl| boot_id_at(tl, op.invoke_us));

        if let Some(win) = windows.iter().find(|w| {
            w.mode == PauseMode::All
                && op.invoke_us > w.acked_t_us
                && w.is_active_at(ctx.clock, &op.target_node, comp_us, boot_id, None)
        }) {
            out.emit(Violation {
                invariant: "ClientPauseSafety",
                category: InvariantCategory::Safety,
                message: format!(
                    "client read op_id={} ({cmd_upper}, conn_id={}) executed inside [{}, {}]us during active CLIENT PAUSE ALL {}ms window (acked={}us, min_end_wall_ms={})",
                    op.op_id,
                    op.conn_id,
                    op.invoke_us,
                    comp_us,
                    win.duration_ms,
                    win.acked_t_us,
                    win.min_end_wall_ms
                ),
                node_id: Some(op.target_node.clone()),
                op_id: Some(op.op_id),
                eu_id: None,
                evidence: serde_json::json!({
                    "pause_mode": win.mode.as_str(),
                    "pause_duration_ms": win.duration_ms,
                    "pause_atom_id": win.atom_id,
                    "pause_start_t_us": win.start_t_us,
                    "pause_acked_t_us": win.acked_t_us,
                    "pause_min_end_wall_ms": win.min_end_wall_ms,
                    "op_id": op.op_id,
                    "cmd": cmd_upper,
                    "conn_id": op.conn_id,
                    "invoke_us": op.invoke_us,
                    "complete_us": comp_us,
                }),
            });
        }
    }
}

/// Extracts the positive finite timeout in milliseconds for top-level blocking commands, matching
/// Valkey's `getTimeoutFromObjectOrReply()` (`src/timeout.c:158-193`):
/// - `BLPOP`/`BRPOP`/`BZPOPMIN`/`BZPOPMAX`/`BLMOVE`/`BZMPOP`: `UNIT_SECONDS` (`ceill(secs * 1000)`).
/// - `XREAD`/`XREADGROUP`: `UNIT_MILLISECONDS` (`BLOCK <ms>` before `STREAMS`).
///
/// Returns `None` for non-blocking commands, `timeout == 0` (block forever), `MULTI`, or scripts.
fn extract_positive_blocking_timeout_ms(cmd_upper: &str, args: &[ByteStr]) -> Option<i64> {
    match cmd_upper {
        "BLPOP" | "BRPOP" | "BZPOPMIN" | "BZPOPMAX" => {
            if args.len() < 2 {
                return None;
            }
            let secs = parse_blocking_timeout_secs(args.last()?)?;
            let ms = (secs * 1000.0).ceil() as i64;
            (ms > 0).then_some(ms)
        }
        "BLMOVE" => {
            if args.len() != 5 {
                return None;
            }
            let secs = parse_blocking_timeout_secs(&args[4])?;
            let ms = (secs * 1000.0).ceil() as i64;
            (ms > 0).then_some(ms)
        }
        "BZMPOP" => {
            if args.len() < 4 {
                return None;
            }
            let secs = parse_blocking_timeout_secs(&args[0])?;
            let ms = (secs * 1000.0).ceil() as i64;
            (ms > 0).then_some(ms)
        }
        "XREAD" | "XREADGROUP" => {
            let mut i = 0;
            while i < args.len() {
                let tok = args[i].as_str()?;
                if tok.eq_ignore_ascii_case("STREAMS") {
                    break;
                }
                if tok.eq_ignore_ascii_case("BLOCK") {
                    let ms = parse_valkey_i64(args.get(i + 1)?.as_bytes())?;
                    return (ms > 0).then_some(ms);
                }
                i += 1;
            }
            None
        }
        _ => None,
    }
}

fn check_blocking_timeout_soundness(
    ctx: &CheckContext<'_>,
    unblock_windows: &BTreeMap<String, Vec<(u64, u64)>>,
    out: &mut ViolationSink,
) {
    for op in ctx.client_ops {
        if op.outcome != ClientOutcome::Ok || op.reply != Some(RespValue::Nil) {
            continue;
        }
        let Some(comp_us) = op.complete_us else {
            continue;
        };
        let cmd_upper = op.cmd.to_lossy_string().to_ascii_uppercase();
        let Some(timeout_ms) = extract_positive_blocking_timeout_ms(&cmd_upper, &op.args) else {
            continue;
        };

        // `CLIENT UNBLOCK <id> TIMEOUT` intentionally replies `Nil` before `timeout_ms` elapses.
        let overlapped_unblock = unblock_windows
            .get(&op.target_node)
            .is_some_and(|wins| wins.iter().any(|&(s, e)| s <= comp_us && e >= op.invoke_us));
        if overlapped_unblock {
            continue;
        }

        let max_elapsed_ms = ctx
            .clock
            .max_wall_advance_ms(&op.target_node, op.invoke_us, comp_us);
        if max_elapsed_ms < timeout_ms {
            out.emit(Violation {
                invariant: "ClientPauseSafety",
                category: InvariantCategory::Safety,
                message: format!(
                    "blocking op_id={} ({cmd_upper}) timed out with Nil after at most {max_elapsed_ms}ms < configured timeout {timeout_ms}ms",
                    op.op_id
                ),
                node_id: Some(op.target_node.clone()),
                op_id: Some(op.op_id),
                eu_id: None,
                evidence: serde_json::json!({
                    "op_id": op.op_id,
                    "cmd": cmd_upper,
                    "args": op.args,
                    "invoke_us": op.invoke_us,
                    "complete_us": comp_us,
                    "timeout_ms": timeout_ms,
                    "max_elapsed_wall_ms": max_elapsed_ms,
                }),
            });
        }
    }
}
