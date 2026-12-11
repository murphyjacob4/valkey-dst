// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Raw `node_trace.jsonl` parsing and dynamic `CONFIG SET` timeline extraction.

use super::disk_replay::{normalize_rel_path, split_parent_leaf};
use super::{
    EventLoopStateSample, MutateSubOp, NodeConfig, RawBoot, RawEu, RawLifecycleSnapshot,
    ReplSyncRecord, RoleChangeRecord,
};
use crate::kv_model::DbId;
use crate::loader::LoadedRun;
use dst_schema::{
    BootMode, ClientOutcome, DirectorEventKind, FaultAction, ForkPurpose, ForklessTarget,
    LifecycleEvent, MutateCause, NodeRole, NodeTracePayload, NodeTraceRecord, ServerNodeSpec,
    TraceAofState,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn extract_node_config(spec: Option<&ServerNodeSpec>) -> NodeConfig {
    let mut cfg = NodeConfig::default();
    let Some(spec) = spec else {
        return cfg;
    };
    for (k, vals) in &spec.valkey_config {
        let Some(val) = vals.last() else {
            continue;
        };
        let key_lower = k.to_ascii_lowercase();
        match key_lower.as_str() {
            "databases" => {
                if let Ok(n) = val.trim().parse::<u32>() {
                    if n >= 1 {
                        cfg.dbnum = n;
                    }
                }
            }
            "appendonly" => {
                cfg.appendonly_explicit = true;
                cfg.appendonly = matches!(
                    val.trim().to_ascii_lowercase().as_str(),
                    "yes" | "true" | "1"
                );
            }
            "appenddirname" => {
                let norm = normalize_rel_path(val.trim());
                if !norm.is_empty() {
                    cfg.aof_dirname = norm;
                }
            }
            "appendfilename" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    cfg.aof_filename = trimmed.to_owned();
                }
            }
            "dbfilename" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    cfg.rdb_filename = trimmed.to_owned();
                }
            }
            "maxmemory" => {
                if let Some(bytes) = parse_valkey_memory_bytes(val.trim()) {
                    cfg.maxmemory = bytes;
                }
            }
            "appendfsync" => {
                let mode = val.trim().to_ascii_lowercase();
                if !mode.is_empty() {
                    cfg.initial_appendfsync = mode;
                }
            }
            _ => {}
        }
    }
    cfg
}

fn parse_valkey_memory_bytes(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let (num_str, mult): (&str, u64) = if let Some(p) = s.strip_suffix("gb") {
        (p, 1_000_000_000)
    } else if let Some(p) = s.strip_suffix('g') {
        (p, 1024 * 1024 * 1024)
    } else if let Some(p) = s.strip_suffix("mb") {
        (p, 1_000_000)
    } else if let Some(p) = s.strip_suffix('m') {
        (p, 1024 * 1024)
    } else if let Some(p) = s.strip_suffix("kb") {
        (p, 1_000)
    } else if let Some(p) = s.strip_suffix('k') {
        (p, 1024)
    } else if let Some(p) = s.strip_suffix('b') {
        (p, 1)
    } else {
        (s.as_str(), 1)
    };
    let n = num_str.trim().parse::<u64>().ok()?;
    Some(n.saturating_mul(mult))
}

/// `(effective_t_us, reply_t_us, value)` for dynamic `CONFIG SET` transitions.
/// `reply_t_us` anchors the change to the boot incarnation that actually acknowledged it,
/// even if `AtomFired` was logged while a previous incarnation was crashing or rebooting.
type DynamicConfigChanges = (Vec<(u64, u64, String)>, Vec<(u64, u64, bool)>, u64);

pub(super) fn collect_dynamic_config_changes(
    run: &LoadedRun,
    node_id: &str,
) -> DynamicConfigChanges {
    let mut fsync_changes: Vec<(u64, u64, String)> = Vec::new();
    let mut aof_changes: Vec<(u64, u64, bool)> = Vec::new();
    let mut max_mem: u64 = 0;

    for op in &run.client_ops {
        if op.target_node != node_id || op.outcome != ClientOutcome::Ok {
            continue;
        }
        if !op.cmd.as_bytes().eq_ignore_ascii_case(b"CONFIG") {
            continue;
        }
        if op.args.len() < 3
            || !op.args[0]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("SET"))
        {
            continue;
        }
        let reply_t = op.complete_us.unwrap_or(op.invoke_us);
        let pairs = &op.args[1..];
        let mut i = 0;
        while i + 1 < pairs.len() {
            if let (Some(k), Some(v)) = (pairs[i].as_str(), pairs[i + 1].as_str()) {
                if k.eq_ignore_ascii_case("appendfsync") {
                    let mode = v.trim().to_ascii_lowercase();
                    let eff_t = if mode == "always" {
                        reply_t
                    } else {
                        op.invoke_us
                    };
                    fsync_changes.push((eff_t, reply_t, mode));
                } else if k.eq_ignore_ascii_case("appendonly") {
                    let on = matches!(v.trim().to_ascii_lowercase().as_str(), "yes" | "1" | "true");
                    let eff_t = if on { reply_t } else { op.invoke_us };
                    aof_changes.push((eff_t, reply_t, on));
                } else if k.eq_ignore_ascii_case("maxmemory") {
                    if let Some(b) = parse_valkey_memory_bytes(v) {
                        max_mem = max_mem.max(b);
                    }
                }
            }
            i += 2;
        }
    }

    // Also inspect director_trace ValkeyAdmin actions targeting `node_id`.
    // Respect `is_undo` (selecting `quiesce_undo` vs `pipeline`) and require `ok=true`
    // from `AdminReply` so failed commands are ignored and undo restores the prior setting.
    let atom_by_id: BTreeMap<u32, &FaultAction> = run
        .schedule
        .atoms
        .iter()
        .map(|a| (a.id, &a.action))
        .collect();
    let mut fired_t_by_atom: BTreeMap<u32, u64> = BTreeMap::new();
    let mut ended_t_by_atom: BTreeMap<u32, u64> = BTreeMap::new();
    let mut quiesce_start_t: Option<u64> = None;
    let mut seen_admin_reply: BTreeSet<u32> = BTreeSet::new();
    for ev in &run.director_trace {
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

    let apply_admin_pipeline = |cmds: &[Vec<String>],
                                start_t: u64,
                                reply_t: u64,
                                fsync_changes: &mut Vec<(u64, u64, String)>,
                                aof_changes: &mut Vec<(u64, u64, bool)>,
                                max_mem: &mut u64| {
        for cmd in cmds {
            if cmd.len() >= 4
                && cmd[0].eq_ignore_ascii_case("CONFIG")
                && cmd[1].eq_ignore_ascii_case("SET")
            {
                let mut i = 2;
                while i + 1 < cmd.len() {
                    if cmd[i].eq_ignore_ascii_case("appendfsync") {
                        let mode = cmd[i + 1].trim().to_ascii_lowercase();
                        // Weaker durability (`everysec`/`no`) takes effect conservatively at send
                        // time; stronger durability (`always`) takes effect conservatively at reply
                        // receipt time once Valkey has acknowledged the change.
                        let eff_t = if mode == "always" { reply_t } else { start_t };
                        fsync_changes.push((eff_t, reply_t, mode));
                    } else if cmd[i].eq_ignore_ascii_case("appendonly") {
                        let on = matches!(
                            cmd[i + 1].trim().to_ascii_lowercase().as_str(),
                            "yes" | "1" | "true"
                        );
                        let eff_t = if on { reply_t } else { start_t };
                        aof_changes.push((eff_t, reply_t, on));
                    } else if cmd[i].eq_ignore_ascii_case("maxmemory") {
                        if let Some(b) = parse_valkey_memory_bytes(&cmd[i + 1]) {
                            *max_mem = (*max_mem).max(b);
                        }
                    }
                    i += 2;
                }
            }
        }
    };

    for ev in &run.director_trace {
        if ev.resolved_target.as_deref() != Some(node_id) {
            continue;
        }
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
                if !is_ok {
                    continue;
                }
                let is_undo = detail.contains("is_undo=true");
                if is_undo {
                    if let Some(undo_cmds) = quiesce_undo {
                        // Prefer `AtomEnded` when the undo ran via `undo_after_ms`; fall back to
                        // `QuiesceStart` when the undo ran at quiesce time without `AtomEnded`.
                        let start_t = ended_t_by_atom
                            .get(&atom_id)
                            .copied()
                            .or(quiesce_start_t)
                            .unwrap_or(ev.t_us)
                            .min(ev.t_us);
                        apply_admin_pipeline(
                            undo_cmds,
                            start_t,
                            ev.t_us,
                            &mut fsync_changes,
                            &mut aof_changes,
                            &mut max_mem,
                        );
                    }
                } else {
                    let start_t = fired_t_by_atom
                        .get(&atom_id)
                        .copied()
                        .unwrap_or(ev.t_us)
                        .min(ev.t_us);
                    apply_admin_pipeline(
                        pipeline,
                        start_t,
                        ev.t_us,
                        &mut fsync_changes,
                        &mut aof_changes,
                        &mut max_mem,
                    );
                }
            }
            DirectorEventKind::AtomFired if !seen_admin_reply.contains(&atom_id) => {
                // Synthetic director trace without AdminReply records: only apply weakening
                // transitions conservatively (never assume `always` without confirmation).
                for cmd in pipeline {
                    if cmd.len() >= 4
                        && cmd[0].eq_ignore_ascii_case("CONFIG")
                        && cmd[1].eq_ignore_ascii_case("SET")
                    {
                        let mut i = 2;
                        while i + 1 < cmd.len() {
                            if cmd[i].eq_ignore_ascii_case("appendfsync") {
                                let mode = cmd[i + 1].trim().to_ascii_lowercase();
                                if mode != "always" {
                                    fsync_changes.push((ev.t_us, ev.t_us, mode));
                                }
                            } else if cmd[i].eq_ignore_ascii_case("appendonly") {
                                let on = matches!(
                                    cmd[i + 1].trim().to_ascii_lowercase().as_str(),
                                    "yes" | "1" | "true"
                                );
                                if !on {
                                    aof_changes.push((ev.t_us, ev.t_us, false));
                                }
                            } else if cmd[i].eq_ignore_ascii_case("maxmemory") {
                                if let Some(b) = parse_valkey_memory_bytes(&cmd[i + 1]) {
                                    max_mem = max_mem.max(b);
                                }
                            }
                            i += 2;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fsync_changes.sort_by_key(|(eff_t, reply_t, _)| (*reply_t, *eff_t));
    aof_changes.sort_by_key(|(eff_t, reply_t, _)| (*reply_t, *eff_t));
    (fsync_changes, aof_changes, max_mem)
}

pub(super) fn effective_appendfsync_at(
    initial: &str,
    changes: &[(u64, u64, String)],
    boot_t_us: u64,
    boot_end_t_us: Option<u64>,
    eu_t_us: u64,
) -> String {
    let mut mode = initial;
    for (eff_t, reply_t, val) in changes {
        let in_boot = *reply_t >= boot_t_us && boot_end_t_us.is_none_or(|end_t| *reply_t <= end_t);
        if in_boot && *eff_t <= eu_t_us {
            mode = val.as_str();
        }
    }
    mode.to_owned()
}

pub(super) fn effective_appendonly_at(
    initial: bool,
    changes: &[(u64, u64, bool)],
    boot_t_us: u64,
    boot_end_t_us: Option<u64>,
    eu_t_us: u64,
    has_aof_anchor: bool,
) -> bool {
    let mut on = initial;
    let mut toggled_in_boot = false;
    for (eff_t, reply_t, val) in changes {
        let in_boot = *reply_t >= boot_t_us && boot_end_t_us.is_none_or(|end_t| *reply_t <= end_t);
        if in_boot && *eff_t <= eu_t_us {
            on = *val;
            toggled_in_boot = true;
        }
    }
    // After `CONFIG SET appendonly yes` re-enables AOF, Valkey runs in `AOF_WAIT_REWRITE`
    // (emitting null AOF anchors) until the initial rewrite finishes and enters `AOF_ON`.
    if on && toggled_in_boot && !has_aof_anchor {
        false
    } else {
        on
    }
}

pub(super) struct ParsedNodeTrace {
    pub(super) boots: Vec<RawBoot>,
    pub(super) role_changes: Vec<RoleChangeRecord>,
    pub(super) repl_syncs: Vec<ReplSyncRecord>,
    pub(super) eventloop_states: Vec<EventLoopStateSample>,
}

pub(super) fn parse_node_trace(records: &[NodeTraceRecord], cfg: &NodeConfig) -> ParsedNodeTrace {
    let mut sorted: Vec<&NodeTraceRecord> = records.iter().collect();
    sorted.sort_by_key(|r| (r.boot_id, r.seq));

    let mut by_boot: BTreeMap<u32, Vec<&NodeTraceRecord>> = BTreeMap::new();
    for rec in sorted {
        by_boot.entry(rec.boot_id).or_default().push(rec);
    }

    let mut boots = Vec::new();
    let mut role_changes = Vec::new();
    let mut repl_syncs = Vec::new();
    let mut eventloop_states = Vec::new();

    for (boot_id, recs) in by_boot {
        let mut raw_boot: Option<RawBoot> = None;
        let mut eus: Vec<RawEu> = Vec::new();
        let mut snapshots: Vec<RawLifecycleSnapshot> = Vec::new();
        let mut last_wall_ms: Option<i64> = None;
        let mut cur_role = NodeRole::Primary;

        for rec in &recs {
            match &rec.payload {
                NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
                    mode,
                    run_id,
                    role,
                    aof_state,
                    replid,
                    repl_offset,
                    replid2,
                    second_replid_offset,
                    aof_base_file,
                    aof_incr_files,
                    ..
                }) => {
                    cur_role = *role;
                    raw_boot = Some(RawBoot {
                        boot_id,
                        t_us: rec.t_us,
                        wall_ms: rec.wall_ms,
                        mode: *mode,
                        run_id: run_id.clone(),
                        role: *role,
                        aof_state: *aof_state,
                        replid: replid.clone(),
                        repl_offset: *repl_offset,
                        replid2: replid2.clone(),
                        second_replid_offset: *second_replid_offset,
                        aof_base_file: aof_base_file.clone(),
                        aof_incr_files: aof_incr_files.clone(),
                        eus: Vec::new(),
                        snapshots: Vec::new(),
                    });
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::SnapshotFork {
                    purpose,
                    child_pid,
                    cut_seq,
                    temp_file,
                    final_file: _,
                    ..
                }) => {
                    // Forked BGSAVE / BGREWRITEAOF children always write a fresh temp file and
                    // rename that exact inode to `final_file`. Never add `final_file` (e.g.
                    // `dump.rdb`) as a fallback candidate: if the child fails `open(temp-*)` or
                    // crashes before `rename`, falling back to `final_file` would overwrite the
                    // pre-existing `dump.rdb` inode's `SnapshotOrigin` with this failed fork's
                    // `cut_seq`.
                    let mut cands = Vec::new();
                    if let Some(tf) = temp_file {
                        cands.push(normalize_rel_path(tf));
                    }
                    match purpose {
                        ForkPurpose::Aof => {
                            cands.push(format!("temp-rewriteaof-{child_pid}.aof"));
                            cands.push(format!("temp-rewriteaof-bg-{child_pid}.aof"));
                            cands.push(format!(
                                "{}/temp-rewriteaof-{child_pid}.aof",
                                cfg.aof_dirname
                            ));
                            cands.push(format!(
                                "{}/temp-rewriteaof-bg-{child_pid}.aof",
                                cfg.aof_dirname
                            ));
                        }
                        ForkPurpose::Rdb => {
                            cands.push(format!("temp-{child_pid}.rdb"));
                        }
                        ForkPurpose::Module => {}
                    }
                    if !cands.is_empty() {
                        let prev_ms = last_wall_ms.unwrap_or(rec.wall_ms);
                        snapshots.push(RawLifecycleSnapshot {
                            t_us: rec.t_us,
                            cut_seq: *cut_seq,
                            candidate_paths: cands,
                            before_t_us: false,
                            aof_rewrite_wall_window: (matches!(purpose, ForkPurpose::Aof)
                                && cur_role == NodeRole::Primary)
                                .then_some((prev_ms.min(rec.wall_ms), prev_ms.max(rec.wall_ms))),
                        });
                    }
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::RdbSave {
                    cut_seq,
                    temp_file,
                    filename,
                    ok: true,
                    ..
                }) => {
                    let mut cands = vec![normalize_rel_path(temp_file)];
                    let norm_fn = normalize_rel_path(filename);
                    if !norm_fn.is_empty() {
                        cands.push(norm_fn);
                    }
                    snapshots.push(RawLifecycleSnapshot {
                        t_us: rec.t_us,
                        cut_seq: *cut_seq,
                        candidate_paths: cands,
                        before_t_us: true,
                        aof_rewrite_wall_window: None,
                    });
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::ForklessComplete {
                    target: ForklessTarget::Disk,
                    cut_seq,
                    temp_file,
                    final_file,
                    ok: true,
                    ..
                }) => {
                    let mut cands = Vec::new();
                    if let Some(tf) = temp_file {
                        push_snapshot_path_candidates(&mut cands, tf, &rec.node_id);
                    }
                    if let Some(ff) = final_file {
                        push_snapshot_path_candidates(&mut cands, ff, &rec.node_id);
                    }
                    if !cands.is_empty() {
                        snapshots.push(RawLifecycleSnapshot {
                            t_us: rec.t_us,
                            cut_seq: *cut_seq,
                            candidate_paths: cands,
                            before_t_us: true,
                            aof_rewrite_wall_window: None,
                        });
                    }
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::RoleChange {
                    role,
                    replid,
                    repl_offset,
                    replid2,
                    second_replid_offset,
                    primary_host,
                    primary_port,
                }) => {
                    cur_role = *role;
                    role_changes.push(RoleChangeRecord {
                        boot_id,
                        seq: rec.seq,
                        t_us: rec.t_us,
                        wall_ms: rec.wall_ms,
                        role: *role,
                        replid: replid.clone(),
                        repl_offset: *repl_offset,
                        replid2: replid2.clone(),
                        second_replid_offset: *second_replid_offset,
                        primary_host: primary_host.clone(),
                        primary_port: *primary_port,
                    });
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::ReplSync {
                    primary_replid,
                    primary_initial_offset,
                    full_sync,
                }) => {
                    repl_syncs.push(ReplSyncRecord {
                        boot_id,
                        seq: rec.seq,
                        t_us: rec.t_us,
                        wall_ms: rec.wall_ms,
                        primary_replid: primary_replid.clone(),
                        primary_initial_offset: *primary_initial_offset,
                        full_sync: *full_sync,
                        durable_us: None,
                    });
                }
                NodeTracePayload::Lifecycle(LifecycleEvent::EventLoopState {
                    ae_registered_fds,
                    ae_high_priority_fds,
                    ae_maxfd,
                    ae_poll_wakeups,
                    clients_count,
                    clients_to_close,
                    clients_pending_read,
                    clients_pending_write,
                    blocked_clients,
                    tls_pending_list_len,
                }) => {
                    eventloop_states.push(EventLoopStateSample {
                        boot_id,
                        seq: rec.seq,
                        t_us: rec.t_us,
                        wall_ms: rec.wall_ms,
                        ae_registered_fds: *ae_registered_fds,
                        ae_high_priority_fds: *ae_high_priority_fds,
                        ae_maxfd: *ae_maxfd,
                        ae_poll_wakeups: *ae_poll_wakeups,
                        clients_count: *clients_count,
                        clients_to_close: *clients_to_close,
                        clients_pending_read: *clients_pending_read,
                        clients_pending_write: *clients_pending_write,
                        blocked_clients: *blocked_clients,
                        tls_pending_list_len: *tls_pending_list_len,
                    });
                }
                NodeTracePayload::Lifecycle(_) => {}
                NodeTracePayload::Mutate(m) => {
                    let sub = MutateSubOp {
                        seq: rec.seq,
                        tx_index: m.tx_index,
                        cause: m.cause,
                        db: m.db.max(0) as DbId,
                        argv: m.argv.clone(),
                        aof: m.aof.clone(),
                        repl: m.repl.clone(),
                    };

                    let attach_to_prev = m.tx_index > 0
                        && eus.last().is_some_and(|prev| {
                            prev.records
                                .last()
                                .is_some_and(|last_sub| last_sub.tx_index + 1 == m.tx_index)
                        });

                    if attach_to_prev {
                        let prev = eus.last_mut().expect("checked non-empty");
                        prev.last_seq = rec.seq;
                        if m.cause == MutateCause::Client
                            || (prev.conn_id.is_none() && m.conn_id.is_some())
                        {
                            if m.cause == MutateCause::Client {
                                prev.cause = MutateCause::Client;
                            }
                            if m.conn_id.is_some() {
                                prev.conn_id = m.conn_id.clone();
                            }
                            if m.wire_seq.is_some() {
                                prev.wire_seq = m.wire_seq;
                            }
                        }
                        if m.aof.is_some() {
                            prev.aof = m.aof.clone();
                        }
                        if m.repl.is_some() {
                            prev.repl = m.repl.clone();
                        }
                        prev.records.push(sub);
                    } else {
                        let eu_idx = eus.len();
                        eus.push(RawEu {
                            eu_idx,
                            first_seq: rec.seq,
                            last_seq: rec.seq,
                            t_us: rec.t_us,
                            wall_ms: rec.wall_ms,
                            cause: m.cause,
                            conn_id: m.conn_id.clone(),
                            wire_seq: m.wire_seq,
                            aof: m.aof.clone(),
                            repl: m.repl.clone(),
                            records: vec![sub],
                        });
                    }
                }
            }
            last_wall_ms = Some(rec.wall_ms);
        }

        let mut boot = raw_boot.unwrap_or_else(|| {
            let first = recs[0];
            RawBoot {
                boot_id,
                t_us: first.t_us,
                wall_ms: first.wall_ms,
                mode: BootMode::Empty,
                run_id: String::new(),
                role: NodeRole::Primary,
                aof_state: if cfg.appendonly {
                    TraceAofState::On
                } else {
                    TraceAofState::Off
                },
                replid: String::new(),
                repl_offset: 0,
                replid2: String::new(),
                second_replid_offset: -1,
                aof_base_file: None,
                aof_incr_files: Vec::new(),
                eus: Vec::new(),
                snapshots: Vec::new(),
            }
        });
        boot.eus = eus;
        boot.snapshots = snapshots;
        boots.push(boot);
    }

    ParsedNodeTrace {
        boots,
        role_changes,
        repl_syncs,
        eventloop_states,
    }
}

/// Pushes normalized relative path candidate(s) for a snapshot file reported by Valkey.
/// Since Valkey #5106 (`src/forkless.c`), forkless disk saves resolve `temp_file` and
/// `final_file` against `getcwd()` into absolute paths (`<dir>/temp-forkless-*.rdb`,
/// `<dir>/dump.rdb`). Strip `.../data/<node_id>/` when present so subdirectory saves after
/// `CONFIG SET dir` match their exact `simdisk_history.jsonl` relative path (e.g.
/// `altdir/temp-forkless-*.rdb`) instead of colliding with root-level basenames.
fn push_snapshot_path_candidates(cands: &mut Vec<String>, raw: &str, node_id: &str) {
    let norm = normalize_rel_path(raw);
    if !norm.is_empty() && !cands.iter().any(|c| c == &norm) {
        cands.push(norm.clone());
    }
    if raw.starts_with('/') {
        let marker = format!("data/{node_id}/");
        if let Some(pos) = norm.find(&marker) {
            let rel = &norm[pos + marker.len()..];
            if !rel.is_empty() && !cands.iter().any(|c| c == rel) {
                cands.push(rel.to_owned());
            }
            return;
        }
        let (_, leaf) = split_parent_leaf(&norm);
        if !leaf.is_empty() && !cands.iter().any(|c| c == leaf) {
            cands.push(leaf.to_owned());
        }
    }
}
