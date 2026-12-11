// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Per-node execution timeline construction and crash-safe `durable_us` computation.

use super::disk_replay::{
    is_replica_sync_temp_rdb, normalize_rel_path, resolve_snapshot_origin_inode,
    resolve_staged_inode_at, DiskReplayState, SimDiskCheckpoint,
};
use super::snapshot_reconstruct::{
    collect_boot_pre_write_internal_deletes, purge_rdb_load_expired,
    reconstruct_checkpoint_snapshot,
};
use super::trace_parse::{effective_appendfsync_at, effective_appendonly_at};
use super::{
    BootRecord, DurableSnapshot, EventLoopStateSample, ExecutionUnit, NodeConfig, NodeTimeline,
    PersistenceIssue, RawBoot, ReplSyncRecord, RoleChangeRecord, SnapshotOrigin,
};
use crate::kv_model::{
    apply_propagated_argv, parse_copy_dst, parse_move_dst, CustomCommandModel, DbId,
    ExecutionUnitId, KvState,
};
use crate::loader::LoadedRun;
use dst_schema::{BootMode, NodeRole, SimDiskOp};
use std::collections::{BTreeMap, BTreeSet};

#[allow(clippy::too_many_arguments)]
pub(super) fn build_node_timeline(
    run: &LoadedRun,
    node_id: &str,
    cfg: &NodeConfig,
    fsync_changes: &[(u64, u64, String)],
    aof_changes: &[(u64, u64, bool)],
    raw_boots: &[RawBoot],
    role_changes: &[RoleChangeRecord],
    repl_syncs: &[ReplSyncRecord],
    eventloop_states: &[EventLoopStateSample],
    full_sync_states: &BTreeMap<(u32, u64), KvState>,
    crashed_full_sync_rdb_states: &BTreeMap<(u32, u64), KvState>,
    disk: &DiskReplayState,
    custom_models: &[&dyn CustomCommandModel],
    issues: &mut Vec<PersistenceIssue>,
) -> NodeTimeline {
    // Partition checkpoints into ordered crashes and optional final snapshot.
    let mut crash_checkpoints: Vec<&SimDiskCheckpoint> = disk
        .checkpoints
        .iter()
        .filter(|cp| cp.crash_id.is_some())
        .collect();
    crash_checkpoints.sort_by_key(|cp| (cp.t_us, cp.crash_id.unwrap_or(0)));
    let final_checkpoint: Option<&SimDiskCheckpoint> =
        disk.checkpoints.iter().find(|cp| cp.crash_id.is_none());

    // Map each boot to its crash_epoch, crash_before, and end_t_us.
    let mut boot_crash_epoch: BTreeMap<u32, u32> = BTreeMap::new();
    let mut boot_crash_before: BTreeMap<u32, Option<u32>> = BTreeMap::new();
    let mut boot_end_t_us: BTreeMap<u32, Option<u64>> = BTreeMap::new();

    for (b_idx, rb) in raw_boots.iter().enumerate() {
        let crashes_before_count = crash_checkpoints
            .iter()
            .filter(|cp| cp.t_us <= rb.t_us)
            .count();
        let epoch = crashes_before_count as u32;
        let crash_before = if b_idx == 0 || crashes_before_count == 0 {
            None
        } else {
            crash_checkpoints
                .get(crashes_before_count - 1)
                .and_then(|cp| cp.crash_id)
        };
        let end_t = crash_checkpoints
            .iter()
            .find(|cp| cp.crash_epoch_before == epoch && cp.t_us >= rb.t_us)
            .map(|cp| cp.t_us);
        boot_crash_epoch.insert(rb.boot_id, epoch);
        boot_crash_before.insert(rb.boot_id, crash_before);
        boot_end_t_us.insert(rb.boot_id, end_t);
    }

    // Assign boot_id to each disk error based on boot time windows.
    let disk_errors: Vec<(u32, u64, SimDiskOp, i32)> = disk
        .raw_errors
        .iter()
        .map(|&(t_us, op, errno)| {
            let mut bid = raw_boots.first().map_or(1, |b| b.boot_id);
            for rb in raw_boots {
                if rb.t_us <= t_us {
                    bid = rb.boot_id;
                }
            }
            (bid, t_us, op, errno)
        })
        .collect();

    let mut boots: Vec<BootRecord> = Vec::new();
    let mut units: Vec<ExecutionUnit> = Vec::new();
    let mut eu_by_id: BTreeMap<ExecutionUnitId, usize> = BTreeMap::new();
    let mut states: Vec<KvState> = Vec::new();
    let mut boot_start_state_idx: BTreeMap<u32, usize> = BTreeMap::new();
    let mut full_sync_state_indices: BTreeMap<(u32, u64), usize> = BTreeMap::new();
    let mut node_repl_syncs: Vec<ReplSyncRecord> = repl_syncs.to_vec();
    let mut snapshots: Vec<DurableSnapshot> = Vec::new();

    // Per-boot surviving EUs / full-syncs loaded at boot start, and per-(boot_id, seq) state index.
    let mut boot_surviving_eus: BTreeMap<u32, BTreeSet<ExecutionUnitId>> = BTreeMap::new();
    let mut boot_covered_full_syncs: BTreeMap<u32, BTreeSet<(u32, u64)>> = BTreeMap::new();
    let mut boot_crash_surviving_eus: BTreeMap<u32, BTreeSet<ExecutionUnitId>> = BTreeMap::new();
    let mut boot_eu_ranges: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
    let mut snapshot_origins: BTreeMap<u64, SnapshotOrigin> = BTreeMap::new();
    let mut processed_crashes: BTreeSet<u32> = BTreeSet::new();
    let mut allowed_torn_files: BTreeSet<(u64, u64, String)> = BTreeSet::new();
    let mut last_crash_snapshot: Option<DurableSnapshot> = None;

    if raw_boots.is_empty() {
        states.push(KvState::new(cfg.dbnum));
        boot_start_state_idx.insert(1, 0);
    }

    for (b_idx, rb) in raw_boots.iter().enumerate() {
        let epoch = boot_crash_epoch[&rb.boot_id];
        let crash_before = boot_crash_before[&rb.boot_id];
        let end_t_us = boot_end_t_us[&rb.boot_id];

        // Determine boot starting state and surviving EUs / full-syncs from prior crash (or empty).
        let (mut start_state, start_eus, start_full_syncs) = if b_idx == 0 {
            (KvState::new(cfg.dbnum), BTreeSet::new(), BTreeSet::new())
        } else if let Some(cid) = crash_before {
            if let Some(snap) = snapshots.iter().find(|s| s.crash_id == Some(cid)) {
                (
                    snap.predicted_state.clone(),
                    snap.surviving_eus.clone(),
                    snap.covered_full_syncs.clone(),
                )
            } else if let Some(snap) = &last_crash_snapshot {
                (
                    snap.predicted_state.clone(),
                    snap.surviving_eus.clone(),
                    snap.covered_full_syncs.clone(),
                )
            } else {
                (KvState::new(cfg.dbnum), BTreeSet::new(), BTreeSet::new())
            }
        } else if !disk.has_events {
            // Pure synthetic multi-boot test without simdisk events.
            if rb.mode == BootMode::Empty {
                (KvState::new(cfg.dbnum), BTreeSet::new(), BTreeSet::new())
            } else {
                let carried = states
                    .last()
                    .cloned()
                    .unwrap_or_else(|| KvState::new(cfg.dbnum));
                let carried_eus: BTreeSet<ExecutionUnitId> =
                    units.iter().map(|u| u.id.clone()).collect();
                let carried_fs: BTreeSet<(u32, u64)> =
                    full_sync_state_indices.keys().copied().collect();
                (carried, carried_eus, carried_fs)
            }
        } else {
            (KvState::new(cfg.dbnum), BTreeSet::new(), BTreeSet::new())
        };

        // Finding #1: Valkey never purges expired keys during `BootMode::Aof` load
        // (`src/rdb.c:4154` guards skipping with `!(rdbflags & RDBFLAGS_AOF_PREAMBLE)` and
        // `src/expire.c:668-675` skips deletion while `server.loading`).
        // On `BootMode::Rdb` primary startup (`src/rdb.c:4152`), `rdbLoadRio` checks expiry
        // against load-start wall time (~`boot_spawn`), slightly earlier than `DST_TRACE_BOOT`
        // (`rb.wall_ms`). Keep any key that survived `rdbLoadRio` and is subsequently removed by
        // an internal expiry deletion in this boot before being recreated.
        if b_idx > 0 && rb.role == NodeRole::Primary && rb.mode == BootMode::Rdb {
            let keep_internal_deleted = collect_boot_pre_write_internal_deletes(&rb.eus);
            purge_rdb_load_expired(&mut start_state, rb.wall_ms, &keep_internal_deleted);
        }

        let start_idx = states.len();
        states.push(start_state.clone());
        boot_start_state_idx.insert(rb.boot_id, start_idx);
        boot_surviving_eus.insert(rb.boot_id, start_eus);
        boot_covered_full_syncs.insert(rb.boot_id, start_full_syncs);

        // Finding #5: register SnapshotOrigin for boot-created base AOF/RDB file if unseen.
        if disk.has_events {
            if let Some(base_path) = &rb.aof_base_file {
                if let Some(ino_b) =
                    resolve_staged_inode_at(disk, base_path, &cfg.aof_dirname, rb.t_us, epoch)
                {
                    snapshot_origins.entry(ino_b).or_insert_with(|| {
                        let sz = disk.inodes.get(&ino_b).and_then(|n| {
                            n.last_fsynced_size.or(if n.durable_size > 0 {
                                Some(n.durable_size)
                            } else {
                                None
                            })
                        });
                        SnapshotOrigin {
                            boot_id: rb.boot_id,
                            cut_seq: 0,
                            size_at_close: sz,
                            override_state: None,
                            aof_rewrite_wall_window: None,
                        }
                    });
                }
            }
        }

        boots.push(BootRecord {
            boot_id: rb.boot_id,
            t_us: rb.t_us,
            wall_ms: rb.wall_ms,
            mode: rb.mode,
            run_id: rb.run_id.clone(),
            role: rb.role,
            aof_state: rb.aof_state,
            replid: rb.replid.clone(),
            repl_offset: rb.repl_offset,
            replid2: rb.replid2.clone(),
            second_replid_offset: rb.second_replid_offset,
            aof_base_file: rb.aof_base_file.clone(),
            aof_incr_files: rb.aof_incr_files.clone(),
            crash_before,
            end_t_us,
            start_state: start_state.clone(),
        });

        // Replay this boot's ExecutionUnits sequentially onto `cur_state`, interleaving any
        // `ReplSync { full_sync: true }` full-state resets in `seq` order.
        let mut cur_state = start_state;
        let eu_start = units.len();

        let mut boot_full_syncs: Vec<&ReplSyncRecord> = repl_syncs
            .iter()
            .filter(|rs| rs.boot_id == rb.boot_id && rs.full_sync)
            .collect();
        boot_full_syncs.sort_by_key(|rs| rs.seq);
        let mut fs_cursor = 0usize;

        for raw_eu in &rb.eus {
            while fs_cursor < boot_full_syncs.len()
                && boot_full_syncs[fs_cursor].seq < raw_eu.first_seq
            {
                let rs = boot_full_syncs[fs_cursor];
                fs_cursor += 1;
                if let Some(primary_st) = full_sync_states.get(&(rb.boot_id, rs.seq)) {
                    cur_state = primary_st.clone();
                    let rs_idx = states.len();
                    states.push(cur_state.clone());
                    full_sync_state_indices.insert((rb.boot_id, rs.seq), rs_idx);
                }
            }

            let mut touched_set: BTreeSet<(DbId, Vec<u8>)> = BTreeSet::new();
            let mut touched_all_db_set: BTreeSet<DbId> = BTreeSet::new();
            let mut touched_all_dbs = false;

            for sub in &raw_eu.records {
                if let Some(cmd_raw) = sub.argv.first() {
                    if let Some(cmd_str) = cmd_raw.as_str() {
                        if cmd_str.eq_ignore_ascii_case("FLUSHDB") {
                            touched_all_db_set.insert(sub.db);
                        } else if cmd_str.eq_ignore_ascii_case("FLUSHALL")
                            || cmd_str.eq_ignore_ascii_case("SWAPDB")
                        {
                            touched_all_dbs = true;
                        } else if cmd_str.eq_ignore_ascii_case("COPY") {
                            if let Some((dst_db, dst_key)) = parse_copy_dst(sub.db, &sub.argv[1..])
                            {
                                touched_set.insert((dst_db, dst_key));
                            }
                        } else if cmd_str.eq_ignore_ascii_case("MOVE") {
                            if let Some((dst_db, key)) = parse_move_dst(&sub.argv[1..]) {
                                touched_set.insert((dst_db, key));
                            }
                        }
                    }
                }
                match apply_propagated_argv(
                    &mut cur_state,
                    sub.db,
                    &sub.argv,
                    raw_eu.wall_ms,
                    custom_models,
                ) {
                    Ok(keys) => {
                        for k in keys {
                            touched_set.insert((sub.db, k));
                        }
                    }
                    Err(err) => {
                        issues.push(PersistenceIssue {
                            node_id: node_id.to_owned(),
                            snap_id: None,
                            code: "kv_model_replay_error",
                            message: format!(
                                "failed to replay propagated argv at boot_id={} seq={}: {err}",
                                rb.boot_id, sub.seq
                            ),
                            evidence: serde_json::json!({
                                "boot_id": rb.boot_id,
                                "seq": sub.seq,
                                "db": sub.db,
                                "argv": sub.argv,
                            }),
                        });
                    }
                }
            }

            let timeline_idx = states.len();
            states.push(cur_state.clone());

            let aof_inode = if disk.has_events {
                raw_eu.aof.as_ref().and_then(|a| {
                    resolve_staged_inode_at(disk, &a.file, &cfg.aof_dirname, raw_eu.t_us, epoch)
                })
            } else {
                None
            };

            let boot_end = boot_end_t_us.get(&rb.boot_id).copied().flatten();
            let appendfsync_mode = effective_appendfsync_at(
                &cfg.initial_appendfsync,
                fsync_changes,
                rb.t_us,
                boot_end,
                raw_eu.t_us,
            );
            let appendonly_on = effective_appendonly_at(
                cfg.appendonly,
                aof_changes,
                rb.t_us,
                boot_end,
                raw_eu.t_us,
                raw_eu.aof.is_some(),
            );

            let id = ExecutionUnitId {
                node_id: node_id.to_owned(),
                boot_id: rb.boot_id,
                eu_idx: raw_eu.eu_idx,
            };
            let u_idx = units.len();
            eu_by_id.insert(id.clone(), u_idx);
            units.push(ExecutionUnit {
                id,
                timeline_idx,
                first_seq: raw_eu.first_seq,
                last_seq: raw_eu.last_seq,
                t_us: raw_eu.t_us,
                wall_ms: raw_eu.wall_ms,
                cause: raw_eu.cause,
                conn_id: raw_eu.conn_id.clone(),
                wire_seq: raw_eu.wire_seq,
                aof: raw_eu.aof.clone(),
                repl: raw_eu.repl.clone(),
                aof_inode,
                records: raw_eu.records.clone(),
                touched_keys: touched_set.into_iter().collect(),
                touched_all_in_db: touched_all_db_set.into_iter().collect(),
                touched_all_dbs,
                durable_us: None,
                appendonly_on,
                appendfsync_mode,
            });
        }

        while fs_cursor < boot_full_syncs.len() {
            let rs = boot_full_syncs[fs_cursor];
            fs_cursor += 1;
            if let Some(primary_st) = full_sync_states.get(&(rb.boot_id, rs.seq)) {
                cur_state = primary_st.clone();
                let rs_idx = states.len();
                states.push(cur_state.clone());
                full_sync_state_indices.insert((rb.boot_id, rs.seq), rs_idx);
            }
        }

        let eu_end = units.len();
        boot_eu_ranges.insert(rb.boot_id, (eu_start, eu_end));

        // Register all SnapshotFork / RdbSave / ForklessComplete / ReplSync(full_sync) origins.
        if disk.has_events {
            // Register disk-backed FULLRESYNC RDB inodes (including `dump.rdb` later renamed
            // into `appendonlydir/appendonly.aof.<N>.base.rdb` by `restartAOFWithSyncRdb`) BEFORE
            // the synchronous-SAVE fallback scan below.
            let norm_rdb_fs = normalize_rel_path(&cfg.rdb_filename);
            let boot_end_fs = boot_end_t_us.get(&rb.boot_id).copied().flatten();
            let mut prev_rs_t = rb.t_us;
            for rs in &boot_full_syncs {
                let mut best_ino: Option<(u64, u64)> = None;
                for (&ino, paths) in &disk.inode_paths {
                    if disk.inodes.get(&ino).is_some_and(|n| n.is_dir) {
                        continue;
                    }
                    let mut saw_temp = false;
                    let mut rdb_rename_t: Option<u64> = None;
                    for (ev_t, ev_ep, p) in paths {
                        if *ev_ep != epoch {
                            continue;
                        }
                        if *ev_t < prev_rs_t || boot_end_fs.is_some_and(|e| *ev_t > e) {
                            continue;
                        }
                        if is_replica_sync_temp_rdb(p) && *ev_t <= rs.t_us {
                            saw_temp = true;
                        }
                        if saw_temp && *p == norm_rdb_fs && *ev_t <= rs.t_us {
                            rdb_rename_t = Some(*ev_t);
                        }
                    }
                    if let Some(ren_t) = rdb_rename_t {
                        if best_ino.is_none_or(|(best_t, _)| ren_t >= best_t) {
                            best_ino = Some((ren_t, ino));
                        }
                    }
                }
                if let Some((_, ino)) = best_ino {
                    let sz = disk.inodes.get(&ino).and_then(|n| {
                        n.fsync_milestones
                            .iter()
                            .filter(|&&(_, _, ep)| ep == epoch)
                            .map(|&(sz, _, _)| sz)
                            .next_back()
                            .or(n.last_fsynced_size)
                    });
                    snapshot_origins.insert(
                        ino,
                        SnapshotOrigin {
                            boot_id: rb.boot_id,
                            cut_seq: rs.seq,
                            size_at_close: sz,
                            override_state: None,
                            aof_rewrite_wall_window: None,
                        },
                    );
                }
                prev_rs_t = rs.t_us;
            }

            for snap in &rb.snapshots {
                if let Some(ino) =
                    resolve_snapshot_origin_inode(disk, snap, epoch, &snapshot_origins)
                {
                    let sz = disk.inodes.get(&ino).and_then(|n| {
                        n.fsync_milestones
                            .iter()
                            .filter(|&&(_, _, ep)| ep == epoch)
                            .map(|&(sz, _, _)| sz)
                            .next_back()
                            .or(n.last_fsynced_size)
                    });
                    snapshot_origins.insert(
                        ino,
                        SnapshotOrigin {
                            boot_id: rb.boot_id,
                            cut_seq: snap.cut_seq,
                            size_at_close: sz,
                            override_state: None,
                            aof_rewrite_wall_window: snap.aof_rewrite_wall_window,
                        },
                    );
                }
            }

            // Register disk-backed replica FULLRESYNC RDBs (`temp-<ts>.<pid>.rdb -> dump.rdb`)
            // that became durable before a mid-`rdbLoad` SIGKILL preempted `DST_TRACE_REPL_SYNC`.
            for (&(c_boot_id, ino), st) in crashed_full_sync_rdb_states {
                if c_boot_id != rb.boot_id || snapshot_origins.contains_key(&ino) {
                    continue;
                }
                let sz = disk.inodes.get(&ino).and_then(|n| {
                    n.fsync_milestones
                        .iter()
                        .filter(|&&(_, _, ep)| ep == epoch)
                        .map(|&(sz, _, _)| sz)
                        .next_back()
                        .or(n.last_fsynced_size)
                });
                snapshot_origins.insert(
                    ino,
                    SnapshotOrigin {
                        boot_id: rb.boot_id,
                        cut_seq: 0,
                        size_at_close: sz,
                        override_state: Some(st.clone()),
                        aof_rewrite_wall_window: None,
                    },
                );
            }

            // Recover synchronous `SAVE` RDB origins when SIGKILL arrives after `simdisk`
            // completes `rename(temp-<pid>.rdb, dump.rdb)` / `fsync_dir` but before `valkey-server`
            // receives the RPC reply and logs `DST_TRACE_RDB_SAVE`. Because synchronous `SAVE`
            // blocks the main thread from `open(temp-*.rdb)` through `rename`, no mutations execute
            // after `open_t_us`, so `cut_seq` is the highest trace `seq` emitted at `<= open_t_us`.
            // Exclude replica sync temp files (`temp-<unixtime>.<pid>.rdb`) which contain a
            // primary's FULLRESYNC snapshot rather than this node's pre-sync local state.
            let norm_rdb = normalize_rel_path(&cfg.rdb_filename);
            let boot_end = boot_end_t_us.get(&rb.boot_id).copied().flatten();
            for (&ino, paths) in &disk.inode_paths {
                if snapshot_origins.contains_key(&ino)
                    || disk.inodes.get(&ino).is_some_and(|n| n.is_dir)
                {
                    continue;
                }
                let mut open_temp_t: Option<u64> = None;
                let mut renamed_to_rdb = false;
                for (ev_t, ev_ep, p) in paths {
                    if *ev_ep != epoch {
                        continue;
                    }
                    if *ev_t < rb.t_us || boot_end.is_some_and(|e| *ev_t > e) {
                        continue;
                    }
                    if open_temp_t.is_none()
                        && p.starts_with("temp-")
                        && p.ends_with(".rdb")
                        && !is_replica_sync_temp_rdb(p)
                    {
                        open_temp_t = Some(*ev_t);
                    }
                    if open_temp_t.is_some() && *p == norm_rdb {
                        renamed_to_rdb = true;
                    }
                }
                if let (Some(open_t), true) = (open_temp_t, renamed_to_rdb) {
                    let cut_seq = units[eu_start..eu_end]
                        .iter()
                        .filter(|eu| eu.t_us <= open_t)
                        .map(|eu| eu.last_seq)
                        .max()
                        .unwrap_or(1);
                    let sz = disk.inodes.get(&ino).and_then(|n| {
                        n.fsync_milestones
                            .iter()
                            .filter(|&&(_, _, ep)| ep == epoch)
                            .map(|&(sz, _, _)| sz)
                            .next_back()
                            .or(n.last_fsynced_size)
                    });
                    snapshot_origins.insert(
                        ino,
                        SnapshotOrigin {
                            boot_id: rb.boot_id,
                            cut_seq,
                            size_at_close: sz,
                            override_state: None,
                            aof_rewrite_wall_window: None,
                        },
                    );
                }
            }

            // Compute exact per-EU `durable_us` for this boot's EUs within `epoch`.
            for eu in &mut units[eu_start..eu_end] {
                eu.durable_us = compute_eu_durable_us(eu, epoch, cfg, disk, &snapshot_origins);
            }

            // Compute exact `durable_us` for `ReplSync { full_sync: true }` cuts within `epoch`.
            for rs in &mut node_repl_syncs {
                if rs.boot_id == rb.boot_id && rs.full_sync {
                    rs.durable_us = compute_seq_snap_durable_us(
                        rb.boot_id,
                        rs.seq,
                        epoch,
                        cfg,
                        disk,
                        &snapshot_origins,
                    );
                }
            }
        } else {
            for rs in &mut node_repl_syncs {
                if rs.boot_id == rb.boot_id && rs.full_sync {
                    rs.durable_us = Some(rs.t_us);
                }
            }
        }

        // Reconstruct any Crash checkpoints that occurred at the end of this boot.
        let next_boot_t = raw_boots.get(b_idx + 1).map(|nb| nb.t_us);
        for cp in &crash_checkpoints {
            let cid = cp.crash_id.unwrap_or(0);
            if processed_crashes.contains(&cid) {
                continue;
            }
            let belongs_here = cp.crash_epoch_before == epoch
                || next_boot_t.is_some_and(|nt| cp.t_us <= nt)
                || next_boot_t.is_none();
            if belongs_here {
                processed_crashes.insert(cid);
                let dur_snap = reconstruct_checkpoint_snapshot(
                    run,
                    node_id,
                    cfg,
                    cp,
                    rb.boot_id,
                    &units,
                    &states,
                    &boot_start_state_idx,
                    &full_sync_state_indices,
                    &boot_surviving_eus,
                    &boot_covered_full_syncs,
                    &boot_crash_surviving_eus,
                    &boot_eu_ranges,
                    &snapshot_origins,
                    &mut allowed_torn_files,
                    custom_models,
                    issues,
                );
                boot_crash_surviving_eus.insert(rb.boot_id, dur_snap.surviving_eus.clone());
                last_crash_snapshot = Some(dur_snap.clone());
                snapshots.push(dur_snap);
            }
        }
    }

    let last_boot_id = raw_boots.last().map_or(1, |b| b.boot_id);

    // Reconstruct any remaining Crash checkpoints (e.g. if no Boot records existed).
    for cp in &crash_checkpoints {
        let cid = cp.crash_id.unwrap_or(0);
        if processed_crashes.insert(cid) {
            let dur_snap = reconstruct_checkpoint_snapshot(
                run,
                node_id,
                cfg,
                cp,
                last_boot_id,
                &units,
                &states,
                &boot_start_state_idx,
                &full_sync_state_indices,
                &boot_surviving_eus,
                &boot_covered_full_syncs,
                &boot_crash_surviving_eus,
                &boot_eu_ranges,
                &snapshot_origins,
                &mut allowed_torn_files,
                custom_models,
                issues,
            );
            snapshots.push(dur_snap);
        }
    }

    // Reconstruct final snapshot if present.
    if let Some(cp) = final_checkpoint {
        let dur_snap = reconstruct_checkpoint_snapshot(
            run,
            node_id,
            cfg,
            cp,
            last_boot_id,
            &units,
            &states,
            &boot_start_state_idx,
            &full_sync_state_indices,
            &boot_surviving_eus,
            &boot_covered_full_syncs,
            &boot_crash_surviving_eus,
            &boot_eu_ranges,
            &snapshot_origins,
            &mut allowed_torn_files,
            custom_models,
            issues,
        );
        snapshots.push(dur_snap);
    }

    NodeTimeline {
        node_id: node_id.to_owned(),
        dbnum: cfg.dbnum,
        appendonly: cfg.appendonly,
        aof_dirname: cfg.aof_dirname.clone(),
        rdb_filename: cfg.rdb_filename.clone(),
        maxmemory: cfg.maxmemory,
        boots,
        role_changes: role_changes.to_vec(),
        repl_syncs: node_repl_syncs,
        eventloop_states: eventloop_states.to_vec(),
        units,
        eu_by_id,
        states,
        boot_start_state_idx,
        full_sync_state_indices,
        snapshots,
        disk_errors,
    }
}

fn compute_eu_durable_us(
    eu: &ExecutionUnit,
    boot_epoch: u32,
    cfg: &NodeConfig,
    disk: &DiskReplayState,
    snapshot_origins: &BTreeMap<u64, SnapshotOrigin>,
) -> Option<u64> {
    let t_incr = compute_t_incr_us(eu, boot_epoch, cfg, disk);
    let t_snap = compute_seq_snap_durable_us(
        eu.id.boot_id,
        eu.last_seq,
        boot_epoch,
        cfg,
        disk,
        snapshot_origins,
    );
    match (t_incr, t_snap) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn compute_t_incr_us(
    eu: &ExecutionUnit,
    boot_epoch: u32,
    cfg: &NodeConfig,
    disk: &DiskReplayState,
) -> Option<u64> {
    let aof = eu.aof.as_ref()?;
    let inode_i = eu.aof_inode?;
    let node = disk.inodes.get(&inode_i)?;

    // 1. Earliest genuine fsync/fdatasync milestone covering `aof.end_off` within `boot_epoch`.
    let t_data = node
        .fsync_milestones
        .iter()
        .filter(|&&(_, _, ep)| ep == boot_epoch)
        .find(|&&(sz, _, _)| sz >= aof.end_off)
        .map(|&(_, t, _)| t)?;

    // 2. Earliest continuous durable directory + manifest publication time <= end of `boot_epoch`
    //    (requiring the manifest to have been fsynced at/after `node.first_seen_t_us` so stale
    //    pre-existing manifests cannot prematurely bless a newer incr file).
    let mut t_manifest: Option<u64> = None;
    for pub_snap in &disk.pub_snapshots {
        if pub_snap.crash_epoch > boot_epoch {
            break;
        }
        let aof_dir_published = pub_snap.aof_dir_inode.is_some()
            && pub_snap
                .manifest_fsync_t
                .is_some_and(|mf| mf >= node.first_seen_t_us)
            && pub_snap
                .aof_dir_durable_entries
                .iter()
                .any(|(name, &child_ino)| {
                    child_ino == inode_i
                        && !name.starts_with("temp-")
                        && (name.ends_with(".incr.aof") || name == &cfg.aof_filename)
                });
        let legacy_published =
            pub_snap.root_durable_entries.get(&cfg.aof_filename) == Some(&inode_i);
        if aof_dir_published {
            let tm = pub_snap.t_us.max(pub_snap.manifest_fsync_t.unwrap_or(0));
            t_manifest = t_manifest.or(Some(tm));
            if pub_snap.crash_epoch == boot_epoch && pub_snap.t_us >= t_data {
                break;
            }
        } else if legacy_published {
            t_manifest = t_manifest.or(Some(pub_snap.t_us));
            if pub_snap.crash_epoch == boot_epoch && pub_snap.t_us >= t_data {
                break;
            }
        } else if pub_snap.t_us < eu.t_us {
            // File was unlinked before this EU executed; reset continuous publication tracker.
            t_manifest = None;
        }
    }

    let tm = t_manifest?;
    Some(t_data.max(tm))
}

pub(super) fn compute_seq_snap_durable_us(
    boot_id: u32,
    min_seq: u64,
    boot_epoch: u32,
    cfg: &NodeConfig,
    disk: &DiskReplayState,
    snapshot_origins: &BTreeMap<u64, SnapshotOrigin>,
) -> Option<u64> {
    let mut best: Option<u64> = None;

    for (&inode_s, orig) in snapshot_origins {
        if orig.boot_id != boot_id || orig.cut_seq < min_seq {
            continue;
        }
        let Some(node) = disk.inodes.get(&inode_s) else {
            continue;
        };

        let mut t_pub: Option<(u64, bool)> = None;
        for pub_snap in &disk.pub_snapshots {
            if pub_snap.crash_epoch != boot_epoch {
                continue;
            }
            if !cfg.appendonly {
                if pub_snap.root_durable_entries.get(&cfg.rdb_filename) == Some(&inode_s) {
                    t_pub = Some((pub_snap.t_us, false));
                    break;
                }
            } else if pub_snap.aof_dir_inode.is_some()
                && pub_snap
                    .manifest_fsync_t
                    .is_some_and(|mf| mf >= node.first_seen_t_us)
            {
                if let Some((name, _)) =
                    pub_snap
                        .aof_dir_durable_entries
                        .iter()
                        .find(|(name, &child_ino)| {
                            child_ino == inode_s
                                && !name.starts_with("temp-")
                                && name.contains(".base.")
                        })
                {
                    let is_resp_base_aof = name.ends_with(".base.aof");
                    t_pub = Some((
                        pub_snap.t_us.max(pub_snap.manifest_fsync_t.unwrap_or(0)),
                        is_resp_base_aof,
                    ));
                    break;
                }
            }
        }

        let Some((tp, is_resp_base_aof)) = t_pub else {
            continue;
        };
        // A RESP-only AOF rewrite (`aof-use-rdb-preamble no`) of an empty DB legitimately writes
        // and fsyncs a 0-byte `.base.aof` file; RDB files (`.rdb` / `.base.rdb`) always carry a
        // non-empty header, so require `sz >= 1` for everything except an unwritten 0-byte `.base.aof`.
        let empty_resp_base_ok = is_resp_base_aof
            && orig.size_at_close == Some(0)
            && node.write_ranges.is_empty()
            && node.staged_size == 0
            && !node.had_write_error;
        let min_sz = if empty_resp_base_ok {
            0
        } else {
            orig.size_at_close.unwrap_or(1).max(1)
        };
        let Some(t_data) = node
            .fsync_milestones
            .iter()
            .filter(|&&(_, _, ep)| ep == boot_epoch)
            .find(|&&(sz, _, _)| sz >= min_sz)
            .map(|&(_, t, _)| t)
        else {
            continue;
        };

        let t_total = t_data.max(tp);
        best = Some(best.map_or(t_total, |prev| prev.min(t_total)));
    }

    best
}
