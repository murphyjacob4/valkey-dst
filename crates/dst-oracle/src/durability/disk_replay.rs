// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Independent POSIX `simdisk` durability replay engine.
//!
//! Intentionally kept independent from `simdisk/src/model.rs` as a defense-in-depth cross-check
//! of staged vs. crash-durable directory entries, inode sizes, fsync milestones, and crash
//! checkpoints.

use super::{
    CrashedReplicaSyncRdb, NodeConfig, PersistenceIssue, RawBoot, RawLifecycleSnapshot,
    ReplSyncRecord, SnapshotOrigin,
};
use dst_schema::{BootMode, CrashPolicy, SimDiskEventRecord, SimDiskOp, SimDiskPhase};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const ROOT_INODE: u64 = 1;

type PathTimeline = BTreeMap<String, Vec<(u64, u32, Option<u64>)>>;
type InodePathLog = BTreeMap<u64, Vec<(u64, u32, String)>>;

#[derive(Debug, Clone)]
pub(super) struct ReplayInode {
    pub(super) is_dir: bool,
    pub(super) first_seen_t_us: u64,
    pub(super) staged_size: u64,
    pub(super) durable_size: u64,
    /// Genuine (non-synthetic) `(durable_size, t_us, crash_epoch)` fsync/fdatasync milestones.
    pub(super) fsync_milestones: Vec<(u64, u64, u32)>,
    pub(super) write_ranges: Vec<(u64, u64)>,
    pub(super) had_write_error: bool,
    pub(super) last_fsynced_size: Option<u64>,
}

#[derive(Debug, Clone)]
struct ReplayDir {
    staged_entries: BTreeMap<String, u64>,
    durable_entries: BTreeMap<String, u64>,
    entry_durable_since_us: BTreeMap<(String, u64), u64>,
}

#[derive(Debug, Clone)]
pub(super) struct DirPubSnapshot {
    pub(super) t_us: u64,
    pub(super) crash_epoch: u32,
    pub(super) root_durable_entries: BTreeMap<String, u64>,
    pub(super) aof_dir_inode: Option<u64>,
    pub(super) aof_dir_durable_entries: BTreeMap<String, u64>,
    pub(super) manifest_fsync_t: Option<u64>,
}

#[derive(Debug, Clone)]
pub(super) struct SimDiskCheckpoint {
    pub(super) snap_id: String,
    pub(super) crash_id: Option<u32>,
    pub(super) crash_policy: Option<CrashPolicy>,
    pub(super) t_us: u64,
    pub(super) crash_epoch_before: u32,
    pub(super) durable_dirs: BTreeMap<u64, BTreeMap<String, u64>>,
    pub(super) durable_files: BTreeMap<String, (u64, u64)>,
    pub(super) durable_file_sha256: BTreeMap<String, String>,
    pub(super) inode_had_write_error: BTreeMap<u64, bool>,
    pub(super) inode_fsynced_ever: BTreeSet<u64>,
}

#[derive(Debug, Clone)]
pub(super) struct DiskReplayState {
    pub(super) has_events: bool,
    pub(super) inodes: BTreeMap<u64, ReplayInode>,
    /// Canonical relative path -> `[(t_us, crash_epoch, Option<staged_ino>)]`.
    pub(super) path_timeline: PathTimeline,
    /// Every path an inode was created at or renamed to: `[(t_us, crash_epoch, path)]`.
    pub(super) inode_paths: InodePathLog,
    pub(super) pub_snapshots: Vec<DirPubSnapshot>,
    pub(super) checkpoints: Vec<SimDiskCheckpoint>,
    pub(super) raw_errors: Vec<(u64, SimDiskOp, i32)>,
}

pub(super) fn normalize_rel_path(raw: &str) -> String {
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

pub(super) fn split_parent_leaf(norm_path: &str) -> (&str, &str) {
    if norm_path.is_empty() {
        return ("", "");
    }
    match norm_path.rsplit_once('/') {
        Some((parent, leaf)) => (parent, leaf),
        None => ("", norm_path),
    }
}

fn detect_synthetic_unsynced_prefix_events(events: &[&SimDiskEventRecord]) -> Vec<bool> {
    let mut is_syn = vec![false; events.len()];
    for (idx, ev) in events.iter().enumerate() {
        if ev.phase == SimDiskPhase::Crash && ev.crash_policy == Some(CrashPolicy::UnsyncedPrefix) {
            let crash_t = ev.t_us;
            let mut j = idx;
            while j > 0 {
                j -= 1;
                let prev = events[j];
                let is_syn_op = matches!(
                    prev.op,
                    SimDiskOp::Unlink
                        | SimDiskOp::Rmdir
                        | SimDiskOp::Open
                        | SimDiskOp::Mkdir
                        | SimDiskOp::FsyncDir
                        | SimDiskOp::Truncate
                        | SimDiskOp::Fsync
                );
                if prev.phase == SimDiskPhase::Complete
                    && prev.errno == 0
                    && prev.submit_us == crash_t
                    && prev.t_us == crash_t
                    && is_syn_op
                {
                    is_syn[j] = true;
                } else {
                    break;
                }
            }
        }
    }
    is_syn
}

pub(super) fn replay_simdisk_for_node(
    node_id: &str,
    cfg: &NodeConfig,
    events: &[&SimDiskEventRecord],
    issues: &mut Vec<PersistenceIssue>,
) -> DiskReplayState {
    let mut inodes: BTreeMap<u64, ReplayInode> = BTreeMap::new();
    let mut dirs: BTreeMap<u64, ReplayDir> = BTreeMap::new();
    inodes.insert(
        ROOT_INODE,
        ReplayInode {
            is_dir: true,
            first_seen_t_us: 0,
            staged_size: 0,
            durable_size: 0,
            fsync_milestones: Vec::new(),
            write_ranges: Vec::new(),
            had_write_error: false,
            last_fsynced_size: None,
        },
    );
    dirs.insert(
        ROOT_INODE,
        ReplayDir {
            staged_entries: BTreeMap::new(),
            durable_entries: BTreeMap::new(),
            entry_durable_since_us: BTreeMap::new(),
        },
    );

    let mut path_timeline: BTreeMap<String, Vec<(u64, u32, Option<u64>)>> = BTreeMap::new();
    let mut inode_paths: BTreeMap<u64, Vec<(u64, u32, String)>> = BTreeMap::new();
    let mut pub_snapshots: Vec<DirPubSnapshot> = Vec::new();
    let mut checkpoints: Vec<SimDiskCheckpoint> = Vec::new();
    let mut raw_errors: Vec<(u64, SimDiskOp, i32)> = Vec::new();

    if events.is_empty() {
        return DiskReplayState {
            has_events: false,
            inodes,
            path_timeline,
            inode_paths,
            pub_snapshots,
            checkpoints,
            raw_errors,
        };
    }

    let is_synthetic = detect_synthetic_unsynced_prefix_events(events);
    let mut crash_epoch: u32 = 0;

    for (idx, ev) in events.iter().enumerate() {
        match ev.phase {
            SimDiskPhase::Held => {
                // Strictly ignore Held records for state mutations (Finding #3).
                continue;
            }
            SimDiskPhase::Complete => {
                if ev.errno != 0 {
                    raw_errors.push((ev.t_us, ev.op, ev.errno));
                    if let Some(ino) = ev.inode {
                        if let Some(node) = inodes.get_mut(&ino) {
                            if matches!(ev.op, SimDiskOp::Write | SimDiskOp::Pwrite) {
                                node.had_write_error = true;
                            }
                            if matches!(ev.op, SimDiskOp::Fsync | SimDiskOp::Fdatasync) {
                                if let Some(st) = ev.staged_size {
                                    node.staged_size = st;
                                }
                            }
                        }
                        if ev.op == SimDiskOp::FsyncDir {
                            // If DiscardDirtyPages reverted staged_entries, no dir snapshot was
                            // provided; RetainDirty is the default.
                        }
                    }
                    continue;
                }

                let syn = is_synthetic[idx];
                apply_complete_disk_op(
                    ev,
                    syn,
                    crash_epoch,
                    cfg,
                    &mut inodes,
                    &mut dirs,
                    &mut path_timeline,
                    &mut inode_paths,
                    &mut pub_snapshots,
                );
            }
            SimDiskPhase::Crash | SimDiskPhase::FinalSnapshot => {
                let is_crash = ev.phase == SimDiskPhase::Crash;
                let snap_id = if is_crash {
                    format!("crash_{}", ev.crash_id.unwrap_or(crash_epoch + 1))
                } else {
                    "final".to_owned()
                };

                let mut replayed_durable = collect_durable_files(&inodes, &dirs);
                let is_sabotage = is_crash
                    && matches!(
                        ev.crash_policy,
                        Some(CrashPolicy::SabotageDropDurableBytes { .. })
                    );

                let mut durable_file_sha256: BTreeMap<String, String> = BTreeMap::new();
                if let Some(reported) = &ev.durable_files {
                    for f in reported {
                        durable_file_sha256.insert(normalize_rel_path(&f.path), f.sha256.clone());
                    }
                    let reported_map: BTreeMap<String, (u64, u64)> = reported
                        .iter()
                        .map(|f| (normalize_rel_path(&f.path), (f.inode, f.size)))
                        .collect();

                    if is_sabotage {
                        // Adopt sabotaged durable sizes without failing the cross-check so
                        // AckedDurable and Linearizable catch the lost data cleanly.
                        for &(ino, sz) in reported_map.values() {
                            if let Some(node) = inodes.get_mut(&ino) {
                                node.durable_size = sz;
                                node.staged_size = sz;
                            }
                        }
                        replayed_durable = reported_map;
                    } else if replayed_durable != reported_map {
                        issues.push(PersistenceIssue {
                            node_id: node_id.to_owned(),
                            snap_id: Some(snap_id.clone()),
                            code: "simdisk_durable_files_mismatch",
                            message: format!(
                                "replayed simdisk durable files diverged from simdisk_server inventory at {snap_id}"
                            ),
                            evidence: serde_json::json!({
                                "replayed": replayed_durable,
                                "reported": reported_map,
                                "crash_policy": ev.crash_policy,
                                "t_us": ev.t_us,
                            }),
                        });
                        // Keep reported map for downstream state comparison after flagging issue.
                        replayed_durable = reported_map;
                    }
                }

                let durable_dirs: BTreeMap<u64, BTreeMap<String, u64>> = dirs
                    .iter()
                    .map(|(&ino, d)| (ino, d.durable_entries.clone()))
                    .collect();
                let inode_had_write_error: BTreeMap<u64, bool> = inodes
                    .iter()
                    .map(|(&ino, n)| (ino, n.had_write_error))
                    .collect();
                let inode_fsynced_ever: BTreeSet<u64> = inodes
                    .iter()
                    .filter(|(_, n)| !n.fsync_milestones.is_empty())
                    .map(|(&ino, _)| ino)
                    .collect();

                checkpoints.push(SimDiskCheckpoint {
                    snap_id,
                    crash_id: if is_crash { ev.crash_id } else { None },
                    crash_policy: ev.crash_policy,
                    t_us: ev.t_us,
                    crash_epoch_before: crash_epoch,
                    durable_dirs,
                    durable_files: replayed_durable,
                    durable_file_sha256,
                    inode_had_write_error,
                    inode_fsynced_ever,
                });

                if is_crash {
                    crash_epoch += 1;
                    // Overlay reset matching simdisk/src/model.rs:1621-1645.
                    let reachable = durable_reachable_inodes(&dirs);
                    for (&ino, dir) in &mut dirs {
                        if ino == ROOT_INODE || reachable.contains(&ino) {
                            dir.staged_entries = dir.durable_entries.clone();
                        } else {
                            dir.staged_entries.clear();
                            dir.durable_entries.clear();
                        }
                    }
                    for (&ino, node) in &mut inodes {
                        if ino == ROOT_INODE || reachable.contains(&ino) {
                            node.staged_size = node.durable_size;
                        } else {
                            node.staged_size = 0;
                            node.durable_size = 0;
                        }
                    }
                    // Refresh path_timeline at crash boundary for every surviving durable path.
                    record_crash_path_resets(
                        ev.t_us,
                        crash_epoch,
                        &inodes,
                        &dirs,
                        &mut path_timeline,
                    );
                }
            }
        }
    }

    DiskReplayState {
        has_events: true,
        inodes,
        path_timeline,
        inode_paths,
        pub_snapshots,
        checkpoints,
        raw_errors,
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_complete_disk_op(
    ev: &SimDiskEventRecord,
    is_synthetic: bool,
    crash_epoch: u32,
    cfg: &NodeConfig,
    inodes: &mut BTreeMap<u64, ReplayInode>,
    dirs: &mut BTreeMap<u64, ReplayDir>,
    path_timeline: &mut PathTimeline,
    inode_paths: &mut InodePathLog,
    pub_snapshots: &mut Vec<DirPubSnapshot>,
) {
    match ev.op {
        SimDiskOp::Open => {
            let Some(ino) = ev.inode else {
                return;
            };
            let norm = ev
                .path
                .as_deref()
                .map(normalize_rel_path)
                .unwrap_or_default();
            let (parent_path, leaf) = split_parent_leaf(&norm);
            let is_dir = ev.staged_size.is_none()
                && ev.durable_size.is_none()
                && (ino == ROOT_INODE
                    || dirs.contains_key(&ino)
                    || inodes.get(&ino).is_some_and(|n| n.is_dir));

            let entry = inodes.entry(ino).or_insert_with(|| ReplayInode {
                is_dir,
                first_seen_t_us: ev.t_us,
                staged_size: ev.staged_size.unwrap_or(0),
                durable_size: ev.durable_size.unwrap_or(0),
                fsync_milestones: Vec::new(),
                write_ranges: Vec::new(),
                had_write_error: false,
                last_fsynced_size: None,
            });
            if let Some(st) = ev.staged_size {
                entry.staged_size = st;
            }
            if is_dir {
                entry.is_dir = true;
                dirs.entry(ino).or_insert_with(|| ReplayDir {
                    staged_entries: BTreeMap::new(),
                    durable_entries: BTreeMap::new(),
                    entry_durable_since_us: BTreeMap::new(),
                });
            }

            if !leaf.is_empty() && ino != ROOT_INODE {
                let parent_ino = ev
                    .dir_inode
                    .or_else(|| resolve_staged_dir_inode(dirs, parent_path))
                    .unwrap_or(ROOT_INODE);
                let pdir = dirs.entry(parent_ino).or_insert_with(|| ReplayDir {
                    staged_entries: BTreeMap::new(),
                    durable_entries: BTreeMap::new(),
                    entry_durable_since_us: BTreeMap::new(),
                });
                if pdir.staged_entries.get(leaf) != Some(&ino) {
                    pdir.staged_entries.insert(leaf.to_owned(), ino);
                    path_timeline.entry(norm.clone()).or_default().push((
                        ev.t_us,
                        crash_epoch,
                        Some(ino),
                    ));
                } else if !path_timeline.contains_key(&norm) {
                    path_timeline.entry(norm.clone()).or_default().push((
                        ev.t_us,
                        crash_epoch,
                        Some(ino),
                    ));
                }
                record_inode_path(inode_paths, ino, ev.t_us, crash_epoch, &norm);
            }
        }
        SimDiskOp::Mkdir => {
            let Some(ino) = ev.inode else {
                return;
            };
            let norm = ev
                .path
                .as_deref()
                .map(normalize_rel_path)
                .unwrap_or_default();
            let (parent_path, leaf) = split_parent_leaf(&norm);
            inodes.entry(ino).or_insert_with(|| ReplayInode {
                is_dir: true,
                first_seen_t_us: ev.t_us,
                staged_size: 0,
                durable_size: 0,
                fsync_milestones: Vec::new(),
                write_ranges: Vec::new(),
                had_write_error: false,
                last_fsynced_size: None,
            });
            if let Some(n) = inodes.get_mut(&ino) {
                n.is_dir = true;
            }
            dirs.entry(ino).or_insert_with(|| ReplayDir {
                staged_entries: BTreeMap::new(),
                durable_entries: BTreeMap::new(),
                entry_durable_since_us: BTreeMap::new(),
            });
            if !leaf.is_empty() {
                let parent_ino = ev
                    .dir_inode
                    .or_else(|| resolve_staged_dir_inode(dirs, parent_path))
                    .unwrap_or(ROOT_INODE);
                let pdir = dirs.entry(parent_ino).or_insert_with(|| ReplayDir {
                    staged_entries: BTreeMap::new(),
                    durable_entries: BTreeMap::new(),
                    entry_durable_since_us: BTreeMap::new(),
                });
                pdir.staged_entries.insert(leaf.to_owned(), ino);
                path_timeline.entry(norm.clone()).or_default().push((
                    ev.t_us,
                    crash_epoch,
                    Some(ino),
                ));
                record_inode_path(inode_paths, ino, ev.t_us, crash_epoch, &norm);
            }
        }
        SimDiskOp::Write | SimDiskOp::Pwrite => {
            let Some(ino) = ev.inode else {
                return;
            };
            let off = ev.write_off.unwrap_or(0);
            let len = ev.write_len.unwrap_or(0);
            let node = inodes.entry(ino).or_insert_with(|| ReplayInode {
                is_dir: false,
                first_seen_t_us: ev.t_us,
                staged_size: 0,
                durable_size: 0,
                fsync_milestones: Vec::new(),
                write_ranges: Vec::new(),
                had_write_error: false,
                last_fsynced_size: None,
            });
            node.staged_size = ev
                .staged_size
                .unwrap_or_else(|| node.staged_size.max(off.saturating_add(len)));
            node.write_ranges.push((off, len));
        }
        SimDiskOp::Truncate | SimDiskOp::Ftruncate => {
            let Some(ino) = ev.inode else {
                return;
            };
            let new_len = ev.staged_size.or(ev.write_len).unwrap_or(0);
            let node = inodes.entry(ino).or_insert_with(|| ReplayInode {
                is_dir: false,
                first_seen_t_us: ev.t_us,
                staged_size: new_len,
                durable_size: ev.durable_size.unwrap_or(0),
                fsync_milestones: Vec::new(),
                write_ranges: Vec::new(),
                had_write_error: false,
                last_fsynced_size: None,
            });
            node.staged_size = new_len;
        }
        SimDiskOp::Fsync | SimDiskOp::Fdatasync => {
            let Some(ino) = ev.inode else {
                return;
            };
            if dirs.contains_key(&ino) || inodes.get(&ino).is_some_and(|n| n.is_dir) {
                commit_dir_sync(
                    ino,
                    ev.t_us,
                    is_synthetic,
                    crash_epoch,
                    cfg,
                    inodes,
                    dirs,
                    pub_snapshots,
                );
                return;
            }
            let node = inodes.entry(ino).or_insert_with(|| ReplayInode {
                is_dir: false,
                first_seen_t_us: ev.t_us,
                staged_size: ev.staged_size.unwrap_or(0),
                durable_size: 0,
                fsync_milestones: Vec::new(),
                write_ranges: Vec::new(),
                had_write_error: false,
                last_fsynced_size: None,
            });
            let prev_dur = node.durable_size;
            let new_dur = ev.durable_size.unwrap_or(node.staged_size);
            node.durable_size = new_dur;
            if let Some(st) = ev.staged_size {
                node.staged_size = st;
            }
            if !is_synthetic {
                if new_dur < prev_dur {
                    node.fsync_milestones
                        .retain(|&(sz, _, ep)| ep != crash_epoch || sz <= new_dur);
                }
                node.fsync_milestones.push((new_dur, ev.t_us, crash_epoch));
                node.last_fsynced_size = Some(new_dur);
                maybe_record_pub_snapshot(ev.t_us, crash_epoch, cfg, inodes, dirs, pub_snapshots);
            }
        }
        SimDiskOp::FsyncDir => {
            // Finding #3: sync `event.inode.unwrap()` (the directory itself), NOT `dir_inode` (parent).
            let Some(synced_dir) = ev.inode else {
                return;
            };
            commit_dir_sync(
                synced_dir,
                ev.t_us,
                is_synthetic,
                crash_epoch,
                cfg,
                inodes,
                dirs,
                pub_snapshots,
            );
        }
        SimDiskOp::Rename => {
            let Some(moved_ino) = ev.inode else {
                return;
            };
            let old_norm = ev
                .old_path
                .as_deref()
                .map(normalize_rel_path)
                .unwrap_or_default();
            let new_norm = ev
                .path
                .as_deref()
                .map(normalize_rel_path)
                .unwrap_or_default();
            let (old_parent_path, old_leaf) = split_parent_leaf(&old_norm);
            let (new_parent_path, new_leaf) = split_parent_leaf(&new_norm);

            let dst_parent_ino = ev
                .dir_inode
                .or_else(|| resolve_staged_dir_inode(dirs, new_parent_path))
                .unwrap_or(ROOT_INODE);
            let src_parent_ino = resolve_staged_dir_inode(dirs, old_parent_path)
                .or_else(|| find_dir_holding_staged_entry(dirs, old_leaf, moved_ino))
                .unwrap_or(ROOT_INODE);

            let same_entry = src_parent_ino == dst_parent_ino && old_leaf == new_leaf;
            if !old_leaf.is_empty() && !same_entry {
                if let Some(sdir) = dirs.get_mut(&src_parent_ino) {
                    if sdir.staged_entries.get(old_leaf) == Some(&moved_ino) {
                        sdir.staged_entries.remove(old_leaf);
                    }
                }
                path_timeline.entry(old_norm.clone()).or_default().push((
                    ev.t_us,
                    crash_epoch,
                    None,
                ));
            }
            if !new_leaf.is_empty() {
                let ddir = dirs.entry(dst_parent_ino).or_insert_with(|| ReplayDir {
                    staged_entries: BTreeMap::new(),
                    durable_entries: BTreeMap::new(),
                    entry_durable_since_us: BTreeMap::new(),
                });
                ddir.staged_entries.insert(new_leaf.to_owned(), moved_ino);
                path_timeline.entry(new_norm.clone()).or_default().push((
                    ev.t_us,
                    crash_epoch,
                    Some(moved_ino),
                ));
                record_inode_path(inode_paths, moved_ino, ev.t_us, crash_epoch, &new_norm);
            }
            if let Some(node) = inodes.get_mut(&moved_ino) {
                if let Some(st) = ev.staged_size {
                    node.staged_size = st;
                }
            }
        }
        SimDiskOp::Unlink | SimDiskOp::Rmdir => {
            let norm = ev
                .path
                .as_deref()
                .map(normalize_rel_path)
                .unwrap_or_default();
            let (parent_path, leaf) = split_parent_leaf(&norm);
            if leaf.is_empty() {
                return;
            }
            let parent_ino = ev
                .dir_inode
                .or_else(|| resolve_staged_dir_inode(dirs, parent_path))
                .unwrap_or(ROOT_INODE);
            if let Some(pdir) = dirs.get_mut(&parent_ino) {
                pdir.staged_entries.remove(leaf);
            }
            path_timeline
                .entry(norm)
                .or_default()
                .push((ev.t_us, crash_epoch, None));
        }
        SimDiskOp::Read
        | SimDiskOp::Stat
        | SimDiskOp::Fstat
        | SimDiskOp::Readdir
        | SimDiskOp::Access
        | SimDiskOp::Crash
        | SimDiskOp::FinalSnapshot => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn commit_dir_sync(
    synced_dir: u64,
    t_us: u64,
    is_synthetic: bool,
    crash_epoch: u32,
    cfg: &NodeConfig,
    inodes: &BTreeMap<u64, ReplayInode>,
    dirs: &mut BTreeMap<u64, ReplayDir>,
    pub_snapshots: &mut Vec<DirPubSnapshot>,
) {
    let dir = dirs.entry(synced_dir).or_insert_with(|| ReplayDir {
        staged_entries: BTreeMap::new(),
        durable_entries: BTreeMap::new(),
        entry_durable_since_us: BTreeMap::new(),
    });
    dir.durable_entries = dir.staged_entries.clone();
    if !is_synthetic {
        let current = dir.durable_entries.clone();
        dir.entry_durable_since_us
            .retain(|(name, ino), _| current.get(name) == Some(ino));
        for (name, ino) in current {
            dir.entry_durable_since_us
                .entry((name, ino))
                .or_insert(t_us);
        }
        maybe_record_pub_snapshot(t_us, crash_epoch, cfg, inodes, dirs, pub_snapshots);
    }
}

fn maybe_record_pub_snapshot(
    t_us: u64,
    crash_epoch: u32,
    cfg: &NodeConfig,
    inodes: &BTreeMap<u64, ReplayInode>,
    dirs: &BTreeMap<u64, ReplayDir>,
    pub_snapshots: &mut Vec<DirPubSnapshot>,
) {
    let root_durable = dirs
        .get(&ROOT_INODE)
        .map(|d| d.durable_entries.clone())
        .unwrap_or_default();
    let aof_dir_inode = resolve_durable_dir_inode(dirs, &cfg.aof_dirname);
    let aof_dir_durable = aof_dir_inode
        .and_then(|ino| dirs.get(&ino))
        .map(|d| d.durable_entries.clone())
        .unwrap_or_default();
    let manifest_fsync_t = aof_dir_durable
        .get("appendonly.aof.manifest")
        .and_then(|m_ino| inodes.get(m_ino))
        .and_then(|m| m.fsync_milestones.first().map(|&(_, t, _)| t));

    pub_snapshots.push(DirPubSnapshot {
        t_us,
        crash_epoch,
        root_durable_entries: root_durable,
        aof_dir_inode,
        aof_dir_durable_entries: aof_dir_durable,
        manifest_fsync_t,
    });
}

fn resolve_staged_dir_inode(dirs: &BTreeMap<u64, ReplayDir>, dir_path: &str) -> Option<u64> {
    if dir_path.is_empty() {
        return Some(ROOT_INODE);
    }
    let mut cur = ROOT_INODE;
    for seg in dir_path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        cur = *dirs.get(&cur)?.staged_entries.get(seg)?;
    }
    Some(cur)
}

fn resolve_durable_dir_inode(dirs: &BTreeMap<u64, ReplayDir>, dir_path: &str) -> Option<u64> {
    if dir_path.is_empty() {
        return Some(ROOT_INODE);
    }
    let mut cur = ROOT_INODE;
    for seg in dir_path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        cur = *dirs.get(&cur)?.durable_entries.get(seg)?;
    }
    Some(cur)
}

pub(super) fn resolve_durable_dir_from_map(
    durable_dirs: &BTreeMap<u64, BTreeMap<String, u64>>,
    dir_path: &str,
) -> Option<u64> {
    if dir_path.is_empty() {
        return Some(ROOT_INODE);
    }
    let mut cur = ROOT_INODE;
    for seg in dir_path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        cur = *durable_dirs.get(&cur)?.get(seg)?;
    }
    Some(cur)
}

fn find_dir_holding_staged_entry(
    dirs: &BTreeMap<u64, ReplayDir>,
    leaf: &str,
    ino: u64,
) -> Option<u64> {
    for (&dir_ino, dir) in dirs {
        if dir.staged_entries.get(leaf) == Some(&ino) {
            return Some(dir_ino);
        }
    }
    None
}

fn record_inode_path(
    inode_paths: &mut BTreeMap<u64, Vec<(u64, u32, String)>>,
    ino: u64,
    t_us: u64,
    crash_epoch: u32,
    norm: &str,
) {
    if norm.is_empty() {
        return;
    }
    let list = inode_paths.entry(ino).or_default();
    if list.last().is_none_or(|(_, _, prev)| prev != norm) {
        list.push((t_us, crash_epoch, norm.to_owned()));
    }
}

fn collect_durable_files(
    inodes: &BTreeMap<u64, ReplayInode>,
    dirs: &BTreeMap<u64, ReplayDir>,
) -> BTreeMap<String, (u64, u64)> {
    let mut out = BTreeMap::new();
    let mut visited = BTreeSet::new();
    collect_durable_files_rec(ROOT_INODE, "", inodes, dirs, &mut visited, &mut out);
    out
}

fn collect_durable_files_rec(
    dir_ino: u64,
    prefix: &str,
    inodes: &BTreeMap<u64, ReplayInode>,
    dirs: &BTreeMap<u64, ReplayDir>,
    visited: &mut BTreeSet<u64>,
    out: &mut BTreeMap<String, (u64, u64)>,
) {
    if !visited.insert(dir_ino) {
        return;
    }
    let Some(dir) = dirs.get(&dir_ino) else {
        return;
    };
    for (name, &child_ino) in &dir.durable_entries {
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let is_dir =
            dirs.contains_key(&child_ino) || inodes.get(&child_ino).is_some_and(|n| n.is_dir);
        if is_dir {
            collect_durable_files_rec(child_ino, &rel, inodes, dirs, visited, out);
        } else if let Some(file) = inodes.get(&child_ino) {
            out.insert(rel, (child_ino, file.durable_size));
        }
    }
}

fn durable_reachable_inodes(dirs: &BTreeMap<u64, ReplayDir>) -> BTreeSet<u64> {
    let mut reachable = BTreeSet::new();
    let mut stack = vec![ROOT_INODE];
    while let Some(ino) = stack.pop() {
        if !reachable.insert(ino) {
            continue;
        }
        if let Some(dir) = dirs.get(&ino) {
            for &child in dir.durable_entries.values() {
                if !reachable.contains(&child) {
                    stack.push(child);
                }
            }
        }
    }
    reachable
}

fn record_crash_path_resets(
    t_us: u64,
    new_epoch: u32,
    inodes: &BTreeMap<u64, ReplayInode>,
    dirs: &BTreeMap<u64, ReplayDir>,
    path_timeline: &mut PathTimeline,
) {
    let surviving = collect_durable_files(inodes, dirs);
    let known_paths: Vec<String> = path_timeline.keys().cloned().collect();
    for path in known_paths {
        let now_ino = surviving.get(&path).map(|&(ino, _)| ino);
        if let Some(list) = path_timeline.get_mut(&path) {
            let prev = list.last().and_then(|&(_, _, o)| o);
            if prev != now_ino {
                list.push((t_us, new_epoch, now_ino));
            }
        }
    }
    for (path, (ino, _)) in surviving {
        let list = path_timeline.entry(path).or_default();
        if list.last().and_then(|&(_, _, o)| o) != Some(ino) {
            list.push((t_us, new_epoch, Some(ino)));
        }
    }
}

pub(super) fn resolve_staged_inode_at(
    disk: &DiskReplayState,
    raw_path: &str,
    aof_dirname: &str,
    t_us: u64,
    crash_epoch: u32,
) -> Option<u64> {
    let norm = normalize_rel_path(raw_path);
    if let Some(ino) = resolve_path_timeline(&disk.path_timeline, &norm, t_us, crash_epoch) {
        return Some(ino);
    }
    if !norm.contains('/') && !aof_dirname.is_empty() {
        let with_dir = format!("{aof_dirname}/{norm}");
        if let Some(ino) = resolve_path_timeline(&disk.path_timeline, &with_dir, t_us, crash_epoch)
        {
            return Some(ino);
        }
    }
    None
}

fn resolve_path_timeline(
    timeline: &PathTimeline,
    norm_path: &str,
    t_us: u64,
    crash_epoch: u32,
) -> Option<u64> {
    let entries = timeline.get(norm_path)?;
    // Prefer latest entry at or before t_us within crash_epoch (or earlier surviving epoch).
    let mut best: Option<u64> = None;
    for &(ev_t, ev_ep, ino_opt) in entries {
        if ev_ep > crash_epoch {
            break;
        }
        if ev_ep == crash_epoch && ev_t > t_us {
            break;
        }
        best = ino_opt;
    }
    if best.is_some() {
        return best;
    }
    // Fallback for slight timestamp skew: earliest Some(ino) in the same crash_epoch.
    for &(_, ev_ep, ino_opt) in entries {
        if ev_ep == crash_epoch {
            if let Some(ino) = ino_opt {
                return Some(ino);
            }
        }
    }
    None
}

pub(super) fn resolve_snapshot_origin_inode(
    disk: &DiskReplayState,
    snap: &RawLifecycleSnapshot,
    crash_epoch: u32,
    already_claimed: &BTreeMap<u64, SnapshotOrigin>,
) -> Option<u64> {
    // Pass 1: search exact candidate paths in inode_paths within crash_epoch.
    let mut best: Option<(u64, u64)> = None; // (distance_us, ino)
    for (&ino, paths) in &disk.inode_paths {
        if disk.inodes.get(&ino).is_some_and(|n| n.is_dir) {
            continue;
        }
        for (ev_t, ev_ep, p) in paths {
            if *ev_ep != crash_epoch {
                continue;
            }
            if !snap.candidate_paths.iter().any(|c| c == p) {
                continue;
            }
            let valid_dir = if snap.before_t_us {
                *ev_t <= snap.t_us
            } else {
                // Fork child opens temp file shortly after fork (or at same tick).
                *ev_t >= snap.t_us || snap.t_us.saturating_sub(*ev_t) <= 5_000
            };
            if !valid_dir {
                continue;
            }
            let dist = ev_t.abs_diff(snap.t_us);
            let penalty = if already_claimed.contains_key(&ino) {
                1_000_000_000u64
            } else {
                0
            };
            let score = dist.saturating_add(penalty);
            if best.is_none_or(|(b_score, _)| score < b_score) {
                best = Some((score, ino));
            }
        }
    }
    if let Some((_, ino)) = best {
        return Some(ino);
    }

    // Pass 2: fallback via path_timeline on candidate paths.
    for cand in &snap.candidate_paths {
        if let Some(ino) = resolve_path_timeline(&disk.path_timeline, cand, snap.t_us, crash_epoch)
        {
            return Some(ino);
        }
    }
    None
}

/// Returns `true` iff `path` matches Valkey's replica disk-backed FULLRESYNC temp filename
/// (`src/replication.c:4915`: `snprintf(..., "temp-%d.%ld.rdb", unixtime, pid)`), distinguishing
/// it from local synchronous `SAVE` (`src/rdb.c:1816`: `"temp-%d.rdb"`) and forkless disk saves
/// (`src/forkless.c:767`: `"temp-forkless-%d-%lld.rdb"`).
pub(super) fn is_replica_sync_temp_rdb(path: &str) -> bool {
    let Some(mid) = path
        .strip_prefix("temp-")
        .and_then(|s| s.strip_suffix(".rdb"))
    else {
        return false;
    };
    let Some((ts, pid)) = mid.split_once('.') else {
        return false;
    };
    !ts.is_empty()
        && !pid.is_empty()
        && ts.bytes().all(|b| b.is_ascii_digit())
        && pid.bytes().all(|b| b.is_ascii_digit())
}

/// Identifies durable `dump.rdb` inodes written via replica disk-backed `FULLRESYNC`
/// (`temp-<unixtime>.<pid>.rdb -> dump.rdb`, `src/replication.c:4915`) where SIGKILL killed the
/// replica inside `rdbLoad()` before `replicaAfterLoadPrimaryRDB()` could emit
/// `DST_TRACE_REPL_SYNC(full_sync=true)`, and the subsequent boot loaded that RDB with
/// `BootMode::Rdb` revealing the exact `(replid, repl_offset)` stored in the RDB's AUX fields.
///
/// Returns `(boot_id, inode, next_boot_replid, next_boot_repl_offset, rename_t_us)` tuples.
pub(super) fn find_crashed_unlogged_replica_sync_rdbs(
    cfg: &NodeConfig,
    raw_boots: &[RawBoot],
    repl_syncs: &[ReplSyncRecord],
    disk: &DiskReplayState,
) -> Vec<CrashedReplicaSyncRdb> {
    if !disk.has_events || cfg.appendonly || raw_boots.len() < 2 {
        return Vec::new();
    }
    let norm_rdb = normalize_rel_path(&cfg.rdb_filename);
    let mut crash_checkpoints: Vec<&SimDiskCheckpoint> = disk
        .checkpoints
        .iter()
        .filter(|cp| cp.crash_id.is_some())
        .collect();
    crash_checkpoints.sort_by_key(|cp| (cp.t_us, cp.crash_id.unwrap_or(0)));

    let mut out = Vec::new();
    for (b_idx, rb) in raw_boots.iter().enumerate() {
        let Some(nb) = raw_boots.get(b_idx + 1) else {
            break;
        };
        if nb.mode != BootMode::Rdb || nb.replid.is_empty() {
            continue;
        }
        let crashes_before = crash_checkpoints
            .iter()
            .filter(|cp| cp.t_us <= rb.t_us)
            .count();
        let epoch = crashes_before as u32;
        let Some(cp) = crash_checkpoints
            .iter()
            .find(|cp| cp.crash_epoch_before == epoch && cp.t_us >= rb.t_us)
        else {
            continue;
        };
        let Some(&ino) = cp
            .durable_dirs
            .get(&ROOT_INODE)
            .and_then(|r| r.get(&cfg.rdb_filename))
        else {
            continue;
        };
        let Some(paths) = disk.inode_paths.get(&ino) else {
            continue;
        };
        let mut saw_repl_temp = false;
        let mut rename_t: Option<u64> = None;
        for (ev_t, ev_ep, p) in paths {
            if *ev_ep != epoch || *ev_t < rb.t_us || *ev_t > cp.t_us {
                continue;
            }
            if is_replica_sync_temp_rdb(p) {
                saw_repl_temp = true;
            }
            if saw_repl_temp && *p == norm_rdb {
                rename_t = Some(*ev_t);
            }
        }
        let Some(ren_t) = rename_t else {
            continue;
        };
        let already_logged = repl_syncs
            .iter()
            .any(|rs| rs.boot_id == rb.boot_id && rs.full_sync && rs.t_us >= ren_t);
        if !already_logged {
            out.push(CrashedReplicaSyncRdb {
                boot_id: rb.boot_id,
                inode: ino,
                next_boot_replid: nb.replid.clone(),
                next_boot_repl_offset: nb.repl_offset,
                rename_t_us: ren_t,
            });
        }
    }
    out
}
