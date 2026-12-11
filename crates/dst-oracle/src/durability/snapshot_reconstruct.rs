// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Crash and end-of-run durable snapshot state reconstruction and integrity verification.

use super::disk_replay::{resolve_durable_dir_from_map, SimDiskCheckpoint, ROOT_INODE};
use super::{DurableSnapshot, ExecutionUnit, NodeConfig, PersistenceIssue, RawEu, SnapshotOrigin};
use crate::kv_model::{
    apply_propagated_argv, extract_hash_fields, extract_touched_db_keys, extract_written_db_keys,
    is_hash_field_write_cmd, parse_sort_store_dst, CustomCommandModel, DbId, ExecutionUnitId,
    KvState, KvValue, TouchedDbKeys, WrittenDbKeys,
};
use crate::loader::LoadedRun;
use crate::snapshot_verifier::{parse_aof_manifest, scan_aof_bytes};
use dst_schema::{ByteStr, CrashPolicy, MutateCause};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

pub(super) fn infer_resp_base_aof_hash_expiry_cutoff(
    st: &KvState,
    disk_path: &std::path::Path,
    lo: i64,
    hi: i64,
) -> i64 {
    if lo >= hi {
        return lo;
    }
    let mut in_window: BTreeMap<(DbId, Vec<u8>, Vec<u8>), i64> = BTreeMap::new();
    for (db_idx, table) in st.dbs().iter().enumerate() {
        for (key, entry) in table.entries() {
            if let crate::kv_model::KvValue::Hash(h) = &entry.value {
                for (field, fe) in h.fields() {
                    if let Some(exp) = fe.expire_at_ms {
                        if exp > lo && exp <= hi {
                            in_window.insert((db_idx as DbId, key.clone(), field.clone()), exp);
                        }
                    }
                }
            }
        }
    }
    if in_window.is_empty() {
        return lo;
    }
    let Ok(bytes) = fs::read(disk_path) else {
        return lo;
    };
    let mut cur_db: DbId = 0;
    let mut min_emitted: Option<i64> = None;
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos] == b'#' {
            let Some(rel) = bytes[pos..].iter().position(|&b| b == b'\n') else {
                break;
            };
            pos += rel + 1;
            continue;
        }
        if bytes[pos] != b'*' {
            break;
        }
        let Some(rel) = bytes[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let header = &bytes[pos + 1..pos + rel];
        let header = header.strip_suffix(b"\r").unwrap_or(header);
        let Some(argc) = std::str::from_utf8(header)
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
        else {
            break;
        };
        pos += rel + 1;
        let mut argv: Vec<&[u8]> = Vec::with_capacity(argc.min(16));
        let mut ok = true;
        for _ in 0..argc {
            if pos >= bytes.len() || bytes[pos] != b'$' {
                ok = false;
                break;
            }
            let Some(lrel) = bytes[pos..].iter().position(|&b| b == b'\n') else {
                ok = false;
                break;
            };
            let lhdr = &bytes[pos + 1..pos + lrel];
            let lhdr = lhdr.strip_suffix(b"\r").unwrap_or(lhdr);
            let Some(blen) = std::str::from_utf8(lhdr)
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
            else {
                ok = false;
                break;
            };
            pos += lrel + 1;
            if pos + blen + 2 > bytes.len() {
                ok = false;
                break;
            }
            argv.push(&bytes[pos..pos + blen]);
            pos += blen + 2;
        }
        if !ok {
            break;
        }
        if argv.len() >= 2 && argv[0].eq_ignore_ascii_case(b"SELECT") {
            if let Some(db) = std::str::from_utf8(argv[1])
                .ok()
                .and_then(|s| s.parse::<DbId>().ok())
            {
                cur_db = db;
            }
        } else if argv.len() >= 8
            && argv[0].eq_ignore_ascii_case(b"HSETEX")
            && argv[2].eq_ignore_ascii_case(b"PXAT")
            && argv[4].eq_ignore_ascii_case(b"FIELDS")
        {
            if let Some(&exp) = in_window.get(&(cur_db, argv[1].to_vec(), argv[6].to_vec())) {
                min_emitted = Some(min_emitted.map_or(exp, |prev| prev.min(exp)));
            }
        }
    }
    min_emitted.map_or(hi, |m| (m - 1).max(lo))
}

#[allow(clippy::too_many_arguments)]
fn state_and_eus_at(
    boot_id: u32,
    cut_seq: u64,
    dbnum: u32,
    units: &[ExecutionUnit],
    states: &[KvState],
    boot_start_state_idx: &BTreeMap<u32, usize>,
    full_sync_state_indices: &BTreeMap<(u32, u64), usize>,
    boot_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    boot_covered_full_syncs: &BTreeMap<u32, BTreeSet<(u32, u64)>>,
    boot_eu_ranges: &BTreeMap<u32, (usize, usize)>,
) -> (KvState, BTreeSet<ExecutionUnitId>, BTreeSet<(u32, u64)>) {
    let mut surviving = boot_surviving_eus
        .get(&boot_id)
        .cloned()
        .unwrap_or_default();
    let mut covered_full_syncs = boot_covered_full_syncs
        .get(&boot_id)
        .cloned()
        .unwrap_or_default();
    let start_state_idx = boot_start_state_idx.get(&boot_id).copied().unwrap_or(0);
    let mut chosen_state_idx = start_state_idx;
    let mut chosen_seq = 0u64;

    for (&(bid, rs_seq), &s_idx) in full_sync_state_indices {
        if bid == boot_id && rs_seq <= cut_seq {
            covered_full_syncs.insert((bid, rs_seq));
            if rs_seq >= chosen_seq {
                chosen_seq = rs_seq;
                chosen_state_idx = s_idx;
            }
        }
    }

    if let Some(&(eu_start, eu_end)) = boot_eu_ranges.get(&boot_id) {
        for eu in &units[eu_start..eu_end] {
            if eu.last_seq <= cut_seq {
                if eu.last_seq >= chosen_seq {
                    chosen_seq = eu.last_seq;
                    chosen_state_idx = eu.timeline_idx;
                }
                surviving.insert(eu.id.clone());
            } else {
                break;
            }
        }
    }

    let state = states
        .get(chosen_state_idx)
        .cloned()
        .unwrap_or_else(|| KvState::new(dbnum));
    (state, surviving, covered_full_syncs)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn reconstruct_checkpoint_snapshot(
    run: &LoadedRun,
    node_id: &str,
    cfg: &NodeConfig,
    cp: &SimDiskCheckpoint,
    cp_boot_id: u32,
    units: &[ExecutionUnit],
    states: &[KvState],
    boot_start_state_idx: &BTreeMap<u32, usize>,
    full_sync_state_indices: &BTreeMap<(u32, u64), usize>,
    boot_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    boot_covered_full_syncs: &BTreeMap<u32, BTreeSet<(u32, u64)>>,
    boot_crash_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    boot_eu_ranges: &BTreeMap<u32, (usize, usize)>,
    snapshot_origins: &BTreeMap<u64, SnapshotOrigin>,
    allowed_torn_files: &mut BTreeSet<(u64, u64, String)>,
    custom_models: &[&dyn CustomCommandModel],
    issues: &mut Vec<PersistenceIssue>,
) -> DurableSnapshot {
    let snap_dir = run
        .snapshots
        .get(&(node_id.to_owned(), cp.snap_id.clone()))
        .map(|s| s.dir.clone());
    let mut allow_torn_final_incr = matches!(
        cp.crash_policy,
        Some(CrashPolicy::UnsyncedPrefix | CrashPolicy::SabotageDropDurableBytes { .. })
    );

    // Finding #7: verify every materialized snapshot file's SHA-256 against `simdisk_history.jsonl`
    // (`DurableFileEntry.sha256`) so same-length byte corruption is always caught.
    if let Some(dir) = &snap_dir {
        verify_snapshot_file_sha256s(node_id, cp, dir, issues);
    }

    let mut predicted_state = KvState::new(cfg.dbnum);
    let mut surviving_eus: BTreeSet<ExecutionUnitId> = BTreeSet::new();
    let mut covered_full_syncs: BTreeSet<(u32, u64)> = BTreeSet::new();
    let mut has_manifest_error = false;

    let root_entries = cp.durable_dirs.get(&ROOT_INODE);

    if !cfg.appendonly {
        // Case A: RDB-only mode.
        if let Some(&inode_r) = root_entries.and_then(|r| r.get(&cfg.rdb_filename)) {
            let size = cp
                .durable_files
                .get(&cfg.rdb_filename)
                .map_or(0, |&(_, sz)| sz);
            match snapshot_origins.get(&inode_r) {
                None => {
                    issues.push(PersistenceIssue {
                        node_id: node_id.to_owned(),
                        snap_id: Some(cp.snap_id.clone()),
                        code: "unknown_rdb_origin",
                        message: format!(
                            "durable RDB file `{}` (inode {inode_r}) has no matching SnapshotOrigin",
                            cfg.rdb_filename
                        ),
                        evidence: serde_json::json!({
                            "file": cfg.rdb_filename,
                            "inode": inode_r,
                            "size": size,
                        }),
                    });
                }
                Some(origin) => {
                    let allow_unfsynced = matches!(
                        cp.crash_policy,
                        Some(
                            CrashPolicy::UnsyncedPrefix
                                | CrashPolicy::SabotageDropDurableBytes { .. }
                        )
                    );
                    if size == 0 || (!allow_unfsynced && !cp.inode_fsynced_ever.contains(&inode_r))
                    {
                        issues.push(PersistenceIssue {
                            node_id: node_id.to_owned(),
                            snap_id: Some(cp.snap_id.clone()),
                            code: "unfsynced_rdb_snapshot",
                            message: format!(
                                "durable RDB file `{}` (inode {inode_r}) was not cleanly fsynced (size={size})",
                                cfg.rdb_filename
                            ),
                            evidence: serde_json::json!({
                                "file": cfg.rdb_filename,
                                "inode": inode_r,
                                "size": size,
                                "origin_boot": origin.boot_id,
                                "origin_cut_seq": origin.cut_seq,
                            }),
                        });
                    } else if matches!(
                        cp.crash_policy,
                        Some(CrashPolicy::SabotageDropDurableBytes { .. })
                    ) && origin.size_at_close.is_some_and(|s| size < s)
                    {
                        // Sabotaged truncated RDB is corrupted; leave empty so verification/invariants flag it.
                    } else if let Some(ref st) = origin.override_state {
                        predicted_state = st.clone();
                        surviving_eus = BTreeSet::new();
                        covered_full_syncs = BTreeSet::new();
                    } else {
                        let (st, eus, fs_cov) = state_and_eus_at(
                            origin.boot_id,
                            origin.cut_seq,
                            cfg.dbnum,
                            units,
                            states,
                            boot_start_state_idx,
                            full_sync_state_indices,
                            boot_surviving_eus,
                            boot_covered_full_syncs,
                            boot_eu_ranges,
                        );
                        predicted_state = st;
                        surviving_eus = eus;
                        covered_full_syncs = fs_cov;
                    }
                }
            }
        }
    } else {
        // Case B: AOF-only or hybrid AOF+RDB mode.
        let aof_dir_ino = resolve_durable_dir_from_map(&cp.durable_dirs, &cfg.aof_dirname);
        let aof_dir_entries = aof_dir_ino.and_then(|ino| cp.durable_dirs.get(&ino));
        let manifest_ino = aof_dir_entries.and_then(|d| d.get("appendonly.aof.manifest").copied());

        if let (Some(aof_entries), Some(m_ino)) = (aof_dir_entries, manifest_ino) {
            let manifest_rel = format!("{}/appendonly.aof.manifest", cfg.aof_dirname);
            let manifest_expected_size = cp
                .durable_files
                .get(&manifest_rel)
                .map(|&(_, sz)| sz)
                .unwrap_or(0);

            if let Some(dir) = &snap_dir {
                let manifest_path = dir.join(&cfg.aof_dirname).join("appendonly.aof.manifest");
                match fs::read(&manifest_path) {
                    Err(err) => {
                        has_manifest_error = true;
                        issues.push(PersistenceIssue {
                            node_id: node_id.to_owned(),
                            snap_id: Some(cp.snap_id.clone()),
                            code: "missing_manifest_file",
                            message: format!(
                                "durable manifest `{manifest_rel}` missing on disk: {err}"
                            ),
                            evidence: serde_json::json!({ "path": manifest_rel, "inode": m_ino }),
                        });
                    }
                    Ok(raw_manifest) => {
                        if raw_manifest.len() as u64 != manifest_expected_size
                            && !matches!(
                                cp.crash_policy,
                                Some(CrashPolicy::SabotageDropDurableBytes { .. })
                            )
                        {
                            issues.push(PersistenceIssue {
                                node_id: node_id.to_owned(),
                                snap_id: Some(cp.snap_id.clone()),
                                code: "manifest_size_mismatch",
                                message: format!(
                                    "manifest `{manifest_rel}` disk size {} != simdisk durable size {manifest_expected_size}",
                                    raw_manifest.len()
                                ),
                                evidence: serde_json::json!({
                                    "disk_size": raw_manifest.len(),
                                    "simdisk_size": manifest_expected_size,
                                }),
                            });
                        }

                        let text = String::from_utf8_lossy(&raw_manifest);
                        match parse_aof_manifest(&text) {
                            Err(msg) => {
                                has_manifest_error = true;
                                issues.push(PersistenceIssue {
                                    node_id: node_id.to_owned(),
                                    snap_id: Some(cp.snap_id.clone()),
                                    code: "manifest_parse_error",
                                    message: format!("failed to parse `{manifest_rel}`: {msg}"),
                                    evidence: serde_json::json!({ "path": manifest_rel }),
                                });
                            }
                            Ok(entries) => {
                                let mut base_entries = Vec::new();
                                let mut incr_entries = Vec::new();
                                for entry in entries {
                                    match entry.file_type {
                                        'b' => base_entries.push(entry),
                                        'i' => incr_entries.push(entry),
                                        'h' => {}
                                        _ => {}
                                    }
                                }

                                if base_entries.len() > 1 {
                                    has_manifest_error = true;
                                    issues.push(PersistenceIssue {
                                        node_id: node_id.to_owned(),
                                        snap_id: Some(cp.snap_id.clone()),
                                        code: "multiple_base_entries",
                                        message: format!(
                                            "manifest declares {} base entries (at most 1 allowed)",
                                            base_entries.len()
                                        ),
                                        evidence: serde_json::json!({ "count": base_entries.len() }),
                                    });
                                }

                                let mut prev_seq: Option<u64> = None;
                                for entry in &incr_entries {
                                    if prev_seq.is_some_and(|p| entry.seq <= p) {
                                        has_manifest_error = true;
                                        issues.push(PersistenceIssue {
                                            node_id: node_id.to_owned(),
                                            snap_id: Some(cp.snap_id.clone()),
                                            code: "non_monotonic_manifest_seq",
                                            message: format!(
                                                "manifest incr seq {} not strictly greater than {:?}",
                                                entry.seq, prev_seq
                                            ),
                                            evidence: serde_json::json!({
                                                "file": entry.file,
                                                "seq": entry.seq,
                                                "prev_seq": prev_seq,
                                            }),
                                        });
                                    }
                                    prev_seq = Some(entry.seq);
                                }

                                // Check every base & incr file exists in BOTH durable dir entries AND disk.
                                for entry in base_entries.iter().chain(incr_entries.iter()) {
                                    let in_dur_dir = aof_entries.contains_key(&entry.file);
                                    let on_disk =
                                        dir.join(&cfg.aof_dirname).join(&entry.file).is_file();
                                    if !in_dur_dir || !on_disk {
                                        has_manifest_error = true;
                                        issues.push(PersistenceIssue {
                                            node_id: node_id.to_owned(),
                                            snap_id: Some(cp.snap_id.clone()),
                                            code: "dangling_manifest_entry",
                                            message: format!(
                                                "manifest references missing file `{}` (in_durable_dir={in_dur_dir}, on_disk={on_disk})",
                                                entry.file
                                            ),
                                            evidence: serde_json::json!({
                                                "file": entry.file,
                                                "type": entry.file_type.to_string(),
                                                "seq": entry.seq,
                                                "in_durable_dir": in_dur_dir,
                                                "on_disk": on_disk,
                                            }),
                                        });
                                    }
                                }

                                // Initialize from `type b` base snapshot if present and intact.
                                if let Some(base_entry) = base_entries.first() {
                                    if let Some(&inode_b) = aof_entries.get(&base_entry.file) {
                                        let base_rel =
                                            format!("{}/{}", cfg.aof_dirname, base_entry.file);
                                        let expected_sz = cp
                                            .durable_files
                                            .get(&base_rel)
                                            .map(|&(_, sz)| sz)
                                            .unwrap_or(0);
                                        let disk_path =
                                            dir.join(&cfg.aof_dirname).join(&base_entry.file);
                                        if let Ok(meta) = fs::metadata(&disk_path) {
                                            if meta.len() != expected_sz {
                                                issues.push(PersistenceIssue {
                                                    node_id: node_id.to_owned(),
                                                    snap_id: Some(cp.snap_id.clone()),
                                                    code: "base_size_mismatch",
                                                    message: format!(
                                                        "base file `{base_rel}` disk size {} != durable size {expected_sz}",
                                                        meta.len()
                                                    ),
                                                    evidence: serde_json::json!({
                                                        "file": base_rel,
                                                        "disk_size": meta.len(),
                                                        "durable_size": expected_sz,
                                                    }),
                                                });
                                            }
                                        }
                                        match snapshot_origins.get(&inode_b) {
                                            Some(origin) => {
                                                let (mut st, eus, fs_cov) = state_and_eus_at(
                                                    origin.boot_id,
                                                    origin.cut_seq,
                                                    cfg.dbnum,
                                                    units,
                                                    states,
                                                    boot_start_state_idx,
                                                    full_sync_state_indices,
                                                    boot_surviving_eus,
                                                    boot_covered_full_syncs,
                                                    boot_eu_ranges,
                                                );
                                                // Primary pure-RESP `.base.aof` rewrites filter volatile
                                                // hash fields with `expiry <= commandTimeSnapshot()`;
                                                // replicas preserve them (`#5809`), so
                                                // `aof_rewrite_wall_window` is `Some` only on primary cuts.
                                                if base_entry.file.ends_with(".base.aof") {
                                                    if let Some((lo, hi)) =
                                                        origin.aof_rewrite_wall_window
                                                    {
                                                        let cutoff =
                                                            infer_resp_base_aof_hash_expiry_cutoff(
                                                                &st, &disk_path, lo, hi,
                                                            );
                                                        st.purge_expired_hash_fields_at_or_before(
                                                            cutoff,
                                                        );
                                                    }
                                                }
                                                predicted_state = st;
                                                surviving_eus = eus;
                                                covered_full_syncs = fs_cov;
                                            }
                                            None => {
                                                has_manifest_error = true;
                                                issues.push(PersistenceIssue {
                                                    node_id: node_id.to_owned(),
                                                    snap_id: Some(cp.snap_id.clone()),
                                                    code: "unknown_base_origin",
                                                    message: format!(
                                                        "base AOF/RDB file `{base_rel}` (inode {inode_b}) has no SnapshotOrigin"
                                                    ),
                                                    evidence: serde_json::json!({
                                                        "file": base_rel,
                                                        "inode": inode_b,
                                                    }),
                                                });
                                            }
                                        }
                                    }
                                }

                                // Replay each `type i` incremental file in manifest order.
                                let incr_len = incr_entries.len();
                                for (j, incr_entry) in incr_entries.iter().enumerate() {
                                    let Some(&inode_j) = aof_entries.get(&incr_entry.file) else {
                                        continue;
                                    };
                                    let incr_rel =
                                        format!("{}/{}", cfg.aof_dirname, incr_entry.file);
                                    let expected_sz = cp
                                        .durable_files
                                        .get(&incr_rel)
                                        .map(|&(_, sz)| sz)
                                        .unwrap_or(0);
                                    let disk_path =
                                        dir.join(&cfg.aof_dirname).join(&incr_entry.file);
                                    let Ok(raw_j) = fs::read(&disk_path) else {
                                        continue;
                                    };
                                    if raw_j.len() as u64 != expected_sz {
                                        issues.push(PersistenceIssue {
                                            node_id: node_id.to_owned(),
                                            snap_id: Some(cp.snap_id.clone()),
                                            code: "aof_size_mismatch",
                                            message: format!(
                                                "incr AOF `{incr_rel}` disk size {} != durable size {expected_sz}",
                                                raw_j.len()
                                            ),
                                            evidence: serde_json::json!({
                                                "file": incr_rel,
                                                "disk_size": raw_j.len(),
                                                "durable_size": expected_sz,
                                            }),
                                        });
                                    }

                                    let scan = scan_aof_bytes(&raw_j);
                                    if let Some(err_msg) = &scan.syntax_error {
                                        issues.push(PersistenceIssue {
                                            node_id: node_id.to_owned(),
                                            snap_id: Some(cp.snap_id.clone()),
                                            code: "aof_syntax_error",
                                            message: format!(
                                                "syntax corruption in `{incr_rel}`: {err_msg}"
                                            ),
                                            evidence: serde_json::json!({
                                                "file": incr_rel,
                                                "valid_up_to": scan.valid_up_to,
                                            }),
                                        });
                                    }
                                    if j + 1 < incr_len && scan.has_torn_tail {
                                        issues.push(PersistenceIssue {
                                            node_id: node_id.to_owned(),
                                            snap_id: Some(cp.snap_id.clone()),
                                            code: "non_final_aof_truncated",
                                            message: format!(
                                                "non-final incr AOF `{incr_rel}` has torn tail at offset {}",
                                                scan.valid_up_to
                                            ),
                                            evidence: serde_json::json!({
                                                "file": incr_rel,
                                                "valid_up_to": scan.valid_up_to,
                                                "file_len": raw_j.len(),
                                            }),
                                        });
                                    }
                                    if j + 1 == incr_len && scan.has_torn_tail {
                                        let file_sig = cp
                                            .durable_file_sha256
                                            .get(&incr_rel)
                                            .map(|h| (inode_j, raw_j.len() as u64, h.clone()));
                                        let inherited_torn = file_sig
                                            .as_ref()
                                            .is_some_and(|sig| allowed_torn_files.contains(sig));
                                        let torn_allowed = matches!(
                                            cp.crash_policy,
                                            Some(
                                                CrashPolicy::UnsyncedPrefix
                                                    | CrashPolicy::SabotageDropDurableBytes { .. }
                                            )
                                        ) || cp
                                            .inode_had_write_error
                                            .get(&inode_j)
                                            .copied()
                                            .unwrap_or(false)
                                            || inherited_torn;
                                        if torn_allowed {
                                            allow_torn_final_incr = true;
                                            if let Some(sig) = file_sig {
                                                allowed_torn_files.insert(sig);
                                            }
                                        } else {
                                            issues.push(PersistenceIssue {
                                                node_id: node_id.to_owned(),
                                                snap_id: Some(cp.snap_id.clone()),
                                                code: "final_aof_truncated",
                                                message: format!(
                                                    "final incr AOF `{incr_rel}` has unexpected torn tail at offset {}/{} (policy={:?})",
                                                    scan.valid_up_to,
                                                    raw_j.len(),
                                                    cp.crash_policy
                                                ),
                                                evidence: serde_json::json!({
                                                    "file": incr_rel,
                                                    "valid_up_to": scan.valid_up_to,
                                                    "file_len": raw_j.len(),
                                                    "crash_policy": cp.crash_policy,
                                                }),
                                            });
                                        }
                                    }

                                    replay_incr_inode_eus(
                                        inode_j,
                                        scan.valid_up_to as u64,
                                        cp_boot_id,
                                        boot_crash_surviving_eus,
                                        units,
                                        &mut predicted_state,
                                        &mut surviving_eus,
                                        custom_models,
                                    );
                                }
                            }
                        }
                    }
                }
            } else {
                // Lightweight in-memory reconstruction when no materialized snap_dir exists.
                reconstruct_aof_dir_without_disk(
                    cfg,
                    cp,
                    cp_boot_id,
                    aof_entries,
                    units,
                    states,
                    boot_start_state_idx,
                    full_sync_state_indices,
                    boot_surviving_eus,
                    boot_covered_full_syncs,
                    boot_crash_surviving_eus,
                    boot_eu_ranges,
                    snapshot_origins,
                    custom_models,
                    &mut predicted_state,
                    &mut surviving_eus,
                    &mut covered_full_syncs,
                );
            }
        } else if let Some(&legacy_ino) = root_entries.and_then(|r| r.get(&cfg.aof_filename)) {
            // Legacy single-file AOF fallback.
            let expected_sz = cp
                .durable_files
                .get(&cfg.aof_filename)
                .map(|&(_, sz)| sz)
                .unwrap_or(0);
            let valid_up_to = if let Some(dir) = &snap_dir {
                let p = dir.join(&cfg.aof_filename);
                match fs::read(&p) {
                    Ok(raw) => {
                        let scan = scan_aof_bytes(&raw);
                        if let Some(err_msg) = &scan.syntax_error {
                            issues.push(PersistenceIssue {
                                node_id: node_id.to_owned(),
                                snap_id: Some(cp.snap_id.clone()),
                                code: "aof_syntax_error",
                                message: format!(
                                    "syntax corruption in legacy AOF `{}`: {err_msg}",
                                    cfg.aof_filename
                                ),
                                evidence: serde_json::json!({ "file": cfg.aof_filename }),
                            });
                        }
                        if scan.has_torn_tail
                            && !matches!(
                                cp.crash_policy,
                                Some(
                                    CrashPolicy::UnsyncedPrefix
                                        | CrashPolicy::SabotageDropDurableBytes { .. }
                                )
                            )
                            && !cp
                                .inode_had_write_error
                                .get(&legacy_ino)
                                .copied()
                                .unwrap_or(false)
                        {
                            issues.push(PersistenceIssue {
                                node_id: node_id.to_owned(),
                                snap_id: Some(cp.snap_id.clone()),
                                code: "final_aof_truncated",
                                message: format!(
                                    "legacy AOF `{}` has unexpected torn tail at offset {}",
                                    cfg.aof_filename, scan.valid_up_to
                                ),
                                evidence: serde_json::json!({ "file": cfg.aof_filename }),
                            });
                        }
                        scan.valid_up_to as u64
                    }
                    Err(_) => expected_sz,
                }
            } else {
                expected_sz
            };
            replay_incr_inode_eus(
                legacy_ino,
                valid_up_to,
                cp_boot_id,
                boot_crash_surviving_eus,
                units,
                &mut predicted_state,
                &mut surviving_eus,
                custom_models,
            );
        }
    }

    DurableSnapshot {
        node_id: node_id.to_owned(),
        snap_id: cp.snap_id.clone(),
        crash_id: cp.crash_id,
        crash_policy: cp.crash_policy,
        t_us: cp.t_us,
        snap_dir,
        appendonly: cfg.appendonly,
        aof_dirname: cfg.aof_dirname.clone(),
        rdb_filename: cfg.rdb_filename.clone(),
        dbnum: cfg.dbnum,
        predicted_state,
        surviving_eus,
        covered_full_syncs,
        durable_files: cp.durable_files.clone(),
        has_manifest_error,
        allow_torn_final_incr,
    }
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_aof_dir_without_disk(
    cfg: &NodeConfig,
    cp: &SimDiskCheckpoint,
    cp_boot_id: u32,
    aof_entries: &BTreeMap<String, u64>,
    units: &[ExecutionUnit],
    states: &[KvState],
    boot_start_state_idx: &BTreeMap<u32, usize>,
    full_sync_state_indices: &BTreeMap<(u32, u64), usize>,
    boot_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    boot_covered_full_syncs: &BTreeMap<u32, BTreeSet<(u32, u64)>>,
    boot_crash_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    boot_eu_ranges: &BTreeMap<u32, (usize, usize)>,
    snapshot_origins: &BTreeMap<u64, SnapshotOrigin>,
    custom_models: &[&dyn CustomCommandModel],
    predicted_state: &mut KvState,
    surviving_eus: &mut BTreeSet<ExecutionUnitId>,
    covered_full_syncs: &mut BTreeSet<(u32, u64)>,
) {
    let mut base_files: Vec<(u64, &String, u64)> = Vec::new();
    let mut incr_files: Vec<(u64, &String, u64)> = Vec::new();
    for (name, &ino) in aof_entries {
        if name.starts_with("temp-") {
            continue;
        }
        if name.contains(".base.") {
            base_files.push((extract_aof_seq(name), name, ino));
        } else if name.ends_with(".incr.aof") {
            incr_files.push((extract_aof_seq(name), name, ino));
        }
    }
    base_files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    incr_files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

    if let Some(&(_, _, inode_b)) = base_files.last() {
        if let Some(origin) = snapshot_origins.get(&inode_b) {
            let (st, eus, fs_cov) = state_and_eus_at(
                origin.boot_id,
                origin.cut_seq,
                cfg.dbnum,
                units,
                states,
                boot_start_state_idx,
                full_sync_state_indices,
                boot_surviving_eus,
                boot_covered_full_syncs,
                boot_eu_ranges,
            );
            *predicted_state = st;
            *surviving_eus = eus;
            *covered_full_syncs = fs_cov;
        }
    }

    for (_, name, inode_j) in incr_files {
        let rel = format!("{}/{}", cfg.aof_dirname, name);
        let sz = cp.durable_files.get(&rel).map_or(0, |&(_, s)| s);
        replay_incr_inode_eus(
            inode_j,
            sz,
            cp_boot_id,
            boot_crash_surviving_eus,
            units,
            predicted_state,
            surviving_eus,
            custom_models,
        );
    }
}

fn extract_aof_seq(name: &str) -> u64 {
    for part in name.split('.') {
        if let Ok(n) = part.parse::<u64>() {
            return n;
        }
    }
    0
}

pub(super) struct PreWriteInternalDeletes {
    pub(super) keys: BTreeSet<(DbId, Vec<u8>)>,
    pub(super) hash_fields: BTreeSet<(DbId, Vec<u8>, Vec<u8>)>,
}

pub(super) fn collect_boot_pre_write_internal_deletes(eus: &[RawEu]) -> PreWriteInternalDeletes {
    let mut keep_keys = BTreeSet::new();
    let mut keep_hash_fields = BTreeSet::new();
    // Whole keys touched by any non-internal mutation (including hash-field commands, which
    // call `lookupKeyWrite` -> `expireIfNeeded` on the parent key before executing, so a
    // pre-boot expired whole-key entry cannot survive past them).
    let mut touched_non_internal_keys: BTreeSet<(DbId, Vec<u8>)> = BTreeSet::new();
    // Whole keys mutated at key level (excluding hash-field-only commands and source keys
    // of read-only copy sources, which do not invalidate sibling pre-boot expired hash fields).
    let mut touched_non_internal_whole_keys: BTreeSet<(DbId, Vec<u8>)> = BTreeSet::new();
    let mut touched_non_internal_fields: BTreeSet<(DbId, Vec<u8>, Vec<u8>)> = BTreeSet::new();
    let mut flushed_dbs = BTreeSet::new();
    let mut flushed_all = false;
    for eu in eus {
        for sub in &eu.records {
            let Some(cmd) = sub.argv.first().and_then(ByteStr::as_str) else {
                continue;
            };
            if sub.cause == MutateCause::Internal {
                if (cmd.eq_ignore_ascii_case("DEL") || cmd.eq_ignore_ascii_case("UNLINK"))
                    && sub.argv.len() >= 2
                {
                    for k in &sub.argv[1..] {
                        let key = k.as_bytes().to_vec();
                        if !flushed_all
                            && !flushed_dbs.contains(&sub.db)
                            && !touched_non_internal_keys.contains(&(sub.db, key.clone()))
                        {
                            keep_keys.insert((sub.db, key));
                        }
                    }
                } else if cmd.eq_ignore_ascii_case("HDEL") && sub.argv.len() >= 3 {
                    let key = sub.argv[1].as_bytes().to_vec();
                    if !flushed_all
                        && !flushed_dbs.contains(&sub.db)
                        && !touched_non_internal_whole_keys.contains(&(sub.db, key.clone()))
                    {
                        for f in &sub.argv[2..] {
                            let fb = f.as_bytes().to_vec();
                            if !touched_non_internal_fields.contains(&(
                                sub.db,
                                key.clone(),
                                fb.clone(),
                            )) {
                                keep_hash_fields.insert((sub.db, key.clone(), fb));
                            }
                        }
                    }
                }
            } else if cmd.eq_ignore_ascii_case("FLUSHALL") || cmd.eq_ignore_ascii_case("SWAPDB") {
                flushed_all = true;
            } else if cmd.eq_ignore_ascii_case("FLUSHDB") {
                flushed_dbs.insert(sub.db);
            } else if sub.argv.len() >= 2 {
                let key = sub.argv[1].as_bytes().to_vec();
                let upper = cmd.to_ascii_uppercase();
                let args = &sub.argv[1..];
                if is_hash_field_write_cmd(&upper) {
                    touched_non_internal_keys.insert((sub.db, key.clone()));
                    for f in extract_hash_fields(&upper, args) {
                        touched_non_internal_fields.insert((sub.db, key.clone(), f.to_vec()));
                    }
                } else if upper == "SORT" {
                    touched_non_internal_keys.insert((sub.db, key));
                    if let Some(dst_key) = parse_sort_store_dst(args) {
                        touched_non_internal_keys.insert((sub.db, dst_key.clone()));
                        touched_non_internal_whole_keys.insert((sub.db, dst_key));
                    }
                } else {
                    match extract_touched_db_keys(sub.db, &upper, args) {
                        TouchedDbKeys::Keys(keys) => {
                            for dk in keys {
                                touched_non_internal_keys.insert(dk);
                            }
                        }
                        TouchedDbKeys::AllKeysInDb(d) => {
                            flushed_dbs.insert(d);
                        }
                        TouchedDbKeys::AllDbs => {
                            flushed_all = true;
                        }
                        TouchedDbKeys::Unknown => {
                            touched_non_internal_keys.insert((sub.db, key.clone()));
                        }
                        TouchedDbKeys::None => {}
                    }
                    match extract_written_db_keys(sub.db, &upper, args) {
                        WrittenDbKeys::Keys(keys) => {
                            for dk in keys {
                                touched_non_internal_whole_keys.insert(dk);
                            }
                        }
                        WrittenDbKeys::AllKeysInDb(d) => {
                            flushed_dbs.insert(d);
                        }
                        WrittenDbKeys::AllDbs | WrittenDbKeys::SwapDb(_, _) => {
                            flushed_all = true;
                        }
                        WrittenDbKeys::Unknown => {
                            touched_non_internal_whole_keys.insert((sub.db, key));
                        }
                        WrittenDbKeys::None => {}
                    }
                }
            }
        }
    }
    PreWriteInternalDeletes {
        keys: keep_keys,
        hash_fields: keep_hash_fields,
    }
}

pub(super) fn purge_rdb_load_expired(
    state: &mut KvState,
    wall_ms: i64,
    keep: &PreWriteInternalDeletes,
) {
    let db_count = state.dbs().len() as DbId;
    for db in 0..db_count {
        let to_remove: Vec<Vec<u8>> = state
            .db(db)
            .map(|table| {
                table
                    .entries()
                    .iter()
                    .filter(|(k, e)| {
                        e.expire_at_ms.is_some_and(|exp| exp < wall_ms)
                            && !keep.keys.contains(&(db, (*k).clone()))
                    })
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        for k in to_remove {
            state.remove_entry(db, &k);
        }

        // Mirror `rdb.c:2449-2465, 2567-2583, 2604-2608`: on non-preamble primary RDB load,
        // Valkey skips expired hash fields (`itemexpiry < now`) and drops the hash key if all
        // fields were skipped (`RDB_LOAD_ERR_ALL_ITEMS_EXPIRED`).
        let hash_keys: Vec<Vec<u8>> = state
            .db(db)
            .map(|table| {
                table
                    .entries()
                    .iter()
                    .filter(|(_, e)| matches!(e.value, KvValue::Hash(_)))
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        for k in hash_keys {
            let emptied = if let Some(KvValue::Hash(h)) = state
                .db_mut(db)
                .and_then(|t| t.get_mut(&k))
                .map(|e| &mut e.value)
            {
                let expired_fields: Vec<Vec<u8>> = h
                    .fields()
                    .iter()
                    .filter(|(f, fe)| {
                        fe.expire_at_ms.is_some_and(|exp| exp < wall_ms)
                            && !keep.hash_fields.contains(&(db, k.clone(), (*f).clone()))
                    })
                    .map(|(f, _)| f.clone())
                    .collect();
                for f in expired_fields {
                    h.remove(&f);
                }
                h.is_empty()
            } else {
                false
            };
            if emptied {
                state.remove_entry(db, &k);
            }
        }
    }
}

pub(super) fn compute_sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn verify_snapshot_file_sha256s(
    node_id: &str,
    cp: &SimDiskCheckpoint,
    snap_dir: &std::path::Path,
    issues: &mut Vec<PersistenceIssue>,
) {
    for (rel_path, expected_sha) in &cp.durable_file_sha256 {
        if expected_sha.len() != 64 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let disk_path = snap_dir.join(rel_path);
        let Ok(raw) = fs::read(&disk_path) else {
            continue;
        };
        let actual_sha = compute_sha256_hex(&raw);
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            issues.push(PersistenceIssue {
                node_id: node_id.to_owned(),
                snap_id: Some(cp.snap_id.clone()),
                code: "snapshot_file_sha256_mismatch",
                message: format!(
                    "materialized snapshot file `{rel_path}` SHA-256 `{actual_sha}` != simdisk `{expected_sha}`"
                ),
                evidence: serde_json::json!({
                    "file": rel_path,
                    "actual_sha256": actual_sha,
                    "expected_sha256": expected_sha,
                }),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn replay_incr_inode_eus(
    inode_j: u64,
    valid_up_to: u64,
    cp_boot_id: u32,
    boot_crash_surviving_eus: &BTreeMap<u32, BTreeSet<ExecutionUnitId>>,
    units: &[ExecutionUnit],
    predicted_state: &mut KvState,
    surviving_eus: &mut BTreeSet<ExecutionUnitId>,
    custom_models: &[&dyn CustomCommandModel],
) {
    // Finding #2: never resurrect crash-discarded EUs from earlier boots when a rebooted
    // server reopens the same `.incr.aof` inode at its post-crash size and appends past the
    // discarded offsets.
    let mut matching: Vec<&ExecutionUnit> = units
        .iter()
        .filter(|eu| {
            eu.id.boot_id <= cp_boot_id
                && eu.aof_inode == Some(inode_j)
                && eu.aof.as_ref().is_some_and(|a| a.end_off <= valid_up_to)
                && (eu.id.boot_id..cp_boot_id).all(|b| {
                    boot_crash_surviving_eus
                        .get(&b)
                        .is_none_or(|surv| surv.contains(&eu.id))
                })
        })
        .collect();
    matching.sort_by_key(|eu| (eu.id.boot_id, eu.id.eu_idx));

    for eu in matching {
        if surviving_eus.contains(&eu.id) {
            continue;
        }
        for sub in &eu.records {
            let _ = apply_propagated_argv(
                predicted_state,
                sub.db,
                &sub.argv,
                eu.wall_ms,
                custom_models,
            );
        }
        surviving_eus.insert(eu.id.clone());
    }
}
