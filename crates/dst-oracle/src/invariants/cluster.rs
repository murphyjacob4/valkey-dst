// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Stock Valkey Cluster invariants (Series 3):
//!
//! 1. [`ClusterConfigDurability`]: verifies `nodes.conf` structural integrity on disk,
//!    actual `simdisk` durability of synchronous `do_fsync=true` saves, and monotonicity of
//!    `myself_id`, `current_epoch`, and `config_epoch` across crashes and reboots.
//! 2. [`ClusterSlotConsistency`]: verifies absence of same-epoch split-brain slot ownership,
//!    post-quiesce disjoint full coverage of all 16,384 hash slots across active primaries,
//!    and absence of orphaned unowned-slot keys on primaries after quiesce.
//! 3. [`SlotMigrationIntegrity`]: verifies structural integrity of `cause=slot_import`
//!    mutations, end-to-end survival of acknowledged durable keys across `CLUSTER MIGRATESLOTS`
//!    ownership handovers, and cleanup of aborted/crashed slot imports after quiesce.

use crate::durability::{ClusterConfigRecord, NodeTimeline};
use crate::kv_model::{key_hash_slot, KvState, SlotId};
use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use crate::snapshot_verifier::{ObservedNodesConf, SnapshotCheckStage};
use dst_schema::{ByteStr, ClientOutcome, MutateCause, NodeRole, TopologyMode};
use std::collections::{BTreeMap, BTreeSet};

const CLUSTER_SLOTS: usize = 16_384;

/// Expands `(start, end)` slot ranges into a boolean ownership bitmap.
fn expand_slot_ranges(ranges: &[(u16, u16)]) -> [bool; CLUSTER_SLOTS] {
    let mut owned = [false; CLUSTER_SLOTS];
    for &(lo, hi) in ranges {
        let start = lo as usize;
        let end = (hi as usize).min(CLUSTER_SLOTS - 1);
        for slot in &mut owned[start..=end] {
            *slot = true;
        }
    }
    owned
}

fn slot_in_ranges(slot: SlotId, ranges: &[(u16, u16)]) -> bool {
    ranges.iter().any(|&(lo, hi)| slot >= lo && slot <= hi)
}

fn node_cluster_config_file(ctx: &CheckContext<'_>, node_id: &str) -> String {
    ctx.schedule
        .topology
        .nodes
        .iter()
        .find(|n| n.node_id == node_id)
        .and_then(|n| {
            n.valkey_config
                .iter()
                .find(|(k, v)| k.eq_ignore_ascii_case("cluster-config-file") && !v.is_empty())
                .and_then(|(_, v)| v.last())
                .map(|s| s.trim_start_matches("./").to_owned())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "nodes.conf".to_owned())
}

fn find_outcome_nodes_conf<'a>(
    ctx: &'a CheckContext<'_>,
    node_id: &str,
    snap_id: &str,
) -> Option<&'a ObservedNodesConf> {
    ctx.snapshot_outcomes
        .iter()
        .find(|o| o.node_id == node_id && o.snap_id == snap_id)
        .and_then(|o| o.nodes_conf.as_ref())
}

// ---------------------------------------------------------------------------
// 1. ClusterConfigDurability
// ---------------------------------------------------------------------------

/// Verifies `nodes.conf` crash durability and epoch/identity monotonicity.
pub struct ClusterConfigDurability;

impl Invariant for ClusterConfigDurability {
    fn name(&self) -> &'static str {
        "ClusterConfigDurability"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        ctx.schedule.topology.mode == TopologyMode::Cluster
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        // 1. Any Stage 1 `nodes.conf` parse/truncation error is a direct durability violation.
        for outcome in ctx.snapshot_outcomes {
            for issue in &outcome.issues {
                if issue.stage == SnapshotCheckStage::NodesConfParse {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "corrupt or truncated nodes.conf on `{}` snapshot `{}`: {}",
                            outcome.node_id, outcome.snap_id, issue.message
                        ),
                        node_id: Some(outcome.node_id.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "snap_id": outcome.snap_id,
                            "path": issue.path,
                            "detail": issue.detail,
                        }),
                    });
                }
            }
        }

        let has_simdisk = !ctx.disk_events.is_empty();
        for (node_id, timeline) in ctx.nodes {
            let nc_file = node_cluster_config_file(ctx, node_id);

            // 2. Every synchronous `clusterSaveConfig(false, true)` must actually reach durable
            //    storage on `simdisk` (`durable_us <= cc.t_us`).
            if has_simdisk {
                for cc in &timeline.cluster_configs {
                    if !cc.use_bio && cc.do_fsync && cc.durable_us.is_none_or(|dt| dt > cc.t_us) {
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "node `{node_id}` boot {} emitted synchronous do_fsync=true cluster_config (current_epoch={}, config_epoch={}) without durable simdisk fsync+fsync_dir",
                                cc.boot_id, cc.current_epoch, cc.config_epoch
                            ),
                            node_id: Some(node_id.clone()),
                            op_id: None,
                            eu_id: None,
                            evidence: serde_json::json!({
                                "boot_id": cc.boot_id,
                                "seq": cc.seq,
                                "t_us": cc.t_us,
                                "durable_us": cc.durable_us,
                                "current_epoch": cc.current_epoch,
                                "config_epoch": cc.config_epoch,
                                "nodes_conf": nc_file,
                            }),
                        });
                    }
                }
            }

            // 3. Monotonicity across crash/final snapshots and reboots.
            //    Track the highest durable `(myself_id, current_epoch, config_epoch)` watermark
            //    committed before each snapshot / reboot.
            for snap in &timeline.snapshots {
                let promised: Vec<&ClusterConfigRecord> = timeline
                    .cluster_configs
                    .iter()
                    .filter(|cc| {
                        cc.t_us <= snap.t_us
                            && ((!cc.use_bio && cc.do_fsync)
                                || cc.durable_us.is_some_and(|dt| dt <= snap.t_us))
                    })
                    .collect();
                if promised.is_empty() {
                    continue;
                }

                let expected_myself = &promised[0].myself_id;
                let max_cur_epoch = promised
                    .iter()
                    .map(|cc| cc.current_epoch)
                    .max()
                    .unwrap_or(0);
                // Valkey intentionally resets `replica.configEpoch = 0` on `nodes.conf` reload
                // (`cluster_legacy.c:992`), so `configEpoch` monotonicity applies to Primary saves.
                let max_primary_cfg_epoch = promised
                    .iter()
                    .filter(|cc| cc.role == NodeRole::Primary)
                    .map(|cc| cc.config_epoch)
                    .max()
                    .unwrap_or(0);

                if has_simdisk && !snap.durable_files.contains_key(&nc_file) {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "durable `{nc_file}` missing on `{node_id}` snapshot `{}` after durable cluster_config save",
                            snap.snap_id
                        ),
                        node_id: Some(node_id.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "snap_id": snap.snap_id,
                            "snap_t_us": snap.t_us,
                            "expected_myself_id": expected_myself,
                            "expected_min_current_epoch": max_cur_epoch,
                            "expected_min_config_epoch": max_primary_cfg_epoch,
                        }),
                    });
                    continue;
                }

                if let Some(obs_nc) = find_outcome_nodes_conf(ctx, node_id, &snap.snap_id) {
                    if obs_nc.myself_id != *expected_myself {
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "node `{node_id}` snapshot `{}` myself_id changed from `{expected_myself}` to `{}`",
                                snap.snap_id, obs_nc.myself_id
                            ),
                            node_id: Some(node_id.clone()),
                            op_id: None,
                            eu_id: None,
                            evidence: serde_json::json!({
                                "snap_id": snap.snap_id,
                                "expected_myself_id": expected_myself,
                                "observed_myself_id": obs_nc.myself_id,
                            }),
                        });
                    }
                    if obs_nc.current_epoch < max_cur_epoch {
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "node `{node_id}` snapshot `{}` currentEpoch regressed from durable {max_cur_epoch} to {}",
                                snap.snap_id, obs_nc.current_epoch
                            ),
                            node_id: Some(node_id.clone()),
                            op_id: None,
                            eu_id: None,
                            evidence: serde_json::json!({
                                "snap_id": snap.snap_id,
                                "expected_min_current_epoch": max_cur_epoch,
                                "observed_current_epoch": obs_nc.current_epoch,
                            }),
                        });
                    }
                    if obs_nc.role == NodeRole::Primary
                        && obs_nc.config_epoch < max_primary_cfg_epoch
                    {
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "node `{node_id}` snapshot `{}` configEpoch regressed from durable {max_primary_cfg_epoch} to {}",
                                snap.snap_id, obs_nc.config_epoch
                            ),
                            node_id: Some(node_id.clone()),
                            op_id: None,
                            eu_id: None,
                            evidence: serde_json::json!({
                                "snap_id": snap.snap_id,
                                "expected_min_config_epoch": max_primary_cfg_epoch,
                                "observed_config_epoch": obs_nc.config_epoch,
                            }),
                        });
                    }
                }
            }

            // 4. Across reboots, the first `cluster_config` loaded on boot `b > 1` must not
            //    regress `myself_id`, `current_epoch`, or (for Primary boots) `config_epoch`
            //    below any prior boot's durable save.
            let mut prev_durable_myself: Option<String> = None;
            let mut prev_durable_cur_epoch: u64 = 0;
            let mut prev_durable_primary_cfg_epoch: u64 = 0;

            let mut by_boot: BTreeMap<u32, Vec<&ClusterConfigRecord>> = BTreeMap::new();
            for cc in &timeline.cluster_configs {
                by_boot.entry(cc.boot_id).or_default().push(cc);
            }
            for (boot_id, recs) in by_boot {
                if let Some(first) = recs.first() {
                    if let Some(ref exp_id) = prev_durable_myself {
                        if first.myself_id != *exp_id {
                            out.emit(Violation {
                                invariant: self.name(),
                                category: self.category(),
                                message: format!(
                                    "node `{node_id}` boot {boot_id} reloaded myself_id `{}` != prior durable `{exp_id}`",
                                    first.myself_id
                                ),
                                node_id: Some(node_id.clone()),
                                op_id: None,
                                eu_id: None,
                                evidence: serde_json::json!({
                                    "boot_id": boot_id,
                                    "expected_myself_id": exp_id,
                                    "observed_myself_id": first.myself_id,
                                }),
                            });
                        }
                        if first.current_epoch < prev_durable_cur_epoch {
                            out.emit(Violation {
                                invariant: self.name(),
                                category: self.category(),
                                message: format!(
                                    "node `{node_id}` boot {boot_id} reloaded currentEpoch {} < prior durable {prev_durable_cur_epoch}",
                                    first.current_epoch
                                ),
                                node_id: Some(node_id.clone()),
                                op_id: None,
                                eu_id: None,
                                evidence: serde_json::json!({
                                    "boot_id": boot_id,
                                    "expected_min_current_epoch": prev_durable_cur_epoch,
                                    "observed_current_epoch": first.current_epoch,
                                }),
                            });
                        }
                        if first.role == NodeRole::Primary
                            && first.config_epoch < prev_durable_primary_cfg_epoch
                        {
                            out.emit(Violation {
                                invariant: self.name(),
                                category: self.category(),
                                message: format!(
                                    "node `{node_id}` boot {boot_id} reloaded configEpoch {} < prior durable {prev_durable_primary_cfg_epoch}",
                                    first.config_epoch
                                ),
                                node_id: Some(node_id.clone()),
                                op_id: None,
                                eu_id: None,
                                evidence: serde_json::json!({
                                    "boot_id": boot_id,
                                    "expected_min_config_epoch": prev_durable_primary_cfg_epoch,
                                    "observed_config_epoch": first.config_epoch,
                                }),
                            });
                        }
                    }
                }
                for cc in recs {
                    let is_durable = (!cc.use_bio && cc.do_fsync) || cc.durable_us.is_some();
                    if is_durable {
                        if prev_durable_myself.is_none() {
                            prev_durable_myself = Some(cc.myself_id.clone());
                        }
                        prev_durable_cur_epoch = prev_durable_cur_epoch.max(cc.current_epoch);
                        if cc.role == NodeRole::Primary {
                            prev_durable_primary_cfg_epoch =
                                prev_durable_primary_cfg_epoch.max(cc.config_epoch);
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. ClusterSlotConsistency
// ---------------------------------------------------------------------------

/// Verifies cluster slot-ownership uniqueness (no same-epoch split-brain), post-quiesce full
/// 16,384-slot coverage, and absence of orphaned unowned-slot keys on primaries.
pub struct ClusterSlotConsistency;

impl Invariant for ClusterSlotConsistency {
    fn name(&self) -> &'static str {
        "ClusterSlotConsistency"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        ctx.schedule.topology.mode == TopologyMode::Cluster
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        // 1. No two distinct primaries may ever claim the same slot at the same `config_epoch > 0`.
        //    Map `(config_epoch, slot) -> (myself_id, node_id)`.
        let mut epoch_slot_owner: BTreeMap<(u64, u16), (String, String)> = BTreeMap::new();
        let mut reported_pairs: BTreeSet<(u64, String, String)> = BTreeSet::new();

        for (node_id, timeline) in ctx.nodes {
            for cc in &timeline.cluster_configs {
                if cc.role != NodeRole::Primary || cc.config_epoch == 0 {
                    continue;
                }
                for &(lo, hi) in &cc.owned_slots {
                    let end = hi.min((CLUSTER_SLOTS - 1) as u16);
                    for slot in lo..=end {
                        if let Some((prev_cid, prev_nid)) =
                            epoch_slot_owner.get(&(cc.config_epoch, slot))
                        {
                            if prev_cid != &cc.myself_id {
                                let pair = if prev_nid <= node_id {
                                    (cc.config_epoch, prev_nid.clone(), node_id.clone())
                                } else {
                                    (cc.config_epoch, node_id.clone(), prev_nid.clone())
                                };
                                if reported_pairs.insert(pair) {
                                    out.emit(Violation {
                                        invariant: self.name(),
                                        category: self.category(),
                                        message: format!(
                                            "split-brain slot ownership at config_epoch={}: both `{prev_nid}` ({prev_cid}) and `{node_id}` ({}) claim slot {slot}",
                                            cc.config_epoch, cc.myself_id
                                        ),
                                        node_id: Some(node_id.clone()),
                                        op_id: None,
                                        eu_id: None,
                                        evidence: serde_json::json!({
                                            "config_epoch": cc.config_epoch,
                                            "slot": slot,
                                            "node_a": prev_nid,
                                            "cluster_id_a": prev_cid,
                                            "node_b": node_id,
                                            "cluster_id_b": cc.myself_id,
                                        }),
                                    });
                                }
                            }
                        } else {
                            epoch_slot_owner.insert(
                                (cc.config_epoch, slot),
                                (cc.myself_id.clone(), node_id.clone()),
                            );
                        }
                    }
                }
            }
        }

        // 2 & 3. Post-quiesce disjoint full 16,384-slot coverage and no orphaned keys on primaries.
        if ctx.schedule.quiesce.no_quiesce {
            return;
        }

        // Gather each node's final view (prefer latest ClusterConfigRecord if newer than final
        // snapshot, or final snapshot's parsed ObservedNodesConf).
        struct FinalNodeView {
            node_id: String,
            role: NodeRole,
            config_epoch: u64,
            owned_slots: Vec<(u16, u16)>,
            has_active_import: bool,
        }

        let mut final_views: Vec<FinalNodeView> = Vec::new();
        for (node_id, timeline) in ctx.nodes {
            let obs_final = find_outcome_nodes_conf(ctx, node_id, "final");
            let latest_cc = timeline.cluster_configs.last();
            match (obs_final, latest_cc) {
                (Some(nc), Some(cc)) => {
                    // Use whichever reflects the higher epoch (or `nc` on tie, as it's on disk).
                    if cc.config_epoch > nc.config_epoch || cc.current_epoch > nc.current_epoch {
                        final_views.push(FinalNodeView {
                            node_id: node_id.clone(),
                            role: cc.role,
                            config_epoch: cc.config_epoch,
                            owned_slots: cc.owned_slots.clone(),
                            has_active_import: !cc.importing_slots.is_empty(),
                        });
                    } else {
                        final_views.push(FinalNodeView {
                            node_id: node_id.clone(),
                            role: nc.role,
                            config_epoch: nc.config_epoch,
                            owned_slots: nc.owned_slots.clone(),
                            has_active_import: !cc.importing_slots.is_empty(),
                        });
                    }
                }
                (Some(nc), None) => {
                    final_views.push(FinalNodeView {
                        node_id: node_id.clone(),
                        role: nc.role,
                        config_epoch: nc.config_epoch,
                        owned_slots: nc.owned_slots.clone(),
                        has_active_import: false,
                    });
                }
                (None, Some(cc)) => {
                    final_views.push(FinalNodeView {
                        node_id: node_id.clone(),
                        role: cc.role,
                        config_epoch: cc.config_epoch,
                        owned_slots: cc.owned_slots.clone(),
                        has_active_import: !cc.importing_slots.is_empty(),
                    });
                }
                (None, None) => {}
            }
        }

        if final_views.is_empty() {
            return;
        }

        let mut slot_owners: Vec<Vec<(String, u64)>> = vec![Vec::new(); CLUSTER_SLOTS];
        for view in &final_views {
            if view.role != NodeRole::Primary {
                continue;
            }
            for &(lo, hi) in &view.owned_slots {
                let end = hi.min((CLUSTER_SLOTS - 1) as u16);
                for slot in lo..=end {
                    slot_owners[slot as usize].push((view.node_id.clone(), view.config_epoch));
                }
            }
        }

        let mut overlapping_slots: Vec<usize> = Vec::new();
        let mut uncovered_slots: Vec<usize> = Vec::new();
        for (slot, owners) in slot_owners.iter().enumerate() {
            if owners.len() > 1 {
                overlapping_slots.push(slot);
            } else if owners.is_empty() {
                uncovered_slots.push(slot);
            }
        }

        if !overlapping_slots.is_empty() {
            let sample_slot = overlapping_slots[0];
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!(
                    "post-quiesce overlapping slot ownership across {} slot(s) (e.g. slot {sample_slot} claimed by {:?})",
                    overlapping_slots.len(),
                    slot_owners[sample_slot]
                ),
                node_id: None,
                op_id: None,
                eu_id: None,
                evidence: serde_json::json!({
                    "overlapping_count": overlapping_slots.len(),
                    "first_slot": sample_slot,
                    "owners": slot_owners[sample_slot],
                }),
            });
        }

        if !uncovered_slots.is_empty() {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!(
                    "post-quiesce incomplete cluster slot coverage: {} of {CLUSTER_SLOTS} slots unassigned (first missing slot {})",
                    uncovered_slots.len(),
                    uncovered_slots[0]
                ),
                node_id: None,
                op_id: None,
                eu_id: None,
                evidence: serde_json::json!({
                    "uncovered_count": uncovered_slots.len(),
                    "first_uncovered_slot": uncovered_slots[0],
                }),
            });
        }

        // 3. No primary should retain orphaned keys outside its owned slots after quiesce.
        for view in &final_views {
            if view.role != NodeRole::Primary || view.has_active_import {
                continue;
            }
            let Some(timeline) = ctx.nodes.get(&view.node_id) else {
                continue;
            };
            let Some(final_state) = timeline
                .snapshots
                .iter()
                .find(|s| s.snap_id == "final")
                .map(|s| &s.predicted_state)
                .or_else(|| timeline.states.last())
            else {
                continue;
            };
            let owned_bitmap = expand_slot_ranges(&view.owned_slots);
            let mut orphaned_keys: Vec<(u16, String)> = Vec::new();
            if let Some(db0) = final_state.db(0) {
                for key in db0.entries().keys() {
                    let slot = key_hash_slot(key);
                    if !owned_bitmap[slot as usize] {
                        orphaned_keys.push((slot, ByteStr::from(key.as_slice()).to_lossy_string()));
                        if orphaned_keys.len() >= 8 {
                            break;
                        }
                    }
                }
            }
            if !orphaned_keys.is_empty() {
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "primary `{}` retained orphaned key(s) in unowned hash slot(s) after quiesce (e.g. slot {} key `{}`)",
                        view.node_id, orphaned_keys[0].0, orphaned_keys[0].1
                    ),
                    node_id: Some(view.node_id.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "owned_slots": view.owned_slots,
                        "sample_orphaned": orphaned_keys,
                    }),
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. SlotMigrationIntegrity
// ---------------------------------------------------------------------------

/// Verifies `CLUSTER MIGRATESLOTS` handover completeness and aborted-import cleanup.
pub struct SlotMigrationIntegrity;

impl Invariant for SlotMigrationIntegrity {
    fn name(&self) -> &'static str {
        "SlotMigrationIntegrity"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn is_enabled(&self, ctx: &CheckContext<'_>) -> bool {
        ctx.schedule.topology.mode == TopologyMode::Cluster
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        // 1. Validate every `cause=slot_import` key mutation carries a valid slot.
        for (node_id, timeline) in ctx.nodes {
            for eu in &timeline.units {
                for sub in &eu.records {
                    if sub.cause != MutateCause::SlotImport {
                        continue;
                    }
                    let is_cluster_meta = sub
                        .argv
                        .first()
                        .and_then(ByteStr::as_str)
                        .is_some_and(|c| c.eq_ignore_ascii_case("CLUSTER"));
                    if !is_cluster_meta && !(0..CLUSTER_SLOTS as i32).contains(&sub.slot) {
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "node `{node_id}` boot {} seq {} emitted cause=slot_import mutation with invalid slot {}",
                                eu.id.boot_id, sub.seq, sub.slot
                            ),
                            node_id: Some(node_id.clone()),
                            op_id: None,
                            eu_id: Some(eu.id.clone()),
                            evidence: serde_json::json!({
                                "slot": sub.slot,
                                "migration_job": sub.migration_job,
                                "cmd": sub.argv.first().map(ByteStr::to_lossy_string),
                            }),
                        });
                    }
                }
            }
        }

        // 2. Detect cross-shard `CLUSTER MIGRATESLOTS` handovers:
        //    Target `B` receives `cause=slot_import` mutations for slot `s` and subsequently
        //    emits a `ClusterConfig` where `B` (as Primary) owns slot `s` while a different
        //    primary `A` (with `B` not replicating `A`) owned slot `s` before `t_handover`.
        let mut import_slots_by_node: BTreeMap<String, BTreeSet<SlotId>> = BTreeMap::new();
        for (node_id, timeline) in ctx.nodes {
            for eu in &timeline.units {
                for sub in &eu.records {
                    if sub.cause == MutateCause::SlotImport
                        && (0..CLUSTER_SLOTS as i32).contains(&sub.slot)
                    {
                        import_slots_by_node
                            .entry(node_id.clone())
                            .or_default()
                            .insert(sub.slot as SlotId);
                    }
                }
            }
        }

        // Build global timeline of primary slot ownership transitions to locate prior owner `A`.
        let mut handovers: Vec<(String, String, SlotId, u64, i64)> = Vec::new();
        for (target_id, target_tl) in ctx.nodes {
            let Some(imported_slots) = import_slots_by_node.get(target_id) else {
                continue;
            };
            let mut prev_owned = [false; CLUSTER_SLOTS];
            for cc in &target_tl.cluster_configs {
                let cur_owned = if cc.role == NodeRole::Primary {
                    expand_slot_ranges(&cc.owned_slots)
                } else {
                    [false; CLUSTER_SLOTS]
                };
                for &slot in imported_slots {
                    if cur_owned[slot as usize] && !prev_owned[slot as usize] {
                        // Find most recent distinct primary `A` that owned `slot` at a strictly
                        // lower `config_epoch` prior to `cc.t_us` (ignoring stale lower-epoch
                        // reboot reloads of an old `nodes.conf`).
                        if let Some(src_id) = find_prior_slot_owner(
                            ctx,
                            target_id,
                            &cc.myself_id,
                            slot,
                            cc.t_us,
                            cc.config_epoch,
                        ) {
                            handovers.push((src_id, target_id.clone(), slot, cc.t_us, cc.wall_ms));
                        }
                    }
                }
                prev_owned = cur_owned;
            }
        }

        // For each detected handover `(src, dst, slot, t_handover, handover_wall_ms)`, verify that
        // every acknowledged durable client write to a key in `slot` that was still live on `src`
        // right before handover arrived on `dst` (unless expired by TTL or overwritten/deleted on `dst`).
        let mut checked_handover_keys: BTreeSet<(String, String, SlotId, Vec<u8>)> =
            BTreeSet::new();
        for (src_id, dst_id, slot, t_handover, handover_wall_ms) in &handovers {
            let (Some(src_tl), Some(dst_tl)) = (ctx.nodes.get(src_id), ctx.nodes.get(dst_id))
            else {
                continue;
            };
            let Some(src_state) = state_at_or_before(src_tl, *t_handover) else {
                continue;
            };
            let Some(dst_state) = state_at_or_after_handover(dst_tl, *t_handover) else {
                continue;
            };

            for op in ctx.client_ops {
                if op.outcome != ClientOutcome::Ok || op.target_node != *src_id {
                    continue;
                }
                let comp_us = op.complete_us.unwrap_or(op.invoke_us);
                if comp_us > *t_handover {
                    continue;
                }
                let Some(eu_id) = ctx.matched_eu(op.op_id) else {
                    continue;
                };
                if eu_id.node_id != *src_id {
                    continue;
                }
                let Some(eu) = src_tl.unit(&eu_id) else {
                    continue;
                };
                let must_be_durable = (eu.appendonly_on && eu.appendfsync_mode == "always")
                    || eu.durable_us.is_some_and(|dt| dt <= comp_us);
                if !must_be_durable {
                    continue;
                }
                for (db, key) in &eu.touched_keys {
                    if *db != 0 || key_hash_slot(key) != *slot {
                        continue;
                    }
                    let Some(src_entry) = src_state.get(0, key) else {
                        // Key was already deleted or expired on source prior to handover.
                        continue;
                    };
                    if src_entry
                        .expire_at_ms
                        .is_some_and(|exp| exp <= handover_wall_ms.saturating_add(5_000))
                    {
                        continue;
                    }
                    let dst_entry = dst_state.get(0, key);
                    if dst_entry.is_some_and(|de| de.value == src_entry.value) {
                        continue;
                    }
                    // Also allow if `dst` already received a subsequent client/internal write/del/expire
                    // on `key` at or after `eu.t_us` (e.g., immediate client write/DEL right after handover).
                    let dst_had_post_key_op = dst_tl.units.iter().any(|u| {
                        u.t_us >= eu.t_us
                            && u.cause != MutateCause::SlotImport
                            && u.touched_keys.iter().any(|(d, k)| *d == 0 && k == key)
                    });
                    if dst_had_post_key_op {
                        continue;
                    }
                    if !checked_handover_keys.insert((
                        src_id.clone(),
                        dst_id.clone(),
                        *slot,
                        key.clone(),
                    )) {
                        continue;
                    }
                    let reason = if dst_entry.is_none() {
                        "missing_on_target"
                    } else {
                        "value_mismatch_on_target"
                    };
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "acknowledged durable key `{}` in migrated slot {slot} was live on `{src_id}` before handover at {t_handover}us but {reason} `{dst_id}` after handover",
                            ByteStr::from(key.as_slice()).to_lossy_string()
                        ),
                        node_id: Some(dst_id.clone()),
                        op_id: Some(op.op_id),
                        eu_id: Some(eu_id.clone()),
                        evidence: serde_json::json!({
                            "reason": reason,
                            "source_node": src_id,
                            "target_node": dst_id,
                            "slot": slot,
                            "handover_t_us": t_handover,
                            "key": ByteStr::from(key.as_slice()),
                        }),
                    });
                }
            }
        }

        // 3. Aborted slot-import cleanup: if a node received `cause=slot_import` mutations for
        //    slot `s`, never became primary owner of `s`, and is not a replica of `s`'s final
        //    owner, its final post-quiesce snapshot must not retain stale keys in slot `s`.
        if ctx.schedule.quiesce.no_quiesce {
            return;
        }
        for (node_id, imported_slots) in &import_slots_by_node {
            let Some(timeline) = ctx.nodes.get(node_id) else {
                continue;
            };
            let Some(last_cc) = timeline.cluster_configs.last() else {
                continue;
            };
            if last_cc.role != NodeRole::Primary {
                continue;
            }
            let Some(final_state) = timeline
                .snapshots
                .iter()
                .find(|s| s.snap_id == "final")
                .map(|s| &s.predicted_state)
                .or_else(|| timeline.states.last())
            else {
                continue;
            };
            for &slot in imported_slots {
                if slot_in_ranges(slot, &last_cc.owned_slots)
                    || last_cc.importing_slots.iter().any(|(s, _)| *s == slot)
                {
                    continue;
                }
                let leaked: Vec<String> = final_state
                    .db(0)
                    .map(|db0| {
                        db0.entries()
                            .keys()
                            .filter(|k| key_hash_slot(k) == slot)
                            .take(4)
                            .map(|k| ByteStr::from(k.as_slice()).to_lossy_string())
                            .collect()
                    })
                    .unwrap_or_default();
                if !leaked.is_empty() {
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "node `{node_id}` retained {} leaked key(s) from aborted slot {slot} import after quiesce (e.g. `{}`)",
                            leaked.len(),
                            leaked[0]
                        ),
                        node_id: Some(node_id.clone()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "slot": slot,
                            "sample_keys": leaked,
                        }),
                    });
                }
            }
        }
    }
}

fn find_prior_slot_owner(
    ctx: &CheckContext<'_>,
    target_node_id: &str,
    target_myself_id: &str,
    slot: SlotId,
    before_t_us: u64,
    target_config_epoch: u64,
) -> Option<String> {
    let mut best: Option<(u64, u64, String)> = None;
    for (nid, tl) in ctx.nodes {
        if nid == target_node_id {
            continue;
        }
        for cc in &tl.cluster_configs {
            if cc.t_us > before_t_us
                || cc.role != NodeRole::Primary
                || cc.myself_id == target_myself_id
            {
                continue;
            }
            if slot_in_ranges(slot, &cc.owned_slots) {
                let key = (cc.config_epoch, cc.t_us);
                if best.as_ref().is_none_or(|(be, bt, _)| key > (*be, *bt)) {
                    best = Some((cc.config_epoch, cc.t_us, nid.clone()));
                }
            }
        }
    }
    best.and_then(|(prior_epoch, _, nid)| {
        if target_config_epoch > prior_epoch {
            Some(nid)
        } else {
            None
        }
    })
}

fn state_at_or_before(tl: &NodeTimeline, t_us: u64) -> Option<&KvState> {
    // Pick the last state strictly before any post-handover internal `delKeysInSlot` cleanup.
    let mut best_idx = 0usize;
    for eu in &tl.units {
        if eu.t_us <= t_us {
            best_idx = eu.timeline_idx;
        }
    }
    tl.states.get(best_idx)
}

fn state_at_or_after_handover(tl: &NodeTimeline, t_us: u64) -> Option<&KvState> {
    // Include all `slot_import` units completed up through `t_us`.
    let mut best_idx = 0usize;
    for eu in &tl.units {
        if eu.t_us <= t_us {
            best_idx = eu.timeline_idx;
        }
    }
    tl.states.get(best_idx)
}
