// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Dynamic pairwise ($k=2$) interaction coverage reporting across swarm-generated seeds.
//!
//! Automatically computes pairs across universal structural axes
//! (`persistence_mode`, `io_threads`, `bg_op`, `eviction_mode`, `fault_class`),
//! `topology_layout` (when multiple layouts are configured), and every profile
//! `config_axis` with `track_in_matrix: true`.

use crate::generator::{generate_run, EVICTION_MODES};
use crate::profile::{
    effective_fault_classes, effective_io_threads, effective_persistence_modes, validate_profile,
};
use crate::profile_schema::{ConditionExpr, ConfigAxisSpec, ConfigAxisStage};
use crate::{
    FaultClass, FeatureWorkloadProfile, GenOptions, PairwiseMatrixReport, PersistenceMode,
};
use dst_schema::TopologyMode;
use std::collections::{BTreeMap, BTreeSet};

fn persistence_label(mode: PersistenceMode) -> &'static str {
    match mode {
        PersistenceMode::AofAlways => "aof_always",
        PersistenceMode::AofEverysec => "aof_everysec",
        PersistenceMode::RdbOnly => "rdb_only",
        PersistenceMode::HybridAofRdb => "hybrid_aof_rdb",
        PersistenceMode::DynamicToggle => "dynamic_toggle",
    }
}

fn fault_class_label(fc: FaultClass) -> &'static str {
    match fc {
        FaultClass::DiskStall => "disk_stall",
        FaultClass::DiskDelay => "disk_delay",
        FaultClass::DiskErrno => "disk_errno",
        FaultClass::CrashDrop => "crash_drop",
        FaultClass::CrashLand => "crash_land",
        FaultClass::CrashUnsyncedPrefix => "crash_unsynced_prefix",
        FaultClass::ProcessPause => "process_pause",
        FaultClass::ClockJump => "clock_jump",
        FaultClass::ClockSkew => "clock_skew",
        FaultClass::AdminReconfig => "admin_reconfig",
        FaultClass::BackgroundSave => "background_save",
        FaultClass::BackgroundRewrite => "background_rewrite",
        FaultClass::ClientChurn => "client_churn",
        FaultClass::RecoveryIoError => "recovery_io_error",
        FaultClass::PartitionSym => "partition_sym",
        FaultClass::PartitionAsym => "partition_asym",
        FaultClass::ForceFullresync => "force_fullresync",
        FaultClass::RolePromotion => "role_promotion",
        FaultClass::SlotMigration => "slot_migration",
        FaultClass::SocketIoFault => "socket_io_fault",
    }
}

fn pair_key(lhs_dim: &str, lhs_val: &str, rhs_dim: &str, rhs_val: &str) -> String {
    format!("{lhs_dim}={lhs_val} x {rhs_dim}={rhs_val}")
}

fn is_valid_pm_bg(pm: PersistenceMode, bg: &str) -> bool {
    !(pm == PersistenceMode::RdbOnly && bg == "bgrewriteaof")
}

fn is_valid_pm_fc(pm: PersistenceMode, fc: FaultClass) -> bool {
    !(pm == PersistenceMode::RdbOnly && fc == FaultClass::BackgroundRewrite)
}

fn is_valid_bg_fc(bg: &str, fc: FaultClass) -> bool {
    !matches!(
        (bg, fc),
        (
            "none",
            FaultClass::BackgroundSave | FaultClass::BackgroundRewrite
        ) | ("bgsave", FaultClass::BackgroundRewrite)
            | ("bgrewriteaof", FaultClass::BackgroundSave)
    )
}

fn has_conf_override(profile: &FeatureWorkloadProfile, key: &str) -> bool {
    profile
        .server_conf_overrides
        .keys()
        .any(|k| k.eq_ignore_ascii_case(key))
}

fn has_pack(profile: &FeatureWorkloadProfile, pack: &str) -> bool {
    profile.resolved_packs.contains(pack) || profile.profile_id == pack
}

struct MatrixAxisEnv<'a> {
    profile: &'a FeatureWorkloadProfile,
    modes: &'a [TopologyMode],
    node_counts: &'a [u32],
    has_aof_mode: bool,
    has_rdb_only: bool,
    io_threads: &'a BTreeSet<u32>,
    fclasses: &'a BTreeSet<FaultClass>,
    prior_axes: &'a BTreeMap<String, BTreeSet<String>>,
}

/// Evaluates whether a `ConditionExpr` on a `config_axis` (or variant) can hold and whether it
/// can fail across the profile's reachable domain.
///
/// Returns `(can_match, can_fail)`.
fn eval_cond_reachability(cond: &ConditionExpr, env: &MatrixAxisEnv<'_>) -> (bool, bool) {
    let mut can_fail = false;

    if !cond.topology_in.is_empty() {
        let any_match = env.modes.iter().any(|m| cond.topology_in.contains(m));
        if !any_match {
            return (false, true);
        }
        if env.modes.iter().any(|m| !cond.topology_in.contains(m)) {
            can_fail = true;
        }
    }
    if let Some(min_n) = cond.min_nodes {
        if !env.node_counts.iter().any(|&n| n >= min_n) {
            return (false, true);
        }
        if env.node_counts.iter().any(|&n| n < min_n) {
            can_fail = true;
        }
    }
    if let Some(req_aof) = cond.appendonly {
        if req_aof {
            if !env.has_aof_mode {
                return (false, true);
            }
            if env.has_rdb_only {
                can_fail = true;
            }
        } else {
            if !env.has_rdb_only {
                return (false, true);
            }
            if env.has_aof_mode {
                can_fail = true;
            }
        }
    }
    if let Some(m) = cond.min_io_threads {
        if !env.io_threads.iter().any(|&n| n >= m) {
            return (false, true);
        }
        if env.io_threads.iter().any(|&n| n < m) {
            can_fail = true;
        }
    }
    if cond.require_packs.iter().any(|p| !has_pack(env.profile, p))
        || cond.forbid_packs.iter().any(|p| has_pack(env.profile, p))
    {
        return (false, true);
    }
    if cond
        .require_known_bugs
        .iter()
        .any(|b| !env.profile.allows_bug(b))
        || cond
            .forbid_known_bugs
            .iter()
            .any(|b| env.profile.allows_bug(b))
    {
        return (false, true);
    }
    for req in &cond.require_axes {
        if let Some((aid, var)) = req.split_once('=') {
            let Some(prior) = env.prior_axes.get(aid) else {
                return (false, true);
            };
            if !prior.contains(var) {
                return (false, true);
            }
            if prior.len() > 1 {
                can_fail = true;
            }
        } else {
            let Some(prior) = env.prior_axes.get(req.as_str()) else {
                return (false, true);
            };
            if !prior.iter().any(|v| v != "off") {
                return (false, true);
            }
            if prior.contains("off") {
                can_fail = true;
            }
        }
    }
    for forb in &cond.forbid_axes {
        if let Some((aid, var)) = forb.split_once('=') {
            if let Some(prior) = env.prior_axes.get(aid) {
                if prior.len() == 1 && prior.contains(var) {
                    return (false, true);
                }
                if prior.contains(var) {
                    can_fail = true;
                }
            }
        } else if let Some(prior) = env.prior_axes.get(forb.as_str()) {
            if !prior.contains("off") {
                return (false, true);
            }
            if prior.iter().any(|v| v != "off") {
                can_fail = true;
            }
        }
    }
    if cond
        .require_fault_classes
        .iter()
        .any(|fc| !env.fclasses.contains(fc))
    {
        return (false, true);
    }
    if !cond.require_fault_classes.is_empty()
        || cond
            .forbid_fault_classes
            .iter()
            .any(|fc| env.fclasses.contains(fc))
    {
        can_fail = true;
    }

    (true, can_fail)
}

fn reachable_axis_values(axis: &ConfigAxisSpec, env: &MatrixAxisEnv<'_>) -> BTreeSet<String> {
    if !axis.enabled {
        return BTreeSet::new();
    }
    if axis
        .skip_if_conf_overridden
        .iter()
        .any(|k| has_conf_override(env.profile, k))
    {
        return BTreeSet::from(["off".to_owned()]);
    }
    let mut can_be_off = axis.prob_pct < 100;
    if let Some(ref w) = axis.when {
        let (can_match, can_fail) = eval_cond_reachability(w, env);
        if !can_match {
            return BTreeSet::from(["off".to_owned()]);
        }
        can_be_off |= can_fail;
    }

    let mut vals: BTreeSet<String> = BTreeSet::new();
    let mut any_variant_reachable = false;
    let mut all_variants_conditional = true;
    if axis.prob_pct > 0 {
        for v in &axis.variants {
            if v.weight == 0 {
                continue;
            }
            if let Some(ref w) = v.when {
                let (can_match, can_fail) = eval_cond_reachability(w, env);
                if !can_match {
                    continue;
                }
                if !can_fail {
                    all_variants_conditional = false;
                }
            } else {
                all_variants_conditional = false;
            }
            any_variant_reachable = true;
            vals.insert(v.id.clone());
        }
    }
    if !any_variant_reachable || can_be_off || all_variants_conditional {
        vals.insert("off".to_owned());
    }
    vals
}

fn is_valid_pm_axis(axis: &ConfigAxisSpec, pm: PersistenceMode, val: &str) -> bool {
    if axis
        .when
        .as_ref()
        .is_some_and(|w| w.appendonly == Some(true))
    {
        if pm == PersistenceMode::RdbOnly && val != "off" {
            return false;
        }
        if pm != PersistenceMode::RdbOnly && val == "off" && axis.prob_pct >= 100 {
            return false;
        }
    }
    true
}

/// Computes $k=2$ pairwise interaction coverage across universal dimensions, multi-layout
/// `topology_layout`, and all `track_in_matrix: true` `config_axes` for `seeds`.
pub fn compute_pairwise_matrix(
    profile: &FeatureWorkloadProfile,
    seeds: &[u64],
) -> Result<PairwiseMatrixReport, String> {
    validate_profile(profile)?;

    let layouts = profile.effective_layouts();
    let layout_labels: BTreeSet<String> = layouts.iter().map(|l| l.layout.label()).collect();
    let modes: Vec<TopologyMode> = layouts.iter().map(|l| l.layout.topology_mode()).collect();
    let primary_mode = profile.primary_topology_mode();
    let has_cluster_replicas = layouts
        .iter()
        .any(|l| l.layout.cluster_shards().is_some_and(|(_, rps)| rps > 0));

    let pmodes: BTreeSet<PersistenceMode> =
        effective_persistence_modes(profile).into_iter().collect();
    let io_threads: BTreeSet<u32> = effective_io_threads(profile).into_iter().collect();
    let has_aof_mode = pmodes.iter().any(|&m| m != PersistenceMode::RdbOnly);
    let has_rdb_only = pmodes.contains(&PersistenceMode::RdbOnly);
    let eviction_modes: Vec<&str> = if profile.persistence.eviction_modes.is_empty() {
        EVICTION_MODES.to_vec()
    } else {
        profile
            .persistence
            .eviction_modes
            .iter()
            .map(String::as_str)
            .collect()
    };

    let mut fclasses: BTreeSet<FaultClass> = effective_fault_classes(profile, primary_mode)
        .into_iter()
        .collect();
    if !has_aof_mode {
        fclasses.remove(&FaultClass::BackgroundRewrite);
    }
    let has_crash_class = fclasses.iter().any(|&fc| {
        matches!(
            fc,
            FaultClass::CrashDrop | FaultClass::CrashLand | FaultClass::CrashUnsyncedPrefix
        )
    });
    if !has_crash_class {
        fclasses.remove(&FaultClass::RecoveryIoError);
    }
    if !modes.contains(&TopologyMode::Replication) {
        fclasses.remove(&FaultClass::ForceFullresync);
    }
    if !modes.contains(&TopologyMode::Cluster) {
        fclasses.remove(&FaultClass::SlotMigration);
    }
    let has_repl_or_cluster_repl = modes.contains(&TopologyMode::Replication)
        || (modes.contains(&TopologyMode::Cluster) && has_cluster_replicas);
    if !has_repl_or_cluster_repl {
        fclasses.remove(&FaultClass::RolePromotion);
    }

    let mut bg_ops: BTreeSet<&str> = BTreeSet::new();
    bg_ops.insert("none");
    if fclasses.contains(&FaultClass::BackgroundSave) {
        bg_ops.insert("bgsave");
    }
    if fclasses.contains(&FaultClass::BackgroundRewrite) && has_aof_mode {
        bg_ops.insert("bgrewriteaof");
    }

    let node_counts: Vec<u32> = layouts.iter().map(|l| l.layout.node_count()).collect();
    // Evaluate all config_axes in generator stage order (`PreFault` then `PostFault`) so
    // `require_axes` / `forbid_axes` dependencies resolve against prior axes' reachable values.
    let mut reachable_by_axis: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut tracked_axes: Vec<(&ConfigAxisSpec, BTreeSet<String>)> = Vec::new();
    for stage in [ConfigAxisStage::PreFault, ConfigAxisStage::PostFault] {
        for axis in profile.config_axes.iter().filter(|a| a.stage == stage) {
            let env = MatrixAxisEnv {
                profile,
                modes: &modes,
                node_counts: &node_counts,
                has_aof_mode,
                has_rdb_only,
                io_threads: &io_threads,
                fclasses: &fclasses,
                prior_axes: &reachable_by_axis,
            };
            let vals = reachable_axis_values(axis, &env);
            let prior_entry = if vals.is_empty() {
                BTreeSet::from(["off".to_owned()])
            } else {
                vals.clone()
            };
            reachable_by_axis.insert(axis.id.clone(), prior_entry);
            if axis.enabled && axis.track_in_matrix && !vals.is_empty() {
                tracked_axes.push((axis, vals));
            }
        }
    }

    let mut all_pairs: BTreeSet<String> = BTreeSet::new();

    // 1. (persistence_mode, io_threads)
    for &pm in &pmodes {
        for &io in &io_threads {
            all_pairs.insert(pair_key(
                "persistence_mode",
                persistence_label(pm),
                "io_threads",
                &io.to_string(),
            ));
        }
    }
    // 2. (persistence_mode, bg_op)
    for &pm in &pmodes {
        for &bg in &bg_ops {
            if is_valid_pm_bg(pm, bg) {
                all_pairs.insert(pair_key(
                    "persistence_mode",
                    persistence_label(pm),
                    "bg_op",
                    bg,
                ));
            }
        }
    }
    // 3. (persistence_mode, eviction_mode)
    for &pm in &pmodes {
        for &ev in &eviction_modes {
            all_pairs.insert(pair_key(
                "persistence_mode",
                persistence_label(pm),
                "eviction_mode",
                ev,
            ));
        }
    }
    // 4. (persistence_mode, fault_class)
    for &pm in &pmodes {
        for &fc in &fclasses {
            if is_valid_pm_fc(pm, fc) {
                all_pairs.insert(pair_key(
                    "persistence_mode",
                    persistence_label(pm),
                    "fault_class",
                    fault_class_label(fc),
                ));
            }
        }
    }
    // 5. (io_threads, bg_op)
    for &io in &io_threads {
        let io_s = io.to_string();
        for &bg in &bg_ops {
            all_pairs.insert(pair_key("io_threads", &io_s, "bg_op", bg));
        }
    }
    // 6. (io_threads, eviction_mode)
    for &io in &io_threads {
        let io_s = io.to_string();
        for &ev in &eviction_modes {
            all_pairs.insert(pair_key("io_threads", &io_s, "eviction_mode", ev));
        }
    }
    // 7. (io_threads, fault_class)
    for &io in &io_threads {
        let io_s = io.to_string();
        for &fc in &fclasses {
            all_pairs.insert(pair_key(
                "io_threads",
                &io_s,
                "fault_class",
                fault_class_label(fc),
            ));
        }
    }
    // 8. (bg_op, eviction_mode)
    for &bg in &bg_ops {
        for &ev in &eviction_modes {
            all_pairs.insert(pair_key("bg_op", bg, "eviction_mode", ev));
        }
    }
    // 9. (bg_op, fault_class)
    for &bg in &bg_ops {
        for &fc in &fclasses {
            if is_valid_bg_fc(bg, fc) {
                all_pairs.insert(pair_key("bg_op", bg, "fault_class", fault_class_label(fc)));
            }
        }
    }
    // 10. (eviction_mode, fault_class)
    for &ev in &eviction_modes {
        for &fc in &fclasses {
            all_pairs.insert(pair_key(
                "eviction_mode",
                ev,
                "fault_class",
                fault_class_label(fc),
            ));
        }
    }

    // 11. Dynamic tracked config_axes paired with persistence_mode, bg_op, eviction_mode.
    for (axis, vals) in &tracked_axes {
        for &pm in &pmodes {
            let pm_s = persistence_label(pm);
            for v in vals {
                if is_valid_pm_axis(axis, pm, v) {
                    all_pairs.insert(pair_key("persistence_mode", pm_s, &axis.id, v));
                }
            }
        }
        for &bg in &bg_ops {
            for v in vals {
                if bg == "bgrewriteaof"
                    && axis
                        .when
                        .as_ref()
                        .is_some_and(|w| w.appendonly == Some(true))
                    && v == "off"
                    && axis.prob_pct >= 100
                {
                    continue;
                }
                all_pairs.insert(pair_key("bg_op", bg, &axis.id, v));
            }
        }
        for &ev in &eviction_modes {
            for v in vals {
                all_pairs.insert(pair_key("eviction_mode", ev, &axis.id, v));
            }
        }
    }

    // 12. Multi-layout topology_layout pairs (e.g., star vs chained, cluster 3x0/3x1/3x2).
    let track_layout = layout_labels.len() > 1;
    if track_layout {
        for l in &layout_labels {
            for &pm in &pmodes {
                all_pairs.insert(pair_key(
                    "persistence_mode",
                    persistence_label(pm),
                    "topology_layout",
                    l,
                ));
            }
            for &bg in &bg_ops {
                all_pairs.insert(pair_key("bg_op", bg, "topology_layout", l));
            }
        }
    }

    // Evaluate all seeds and collect covered pairs.
    let tracked_axis_ids: BTreeMap<&str, &ConfigAxisSpec> = tracked_axes
        .iter()
        .map(|(a, _)| (a.id.as_str(), *a))
        .collect();
    let mut covered: BTreeSet<String> = BTreeSet::new();

    for &seed in seeds {
        let run = generate_run(&GenOptions {
            seed,
            profile: profile.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })?;
        let cov = &run.coverage;
        let pm_s = persistence_label(cov.persistence_mode);
        let io_s = cov.io_threads.to_string();
        let bg_s = cov.bg_op.as_str();
        let ev_s = cov.eviction_mode.as_str();

        covered.insert(pair_key("persistence_mode", pm_s, "io_threads", &io_s));
        covered.insert(pair_key("persistence_mode", pm_s, "bg_op", bg_s));
        covered.insert(pair_key("persistence_mode", pm_s, "eviction_mode", ev_s));
        covered.insert(pair_key("io_threads", &io_s, "bg_op", bg_s));
        covered.insert(pair_key("io_threads", &io_s, "eviction_mode", ev_s));
        covered.insert(pair_key("bg_op", bg_s, "eviction_mode", ev_s));

        for &fc in &cov.active_fault_classes {
            let fc_s = fault_class_label(fc);
            covered.insert(pair_key("persistence_mode", pm_s, "fault_class", fc_s));
            covered.insert(pair_key("io_threads", &io_s, "fault_class", fc_s));
            covered.insert(pair_key("bg_op", bg_s, "fault_class", fc_s));
            covered.insert(pair_key("eviction_mode", ev_s, "fault_class", fc_s));
        }

        for &axis_id in tracked_axis_ids.keys() {
            let val = cov
                .axis_values
                .get(axis_id)
                .map(String::as_str)
                .unwrap_or("off");
            covered.insert(pair_key("persistence_mode", pm_s, axis_id, val));
            covered.insert(pair_key("bg_op", bg_s, axis_id, val));
            covered.insert(pair_key("eviction_mode", ev_s, axis_id, val));
        }

        if track_layout {
            covered.insert(pair_key(
                "persistence_mode",
                pm_s,
                "topology_layout",
                &cov.topology_layout,
            ));
            covered.insert(pair_key(
                "bg_op",
                bg_s,
                "topology_layout",
                &cov.topology_layout,
            ));
        }
    }

    let uncovered_pairs: Vec<String> = all_pairs.difference(&covered).cloned().collect();
    let covered_pairs = all_pairs.len() - uncovered_pairs.len();

    Ok(PairwiseMatrixReport {
        profile_id: profile.profile_id.clone(),
        seed_count: seeds.len(),
        total_pairs: all_pairs.len(),
        covered_pairs,
        uncovered_pairs,
    })
}
