// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Pairwise ($k=2$) interaction coverage reporting across swarm-generated seeds.

use crate::generator::{generate_run, EVICTION_MODES};
use crate::profile::{
    effective_fault_classes, effective_io_threads, effective_persistence_modes, validate_profile,
};
use crate::{
    FaultClass, FeatureWorkloadProfile, GenOptions, PairwiseMatrixReport, PersistenceMode,
};
use std::collections::BTreeSet;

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

/// Computes $k=2$ pairwise interaction coverage across
/// `(persistence_mode, io_threads, bg_op, eviction_mode, fault_class)` for `seeds`.
pub fn compute_pairwise_matrix(
    profile: &FeatureWorkloadProfile,
    seeds: &[u64],
) -> Result<PairwiseMatrixReport, String> {
    validate_profile(profile)?;

    let pmodes: BTreeSet<PersistenceMode> =
        effective_persistence_modes(profile).into_iter().collect();
    let io_threads: BTreeSet<u32> = effective_io_threads(profile).into_iter().collect();
    let has_aof_mode = pmodes.iter().any(|&m| m != PersistenceMode::RdbOnly);

    let mut fclasses: BTreeSet<FaultClass> = effective_fault_classes(profile).into_iter().collect();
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
    if profile.topology_mode == dst_schema::TopologyMode::Cluster {
        fclasses.remove(&FaultClass::ForceFullresync);
        if !profile.allow_nodes_conf_nonfsync_rename_bug {
            fclasses.remove(&FaultClass::BackgroundSave);
            fclasses.remove(&FaultClass::CrashUnsyncedPrefix);
        }
        let counts = crate::profile::effective_node_counts(profile);
        if !counts.contains(&6) {
            fclasses.remove(&FaultClass::RolePromotion);
        }
    } else {
        fclasses.remove(&FaultClass::SlotMigration);
    }

    let mut bg_ops: BTreeSet<&str> = BTreeSet::new();
    bg_ops.insert("none");
    if fclasses.contains(&FaultClass::BackgroundSave) {
        bg_ops.insert("bgsave");
    }
    if fclasses.contains(&FaultClass::BackgroundRewrite) && has_aof_mode {
        bg_ops.insert("bgrewriteaof");
    }

    let mut all_pairs: BTreeSet<String> = BTreeSet::new();

    // 1. (persistence_mode, io_threads)
    for &pm in &pmodes {
        for &io in &io_threads {
            if !profile.allow_io_threads_fsync_always_bug
                && pm == PersistenceMode::AofAlways
                && io > 1
            {
                continue;
            }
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
        for &ev in EVICTION_MODES {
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
        for &ev in EVICTION_MODES {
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
        for &ev in EVICTION_MODES {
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
    for &ev in EVICTION_MODES {
        for &fc in &fclasses {
            all_pairs.insert(pair_key(
                "eviction_mode",
                ev,
                "fault_class",
                fault_class_label(fc),
            ));
        }
    }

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
