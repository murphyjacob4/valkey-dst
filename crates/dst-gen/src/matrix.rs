// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Pairwise ($k=2$) interaction coverage reporting across swarm-generated seeds.

use crate::generator::{generate_run, EVICTION_MODES, LAZYFREE_CONFIG_KEYS, LAZYFREE_MODES};
use crate::profile::{
    effective_fault_classes, effective_io_threads, effective_node_counts,
    effective_persistence_modes, validate_profile,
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

fn bool_label(v: bool) -> &'static str {
    if v {
        "yes"
    } else {
        "no"
    }
}

fn override_last<'a>(profile: &'a FeatureWorkloadProfile, key: &str) -> Option<&'a str> {
    profile
        .server_conf_overrides
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .and_then(|(_, vals)| vals.last())
        .map(String::as_str)
}

fn effective_lazyfree_modes(profile: &FeatureWorkloadProfile) -> BTreeSet<&'static str> {
    let mut forced_yes = 0usize;
    let mut forced_no = 0usize;
    for &key in LAZYFREE_CONFIG_KEYS {
        if let Some(val) = override_last(profile, key) {
            if val.eq_ignore_ascii_case("yes") {
                forced_yes += 1;
            } else {
                forced_no += 1;
            }
        }
    }
    let total = LAZYFREE_CONFIG_KEYS.len();
    let mut modes = BTreeSet::new();
    if forced_yes == 0 {
        modes.insert("off");
    }
    if forced_no == 0 {
        modes.insert("all");
    }
    if forced_yes < total && forced_no < total {
        modes.insert("mixed");
    }
    if modes.is_empty() {
        for &m in LAZYFREE_MODES {
            modes.insert(m);
        }
    }
    modes
}

/// Computes $k=2$ pairwise interaction coverage across
/// `(persistence_mode, io_threads, bg_op, eviction_mode, fault_class, encoding_churn, lazyfree_mode, aof_timestamp)`
/// (plus `chained_replication` and `min_replicas_to_write` on Replication profiles) for `seeds`.
pub fn compute_pairwise_matrix(
    profile: &FeatureWorkloadProfile,
    seeds: &[u64],
) -> Result<PairwiseMatrixReport, String> {
    validate_profile(profile)?;

    let pmodes: BTreeSet<PersistenceMode> =
        effective_persistence_modes(profile).into_iter().collect();
    let io_threads: BTreeSet<u32> = effective_io_threads(profile).into_iter().collect();
    let has_aof_mode = pmodes.iter().any(|&m| m != PersistenceMode::RdbOnly);
    let has_rdb_only = pmodes.contains(&PersistenceMode::RdbOnly);
    let node_counts = effective_node_counts(profile);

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
        if !node_counts.contains(&6) {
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

    let encoding_modes: BTreeSet<&str> = if profile.encoding_churn {
        BTreeSet::from(["yes"])
    } else if profile.profile_id == "smoke" {
        BTreeSet::from(["no"])
    } else {
        BTreeSet::from(["no", "yes"])
    };
    let lazyfree_modes = effective_lazyfree_modes(profile);
    let aof_ts_override = override_last(profile, "aof-timestamp-enabled");
    let aof_ts_modes: BTreeSet<&str> = if !has_aof_mode {
        BTreeSet::from(["no"])
    } else if let Some(val) = aof_ts_override {
        if val.eq_ignore_ascii_case("yes") {
            if has_rdb_only {
                BTreeSet::from(["no", "yes"])
            } else {
                BTreeSet::from(["yes"])
            }
        } else {
            BTreeSet::from(["no"])
        }
    } else {
        BTreeSet::from(["no", "yes"])
    };

    let is_repl = profile.topology_mode == dst_schema::TopologyMode::Replication;
    let has_replicaof_override = override_last(profile, "replicaof").is_some()
        || override_last(profile, "slaveof").is_some();
    let chained_modes: BTreeSet<&str> =
        if is_repl && node_counts.contains(&3) && !has_replicaof_override {
            BTreeSet::from(["no", "yes"])
        } else {
            BTreeSet::from(["no"])
        };
    let has_min_repl_override = override_last(profile, "min-replicas-to-write").is_some()
        || override_last(profile, "min-slaves-to-write").is_some()
        || override_last(profile, "min-replicas-max-lag").is_some()
        || override_last(profile, "min-slaves-max-lag").is_some();
    let min_repl_modes: BTreeSet<&str> = if is_repl && !has_min_repl_override {
        BTreeSet::from(["no", "yes"])
    } else if let Some(val) = override_last(profile, "min-replicas-to-write")
        .or_else(|| override_last(profile, "min-slaves-to-write"))
    {
        if val.trim().parse::<u32>().is_ok_and(|n| n > 0) {
            BTreeSet::from(["yes"])
        } else {
            BTreeSet::from(["no"])
        }
    } else {
        BTreeSet::from(["no"])
    };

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
    // 11. M1 engine-stress dimensions paired with persistence_mode, bg_op, and eviction_mode.
    for &pm in &pmodes {
        let pm_s = persistence_label(pm);
        for &ec in &encoding_modes {
            all_pairs.insert(pair_key("persistence_mode", pm_s, "encoding_churn", ec));
        }
        for &lf in &lazyfree_modes {
            all_pairs.insert(pair_key("persistence_mode", pm_s, "lazyfree_mode", lf));
        }
        for &ts in &aof_ts_modes {
            if pm == PersistenceMode::RdbOnly && ts == "yes" {
                continue;
            }
            if pm != PersistenceMode::RdbOnly
                && ts == "no"
                && aof_ts_override.is_some_and(|v| v.eq_ignore_ascii_case("yes"))
            {
                continue;
            }
            all_pairs.insert(pair_key("persistence_mode", pm_s, "aof_timestamp", ts));
        }
    }
    for &bg in &bg_ops {
        for &ec in &encoding_modes {
            all_pairs.insert(pair_key("bg_op", bg, "encoding_churn", ec));
        }
        for &lf in &lazyfree_modes {
            all_pairs.insert(pair_key("bg_op", bg, "lazyfree_mode", lf));
        }
        for &ts in &aof_ts_modes {
            if bg == "bgrewriteaof"
                && ts == "no"
                && aof_ts_override.is_some_and(|v| v.eq_ignore_ascii_case("yes"))
            {
                continue;
            }
            all_pairs.insert(pair_key("bg_op", bg, "aof_timestamp", ts));
        }
    }
    for &ev in EVICTION_MODES {
        for &ec in &encoding_modes {
            all_pairs.insert(pair_key("eviction_mode", ev, "encoding_churn", ec));
        }
        for &lf in &lazyfree_modes {
            all_pairs.insert(pair_key("eviction_mode", ev, "lazyfree_mode", lf));
        }
        for &ts in &aof_ts_modes {
            all_pairs.insert(pair_key("eviction_mode", ev, "aof_timestamp", ts));
        }
    }
    if is_repl {
        for &pm in &pmodes {
            let pm_s = persistence_label(pm);
            for &ch in &chained_modes {
                all_pairs.insert(pair_key(
                    "persistence_mode",
                    pm_s,
                    "chained_replication",
                    ch,
                ));
            }
            for &mr in &min_repl_modes {
                all_pairs.insert(pair_key(
                    "persistence_mode",
                    pm_s,
                    "min_replicas_to_write",
                    mr,
                ));
            }
        }
        for &bg in &bg_ops {
            for &ch in &chained_modes {
                all_pairs.insert(pair_key("bg_op", bg, "chained_replication", ch));
            }
            for &mr in &min_repl_modes {
                all_pairs.insert(pair_key("bg_op", bg, "min_replicas_to_write", mr));
            }
        }
        for &ch in &chained_modes {
            for &mr in &min_repl_modes {
                all_pairs.insert(pair_key(
                    "chained_replication",
                    ch,
                    "min_replicas_to_write",
                    mr,
                ));
            }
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
        let ec_s = bool_label(cov.encoding_churn);
        let lf_s = cov.lazyfree_mode.as_str();
        let ts_s = bool_label(cov.aof_timestamp);
        let ch_s = bool_label(cov.chained_replication);
        let mr_s = bool_label(cov.min_replicas_to_write);

        covered.insert(pair_key("persistence_mode", pm_s, "io_threads", &io_s));
        covered.insert(pair_key("persistence_mode", pm_s, "bg_op", bg_s));
        covered.insert(pair_key("persistence_mode", pm_s, "eviction_mode", ev_s));
        covered.insert(pair_key("io_threads", &io_s, "bg_op", bg_s));
        covered.insert(pair_key("io_threads", &io_s, "eviction_mode", ev_s));
        covered.insert(pair_key("bg_op", bg_s, "eviction_mode", ev_s));

        covered.insert(pair_key("persistence_mode", pm_s, "encoding_churn", ec_s));
        covered.insert(pair_key("persistence_mode", pm_s, "lazyfree_mode", lf_s));
        covered.insert(pair_key("persistence_mode", pm_s, "aof_timestamp", ts_s));
        covered.insert(pair_key("bg_op", bg_s, "encoding_churn", ec_s));
        covered.insert(pair_key("bg_op", bg_s, "lazyfree_mode", lf_s));
        covered.insert(pair_key("bg_op", bg_s, "aof_timestamp", ts_s));
        covered.insert(pair_key("eviction_mode", ev_s, "encoding_churn", ec_s));
        covered.insert(pair_key("eviction_mode", ev_s, "lazyfree_mode", lf_s));
        covered.insert(pair_key("eviction_mode", ev_s, "aof_timestamp", ts_s));

        if is_repl {
            covered.insert(pair_key(
                "persistence_mode",
                pm_s,
                "chained_replication",
                ch_s,
            ));
            covered.insert(pair_key(
                "persistence_mode",
                pm_s,
                "min_replicas_to_write",
                mr_s,
            ));
            covered.insert(pair_key("bg_op", bg_s, "chained_replication", ch_s));
            covered.insert(pair_key("bg_op", bg_s, "min_replicas_to_write", mr_s));
            covered.insert(pair_key(
                "chained_replication",
                ch_s,
                "min_replicas_to_write",
                mr_s,
            ));
        }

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
