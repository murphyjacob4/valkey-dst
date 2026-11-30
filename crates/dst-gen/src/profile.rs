// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Declarative workload and fault profiles (`FeatureWorkloadProfile`) for `dst-gen`.

use crate::{FaultClass, FeatureWorkloadProfile, PersistenceMode};
use dst_schema::TopologyMode;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// All five single-node persistence modes supported by the Series-1 generator.
pub(crate) const ALL_PERSISTENCE_MODES: &[PersistenceMode] = &[
    PersistenceMode::AofAlways,
    PersistenceMode::AofEverysec,
    PersistenceMode::RdbOnly,
    PersistenceMode::HybridAofRdb,
    PersistenceMode::DynamicToggle,
];

/// All fourteen fault classes supported by the Series-1 single-node generator.
pub(crate) const ALL_FAULT_CLASSES: &[FaultClass] = &[
    FaultClass::DiskStall,
    FaultClass::DiskDelay,
    FaultClass::DiskErrno,
    FaultClass::CrashDrop,
    FaultClass::CrashLand,
    FaultClass::CrashUnsyncedPrefix,
    FaultClass::ProcessPause,
    FaultClass::ClockJump,
    FaultClass::ClockSkew,
    FaultClass::AdminReconfig,
    FaultClass::BackgroundSave,
    FaultClass::BackgroundRewrite,
    FaultClass::ClientChurn,
    FaultClass::RecoveryIoError,
];

/// All fault classes supported by Series-2 multi-node replication profiles.
pub(crate) const REPLICATION_FAULT_CLASSES: &[FaultClass] = &[
    FaultClass::DiskStall,
    FaultClass::DiskDelay,
    FaultClass::DiskErrno,
    FaultClass::CrashDrop,
    FaultClass::CrashLand,
    FaultClass::CrashUnsyncedPrefix,
    FaultClass::ProcessPause,
    FaultClass::ClockJump,
    FaultClass::ClockSkew,
    FaultClass::BackgroundSave,
    FaultClass::BackgroundRewrite,
    FaultClass::ClientChurn,
    FaultClass::PartitionSym,
    FaultClass::PartitionAsym,
    FaultClass::ForceFullresync,
    FaultClass::RolePromotion,
];

/// All fault classes supported by Series-3 multi-shard Valkey Cluster profiles.
pub(crate) const CLUSTER_FAULT_CLASSES: &[FaultClass] = &[
    FaultClass::DiskStall,
    FaultClass::DiskDelay,
    FaultClass::DiskErrno,
    FaultClass::CrashDrop,
    FaultClass::CrashLand,
    FaultClass::CrashUnsyncedPrefix,
    FaultClass::ProcessPause,
    FaultClass::ClockJump,
    FaultClass::ClockSkew,
    FaultClass::BackgroundSave,
    FaultClass::BackgroundRewrite,
    FaultClass::ClientChurn,
    FaultClass::PartitionSym,
    FaultClass::PartitionAsym,
    FaultClass::RolePromotion,
    FaultClass::SlotMigration,
];

/// Default `io-threads` choices when a profile leaves `io_threads_choices` empty.
pub(crate) const DEFAULT_IO_THREADS: &[u32] = &[1, 2, 4];

/// Default node-count choices for replication profiles when `node_count_choices` is empty.
pub(crate) const DEFAULT_REPLICATION_NODE_COUNTS: &[u32] = &[2, 3];

/// Default node-count choices for cluster profiles when `node_count_choices` is empty
/// (3 = 3 primaries, 6 = 3 primaries + 3 replicas).
pub(crate) const DEFAULT_CLUSTER_NODE_COUNTS: &[u32] = &[3, 6];

/// Validates structural fields of a [`FeatureWorkloadProfile`].
pub(crate) fn validate_profile(profile: &FeatureWorkloadProfile) -> Result<(), String> {
    if profile.profile_id.trim().is_empty() {
        return Err("profile.profile_id must not be empty".to_owned());
    }
    match profile.topology_mode {
        TopologyMode::Standalone => {
            for &cnt in &profile.node_count_choices {
                if cnt != 1 {
                    return Err(format!(
                        "standalone profile `{}` has invalid node_count_choices entry {cnt} (expected 1)",
                        profile.profile_id
                    ));
                }
            }
        }
        TopologyMode::Replication => {
            for &cnt in &profile.node_count_choices {
                if !(2..=5).contains(&cnt) {
                    return Err(format!(
                        "replication profile `{}` has invalid node_count_choices entry {cnt} (expected 2..=5)",
                        profile.profile_id
                    ));
                }
            }
        }
        TopologyMode::Cluster => {
            for &cnt in &profile.node_count_choices {
                if cnt != 3 && cnt != 6 {
                    return Err(format!(
                        "cluster profile `{}` has invalid node_count_choices entry {cnt} (expected 3 or 6)",
                        profile.profile_id
                    ));
                }
            }
        }
    }
    for &threads in &profile.io_threads_choices {
        if threads == 0 || threads > 64 {
            return Err(format!(
                "profile `{}` has invalid io_threads choice {threads} (expected 1..=64)",
                profile.profile_id
            ));
        }
    }
    for key in profile.server_conf_overrides.keys() {
        if key.trim().is_empty() {
            return Err(format!(
                "profile `{}` has empty server_conf_overrides key",
                profile.profile_id
            ));
        }
    }
    for (idx, action) in profile.extra_director_actions.iter().enumerate() {
        if action.id.trim().is_empty() {
            return Err(format!(
                "profile `{}` extra_director_actions[{idx}].id must not be empty",
                profile.profile_id
            ));
        }
        if action.pipeline.is_empty()
            || action
                .pipeline
                .iter()
                .any(|cmd| cmd.is_empty() || cmd[0].trim().is_empty())
        {
            return Err(format!(
                "profile `{}` extra_director_actions[{idx}] (`{}`) has empty pipeline command",
                profile.profile_id, action.id
            ));
        }
        if action.undo_after_ms == Some(0) {
            return Err(format!(
                "profile `{}` extra_director_actions[{idx}] (`{}`) undo_after_ms must be > 0",
                profile.profile_id, action.id
            ));
        }
        if let Some(undo) = &action.quiesce_undo {
            if undo.is_empty()
                || undo
                    .iter()
                    .any(|cmd| cmd.is_empty() || cmd[0].trim().is_empty())
            {
                return Err(format!(
                    "profile `{}` extra_director_actions[{idx}] (`{}`) has empty quiesce_undo command",
                    profile.profile_id, action.id
                ));
            }
        }
    }
    Ok(())
}

/// Loads and validates a declarative [`FeatureWorkloadProfile`] JSON file.
pub fn load_profile_from_file(path: &Path) -> Result<FeatureWorkloadProfile, String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read profile `{}`: {err}", path.display()))?;
    let profile: FeatureWorkloadProfile = serde_json::from_str(&raw)
        .map_err(|err| format!("failed to parse profile `{}`: {err}", path.display()))?;
    validate_profile(&profile)?;
    Ok(profile)
}

/// Returns one of the built-in profiles (`"smoke"`, `"aof_crash"`, `"rdb_crash"`,
/// `"hybrid_crash"`, `"persistence_single"`, `"engine_stress"`, `"hash_expiry"`,
/// `"scripting_functions"`, `"blocking_and_pause"`, `"extended_types"`,
/// `"side_effects_completeness"`, `"acl_durability"`, `"replication_async"`,
/// `"replication_waitaof"`, `"replication_engine_stress"`, `"replication_hash_expiry"`,
/// `"replication_scripting_functions"`, `"replication_blocking_and_pause"`,
/// `"replication_extended_types"`, `"replication_side_effects_completeness"`,
/// `"replication_acl_durability"`, or `"cluster"`).
pub fn builtin_profile(name: &str) -> Result<FeatureWorkloadProfile, String> {
    match name {
        "smoke" => Ok(FeatureWorkloadProfile {
            profile_id: "smoke".to_owned(),
            description: "Compact single-node persistence and crash smoke profile for fast Shadow verification.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::HybridAofRdb,
            ],
            fault_classes: vec![
                FaultClass::DiskStall,
                FaultClass::DiskDelay,
                FaultClass::CrashDrop,
                FaultClass::CrashUnsyncedPrefix,
                FaultClass::ProcessPause,
                FaultClass::ClockJump,
                FaultClass::BackgroundRewrite,
                FaultClass::ClientChurn,
            ],
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "aof_crash" => Ok(FeatureWorkloadProfile {
            profile_id: "aof_crash".to_owned(),
            description: "Single-node AOF persistence crash-consistency sweep across always, everysec, and dynamic fsync toggling.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::DynamicToggle,
            ],
            fault_classes: vec![
                FaultClass::DiskStall,
                FaultClass::DiskDelay,
                FaultClass::DiskErrno,
                FaultClass::CrashDrop,
                FaultClass::CrashLand,
                FaultClass::CrashUnsyncedPrefix,
                FaultClass::ProcessPause,
                FaultClass::ClockJump,
                FaultClass::ClockSkew,
                FaultClass::AdminReconfig,
                FaultClass::BackgroundRewrite,
                FaultClass::ClientChurn,
                FaultClass::RecoveryIoError,
            ],
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "rdb_crash" => Ok(FeatureWorkloadProfile {
            profile_id: "rdb_crash".to_owned(),
            description: "Single-node RDB-only snapshot crash-consistency sweep with BGSAVE, disk faults, and clock/pause faults.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: vec![PersistenceMode::RdbOnly],
            fault_classes: vec![
                FaultClass::DiskStall,
                FaultClass::DiskDelay,
                FaultClass::DiskErrno,
                FaultClass::CrashDrop,
                FaultClass::CrashLand,
                FaultClass::CrashUnsyncedPrefix,
                FaultClass::ProcessPause,
                FaultClass::ClockJump,
                FaultClass::ClockSkew,
                FaultClass::AdminReconfig,
                FaultClass::BackgroundSave,
                FaultClass::ClientChurn,
                FaultClass::RecoveryIoError,
            ],
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "hybrid_crash" => Ok(FeatureWorkloadProfile {
            profile_id: "hybrid_crash".to_owned(),
            description: "Single-node hybrid AOF+RDB preamble crash-consistency sweep across all fault classes.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::HybridAofRdb,
                PersistenceMode::DynamicToggle,
            ],
            fault_classes: ALL_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "persistence_single" => Ok(FeatureWorkloadProfile {
            profile_id: "persistence_single".to_owned(),
            description: "Full Series-1 single-node persistence swarm sweep across all five persistence modes, all fourteen fault classes, and all io-threads configurations.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: ALL_PERSISTENCE_MODES.to_vec(),
            fault_classes: ALL_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "engine_stress" => Ok(FeatureWorkloadProfile {
            profile_id: "engine_stress".to_owned(),
            description: "Single-node engine stress sweep exercising encoding transitions (intset/listpack/quicklist/hashtable/skiplist), activedefrag, lazyfree matrix, all 9 eviction policies, hash field expiration, and AOF timestamps across BGSAVE, forkless RDB, BGREWRITEAOF, and crash/disk faults.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: ALL_PERSISTENCE_MODES.to_vec(),
            fault_classes: ALL_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: vec!["memory".to_owned()],
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: true,
            enable_activedefrag: true,
            hash_field_expiry: true,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "hash_expiry" => Ok(FeatureWorkloadProfile {
            profile_id: "hash_expiry".to_owned(),
            description: "Single-node Valkey 9.x hash field expiration sweep covering all 12 commands (HEXPIRE/HPEXPIRE/HEXPIREAT/HPEXPIREAT/HPERSIST/HTTL/HPTTL/HEXPIRETIME/HPEXPIRETIME/HSETEX/HGETEX/HGETDEL), HASH_LISTPACK_EX <-> hashtable encoding churn, ClockJump/ClockSkew, BGSAVE/forkless-RDB/BGREWRITEAOF, and crash/disk faults.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: ALL_PERSISTENCE_MODES.to_vec(),
            fault_classes: ALL_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: true,
            enable_activedefrag: false,
            hash_field_expiry: true,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "scripting_functions" => Ok(FeatureWorkloadProfile {
            profile_id: "scripting_functions".to_owned(),
            description: "Single-node Lua scripting (EVAL/EVALSHA/EVAL_RO/EVALSHA_RO/SCRIPT LOAD/SCRIPT FLUSH) and Valkey Functions (FUNCTION LOAD/DELETE/FLUSH, FCALL/FCALL_RO) sweep verifying RDB_OPCODE_FUNCTION2 + AOF durability, partial-write errors, encoding-churn loops, ClockJump, BGSAVE/forkless-RDB/BGREWRITEAOF, and crash/disk faults.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: ALL_PERSISTENCE_MODES.to_vec(),
            fault_classes: ALL_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: true,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: true,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "blocking_and_pause" => Ok(FeatureWorkloadProfile {
            profile_id: "blocking_and_pause".to_owned(),
            description: "Single-node blocking commands (BLPOP/BRPOP/BLMOVE/BZPOPMIN/BZPOPMAX/BZMPOP/XREAD BLOCK/XREADGROUP BLOCK) and CLIENT PAUSE WRITE|ALL / CLIENT UNPAUSE sweep exercising FIFO wakeups, Nil timeouts under ClockJump/ClockSkew, abrupt disconnects while blocked, BGSAVE/BGREWRITEAOF, and crash/disk faults.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: ALL_PERSISTENCE_MODES.to_vec(),
            fault_classes: ALL_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: true,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "extended_types" => Ok(FeatureWorkloadProfile {
            profile_id: "extended_types".to_owned(),
            description: "Single-node extended data types and serialization sweep exercising Bitmaps/Bitfields, Geo (52-bit Mercator geohash), HyperLogLog (sparse/dense HYLL transitions), stateful DUMP/RESTORE across all types (including volatile hash fields and ABSTTL), SORT/SORT_RO/COPY, encoding churn, BGSAVE/forkless-RDB/BGREWRITEAOF, crashes, disk faults, and ClockJump/ClockSkew.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: ALL_PERSISTENCE_MODES.to_vec(),
            fault_classes: ALL_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: true,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: true,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "side_effects_completeness" => Ok(FeatureWorkloadProfile {
            profile_id: "side_effects_completeness".to_owned(),
            description: "Single-node side-effect completeness sweep exercising CLIENT TRACKING (Standard, BCAST PREFIX, OPTIN, NOLOOP) invalidation completeness and PubSub / Sharded PubSub (SUBSCRIBE, PSUBSCRIBE, SSUBSCRIBE, PUBLISH, SPUBLISH) FIFO delivery completeness across SET/DEL/EXPIRE, hash-field expiry (HSETEX/HEXPIRE), RENAME/COPY, FLUSHDB, eviction, crashes, disk faults, and ClockJump/ClockSkew.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: ALL_PERSISTENCE_MODES.to_vec(),
            fault_classes: ALL_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: true,
            acl_durability: false,
        }),
        "acl_durability" => Ok(FeatureWorkloadProfile {
            profile_id: "acl_durability".to_owned(),
            description: "Single-node multi-user ACL and aclfile crash-durability sweep configuring aclfile users.acl, bootstrapping rw_user/ro_user/key_user + ACL SAVE, exercising dynamic ACL SETUSER/DELUSER/SAVE/LOAD, -NOPERM enforcement across single commands, MULTI/EXEC, Lua EVAL, FCALL, and PUBLISH, and DiskErrno/DiskStall/CrashDrop/CrashUnsyncedPrefix/CrashLand faults on users.acl.".to_owned(),
            topology_mode: TopologyMode::Standalone,
            node_count_choices: Vec::new(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: ALL_PERSISTENCE_MODES.to_vec(),
            fault_classes: ALL_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: true,
        }),
        "replication_async" => Ok(FeatureWorkloadProfile {
            profile_id: "replication_async".to_owned(),
            description: "Multi-node (2- and 3-node) async replication swarm sweep with isolated per-node simdisk, symmetric/asymmetric TCP partitions, disk/diskless/forkless FULLRESYNC, replica/primary crashes, and coordinated failover.".to_owned(),
            topology_mode: TopologyMode::Replication,
            node_count_choices: DEFAULT_REPLICATION_NODE_COUNTS.to_vec(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::RdbOnly,
                PersistenceMode::HybridAofRdb,
            ],
            fault_classes: REPLICATION_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "replication_waitaof" => Ok(FeatureWorkloadProfile {
            profile_id: "replication_waitaof".to_owned(),
            description: "Multi-node (2- and 3-node) replication sweep with WAIT and WAITAOF durability quorums, isolated per-node simdisk, directional TCP partitions, FULLRESYNC (disk/diskless/forkless), replica/primary crashes, and failover.".to_owned(),
            topology_mode: TopologyMode::Replication,
            node_count_choices: DEFAULT_REPLICATION_NODE_COUNTS.to_vec(),
            enable_wait_commands: true,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::HybridAofRdb,
            ],
            fault_classes: REPLICATION_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "replication_engine_stress" => Ok(FeatureWorkloadProfile {
            profile_id: "replication_engine_stress".to_owned(),
            description: "Multi-node (2- and 3-node, including chained P -> R1 -> R2) replication engine stress sweep exercising encoding transitions, activedefrag, lazyfree matrix, all 9 eviction policies, hash field expiration, AOF timestamps, min-replicas-to-write, WAIT/WAITAOF, partitions, FULLRESYNC, and failover.".to_owned(),
            topology_mode: TopologyMode::Replication,
            node_count_choices: DEFAULT_REPLICATION_NODE_COUNTS.to_vec(),
            enable_wait_commands: true,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::RdbOnly,
                PersistenceMode::HybridAofRdb,
            ],
            fault_classes: REPLICATION_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: vec!["memory".to_owned()],
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: true,
            enable_activedefrag: true,
            hash_field_expiry: true,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "replication_hash_expiry" => Ok(FeatureWorkloadProfile {
            profile_id: "replication_hash_expiry".to_owned(),
            description: "Multi-node (2- and 3-node, including chained P -> R1 -> R2) Valkey 9.x hash field expiration replication sweep verifying all 12 commands, active/lazy field-expiry propagation, HASH_LISTPACK_EX <-> hashtable churn, ClockJump/ClockSkew, FULLRESYNC, failover, and multi-DB replica convergence.".to_owned(),
            topology_mode: TopologyMode::Replication,
            node_count_choices: DEFAULT_REPLICATION_NODE_COUNTS.to_vec(),
            enable_wait_commands: true,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::RdbOnly,
                PersistenceMode::HybridAofRdb,
            ],
            fault_classes: REPLICATION_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: true,
            enable_activedefrag: false,
            hash_field_expiry: true,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "replication_scripting_functions" => Ok(FeatureWorkloadProfile {
            profile_id: "replication_scripting_functions".to_owned(),
            description: "Multi-node (2- and 3-node, including chained P -> R1 -> R2) Lua scripting and Valkey Functions replication sweep verifying RDB_OPCODE_FUNCTION2 + AOF propagation, WAIT/WAITAOF, primary+replica EVAL_RO/EVALSHA_RO/FCALL_RO queries, mid-script partial-write replication, FULLRESYNC, and failover.".to_owned(),
            topology_mode: TopologyMode::Replication,
            node_count_choices: DEFAULT_REPLICATION_NODE_COUNTS.to_vec(),
            enable_wait_commands: true,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::RdbOnly,
                PersistenceMode::HybridAofRdb,
            ],
            fault_classes: REPLICATION_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: true,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: true,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "replication_blocking_and_pause" => Ok(FeatureWorkloadProfile {
            profile_id: "replication_blocking_and_pause".to_owned(),
            description: "Multi-node (2- and 3-node, including chained P -> R1 -> R2) blocking commands and CLIENT PAUSE replication sweep verifying role-switch -UNBLOCKED, FAILOVER TO under blocking consumers and CLIENT PAUSE WRITE|ALL, WAIT/WAITAOF, FULLRESYNC, partitions, and multi-DB replica convergence.".to_owned(),
            topology_mode: TopologyMode::Replication,
            node_count_choices: DEFAULT_REPLICATION_NODE_COUNTS.to_vec(),
            enable_wait_commands: true,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::RdbOnly,
                PersistenceMode::HybridAofRdb,
            ],
            fault_classes: REPLICATION_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: true,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "replication_extended_types" => Ok(FeatureWorkloadProfile {
            profile_id: "replication_extended_types".to_owned(),
            description: "Multi-node (2- and 3-node, including chained P -> R1 -> R2) extended data types and serialization replication sweep verifying Bitmaps/Bitfields, Geo, HyperLogLog, stateful DUMP/RESTORE, SORT/SORT_RO/COPY, WAIT/WAITAOF, FAILOVER TO, FULLRESYNC, partitions, and replica reads (GETBIT/BITCOUNT/BITPOS/BITFIELD_RO/PFCOUNT/GEODIST/GEOPOS/GEOHASH/GEOSEARCH/SORT_RO).".to_owned(),
            topology_mode: TopologyMode::Replication,
            node_count_choices: DEFAULT_REPLICATION_NODE_COUNTS.to_vec(),
            enable_wait_commands: true,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::RdbOnly,
                PersistenceMode::HybridAofRdb,
            ],
            fault_classes: REPLICATION_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: true,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: true,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        "replication_side_effects_completeness" => Ok(FeatureWorkloadProfile {
            profile_id: "replication_side_effects_completeness".to_owned(),
            description: "Multi-node (2- and 3-node, including chained P -> R1 -> R2) side-effect completeness replication sweep attaching Standard/BCAST PREFIX/OPTIN/NOLOOP TrackingProbe and SUBSCRIBE/PSUBSCRIBE/SSUBSCRIBE PubSub observers to BOTH primary and replicas across WAIT/WAITAOF, FAILOVER TO, FULLRESYNC, partitions, crashes, and observer reconnects.".to_owned(),
            topology_mode: TopologyMode::Replication,
            node_count_choices: DEFAULT_REPLICATION_NODE_COUNTS.to_vec(),
            enable_wait_commands: true,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::RdbOnly,
                PersistenceMode::HybridAofRdb,
            ],
            fault_classes: REPLICATION_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: true,
            acl_durability: false,
        }),
        "replication_acl_durability" => Ok(FeatureWorkloadProfile {
            profile_id: "replication_acl_durability".to_owned(),
            description: "Multi-node (2- and 3-node, including chained P -> R1 -> R2) ACL and aclfile crash-durability replication sweep configuring aclfile users.acl on all nodes, bootstrapping rw_user/ro_user/key_user + ACL SAVE across all nodes, exercising dynamic ACL SETUSER/DELUSER/SAVE/LOAD and -NOPERM enforcement alongside WAIT/WAITAOF, FAILOVER TO, FULLRESYNC, partitions, DiskErrno on users.acl, and crashes.".to_owned(),
            topology_mode: TopologyMode::Replication,
            node_count_choices: DEFAULT_REPLICATION_NODE_COUNTS.to_vec(),
            enable_wait_commands: true,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::RdbOnly,
                PersistenceMode::HybridAofRdb,
            ],
            fault_classes: REPLICATION_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: Vec::new(),
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: true,
        }),
        "cluster" => Ok(FeatureWorkloadProfile {
            profile_id: "cluster".to_owned(),
            description: "Unified strict optional Valkey Cluster sweep across 3- and 6-node topologies exercising failover, partitions, online CLUSTER MIGRATESLOTS, and full crash/disk/AOF/RDB faults under all safe-cluster invariants (expected to fail on stock gossip Cluster v1 and pass on safe Cluster v2).".to_owned(),
            topology_mode: TopologyMode::Cluster,
            node_count_choices: DEFAULT_CLUSTER_NODE_COUNTS.to_vec(),
            enable_wait_commands: false,
            plugins: Vec::new(),
            persistence_modes: vec![
                PersistenceMode::AofAlways,
                PersistenceMode::AofEverysec,
                PersistenceMode::HybridAofRdb,
            ],
            fault_classes: CLUSTER_FAULT_CLASSES.to_vec(),
            io_threads_choices: DEFAULT_IO_THREADS.to_vec(),
            server_conf_overrides: BTreeMap::new(),
            extra_info_sections: vec!["cluster_info".to_owned()],
            extra_command_templates: Vec::new(),
            extra_director_actions: Vec::new(),
            allow_fsync_dir_eio_during_bgrewrite: false,
            allow_io_threads_fsync_always_bug: false,
            allow_manifest_stat_eio_bug: false,
            allow_aof_off_rewrite_stale_incr_bug: false,
            allow_resp_aof_stream_pel_loss_bug: false,
            allow_everysec_fsync_discard_dirty_bug: false,
            allow_everysec_bgrewrite_torn_incr_bug: false,
            allow_everysec_fsync_misconf_deadlock_bug: false,
            allow_forkless_socket_close_assert_bug: false,
            allow_bitfield_overflow_fail_unpropagated_bug: false,
            allow_swapdb_tracking_stale_cache_bug: false,
            encoding_churn: false,
            enable_activedefrag: false,
            hash_field_expiry: false,
            scripting_functions: false,
            blocking_and_pause: false,
            extended_types: false,
            side_effects_completeness: false,
            acl_durability: false,
        }),
        _ => Err(format!(
            "unknown builtin profile `{name}`; expected one of: smoke, aof_crash, rdb_crash, hybrid_crash, persistence_single, engine_stress, hash_expiry, scripting_functions, blocking_and_pause, extended_types, side_effects_completeness, acl_durability, replication_async, replication_waitaof, replication_engine_stress, replication_hash_expiry, replication_scripting_functions, replication_blocking_and_pause, replication_extended_types, replication_side_effects_completeness, replication_acl_durability, cluster"
        )),
    }
}

/// Returns the non-empty effective persistence modes for `profile`.
pub(crate) fn effective_persistence_modes(
    profile: &FeatureWorkloadProfile,
) -> Vec<PersistenceMode> {
    if profile.persistence_modes.is_empty() {
        ALL_PERSISTENCE_MODES.to_vec()
    } else {
        profile.persistence_modes.clone()
    }
}

/// Returns the non-empty effective fault classes for `profile`.
pub(crate) fn effective_fault_classes(profile: &FeatureWorkloadProfile) -> Vec<FaultClass> {
    if profile.fault_classes.is_empty() {
        match profile.topology_mode {
            TopologyMode::Standalone => ALL_FAULT_CLASSES.to_vec(),
            TopologyMode::Replication => REPLICATION_FAULT_CLASSES.to_vec(),
            TopologyMode::Cluster => CLUSTER_FAULT_CLASSES.to_vec(),
        }
    } else {
        profile.fault_classes.clone()
    }
}

/// Returns the non-empty effective `io-threads` choices for `profile`.
pub(crate) fn effective_io_threads(profile: &FeatureWorkloadProfile) -> Vec<u32> {
    if profile.io_threads_choices.is_empty() {
        DEFAULT_IO_THREADS.to_vec()
    } else {
        profile.io_threads_choices.clone()
    }
}

/// Returns the non-empty effective server node counts for `profile`.
pub(crate) fn effective_node_counts(profile: &FeatureWorkloadProfile) -> Vec<u32> {
    match profile.topology_mode {
        TopologyMode::Standalone => vec![1],
        TopologyMode::Replication => {
            if profile.node_count_choices.is_empty() {
                DEFAULT_REPLICATION_NODE_COUNTS.to_vec()
            } else {
                profile.node_count_choices.clone()
            }
        }
        TopologyMode::Cluster => {
            if profile.node_count_choices.is_empty() {
                DEFAULT_CLUSTER_NODE_COUNTS.to_vec()
            } else {
                profile.node_count_choices.clone()
            }
        }
    }
}
