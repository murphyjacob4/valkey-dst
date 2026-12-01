// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Default fallback lists and effective-option helpers for [`FeatureWorkloadProfile`].
//!
//! All built-in profiles and reusable feature packs live purely as declarative JSON under
//! `suites/profiles/` and `suites/packs/` and are loaded via [`crate::profile_schema::ProfileResolver`].

use crate::{validate_profile_schema, FaultClass, FeatureWorkloadProfile, PersistenceMode};
use dst_schema::TopologyMode;

/// All five persistence modes supported by the swarm generator.
pub(crate) const ALL_PERSISTENCE_MODES: &[PersistenceMode] = &[
    PersistenceMode::AofAlways,
    PersistenceMode::AofEverysec,
    PersistenceMode::RdbOnly,
    PersistenceMode::HybridAofRdb,
    PersistenceMode::DynamicToggle,
];

/// All fourteen fault classes supported by standalone profiles.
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

/// All sixteen default fault classes supported by replication profiles.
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

/// All sixteen default fault classes supported by cluster profiles.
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

/// Default `io-threads` choices when a profile leaves `persistence.io_threads_choices` empty.
pub(crate) const DEFAULT_IO_THREADS: &[u32] = &[1, 2, 4];

pub(crate) fn validate_profile(profile: &FeatureWorkloadProfile) -> Result<(), String> {
    validate_profile_schema(profile)
}

pub(crate) fn effective_persistence_modes(
    profile: &FeatureWorkloadProfile,
) -> Vec<PersistenceMode> {
    if profile.persistence.modes.is_empty() {
        ALL_PERSISTENCE_MODES.to_vec()
    } else {
        profile.persistence.modes.clone()
    }
}

pub(crate) fn effective_fault_classes(
    profile: &FeatureWorkloadProfile,
    mode: TopologyMode,
) -> Vec<FaultClass> {
    if profile.faults.classes.is_empty() {
        let mut base = match mode {
            TopologyMode::Standalone => ALL_FAULT_CLASSES.to_vec(),
            TopologyMode::Replication => REPLICATION_FAULT_CLASSES.to_vec(),
            TopologyMode::Cluster => CLUSTER_FAULT_CLASSES.to_vec(),
        };
        for &fc in &profile.faults.add_classes {
            if !base.contains(&fc) {
                base.push(fc);
            }
        }
        base.retain(|fc| !profile.faults.exclude_classes.contains(fc));
        base
    } else {
        profile.faults.classes.clone()
    }
}

pub(crate) fn effective_io_threads(profile: &FeatureWorkloadProfile) -> Vec<u32> {
    if profile.persistence.io_threads_choices.is_empty() {
        DEFAULT_IO_THREADS.to_vec()
    } else {
        profile.persistence.io_threads_choices.clone()
    }
}
