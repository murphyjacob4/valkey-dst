// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Built-in stock Valkey invariants (Series 1, Series 2, & Series 3 Cluster).

pub mod acked_durable;
pub mod cluster;
pub mod cluster_v2;
pub mod history_integrity;
pub mod linearizable;
pub mod multi_atomic;
pub mod no_lost_visibility;
pub mod persistence_integrity;
pub mod process_crash;
pub mod recovery_liveness;
pub mod replica_lineage;
pub mod wait_durability;

use crate::plugin::Invariant;

/// Returns all 13 built-in stock Valkey invariants in deterministic order.
pub fn stock_invariants() -> Vec<Box<dyn Invariant>> {
    vec![
        Box::new(history_integrity::HistoryIntegrity),
        Box::new(persistence_integrity::PersistenceIntegrity),
        Box::new(process_crash::ProcessCrash),
        Box::new(acked_durable::AckedDurable),
        Box::new(no_lost_visibility::NoLostVisibility),
        Box::new(linearizable::Linearizable),
        Box::new(multi_atomic::MultiAtomic),
        Box::new(replica_lineage::ReplicaLineage),
        Box::new(wait_durability::WaitDurability),
        Box::new(cluster::ClusterConfigDurability),
        Box::new(cluster::ClusterSlotConsistency),
        Box::new(cluster::SlotMigrationIntegrity),
        Box::new(recovery_liveness::RecoveryLiveness),
    ]
}
