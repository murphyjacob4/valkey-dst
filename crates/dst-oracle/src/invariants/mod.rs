// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Built-in stock Valkey invariants (Series 1, Series 2, & Series 3 Cluster).

pub mod acked_durable;
pub mod acl_durability;
pub mod client_pause;
pub mod cluster;
pub mod cluster_safety;
pub mod fd_eventloop_leak;
pub mod history_integrity;
pub mod linearizable;
pub mod multi_atomic;
pub mod no_lost_visibility;
pub mod persistence_integrity;
pub mod process_crash;
pub mod recovery_liveness;
pub mod replica_lineage;
pub mod replication_safety;
pub mod side_effect_completeness;
pub mod wait_durability;

use crate::plugin::Invariant;

/// Returns all 26 built-in invariants in deterministic order (including `AclConfigDurability`,
/// `NoFdOrEventLoopLeak`, `ClientPauseSafety`, `TrackingCompleteness`, `PubSubCompleteness`,
/// all 9 Cluster invariants gated automatically on `TopologyMode::Cluster`, and 2 Replication
/// convergence/monotonicity invariants gated automatically on `TopologyMode::Replication`).
pub fn stock_invariants() -> Vec<Box<dyn Invariant>> {
    vec![
        Box::new(history_integrity::HistoryIntegrity),
        Box::new(persistence_integrity::PersistenceIntegrity),
        Box::new(acl_durability::AclConfigDurability),
        Box::new(process_crash::ProcessCrash),
        Box::new(fd_eventloop_leak::NoFdOrEventLoopLeak),
        Box::new(acked_durable::AckedDurable),
        Box::new(no_lost_visibility::NoLostVisibility),
        Box::new(side_effect_completeness::TrackingCompleteness),
        Box::new(side_effect_completeness::PubSubCompleteness),
        Box::new(linearizable::Linearizable),
        Box::new(multi_atomic::MultiAtomic),
        Box::new(client_pause::ClientPauseSafety),
        Box::new(replica_lineage::ReplicaLineage),
        Box::new(wait_durability::WaitDurability),
        Box::new(replication_safety::ReplicationReadMonotonicity),
        Box::new(replication_safety::ReplicationReplicaConvergence),
        Box::new(cluster::ClusterConfigDurability),
        Box::new(cluster::ClusterSlotConsistency),
        Box::new(cluster::SlotMigrationIntegrity),
        Box::new(cluster_safety::NoPartitionedRebootWrites),
        Box::new(cluster_safety::NoSplitBrainWrites),
        Box::new(cluster_safety::CrossFailoverDurability),
        Box::new(cluster_safety::ClusterReadMonotonicity),
        Box::new(cluster_safety::ClusterReplicaConvergence),
        Box::new(cluster_safety::ClusterGossipConvergence),
        Box::new(recovery_liveness::RecoveryLiveness),
    ]
}
