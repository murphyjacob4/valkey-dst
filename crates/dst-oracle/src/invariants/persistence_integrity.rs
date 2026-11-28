// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `PersistenceIntegrity` safety invariant: surfaces disk-replay, static AOF/RDB checker,
//! live verification boot, and `ObservedSnapshot` vs `KvState` discrepancies.

use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use crate::snapshot_verifier::SnapshotCheckStage;

/// Verifies disk durability metadata, AOF/RDB static integrity, and live snapshot state equality.
pub struct PersistenceIntegrity;

impl Invariant for PersistenceIntegrity {
    fn name(&self) -> &'static str {
        "PersistenceIntegrity"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        for issue in ctx.durability_issues {
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: issue.message.clone(),
                node_id: Some(issue.node_id.clone()),
                op_id: None,
                eu_id: None,
                evidence: serde_json::json!({
                    "code": issue.code,
                    "snap_id": issue.snap_id,
                    "detail": issue.evidence,
                }),
            });
        }

        for outcome in ctx.snapshot_outcomes {
            let has_manifest_error = ctx
                .nodes
                .get(&outcome.node_id)
                .and_then(|t| t.snapshots.iter().find(|s| s.snap_id == outcome.snap_id))
                .is_some_and(|s| s.has_manifest_error);

            for issue in &outcome.issues {
                if has_manifest_error && issue.stage == SnapshotCheckStage::ServerBoot {
                    // Expected boot failure when durability already flagged a dangling/corrupt manifest.
                    continue;
                }
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "snapshot {} ({:?}): {}",
                        outcome.snap_id, issue.stage, issue.message
                    ),
                    node_id: Some(outcome.node_id.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "snap_id": outcome.snap_id,
                        "stage": issue.stage,
                        "path": issue.path,
                        "exit_code": issue.exit_code,
                        "detail": issue.detail,
                    }),
                });
            }

            for diff in &outcome.diffs {
                out.emit(Violation {
                    invariant: self.name(),
                    category: self.category(),
                    message: format!(
                        "snapshot {} state diff (db={}): {}",
                        outcome.snap_id, diff.db, diff.message
                    ),
                    node_id: Some(outcome.node_id.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "snap_id": outcome.snap_id,
                        "db": diff.db,
                        "key": diff.key,
                        "kind": diff.kind,
                        "detail": diff.evidence,
                    }),
                });
            }
        }
    }
}
