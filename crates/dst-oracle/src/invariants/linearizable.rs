// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `Linearizable` safety invariant: emits linearizability, return-value, TTL-bound,
//! and provenance violations discovered by `linearizability::solve_linearizability`.

use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};

/// Emits every `"Linearizable"` violation from [`crate::linearizability::LinearizabilitySolution`].
pub struct Linearizable;

impl Invariant for Linearizable {
    fn name(&self) -> &'static str {
        "Linearizable"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        for v in &ctx.lin.violations {
            if v.invariant != "Linearizable" {
                continue;
            }
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: v.message.clone(),
                node_id: v.node_id.clone(),
                op_id: v.op_id,
                eu_id: v.eu_id.clone(),
                evidence: v.evidence.clone(),
            });
        }
    }
}
