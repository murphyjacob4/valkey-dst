// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `HistoryIntegrity` safety invariant: surfaces structural JSONL loader and schema errors.

use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};

/// Emits one violation for every structural integrity issue detected by `loader::load_run_dir`.
pub struct HistoryIntegrity;

impl Invariant for HistoryIntegrity {
    fn name(&self) -> &'static str {
        "HistoryIntegrity"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        for issue in &ctx.run.history_issues {
            let location = match issue.line {
                Some(line) => format!("{}:{line}", issue.file),
                None => issue.file.clone(),
            };
            out.emit(Violation {
                invariant: self.name(),
                category: self.category(),
                message: format!("{location}: {}", issue.message),
                node_id: issue.node_id.clone(),
                op_id: issue.op_id,
                eu_id: None,
                evidence: serde_json::json!({
                    "file": issue.file,
                    "line": issue.line,
                    "message": issue.message,
                }),
            });
        }
    }
}
