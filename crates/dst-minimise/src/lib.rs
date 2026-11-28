// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Clean-room BSD-3-Clause hierarchical `ddmin` test-case reducer (`dst-minimise`).

pub mod ops_shrink;
pub mod reducer;
pub mod signature;

use dst_oracle::CheckReport;
use dst_schema::{ClientHistoryRecord, FaultSchedule, WorkloadSpec};
use serde::{Deserialize, Serialize};

pub use crate::reducer::minimise;
pub use crate::signature::{extract_signature, matches_signature};

/// Structured root-cause predicate preventing bug slippage during minimisation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureSignature {
    pub invariant: String,
    pub subkind: Option<String>,
    pub crash_locus: Option<String>,
    pub baseline_had_disk_errno: bool,
}

/// Evaluation outcome returned by a [`CandidateEvaluator`] for one candidate run.
#[derive(Debug, Clone)]
pub struct EvalOutcome {
    pub report: CheckReport,
    pub had_injected_disk_errno: bool,
    pub latest_fired_atom_ms: Option<u64>,
    pub client_ops: Vec<ClientHistoryRecord>,
}

/// Pluggable evaluator interface allowing both live Shadow runs and deterministic unit tests.
pub trait CandidateEvaluator: Sync {
    fn evaluate(
        &self,
        workload: &WorkloadSpec,
        schedule: &FaultSchedule,
    ) -> Result<EvalOutcome, String>;
}

/// Knobs controlling hierarchical reduction phases.
#[derive(Debug, Clone)]
pub struct MinimiseConfig {
    pub jobs: usize,
    pub shrink_horizon: bool,
    pub shrink_params: bool,
    pub shrink_workers: bool,
    pub shrink_ops: bool,
    pub max_evals: usize,
    pub confirm_determinism: bool,
}

impl Default for MinimiseConfig {
    fn default() -> Self {
        Self {
            jobs: 4,
            shrink_horizon: true,
            shrink_params: true,
            shrink_workers: true,
            shrink_ops: true,
            max_evals: 200,
            confirm_determinism: true,
        }
    }
}

/// Summary and reduced artifacts emitted by [`minimise`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinimiseSummary {
    pub signature: FailureSignature,
    pub evals_run: usize,
    pub cache_hits: usize,
    pub initial_atoms: usize,
    pub final_atoms: usize,
    pub initial_stop_time_ms: u64,
    pub final_stop_time_ms: u64,
    pub initial_steps: Option<usize>,
    pub final_steps: Option<usize>,
    pub deterministic_confirmed: bool,
    pub phase_log: Vec<String>,
}

/// Full output returned by [`minimise`].
#[derive(Debug, Clone)]
pub struct MinimiseResult {
    pub summary: MinimiseSummary,
    pub workload: WorkloadSpec,
    pub schedule: FaultSchedule,
}
