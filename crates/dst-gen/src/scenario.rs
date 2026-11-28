// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Curated regression and negative-control [`ScenarioBundle`] loader and validator.

use crate::ScenarioBundle;
use dst_schema::{validate_pair, SCHEMA_VERSION_V1};
use std::fs;
use std::path::Path;

/// Parses and strictly validates a self-contained [`ScenarioBundle`] JSON file.
pub fn load_scenario_bundle(path: &Path) -> Result<ScenarioBundle, String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read scenario bundle `{}`: {err}", path.display()))?;
    let bundle: ScenarioBundle = serde_json::from_str(&raw).map_err(|err| {
        format!(
            "failed to parse scenario bundle `{}`: {err}",
            path.display()
        )
    })?;
    validate_scenario_bundle(&bundle)
        .map_err(|err| format!("invalid scenario bundle `{}`: {err}", path.display()))?;
    Ok(bundle)
}

/// Validates schema version, metadata, and `(workload, schedule)` cross-file invariants.
pub(crate) fn validate_scenario_bundle(bundle: &ScenarioBundle) -> Result<(), String> {
    if bundle.schema_version != SCHEMA_VERSION_V1 {
        return Err(format!(
            "unsupported scenario bundle schema_version {}, expected {SCHEMA_VERSION_V1}",
            bundle.schema_version
        ));
    }
    if bundle.id.trim().is_empty() {
        return Err("scenario bundle id must not be empty".to_owned());
    }
    if let Some(bug) = &bundle.planted_bug {
        if bug.trim().is_empty() {
            return Err("scenario bundle planted_bug must not be empty when set".to_owned());
        }
    }
    validate_pair(&bundle.workload, &bundle.schedule)
        .map_err(|err| format!("schema validation failed: {err}"))?;
    Ok(())
}
