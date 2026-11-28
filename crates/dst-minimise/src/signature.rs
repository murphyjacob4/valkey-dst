// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Anti-slippage root-cause failure signature extraction and matching.

use crate::{EvalOutcome, FailureSignature};
use dst_oracle::Violation;

/// Evidence keys inspected in priority order to extract a violation's subkind discriminant.
const SUBKIND_EVIDENCE_KEYS: &[&str] = &["subkind", "code", "stage", "kind", "marker"];

/// Deterministic priority rank for stock invariants (lower value = higher priority).
fn invariant_priority(invariant: &str) -> u8 {
    match invariant {
        "ProcessCrash" => 0,
        "PersistenceIntegrity" => 1,
        "AckedDurable" => 2,
        "NoLostVisibility" => 3,
        "Linearizable" => 4,
        "MultiAtomic" => 5,
        "WaitDurability" => 6,
        "RecoveryLiveness" => 7,
        "HistoryIntegrity" => 8,
        _ => 9,
    }
}

/// Renders a non-null JSON value as a deterministic discriminant string.
fn value_to_discriminant(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        other => Some(other.to_string()),
    }
}

/// Extracts the subkind discriminant from `violation.evidence`.
pub(crate) fn extract_subkind(v: &Violation) -> Option<String> {
    let obj = v.evidence.as_object()?;
    for &key in SUBKIND_EVIDENCE_KEYS {
        if let Some(val) = obj.get(key) {
            if let Some(disc) = value_to_discriminant(val) {
                return Some(disc);
            }
        }
    }
    None
}

/// Replaces hexadecimal pointer-like literals (`0x` followed by 4+ hex digits) with `0x*`
/// so sanitizer heap addresses remain stable across unrelated workload reductions.
fn mask_hex_addresses(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let at_word_start =
            i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if at_word_start
            && i + 2 < bytes.len()
            && bytes[i] == b'0'
            && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            let hex_len = j - (i + 2);
            let at_word_end =
                j == bytes.len() || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
            if hex_len >= 4 && at_word_end {
                out.push_str("0x*");
                i = j;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Extracts a stable crash locus discriminant for `ProcessCrash` violations.
pub(crate) fn extract_crash_locus(v: &Violation) -> Option<String> {
    if v.invariant != "ProcessCrash" {
        return None;
    }
    let obj = v.evidence.as_object()?;
    let marker = obj.get("marker").and_then(value_to_discriminant);
    let file = obj.get("file").and_then(value_to_discriminant);
    let snippet = obj.get("snippet").and_then(value_to_discriminant);

    if let Some(marker) = marker {
        let norm_snippet = snippet.and_then(|raw| {
            let sliced = match raw.find(&marker) {
                Some(idx) => &raw[idx..],
                None => raw.as_str(),
            };
            let masked = mask_hex_addresses(sliced.trim());
            let trimmed = masked.trim();
            if trimmed.is_empty() || trimmed == marker {
                None
            } else {
                Some(trimmed.to_owned())
            }
        });

        let mut locus = format!("marker:{marker}");
        if let Some(file) = file {
            locus.push_str("|file:");
            locus.push_str(&file);
        }
        if let Some(snip) = norm_snippet {
            locus.push_str("|snippet:");
            locus.push_str(&snip);
        }
        return Some(locus);
    }

    if let Some(sig) = obj.get("signal").and_then(value_to_discriminant) {
        return Some(format!("signal:{sig}"));
    }
    if let Some(code) = obj.get("exit_code").and_then(value_to_discriminant) {
        return Some(format!("exit_code:{code}"));
    }

    match (file, snippet) {
        (Some(f), Some(s)) => Some(format!("file:{f}|snippet:{}", mask_hex_addresses(&s))),
        (Some(f), None) => Some(format!("file:{f}")),
        (None, Some(s)) => Some(format!("snippet:{}", mask_hex_addresses(&s))),
        (None, None) => None,
    }
}

/// Extracts a deterministic root-cause [`FailureSignature`] from the highest-priority
/// violation in `outcome.report.violations`.
///
/// Returns `None` when `outcome.report.violations` is empty.
pub fn extract_signature(outcome: &EvalOutcome) -> Option<FailureSignature> {
    let best = outcome.report.violations.iter().min_by(|a, b| {
        invariant_priority(a.invariant)
            .cmp(&invariant_priority(b.invariant))
            .then_with(|| a.invariant.cmp(b.invariant))
            .then_with(|| a.node_id.cmp(&b.node_id))
            .then_with(|| a.message.cmp(&b.message))
            .then_with(|| a.op_id.cmp(&b.op_id))
            .then_with(|| extract_subkind(a).cmp(&extract_subkind(b)))
            .then_with(|| extract_crash_locus(a).cmp(&extract_crash_locus(b)))
    })?;

    Some(FailureSignature {
        invariant: best.invariant.to_owned(),
        subkind: extract_subkind(best),
        crash_locus: extract_crash_locus(best),
        baseline_had_disk_errno: outcome.had_injected_disk_errno,
    })
}

/// Checks whether a single [`Violation`] matches `sig`'s invariant, subkind, and crash locus.
fn violation_matches_signature(sig: &FailureSignature, v: &Violation) -> bool {
    v.invariant == sig.invariant
        && extract_subkind(v) == sig.subkind
        && extract_crash_locus(v) == sig.crash_locus
}

/// Returns `true` iff `outcome` reproduces the root-cause failure described by `sig`
/// without slipping onto a newly exposed injected disk-errno fault surface.
pub fn matches_signature(sig: &FailureSignature, outcome: &EvalOutcome) -> bool {
    // Monotonic Fault-Surface Guard: never accept a candidate that newly exposes an
    // injected disk errno fault when the baseline failure did not experience one.
    if !sig.baseline_had_disk_errno && outcome.had_injected_disk_errno {
        return false;
    }

    outcome
        .report
        .violations
        .iter()
        .any(|v| violation_matches_signature(sig, v))
}
