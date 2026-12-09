// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Byte-identical run-tree SHA-256 hashing and determinism verification.
//!
//! Walks every regular file under a run directory in sorted relative-path order,
//! excluding a narrow allowlist of wall-clock/path-only metadata files, normalizing
//! ephemeral scratch `work_root` prefixes in `shadow.data/**` and `conf/**`, and
//! normalizing the `run_dir` field of `oracle_report.json`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};

/// Relative paths (forward-slash normalized) excluded from byte-identical hashing
/// because they contain wall-clock durations or ephemeral scratch paths.
pub const EXCLUDED_WALL_CLOCK_FILES: &[&str] = &[
    "run_meta.json",
    "shadow.stdout.log",
    "shadow.stderr.log",
    "shadow.data/sim-stats.json",
    "shadow.yaml",
];

/// Sorted map of relative file paths to lowercase hex SHA-256 digests for a run directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunTreeDigest {
    pub files: BTreeMap<String, String>,
}

/// Content hash mismatch on a file present in both compared trees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDigestMismatch {
    pub rel_path: String,
    pub left_sha256: String,
    pub right_sha256: String,
}

/// Exact structural and content diff between two [`RunTreeDigest`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeDiff {
    pub only_in_left: Vec<String>,
    pub only_in_right: Vec<String>,
    pub content_mismatches: Vec<FileDigestMismatch>,
}

impl TreeDiff {
    /// Returns `true` iff both trees have identical file sets and identical SHA-256 digests.
    pub fn is_identical(&self) -> bool {
        self.only_in_left.is_empty()
            && self.only_in_right.is_empty()
            && self.content_mismatches.is_empty()
    }
}

impl fmt::Display for TreeDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_identical() {
            return write!(f, "trees are byte-identical");
        }
        let mut first = true;
        for p in &self.only_in_left {
            if !first {
                writeln!(f)?;
            }
            first = false;
            write!(f, "  only in left:  {p}")?;
        }
        for p in &self.only_in_right {
            if !first {
                writeln!(f)?;
            }
            first = false;
            write!(f, "  only in right: {p}")?;
        }
        for m in &self.content_mismatches {
            if !first {
                writeln!(f)?;
            }
            first = false;
            write!(
                f,
                "  sha256 mismatch on {}: left={} right={}",
                m.rel_path, m.left_sha256, m.right_sha256
            )?;
        }
        Ok(())
    }
}

/// Outcome failure from [`verify_determinism_digests`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeterminismFailure {
    /// Two runs with the same seed produced different files or bytes.
    NonDeterministic(TreeDiff),
    /// Two runs with distinct seeds produced byte-identical trees.
    NoSeedDivergence,
}

impl fmt::Display for DeterminismFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonDeterministic(diff) => {
                write!(f, "same-seed runs diverged:\n{diff}")
            }
            Self::NoSeedDivergence => {
                write!(
                    f,
                    "distinct seeds produced byte-identical outputs (seed had no observable effect)"
                )
            }
        }
    }
}

/// Returns `true` iff `rel_path` (forward-slash separated) is in the wall-clock exclusion list.
pub fn is_excluded_rel_path(rel_path: &str) -> bool {
    EXCLUDED_WALL_CLOCK_FILES.contains(&rel_path)
}

/// Compares two [`RunTreeDigest`]s deterministically.
pub fn diff_trees(left: &RunTreeDigest, right: &RunTreeDigest) -> TreeDiff {
    let mut only_in_left = Vec::new();
    let mut only_in_right = Vec::new();
    let mut content_mismatches = Vec::new();

    for (rel, left_hash) in &left.files {
        match right.files.get(rel) {
            None => only_in_left.push(rel.clone()),
            Some(right_hash) if left_hash != right_hash => {
                content_mismatches.push(FileDigestMismatch {
                    rel_path: rel.clone(),
                    left_sha256: left_hash.clone(),
                    right_sha256: right_hash.clone(),
                });
            }
            Some(_) => {}
        }
    }
    for rel in right.files.keys() {
        if !left.files.contains_key(rel) {
            only_in_right.push(rel.clone());
        }
    }

    TreeDiff {
        only_in_left,
        only_in_right,
        content_mismatches,
    }
}

/// Asserts `run_a1 == run_a2` (same-seed reproducibility) and `run_a1 != run_b`
/// (distinct-seed divergence).
pub fn verify_determinism_digests(
    run_a1: &RunTreeDigest,
    run_a2: &RunTreeDigest,
    run_b: &RunTreeDigest,
) -> Result<(), DeterminismFailure> {
    let same_seed_diff = diff_trees(run_a1, run_a2);
    if !same_seed_diff.is_identical() {
        return Err(DeterminismFailure::NonDeterministic(same_seed_diff));
    }
    let diff_seed_diff = diff_trees(run_a1, run_b);
    if diff_seed_diff.is_identical() {
        return Err(DeterminismFailure::NoSeedDivergence);
    }
    Ok(())
}

/// Hashes every non-allowlisted regular file under `run_dir` in sorted relative-path order.
///
/// If `work_root_override` is supplied (or auto-detected from `conf/*.conf`), occurrences
/// of the scratch work-root prefix in `shadow.data/**` and `conf/**` are normalized to
/// `<WORK_ROOT>` before hashing. For `oracle_report.json`, the top-level `"run_dir"` field
/// is normalized to `"<RUN_DIR>"`.
pub fn hash_run_tree(
    run_dir: &Path,
    work_root_override: Option<&Path>,
) -> Result<RunTreeDigest, String> {
    if !run_dir.is_dir() {
        return Err(format!(
            "cannot hash run directory `{}`: directory does not exist",
            run_dir.display()
        ));
    }

    let prefixes = collect_work_root_prefixes(run_dir, work_root_override);

    let mut rel_files: Vec<(String, PathBuf)> = Vec::new();
    collect_regular_files(run_dir, run_dir, &mut rel_files)?;
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut files = BTreeMap::new();
    for (rel, full_path) in rel_files {
        if is_excluded_rel_path(&rel) {
            continue;
        }
        let raw = fs::read(&full_path)
            .map_err(|e| format!("failed to read `{}`: {e}", full_path.display()))?;
        let digest = hash_file_bytes(&rel, &raw, &prefixes);
        files.insert(rel, digest);
    }

    Ok(RunTreeDigest { files })
}

fn collect_regular_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let rd = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory `{}`: {e}", dir.display()))?;
    let mut entries = Vec::new();
    for entry in rd {
        let entry =
            entry.map_err(|e| format!("failed reading entry in `{}`: {e}", dir.display()))?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;
        if meta.file_type().is_dir() {
            collect_regular_files(root, &path, out)?;
        } else if meta.file_type().is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix failed on `{}`: {e}", path.display()))?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_str, path));
        }
    }
    Ok(())
}

fn collect_work_root_prefixes(run_dir: &Path, work_root_override: Option<&Path>) -> Vec<Vec<u8>> {
    let mut raw_prefixes: Vec<String> = Vec::new();
    let mut push_path = |p: &Path| {
        let s = p.to_string_lossy().trim_end_matches('/').to_owned();
        if !s.is_empty() && !raw_prefixes.contains(&s) {
            raw_prefixes.push(s);
        }
        if let Ok(canon) = fs::canonicalize(p) {
            let cs = canon.to_string_lossy().trim_end_matches('/').to_owned();
            if !cs.is_empty() && !raw_prefixes.contains(&cs) {
                raw_prefixes.push(cs);
            }
        }
    };

    if let Some(wr) = work_root_override {
        push_path(wr);
    }
    if let Some(detected) = detect_recorded_work_root(run_dir) {
        push_path(&detected);
    }
    push_path(run_dir);

    // Replace longest prefixes first so nested paths don't partially match.
    raw_prefixes.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    raw_prefixes.into_iter().map(String::into_bytes).collect()
}

/// Attempts to detect the original scratch `work_root` recorded inside `<run_dir>/conf/*.conf`
/// (`dir <work_root>/data/<node_id>`), allowing deterministic comparison even after a run
/// directory has been copied or relocated.
pub fn detect_recorded_work_root(run_dir: &Path) -> Option<PathBuf> {
    let conf_dir = run_dir.join("conf");
    if !conf_dir.is_dir() {
        return None;
    }
    let mut confs: Vec<PathBuf> = fs::read_dir(&conf_dir)
        .ok()?
        .filter_map(|e| e.ok().map(|de| de.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf"))
        .collect();
    confs.sort();

    for conf_path in confs {
        let Ok(text) = fs::read_to_string(&conf_path) else {
            continue;
        };
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("dir ") {
                let raw = rest.trim();
                let unquoted = if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
                    &raw[1..raw.len() - 1]
                } else {
                    raw
                };
                let data_node_path = Path::new(unquoted);
                if let Some(data_dir) = data_node_path.parent() {
                    if data_dir.file_name().and_then(|s| s.to_str()) == Some("data") {
                        if let Some(work_root) = data_dir.parent() {
                            return Some(work_root.to_path_buf());
                        }
                    }
                }
            }
        }
    }
    None
}

fn hash_file_bytes(rel: &str, raw: &[u8], prefixes: &[Vec<u8>]) -> String {
    if rel == "oracle_report.json" {
        if let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(raw) {
            if let Some(obj) = val.as_object_mut() {
                if obj.contains_key("run_dir") {
                    obj.insert(
                        "run_dir".to_owned(),
                        serde_json::Value::String("<RUN_DIR>".to_owned()),
                    );
                }
            }
            if let Ok(canonical) = serde_json::to_vec(&val) {
                let normalized = normalize_prefixes(&canonical, prefixes);
                return sha256_hex(&normalized);
            }
        }
    }

    if rel.starts_with("shadow.data/")
        || rel.starts_with("conf/")
        || rel.starts_with("traces/")
        || rel == "node_samples.jsonl"
        || rel == "client/node_samples.jsonl"
        || rel == "side_effects.jsonl"
        || rel == "client/side_effects.jsonl"
        || rel == "client_history.jsonl"
        || rel == "client/client_history.jsonl"
        || rel == "director_trace.jsonl"
        || rel == "client/director_trace.jsonl"
    {
        let normalized = normalize_prefixes(raw, prefixes);
        return sha256_hex(&normalized);
    }

    sha256_hex(raw)
}

fn normalize_prefixes(input: &[u8], prefixes: &[Vec<u8>]) -> Vec<u8> {
    let mut cur = input.to_vec();
    for needle in prefixes {
        if !needle.is_empty() {
            cur = replace_bytes(&cur, needle, b"<WORK_ROOT>");
        }
    }
    cur
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

/// Computes lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_rel(root: &Path, rel: &str, bytes: &[u8]) {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, bytes).unwrap();
    }

    fn populate_run(root: &Path, scratch_label: &str, seed_body: &str, wall_ms: u64) {
        let scratch = format!("/dev/shm/valkey-dst-{scratch_label}");
        write_rel(root, "workload.json", seed_body.as_bytes());
        write_rel(root, "fault_schedule.json", b"{\"seed\":1}\n");
        write_rel(root, "client_history.jsonl", b"{\"op_id\":1}\n");
        write_rel(root, "traces/n1/node_trace.jsonl", b"{\"seq\":1}\n");
        write_rel(root, "snapshots/n1/final/dump.rdb", b"REDIS0012");
        write_rel(
            root,
            "conf/n1.conf",
            format!("bind 11.0.0.1\ndir {scratch}/data/n1\n").as_bytes(),
        );
        write_rel(
            root,
            "shadow.data/hosts/n1/simfaults_supervisor.1000.stderr",
            format!("loaded config {scratch}/conf/n1.conf ok\n").as_bytes(),
        );
        write_rel(
            root,
            "node_samples.jsonl",
            format!(
                "{{\"seq\":1,\"fields\":{{\"config_file\":\"{scratch}/conf/n1.conf\",\"role\":\"master\"}}}}\n"
            )
            .as_bytes(),
        );
        write_rel(
            root,
            "oracle_report.json",
            format!("{{\"ok\":true,\"run_dir\":\"{scratch}\",\"violations\":[]}}\n").as_bytes(),
        );
        // Allowlisted wall-clock files intentionally vary across runs.
        write_rel(
            root,
            "run_meta.json",
            format!("{{\"wall_ms\":{wall_ms}}}\n").as_bytes(),
        );
        write_rel(
            root,
            "shadow.stdout.log",
            format!("elapsed={wall_ms}ms\n").as_bytes(),
        );
        write_rel(
            root,
            "shadow.stderr.log",
            format!("stderr={wall_ms}\n").as_bytes(),
        );
        write_rel(
            root,
            "shadow.data/sim-stats.json",
            format!("{{\"real_time_ms\":{wall_ms}}}\n").as_bytes(),
        );
        write_rel(
            root,
            "shadow.yaml",
            format!("work_root: {scratch}\n").as_bytes(),
        );
    }

    #[test]
    fn identical_trees_pass_with_wall_clock_and_work_root_normalization() {
        let d1 = TempDir::new().unwrap();
        let d2 = TempDir::new().unwrap();
        let d_other = TempDir::new().unwrap();

        populate_run(d1.path(), "aaaa1111", "{\"seed\":1001}\n", 123);
        populate_run(d2.path(), "bbbb2222", "{\"seed\":1001}\n", 987);
        populate_run(d_other.path(), "cccc3333", "{\"seed\":1002}\n", 456);

        let h1 = hash_run_tree(d1.path(), None).unwrap();
        let h2 = hash_run_tree(d2.path(), None).unwrap();
        let hb = hash_run_tree(d_other.path(), None).unwrap();

        assert!(verify_determinism_digests(&h1, &h2, &hb).is_ok());
        assert!(!h1.files.contains_key("run_meta.json"));
        assert!(!h1.files.contains_key("shadow.yaml"));
        assert!(!h1.files.contains_key("shadow.data/sim-stats.json"));
        assert!(h1.files.contains_key("oracle_report.json"));
        assert!(h1
            .files
            .contains_key("shadow.data/hosts/n1/simfaults_supervisor.1000.stderr"));
    }

    #[test]
    fn single_byte_diff_is_detected() {
        let d1 = TempDir::new().unwrap();
        let d2 = TempDir::new().unwrap();

        populate_run(d1.path(), "aaaa", "{\"seed\":1001}\n", 10);
        populate_run(d2.path(), "bbbb", "{\"seed\":1001}\n", 20);
        // Flip a single byte in snapshot payload.
        write_rel(d2.path(), "snapshots/n1/final/dump.rdb", b"REDIS0013");

        let h1 = hash_run_tree(d1.path(), None).unwrap();
        let h2 = hash_run_tree(d2.path(), None).unwrap();
        let diff = diff_trees(&h1, &h2);
        assert!(!diff.is_identical());
        assert_eq!(diff.content_mismatches.len(), 1);
        assert_eq!(
            diff.content_mismatches[0].rel_path,
            "snapshots/n1/final/dump.rdb"
        );
    }

    #[test]
    fn identical_distinct_seeds_fails_divergence_check() {
        let d1 = TempDir::new().unwrap();
        let d2 = TempDir::new().unwrap();
        populate_run(d1.path(), "aaaa", "{\"seed\":1001}\n", 10);
        populate_run(d2.path(), "bbbb", "{\"seed\":1001}\n", 20);

        let h1 = hash_run_tree(d1.path(), None).unwrap();
        let h2 = hash_run_tree(d2.path(), None).unwrap();
        let err = verify_determinism_digests(&h1, &h2, &h2).unwrap_err();
        assert_eq!(err, DeterminismFailure::NoSeedDivergence);
    }
}
