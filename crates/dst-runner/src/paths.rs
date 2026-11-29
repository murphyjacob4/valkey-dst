// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Portable binary, shim, suite, and repository discovery for `dst-runner`.
//!
//! Discovers all required paths strictly via CLI flags, environment variables,
//! `current_exe()`, `current_dir()`, and `PATH`, with zero hardcoded workstation
//! paths.

use dst_gen::FeatureWorkloadProfile;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Optional explicit path overrides supplied via CLI flags.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathOverrides {
    pub repo_root: Option<PathBuf>,
    pub valkey_bin_dir: Option<PathBuf>,
    pub shim_dir: Option<PathBuf>,
    pub rust_bin_dir: Option<PathBuf>,
    pub shadow_bin: Option<PathBuf>,
    pub shadow_libc: Option<PathBuf>,
}

/// Discovered repository, binary, shim, Shadow, and suite paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerPaths {
    pub repo_root: PathBuf,
    pub valkey_bin_dir: PathBuf,
    pub shim_dir: PathBuf,
    pub rust_bin_dir: PathBuf,
    pub shadow_bin: Option<PathBuf>,
    pub shadow_libc: Option<PathBuf>,
    pub suites_dir: PathBuf,
}

/// Validated absolute/resolved paths required to execute a Shadow simulation and
/// run `dst-oracle` snapshot verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedShadowBins {
    pub shadow_bin: PathBuf,
    pub shadow_libc: PathBuf,
    pub valkey_server: PathBuf,
    pub valkey_check_aof: PathBuf,
    pub valkey_check_rdb: PathBuf,
    pub simfaults_supervisor: PathBuf,
    pub libsimdisk_preload: PathBuf,
    pub libsimfaults_preload: PathBuf,
    pub libshadow_compat: PathBuf,
    pub simdisk_server: PathBuf,
    pub sim_client: PathBuf,
}

impl RunnerPaths {
    /// Discovers paths from CLI overrides, process environment, `current_exe()`,
    /// `current_dir()`, and `PATH`.
    pub fn discover(overrides: &PathOverrides) -> Result<Self, String> {
        let cwd = env::current_dir().ok();
        let exe = env::current_exe().ok();
        Self::discover_with_env(overrides, cwd.as_deref(), exe.as_deref(), |key| {
            env::var_os(key)
        })
    }

    /// Deterministic discovery helper parameterized over `cwd`, `exe`, and environment lookup.
    pub fn discover_with_env<F>(
        overrides: &PathOverrides,
        cwd: Option<&Path>,
        exe: Option<&Path>,
        get_env: F,
    ) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let env_path = |key: &str| -> Option<PathBuf> {
            get_env(key).filter(|v| !v.is_empty()).map(PathBuf::from)
        };

        let repo_root = if let Some(p) = &overrides.repo_root {
            p.clone()
        } else if let Some(p) =
            env_path("VALKEY_DST_ROOT").or_else(|| env_path("VALKEY_DST_REPO_ROOT"))
        {
            p
        } else if let Some(p) = exe.and_then(find_repo_root_upwards) {
            p
        } else if let Some(p) = cwd.and_then(find_repo_root_upwards) {
            p
        } else {
            return Err(
                "could not locate valkey-dst root (expected `Cargo.toml` + `crates/dst-runner/Cargo.toml` + `suites/`); \
                 run from inside the repository or pass `--dst-root <path>` / `--repo-root <path>` / `VALKEY_DST_ROOT`"
                    .to_owned(),
            );
        };

        let dst_dir = resolve_dst_dir(&repo_root);

        let valkey_bin_dir = overrides
            .valkey_bin_dir
            .clone()
            .or_else(|| env_path("VALKEY_BIN_DIR"))
            .unwrap_or_else(|| resolve_default_valkey_bin_dir(&repo_root, &dst_dir));

        let shim_dir = overrides
            .shim_dir
            .clone()
            .or_else(|| env_path("VALKEY_DST_SHIM_DIR"))
            .unwrap_or_else(|| dst_dir.join("c/build"));

        let rust_bin_dir = resolve_rust_bin_dir(
            overrides.rust_bin_dir.as_deref(),
            env_path("VALKEY_DST_RUST_BIN_DIR").as_deref(),
            exe,
            &dst_dir,
        );

        let shadow_bin = overrides
            .shadow_bin
            .clone()
            .or_else(|| env_path("VALKEY_DST_SHADOW_BIN"))
            .or_else(|| find_in_path("shadow", get_env("PATH").as_deref()));

        let shadow_libc = overrides
            .shadow_libc
            .clone()
            .or_else(|| env_path("VALKEY_DST_SHADOW_LIBC"))
            .or_else(|| discover_shadow_libc(shadow_bin.as_deref()));

        let suites_dir = dst_dir.join("suites");

        Ok(Self {
            repo_root,
            valkey_bin_dir,
            shim_dir,
            rust_bin_dir,
            shadow_bin,
            shadow_libc,
            suites_dir,
        })
    }

    /// Verifies that Shadow, `libshadow_libc.so`, Valkey binaries, C shims/supervisor,
    /// and Rust simulation binaries are all present and ready for a Shadow run.
    pub fn validate_for_shadow(&self) -> Result<ValidatedShadowBins, String> {
        let shadow_bin = self.shadow_bin.clone().ok_or_else(|| {
            "missing Shadow simulator binary `shadow` in PATH; install Shadow v3.3.0 \
             and add it to PATH, or pass `--shadow-bin <path>` / `VALKEY_DST_SHADOW_BIN`"
                .to_owned()
        })?;
        if !is_executable_file(&shadow_bin) {
            return Err(format!(
                "Shadow binary `{}` does not exist or is not executable; \
                 pass `--shadow-bin <path>` or set `VALKEY_DST_SHADOW_BIN`",
                shadow_bin.display()
            ));
        }

        let shadow_libc = self.shadow_libc.clone().ok_or_else(|| {
            format!(
                "could not locate `libshadow_libc.so` relative to `{}` or in standard system library paths; \
                 pass `--shadow-libc <path>` or set `VALKEY_DST_SHADOW_LIBC`",
                shadow_bin.display()
            )
        })?;
        if !shadow_libc.is_file() {
            return Err(format!(
                "Shadow preload library `{}` does not exist; \
                 pass `--shadow-libc <path>` or set `VALKEY_DST_SHADOW_LIBC`",
                shadow_libc.display()
            ));
        }

        let valkey_server = require_executable(
            &self.valkey_bin_dir.join("valkey-server"),
            "valkey-server",
            "build Valkey with `make VALKEY_DST=yes` or pass `--valkey-bin-dir <dir>` / `VALKEY_BIN_DIR`",
        )?;
        let valkey_check_aof = require_executable(
            &self.valkey_bin_dir.join("valkey-check-aof"),
            "valkey-check-aof",
            "build Valkey with `make VALKEY_DST=yes` or pass `--valkey-bin-dir <dir>` / `VALKEY_BIN_DIR`",
        )?;
        let valkey_check_rdb = require_executable(
            &self.valkey_bin_dir.join("valkey-check-rdb"),
            "valkey-check-rdb",
            "build Valkey with `make VALKEY_DST=yes` or pass `--valkey-bin-dir <dir>` / `VALKEY_BIN_DIR`",
        )?;

        let simfaults_supervisor = require_executable(
            &self.shim_dir.join("simfaults_supervisor"),
            "simfaults_supervisor",
            "run `make shims` or pass `--shim-dir <dir>` / `VALKEY_DST_SHIM_DIR`",
        )?;
        let libsimdisk_preload = require_file(
            &self.shim_dir.join("libsimdisk_preload.so"),
            "libsimdisk_preload.so",
            "run `make shims` or pass `--shim-dir <dir>` / `VALKEY_DST_SHIM_DIR`",
        )?;
        let libsimfaults_preload = require_file(
            &self.shim_dir.join("libsimfaults_preload.so"),
            "libsimfaults_preload.so",
            "run `make shims` or pass `--shim-dir <dir>` / `VALKEY_DST_SHIM_DIR`",
        )?;
        let libshadow_compat = require_file(
            &self.shim_dir.join("libshadow_compat.so"),
            "libshadow_compat.so",
            "run `make shims` or pass `--shim-dir <dir>` / `VALKEY_DST_SHIM_DIR`",
        )?;

        let simdisk_server = require_executable(
            &self.rust_bin_dir.join("simdisk_server"),
            "simdisk_server",
            "run `make build` or pass `--rust-bin-dir <dir>`",
        )?;
        let sim_client = require_executable(
            &self.rust_bin_dir.join("sim_client"),
            "sim_client",
            "run `make build` or pass `--rust-bin-dir <dir>`",
        )?;

        Ok(ValidatedShadowBins {
            shadow_bin,
            shadow_libc,
            valkey_server,
            valkey_check_aof,
            valkey_check_rdb,
            simfaults_supervisor,
            libsimdisk_preload,
            libsimfaults_preload,
            libshadow_compat,
            simdisk_server,
            sim_client,
        })
    }

    /// Resolves a profile name or path to a [`FeatureWorkloadProfile`].
    ///
    /// Lookup order:
    /// 1. Direct file path if `profile` exists on disk.
    /// 2. `<suites_dir>/profiles/<profile>.json` (or `<profile>` if it ends with `.json`).
    /// 3. `<suites_dir>/cluster/profiles/<profile>.json`.
    /// 4. Built-in profile via `dst_gen::builtin_profile`.
    pub fn load_profile(&self, profile: &str) -> Result<FeatureWorkloadProfile, String> {
        let direct = Path::new(profile);
        if direct.is_file() {
            return dst_gen::load_profile_from_file(direct);
        }

        let file_name = if profile.ends_with(".json") {
            profile.to_owned()
        } else {
            format!("{profile}.json")
        };
        let candidate_json = self.suites_dir.join("profiles").join(&file_name);
        if candidate_json.is_file() {
            return dst_gen::load_profile_from_file(&candidate_json);
        }

        let cluster_candidate = self.suites_dir.join("cluster/profiles").join(&file_name);
        if cluster_candidate.is_file() {
            return dst_gen::load_profile_from_file(&cluster_candidate);
        }

        dst_gen::builtin_profile(profile).map_err(|builtin_err| {
            format!(
                "could not load profile `{profile}` (not found at `{}` or `{}` and builtin lookup failed: {builtin_err})",
                candidate_json.display(),
                cluster_candidate.display()
            )
        })
    }

    /// Returns sorted `.json` negative-control scenario bundles under `suites/negative_controls/`.
    pub fn list_negative_control_bundles(&self) -> Result<Vec<PathBuf>, String> {
        list_sorted_json_files(&self.suites_dir.join("negative_controls"))
    }

    /// Returns sorted `.json` regression scenario bundles under `suites/regressions/`.
    pub fn list_regression_bundles(&self) -> Result<Vec<PathBuf>, String> {
        list_sorted_json_files(&self.suites_dir.join("regressions"))
    }

    /// Returns sorted `.json` Cluster v2 conformance bundles under `suites/cluster/conformance/`.
    pub fn list_cluster_conformance_bundles(&self) -> Result<Vec<PathBuf>, String> {
        list_sorted_json_files(&self.suites_dir.join("cluster/conformance"))
    }

    /// Returns sorted `.json` Cluster negative-control bundles under `suites/cluster/negative_controls/`.
    pub fn list_cluster_negative_control_bundles(&self) -> Result<Vec<PathBuf>, String> {
        list_sorted_json_files(&self.suites_dir.join("cluster/negative_controls"))
    }

    /// Returns sorted `.json` Cluster regression bundles under `suites/cluster/regressions/`.
    pub fn list_cluster_regression_bundles(&self) -> Result<Vec<PathBuf>, String> {
        list_sorted_json_files(&self.suites_dir.join("cluster/regressions"))
    }

    /// Root directory of the `valkey-dst` workspace (`Cargo.toml`, `Makefile`, `c/`, `suites/`).
    pub fn dst_dir(&self) -> PathBuf {
        resolve_dst_dir(&self.repo_root)
    }

    /// Path to the optional Valkey C++ unit-test binary (`<valkey_bin_dir>/unit/valkey-unit-gtests`).
    pub fn valkey_unit_gtests_bin(&self) -> PathBuf {
        self.valkey_bin_dir.join("unit/valkey-unit-gtests")
    }
}

fn is_standalone_dst_root(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file()
        && dir.join("crates/dst-runner/Cargo.toml").is_file()
        && dir.join("suites").is_dir()
}

fn resolve_dst_dir(repo_root: &Path) -> PathBuf {
    if is_standalone_dst_root(repo_root) {
        repo_root.to_path_buf()
    } else if repo_root.join("tests/dst/Cargo.toml").is_file() {
        repo_root.join("tests/dst")
    } else {
        repo_root.to_path_buf()
    }
}

fn resolve_default_valkey_bin_dir(repo_root: &Path, dst_dir: &Path) -> PathBuf {
    // Legacy monorepo layout (`<repo_root>/tests/dst` + `<repo_root>/src`).
    if dst_dir != repo_root {
        return repo_root.join("src");
    }
    // Standalone `valkey-dst`: prefer a sibling `../valkey/src` checkout when present.
    if let Some(parent) = repo_root.parent() {
        let sibling = parent.join("valkey/src");
        if sibling.is_dir() {
            return sibling;
        }
    }
    repo_root.join("../valkey/src")
}

/// Walks ancestors of `start` looking for either a standalone `valkey-dst` root
/// (`Cargo.toml` + `crates/dst-runner/Cargo.toml` + `suites/`) or a legacy in-tree
/// Valkey checkout (`tests/dst/Cargo.toml` + `src/Makefile`).
pub fn find_repo_root_upwards(start: &Path) -> Option<PathBuf> {
    let mut cur = if start.is_file() {
        start.parent()?
    } else {
        start
    };
    loop {
        if is_standalone_dst_root(cur)
            || (cur.join("tests/dst/Cargo.toml").is_file() && cur.join("src/Makefile").is_file())
        {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

fn resolve_rust_bin_dir(
    cli_override: Option<&Path>,
    env_override: Option<&Path>,
    exe: Option<&Path>,
    dst_dir: &Path,
) -> PathBuf {
    if let Some(p) = cli_override {
        return p.to_path_buf();
    }
    if let Some(p) = env_override {
        return p.to_path_buf();
    }

    let exe_dir = exe.and_then(|p| p.parent()).map(Path::to_path_buf);
    if let Some(ref dir) = exe_dir {
        if has_rust_sim_bins(dir) {
            return dir.clone();
        }
        // When running under `cargo test`, `current_exe()` is `target/<profile>/deps/<test_bin>`.
        if dir.file_name().and_then(|s| s.to_str()) == Some("deps") {
            if let Some(parent) = dir.parent() {
                if has_rust_sim_bins(parent) {
                    return parent.to_path_buf();
                }
            }
        }
    }

    let release_dir = dst_dir.join("target/release");
    if has_rust_sim_bins(&release_dir) {
        return release_dir;
    }

    let debug_dir = dst_dir.join("target/debug");
    if has_rust_sim_bins(&debug_dir) {
        return debug_dir;
    }

    if let Some(dir) = exe_dir {
        if dir.file_name().and_then(|s| s.to_str()) == Some("deps") {
            if let Some(parent) = dir.parent() {
                return parent.to_path_buf();
            }
        }
        return dir;
    }

    release_dir
}

fn has_rust_sim_bins(dir: &Path) -> bool {
    is_executable_file(&dir.join("simdisk_server")) && is_executable_file(&dir.join("sim_client"))
}

/// Searches `PATH` entries for an executable regular file named `name`.
pub fn find_in_path(name: &str, path_var: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let path_var = path_var?;
    for dir in env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Locates `libshadow_libc.so` relative to `shadow_bin` or in standard system library paths.
pub fn discover_shadow_libc(shadow_bin: Option<&Path>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(bin) = shadow_bin {
        let mut bases = Vec::new();
        if let Some(parent) = bin.parent() {
            bases.push(parent.to_path_buf());
        }
        if let Ok(canon) = fs::canonicalize(bin) {
            if let Some(parent) = canon.parent() {
                if !bases.iter().any(|b| b == parent) {
                    bases.push(parent.to_path_buf());
                }
            }
        }
        for shadow_dir in bases {
            if let Some(prefix) = shadow_dir.parent() {
                candidates.push(prefix.join("lib/libshadow_libc.so"));
                candidates.push(prefix.join("lib/preload-libc/libshadow_libc.so"));
                candidates.push(prefix.join("lib64/libshadow_libc.so"));
            }
        }
    }
    candidates.push(PathBuf::from("/usr/local/lib/libshadow_libc.so"));
    candidates.push(PathBuf::from("/usr/lib/libshadow_libc.so"));

    candidates.into_iter().find(|p| p.is_file())
}

/// Returns `true` iff `path` exists as a regular file with at least one execute bit set.
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

fn require_executable(path: &Path, name: &str, hint: &str) -> Result<PathBuf, String> {
    if is_executable_file(path) {
        Ok(path.to_path_buf())
    } else {
        Err(format!(
            "missing required executable `{name}` at `{}`; {hint}",
            path.display()
        ))
    }
}

fn require_file(path: &Path, name: &str, hint: &str) -> Result<PathBuf, String> {
    if path.is_file() {
        Ok(path.to_path_buf())
    } else {
        Err(format!(
            "missing required library `{name}` at `{}`; {hint}",
            path.display()
        ))
    }
}

fn list_sorted_json_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Err(format!(
            "suite directory does not exist: `{}`",
            dir.display()
        ));
    }
    let rd = fs::read_dir(dir)
        .map_err(|e| format!("failed to read suite directory `{}`: {e}", dir.display()))?;
    let mut files = Vec::new();
    for entry in rd {
        let entry =
            entry.map_err(|e| format!("failed reading entry in `{}`: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("json") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn make_exec(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, b"#!/bin/sh\nexit 0\n").unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    fn make_file(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, b"dummy").unwrap();
    }

    fn make_fake_repo(root: &Path) {
        make_file(&root.join("tests/dst/Cargo.toml"));
        make_file(&root.join("src/Makefile"));
    }

    #[test]
    fn discovers_repo_root_and_defaults_from_cwd() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("valkey");
        make_fake_repo(&repo);
        let nested = repo.join("tests/dst/crates/dst-runner");
        fs::create_dir_all(&nested).unwrap();

        let paths =
            RunnerPaths::discover_with_env(&PathOverrides::default(), Some(&nested), None, |_| {
                None
            })
            .unwrap();

        assert_eq!(paths.repo_root, repo);
        assert_eq!(paths.valkey_bin_dir, repo.join("src"));
        assert_eq!(paths.shim_dir, repo.join("tests/dst/c/build"));
        assert_eq!(paths.suites_dir, repo.join("tests/dst/suites"));
    }

    #[test]
    fn discovers_standalone_valkey_dst_root_and_sibling_valkey() {
        let tmp = TempDir::new().unwrap();
        let dst = tmp.path().join("valkey-dst");
        make_file(&dst.join("Cargo.toml"));
        make_file(&dst.join("crates/dst-runner/Cargo.toml"));
        fs::create_dir_all(dst.join("suites")).unwrap();
        let sibling_valkey_src = tmp.path().join("valkey/src");
        fs::create_dir_all(&sibling_valkey_src).unwrap();

        let nested = dst.join("crates/dst-runner/src");
        fs::create_dir_all(&nested).unwrap();

        let paths =
            RunnerPaths::discover_with_env(&PathOverrides::default(), Some(&nested), None, |_| {
                None
            })
            .unwrap();

        assert_eq!(paths.repo_root, dst);
        assert_eq!(paths.dst_dir(), dst);
        assert_eq!(paths.valkey_bin_dir, sibling_valkey_src);
        assert_eq!(paths.shim_dir, dst.join("c/build"));
        assert_eq!(paths.suites_dir, dst.join("suites"));
    }

    #[test]
    fn discovery_precedence_cli_over_env_over_defaults() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("valkey");
        make_fake_repo(&repo);

        let shadow_prefix = tmp.path().join("shadow-prefix");
        let shadow_bin = shadow_prefix.join("bin/shadow");
        let shadow_libc = shadow_prefix.join("lib/preload-libc/libshadow_libc.so");
        make_exec(&shadow_bin);
        make_file(&shadow_libc);

        let mut env_map: BTreeMap<&str, OsString> = BTreeMap::new();
        env_map.insert("VALKEY_DST_REPO_ROOT", repo.as_os_str().to_os_string());
        env_map.insert("VALKEY_BIN_DIR", OsString::from("/env/valkey"));
        env_map.insert("VALKEY_DST_SHIM_DIR", OsString::from("/env/shims"));
        env_map.insert("PATH", shadow_prefix.join("bin").into_os_string());

        let overrides = PathOverrides {
            valkey_bin_dir: Some(PathBuf::from("/cli/valkey")),
            ..PathOverrides::default()
        };

        let paths =
            RunnerPaths::discover_with_env(&overrides, None, None, |k| env_map.get(k).cloned())
                .unwrap();

        assert_eq!(paths.repo_root, repo);
        assert_eq!(paths.valkey_bin_dir, PathBuf::from("/cli/valkey"));
        assert_eq!(paths.shim_dir, PathBuf::from("/env/shims"));
        assert_eq!(paths.shadow_bin.as_deref(), Some(shadow_bin.as_path()));
        assert_eq!(paths.shadow_libc.as_deref(), Some(shadow_libc.as_path()));
    }

    #[test]
    fn validate_for_shadow_reports_missing_shadow_and_succeeds_when_populated() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("valkey");
        make_fake_repo(&repo);

        let mut paths = RunnerPaths::discover_with_env(
            &PathOverrides {
                repo_root: Some(repo.clone()),
                ..PathOverrides::default()
            },
            None,
            None,
            |_| None,
        )
        .unwrap();
        let err = paths.validate_for_shadow().unwrap_err();
        assert!(
            err.contains("shadow"),
            "expected actionable error, got: {err}"
        );

        let shadow_prefix = tmp.path().join("shadow");
        let shadow_bin = shadow_prefix.join("bin/shadow");
        let shadow_libc = shadow_prefix.join("lib/libshadow_libc.so");
        make_exec(&shadow_bin);
        make_file(&shadow_libc);
        paths.shadow_bin = Some(shadow_bin);
        paths.shadow_libc = Some(shadow_libc);

        for bin in ["valkey-server", "valkey-check-aof", "valkey-check-rdb"] {
            make_exec(&paths.valkey_bin_dir.join(bin));
        }
        make_exec(&paths.shim_dir.join("simfaults_supervisor"));
        for so in [
            "libsimdisk_preload.so",
            "libsimfaults_preload.so",
            "libshadow_compat.so",
        ] {
            make_file(&paths.shim_dir.join(so));
        }
        for bin in ["simdisk_server", "sim_client"] {
            make_exec(&paths.rust_bin_dir.join(bin));
        }

        let validated = paths.validate_for_shadow().unwrap();
        assert!(validated.valkey_server.ends_with("valkey-server"));
        assert!(validated.simdisk_server.ends_with("simdisk_server"));
        assert!(validated.sim_client.ends_with("sim_client"));
    }
}
