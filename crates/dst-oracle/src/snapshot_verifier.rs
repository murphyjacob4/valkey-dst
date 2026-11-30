// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Mandatory two-stage snapshot verifier using Valkey's own `valkey-check-rdb`,
//! `valkey-check-aof`, and a live `valkey-server` inspected over a Unix socket
//! with `SIMFAULTS_FIXED_REALTIME_MS=1000`.

use crate::loader::OracleError;
use dst_schema::{NodeRole, RespValue};
use serde::{Deserialize, Serialize};
use sim_client::resp::{encode_command, RespDecoder};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
use tempfile::{Builder, TempDir};

/// Fixed wall-clock millisecond timestamp (`1970-01-01T00:00:01.000Z`) used to pin
/// `CLOCK_REALTIME` inside verification `valkey-server` instances so year-2000 Shadow
/// timestamps never expire during RDB/AOF loading or inspection.
pub const VERIFY_FIXED_REALTIME_MS: &str = "1000";

const READY_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(3);
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(15);
const PIPELINE_MAX_KEYS: usize = 512;
const PIPELINE_MAX_VALUE_KEYS: usize = 32;
const PIPELINE_MAX_BYTES: usize = 64 * 1024;
const SOCKET_READ_CHUNK_BYTES: usize = 64 * 1024;
const STDERR_DIAG_MAX_BYTES: usize = 4096;

/// Resolved executable paths required for mandatory two-stage snapshot verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotVerifierBins {
    pub valkey_server: PathBuf,
    pub valkey_check_aof: PathBuf,
    pub valkey_check_rdb: PathBuf,
    pub simfaults_preload: PathBuf,
}

/// Resolves and validates all binaries and preload shims required by [`verify_snapshot`].
///
/// Missing or non-executable Valkey binaries never degrade silently: this returns
/// [`OracleError::MissingValkeyBinary`] or [`OracleError::MissingPreloadShim`].
pub fn resolve_verifier_bins(
    valkey_bin_dir: &Path,
    preload_shim_dir: &Path,
) -> Result<SnapshotVerifierBins, OracleError> {
    let valkey_server = require_executable(valkey_bin_dir, "valkey-server")?;
    let valkey_check_aof = require_executable(valkey_bin_dir, "valkey-check-aof")?;
    let valkey_check_rdb = require_executable(valkey_bin_dir, "valkey-check-rdb")?;

    let simfaults_preload = preload_shim_dir.join("libsimfaults_preload.so");
    match fs::metadata(&simfaults_preload) {
        Ok(meta) if meta.is_file() => {}
        _ => {
            return Err(OracleError::MissingPreloadShim {
                path: simfaults_preload,
            });
        }
    }

    Ok(SnapshotVerifierBins {
        valkey_server,
        valkey_check_aof,
        valkey_check_rdb,
        simfaults_preload,
    })
}

fn require_executable(bin_dir: &Path, name: &str) -> Result<PathBuf, OracleError> {
    let path = bin_dir.join(name);
    let is_exec = fs::metadata(&path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false);
    if !is_exec {
        return Err(OracleError::MissingValkeyBinary {
            name: name.to_owned(),
            searched: bin_dir.to_path_buf(),
        });
    }
    Ok(path)
}

/// Parameters controlling two-stage verification of one materialised snapshot directory.
#[derive(Debug, Clone)]
pub struct SnapshotVerifyRequest<'a> {
    pub snap_dir: &'a Path,
    pub appendonly: bool,
    pub aof_dirname: &'a str,
    pub rdb_filename: &'a str,
    pub dbnum: u32,
    pub allow_torn_final_incr: bool,
    pub expect_load_failure: bool,
    pub cluster_mode: bool,
    pub cluster_config_file: &'a str,
    /// Relative path inside `snap_dir` of Valkey's configured `aclfile` (e.g. `"users.acl"`),
    /// when ACL persistence is enabled on this node.
    pub acl_filename: Option<&'a str>,
}

impl<'a> SnapshotVerifyRequest<'a> {
    /// Creates a verification request with Valkey defaults (`appendonlydir`, `dump.rdb`, 16 DBs).
    pub fn new(snap_dir: &'a Path, appendonly: bool) -> Self {
        Self {
            snap_dir,
            appendonly,
            aof_dirname: "appendonlydir",
            rdb_filename: "dump.rdb",
            dbnum: 16,
            allow_torn_final_incr: false,
            expect_load_failure: false,
            cluster_mode: false,
            cluster_config_file: "nodes.conf",
            acl_filename: None,
        }
    }
}

/// Verification stage where a [`SnapshotIssue`] was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotCheckStage {
    ManifestParse,
    NodesConfParse,
    AclConfParse,
    CheckRdb,
    CheckAof,
    ServerBoot,
    Inspect,
}

/// Integrity or verification failure observed while checking a materialised snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotIssue {
    pub stage: SnapshotCheckStage,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Parsed Valkey Cluster `nodes.conf` state verified from a materialised snapshot directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedNodesConf {
    pub myself_id: String,
    pub role: NodeRole,
    pub primary_id: Option<String>,
    pub current_epoch: u64,
    pub last_vote_epoch: u64,
    pub config_epoch: u64,
    pub owned_slots: Vec<(u16, u16)>,
    pub known_node_ids: BTreeSet<String>,
}

/// Full observed state extracted from a live verification `valkey-server` boot, plus any
/// Stage 1 / Stage 2 integrity issues encountered.
#[derive(Debug, Clone, PartialEq)]
pub struct ObservedSnapshot {
    pub dbs: BTreeMap<u32, BTreeMap<Vec<u8>, ObservedEntry>>,
    pub functions: BTreeMap<String, String>,
    pub nodes_conf: Option<ObservedNodesConf>,
    /// Canonical `ACL LIST` user descriptions (`username -> rule_string`) extracted during Stage-2
    /// inspection when `acl_filename` is configured on this node.
    pub acl_users: Option<BTreeMap<String, String>>,
    pub issues: Vec<SnapshotIssue>,
}

/// Observed key value and absolute millisecond expiry timestamp (`PEXPIRETIME`).
#[derive(Debug, Clone, PartialEq)]
pub struct ObservedEntry {
    pub value: ObservedValue,
    pub expire_at_ms: Option<i64>,
}

/// Single observed hash field value and optional absolute millisecond expiry (`HPEXPIRETIME`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedHashField {
    pub value: Vec<u8>,
    pub expire_at_ms: Option<i64>,
}

impl ObservedHashField {
    /// Creates a persistent (no-TTL) observed hash field.
    pub fn plain(value: Vec<u8>) -> Self {
        Self {
            value,
            expire_at_ms: None,
        }
    }

    /// Creates an observed hash field with an explicit optional absolute millisecond expiry.
    pub fn with_expiry(value: Vec<u8>, expire_at_ms: Option<i64>) -> Self {
        Self {
            value,
            expire_at_ms,
        }
    }
}

/// Observed Valkey data structure value across all 6 core types.
#[derive(Debug, Clone, PartialEq)]
pub enum ObservedValue {
    String(Vec<u8>),
    List(Vec<Vec<u8>>),
    Hash(BTreeMap<Vec<u8>, ObservedHashField>),
    Set(BTreeSet<Vec<u8>>),
    ZSet(Vec<(Vec<u8>, f64)>),
    Stream(ObservedStream),
}

/// Single observed stream entry `(entry_id, [(field, value), ...])`.
pub type ObservedStreamEntry = (String, Vec<(Vec<u8>, Vec<u8>)>);

/// Observed Valkey stream entries, stream-level IDs/counters, and consumer groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedStream {
    pub entries: Vec<ObservedStreamEntry>,
    pub last_generated_id: String,
    pub max_deleted_entry_id: Option<String>,
    pub entries_added: Option<u64>,
    pub groups: BTreeMap<Vec<u8>, ObservedConsumerGroup>,
}

/// Observed consumer group metadata and PEL IDs from `XINFO STREAM <k> FULL COUNT 0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedConsumerGroup {
    pub last_delivered_id: String,
    pub entries_read: Option<u64>,
    pub pel_ids: BTreeSet<String>,
    pub consumers: BTreeMap<Vec<u8>, BTreeSet<String>>,
}

/// Single parsed entry from Valkey's `appendonly.aof.manifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AofManifestEntry {
    pub file: String,
    pub seq: u64,
    pub file_type: char,
}

/// Result of scanning a RESP AOF byte buffer to distinguish valid EOF truncation from
/// syntax corruption occurring before EOF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AofScanResult {
    pub valid_up_to: usize,
    pub has_torn_tail: bool,
    pub syntax_error: Option<String>,
}

/// Parses Valkey's `appendonly.aof.manifest` (`file <name> seq <S> type <b|i|h>`).
pub fn parse_aof_manifest(content: &str) -> Result<Vec<AofManifestEntry>, String> {
    let mut entries = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 6 || parts[0] != "file" || parts[2] != "seq" || parts[4] != "type" {
            return Err(format!("line {line_no}: malformed manifest line `{line}`"));
        }
        let file = parts[1];
        if file.is_empty() || file.contains('/') || file.contains('\\') || file == ".." {
            return Err(format!(
                "line {line_no}: invalid manifest filename `{file}`"
            ));
        }
        let seq = parts[3]
            .parse::<u64>()
            .map_err(|_| format!("line {line_no}: invalid manifest seq `{}`", parts[3]))?;
        let mut type_chars = parts[5].chars();
        let file_type = match (type_chars.next(), type_chars.next()) {
            (Some(c @ ('b' | 'i' | 'h')), None) => c,
            _ => {
                return Err(format!(
                    "line {line_no}: invalid manifest type `{}`",
                    parts[5]
                ));
            }
        };
        entries.push(AofManifestEntry {
            file: file.to_owned(),
            seq,
            file_type,
        });
    }
    Ok(entries)
}

enum RespLenLine {
    Complete(usize, usize),
    TornAtEof,
    SyntaxError(String),
}

fn scan_resp_len_line(data: &[u8], line_start: usize, kind: &str) -> RespLenLine {
    let Some(rel_nl) = data[line_start..].iter().position(|&b| b == b'\n') else {
        let rem = data[line_start..]
            .strip_suffix(b"\r")
            .unwrap_or(&data[line_start..]);
        return if rem.iter().all(u8::is_ascii_digit) {
            RespLenLine::TornAtEof
        } else {
            RespLenLine::SyntaxError(format!(
                "corrupt {kind} header at offset {}",
                line_start - 1
            ))
        };
    };
    let nl = line_start + rel_nl;
    if nl == line_start || data[nl - 1] != b'\r' {
        return RespLenLine::SyntaxError(format!(
            "missing CRLF after {kind} at offset {}",
            line_start - 1
        ));
    }
    match std::str::from_utf8(&data[line_start..nl - 1])
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
    {
        Some(n) => RespLenLine::Complete(n, nl + 1),
        None => RespLenLine::SyntaxError(format!(
            "invalid {kind} integer at offset {}",
            line_start - 1
        )),
    }
}

fn is_valid_aof_ts_annotation(line: &[u8]) -> bool {
    let Some(digits) = line.strip_prefix(b"#TS:") else {
        return false;
    };
    !digits.is_empty()
        && digits.iter().all(u8::is_ascii_digit)
        && std::str::from_utf8(digits)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .is_some()
}

fn is_valid_aof_ts_prefix_at_eof(tail: &[u8]) -> bool {
    if b"#TS:".starts_with(tail) {
        return true;
    }
    let Some(rest) = tail.strip_prefix(b"#TS:") else {
        return false;
    };
    if let Some(digits) = rest.strip_suffix(b"\r") {
        !digits.is_empty()
            && digits.iter().all(u8::is_ascii_digit)
            && std::str::from_utf8(digits)
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .is_some()
    } else {
        rest.iter().all(u8::is_ascii_digit)
            && (rest.is_empty()
                || std::str::from_utf8(rest)
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .is_some())
    }
}

/// Scans a pure-RESP AOF byte slice (`*.incr.aof` or RESP `*.base.aof`), tracking
/// `MULTI`/`EXEC` transaction boundaries to distinguish clean EOF truncation from
/// mid-stream syntax corruption.
pub fn scan_aof_bytes(data: &[u8]) -> AofScanResult {
    let torn = |valid_up_to| AofScanResult {
        valid_up_to,
        has_torn_tail: true,
        syntax_error: None,
    };
    let syntax = |valid_up_to, msg: String| AofScanResult {
        valid_up_to,
        has_torn_tail: false,
        syntax_error: Some(msg),
    };

    let mut pos = 0usize;
    let mut valid_up_to = 0usize;
    let mut in_multi = false;

    while pos < data.len() {
        if !in_multi {
            valid_up_to = pos;
        }
        match data[pos] {
            b'#' => {
                let Some(rel_nl) = data[pos..].iter().position(|&b| b == b'\n') else {
                    if is_valid_aof_ts_prefix_at_eof(&data[pos..]) {
                        return torn(valid_up_to);
                    }
                    return syntax(
                        valid_up_to,
                        format!("corrupt AOF annotation at offset {pos}"),
                    );
                };
                let nl = pos + rel_nl;
                if nl == pos || data[nl - 1] != b'\r' {
                    return syntax(
                        valid_up_to,
                        format!("annotation missing CR before LF at offset {pos}"),
                    );
                }
                if !is_valid_aof_ts_annotation(&data[pos..nl - 1]) {
                    return syntax(
                        valid_up_to,
                        format!("invalid AOF annotation at offset {pos}"),
                    );
                }
                pos = nl + 1;
            }
            b'*' => {
                let argc = match scan_resp_len_line(data, pos + 1, "argc") {
                    RespLenLine::Complete(0, _) => {
                        return syntax(valid_up_to, format!("invalid zero argc at offset {pos}"));
                    }
                    RespLenLine::Complete(n, next) => {
                        pos = next;
                        n
                    }
                    RespLenLine::TornAtEof => return torn(valid_up_to),
                    RespLenLine::SyntaxError(msg) => return syntax(valid_up_to, msg),
                };

                for arg_idx in 0..argc {
                    if pos == data.len() {
                        return torn(valid_up_to);
                    }
                    if data[pos] != b'$' {
                        return syntax(
                            valid_up_to,
                            format!(
                                "expected '$' bulk prefix at offset {pos}, got 0x{:02x}",
                                data[pos]
                            ),
                        );
                    }
                    let bulk_len = match scan_resp_len_line(data, pos + 1, "bulk length") {
                        RespLenLine::Complete(n, next) => {
                            pos = next;
                            n
                        }
                        RespLenLine::TornAtEof => return torn(valid_up_to),
                        RespLenLine::SyntaxError(msg) => return syntax(valid_up_to, msg),
                    };

                    let avail = data.len() - pos;
                    if avail <= bulk_len {
                        return torn(valid_up_to);
                    }
                    if avail == bulk_len + 1 {
                        return if data[pos + bulk_len] == b'\r' {
                            torn(valid_up_to)
                        } else {
                            syntax(
                                valid_up_to,
                                format!(
                                    "expected CR after bulk payload at offset {}",
                                    pos + bulk_len
                                ),
                            )
                        };
                    }
                    if &data[pos + bulk_len..pos + bulk_len + 2] != b"\r\n" {
                        return syntax(
                            valid_up_to,
                            format!(
                                "expected CRLF after bulk payload at offset {}",
                                pos + bulk_len
                            ),
                        );
                    }
                    if arg_idx == 0 {
                        let cmd = &data[pos..pos + bulk_len];
                        if cmd.eq_ignore_ascii_case(b"MULTI") {
                            if in_multi {
                                return syntax(
                                    valid_up_to,
                                    format!("unexpected nested MULTI at offset {pos}"),
                                );
                            }
                            in_multi = true;
                        } else if cmd.eq_ignore_ascii_case(b"EXEC") {
                            if !in_multi {
                                return syntax(
                                    valid_up_to,
                                    format!("unexpected EXEC without MULTI at offset {pos}"),
                                );
                            }
                            in_multi = false;
                        }
                    }
                    pos += bulk_len + 2;
                }
            }
            other => {
                return syntax(
                    valid_up_to,
                    format!("unexpected byte 0x{other:02x} at AOF command boundary offset {pos}"),
                );
            }
        }
    }

    if in_multi {
        torn(valid_up_to)
    } else {
        AofScanResult {
            valid_up_to: pos,
            has_torn_tail: false,
            syntax_error: None,
        }
    }
}

/// Verifies a materialised snapshot directory in two mandatory stages:
///
/// 1. Static format & checksum checks via `valkey-check-rdb` and `valkey-check-aof`
///    against an isolated copy in a temporary directory.
/// 2. Live `valkey-server` boot over a Unix domain socket with `libsimfaults_preload.so`
///    and `SIMFAULTS_FIXED_REALTIME_MS=1000`, followed by full multi-DB RESP inspection.
pub fn verify_snapshot(
    bins: &SnapshotVerifierBins,
    req: &SnapshotVerifyRequest<'_>,
) -> Result<ObservedSnapshot, OracleError> {
    let work_dir = create_work_dir()?;
    copy_dir_recursive(req.snap_dir, work_dir.path())?;

    let mut issues = Vec::new();

    // Stage 1: Static checks (`valkey-check-rdb`, `valkey-check-aof`, cluster `nodes.conf`, `aclfile`).
    let nodes_conf = run_stage1_static_checks(bins, req, work_dir.path(), &mut issues)?;

    // Stage 2: Live `valkey-server` over Unix socket with pinned realtime clock.
    let stage2 = run_stage2_live_inspect(bins, req, work_dir.path(), &mut issues)?;

    Ok(ObservedSnapshot {
        dbs: stage2.dbs,
        functions: stage2.functions,
        nodes_conf,
        acl_users: stage2.acl_users,
        issues,
    })
}

fn create_work_dir() -> Result<TempDir, OracleError> {
    let shm = Path::new("/dev/shm");
    if shm.is_dir() {
        if let Ok(dir) = Builder::new().prefix("valkey-dst-verify-").tempdir_in(shm) {
            if dir.path().join("verify.sock").as_os_str().len() < 100 {
                return Ok(dir);
            }
        }
    }
    let tmp = Path::new("/tmp");
    if tmp.is_dir() {
        if let Ok(dir) = Builder::new().prefix("valkey-dst-verify-").tempdir_in(tmp) {
            return Ok(dir);
        }
    }
    Builder::new()
        .prefix("valkey-dst-verify-")
        .tempdir()
        .map_err(|source| OracleError::Io {
            path: std::env::temp_dir(),
            source,
        })
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), OracleError> {
    let rd = fs::read_dir(src).map_err(|source| OracleError::Io {
        path: src.to_path_buf(),
        source,
    })?;
    let mut entries = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|source| OracleError::Io {
            path: src.to_path_buf(),
            source,
        })?;
        entries.push(entry.path());
    }
    entries.sort();

    for src_path in entries {
        let Some(name) = src_path.file_name() else {
            continue;
        };
        let dst_path = dst.join(name);
        let meta = fs::metadata(&src_path).map_err(|source| OracleError::Io {
            path: src_path.clone(),
            source,
        })?;
        if meta.is_dir() {
            fs::create_dir_all(&dst_path).map_err(|source| OracleError::Io {
                path: dst_path.clone(),
                source,
            })?;
            ensure_writable_perms(&dst_path, true)?;
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|source| OracleError::Io {
                path: dst_path.clone(),
                source,
            })?;
            ensure_writable_perms(&dst_path, false)?;
        }
    }
    Ok(())
}

fn ensure_writable_perms(path: &Path, is_dir: bool) -> Result<(), OracleError> {
    let meta = fs::metadata(path).map_err(|source| OracleError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut perms = meta.permissions();
    let needed = if is_dir { 0o700 } else { 0o600 };
    if perms.mode() & needed != needed {
        perms.set_mode(perms.mode() | needed);
        fs::set_permissions(path, perms).map_err(|source| OracleError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

fn has_rdb_signature(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut sig = [0u8; 6];
    let Ok(n) = f.read(&mut sig) else {
        return false;
    };
    (n >= 6 && (&sig == b"REDIS0" || &sig == b"VALKEY"))
        || (n >= 5 && &sig[..5] == b"REDIS")
        || (n >= 3 && &sig[..3] == b"VCS")
}

fn run_check_tool(tool: &Path, target: &Path) -> Result<(ExitStatus, String), OracleError> {
    let mut cmd = Command::new(tool);
    scrub_dst_env(&mut cmd);
    let output = cmd
        .arg(target)
        .stdin(Stdio::null())
        .output()
        .map_err(|source| OracleError::Io {
            path: tool.to_path_buf(),
            source,
        })?;
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    Ok((output.status, truncate_diag(&combined)))
}

fn truncate_diag(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= STDERR_DIAG_MAX_BYTES {
        return trimmed.to_owned();
    }
    let mut start = trimmed.len() - STDERR_DIAG_MAX_BYTES;
    while !trimmed.is_char_boundary(start) {
        start += 1;
    }
    format!("...{}", &trimmed[start..])
}

/// Strictly parses and validates a Valkey Cluster `nodes.conf` file, rejecting truncated
/// files (missing `vars currentEpoch ...` trailer), malformed node IDs, invalid slot ranges,
/// or missing/duplicate `myself` entries.
pub fn parse_nodes_conf(content: &str) -> Result<ObservedNodesConf, String> {
    struct MyselfParsed {
        myself_id: String,
        role: NodeRole,
        primary_id: Option<String>,
        config_epoch: u64,
        owned_slots: Vec<(u16, u16)>,
    }

    let mut myself_entry: Option<MyselfParsed> = None;
    let mut known_node_ids = BTreeSet::new();
    let mut current_epoch: Option<u64> = None;
    let mut last_vote_epoch: u64 = 0;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens[0] == "vars" {
            if tokens.len() < 3 || tokens.len().is_multiple_of(2) {
                return Err(format!("line {line_no}: malformed vars line `{line}`"));
            }
            let mut i = 1;
            while i + 1 < tokens.len() {
                let val = tokens[i + 1].parse::<u64>().map_err(|_| {
                    format!(
                        "line {line_no}: invalid u64 `{}` for var `{}`",
                        tokens[i + 1],
                        tokens[i]
                    )
                })?;
                match tokens[i] {
                    "currentEpoch" => current_epoch = Some(val),
                    "lastVoteEpoch" => last_vote_epoch = val,
                    _ => {}
                }
                i += 2;
            }
            continue;
        }
        if tokens.len() < 8 {
            return Err(format!(
                "line {line_no}: expected >= 8 fields in nodes.conf entry, got {}",
                tokens.len()
            ));
        }
        let node_id = tokens[0];
        if node_id.len() != 40 || !node_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "line {line_no}: invalid 40-hex node id `{node_id}`"
            ));
        }
        known_node_ids.insert(node_id.to_owned());

        let flags: Vec<&str> = tokens[2].split(',').collect();
        let primary_tok = tokens[3];
        if primary_tok != "-"
            && (primary_tok.len() != 40 || !primary_tok.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(format!(
                "line {line_no}: invalid primary_id `{primary_tok}`"
            ));
        }
        let _ping: i64 = tokens[4]
            .parse()
            .map_err(|_| format!("line {line_no}: invalid ping_sent `{}`", tokens[4]))?;
        let _pong: i64 = tokens[5]
            .parse()
            .map_err(|_| format!("line {line_no}: invalid pong_recv `{}`", tokens[5]))?;
        let config_epoch: u64 = tokens[6]
            .parse()
            .map_err(|_| format!("line {line_no}: invalid configEpoch `{}`", tokens[6]))?;
        if tokens[7] != "connected" && tokens[7] != "disconnected" {
            return Err(format!(
                "line {line_no}: invalid link state `{}`",
                tokens[7]
            ));
        }

        let mut owned_slots = Vec::new();
        for &slot_tok in &tokens[8..] {
            if slot_tok.starts_with('[') && slot_tok.ends_with(']') {
                continue;
            }
            if let Some((lo_s, hi_s)) = slot_tok.split_once('-') {
                let lo: u16 = lo_s
                    .parse()
                    .map_err(|_| format!("line {line_no}: invalid slot range `{slot_tok}`"))?;
                let hi: u16 = hi_s
                    .parse()
                    .map_err(|_| format!("line {line_no}: invalid slot range `{slot_tok}`"))?;
                if lo > hi || hi >= 16384 {
                    return Err(format!(
                        "line {line_no}: out-of-bounds slot range `{slot_tok}`"
                    ));
                }
                owned_slots.push((lo, hi));
            } else {
                let s: u16 = slot_tok
                    .parse()
                    .map_err(|_| format!("line {line_no}: invalid slot `{slot_tok}`"))?;
                if s >= 16384 {
                    return Err(format!("line {line_no}: out-of-bounds slot `{slot_tok}`"));
                }
                owned_slots.push((s, s));
            }
        }

        if flags.contains(&"myself") {
            if myself_entry.is_some() {
                return Err(format!("line {line_no}: duplicate myself entry"));
            }
            let role = if flags.contains(&"slave") || flags.contains(&"replica") {
                NodeRole::Replica
            } else {
                NodeRole::Primary
            };
            let primary_id = (primary_tok != "-").then(|| primary_tok.to_owned());
            myself_entry = Some(MyselfParsed {
                myself_id: node_id.to_owned(),
                role,
                primary_id,
                config_epoch,
                owned_slots,
            });
        }
    }

    let Some(cur_epoch) = current_epoch else {
        return Err("missing `vars currentEpoch` trailer (possibly truncated nodes.conf)".into());
    };
    let Some(myself) = myself_entry else {
        return Err("missing `myself` entry in nodes.conf".into());
    };
    Ok(ObservedNodesConf {
        myself_id: myself.myself_id,
        role: myself.role,
        primary_id: myself.primary_id,
        current_epoch: cur_epoch,
        last_vote_epoch,
        config_epoch: myself.config_epoch,
        owned_slots: myself.owned_slots,
        known_node_ids,
    })
}

/// Strictly validates Valkey's `aclfile` (`users.acl`) static framing and line syntax before
/// Stage-2 `valkey-server --aclfile` loads it via `ACLLoadFromFile()` (`src/acl.c:3091-3260`).
///
/// Rejects empty files, NUL bytes, missing trailing newline (catching torn writes and tail
/// truncation even when a truncated prefix looks like valid ACL syntax), `#` comment lines
/// (rejected by Valkey's `ACLLoadFromFile`), unbalanced double quotes, malformed directives,
/// bare `user <name>` entries with no rules, and duplicate usernames.
pub fn parse_acl_file(content: &str) -> Result<BTreeMap<String, String>, String> {
    if content.is_empty() {
        return Err("aclfile is empty".to_owned());
    }
    if content.contains('\0') {
        return Err("aclfile contains NUL byte".to_owned());
    }
    if !content.ends_with('\n') {
        return Err("aclfile missing trailing newline (possibly truncated/torn)".to_owned());
    }

    let mut users = BTreeMap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            return Err(format!(
                "line {line_no}: `#` comment lines are rejected by Valkey ACLLoadFromFile"
            ));
        }
        // Check balanced double quotes (`sdssplitargs` style) so torn quoted patterns fail fast.
        let mut in_quotes = false;
        let mut escaped = false;
        for ch in line.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' && in_quotes {
                escaped = true;
            } else if ch == '"' {
                in_quotes = !in_quotes;
            }
        }
        if in_quotes || escaped {
            return Err(format!("line {line_no}: unbalanced quotes in aclfile line"));
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        match tokens[0] {
            "user" => {
                if tokens.len() < 3 {
                    return Err(format!(
                        "line {line_no}: truncated user directive `{line}` (expected `user <name> <rules...>`)"
                    ));
                }
                let username = tokens[1];
                let rules = line
                    .strip_prefix("user")
                    .and_then(|s| s.trim_start().strip_prefix(username))
                    .map(str::trim)
                    .unwrap_or("");
                if rules.is_empty() {
                    return Err(format!(
                        "line {line_no}: user `{username}` has empty rule set"
                    ));
                }
                if users
                    .insert(username.to_owned(), rules.to_owned())
                    .is_some()
                {
                    return Err(format!("line {line_no}: duplicate user entry `{username}`"));
                }
            }
            "role" => {
                if tokens.len() < 2 {
                    return Err(format!(
                        "line {line_no}: role directive requires a role name"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "line {line_no}: unexpected aclfile directive `{other}` (expected `user` or `role`)"
                ));
            }
        }
    }

    if users.is_empty() {
        return Err("aclfile declares zero `user` entries".to_owned());
    }
    Ok(users)
}

fn run_stage1_static_checks(
    bins: &SnapshotVerifierBins,
    req: &SnapshotVerifyRequest<'_>,
    work_dir: &Path,
    issues: &mut Vec<SnapshotIssue>,
) -> Result<Option<ObservedNodesConf>, OracleError> {
    if let Some(acl_rel) = req.acl_filename {
        let acl_path = work_dir.join(acl_rel);
        if !acl_path.is_file() {
            issues.push(SnapshotIssue {
                stage: SnapshotCheckStage::AclConfParse,
                message: format!("configured aclfile `{acl_rel}` is missing from snapshot"),
                path: Some(acl_rel.to_owned()),
                exit_code: None,
                detail: None,
            });
        } else {
            let raw_bytes = fs::read(&acl_path).map_err(|source| OracleError::Io {
                path: acl_path.clone(),
                source,
            })?;
            match std::str::from_utf8(&raw_bytes) {
                Err(e) => {
                    issues.push(SnapshotIssue {
                        stage: SnapshotCheckStage::AclConfParse,
                        message: format!("aclfile `{acl_rel}` is not valid UTF-8: {e}"),
                        path: Some(acl_rel.to_owned()),
                        exit_code: None,
                        detail: Some(truncate_diag(&String::from_utf8_lossy(&raw_bytes))),
                    });
                }
                Ok(raw) => {
                    if let Err(msg) = parse_acl_file(raw) {
                        issues.push(SnapshotIssue {
                            stage: SnapshotCheckStage::AclConfParse,
                            message: format!("failed to parse aclfile `{acl_rel}`: {msg}"),
                            path: Some(acl_rel.to_owned()),
                            exit_code: None,
                            detail: Some(truncate_diag(raw)),
                        });
                    }
                }
            }
        }
    }

    let mut parsed_nodes_conf = None;
    if req.cluster_mode {
        let nc_path = work_dir.join(req.cluster_config_file);
        if nc_path.is_file() {
            let raw = fs::read_to_string(&nc_path).map_err(|source| OracleError::Io {
                path: nc_path.clone(),
                source,
            })?;
            match parse_nodes_conf(&raw) {
                Ok(nc) => parsed_nodes_conf = Some(nc),
                Err(msg) => {
                    issues.push(SnapshotIssue {
                        stage: SnapshotCheckStage::NodesConfParse,
                        message: format!(
                            "failed to parse cluster config `{}`: {msg}",
                            req.cluster_config_file
                        ),
                        path: Some(req.cluster_config_file.to_owned()),
                        exit_code: None,
                        detail: Some(truncate_diag(&raw)),
                    });
                }
            }
        }
    }

    // 1. Standalone RDB file (<work_dir>/<rdb_filename>), if present.
    let rdb_path = work_dir.join(req.rdb_filename);
    if rdb_path.is_file() {
        let (status, diag) = run_check_tool(&bins.valkey_check_rdb, &rdb_path)?;
        if !status.success() {
            issues.push(SnapshotIssue {
                stage: SnapshotCheckStage::CheckRdb,
                message: format!("valkey-check-rdb failed on {}", req.rdb_filename),
                path: Some(req.rdb_filename.to_owned()),
                exit_code: status.code(),
                detail: Some(diag),
            });
        }
    }

    // 2. Multi-part AOF directory (<work_dir>/<aof_dirname>/appendonly.aof.manifest).
    let aof_dir = work_dir.join(req.aof_dirname);
    let manifest_path = aof_dir.join("appendonly.aof.manifest");
    if manifest_path.is_file() {
        let manifest_rel = format!("{}/appendonly.aof.manifest", req.aof_dirname);
        let manifest_text =
            fs::read_to_string(&manifest_path).map_err(|source| OracleError::Io {
                path: manifest_path.clone(),
                source,
            })?;
        let entries = match parse_aof_manifest(&manifest_text) {
            Ok(e) => e,
            Err(msg) => {
                issues.push(SnapshotIssue {
                    stage: SnapshotCheckStage::ManifestParse,
                    message: format!("failed to parse AOF manifest: {msg}"),
                    path: Some(manifest_rel),
                    exit_code: None,
                    detail: None,
                });
                return Ok(parsed_nodes_conf);
            }
        };

        let mut base_entries = Vec::new();
        let mut incr_entries = Vec::new();
        for entry in entries {
            match entry.file_type {
                'b' => base_entries.push(entry),
                'i' => incr_entries.push(entry),
                'h' => {}
                _ => {}
            }
        }

        if base_entries.len() > 1 {
            issues.push(SnapshotIssue {
                stage: SnapshotCheckStage::ManifestParse,
                message: format!(
                    "AOF manifest declares {} base entries (at most 1 allowed)",
                    base_entries.len()
                ),
                path: Some(manifest_rel.clone()),
                exit_code: None,
                detail: None,
            });
        }

        let mut prev_incr_seq: Option<u64> = None;
        for entry in &incr_entries {
            if let Some(prev) = prev_incr_seq {
                if entry.seq <= prev {
                    issues.push(SnapshotIssue {
                        stage: SnapshotCheckStage::ManifestParse,
                        message: format!(
                            "AOF manifest incr seq not strictly increasing: {} after {prev}",
                            entry.seq
                        ),
                        path: Some(manifest_rel.clone()),
                        exit_code: None,
                        detail: None,
                    });
                }
            }
            prev_incr_seq = Some(entry.seq);
        }

        // Verify all referenced base/incr files exist; check any RDB base with valkey-check-rdb.
        let mut missing_any = false;
        for entry in base_entries.iter().chain(incr_entries.iter()) {
            let file_path = aof_dir.join(&entry.file);
            let rel = format!("{}/{}", req.aof_dirname, entry.file);
            if !file_path.is_file() {
                missing_any = true;
                issues.push(SnapshotIssue {
                    stage: SnapshotCheckStage::CheckAof,
                    message: format!("AOF manifest references missing file `{}`", entry.file),
                    path: Some(rel),
                    exit_code: None,
                    detail: None,
                });
                continue;
            }
            if entry.file_type == 'b'
                && (entry.file.ends_with(".rdb") || has_rdb_signature(&file_path))
            {
                let (status, diag) = run_check_tool(&bins.valkey_check_rdb, &file_path)?;
                if !status.success() {
                    issues.push(SnapshotIssue {
                        stage: SnapshotCheckStage::CheckRdb,
                        message: format!("valkey-check-rdb failed on base AOF `{}`", entry.file),
                        path: Some(rel),
                        exit_code: status.code(),
                        detail: Some(diag),
                    });
                }
            }
        }

        if !req.allow_torn_final_incr {
            if !missing_any {
                let (status, diag) = run_check_tool(&bins.valkey_check_aof, &manifest_path)?;
                if !status.success() {
                    issues.push(SnapshotIssue {
                        stage: SnapshotCheckStage::CheckAof,
                        message: "valkey-check-aof failed on manifest".to_owned(),
                        path: Some(manifest_rel),
                        exit_code: status.code(),
                        detail: Some(diag),
                    });
                }
            }
        } else {
            // Torn final incr permitted ONLY under UnsyncedPrefix: check base (if RESP AOF)
            // and every non-final incr file strictly; check final incr diagnostically while
            // still flagging mid-stream syntax corruption before EOF.
            for entry in &base_entries {
                let file_path = aof_dir.join(&entry.file);
                if file_path.is_file()
                    && !entry.file.ends_with(".rdb")
                    && !has_rdb_signature(&file_path)
                {
                    let rel = format!("{}/{}", req.aof_dirname, entry.file);
                    let (status, diag) = run_check_tool(&bins.valkey_check_aof, &file_path)?;
                    if !status.success() {
                        issues.push(SnapshotIssue {
                            stage: SnapshotCheckStage::CheckAof,
                            message: format!(
                                "valkey-check-aof failed on base AOF `{}`",
                                entry.file
                            ),
                            path: Some(rel),
                            exit_code: status.code(),
                            detail: Some(diag),
                        });
                    }
                }
            }

            let last_idx = incr_entries.len().saturating_sub(1);
            for (idx, entry) in incr_entries.iter().enumerate() {
                let file_path = aof_dir.join(&entry.file);
                if !file_path.is_file() {
                    continue;
                }
                let rel = format!("{}/{}", req.aof_dirname, entry.file);
                let (status, diag) = run_check_tool(&bins.valkey_check_aof, &file_path)?;
                if status.success() {
                    continue;
                }
                if idx < last_idx {
                    issues.push(SnapshotIssue {
                        stage: SnapshotCheckStage::CheckAof,
                        message: format!(
                            "valkey-check-aof failed on non-final incr AOF `{}`",
                            entry.file
                        ),
                        path: Some(rel),
                        exit_code: status.code(),
                        detail: Some(diag),
                    });
                } else {
                    let raw = fs::read(&file_path).map_err(|source| OracleError::Io {
                        path: file_path.clone(),
                        source,
                    })?;
                    let scan = scan_aof_bytes(&raw);
                    if let Some(syntax_err) = scan.syntax_error {
                        issues.push(SnapshotIssue {
                            stage: SnapshotCheckStage::CheckAof,
                            message: format!(
                                "syntax corruption before EOF in final incr AOF `{}`: {syntax_err}",
                                entry.file
                            ),
                            path: Some(rel),
                            exit_code: status.code(),
                            detail: Some(diag),
                        });
                    } else if !scan.has_torn_tail {
                        issues.push(SnapshotIssue {
                            stage: SnapshotCheckStage::CheckAof,
                            message: format!(
                                "valkey-check-aof failed on final incr AOF `{}` without EOF truncation",
                                entry.file
                            ),
                            path: Some(rel),
                            exit_code: status.code(),
                            detail: Some(diag),
                        });
                    }
                }
            }
        }
    } else {
        // Legacy single-file AOF fallback if present.
        let legacy_aof = work_dir.join("appendonly.aof");
        if legacy_aof.is_file() {
            let (status, diag) = run_check_tool(&bins.valkey_check_aof, &legacy_aof)?;
            if !status.success() {
                let allow_eof_trunc =
                    if req.allow_torn_final_incr && !has_rdb_signature(&legacy_aof) {
                        let raw = fs::read(&legacy_aof).map_err(|source| OracleError::Io {
                            path: legacy_aof.clone(),
                            source,
                        })?;
                        let scan = scan_aof_bytes(&raw);
                        scan.syntax_error.is_none() && scan.has_torn_tail
                    } else {
                        false
                    };
                if !allow_eof_trunc {
                    issues.push(SnapshotIssue {
                        stage: SnapshotCheckStage::CheckAof,
                        message: "valkey-check-aof failed on legacy appendonly.aof".to_owned(),
                        path: Some("appendonly.aof".to_owned()),
                        exit_code: status.code(),
                        detail: Some(diag),
                    });
                }
            }
        }
    }

    Ok(parsed_nodes_conf)
}

fn scrub_dst_env(cmd: &mut Command) {
    for var in [
        "LD_PRELOAD",
        "VALKEY_DST_TRACE_FILE",
        "VALKEY_DST_NODE_ID",
        "VALKEY_DST_BOOT_ID",
        "VALKEY_DST_PLANTED_BUG",
        "SIMDISK_DIR",
        "SIMDISK_ADDR",
        "SIMDISK_NODE_ID",
        "SIMDISK_INCARNATION",
        "SIMDISK_SCRATCH_DIR",
        "SIMFAULTS_LIVE",
        "SIMFAULTS_CFG",
        "SIMFAULTS_TRACE_FILE",
        "SIMFAULTS_NODE_MAP",
        "SIMFAULTS_CHECK_ENDPOINTS",
        "SIMFAULTS_ORIGIN_NS",
        "SIMFAULTS_NODE_ID",
        "SIMFAULTS_FIXED_REALTIME_MS",
    ] {
        cmd.env_remove(var);
    }
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => {
                let res = c.try_wait()?;
                if res.is_some() {
                    self.child = None;
                }
                Ok(res)
            }
            None => Ok(None),
        }
    }

    fn wait_with_timeout(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {
                    if self.child.is_none() || Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return None,
            }
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Default)]
struct Stage2Observed {
    dbs: BTreeMap<u32, BTreeMap<Vec<u8>, ObservedEntry>>,
    functions: BTreeMap<String, String>,
    acl_users: Option<BTreeMap<String, String>>,
}

fn run_stage2_live_inspect(
    bins: &SnapshotVerifierBins,
    req: &SnapshotVerifyRequest<'_>,
    work_dir: &Path,
    issues: &mut Vec<SnapshotIssue>,
) -> Result<Stage2Observed, OracleError> {
    let sock_path = work_dir.join("verify.sock");
    let stderr_path = work_dir.join("verify_stderr.log");
    let stderr_file = File::create(&stderr_path).map_err(|source| OracleError::Io {
        path: stderr_path.clone(),
        source,
    })?;
    let stdout_file = stderr_file.try_clone().map_err(|source| OracleError::Io {
        path: stderr_path.clone(),
        source,
    })?;

    let mut cmd = Command::new(&bins.valkey_server);
    scrub_dst_env(&mut cmd);
    cmd.env("LD_PRELOAD", &bins.simfaults_preload)
        .env("SIMFAULTS_FIXED_REALTIME_MS", VERIFY_FIXED_REALTIME_MS)
        .arg("--dir")
        .arg(work_dir);

    if req.cluster_mode {
        // Reserve two distinct loopback ports and write a zero-peer synthetic `verify-nodes.conf`
        // owning `0-16383` so Valkey initializes `server.cluster` (supporting RDB_OPCODE_SLOT_IMPORT
        // and CLUSTER SYNCSLOTS AOF replay), preserves 100% of raw keys without pruning unowned
        // slots, serves every key without `-MOVED`, and never attempts outbound peer connections.
        // Because `SIMFAULTS_FIXED_REALTIME_MS=1000` pins `mstime()` forever, `clusterUpdateState()`
        // keeps `server.cluster->state == CLUSTER_FAIL` during its 2s `CLUSTER_WRITABLE_DELAY`,
        // so pass `--cluster-allow-reads-when-down yes` (and `--cluster-require-full-coverage no`)
        // to allow all read-only inspection commands (`TYPE`, `PEXPIRETIME`, `GET`, etc.).
        let p_listener = TcpListener::bind("127.0.0.1:0").map_err(|source| OracleError::Io {
            path: work_dir.to_path_buf(),
            source,
        })?;
        let data_port = p_listener
            .local_addr()
            .map_err(|source| OracleError::Io {
                path: work_dir.to_path_buf(),
                source,
            })?
            .port();
        let c_listener = TcpListener::bind("127.0.0.1:0").map_err(|source| OracleError::Io {
            path: work_dir.to_path_buf(),
            source,
        })?;
        let bus_port = c_listener
            .local_addr()
            .map_err(|source| OracleError::Io {
                path: work_dir.to_path_buf(),
                source,
            })?
            .port();
        let verify_nc_name = "verify-isolated-nodes.conf";
        let verify_nc_path = work_dir.join(verify_nc_name);
        let synthetic_nc = format!(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 127.0.0.1:{data_port}@{bus_port} myself,master - 0 0 1 connected 0-16383\n\
             vars currentEpoch 1 lastVoteEpoch 0\n"
        );
        fs::write(&verify_nc_path, synthetic_nc).map_err(|source| OracleError::Io {
            path: verify_nc_path,
            source,
        })?;
        drop(c_listener);
        drop(p_listener);
        cmd.args([
            "--bind",
            "127.0.0.1",
            "--port",
            &data_port.to_string(),
            "--cluster-enabled",
            "yes",
            "--cluster-port",
            &bus_port.to_string(),
            "--cluster-config-file",
            verify_nc_name,
            "--cluster-allow-reads-when-down",
            "yes",
            "--cluster-require-full-coverage",
            "no",
            "--unixsocket",
        ]);
    } else {
        cmd.args(["--port", "0", "--unixsocket"]);
    }

    cmd.arg(&sock_path).args([
        "--unixsocketperm",
        "700",
        "--databases",
        &req.dbnum.to_string(),
        "--appendonly",
        if req.appendonly { "yes" } else { "no" },
        "--appenddirname",
        req.aof_dirname,
        "--dbfilename",
        req.rdb_filename,
        "--aof-load-truncated",
        "yes",
        "--appendfsync",
        "no",
        "--auto-aof-rewrite-percentage",
        "0",
        "--save",
        "",
        "--maxmemory",
        "0",
        "--loglevel",
        "warning",
    ]);
    if let Some(acl_rel) = req.acl_filename {
        cmd.arg("--aclfile").arg(work_dir.join(acl_rel));
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    let child = cmd.spawn().map_err(|source| OracleError::Io {
        path: bins.valkey_server.clone(),
        source,
    })?;
    let mut guard = ChildGuard::new(child);

    let mut client = match wait_for_server_ready(&sock_path, &stderr_path, &mut guard, req, issues)
    {
        Some(c) => c,
        None => return Ok(Stage2Observed::default()),
    };

    let inspect_dbnum = if req.cluster_mode { 1 } else { req.dbnum };
    let dbs = match inspect_all_dbs(&mut client, inspect_dbnum, issues) {
        Ok(map) => map,
        Err(msg) => {
            issues.push(SnapshotIssue {
                stage: SnapshotCheckStage::Inspect,
                message: format!("snapshot RESP inspection failed: {msg}"),
                path: None,
                exit_code: None,
                detail: read_diag_file(&stderr_path),
            });
            BTreeMap::new()
        }
    };
    let functions = match inspect_functions(&mut client) {
        Ok(map) => map,
        Err(msg) => {
            issues.push(SnapshotIssue {
                stage: SnapshotCheckStage::Inspect,
                message: format!("snapshot FUNCTION LIST WITHCODE inspection failed: {msg}"),
                path: None,
                exit_code: None,
                detail: read_diag_file(&stderr_path),
            });
            BTreeMap::new()
        }
    };
    let acl_users = if req.acl_filename.is_some() {
        match inspect_acl_users(&mut client) {
            Ok(map) => Some(map),
            Err(msg) => {
                issues.push(SnapshotIssue {
                    stage: SnapshotCheckStage::Inspect,
                    message: format!("snapshot ACL LIST inspection failed: {msg}"),
                    path: req.acl_filename.map(str::to_owned),
                    exit_code: None,
                    detail: read_diag_file(&stderr_path),
                });
                None
            }
        }
    } else {
        None
    };

    client.send_shutdown_nosave();
    drop(client);
    let _ = guard.wait_with_timeout(SHUTDOWN_WAIT_TIMEOUT);

    Ok(Stage2Observed {
        dbs,
        functions,
        acl_users,
    })
}

fn read_diag_file(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let diag = truncate_diag(&text);
    if diag.is_empty() {
        None
    } else {
        Some(diag)
    }
}

fn wait_for_server_ready(
    sock_path: &Path,
    stderr_path: &Path,
    guard: &mut ChildGuard,
    req: &SnapshotVerifyRequest<'_>,
    issues: &mut Vec<SnapshotIssue>,
) -> Option<UnixRespClient> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        match guard.try_wait() {
            Ok(Some(status)) => {
                if !req.expect_load_failure {
                    issues.push(SnapshotIssue {
                        stage: SnapshotCheckStage::ServerBoot,
                        message: format!(
                            "verification valkey-server exited before becoming ready ({status})"
                        ),
                        path: None,
                        exit_code: status.code(),
                        detail: read_diag_file(stderr_path),
                    });
                }
                return None;
            }
            Ok(None) => {}
            Err(err) => {
                issues.push(SnapshotIssue {
                    stage: SnapshotCheckStage::ServerBoot,
                    message: format!("failed polling verification valkey-server: {err}"),
                    path: None,
                    exit_code: None,
                    detail: read_diag_file(stderr_path),
                });
                return None;
            }
        }

        if let Ok(stream) = UnixStream::connect(sock_path) {
            let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
            let mut client = UnixRespClient::new(stream);
            match client.send_cmd(&[b"PING"]) {
                Ok(RespValue::Status { val }) if val.as_bytes() == b"PONG" => {
                    return Some(client);
                }
                Ok(RespValue::Error { code, .. }) if code == "LOADING" => {}
                Ok(_) | Err(_) => {}
            }
        }

        if Instant::now() >= deadline {
            issues.push(SnapshotIssue {
                stage: SnapshotCheckStage::ServerBoot,
                message: "timed out waiting for verification valkey-server PING".to_owned(),
                path: None,
                exit_code: None,
                detail: read_diag_file(stderr_path),
            });
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct UnixRespClient {
    stream: UnixStream,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_buf: Vec<u8>,
}

impl UnixRespClient {
    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            read_buf: Vec::with_capacity(SOCKET_READ_CHUNK_BYTES),
            read_pos: 0,
            write_buf: Vec::with_capacity(16 * 1024),
        }
    }

    fn send_cmd(&mut self, argv: &[&[u8]]) -> Result<RespValue, String> {
        self.write_buf.clear();
        encode_command(argv, &mut self.write_buf);
        self.stream
            .write_all(&self.write_buf)
            .map_err(|e| format!("write error: {e}"))?;
        self.read_reply()
    }

    fn send_pipeline(&mut self, cmds: &[Vec<&[u8]>]) -> Result<Vec<RespValue>, String> {
        if cmds.is_empty() {
            return Ok(Vec::new());
        }
        let mut results = Vec::with_capacity(cmds.len());
        let mut batch_count = 0usize;
        self.write_buf.clear();

        for cmd in cmds {
            if batch_count > 0 && self.write_buf.len() >= PIPELINE_MAX_BYTES {
                self.flush_pipeline_batch(batch_count, &mut results)?;
                batch_count = 0;
            }
            encode_command(cmd, &mut self.write_buf);
            batch_count += 1;
            if batch_count >= PIPELINE_MAX_KEYS * 2 || self.write_buf.len() >= PIPELINE_MAX_BYTES {
                self.flush_pipeline_batch(batch_count, &mut results)?;
                batch_count = 0;
            }
        }
        if batch_count > 0 {
            self.flush_pipeline_batch(batch_count, &mut results)?;
        }
        Ok(results)
    }

    fn flush_pipeline_batch(
        &mut self,
        count: usize,
        out: &mut Vec<RespValue>,
    ) -> Result<(), String> {
        self.stream
            .write_all(&self.write_buf)
            .map_err(|e| format!("pipeline write error: {e}"))?;
        self.write_buf.clear();
        for _ in 0..count {
            out.push(self.read_reply()?);
        }
        Ok(())
    }

    fn read_reply(&mut self) -> Result<RespValue, String> {
        let mut chunk = [0u8; SOCKET_READ_CHUNK_BYTES];
        loop {
            match RespDecoder::try_decode(&self.read_buf[self.read_pos..]) {
                Ok(Some((val, consumed))) => {
                    self.read_pos += consumed;
                    if self.read_pos == self.read_buf.len() {
                        self.read_buf.clear();
                        self.read_pos = 0;
                    } else if self.read_pos >= 128 * 1024
                        || (self.read_pos >= 64 * 1024 && self.read_pos * 2 >= self.read_buf.len())
                    {
                        self.read_buf.drain(..self.read_pos);
                        self.read_pos = 0;
                    }
                    return Ok(val);
                }
                Ok(None) => match self.stream.read(&mut chunk) {
                    Ok(0) => {
                        return Err("unexpected EOF from verification valkey-server".to_owned())
                    }
                    Ok(n) => self.read_buf.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(format!("read error: {e}")),
                },
                Err(e) => return Err(format!("RESP decode error: {e}")),
            }
        }
    }

    fn send_shutdown_nosave(&mut self) {
        self.write_buf.clear();
        encode_command(&[b"SHUTDOWN", b"NOSAVE"], &mut self.write_buf);
        let _ = self.stream.write_all(&self.write_buf);
        let _ = self.stream.shutdown(Shutdown::Write);
    }
}

fn inspect_functions(client: &mut UnixRespClient) -> Result<BTreeMap<String, String>, String> {
    let reply = client.send_cmd(&[b"FUNCTION", b"LIST", b"WITHCODE"])?;
    parse_function_list_withcode(&reply)
}

fn inspect_acl_users(client: &mut UnixRespClient) -> Result<BTreeMap<String, String>, String> {
    let reply = client.send_cmd(&[b"ACL", b"LIST"])?;
    parse_acl_list_reply(&reply)
}

fn parse_acl_list_reply(reply: &RespValue) -> Result<BTreeMap<String, String>, String> {
    let RespValue::Array { elements } = reply else {
        return Err(format!("ACL LIST returned non-array: {reply:?}"));
    };
    let mut out = BTreeMap::new();
    for elem in elements {
        let Some(bytes) = elem.as_bulk() else {
            return Err(format!("ACL LIST returned non-bulk element: {elem:?}"));
        };
        let line = std::str::from_utf8(bytes.as_bytes())
            .map_err(|e| format!("ACL LIST element is not valid UTF-8: {e}"))?;
        if let Some(rest) = line.strip_prefix("user ") {
            if let Some((name, rules)) = rest.split_once(' ') {
                out.insert(name.to_owned(), rules.to_owned());
            } else if !rest.is_empty() {
                out.insert(rest.to_owned(), String::new());
            }
        }
    }
    Ok(out)
}

fn parse_function_list_withcode(reply: &RespValue) -> Result<BTreeMap<String, String>, String> {
    let RespValue::Array { elements } = reply else {
        return Err(format!(
            "FUNCTION LIST WITHCODE returned non-array: {reply:?}"
        ));
    };
    let mut out = BTreeMap::new();
    for item in elements {
        let mut lib_name: Option<String> = None;
        let mut lib_code: Option<String> = None;
        match item {
            RespValue::Map { entries } => {
                for [k, v] in entries {
                    let Some(ks) = k.as_bulk().and_then(|b| b.as_str()) else {
                        continue;
                    };
                    if ks.eq_ignore_ascii_case("library_name") {
                        lib_name = v.as_bulk().and_then(|b| b.as_str()).map(ToOwned::to_owned);
                    } else if ks.eq_ignore_ascii_case("library_code") {
                        lib_code = v.as_bulk().and_then(|b| b.as_str()).map(ToOwned::to_owned);
                    }
                }
            }
            RespValue::Array { elements: pairs } => {
                if pairs.len() % 2 != 0 {
                    return Err(format!(
                        "FUNCTION LIST WITHCODE library entry has odd length {}",
                        pairs.len()
                    ));
                }
                for chunk in pairs.chunks_exact(2) {
                    let Some(ks) = chunk[0].as_bulk().and_then(|b| b.as_str()) else {
                        continue;
                    };
                    if ks.eq_ignore_ascii_case("library_name") {
                        lib_name = chunk[1]
                            .as_bulk()
                            .and_then(|b| b.as_str())
                            .map(ToOwned::to_owned);
                    } else if ks.eq_ignore_ascii_case("library_code") {
                        lib_code = chunk[1]
                            .as_bulk()
                            .and_then(|b| b.as_str())
                            .map(ToOwned::to_owned);
                    }
                }
            }
            other => {
                return Err(format!(
                    "FUNCTION LIST WITHCODE library entry is neither Array nor Map: {other:?}"
                ));
            }
        }
        let name = lib_name.ok_or_else(|| {
            "FUNCTION LIST WITHCODE library entry missing `library_name`".to_owned()
        })?;
        let code = lib_code.ok_or_else(|| {
            format!("FUNCTION LIST WITHCODE library `{name}` missing `library_code`")
        })?;
        out.insert(name, code);
    }
    Ok(out)
}

fn inspect_all_dbs(
    client: &mut UnixRespClient,
    dbnum: u32,
    issues: &mut Vec<SnapshotIssue>,
) -> Result<BTreeMap<u32, BTreeMap<Vec<u8>, ObservedEntry>>, String> {
    let mut dbs = BTreeMap::new();

    for db in 0..dbnum {
        let db_str = db.to_string();
        let replies = client.send_pipeline(&[
            vec![b"SELECT".as_slice(), db_str.as_bytes()],
            vec![b"DBSIZE".as_slice()],
        ])?;
        if replies.len() != 2 {
            return Err(format!("SELECT/DBSIZE returned {} replies", replies.len()));
        }
        match &replies[0] {
            RespValue::Status { val } if val.as_bytes() == b"OK" => {}
            other => return Err(format!("SELECT {db} failed: {other:?}")),
        }
        let dbsize = replies[1]
            .as_int()
            .ok_or_else(|| format!("DBSIZE on db {db} returned non-int: {:?}", replies[1]))?;
        if dbsize <= 0 {
            continue;
        }

        let keys = scan_all_keys(client)?;
        let entries = inspect_db_keys(client, db, &keys, issues)?;
        if !entries.is_empty() {
            dbs.insert(db, entries);
        }
    }

    Ok(dbs)
}

fn scan_all_keys(client: &mut UnixRespClient) -> Result<Vec<Vec<u8>>, String> {
    let mut keys = BTreeSet::new();
    let mut cursor: Vec<u8> = b"0".to_vec();

    loop {
        let reply = client.send_cmd(&[b"SCAN", &cursor, b"COUNT", b"1000"])?;
        let RespValue::Array { elements } = reply else {
            return Err(format!("SCAN returned non-array: {reply:?}"));
        };
        if elements.len() != 2 {
            return Err(format!("SCAN returned {} elements", elements.len()));
        }
        let next_cursor = elements[0]
            .as_bulk()
            .ok_or_else(|| format!("SCAN cursor non-bulk: {:?}", elements[0]))?
            .as_bytes()
            .to_vec();
        let RespValue::Array {
            elements: batch_keys,
        } = &elements[1]
        else {
            return Err(format!("SCAN key list non-array: {:?}", elements[1]));
        };
        for k in batch_keys {
            let kb = k
                .as_bulk()
                .ok_or_else(|| format!("SCAN key non-bulk: {k:?}"))?;
            keys.insert(kb.as_bytes().to_vec());
        }
        cursor = next_cursor;
        if cursor == b"0" {
            break;
        }
    }

    Ok(keys.into_iter().collect())
}

struct KeyMeta {
    key_idx: usize,
    key_type: String,
    expire_at_ms: Option<i64>,
}

fn inspect_db_keys(
    client: &mut UnixRespClient,
    db: u32,
    keys: &[Vec<u8>],
    issues: &mut Vec<SnapshotIssue>,
) -> Result<BTreeMap<Vec<u8>, ObservedEntry>, String> {
    let mut metas = Vec::with_capacity(keys.len());

    // Pass 1: Pipeline TYPE + PEXPIRETIME in chunks of 512 keys.
    for (chunk_idx, chunk) in keys.chunks(PIPELINE_MAX_KEYS).enumerate() {
        let base_idx = chunk_idx * PIPELINE_MAX_KEYS;
        let mut cmds: Vec<Vec<&[u8]>> = Vec::with_capacity(chunk.len() * 2);
        for key in chunk {
            cmds.push(vec![b"TYPE".as_slice(), key.as_slice()]);
            cmds.push(vec![b"PEXPIRETIME".as_slice(), key.as_slice()]);
        }
        let replies = client.send_pipeline(&cmds)?;
        if replies.len() != chunk.len() * 2 {
            return Err(format!(
                "TYPE/PEXPIRETIME reply count mismatch: expected {}, got {}",
                chunk.len() * 2,
                replies.len()
            ));
        }

        for (i, key) in chunk.iter().enumerate() {
            let ty_reply = &replies[i * 2];
            let exp_reply = &replies[i * 2 + 1];
            let ty_bytes = ty_reply
                .as_status()
                .or_else(|| ty_reply.as_bulk())
                .ok_or_else(|| format!("TYPE returned unexpected reply: {ty_reply:?}"))?;
            let key_type = String::from_utf8_lossy(ty_bytes.as_bytes()).into_owned();
            let pexpire = exp_reply
                .as_int()
                .ok_or_else(|| format!("PEXPIRETIME returned non-int: {exp_reply:?}"))?;

            if key_type == "none" || pexpire == -2 {
                issues.push(SnapshotIssue {
                    stage: SnapshotCheckStage::Inspect,
                    message: format!(
                        "db={db} key vanished during pinned-clock inspection (type={key_type}, pexpiretime={pexpire}): {:?}",
                        String::from_utf8_lossy(key)
                    ),
                    path: None,
                    exit_code: None,
                    detail: None,
                });
                continue;
            }

            let expire_at_ms = if pexpire >= 0 { Some(pexpire) } else { None };
            metas.push(KeyMeta {
                key_idx: base_idx + i,
                key_type,
                expire_at_ms,
            });
        }
    }

    // Pass 2: Pipeline canonical value readers by type in bounded chunks so large 128KB bulks
    // keep Valkey's reply buffer and per-batch socket reads comfortably bounded.
    let mut entries = BTreeMap::new();
    for chunk in metas.chunks(PIPELINE_MAX_VALUE_KEYS) {
        let mut cmds: Vec<Vec<&[u8]>> = Vec::with_capacity(chunk.len());
        let mut meta_cmd_counts: Vec<(&KeyMeta, usize)> = Vec::with_capacity(chunk.len());

        for meta in chunk {
            let key = keys[meta.key_idx].as_slice();
            match meta.key_type.as_str() {
                "string" => {
                    cmds.push(vec![b"GET".as_slice(), key]);
                    meta_cmd_counts.push((meta, 1));
                }
                "list" => {
                    cmds.push(vec![b"LRANGE".as_slice(), key, b"0", b"-1"]);
                    meta_cmd_counts.push((meta, 1));
                }
                "hash" => {
                    cmds.push(vec![b"HGETALL".as_slice(), key]);
                    meta_cmd_counts.push((meta, 1));
                }
                "set" => {
                    cmds.push(vec![b"SMEMBERS".as_slice(), key]);
                    meta_cmd_counts.push((meta, 1));
                }
                "zset" => {
                    cmds.push(vec![b"ZRANGE".as_slice(), key, b"0", b"-1", b"WITHSCORES"]);
                    meta_cmd_counts.push((meta, 1));
                }
                "stream" => {
                    cmds.push(vec![b"XRANGE".as_slice(), key, b"-", b"+"]);
                    cmds.push(vec![
                        b"XINFO".as_slice(),
                        b"STREAM",
                        key,
                        b"FULL",
                        b"COUNT",
                        b"0",
                    ]);
                    meta_cmd_counts.push((meta, 2));
                }
                other => {
                    issues.push(SnapshotIssue {
                        stage: SnapshotCheckStage::Inspect,
                        message: format!(
                            "db={db} unsupported key type `{other}` for key {:?}",
                            String::from_utf8_lossy(key)
                        ),
                        path: None,
                        exit_code: None,
                        detail: None,
                    });
                }
            }
        }

        let replies = client.send_pipeline(&cmds)?;
        let mut rpos = 0usize;
        for (meta, count) in meta_cmd_counts {
            let key = &keys[meta.key_idx];
            let slice = &replies[rpos..rpos + count];
            rpos += count;

            let value = match meta.key_type.as_str() {
                "string" => parse_string_reply(&slice[0])?,
                "list" => parse_list_reply(&slice[0])?,
                "hash" => parse_hash_reply(&slice[0])?,
                "set" => parse_set_reply(&slice[0])?,
                "zset" => parse_zset_reply(&slice[0])?,
                "stream" => parse_stream_replies(&slice[0], &slice[1])?,
                _ => unreachable!(),
            };

            entries.insert(
                key.clone(),
                ObservedEntry {
                    value,
                    expire_at_ms: meta.expire_at_ms,
                },
            );
        }
    }

    // Pass 3: Pipeline `HPEXPIRETIME <key> FIELDS <n> <f1> ... <fn>` for every non-empty Hash key
    // so Valkey 9.x per-field expirations (`RDB_TYPE_HASH_2` / `HSETEX` / `HPEXPIREAT`) are
    // verified with zero blind spots under the pinned clock (`SIMFAULTS_FIXED_REALTIME_MS=1000`).
    const PIPELINE_MAX_HASH_FIELDS: usize = 512;
    let mut hash_work: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
    for (key, entry) in &entries {
        if let ObservedValue::Hash(map) = &entry.value {
            if !map.is_empty() {
                let all_fields: Vec<Vec<u8>> = map.keys().cloned().collect();
                for field_chunk in all_fields.chunks(PIPELINE_MAX_HASH_FIELDS) {
                    hash_work.push((key.clone(), field_chunk.to_vec()));
                }
            }
        }
    }

    for work_batch in hash_work.chunks(PIPELINE_MAX_KEYS) {
        let count_strs: Vec<String> = work_batch
            .iter()
            .map(|(_, fields)| fields.len().to_string())
            .collect();
        let mut cmds: Vec<Vec<&[u8]>> = Vec::with_capacity(work_batch.len());
        for ((key, fields), count_s) in work_batch.iter().zip(count_strs.iter()) {
            let mut argv: Vec<&[u8]> = Vec::with_capacity(4 + fields.len());
            argv.push(b"HPEXPIRETIME");
            argv.push(key.as_slice());
            argv.push(b"FIELDS");
            argv.push(count_s.as_bytes());
            for f in fields {
                argv.push(f.as_slice());
            }
            cmds.push(argv);
        }

        let replies = client.send_pipeline(&cmds)?;
        for ((key, fields), reply) in work_batch.iter().zip(replies.iter()) {
            let RespValue::Array { elements } = reply else {
                return Err(format!("HPEXPIRETIME returned non-array: {reply:?}"));
            };
            if elements.len() != fields.len() {
                return Err(format!(
                    "HPEXPIRETIME reply length {} != field count {}",
                    elements.len(),
                    fields.len()
                ));
            }
            let Some(ObservedEntry {
                value: ObservedValue::Hash(map),
                ..
            }) = entries.get_mut(key)
            else {
                continue;
            };
            for (field, elem) in fields.iter().zip(elements.iter()) {
                let ts = elem
                    .as_int()
                    .ok_or_else(|| format!("HPEXPIRETIME returned non-int element: {elem:?}"))?;
                if ts == -2 {
                    issues.push(SnapshotIssue {
                        stage: SnapshotCheckStage::Inspect,
                        message: format!(
                            "db={db} hash field vanished during pinned-clock HPEXPIRETIME inspection: key={:?} field={:?}",
                            String::from_utf8_lossy(key),
                            String::from_utf8_lossy(field)
                        ),
                        path: None,
                        exit_code: None,
                        detail: None,
                    });
                } else if ts == -1 {
                    if let Some(fe) = map.get_mut(field) {
                        fe.expire_at_ms = None;
                    }
                } else if ts >= 0 {
                    if let Some(fe) = map.get_mut(field) {
                        fe.expire_at_ms = Some(ts);
                    }
                } else {
                    return Err(format!(
                        "HPEXPIRETIME returned unexpected negative timestamp: {ts}"
                    ));
                }
            }
        }
    }

    Ok(entries)
}

fn parse_string_reply(reply: &RespValue) -> Result<ObservedValue, String> {
    let val = reply
        .as_bulk()
        .ok_or_else(|| format!("GET returned non-bulk: {reply:?}"))?;
    Ok(ObservedValue::String(val.as_bytes().to_vec()))
}

fn parse_list_reply(reply: &RespValue) -> Result<ObservedValue, String> {
    let RespValue::Array { elements } = reply else {
        return Err(format!("LRANGE returned non-array: {reply:?}"));
    };
    let mut out = Vec::with_capacity(elements.len());
    for elem in elements {
        let b = elem
            .as_bulk()
            .ok_or_else(|| format!("LRANGE element non-bulk: {elem:?}"))?;
        out.push(b.as_bytes().to_vec());
    }
    Ok(ObservedValue::List(out))
}

fn parse_hash_reply(reply: &RespValue) -> Result<ObservedValue, String> {
    let pairs = resp_as_pairs(reply, "HGETALL")?;
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        let kb = k
            .as_bulk()
            .ok_or_else(|| format!("HGETALL field non-bulk: {k:?}"))?;
        let vb = v
            .as_bulk()
            .ok_or_else(|| format!("HGETALL value non-bulk: {v:?}"))?;
        map.insert(
            kb.as_bytes().to_vec(),
            ObservedHashField::plain(vb.as_bytes().to_vec()),
        );
    }
    Ok(ObservedValue::Hash(map))
}

fn parse_set_reply(reply: &RespValue) -> Result<ObservedValue, String> {
    let elements = match reply {
        RespValue::Array { elements } | RespValue::Set { elements } => elements,
        other => return Err(format!("SMEMBERS returned unexpected type: {other:?}")),
    };
    let mut set = BTreeSet::new();
    for elem in elements {
        let b = elem
            .as_bulk()
            .ok_or_else(|| format!("SMEMBERS member non-bulk: {elem:?}"))?;
        set.insert(b.as_bytes().to_vec());
    }
    Ok(ObservedValue::Set(set))
}

fn parse_zset_score(val: &RespValue) -> Result<f64, String> {
    let raw_str: String = match val {
        RespValue::Bulk { val } => std::str::from_utf8(val.as_bytes())
            .map_err(|_| format!("ZRANGE score invalid UTF-8: {val:?}"))?
            .to_owned(),
        RespValue::Double { raw } => raw.clone(),
        other => return Err(format!("ZRANGE score unexpected type: {other:?}")),
    };
    let parsed = match raw_str.as_str() {
        "inf" | "+inf" => f64::INFINITY,
        "-inf" => f64::NEG_INFINITY,
        s => s
            .parse::<f64>()
            .map_err(|e| format!("invalid zset score `{s}`: {e}"))?,
    };
    Ok(if parsed == 0.0 { 0.0 } else { parsed })
}

fn parse_zset_reply(reply: &RespValue) -> Result<ObservedValue, String> {
    let RespValue::Array { elements } = reply else {
        return Err(format!("ZRANGE WITHSCORES returned non-array: {reply:?}"));
    };
    if !elements.len().is_multiple_of(2) {
        return Err(format!(
            "ZRANGE WITHSCORES returned odd element count {}",
            elements.len()
        ));
    }
    let mut out = Vec::with_capacity(elements.len() / 2);
    for pair in elements.chunks_exact(2) {
        let member = pair[0]
            .as_bulk()
            .ok_or_else(|| format!("ZRANGE member non-bulk: {:?}", pair[0]))?
            .as_bytes()
            .to_vec();
        let score = parse_zset_score(&pair[1])?;
        out.push((member, score));
    }
    Ok(ObservedValue::ZSet(out))
}

fn parse_stream_replies(
    xrange_reply: &RespValue,
    xinfo_reply: &RespValue,
) -> Result<ObservedValue, String> {
    let RespValue::Array {
        elements: raw_entries,
    } = xrange_reply
    else {
        return Err(format!("XRANGE returned non-array: {xrange_reply:?}"));
    };
    let mut entries = Vec::with_capacity(raw_entries.len());
    for raw_entry in raw_entries {
        let RespValue::Array { elements: parts } = raw_entry else {
            return Err(format!("XRANGE entry non-array: {raw_entry:?}"));
        };
        if parts.len() != 2 {
            return Err(format!(
                "XRANGE entry expected 2 parts, got {}",
                parts.len()
            ));
        }
        let id = resp_to_utf8(&parts[0], "XRANGE entry id")?;
        let mut fields = Vec::new();
        match &parts[1] {
            RespValue::Nil => {}
            RespValue::Array { elements: kv } => {
                if !kv.len().is_multiple_of(2) {
                    return Err(format!("XRANGE entry fields odd length {}", kv.len()));
                }
                for pair in kv.chunks_exact(2) {
                    let f = pair[0]
                        .as_bulk()
                        .ok_or_else(|| format!("XRANGE field non-bulk: {:?}", pair[0]))?
                        .as_bytes()
                        .to_vec();
                    let v = pair[1]
                        .as_bulk()
                        .ok_or_else(|| format!("XRANGE value non-bulk: {:?}", pair[1]))?
                        .as_bytes()
                        .to_vec();
                    fields.push((f, v));
                }
            }
            other => return Err(format!("XRANGE entry fields unexpected type: {other:?}")),
        }
        entries.push((id, fields));
    }

    let info_pairs = resp_as_pairs(xinfo_reply, "XINFO STREAM")?;
    let mut last_generated_id = String::new();
    let mut max_deleted_entry_id: Option<String> = None;
    let mut entries_added: Option<u64> = None;
    let mut groups: BTreeMap<Vec<u8>, ObservedConsumerGroup> = BTreeMap::new();

    for (k, v) in info_pairs {
        let key_name = resp_to_utf8(k, "XINFO STREAM key")?;
        match key_name.as_str() {
            "last-generated-id" => {
                last_generated_id = resp_to_utf8(v, "last-generated-id")?;
            }
            "max-deleted-entry-id" => {
                if !v.is_nil() {
                    max_deleted_entry_id = Some(resp_to_utf8(v, "max-deleted-entry-id")?);
                }
            }
            "entries-added" => {
                if let Some(n) = v.as_int() {
                    if n >= 0 {
                        entries_added = Some(n as u64);
                    }
                }
            }
            "groups" => {
                let RespValue::Array {
                    elements: raw_groups,
                } = v
                else {
                    return Err(format!("XINFO STREAM groups non-array: {v:?}"));
                };
                for raw_group in raw_groups {
                    let (gname, group) = parse_xinfo_group(raw_group)?;
                    groups.insert(gname, group);
                }
            }
            _ => {}
        }
    }

    Ok(ObservedValue::Stream(ObservedStream {
        entries,
        last_generated_id,
        max_deleted_entry_id,
        entries_added,
        groups,
    }))
}

fn parse_xinfo_group(raw_group: &RespValue) -> Result<(Vec<u8>, ObservedConsumerGroup), String> {
    let pairs = resp_as_pairs(raw_group, "XINFO group")?;
    let mut name: Option<Vec<u8>> = None;
    let mut last_delivered_id = String::new();
    let mut entries_read: Option<u64> = None;
    let mut pel_ids = BTreeSet::new();
    let mut consumers: BTreeMap<Vec<u8>, BTreeSet<String>> = BTreeMap::new();

    for (k, v) in pairs {
        let field = resp_to_utf8(k, "XINFO group key")?;
        match field.as_str() {
            "name" => {
                name = Some(
                    v.as_bulk()
                        .ok_or_else(|| format!("XINFO group name non-bulk: {v:?}"))?
                        .as_bytes()
                        .to_vec(),
                );
            }
            "last-delivered-id" => {
                last_delivered_id = resp_to_utf8(v, "last-delivered-id")?;
            }
            "entries-read" => {
                if let Some(n) = v.as_int() {
                    if n >= 0 {
                        entries_read = Some(n as u64);
                    }
                }
            }
            "pending" => {
                let RespValue::Array { elements: pending } = v else {
                    return Err(format!("XINFO group pending non-array: {v:?}"));
                };
                for item in pending {
                    let RespValue::Array { elements: cols } = item else {
                        return Err(format!("XINFO group pending item non-array: {item:?}"));
                    };
                    if let Some(first) = cols.first() {
                        pel_ids.insert(resp_to_utf8(first, "group pending entry id")?);
                    }
                }
            }
            "consumers" => {
                let RespValue::Array {
                    elements: raw_consumers,
                } = v
                else {
                    return Err(format!("XINFO group consumers non-array: {v:?}"));
                };
                for raw_consumer in raw_consumers {
                    let (cname, c_pel) = parse_xinfo_consumer(raw_consumer)?;
                    consumers.insert(cname, c_pel);
                }
            }
            _ => {}
        }
    }

    let group_name = name.ok_or_else(|| "XINFO group missing `name`".to_owned())?;
    Ok((
        group_name,
        ObservedConsumerGroup {
            last_delivered_id,
            entries_read,
            pel_ids,
            consumers,
        },
    ))
}

fn parse_xinfo_consumer(raw_consumer: &RespValue) -> Result<(Vec<u8>, BTreeSet<String>), String> {
    let pairs = resp_as_pairs(raw_consumer, "XINFO consumer")?;
    let mut name: Option<Vec<u8>> = None;
    let mut pel = BTreeSet::new();

    for (k, v) in pairs {
        let field = resp_to_utf8(k, "XINFO consumer key")?;
        match field.as_str() {
            "name" => {
                name = Some(
                    v.as_bulk()
                        .ok_or_else(|| format!("XINFO consumer name non-bulk: {v:?}"))?
                        .as_bytes()
                        .to_vec(),
                );
            }
            "pending" => {
                let RespValue::Array { elements: pending } = v else {
                    return Err(format!("XINFO consumer pending non-array: {v:?}"));
                };
                for item in pending {
                    let RespValue::Array { elements: cols } = item else {
                        return Err(format!("XINFO consumer pending item non-array: {item:?}"));
                    };
                    if let Some(first) = cols.first() {
                        pel.insert(resp_to_utf8(first, "consumer pending entry id")?);
                    }
                }
            }
            _ => {}
        }
    }

    let consumer_name = name.ok_or_else(|| "XINFO consumer missing `name`".to_owned())?;
    Ok((consumer_name, pel))
}

fn resp_as_pairs<'a>(
    val: &'a RespValue,
    ctx: &str,
) -> Result<Vec<(&'a RespValue, &'a RespValue)>, String> {
    match val {
        RespValue::Map { entries } => Ok(entries.iter().map(|[k, v]| (k, v)).collect()),
        RespValue::Array { elements } => {
            if !elements.len().is_multiple_of(2) {
                return Err(format!(
                    "{ctx} returned odd array length {}",
                    elements.len()
                ));
            }
            Ok(elements.chunks_exact(2).map(|c| (&c[0], &c[1])).collect())
        }
        other => Err(format!("{ctx} returned non-map/array: {other:?}")),
    }
}

fn resp_to_utf8(val: &RespValue, ctx: &str) -> Result<String, String> {
    let bytes = val
        .as_bulk()
        .or_else(|| val.as_status())
        .ok_or_else(|| format!("{ctx} non-string RESP value: {val:?}"))?
        .as_bytes();
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| format!("{ctx} invalid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_fake_file(path: &Path, mode: u32) {
        fs::write(path, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn resolve_verifier_bins_rejects_missing_or_non_executable_tools() {
        let bin_dir = TempDir::new().unwrap();
        let shim_dir = TempDir::new().unwrap();
        fs::write(shim_dir.path().join("libsimfaults_preload.so"), b"elf").unwrap();

        // Missing valkey-server.
        assert!(matches!(
            resolve_verifier_bins(bin_dir.path(), shim_dir.path()),
            Err(OracleError::MissingValkeyBinary { ref name, .. }) if name == "valkey-server"
        ));

        create_fake_file(&bin_dir.path().join("valkey-server"), 0o755);
        // Missing valkey-check-aof.
        assert!(matches!(
            resolve_verifier_bins(bin_dir.path(), shim_dir.path()),
            Err(OracleError::MissingValkeyBinary { ref name, .. }) if name == "valkey-check-aof"
        ));

        // Non-executable valkey-check-aof is rejected.
        create_fake_file(&bin_dir.path().join("valkey-check-aof"), 0o644);
        assert!(matches!(
            resolve_verifier_bins(bin_dir.path(), shim_dir.path()),
            Err(OracleError::MissingValkeyBinary { ref name, .. }) if name == "valkey-check-aof"
        ));

        // Fix valkey-check-aof, still missing valkey-check-rdb.
        create_fake_file(&bin_dir.path().join("valkey-check-aof"), 0o755);
        assert!(matches!(
            resolve_verifier_bins(bin_dir.path(), shim_dir.path()),
            Err(OracleError::MissingValkeyBinary { ref name, .. }) if name == "valkey-check-rdb"
        ));

        create_fake_file(&bin_dir.path().join("valkey-check-rdb"), 0o755);
        let bins = resolve_verifier_bins(bin_dir.path(), shim_dir.path()).unwrap();
        assert_eq!(bins.valkey_server, bin_dir.path().join("valkey-server"));
        assert_eq!(
            bins.valkey_check_aof,
            bin_dir.path().join("valkey-check-aof")
        );
        assert_eq!(
            bins.valkey_check_rdb,
            bin_dir.path().join("valkey-check-rdb")
        );
        assert_eq!(
            bins.simfaults_preload,
            shim_dir.path().join("libsimfaults_preload.so")
        );

        // Missing preload shim fails explicitly.
        let empty_shim = TempDir::new().unwrap();
        assert!(matches!(
            resolve_verifier_bins(bin_dir.path(), empty_shim.path()),
            Err(OracleError::MissingPreloadShim { .. })
        ));
    }

    #[test]
    fn manifest_parser_and_aof_scanner_classify_truncation_vs_syntax_corruption() {
        let entries = parse_aof_manifest(
            "# comment\nfile appendonly.aof.1.base.rdb seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\nfile appendonly.aof.0.base.rdb seq 0 type h\n",
        )
        .unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].file_type, 'b');
        assert_eq!(entries[1].file_type, 'i');
        assert_eq!(entries[2].file_type, 'h');

        assert!(parse_aof_manifest("file ../evil seq 1 type i\n").is_err());
        assert!(parse_aof_manifest("bad line\n").is_err());

        let clean = b"#TS:946684800\r\n*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n";
        let res = scan_aof_bytes(clean);
        assert_eq!(res.valid_up_to, clean.len());
        assert!(!res.has_torn_tail);
        assert!(res.syntax_error.is_none());

        // Torn tail at EOF inside second command.
        let mut torn = clean.to_vec();
        torn.extend_from_slice(b"*3\r\n$3\r\nSET\r\n$2\r\nk2\r\n$5\r\nab");
        let res_torn = scan_aof_bytes(&torn);
        assert_eq!(res_torn.valid_up_to, clean.len());
        assert!(res_torn.has_torn_tail);
        assert!(res_torn.syntax_error.is_none());

        // Unclosed MULTI at EOF reverts to valid_up_to before MULTI.
        let mut unclosed_multi = clean.to_vec();
        unclosed_multi
            .extend_from_slice(b"*1\r\n$5\r\nMULTI\r\n*3\r\n$3\r\nSET\r\n$1\r\na\r\n$1\r\nb\r\n");
        let res_multi = scan_aof_bytes(&unclosed_multi);
        assert_eq!(res_multi.valid_up_to, clean.len());
        assert!(res_multi.has_torn_tail);
        assert!(res_multi.syntax_error.is_none());

        // Corrupt garbage byte before EOF is caught as syntax_error.
        let mut corrupt = clean.to_vec();
        corrupt.extend_from_slice(b"GARBAGE\r\n");
        let res_corrupt = scan_aof_bytes(&corrupt);
        assert!(res_corrupt.syntax_error.is_some());
    }

    #[test]
    fn aof_scanner_validates_ts_annotations_clean_torn_and_corrupt() {
        let cmd1 = b"*3\r\n$3\r\nSET\r\n$1\r\na\r\n$1\r\n1\r\n";
        let cmd2 = b"*3\r\n$3\r\nSET\r\n$1\r\nb\r\n$1\r\n2\r\n";

        // Clean AOF with multiple #TS: lines (including inside MULTI..EXEC).
        let mut clean = Vec::new();
        clean.extend_from_slice(b"#TS:946684800\r\n");
        clean.extend_from_slice(cmd1);
        clean.extend_from_slice(b"#TS:946684801\r\n*1\r\n$5\r\nMULTI\r\n#TS:946684802\r\n");
        clean.extend_from_slice(cmd2);
        clean.extend_from_slice(b"*1\r\n$4\r\nEXEC\r\n");
        let res = scan_aof_bytes(&clean);
        assert_eq!(res.valid_up_to, clean.len());
        assert!(!res.has_torn_tail);
        assert!(res.syntax_error.is_none());

        // Every valid truncated prefix of `#TS:946684803\r\n` at EOF is classified as torn tail.
        for tail in [
            &b"#"[..],
            &b"#T"[..],
            &b"#TS"[..],
            &b"#TS:"[..],
            &b"#TS:9466"[..],
            &b"#TS:946684803\r"[..],
        ] {
            let mut buf = clean.clone();
            buf.extend_from_slice(tail);
            let r = scan_aof_bytes(&buf);
            assert_eq!(r.valid_up_to, clean.len(), "tail={tail:?}");
            assert!(r.has_torn_tail, "tail={tail:?}");
            assert!(r.syntax_error.is_none(), "tail={tail:?}");
        }

        // Torn #TS: inside an unclosed MULTI rolls valid_up_to back to before MULTI.
        let mut torn_in_multi = clean.clone();
        torn_in_multi.extend_from_slice(b"*1\r\n$5\r\nMULTI\r\n#TS:9466");
        let r_multi = scan_aof_bytes(&torn_in_multi);
        assert_eq!(r_multi.valid_up_to, clean.len());
        assert!(r_multi.has_torn_tail);
        assert!(r_multi.syntax_error.is_none());

        // Corrupt `#...` annotations mid-file or at EOF are rejected with syntax_error.
        for bad in [
            &b"#GARBAGE\r\n"[..],
            &b"#TS:\r\n"[..],
            &b"#TS:abc\r\n"[..],
            &b"#TS:-1\r\n"[..],
            &b"#TS:946684803\n"[..],
            &b"#TS:\r"[..],
            &b"#TS:12x"[..],
            &b"#BAD"[..],
        ] {
            let mut mid = clean.clone();
            mid.extend_from_slice(bad);
            mid.extend_from_slice(cmd1);
            let r_mid = scan_aof_bytes(&mid);
            assert!(
                r_mid.syntax_error.is_some(),
                "expected mid-file syntax_error for {bad:?}, got {r_mid:?}"
            );
            assert!(!r_mid.has_torn_tail, "bad={bad:?}");

            let mut eof = clean.clone();
            eof.extend_from_slice(bad);
            let r_eof = scan_aof_bytes(&eof);
            assert!(
                r_eof.syntax_error.is_some(),
                "expected EOF syntax_error for {bad:?}, got {r_eof:?}"
            );
            assert!(!r_eof.has_torn_tail, "bad={bad:?}");
        }
    }

    fn locate_live_test_bins() -> Option<SnapshotVerifierBins> {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let bin_dir = std::env::var_os("VALKEY_BIN_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let sibling = manifest_dir.join("../../../valkey/src");
                if sibling.join("valkey-server").is_file() {
                    sibling
                } else {
                    manifest_dir.join("../../../../src")
                }
            });
        let shim_dir = std::env::var_os("SIMFAULTS_PRELOAD_DIR")
            .or_else(|| std::env::var_os("VALKEY_DST_SHIM_DIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|| manifest_dir.join("../../c/build"));
        resolve_verifier_bins(&bin_dir, &shim_dir).ok()
    }

    #[test]
    fn live_server_verifies_all_six_types_and_year_2000_expiry_across_aof_and_rdb() {
        let Some(bins) = locate_live_test_bins() else {
            return;
        };

        // 1. Seed a real snapshot directory using a temporary valkey-server pinned at year-2000.
        let seed_dir = create_work_dir().unwrap();
        let seed_sock = seed_dir.path().join("seed.sock");
        let seed_log = seed_dir.path().join("seed.log");
        let log_file = File::create(&seed_log).unwrap();
        let log_clone = log_file.try_clone().unwrap();

        let mut cmd = Command::new(&bins.valkey_server);
        scrub_dst_env(&mut cmd);
        cmd.env("LD_PRELOAD", &bins.simfaults_preload)
            .env("SIMFAULTS_FIXED_REALTIME_MS", "946684800000")
            .arg("--dir")
            .arg(seed_dir.path())
            .args(["--port", "0", "--unixsocket"])
            .arg(&seed_sock)
            .args([
                "--unixsocketperm",
                "700",
                "--databases",
                "16",
                "--appendonly",
                "yes",
                "--appenddirname",
                "appendonlydir",
                "--dbfilename",
                "dump.rdb",
                "--appendfsync",
                "always",
                "--auto-aof-rewrite-percentage",
                "0",
                "--save",
                "",
                "--loglevel",
                "warning",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_clone))
            .stderr(Stdio::from(log_file));

        let mut guard = ChildGuard::new(cmd.spawn().unwrap());
        let mut issues = Vec::new();
        let dummy_req = SnapshotVerifyRequest::new(seed_dir.path(), true);
        let mut client =
            wait_for_server_ready(&seed_sock, &seed_log, &mut guard, &dummy_req, &mut issues)
                .expect("seed valkey-server failed to boot");
        assert!(issues.is_empty(), "{issues:?}");

        let expiry_y2k = b"946684805000";
        // String (binary-safe + year-2000 PEXPIREAT).
        let bin_val = b"\x00\xffhello\r\n";
        assert!(matches!(
            client.send_cmd(&[b"SET", b"str:1", bin_val]).unwrap(),
            RespValue::Status { .. }
        ));
        assert_eq!(
            client
                .send_cmd(&[b"PEXPIREAT", b"str:1", expiry_y2k])
                .unwrap()
                .as_int(),
            Some(1)
        );
        // List.
        client
            .send_cmd(&[b"RPUSH", b"list:1", b"a", b"b", b"c"])
            .unwrap();
        // Hash.
        client
            .send_cmd(&[b"HSET", b"hash:1", b"f1", b"v1", b"f2", b"v2"])
            .unwrap();
        // Set.
        client
            .send_cmd(&[b"SADD", b"set:1", b"m1", b"m2", b"m3"])
            .unwrap();
        // ZSet.
        client
            .send_cmd(&[
                b"ZADD", b"zset:1", b"-1.5", b"alpha", b"0", b"beta", b"42.25", b"gamma",
            ])
            .unwrap();
        // Stream + consumer group + pending entry + XDEL.
        client
            .send_cmd(&[b"XADD", b"stream:1", b"1000-0", b"k1", b"v1"])
            .unwrap();
        client
            .send_cmd(&[b"XADD", b"stream:1", b"1000-1", b"k2", b"v2"])
            .unwrap();
        client
            .send_cmd(&[b"XGROUP", b"CREATE", b"stream:1", b"g1", b"0"])
            .unwrap();
        client
            .send_cmd(&[
                b"XREADGROUP",
                b"GROUP",
                b"g1",
                b"c1",
                b"COUNT",
                b"1",
                b"STREAMS",
                b"stream:1",
                b">",
            ])
            .unwrap();
        client.send_cmd(&[b"XDEL", b"stream:1", b"1000-1"]).unwrap();
        // Non-zero DB with year-2000 expiry.
        client.send_cmd(&[b"SELECT", b"3"]).unwrap();
        client.send_cmd(&[b"SET", b"db3:k", b"db3:v"]).unwrap();
        client
            .send_cmd(&[b"PEXPIREAT", b"db3:k", expiry_y2k])
            .unwrap();
        // Materialize dump.rdb as well as AOF.
        assert!(matches!(
            client.send_cmd(&[b"SAVE"]).unwrap(),
            RespValue::Status { .. }
        ));
        client.send_shutdown_nosave();
        drop(client);
        let _ = guard.wait_with_timeout(SHUTDOWN_WAIT_TIMEOUT);

        // Remove temporary seed socket/log so snapshot dir contains only persistence files.
        let _ = fs::remove_file(&seed_sock);
        let _ = fs::remove_file(&seed_log);

        // 2. Verify BOTH AOF and RDB snapshots and assert exact content + year-2000 PEXPIRETIME.
        for appendonly in [true, false] {
            let req = SnapshotVerifyRequest::new(seed_dir.path(), appendonly);
            let obs = verify_snapshot(&bins, &req).unwrap();
            assert!(
                obs.issues.is_empty(),
                "appendonly={appendonly} unexpected issues: {:?}",
                obs.issues
            );

            let db0 = &obs.dbs[&0];
            assert_eq!(db0.len(), 6);
            assert_eq!(
                db0[b"str:1".as_slice()],
                ObservedEntry {
                    value: ObservedValue::String(bin_val.to_vec()),
                    expire_at_ms: Some(946_684_805_000),
                }
            );
            assert_eq!(
                db0[b"list:1".as_slice()].value,
                ObservedValue::List(vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()])
            );
            assert_eq!(
                db0[b"hash:1".as_slice()].value,
                ObservedValue::Hash(BTreeMap::from([
                    (b"f1".to_vec(), ObservedHashField::plain(b"v1".to_vec())),
                    (b"f2".to_vec(), ObservedHashField::plain(b"v2".to_vec())),
                ]))
            );
            assert_eq!(
                db0[b"set:1".as_slice()].value,
                ObservedValue::Set(BTreeSet::from([
                    b"m1".to_vec(),
                    b"m2".to_vec(),
                    b"m3".to_vec(),
                ]))
            );
            assert_eq!(
                db0[b"zset:1".as_slice()].value,
                ObservedValue::ZSet(vec![
                    (b"alpha".to_vec(), -1.5),
                    (b"beta".to_vec(), 0.0),
                    (b"gamma".to_vec(), 42.25),
                ])
            );

            let ObservedValue::Stream(ref st) = db0[b"stream:1".as_slice()].value else {
                panic!("expected stream");
            };
            assert_eq!(
                st.entries,
                vec![("1000-0".to_owned(), vec![(b"k1".to_vec(), b"v1".to_vec())])]
            );
            assert_eq!(st.last_generated_id, "1000-1");
            assert_eq!(st.max_deleted_entry_id.as_deref(), Some("1000-1"));
            assert_eq!(st.entries_added, Some(2));
            let grp = &st.groups[b"g1".as_slice()];
            assert_eq!(grp.last_delivered_id, "1000-0");
            assert_eq!(grp.pel_ids, BTreeSet::from(["1000-0".to_owned()]));
            assert_eq!(
                grp.consumers[b"c1".as_slice()],
                BTreeSet::from(["1000-0".to_owned()])
            );

            let db3 = &obs.dbs[&3];
            assert_eq!(
                db3[b"db3:k".as_slice()],
                ObservedEntry {
                    value: ObservedValue::String(b"db3:v".to_vec()),
                    expire_at_ms: Some(946_684_805_000),
                }
            );
        }

        // 3. Torn tail on final .incr.aof: rejected when !allow_torn_final_incr, allowed under UnsyncedPrefix.
        let torn_dir = create_work_dir().unwrap();
        copy_dir_recursive(seed_dir.path(), torn_dir.path()).unwrap();
        let incr_path = torn_dir
            .path()
            .join("appendonlydir/appendonly.aof.1.incr.aof");
        let mut incr_bytes = fs::read(&incr_path).unwrap();
        incr_bytes.extend_from_slice(b"*3\r\n$3\r\nSET\r\n$1\r\nx\r\n$4\r\nab");
        fs::write(&incr_path, &incr_bytes).unwrap();

        let strict_req = SnapshotVerifyRequest::new(torn_dir.path(), true);
        let strict_obs = verify_snapshot(&bins, &strict_req).unwrap();
        assert!(strict_obs
            .issues
            .iter()
            .any(|i| i.stage == SnapshotCheckStage::CheckAof));

        let mut unsynced_req = SnapshotVerifyRequest::new(torn_dir.path(), true);
        unsynced_req.allow_torn_final_incr = true;
        let unsynced_obs = verify_snapshot(&bins, &unsynced_req).unwrap();
        assert!(
            unsynced_obs.issues.is_empty(),
            "expected torn tail allowed under UnsyncedPrefix, got: {:?}",
            unsynced_obs.issues
        );
        assert!(unsynced_obs.dbs[&0].contains_key(b"str:1".as_slice()));
        assert!(!unsynced_obs.dbs[&0].contains_key(b"x".as_slice()));

        // 4. Syntax corruption before EOF in final .incr.aof is caught even with allow_torn_final_incr.
        let mut bad_bytes = fs::read(
            seed_dir
                .path()
                .join("appendonlydir/appendonly.aof.1.incr.aof"),
        )
        .unwrap();
        bad_bytes.extend_from_slice(b"CORRUPT_NON_RESP\r\n");
        fs::write(&incr_path, &bad_bytes).unwrap();
        let bad_obs = verify_snapshot(&bins, &unsynced_req).unwrap();
        assert!(bad_obs
            .issues
            .iter()
            .any(|i| i.stage == SnapshotCheckStage::CheckAof));

        // 5. Corrupt RDB triggers CheckRdb failure.
        let corrupt_rdb_dir = create_work_dir().unwrap();
        fs::write(
            corrupt_rdb_dir.path().join("dump.rdb"),
            b"REDIS0012corrupt_rdb_payload",
        )
        .unwrap();
        let rdb_obs = verify_snapshot(
            &bins,
            &SnapshotVerifyRequest::new(corrupt_rdb_dir.path(), false),
        )
        .unwrap();
        assert!(rdb_obs
            .issues
            .iter()
            .any(|i| i.stage == SnapshotCheckStage::CheckRdb));

        // 6. Dangling manifest (missing base RDB, Stock Bug 2 pattern) reports CheckAof and
        // respects expect_load_failure during Stage 2.
        let dangling_dir = create_work_dir().unwrap();
        copy_dir_recursive(seed_dir.path(), dangling_dir.path()).unwrap();
        let manifest_txt = fs::read_to_string(
            dangling_dir
                .path()
                .join("appendonlydir/appendonly.aof.manifest"),
        )
        .unwrap();
        let manifest_entries = parse_aof_manifest(&manifest_txt).unwrap();
        let base_entry = manifest_entries
            .iter()
            .find(|e| e.file_type == 'b')
            .expect("seed snapshot manifest should have a base entry");
        let base_file = dangling_dir
            .path()
            .join("appendonlydir")
            .join(&base_entry.file);
        fs::remove_file(&base_file).unwrap();

        let mut expected_fail_req = SnapshotVerifyRequest::new(dangling_dir.path(), true);
        expected_fail_req.expect_load_failure = true;
        let obs_expected = verify_snapshot(&bins, &expected_fail_req).unwrap();
        assert!(obs_expected
            .issues
            .iter()
            .any(|i| i.stage == SnapshotCheckStage::CheckAof));
        assert!(!obs_expected
            .issues
            .iter()
            .any(|i| i.stage == SnapshotCheckStage::ServerBoot));

        let unexpected_fail_req = SnapshotVerifyRequest::new(dangling_dir.path(), true);
        let obs_unexpected = verify_snapshot(&bins, &unexpected_fail_req).unwrap();
        assert!(obs_unexpected
            .issues
            .iter()
            .any(|i| i.stage == SnapshotCheckStage::ServerBoot));

        // 7. Empty snapshot directory verifies cleanly with empty observed state.
        let empty_dir = create_work_dir().unwrap();
        let empty_obs =
            verify_snapshot(&bins, &SnapshotVerifyRequest::new(empty_dir.path(), true)).unwrap();
        assert!(empty_obs.issues.is_empty(), "{:?}", empty_obs.issues);
        assert!(empty_obs.dbs.is_empty());

        // 8. Cluster-mode Stage 2 inspection must read all 6 types cleanly even while
        // `SIMFAULTS_FIXED_REALTIME_MS=1000` pins `mstime()` inside `CLUSTER_WRITABLE_DELAY`,
        // AND must replay `CLUSTER SYNCSLOTS` commands in AOF + parse `nodes.conf`.
        let cluster_dir = create_work_dir().unwrap();
        copy_dir_recursive(seed_dir.path(), cluster_dir.path()).unwrap();
        // Keep only DB 0 commands in the AOF (Valkey Cluster forbids SELECT != 0) and append a
        // valid CLUSTER SYNCSLOTS ESTABLISH / FINISH pair to exercise server.cluster init.
        let aof_dir = cluster_dir.path().join("appendonlydir");
        fs::remove_file(cluster_dir.path().join("dump.rdb")).unwrap();
        let mut cluster_aof = Vec::new();
        for cmd in [
            vec![b"SELECT".as_slice(), b"0"],
            vec![b"SET", b"{4L7}:s", b"val"],
            vec![b"PEXPIREAT", b"{4L7}:s", expiry_y2k],
            vec![b"RPUSH", b"{4L7}:l", b"x", b"y"],
            vec![b"HSET", b"{4L7}:h", b"f1", b"v1"],
            vec![b"SADD", b"{4L7}:set", b"m1"],
            vec![b"ZADD", b"{4L7}:z", b"3.5", b"z1"],
            vec![b"XADD", b"{4L7}:st", b"1000-0", b"k1", b"v1"],
            vec![
                b"CLUSTER",
                b"SYNCSLOTS",
                b"ESTABLISH",
                b"SOURCE",
                b"2518e77994cc10a5617f34ebfe09b854cc8682ed",
                b"NAME",
                b"a1ed45d69c15f58188c09fbd3993889760a8f1ab",
                b"SLOTSRANGE",
                b"0",
                b"128",
            ],
            vec![
                b"CLUSTER",
                b"SYNCSLOTS",
                b"FINISH",
                b"STATE",
                b"SUCCESS",
                b"NAME",
                b"a1ed45d69c15f58188c09fbd3993889760a8f1ab",
                b"MESSAGE",
                b"",
            ],
        ] {
            encode_command(&cmd, &mut cluster_aof);
        }
        fs::write(aof_dir.join("appendonly.aof.1.base.aof"), b"").unwrap();
        fs::write(aof_dir.join("appendonly.aof.1.incr.aof"), &cluster_aof).unwrap();
        fs::write(
            aof_dir.join("appendonly.aof.manifest"),
            "file appendonly.aof.1.base.aof seq 1 type b\nfile appendonly.aof.1.incr.aof seq 1 type i\n",
        )
        .unwrap();
        fs::write(
            cluster_dir.path().join("nodes.conf"),
            "e20d1350affbc5e18a2b6ce37d775dd95e3b76af 11.0.0.5:6379@16379 myself,master - 0 0 3 connected 5461-10922\n\
             vars currentEpoch 3 lastVoteEpoch 0\n",
        )
        .unwrap();
        let mut cluster_req = SnapshotVerifyRequest::new(cluster_dir.path(), true);
        cluster_req.cluster_mode = true;
        let cluster_obs = verify_snapshot(&bins, &cluster_req).unwrap();
        assert!(
            cluster_obs.issues.is_empty(),
            "cluster snapshot inspection failed: {:?}",
            cluster_obs.issues
        );
        let nc = cluster_obs.nodes_conf.as_ref().expect("parsed nodes.conf");
        assert_eq!(nc.myself_id, "e20d1350affbc5e18a2b6ce37d775dd95e3b76af");
        assert_eq!(nc.owned_slots, vec![(5461, 10922)]);
        let cdb0 = &cluster_obs.dbs[&0];
        assert_eq!(cdb0.len(), 6);
        assert_eq!(
            cdb0[b"{4L7}:s".as_slice()],
            ObservedEntry {
                value: ObservedValue::String(b"val".to_vec()),
                expire_at_ms: Some(946_684_805_000),
            }
        );
    }
}
