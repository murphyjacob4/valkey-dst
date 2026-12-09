// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! 3-way (and 4-way with loopback binary RPC) differential POSIX conformance suite.
//!
//! Runs identical curated edge-case traces and randomized `proptest` sequences across:
//! 1. [`ModelDriver`] (in-memory [`NodeDiskState`])
//! 2. [`LoopbackWireDriver`] (binary wire RPC -> loopback [`SimDiskServer`])
//! 3. [`RealPosixDriver`] (real host directory via `TempDir`, using `conformance_worker` when built
//!    or thread-safe `*at` libc calls otherwise)
//! 4. [`PreloadRpcDriver`] (`conformance_worker` under `LD_PRELOAD=libsimdisk_preload.so` ->
//!    loopback [`SimDiskServer`]; required when `SIMDISK_REQUIRE_PRELOAD=1`).

use proptest::prelude::*;
use serde::Deserialize;
use simdisk::model::{InodeId, NodeDiskState, ROOT_INODE};
use simdisk::server::{SimDiskServer, SimDiskServerConfig};
use simdisk::wire::{
    decode_readdir_payload, encode_rename_payload, ClientRole, SimdiskReqHdr, SimdiskRespHdr,
    SimdiskWireStat, WireOpcode, SIMDISK_F_OK, SIMDISK_IO_AT_OFFSET, SIMDISK_LOCK_EX,
    SIMDISK_LOCK_NB, SIMDISK_LOCK_SH, SIMDISK_LOCK_UN, SIMDISK_MAX_CHUNK_BYTES, SIMDISK_O_APPEND,
    SIMDISK_O_CREAT, SIMDISK_O_DIRECTORY, SIMDISK_O_EXCL, SIMDISK_O_RDONLY, SIMDISK_O_RDWR,
    SIMDISK_O_TRUNC, SIMDISK_O_WRONLY, SIMDISK_RESP_HDR_LEN, SIMDISK_R_OK, SIMDISK_SEEK_CUR,
    SIMDISK_SEEK_END, SIMDISK_SEEK_SET, SIMDISK_W_OK, SIMDISK_X_OK,
};
use std::collections::BTreeMap;
use std::env;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

// ============================================================================
// Trace Operations & Normalized Step Results
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeekWhence {
    Set,
    Cur,
    End,
}

impl SeekWhence {
    fn as_wire(self) -> u32 {
        match self {
            Self::Set => SIMDISK_SEEK_SET,
            Self::Cur => SIMDISK_SEEK_CUR,
            Self::End => SIMDISK_SEEK_END,
        }
    }

    fn as_libc(self) -> libc::c_int {
        match self {
            Self::Set => libc::SEEK_SET,
            Self::Cur => libc::SEEK_CUR,
            Self::End => libc::SEEK_END,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Cur => "cur",
            Self::End => "end",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockKind {
    Sh,
    Ex,
    Un,
}

impl LockKind {
    fn as_wire(self, nonblock: bool) -> u32 {
        let base = match self {
            Self::Sh => SIMDISK_LOCK_SH,
            Self::Ex => SIMDISK_LOCK_EX,
            Self::Un => SIMDISK_LOCK_UN,
        };
        if nonblock {
            base | SIMDISK_LOCK_NB
        } else {
            base
        }
    }

    fn as_libc(self, nonblock: bool) -> libc::c_int {
        let base = match self {
            Self::Sh => libc::LOCK_SH,
            Self::Ex => libc::LOCK_EX,
            Self::Un => libc::LOCK_UN,
        };
        if nonblock {
            base | libc::LOCK_NB
        } else {
            base
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Sh => "sh",
            Self::Ex => "ex",
            Self::Un => "un",
        }
    }
}

#[derive(Debug, Clone)]
enum Op {
    Open {
        slot: usize,
        path: String,
        flags: u32,
        mode: u32,
    },
    Close {
        slot: usize,
    },
    Dup {
        src_slot: usize,
        dst_slot: usize,
    },
    Dup2 {
        old_slot: usize,
        new_slot: usize,
    },
    Read {
        slot: usize,
        len: usize,
    },
    Pread {
        slot: usize,
        len: usize,
        offset: i64,
    },
    Write {
        slot: usize,
        data: Vec<u8>,
    },
    Pwrite {
        slot: usize,
        data: Vec<u8>,
        offset: i64,
    },
    Writev {
        slot: usize,
        chunks: Vec<Vec<u8>>,
    },
    Lseek {
        slot: usize,
        offset: i64,
        whence: SeekWhence,
    },
    Truncate {
        path: String,
        len: i64,
    },
    Ftruncate {
        slot: usize,
        len: i64,
    },
    Fsync {
        slot: usize,
    },
    Fdatasync {
        slot: usize,
    },
    Rename {
        old_path: String,
        new_path: String,
    },
    Unlink {
        path: String,
    },
    Mkdir {
        path: String,
        mode: u32,
    },
    Rmdir {
        path: String,
    },
    Access {
        path: String,
        mode: u32,
    },
    Stat {
        path: String,
    },
    Lstat {
        path: String,
    },
    Fstat {
        slot: usize,
    },
    Readdir {
        path: String,
    },
    Flock {
        slot: usize,
        lock: LockKind,
        nonblock: bool,
    },
    Chdir {
        path: String,
    },
    Fchdir {
        slot: usize,
    },
    // Stdio FILE* ops
    Fopen {
        fp_slot: usize,
        path: String,
        mode: String,
    },
    Fdopen {
        fd_slot: usize,
        fp_slot: usize,
        mode: String,
    },
    Fwrite {
        fp_slot: usize,
        data: Vec<u8>,
    },
    Fread {
        fp_slot: usize,
        len: usize,
    },
    Fseeko {
        fp_slot: usize,
        offset: i64,
        whence: SeekWhence,
    },
    Ftello {
        fp_slot: usize,
    },
    Rewind {
        fp_slot: usize,
    },
    Fflush {
        fp_slot: usize,
    },
    Fclose {
        fp_slot: usize,
    },
    StdioFsync {
        fp_slot: usize,
    },
    StdioFdatasync {
        fp_slot: usize,
    },
    StdioFstat {
        fp_slot: usize,
    },
    // Fork child ops
    ForkChildClose {
        slot: usize,
    },
    ForkChildWriteAndFsync {
        path: String,
        data: Vec<u8>,
        rename_to: Option<String>,
        use_stdio: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StatResult {
    ino: u64,
    is_dir: bool,
    nlink: u32,
    size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DirentResult {
    name: String,
    ino: u64,
    is_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StepResult {
    ret: i64,
    errno: i32,
    data: Option<Vec<u8>>,
    stat: Option<StatResult>,
    entries: Option<Vec<DirentResult>>,
}

impl StepResult {
    fn ok(ret: i64) -> Self {
        Self {
            ret,
            errno: 0,
            data: None,
            stat: None,
            entries: None,
        }
    }

    fn err(errno: i32) -> Self {
        Self {
            ret: -1,
            errno: normalize_errno(errno),
            data: None,
            stat: None,
            entries: None,
        }
    }
}

fn normalize_errno(e: i32) -> i32 {
    if e == libc::EAGAIN {
        libc::EWOULDBLOCK
    } else {
        e
    }
}

trait PosixFsDriver {
    fn name(&self) -> &'static str;
    fn step(&mut self, op: &Op) -> StepResult;
}

// ============================================================================
// Hex & Flag Conversion Helpers
// ============================================================================

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    assert_eq!(bytes.len() % 2, 0, "odd hex length");
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]);
        let lo = hex_nibble(pair[1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte: {b}"),
    }
}

fn open_flags_to_strings(flags: u32) -> Vec<&'static str> {
    let mut out = Vec::new();
    match flags & 3 {
        SIMDISK_O_RDONLY => out.push("rdonly"),
        SIMDISK_O_WRONLY => out.push("wronly"),
        SIMDISK_O_RDWR => out.push("rdwr"),
        _ => {}
    }
    if (flags & SIMDISK_O_CREAT) != 0 {
        out.push("creat");
    }
    if (flags & SIMDISK_O_EXCL) != 0 {
        out.push("excl");
    }
    if (flags & SIMDISK_O_TRUNC) != 0 {
        out.push("trunc");
    }
    if (flags & SIMDISK_O_APPEND) != 0 {
        out.push("append");
    }
    if (flags & SIMDISK_O_DIRECTORY) != 0 {
        out.push("directory");
    }
    out
}

fn open_flags_to_libc(flags: u32) -> libc::c_int {
    let mut out = match flags & 3 {
        SIMDISK_O_RDONLY => libc::O_RDONLY,
        SIMDISK_O_WRONLY => libc::O_WRONLY,
        SIMDISK_O_RDWR => libc::O_RDWR,
        _ => libc::O_RDONLY,
    };
    if (flags & SIMDISK_O_CREAT) != 0 {
        out |= libc::O_CREAT;
    }
    if (flags & SIMDISK_O_EXCL) != 0 {
        out |= libc::O_EXCL;
    }
    if (flags & SIMDISK_O_TRUNC) != 0 {
        out |= libc::O_TRUNC;
    }
    if (flags & SIMDISK_O_APPEND) != 0 {
        out |= libc::O_APPEND;
    }
    if (flags & SIMDISK_O_DIRECTORY) != 0 {
        out |= libc::O_DIRECTORY;
    }
    out
}

fn fopen_mode_to_wire_flags(mode: &str) -> Result<u32, i32> {
    let m: String = mode.chars().filter(|&c| c != 'b').collect();
    match m.as_str() {
        "r" => Ok(SIMDISK_O_RDONLY),
        "r+" => Ok(SIMDISK_O_RDWR),
        "w" => Ok(SIMDISK_O_WRONLY | SIMDISK_O_CREAT | SIMDISK_O_TRUNC),
        "w+" => Ok(SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_TRUNC),
        "a" => Ok(SIMDISK_O_WRONLY | SIMDISK_O_CREAT | SIMDISK_O_APPEND),
        "a+" => Ok(SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_APPEND),
        _ => Err(libc::EINVAL),
    }
}

fn join_cwd(cwd: &str, path: &str) -> Result<String, i32> {
    if path.is_empty() {
        return Err(libc::ENOENT);
    }
    if cwd.is_empty() {
        Ok(path.to_owned())
    } else {
        Ok(format!("{cwd}/{path}"))
    }
}

fn parent_dir_of(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some((p, _)) if !p.is_empty() => p.to_owned(),
        _ => ".".to_owned(),
    }
}

// ============================================================================
// Driver 1: ModelDriver (direct in-memory NodeDiskState)
// ============================================================================

struct ModelDriver {
    state: NodeDiskState,
    pid: u32,
    next_child_pid: u32,
    next_fd: i32,
    cwd_ino: InodeId,
    raw_fds: BTreeMap<usize, i32>,
    fp_fds: BTreeMap<usize, i32>,
}

impl ModelDriver {
    fn new() -> Self {
        Self {
            state: NodeDiskState::new("n1".to_owned(), 1),
            pid: 100,
            next_child_pid: 200,
            next_fd: 10,
            cwd_ino: ROOT_INODE,
            raw_fds: BTreeMap::new(),
            fp_fds: BTreeMap::new(),
        }
    }

    fn alloc_fd(&mut self) -> i32 {
        let fd = self.next_fd;
        self.next_fd += 1;
        fd
    }

    fn cwd_rel_path(&self) -> String {
        self.state.linked_path(self.cwd_ino).unwrap_or_default()
    }

    fn resolve_rel(&self, path: &str) -> Result<String, i32> {
        join_cwd(&self.cwd_rel_path(), path)
    }

    /// Returns `true` iff `ino` is still live in staged state (linked or held by an open OFD).
    fn is_live_staged(&self, ino: InodeId) -> bool {
        if self
            .state
            .inodes
            .get(&ino)
            .is_some_and(|n| n.staged_nlink() > 0)
        {
            return true;
        }
        self.state.ofds.values().any(|ofd| ofd.ino == ino)
    }

    /// Returns `true` iff `slot` currently holds an open directory descriptor.
    fn slot_is_dir(&self, slot: usize) -> bool {
        let Some(&fd) = self.raw_fds.get(&slot) else {
            return false;
        };
        self.state
            .fstat(self.pid, fd)
            .ok()
            .and_then(|st| wire_stat_to_result(st).stat)
            .is_some_and(|s| s.is_dir)
    }
}

impl PosixFsDriver for ModelDriver {
    fn name(&self) -> &'static str {
        "ModelDriver"
    }

    fn step(&mut self, op: &Op) -> StepResult {
        match op {
            Op::Open {
                slot,
                path,
                flags,
                mode,
            } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let fd = self.alloc_fd();
                match self.state.open(self.pid, fd, &rel, *flags, *mode) {
                    Ok(_) => {
                        self.raw_fds.insert(*slot, fd);
                        StepResult::ok(0)
                    }
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Close { slot } => {
                let Some(fd) = self.raw_fds.remove(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.close(self.pid, fd) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Dup { src_slot, dst_slot } => {
                let Some(&old_fd) = self.raw_fds.get(src_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let new_fd = self.alloc_fd();
                match self.state.dup(self.pid, old_fd, new_fd) {
                    Ok(_) => {
                        self.raw_fds.insert(*dst_slot, new_fd);
                        StepResult::ok(0)
                    }
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Dup2 { old_slot, new_slot } => {
                let Some(&old_fd) = self.raw_fds.get(old_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let new_fd = match self.raw_fds.get(new_slot) {
                    Some(&existing) => existing,
                    None => self.alloc_fd(),
                };
                match self.state.dup(self.pid, old_fd, new_fd) {
                    Ok(_) => {
                        self.raw_fds.insert(*new_slot, new_fd);
                        StepResult::ok(0)
                    }
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Read { slot, len } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.read(self.pid, fd, *len, 0, false) {
                    Ok((data, _)) => StepResult {
                        ret: data.len() as i64,
                        errno: 0,
                        data: Some(data),
                        stat: None,
                        entries: None,
                    },
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Pread { slot, len, offset } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.read(self.pid, fd, *len, *offset, true) {
                    Ok((data, _)) => StepResult {
                        ret: data.len() as i64,
                        errno: 0,
                        data: Some(data),
                        stat: None,
                        entries: None,
                    },
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Write { slot, data } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.write(self.pid, fd, data, 0, false, None) {
                    Ok(out) => StepResult::ok(out.written as i64),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Pwrite { slot, data, offset } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.write(self.pid, fd, data, *offset, true, None) {
                    Ok(out) => StepResult::ok(out.written as i64),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Writev { slot, chunks } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let mut combined = Vec::new();
                for c in chunks {
                    combined.extend_from_slice(c);
                }
                match self.state.write(self.pid, fd, &combined, 0, false, None) {
                    Ok(out) => StepResult::ok(out.written as i64),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Lseek {
                slot,
                offset,
                whence,
            } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.lseek(self.pid, fd, *offset, whence.as_wire()) {
                    Ok((off, _)) => StepResult::ok(off),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Truncate { path, len } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                match self.state.truncate_path(&rel, *len) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Ftruncate { slot, len } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.ftruncate(self.pid, fd, *len) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Fsync { slot } | Op::Fdatasync { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.sync_fd(self.pid, fd) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Rename { old_path, new_path } => {
                let (Ok(old_rel), Ok(new_rel)) =
                    (self.resolve_rel(old_path), self.resolve_rel(new_path))
                else {
                    return StepResult::err(libc::ENOENT);
                };
                match self.state.rename(&old_rel, &new_rel, 0) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Unlink { path } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                match self.state.unlink(&rel) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Mkdir { path, mode } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                match self.state.mkdir(&rel, *mode) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Rmdir { path } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                match self.state.rmdir(&rel) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Access { path, mode } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                match self.state.access(&rel, *mode) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Stat { path } | Op::Lstat { path } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                match self.state.stat_path(&rel) {
                    Ok(st) => wire_stat_to_result(st),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Fstat { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.fstat(self.pid, fd) {
                    Ok(st) => wire_stat_to_result(st),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Readdir { path } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                match self.state.readdir_path(&rel) {
                    Ok((_, mut ents)) => {
                        ents.sort_by(|a, b| a.name.cmp(&b.name));
                        StepResult {
                            ret: 0,
                            errno: 0,
                            data: None,
                            stat: None,
                            entries: Some(
                                ents.into_iter()
                                    .map(|e| DirentResult {
                                        name: e.name,
                                        ino: e.ino,
                                        is_dir: e.is_dir,
                                    })
                                    .collect(),
                            ),
                        }
                    }
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Flock {
                slot,
                lock,
                nonblock,
            } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.flock(self.pid, fd, lock.as_wire(*nonblock)) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Chdir { path } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                match self.state.resolve_path(&rel) {
                    Ok(ino) => {
                        if self.state.inodes.get(&ino).is_some_and(|n| n.is_dir()) {
                            self.cwd_ino = ino;
                            StepResult::ok(0)
                        } else {
                            StepResult::err(libc::ENOTDIR)
                        }
                    }
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Fchdir { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.get_ofd(self.pid, fd) {
                    Some(ofd) if ofd.is_dir => {
                        self.cwd_ino = ofd.ino;
                        StepResult::ok(0)
                    }
                    Some(_) => StepResult::err(libc::ENOTDIR),
                    None => StepResult::err(libc::EBADF),
                }
            }
            Op::Fopen {
                fp_slot,
                path,
                mode,
            } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let flags = match fopen_mode_to_wire_flags(mode) {
                    Ok(f) => f,
                    Err(e) => return StepResult::err(e),
                };
                let fd = self.alloc_fd();
                match self.state.open(self.pid, fd, &rel, flags, 0o666) {
                    Ok(_) => {
                        self.fp_fds.insert(*fp_slot, fd);
                        StepResult::ok(0)
                    }
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Fdopen {
                fd_slot,
                fp_slot,
                mode,
            } => {
                if fopen_mode_to_wire_flags(mode).is_err() {
                    return StepResult::err(libc::EINVAL);
                }
                let Some(fd) = self.raw_fds.remove(fd_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                self.fp_fds.insert(*fp_slot, fd);
                StepResult::ok(0)
            }
            Op::Fwrite { fp_slot, data } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.write(self.pid, fd, data, 0, false, None) {
                    Ok(out) => StepResult::ok(out.written as i64),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Fread { fp_slot, len } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.read(self.pid, fd, *len, 0, false) {
                    Ok((data, _)) => StepResult {
                        ret: data.len() as i64,
                        errno: 0,
                        data: Some(data),
                        stat: None,
                        entries: None,
                    },
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Fseeko {
                fp_slot,
                offset,
                whence,
            } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.lseek(self.pid, fd, *offset, whence.as_wire()) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Ftello { fp_slot } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.lseek(self.pid, fd, 0, SIMDISK_SEEK_CUR) {
                    Ok((pos, _)) => StepResult::ok(pos),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Rewind { fp_slot } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.lseek(self.pid, fd, 0, SIMDISK_SEEK_SET) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::Fflush { fp_slot } => {
                if !self.fp_fds.contains_key(fp_slot) {
                    return StepResult::err(libc::EBADF);
                }
                StepResult::ok(0)
            }
            Op::Fclose { fp_slot } => {
                let Some(fd) = self.fp_fds.remove(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.close(self.pid, fd) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::StdioFsync { fp_slot } | Op::StdioFdatasync { fp_slot } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.sync_fd(self.pid, fd) {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::StdioFstat { fp_slot } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                match self.state.fstat(self.pid, fd) {
                    Ok(st) => wire_stat_to_result(st),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::ForkChildClose { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let child_pid = self.next_child_pid;
                self.next_child_pid += 1;
                self.state.clone_pid_fds(self.pid, child_pid);
                let rc = self.state.close(child_pid, fd);
                self.state.drop_pid_fds(child_pid);
                match rc {
                    Ok(_) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
            Op::ForkChildWriteAndFsync {
                path,
                data,
                rename_to,
                use_stdio: _,
            } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let child_pid = self.next_child_pid;
                self.next_child_pid += 1;
                self.state.clone_pid_fds(self.pid, child_pid);
                let fd = self.alloc_fd();
                let res = (|| -> Result<(), i32> {
                    self.state.open(
                        child_pid,
                        fd,
                        &rel,
                        SIMDISK_O_WRONLY | SIMDISK_O_CREAT | SIMDISK_O_TRUNC,
                        0o644,
                    )?;
                    self.state.write(child_pid, fd, data, 0, false, None)?;
                    self.state.sync_fd(child_pid, fd)?;
                    self.state.close(child_pid, fd)?;
                    if let Some(dst) = rename_to {
                        let dst_rel = self.resolve_rel(dst)?;
                        self.state.rename(&rel, &dst_rel, 0)?;
                        let pdir = parent_dir_of(&dst_rel);
                        let dfd = self.alloc_fd();
                        self.state
                            .open(child_pid, dfd, &pdir, SIMDISK_O_RDONLY, 0)?;
                        self.state.sync_fd(child_pid, dfd)?;
                        self.state.close(child_pid, dfd)?;
                    }
                    Ok(())
                })();
                self.state.drop_pid_fds(child_pid);
                match res {
                    Ok(()) => StepResult::ok(0),
                    Err(e) => StepResult::err(e),
                }
            }
        }
    }
}

fn wire_stat_to_result(st: SimdiskWireStat) -> StepResult {
    StepResult {
        ret: 0,
        errno: 0,
        data: None,
        stat: Some(StatResult {
            ino: st.ino,
            is_dir: (st.mode & libc::S_IFMT) == libc::S_IFDIR,
            nlink: st.nlink,
            size: st.size,
        }),
        entries: None,
    }
}

// ============================================================================
// Driver 2: LoopbackWireDriver (binary TCP RPC -> live SimDiskServer)
// ============================================================================

struct ManagedServer {
    data_addr: SocketAddr,
    ctrl_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    _tmp: TempDir,
}

impl ManagedServer {
    fn start() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = SimDiskServerConfig {
            data_addr: "127.0.0.1:0".parse().unwrap(),
            ctrl_addr: "127.0.0.1:0".parse().unwrap(),
            history_file: Some(tmp.path().join("simdisk_history.jsonl")),
            snapshots_dir: tmp.path().join("snapshots"),
            seed: 1,
            ready_file: None,
            seed_dir: None,
        };
        let mut srv = SimDiskServer::bind(cfg).expect("bind simdisk_server");
        let data_addr = srv.data_local_addr();
        let ctrl_addr = srv.ctrl_local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            srv.run_until(&stop_bg, 10).expect("server loop");
        });
        Self {
            data_addr,
            ctrl_addr,
            stop,
            handle: Some(handle),
            _tmp: tmp,
        }
    }
}

impl Drop for ManagedServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct LoopbackWireDriver {
    server: ManagedServer,
    _sentinel: TcpStream,
    stream: TcpStream,
    next_req_id: u64,
    pid: u32,
    next_child_pid: u32,
    next_fd: i32,
    cwd: String,
    raw_fds: BTreeMap<usize, i32>,
    fd_paths: BTreeMap<i32, String>,
    fp_fds: BTreeMap<usize, i32>,
}

impl LoopbackWireDriver {
    fn new() -> Self {
        let server = ManagedServer::start();
        let sentinel =
            Self::connect_and_hello(server.data_addr, ClientRole::PrimarySentinel, 100, 0);
        let stream = Self::connect_and_hello(server.data_addr, ClientRole::RpcWorker, 100, 0);
        Self {
            server,
            _sentinel: sentinel,
            stream,
            next_req_id: 1,
            pid: 100,
            next_child_pid: 200,
            next_fd: 10,
            cwd: String::new(),
            raw_fds: BTreeMap::new(),
            fd_paths: BTreeMap::new(),
            fp_fds: BTreeMap::new(),
        }
    }

    fn connect_and_hello(
        addr: SocketAddr,
        role: ClientRole,
        pid: u32,
        parent_pid: u32,
    ) -> TcpStream {
        let mut s = TcpStream::connect(addr).expect("connect data");
        s.set_nodelay(true).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let node_id = b"n1";
        let hdr = SimdiskReqHdr::new(
            WireOpcode::Hello,
            role as u32,
            1,
            pid,
            parent_pid as i32,
            1,
            node_id.len() as u32,
            0,
        );
        s.write_all(&hdr.encode()).unwrap();
        s.write_all(node_id).unwrap();
        s.flush().unwrap();
        let mut rbuf = [0u8; SIMDISK_RESP_HDR_LEN];
        s.read_exact(&mut rbuf).unwrap();
        let resp = SimdiskRespHdr::decode(&rbuf).unwrap();
        assert_eq!(resp.err_no, 0);
        s
    }

    #[allow(clippy::too_many_arguments)]
    fn rpc_on(
        stream: &mut TcpStream,
        req_id: u64,
        pid: u32,
        opcode: WireOpcode,
        flags: u32,
        fd_arg: i32,
        offset_arg: i64,
        reserved: u32,
        payload: &[u8],
    ) -> (SimdiskRespHdr, Vec<u8>) {
        let hdr = SimdiskReqHdr::new(
            opcode,
            flags,
            req_id,
            pid,
            fd_arg,
            offset_arg,
            payload.len() as u32,
            reserved,
        );
        stream.write_all(&hdr.encode()).unwrap();
        if !payload.is_empty() {
            stream.write_all(payload).unwrap();
        }
        stream.flush().unwrap();
        let mut rbuf = [0u8; SIMDISK_RESP_HDR_LEN];
        stream.read_exact(&mut rbuf).unwrap();
        let resp = SimdiskRespHdr::decode(&rbuf).unwrap();
        let mut data = vec![0u8; resp.payload_len as usize];
        if !data.is_empty() {
            stream.read_exact(&mut data).unwrap();
        }
        (resp, data)
    }

    fn rpc(
        &mut self,
        opcode: WireOpcode,
        flags: u32,
        fd_arg: i32,
        offset_arg: i64,
        reserved: u32,
        payload: &[u8],
    ) -> (SimdiskRespHdr, Vec<u8>) {
        let req_id = self.next_req_id;
        self.next_req_id += 1;
        Self::rpc_on(
            &mut self.stream,
            req_id,
            self.pid,
            opcode,
            flags,
            fd_arg,
            offset_arg,
            reserved,
            payload,
        )
    }

    fn alloc_fd(&mut self) -> i32 {
        let fd = self.next_fd;
        self.next_fd += 1;
        fd
    }

    fn resolve_rel(&self, path: &str) -> Result<String, i32> {
        join_cwd(&self.cwd, path)
    }

    fn normalize_cwd(path: &str) -> String {
        let mut comps: Vec<&str> = Vec::new();
        for c in path.split('/') {
            if c.is_empty() || c == "." {
                continue;
            }
            if c == ".." {
                comps.pop();
            } else {
                comps.push(c);
            }
        }
        comps.join("/")
    }
}

impl PosixFsDriver for LoopbackWireDriver {
    fn name(&self) -> &'static str {
        "LoopbackWireDriver"
    }

    fn step(&mut self, op: &Op) -> StepResult {
        match op {
            Op::Open {
                slot,
                path,
                flags,
                mode,
            } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let fd = self.alloc_fd();
                let (r, _) = self.rpc(WireOpcode::Open, *flags, fd, 0, *mode, rel.as_bytes());
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    self.raw_fds.insert(*slot, fd);
                    self.fd_paths.insert(fd, Self::normalize_cwd(&rel));
                    StepResult::ok(0)
                }
            }
            Op::Close { slot } => {
                let Some(fd) = self.raw_fds.remove(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                self.fd_paths.remove(&fd);
                let (r, _) = self.rpc(WireOpcode::Close, 0, fd, 0, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Dup { src_slot, dst_slot } => {
                let Some(&old_fd) = self.raw_fds.get(src_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let new_fd = self.alloc_fd();
                let (r, _) = self.rpc(WireOpcode::Dup, 0, old_fd, new_fd as i64, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    self.raw_fds.insert(*dst_slot, new_fd);
                    if let Some(p) = self.fd_paths.get(&old_fd).cloned() {
                        self.fd_paths.insert(new_fd, p);
                    }
                    StepResult::ok(0)
                }
            }
            Op::Dup2 { old_slot, new_slot } => {
                let Some(&old_fd) = self.raw_fds.get(old_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let new_fd = match self.raw_fds.get(new_slot) {
                    Some(&existing) => existing,
                    None => self.alloc_fd(),
                };
                let (r, _) = self.rpc(WireOpcode::Dup, 0, old_fd, new_fd as i64, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    self.raw_fds.insert(*new_slot, new_fd);
                    if let Some(p) = self.fd_paths.get(&old_fd).cloned() {
                        self.fd_paths.insert(new_fd, p);
                    }
                    StepResult::ok(0)
                }
            }
            Op::Read { slot, len } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                if *len == 0 {
                    let (r, data) = self.rpc(WireOpcode::Pread, 0, fd, 0, 0, &[]);
                    return if r.err_no != 0 {
                        StepResult::err(r.err_no)
                    } else {
                        StepResult {
                            ret: r.ret_val,
                            errno: 0,
                            data: Some(data),
                            stat: None,
                            entries: None,
                        }
                    };
                }
                let mut total = Vec::new();
                while total.len() < *len {
                    let chunk = (*len - total.len()).min(SIMDISK_MAX_CHUNK_BYTES);
                    let (r, data) = self.rpc(WireOpcode::Pread, 0, fd, 0, chunk as u32, &[]);
                    if r.err_no != 0 {
                        return if total.is_empty() {
                            StepResult::err(r.err_no)
                        } else {
                            break;
                        };
                    }
                    if data.is_empty() {
                        break;
                    }
                    total.extend_from_slice(&data);
                    if data.len() < chunk {
                        break;
                    }
                }
                StepResult {
                    ret: total.len() as i64,
                    errno: 0,
                    data: Some(total),
                    stat: None,
                    entries: None,
                }
            }
            Op::Pread { slot, len, offset } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                if *len == 0 {
                    let (r, data) =
                        self.rpc(WireOpcode::Pread, SIMDISK_IO_AT_OFFSET, fd, *offset, 0, &[]);
                    return if r.err_no != 0 {
                        StepResult::err(r.err_no)
                    } else {
                        StepResult {
                            ret: r.ret_val,
                            errno: 0,
                            data: Some(data),
                            stat: None,
                            entries: None,
                        }
                    };
                }
                let mut total = Vec::new();
                while total.len() < *len {
                    let chunk = (*len - total.len()).min(SIMDISK_MAX_CHUNK_BYTES);
                    let (r, data) = self.rpc(
                        WireOpcode::Pread,
                        SIMDISK_IO_AT_OFFSET,
                        fd,
                        *offset + total.len() as i64,
                        chunk as u32,
                        &[],
                    );
                    if r.err_no != 0 {
                        return if total.is_empty() {
                            StepResult::err(r.err_no)
                        } else {
                            break;
                        };
                    }
                    if data.is_empty() {
                        break;
                    }
                    total.extend_from_slice(&data);
                    if data.len() < chunk {
                        break;
                    }
                }
                StepResult {
                    ret: total.len() as i64,
                    errno: 0,
                    data: Some(total),
                    stat: None,
                    entries: None,
                }
            }
            Op::Write { slot, data } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                if data.is_empty() {
                    let (r, _) = self.rpc(WireOpcode::Write, 0, fd, 0, 0, &[]);
                    return if r.err_no != 0 {
                        StepResult::err(r.err_no)
                    } else {
                        StepResult::ok(r.ret_val)
                    };
                }
                let mut sent = 0usize;
                while sent < data.len() {
                    let end = (sent + SIMDISK_MAX_CHUNK_BYTES).min(data.len());
                    let (r, _) = self.rpc(WireOpcode::Write, 0, fd, 0, 0, &data[sent..end]);
                    if r.err_no != 0 {
                        return if sent == 0 {
                            StepResult::err(r.err_no)
                        } else {
                            break;
                        };
                    }
                    sent += r.ret_val as usize;
                    if (r.ret_val as usize) < (end - sent + r.ret_val as usize) {
                        break;
                    }
                }
                StepResult::ok(sent as i64)
            }
            Op::Pwrite { slot, data, offset } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                if data.is_empty() {
                    let (r, _) =
                        self.rpc(WireOpcode::Write, SIMDISK_IO_AT_OFFSET, fd, *offset, 0, &[]);
                    return if r.err_no != 0 {
                        StepResult::err(r.err_no)
                    } else {
                        StepResult::ok(r.ret_val)
                    };
                }
                let mut sent = 0usize;
                while sent < data.len() {
                    let end = (sent + SIMDISK_MAX_CHUNK_BYTES).min(data.len());
                    let (r, _) = self.rpc(
                        WireOpcode::Write,
                        SIMDISK_IO_AT_OFFSET,
                        fd,
                        *offset + sent as i64,
                        0,
                        &data[sent..end],
                    );
                    if r.err_no != 0 {
                        return if sent == 0 {
                            StepResult::err(r.err_no)
                        } else {
                            break;
                        };
                    }
                    sent += r.ret_val as usize;
                }
                StepResult::ok(sent as i64)
            }
            Op::Writev { slot, chunks } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let mut combined = Vec::new();
                for c in chunks {
                    combined.extend_from_slice(c);
                }
                let (r, _) = self.rpc(WireOpcode::Write, 0, fd, 0, 0, &combined);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(r.ret_val)
                }
            }
            Op::Lseek {
                slot,
                offset,
                whence,
            } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Lseek, whence.as_wire(), fd, *offset, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(r.ret_val)
                }
            }
            Op::Truncate { path, len } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let (r, _) = self.rpc(WireOpcode::TruncatePath, 0, 0, *len, 0, rel.as_bytes());
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Ftruncate { slot, len } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Ftruncate, 0, fd, *len, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Fsync { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Fsync, 0, fd, 0, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Fdatasync { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Fdatasync, 0, fd, 0, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Rename { old_path, new_path } => {
                let (Ok(old_rel), Ok(new_rel)) =
                    (self.resolve_rel(old_path), self.resolve_rel(new_path))
                else {
                    return StepResult::err(libc::ENOENT);
                };
                let payload = encode_rename_payload(&old_rel, &new_rel);
                let (r, _) = self.rpc(WireOpcode::Rename, 0, 0, 0, 0, &payload);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Unlink { path } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let (r, _) = self.rpc(WireOpcode::Unlink, 0, 0, 0, 0, rel.as_bytes());
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Mkdir { path, mode } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let (r, _) = self.rpc(WireOpcode::Mkdir, 0, 0, 0, *mode, rel.as_bytes());
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Rmdir { path } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let (r, _) = self.rpc(WireOpcode::Rmdir, 0, 0, 0, 0, rel.as_bytes());
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Access { path, mode } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let (r, _) = self.rpc(WireOpcode::Access, *mode, 0, 0, 0, rel.as_bytes());
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Stat { path } | Op::Lstat { path } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let (r, payload) = self.rpc(WireOpcode::Stat, 0, 0, 0, 0, rel.as_bytes());
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    wire_stat_to_result(SimdiskWireStat::decode(&payload).unwrap())
                }
            }
            Op::Fstat { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, payload) = self.rpc(WireOpcode::Fstat, 0, fd, 0, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    wire_stat_to_result(SimdiskWireStat::decode(&payload).unwrap())
                }
            }
            Op::Readdir { path } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let tmp_fd = self.alloc_fd();
                let (ro, _) = self.rpc(
                    WireOpcode::Open,
                    SIMDISK_O_RDONLY | SIMDISK_O_DIRECTORY,
                    tmp_fd,
                    0,
                    0,
                    rel.as_bytes(),
                );
                if ro.err_no != 0 {
                    return StepResult::err(ro.err_no);
                }
                let (rd, payload) = self.rpc(WireOpcode::Readdir, 0, tmp_fd, 0, 0, &[]);
                let _ = self.rpc(WireOpcode::Close, 0, tmp_fd, 0, 0, &[]);
                if rd.err_no != 0 {
                    StepResult::err(rd.err_no)
                } else {
                    let mut ents = decode_readdir_payload(&payload).unwrap();
                    ents.sort_by(|a, b| a.name.cmp(&b.name));
                    StepResult {
                        ret: 0,
                        errno: 0,
                        data: None,
                        stat: None,
                        entries: Some(
                            ents.into_iter()
                                .map(|e| DirentResult {
                                    name: e.name,
                                    ino: e.ino,
                                    is_dir: e.is_dir,
                                })
                                .collect(),
                        ),
                    }
                }
            }
            Op::Flock {
                slot,
                lock,
                nonblock,
            } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Flock, lock.as_wire(*nonblock), fd, 0, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Chdir { path } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let (r, payload) = self.rpc(WireOpcode::Stat, 0, 0, 0, 0, rel.as_bytes());
                if r.err_no != 0 {
                    return StepResult::err(r.err_no);
                }
                let st = SimdiskWireStat::decode(&payload).unwrap();
                if (st.mode & libc::S_IFMT) != libc::S_IFDIR {
                    return StepResult::err(libc::ENOTDIR);
                }
                self.cwd = Self::normalize_cwd(&rel);
                StepResult::ok(0)
            }
            Op::Fchdir { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, payload) = self.rpc(WireOpcode::Fstat, 0, fd, 0, 0, &[]);
                if r.err_no != 0 {
                    return StepResult::err(r.err_no);
                }
                let st = SimdiskWireStat::decode(&payload).unwrap();
                if (st.mode & libc::S_IFMT) != libc::S_IFDIR {
                    return StepResult::err(libc::ENOTDIR);
                }
                self.cwd = self.fd_paths.get(&fd).cloned().unwrap_or_default();
                StepResult::ok(0)
            }
            Op::Fopen {
                fp_slot,
                path,
                mode,
            } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let flags = match fopen_mode_to_wire_flags(mode) {
                    Ok(f) => f,
                    Err(e) => return StepResult::err(e),
                };
                let fd = self.alloc_fd();
                let (r, _) = self.rpc(WireOpcode::Open, flags, fd, 0, 0o666, rel.as_bytes());
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    self.fp_fds.insert(*fp_slot, fd);
                    StepResult::ok(0)
                }
            }
            Op::Fdopen {
                fd_slot,
                fp_slot,
                mode,
            } => {
                if fopen_mode_to_wire_flags(mode).is_err() {
                    return StepResult::err(libc::EINVAL);
                }
                let Some(fd) = self.raw_fds.remove(fd_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                self.fp_fds.insert(*fp_slot, fd);
                StepResult::ok(0)
            }
            Op::Fwrite { fp_slot, data } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Write, 0, fd, 0, 0, data);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(r.ret_val)
                }
            }
            Op::Fread { fp_slot, len } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, data) = self.rpc(WireOpcode::Pread, 0, fd, 0, *len as u32, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult {
                        ret: r.ret_val,
                        errno: 0,
                        data: Some(data),
                        stat: None,
                        entries: None,
                    }
                }
            }
            Op::Fseeko {
                fp_slot,
                offset,
                whence,
            } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Lseek, whence.as_wire(), fd, *offset, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Ftello { fp_slot } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Lseek, SIMDISK_SEEK_CUR, fd, 0, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(r.ret_val)
                }
            }
            Op::Rewind { fp_slot } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Lseek, SIMDISK_SEEK_SET, fd, 0, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Fflush { fp_slot } => {
                if !self.fp_fds.contains_key(fp_slot) {
                    return StepResult::err(libc::EBADF);
                }
                StepResult::ok(0)
            }
            Op::Fclose { fp_slot } => {
                let Some(fd) = self.fp_fds.remove(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Close, 0, fd, 0, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::StdioFsync { fp_slot } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Fsync, 0, fd, 0, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::StdioFdatasync { fp_slot } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, _) = self.rpc(WireOpcode::Fdatasync, 0, fd, 0, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::StdioFstat { fp_slot } => {
                let Some(&fd) = self.fp_fds.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let (r, payload) = self.rpc(WireOpcode::Fstat, 0, fd, 0, 0, &[]);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    wire_stat_to_result(SimdiskWireStat::decode(&payload).unwrap())
                }
            }
            Op::ForkChildClose { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let child_pid = self.next_child_pid;
                self.next_child_pid += 1;
                let mut child = Self::connect_and_hello(
                    self.server.data_addr,
                    ClientRole::ForkChildRpcWorker,
                    child_pid,
                    self.pid,
                );
                let (r, _) = Self::rpc_on(
                    &mut child,
                    2,
                    child_pid,
                    WireOpcode::Close,
                    0,
                    fd,
                    0,
                    0,
                    &[],
                );
                drop(child);
                if r.err_no != 0 {
                    StepResult::err(r.err_no)
                } else {
                    StepResult::ok(0)
                }
            }
            Op::ForkChildWriteAndFsync {
                path,
                data,
                rename_to,
                use_stdio: _,
            } => {
                let Ok(rel) = self.resolve_rel(path) else {
                    return StepResult::err(libc::ENOENT);
                };
                let child_pid = self.next_child_pid;
                self.next_child_pid += 1;
                let mut child = Self::connect_and_hello(
                    self.server.data_addr,
                    ClientRole::ForkChildRpcWorker,
                    child_pid,
                    self.pid,
                );
                let fd = self.alloc_fd();
                let mut req = 2u64;
                let (r, _) = Self::rpc_on(
                    &mut child,
                    req,
                    child_pid,
                    WireOpcode::Open,
                    SIMDISK_O_WRONLY | SIMDISK_O_CREAT | SIMDISK_O_TRUNC,
                    fd,
                    0,
                    0o644,
                    rel.as_bytes(),
                );
                req += 1;
                if r.err_no != 0 {
                    return StepResult::err(r.err_no);
                }
                let (r, _) = Self::rpc_on(
                    &mut child,
                    req,
                    child_pid,
                    WireOpcode::Write,
                    0,
                    fd,
                    0,
                    0,
                    data,
                );
                req += 1;
                if r.err_no != 0 {
                    return StepResult::err(r.err_no);
                }
                let (r, _) = Self::rpc_on(
                    &mut child,
                    req,
                    child_pid,
                    WireOpcode::Fsync,
                    0,
                    fd,
                    0,
                    0,
                    &[],
                );
                req += 1;
                if r.err_no != 0 {
                    return StepResult::err(r.err_no);
                }
                let (r, _) = Self::rpc_on(
                    &mut child,
                    req,
                    child_pid,
                    WireOpcode::Close,
                    0,
                    fd,
                    0,
                    0,
                    &[],
                );
                req += 1;
                if r.err_no != 0 {
                    return StepResult::err(r.err_no);
                }
                if let Some(dst) = rename_to {
                    let Ok(dst_rel) = self.resolve_rel(dst) else {
                        return StepResult::err(libc::ENOENT);
                    };
                    let payload = encode_rename_payload(&rel, &dst_rel);
                    let (r, _) = Self::rpc_on(
                        &mut child,
                        req,
                        child_pid,
                        WireOpcode::Rename,
                        0,
                        0,
                        0,
                        0,
                        &payload,
                    );
                    req += 1;
                    if r.err_no != 0 {
                        return StepResult::err(r.err_no);
                    }
                    let pdir = parent_dir_of(&dst_rel);
                    let dfd = self.alloc_fd();
                    let (r, _) = Self::rpc_on(
                        &mut child,
                        req,
                        child_pid,
                        WireOpcode::Open,
                        SIMDISK_O_RDONLY,
                        dfd,
                        0,
                        0,
                        pdir.as_bytes(),
                    );
                    req += 1;
                    if r.err_no != 0 {
                        return StepResult::err(r.err_no);
                    }
                    let (r, _) = Self::rpc_on(
                        &mut child,
                        req,
                        child_pid,
                        WireOpcode::Fsync,
                        0,
                        dfd,
                        0,
                        0,
                        &[],
                    );
                    req += 1;
                    if r.err_no != 0 {
                        return StepResult::err(r.err_no);
                    }
                    let _ = Self::rpc_on(
                        &mut child,
                        req,
                        child_pid,
                        WireOpcode::Close,
                        0,
                        dfd,
                        0,
                        0,
                        &[],
                    );
                }
                drop(child);
                StepResult::ok(0)
            }
        }
    }
}

// ============================================================================
// Driver 3 & 4: C11 `conformance_worker` Subprocess Driver (RealPosix & PreloadRpc)
// ============================================================================

#[derive(Debug, Deserialize)]
struct WorkerStatJson {
    ino: u64,
    is_dir: bool,
    nlink: u32,
    size: u64,
}

#[derive(Debug, Deserialize)]
struct WorkerDirentJson {
    name: String,
    ino: u64,
    is_dir: bool,
}

#[derive(Debug, Deserialize)]
struct WorkerRespJson {
    ret: i64,
    errno: i32,
    #[serde(default)]
    #[allow(dead_code)]
    err_name: Option<String>,
    #[serde(default)]
    handle: Option<u32>,
    #[serde(default)]
    data_hex: Option<String>,
    #[serde(default)]
    stat: Option<WorkerStatJson>,
    #[serde(default)]
    entries: Option<Vec<WorkerDirentJson>>,
}

struct WorkerProcessDriver {
    label: &'static str,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    raw_handles: BTreeMap<usize, u32>,
    fp_handles: BTreeMap<usize, u32>,
    _server: Option<ManagedServer>,
    _tmp: TempDir,
}

impl WorkerProcessDriver {
    fn spawn_real(worker_bin: &Path) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let root_dir = tmp.path().join("data");
        fs::create_dir_all(&root_dir).unwrap();

        let mut cmd = Command::new(worker_bin);
        cmd.arg(&root_dir)
            .env_remove("LD_PRELOAD")
            .env_remove("SIMDISK_DIR")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().expect("spawn real conformance_worker");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            label: "RealPosixDriver(worker)",
            child,
            stdin,
            stdout,
            raw_handles: BTreeMap::new(),
            fp_handles: BTreeMap::new(),
            _server: None,
            _tmp: tmp,
        }
    }

    fn spawn_preload(worker_bin: &Path, preload_so: &Path) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let root_dir = tmp.path().join("data");
        let scratch_dir = tmp.path().join("scratch");
        fs::create_dir_all(&root_dir).unwrap();
        fs::create_dir_all(&scratch_dir).unwrap();

        let server = ManagedServer::start();

        let mut cmd = Command::new(worker_bin);
        cmd.arg(&root_dir)
            .env("LD_PRELOAD", preload_so)
            .env("SIMDISK_DIR", &root_dir)
            .env("SIMDISK_NODE_ID", "n1")
            .env("SIMDISK_INCARNATION", "1")
            .env("SIMDISK_ADDR", server.data_addr.to_string())
            .env("SIMDISK_SCRATCH_DIR", &scratch_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().expect("spawn preload conformance_worker");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            label: "PreloadRpcDriver",
            child,
            stdin,
            stdout,
            raw_handles: BTreeMap::new(),
            fp_handles: BTreeMap::new(),
            _server: Some(server),
            _tmp: tmp,
        }
    }

    fn send_json(&mut self, val: &serde_json::Value) -> WorkerRespJson {
        let line = serde_json::to_string(val).unwrap();
        writeln!(self.stdin, "{line}").expect("write worker stdin");
        self.stdin.flush().expect("flush worker stdin");
        let mut resp_line = String::new();
        let n = self
            .stdout
            .read_line(&mut resp_line)
            .expect("read worker stdout");
        assert!(
            n > 0,
            "{}: worker closed stdout unexpectedly after sending {line}",
            self.label
        );
        serde_json::from_str(&resp_line)
            .unwrap_or_else(|e| panic!("{}: invalid JSON response '{resp_line}': {e}", self.label))
    }

    fn resp_to_step(resp: WorkerRespJson, normalize_zero_ret: bool) -> StepResult {
        if resp.ret < 0 {
            return StepResult::err(resp.errno);
        }
        let mut entries = resp.entries.map(|list| {
            list.into_iter()
                .map(|e| DirentResult {
                    name: e.name,
                    ino: e.ino,
                    is_dir: e.is_dir,
                })
                .collect::<Vec<_>>()
        });
        if let Some(ref mut list) = entries {
            list.sort_by(|a, b| a.name.cmp(&b.name));
        }
        StepResult {
            ret: if normalize_zero_ret { 0 } else { resp.ret },
            errno: 0,
            data: resp.data_hex.as_deref().map(decode_hex),
            stat: resp.stat.map(|s| StatResult {
                ino: s.ino,
                is_dir: s.is_dir,
                nlink: s.nlink,
                size: s.size,
            }),
            entries,
        }
    }
}

impl Drop for WorkerProcessDriver {
    fn drop(&mut self) {
        let _ = writeln!(self.stdin, r#"{{"op":"quit"}}"#);
        let _ = self.stdin.flush();
        let _ = self.child.wait();
    }
}

impl PosixFsDriver for WorkerProcessDriver {
    fn name(&self) -> &'static str {
        self.label
    }

    fn step(&mut self, op: &Op) -> StepResult {
        match op {
            Op::Open {
                slot,
                path,
                flags,
                mode,
            } => {
                let req = serde_json::json!({
                    "op": "open",
                    "path": path,
                    "flags": open_flags_to_strings(*flags),
                    "mode": mode,
                });
                let resp = self.send_json(&req);
                if resp.ret >= 0 {
                    if let Some(h) = resp.handle {
                        self.raw_handles.insert(*slot, h);
                    }
                }
                Self::resp_to_step(resp, true)
            }
            Op::Close { slot } => {
                let Some(h) = self.raw_handles.remove(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "close", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::Dup { src_slot, dst_slot } => {
                let Some(&h) = self.raw_handles.get(src_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "dup", "handle": h }));
                if resp.ret >= 0 {
                    if let Some(nh) = resp.handle {
                        self.raw_handles.insert(*dst_slot, nh);
                    }
                }
                Self::resp_to_step(resp, true)
            }
            Op::Dup2 { old_slot, new_slot } => {
                let Some(&oh) = self.raw_handles.get(old_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let Some(&nh) = self.raw_handles.get(new_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({
                    "op": "dup2",
                    "old_handle": oh,
                    "new_handle": nh,
                }));
                if resp.ret >= 0 {
                    if let Some(rh) = resp.handle {
                        self.raw_handles.insert(*new_slot, rh);
                    }
                }
                Self::resp_to_step(resp, true)
            }
            Op::Read { slot, len } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp =
                    self.send_json(&serde_json::json!({ "op": "read", "handle": h, "len": len }));
                Self::resp_to_step(resp, false)
            }
            Op::Pread { slot, len, offset } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({
                    "op": "pread",
                    "handle": h,
                    "len": len,
                    "offset": offset,
                }));
                Self::resp_to_step(resp, false)
            }
            Op::Write { slot, data } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({
                    "op": "write",
                    "handle": h,
                    "data_hex": encode_hex(data),
                }));
                Self::resp_to_step(resp, false)
            }
            Op::Pwrite { slot, data, offset } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({
                    "op": "pwrite",
                    "handle": h,
                    "data_hex": encode_hex(data),
                    "offset": offset,
                }));
                Self::resp_to_step(resp, false)
            }
            Op::Writev { slot, chunks } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let chunks_hex: Vec<String> = chunks.iter().map(|c| encode_hex(c)).collect();
                let resp = self.send_json(&serde_json::json!({
                    "op": "writev",
                    "handle": h,
                    "chunks_hex": chunks_hex,
                }));
                Self::resp_to_step(resp, false)
            }
            Op::Lseek {
                slot,
                offset,
                whence,
            } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({
                    "op": "lseek",
                    "handle": h,
                    "offset": offset,
                    "whence": whence.as_str(),
                }));
                Self::resp_to_step(resp, false)
            }
            Op::Truncate { path, len } => {
                let resp = self.send_json(&serde_json::json!({
                    "op": "truncate",
                    "path": path,
                    "len": len,
                }));
                Self::resp_to_step(resp, true)
            }
            Op::Ftruncate { slot, len } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({
                    "op": "ftruncate",
                    "handle": h,
                    "len": len,
                }));
                Self::resp_to_step(resp, true)
            }
            Op::Fsync { slot } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "fsync", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::Fdatasync { slot } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "fdatasync", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::Rename { old_path, new_path } => {
                let resp = self.send_json(&serde_json::json!({
                    "op": "rename",
                    "old_path": old_path,
                    "new_path": new_path,
                }));
                Self::resp_to_step(resp, true)
            }
            Op::Unlink { path } => {
                let resp = self.send_json(&serde_json::json!({ "op": "unlink", "path": path }));
                Self::resp_to_step(resp, true)
            }
            Op::Mkdir { path, mode } => {
                let resp = self.send_json(&serde_json::json!({
                    "op": "mkdir",
                    "path": path,
                    "mode": mode,
                }));
                Self::resp_to_step(resp, true)
            }
            Op::Rmdir { path } => {
                let resp = self.send_json(&serde_json::json!({ "op": "rmdir", "path": path }));
                Self::resp_to_step(resp, true)
            }
            Op::Access { path, mode } => {
                let resp = self.send_json(&serde_json::json!({
                    "op": "access",
                    "path": path,
                    "mode": mode,
                }));
                Self::resp_to_step(resp, true)
            }
            Op::Stat { path } => {
                let resp = self.send_json(&serde_json::json!({ "op": "stat", "path": path }));
                Self::resp_to_step(resp, true)
            }
            Op::Lstat { path } => {
                let resp = self.send_json(&serde_json::json!({ "op": "lstat", "path": path }));
                Self::resp_to_step(resp, true)
            }
            Op::Fstat { slot } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "fstat", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::Readdir { path } => {
                let resp = self.send_json(&serde_json::json!({ "op": "readdir", "path": path }));
                Self::resp_to_step(resp, true)
            }
            Op::Flock {
                slot,
                lock,
                nonblock,
            } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({
                    "op": "flock",
                    "handle": h,
                    "lock": lock.as_str(),
                    "nonblock": nonblock,
                }));
                Self::resp_to_step(resp, true)
            }
            Op::Chdir { path } => {
                let resp = self.send_json(&serde_json::json!({ "op": "chdir", "path": path }));
                Self::resp_to_step(resp, true)
            }
            Op::Fchdir { slot } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "fchdir", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::Fopen {
                fp_slot,
                path,
                mode,
            } => {
                let resp = self.send_json(&serde_json::json!({
                    "op": "fopen",
                    "path": path,
                    "mode": mode,
                }));
                if resp.ret >= 0 {
                    if let Some(h) = resp.handle {
                        self.fp_handles.insert(*fp_slot, h);
                    }
                }
                Self::resp_to_step(resp, true)
            }
            Op::Fdopen {
                fd_slot,
                fp_slot,
                mode,
            } => {
                let Some(fd_h) = self.raw_handles.remove(fd_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({
                    "op": "fdopen",
                    "fd_handle": fd_h,
                    "mode": mode,
                }));
                if resp.ret >= 0 {
                    if let Some(h) = resp.handle {
                        self.fp_handles.insert(*fp_slot, h);
                    }
                }
                Self::resp_to_step(resp, true)
            }
            Op::Fwrite { fp_slot, data } => {
                let Some(&h) = self.fp_handles.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({
                    "op": "fwrite",
                    "handle": h,
                    "data_hex": encode_hex(data),
                }));
                Self::resp_to_step(resp, false)
            }
            Op::Fread { fp_slot, len } => {
                let Some(&h) = self.fp_handles.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({
                    "op": "fread",
                    "handle": h,
                    "len": len,
                }));
                Self::resp_to_step(resp, false)
            }
            Op::Fseeko {
                fp_slot,
                offset,
                whence,
            } => {
                let Some(&h) = self.fp_handles.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({
                    "op": "fseeko",
                    "handle": h,
                    "offset": offset,
                    "whence": whence.as_str(),
                }));
                Self::resp_to_step(resp, true)
            }
            Op::Ftello { fp_slot } => {
                let Some(&h) = self.fp_handles.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "ftello", "handle": h }));
                Self::resp_to_step(resp, false)
            }
            Op::Rewind { fp_slot } => {
                let Some(&h) = self.fp_handles.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "rewind", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::Fflush { fp_slot } => {
                let Some(&h) = self.fp_handles.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "fflush", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::Fclose { fp_slot } => {
                let Some(h) = self.fp_handles.remove(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "fclose", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::StdioFsync { fp_slot } => {
                let Some(&h) = self.fp_handles.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "stdio_fsync", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::StdioFdatasync { fp_slot } => {
                let Some(&h) = self.fp_handles.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp =
                    self.send_json(&serde_json::json!({ "op": "stdio_fdatasync", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::StdioFstat { fp_slot } => {
                let Some(&h) = self.fp_handles.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp = self.send_json(&serde_json::json!({ "op": "stdio_fstat", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::ForkChildClose { slot } => {
                let Some(&h) = self.raw_handles.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let resp =
                    self.send_json(&serde_json::json!({ "op": "fork_child_close", "handle": h }));
                Self::resp_to_step(resp, true)
            }
            Op::ForkChildWriteAndFsync {
                path,
                data,
                rename_to,
                use_stdio,
            } => {
                let mut req = serde_json::json!({
                    "op": "fork_child_write_and_fsync",
                    "path": path,
                    "data_hex": encode_hex(data),
                    "use_stdio": use_stdio,
                });
                if let Some(dst) = rename_to {
                    req["rename_to"] = serde_json::json!(dst);
                }
                let resp = self.send_json(&req);
                Self::resp_to_step(resp, true)
            }
        }
    }
}

// ============================================================================
// Native In-Process RealPosixDriver Fallback (used when C worker is not yet built)
// ============================================================================

static NATIVE_REAL_LOCK: Mutex<()> = Mutex::new(());

struct NativeLibcRealDriver {
    _guard: MutexGuard<'static, ()>,
    _tmp: TempDir,
    root_path: PathBuf,
    cwd_fd: libc::c_int,
    raw_fds: BTreeMap<usize, libc::c_int>,
    fps: BTreeMap<usize, *mut libc::FILE>,
}

impl NativeLibcRealDriver {
    fn new() -> Self {
        let guard = NATIVE_REAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().expect("tempdir");
        let root_path = tmp.path().join("data");
        fs::create_dir_all(&root_path).unwrap();
        let c_root = CString::new(root_path.to_str().unwrap()).unwrap();
        // SAFETY: c_root is a valid NUL-terminated path.
        let cwd_fd = unsafe { libc::open(c_root.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        assert!(cwd_fd >= 0, "open root dir failed");
        Self {
            _guard: guard,
            _tmp: tmp,
            root_path,
            cwd_fd,
            raw_fds: BTreeMap::new(),
            fps: BTreeMap::new(),
        }
    }

    fn last_errno() -> i32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    }

    fn cstr(path: &str) -> Result<CString, i32> {
        CString::new(path).map_err(|_| libc::EINVAL)
    }

    fn libc_stat_to_result(st: &libc::stat) -> StepResult {
        StepResult {
            ret: 0,
            errno: 0,
            data: None,
            stat: Some(StatResult {
                ino: st.st_ino,
                is_dir: (st.st_mode & libc::S_IFMT) == libc::S_IFDIR,
                nlink: st.st_nlink as u32,
                size: st.st_size as u64,
            }),
            entries: None,
        }
    }
}

impl Drop for NativeLibcRealDriver {
    fn drop(&mut self) {
        for &fp in self.fps.values() {
            // SAFETY: each fp was opened by fdopen and not yet closed.
            unsafe {
                libc::fclose(fp);
            }
        }
        for &fd in self.raw_fds.values() {
            // SAFETY: each fd was opened by openat/dup and not yet closed.
            unsafe {
                libc::close(fd);
            }
        }
        // SAFETY: cwd_fd is a valid directory fd owned by self.
        unsafe {
            libc::close(self.cwd_fd);
        }
    }
}

impl PosixFsDriver for NativeLibcRealDriver {
    fn name(&self) -> &'static str {
        "RealPosixDriver(native-libc)"
    }

    fn step(&mut self, op: &Op) -> StepResult {
        match op {
            Op::Open {
                slot,
                path,
                flags,
                mode,
            } => {
                let Ok(cp) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                // SAFETY: valid dirfd and NUL-terminated path.
                let fd = unsafe {
                    libc::openat(
                        self.cwd_fd,
                        cp.as_ptr(),
                        open_flags_to_libc(*flags),
                        *mode as libc::c_uint,
                    )
                };
                if fd < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    self.raw_fds.insert(*slot, fd);
                    StepResult::ok(0)
                }
            }
            Op::Close { slot } => {
                let Some(fd) = self.raw_fds.remove(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid owned fd.
                let rc = unsafe { libc::close(fd) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Dup { src_slot, dst_slot } => {
                let Some(&old_fd) = self.raw_fds.get(src_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid owned fd.
                let new_fd = unsafe { libc::dup(old_fd) };
                if new_fd < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    self.raw_fds.insert(*dst_slot, new_fd);
                    StepResult::ok(0)
                }
            }
            Op::Dup2 { old_slot, new_slot } => {
                let Some(&old_fd) = self.raw_fds.get(old_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let Some(&new_fd) = self.raw_fds.get(new_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid owned fds.
                let rc = unsafe { libc::dup2(old_fd, new_fd) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Read { slot, len } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let mut buf = vec![0u8; *len];
                // SAFETY: valid fd and writable buffer of length len.
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), *len) };
                if n < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    buf.truncate(n as usize);
                    StepResult {
                        ret: n as i64,
                        errno: 0,
                        data: Some(buf),
                        stat: None,
                        entries: None,
                    }
                }
            }
            Op::Pread { slot, len, offset } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let mut buf = vec![0u8; *len];
                // SAFETY: valid fd and writable buffer of length len.
                let n = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), *len, *offset) };
                if n < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    buf.truncate(n as usize);
                    StepResult {
                        ret: n as i64,
                        errno: 0,
                        data: Some(buf),
                        stat: None,
                        entries: None,
                    }
                }
            }
            Op::Write { slot, data } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid fd and readable slice.
                let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
                if n < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(n as i64)
                }
            }
            Op::Pwrite { slot, data, offset } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid fd and readable slice.
                let n = unsafe { libc::pwrite(fd, data.as_ptr().cast(), data.len(), *offset) };
                if n < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(n as i64)
                }
            }
            Op::Writev { slot, chunks } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let iovs: Vec<libc::iovec> = chunks
                    .iter()
                    .map(|c| libc::iovec {
                        iov_base: c.as_ptr() as *mut libc::c_void,
                        iov_len: c.len(),
                    })
                    .collect();
                // SAFETY: iovs points to valid slices for the duration of writev.
                let n = unsafe { libc::writev(fd, iovs.as_ptr(), iovs.len() as libc::c_int) };
                if n < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(n as i64)
                }
            }
            Op::Lseek {
                slot,
                offset,
                whence,
            } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid fd.
                let rc = unsafe { libc::lseek(fd, *offset, whence.as_libc()) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(rc)
                }
            }
            Op::Truncate { path, len } => {
                let Ok(cp) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                // Resolve path relative to cwd_fd cleanly via openat(O_WRONLY) + ftruncate or full path.
                let full = self.root_path.join(path);
                let _ = cp;
                let Ok(cfull) = Self::cstr(full.to_str().unwrap()) else {
                    return StepResult::err(libc::EINVAL);
                };
                // SAFETY: cfull is a valid NUL-terminated path.
                let rc = unsafe { libc::truncate(cfull.as_ptr(), *len) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Ftruncate { slot, len } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid fd.
                let rc = unsafe { libc::ftruncate(fd, *len) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Fsync { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid fd.
                let rc = unsafe { libc::fsync(fd) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Fdatasync { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid fd.
                let rc = unsafe { libc::fdatasync(fd) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Rename { old_path, new_path } => {
                let (Ok(co), Ok(cn)) = (Self::cstr(old_path), Self::cstr(new_path)) else {
                    return StepResult::err(libc::EINVAL);
                };
                // SAFETY: valid cwd_fd and paths.
                let rc =
                    unsafe { libc::renameat(self.cwd_fd, co.as_ptr(), self.cwd_fd, cn.as_ptr()) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Unlink { path } => {
                let Ok(cp) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                // SAFETY: valid cwd_fd and path.
                let rc = unsafe { libc::unlinkat(self.cwd_fd, cp.as_ptr(), 0) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Mkdir { path, mode } => {
                let Ok(cp) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                // SAFETY: valid cwd_fd and path.
                let rc = unsafe { libc::mkdirat(self.cwd_fd, cp.as_ptr(), *mode) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Rmdir { path } => {
                let Ok(cp) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                // SAFETY: valid cwd_fd and path.
                let rc = unsafe { libc::unlinkat(self.cwd_fd, cp.as_ptr(), libc::AT_REMOVEDIR) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Access { path, mode } => {
                let Ok(cp) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                // SAFETY: valid cwd_fd and path.
                let rc =
                    unsafe { libc::faccessat(self.cwd_fd, cp.as_ptr(), *mode as libc::c_int, 0) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Stat { path } => {
                let Ok(cp) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                // SAFETY: valid cwd_fd, path, and stat out-pointer.
                unsafe {
                    let mut st: libc::stat = std::mem::zeroed();
                    if libc::fstatat(self.cwd_fd, cp.as_ptr(), &mut st, 0) < 0 {
                        StepResult::err(Self::last_errno())
                    } else {
                        Self::libc_stat_to_result(&st)
                    }
                }
            }
            Op::Lstat { path } => {
                let Ok(cp) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                // SAFETY: valid cwd_fd, path, and stat out-pointer.
                unsafe {
                    let mut st: libc::stat = std::mem::zeroed();
                    if libc::fstatat(self.cwd_fd, cp.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                        < 0
                    {
                        StepResult::err(Self::last_errno())
                    } else {
                        Self::libc_stat_to_result(&st)
                    }
                }
            }
            Op::Fstat { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid fd and stat out-pointer.
                unsafe {
                    let mut st: libc::stat = std::mem::zeroed();
                    if libc::fstat(fd, &mut st) < 0 {
                        StepResult::err(Self::last_errno())
                    } else {
                        Self::libc_stat_to_result(&st)
                    }
                }
            }
            Op::Readdir { path } => {
                let Ok(cp) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                // SAFETY: valid cwd_fd and path.
                unsafe {
                    let dfd =
                        libc::openat(self.cwd_fd, cp.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
                    if dfd < 0 {
                        return StepResult::err(Self::last_errno());
                    }
                    let dirp = libc::fdopendir(dfd);
                    if dirp.is_null() {
                        let e = Self::last_errno();
                        libc::close(dfd);
                        return StepResult::err(e);
                    }
                    let mut out = Vec::new();
                    loop {
                        let ent = libc::readdir(dirp);
                        if ent.is_null() {
                            break;
                        }
                        let name = std::ffi::CStr::from_ptr((*ent).d_name.as_ptr())
                            .to_string_lossy()
                            .into_owned();
                        let mut st: libc::stat = std::mem::zeroed();
                        let c_name = CString::new(name.as_str()).unwrap();
                        let rc = libc::fstatat(dfd, c_name.as_ptr(), &mut st, 0);
                        assert_eq!(rc, 0);
                        out.push(DirentResult {
                            name,
                            ino: st.st_ino,
                            is_dir: (st.st_mode & libc::S_IFMT) == libc::S_IFDIR,
                        });
                    }
                    libc::closedir(dirp);
                    out.sort_by(|a, b| a.name.cmp(&b.name));
                    StepResult {
                        ret: 0,
                        errno: 0,
                        data: None,
                        stat: None,
                        entries: Some(out),
                    }
                }
            }
            Op::Flock {
                slot,
                lock,
                nonblock,
            } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid fd.
                let rc = unsafe { libc::flock(fd, lock.as_libc(*nonblock)) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Chdir { path } => {
                let Ok(cp) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                // SAFETY: open directory fd relative to cwd_fd (thread-safe substitute for chdir).
                let new_fd = unsafe {
                    libc::openat(self.cwd_fd, cp.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY)
                };
                if new_fd < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    // SAFETY: replace owned cwd_fd.
                    unsafe {
                        libc::close(self.cwd_fd);
                    }
                    self.cwd_fd = new_fd;
                    StepResult::ok(0)
                }
            }
            Op::Fchdir { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: verify fd is a directory via fstat, then dup into cwd_fd.
                unsafe {
                    let mut st: libc::stat = std::mem::zeroed();
                    if libc::fstat(fd, &mut st) < 0 {
                        return StepResult::err(Self::last_errno());
                    }
                    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                        return StepResult::err(libc::ENOTDIR);
                    }
                    let duped = libc::dup(fd);
                    if duped < 0 {
                        return StepResult::err(Self::last_errno());
                    }
                    libc::close(self.cwd_fd);
                    self.cwd_fd = duped;
                    StepResult::ok(0)
                }
            }
            Op::Fopen {
                fp_slot,
                path,
                mode,
            } => {
                let Ok(cp) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                let Ok(cmode) = Self::cstr(mode) else {
                    return StepResult::err(libc::EINVAL);
                };
                let flags = match fopen_mode_to_wire_flags(mode) {
                    Ok(f) => open_flags_to_libc(f),
                    Err(e) => return StepResult::err(e),
                };
                // SAFETY: openat + fdopen is thread-safe relative to cwd_fd.
                unsafe {
                    let fd = libc::openat(self.cwd_fd, cp.as_ptr(), flags, 0o666 as libc::c_uint);
                    if fd < 0 {
                        return StepResult::err(Self::last_errno());
                    }
                    let fp = libc::fdopen(fd, cmode.as_ptr());
                    if fp.is_null() {
                        let e = Self::last_errno();
                        libc::close(fd);
                        return StepResult::err(e);
                    }
                    self.fps.insert(*fp_slot, fp);
                    StepResult::ok(0)
                }
            }
            Op::Fdopen {
                fd_slot,
                fp_slot,
                mode,
            } => {
                let Ok(cmode) = Self::cstr(mode) else {
                    return StepResult::err(libc::EINVAL);
                };
                let Some(fd) = self.raw_fds.remove(fd_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: fd is valid owned descriptor.
                let fp = unsafe { libc::fdopen(fd, cmode.as_ptr()) };
                if fp.is_null() {
                    StepResult::err(Self::last_errno())
                } else {
                    self.fps.insert(*fp_slot, fp);
                    StepResult::ok(0)
                }
            }
            Op::Fwrite { fp_slot, data } => {
                let Some(&fp) = self.fps.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid FILE* and readable data slice.
                let n = unsafe { libc::fwrite(data.as_ptr().cast(), 1, data.len(), fp) };
                StepResult::ok(n as i64)
            }
            Op::Fread { fp_slot, len } => {
                let Some(&fp) = self.fps.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                let mut buf = vec![0u8; *len];
                // SAFETY: valid FILE* and writable buffer.
                let n = unsafe { libc::fread(buf.as_mut_ptr().cast(), 1, *len, fp) };
                buf.truncate(n);
                StepResult {
                    ret: n as i64,
                    errno: 0,
                    data: Some(buf),
                    stat: None,
                    entries: None,
                }
            }
            Op::Fseeko {
                fp_slot,
                offset,
                whence,
            } => {
                let Some(&fp) = self.fps.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid FILE*.
                let rc = unsafe { libc::fseeko(fp, *offset, whence.as_libc()) };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Ftello { fp_slot } => {
                let Some(&fp) = self.fps.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid FILE*.
                let pos = unsafe { libc::ftello(fp) };
                if pos < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(pos)
                }
            }
            Op::Rewind { fp_slot } => {
                let Some(&fp) = self.fps.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid FILE*.
                unsafe {
                    libc::rewind(fp);
                }
                StepResult::ok(0)
            }
            Op::Fflush { fp_slot } => {
                let Some(&fp) = self.fps.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid FILE*.
                let rc = unsafe { libc::fflush(fp) };
                if rc != 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::Fclose { fp_slot } => {
                let Some(fp) = self.fps.remove(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid owned FILE*.
                let rc = unsafe { libc::fclose(fp) };
                if rc != 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::StdioFsync { fp_slot } => {
                let Some(&fp) = self.fps.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid FILE*.
                let rc = unsafe {
                    libc::fflush(fp);
                    libc::fsync(libc::fileno(fp))
                };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::StdioFdatasync { fp_slot } => {
                let Some(&fp) = self.fps.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid FILE*.
                let rc = unsafe {
                    libc::fflush(fp);
                    libc::fdatasync(libc::fileno(fp))
                };
                if rc < 0 {
                    StepResult::err(Self::last_errno())
                } else {
                    StepResult::ok(0)
                }
            }
            Op::StdioFstat { fp_slot } => {
                let Some(&fp) = self.fps.get(fp_slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: valid FILE*.
                unsafe {
                    libc::fflush(fp);
                    let mut st: libc::stat = std::mem::zeroed();
                    if libc::fstat(libc::fileno(fp), &mut st) < 0 {
                        StepResult::err(Self::last_errno())
                    } else {
                        Self::libc_stat_to_result(&st)
                    }
                }
            }
            Op::ForkChildClose { slot } => {
                let Some(&fd) = self.raw_fds.get(slot) else {
                    return StepResult::err(libc::EBADF);
                };
                // SAFETY: child executes strictly async-signal-safe close() + _exit().
                unsafe {
                    let pid = libc::fork();
                    if pid < 0 {
                        return StepResult::err(Self::last_errno());
                    }
                    if pid == 0 {
                        let rc = libc::close(fd);
                        libc::_exit(if rc == 0 { 0 } else { 1 });
                    }
                    let mut status: libc::c_int = 0;
                    libc::waitpid(pid, &mut status, 0);
                    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
                        StepResult::ok(0)
                    } else {
                        StepResult::err(libc::EIO)
                    }
                }
            }
            Op::ForkChildWriteAndFsync {
                path,
                data,
                rename_to,
                use_stdio: _,
            } => {
                let Ok(cpath) = Self::cstr(path) else {
                    return StepResult::err(libc::EINVAL);
                };
                let crename = rename_to
                    .as_deref()
                    .map(Self::cstr)
                    .transpose()
                    .unwrap_or(None);
                let cpdir = rename_to
                    .as_deref()
                    .map(|dst| Self::cstr(&parent_dir_of(dst)).unwrap());
                // SAFETY: child executes strictly async-signal-safe POSIX syscalls + _exit().
                unsafe {
                    let pid = libc::fork();
                    if pid < 0 {
                        return StepResult::err(Self::last_errno());
                    }
                    if pid == 0 {
                        let fd = libc::openat(
                            self.cwd_fd,
                            cpath.as_ptr(),
                            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                            0o644 as libc::c_uint,
                        );
                        if fd < 0 {
                            libc::_exit(1);
                        }
                        let mut off = 0usize;
                        while off < data.len() {
                            let n =
                                libc::write(fd, data.as_ptr().add(off).cast(), data.len() - off);
                            if n <= 0 {
                                libc::_exit(2);
                            }
                            off += n as usize;
                        }
                        if libc::fsync(fd) != 0 || libc::close(fd) != 0 {
                            libc::_exit(3);
                        }
                        if let (Some(dst), Some(pdir)) = (&crename, &cpdir) {
                            if libc::renameat(
                                self.cwd_fd,
                                cpath.as_ptr(),
                                self.cwd_fd,
                                dst.as_ptr(),
                            ) != 0
                            {
                                libc::_exit(4);
                            }
                            let dfd = libc::openat(
                                self.cwd_fd,
                                pdir.as_ptr(),
                                libc::O_RDONLY | libc::O_DIRECTORY,
                            );
                            if dfd < 0 || libc::fsync(dfd) != 0 || libc::close(dfd) != 0 {
                                libc::_exit(5);
                            }
                        }
                        libc::_exit(0);
                    }
                    let mut status: libc::c_int = 0;
                    libc::waitpid(pid, &mut status, 0);
                    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
                        StepResult::ok(0)
                    } else {
                        StepResult::err(libc::EIO)
                    }
                }
            }
        }
    }
}

// ============================================================================
// Differential Driver Runner & Inode Aliasing Equivalence Checker
// ============================================================================

fn resolve_c_artifacts() -> (Option<PathBuf>, Option<PathBuf>) {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let default_worker = manifest_dir.join("../../c/build/conformance_worker");
    let default_preload = manifest_dir.join("../../c/build/libsimdisk_preload.so");

    let worker = env::var_os("CONFORMANCE_WORKER_BIN")
        .map(PathBuf::from)
        .unwrap_or(default_worker);
    let preload = env::var_os("SIMDISK_PRELOAD_SO")
        .map(PathBuf::from)
        .unwrap_or(default_preload);

    let require = env::var("SIMDISK_REQUIRE_PRELOAD")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let worker_opt = worker.exists().then_some(worker.clone());
    let preload_opt = preload.exists().then_some(preload.clone());

    if require && (worker_opt.is_none() || preload_opt.is_none()) {
        panic!(
            "SIMDISK_REQUIRE_PRELOAD=1 is set, but required C artifacts are missing: \
             conformance_worker={} (exists={}), libsimdisk_preload.so={} (exists={})",
            worker.display(),
            worker_opt.is_some(),
            preload.display(),
            preload_opt.is_some(),
        );
    }

    (worker_opt, preload_opt)
}

/// Tracks live inode-aliasing equivalence between [`ModelDriver`] (which never reuses
/// `InodeId`s) and another driver (such as real ext4/tmpfs, which may reuse freed inode
/// numbers after `unlink`/`rmdir` + `close`).
#[derive(Default)]
struct LiveInodeBijection {
    model_to_other: BTreeMap<u64, u64>,
    other_to_model: BTreeMap<u64, u64>,
}

impl LiveInodeBijection {
    fn check_and_record(&mut self, model: &ModelDriver, model_ino: u64, other_ino: u64, ctx: &str) {
        if let Some(&expected_other) = self.model_to_other.get(&model_ino) {
            assert_eq!(
                expected_other, other_ino,
                "{ctx}: live inode {model_ino} changed identity on peer driver ({expected_other} -> {other_ino})"
            );
            return;
        }
        if let Some(&prev_model) = self.other_to_model.get(&other_ino) {
            if model.is_live_staged(prev_model) {
                panic!(
                    "{ctx}: peer driver aliased newly-created inode {model_ino} with still-live inode {prev_model} (peer ino={other_ino})"
                );
            }
            // Real host filesystems may legally reuse a freed inode number once dead.
            self.model_to_other.remove(&prev_model);
        }
        self.model_to_other.insert(model_ino, other_ino);
        self.other_to_model.insert(other_ino, model_ino);
    }
}

fn run_differential_trace(trace_name: &str, ops: &[Op]) {
    let (worker_opt, preload_opt) = resolve_c_artifacts();

    let mut model_driver = ModelDriver::new();
    let mut peers: Vec<Box<dyn PosixFsDriver>> = vec![Box::new(LoopbackWireDriver::new())];

    if let Some(ref worker_bin) = worker_opt {
        peers.push(Box::new(WorkerProcessDriver::spawn_real(worker_bin)));
        if let Some(ref preload_so) = preload_opt {
            peers.push(Box::new(WorkerProcessDriver::spawn_preload(
                worker_bin, preload_so,
            )));
        }
    } else {
        peers.push(Box::new(NativeLibcRealDriver::new()));
    }

    let mut bijections: Vec<LiveInodeBijection> = (0..peers.len())
        .map(|_| LiveInodeBijection::default())
        .collect();

    for (step_idx, op) in ops.iter().enumerate() {
        let base = model_driver.step(op);
        let base_name = model_driver.name();
        let peer_results: Vec<StepResult> = peers.iter_mut().map(|d| d.step(op)).collect();

        for (idx, cur) in peer_results.iter().enumerate() {
            let cur_name = peers[idx].name();

            assert_eq!(
                base.ret, cur.ret,
                "[{trace_name}] step {step_idx} ({op:?}): ret mismatch between {base_name} ({base:?}) and {cur_name} ({cur:?})"
            );
            assert_eq!(
                base.errno, cur.errno,
                "[{trace_name}] step {step_idx} ({op:?}): errno mismatch between {base_name} ({base:?}) and {cur_name} ({cur:?})"
            );
            assert_eq!(
                base.data, cur.data,
                "[{trace_name}] step {step_idx} ({op:?}): data mismatch between {base_name} and {cur_name}"
            );

            match (&base.stat, &cur.stat) {
                (Some(bs), Some(cs)) => {
                    assert_eq!(
                        bs.is_dir, cs.is_dir,
                        "[{trace_name}] step {step_idx}: is_dir mismatch ({base_name} vs {cur_name})"
                    );
                    if !bs.is_dir {
                        assert_eq!(
                            bs.size, cs.size,
                            "[{trace_name}] step {step_idx}: file size mismatch ({base_name} vs {cur_name})"
                        );
                        assert_eq!(
                            bs.nlink, cs.nlink,
                            "[{trace_name}] step {step_idx}: file nlink mismatch ({base_name} vs {cur_name})"
                        );
                    }
                    let ctx = format!("[{trace_name}] step {step_idx} ({op:?}) {cur_name}");
                    bijections[idx].check_and_record(&model_driver, bs.ino, cs.ino, &ctx);
                }
                (None, None) => {}
                _ => panic!(
                    "[{trace_name}] step {step_idx}: stat presence mismatch ({base_name} vs {cur_name})"
                ),
            }

            match (&base.entries, &cur.entries) {
                (Some(be), Some(ce)) => {
                    let b_names: Vec<(&str, bool)> =
                        be.iter().map(|e| (e.name.as_str(), e.is_dir)).collect();
                    let c_names: Vec<(&str, bool)> =
                        ce.iter().map(|e| (e.name.as_str(), e.is_dir)).collect();
                    assert_eq!(
                        b_names, c_names,
                        "[{trace_name}] step {step_idx}: readdir entries mismatch ({base_name} vs {cur_name})"
                    );
                    for (ei, b_ent) in be.iter().enumerate() {
                        // Skip ".." because host TempDir's ".." is outside the virtual root.
                        if b_ent.name == ".." {
                            continue;
                        }
                        let c_ent = &ce[ei];
                        let ctx = format!(
                            "[{trace_name}] step {step_idx} readdir '{}' {cur_name}",
                            b_ent.name
                        );
                        bijections[idx].check_and_record(
                            &model_driver,
                            b_ent.ino,
                            c_ent.ino,
                            &ctx,
                        );
                    }
                }
                (None, None) => {}
                _ => panic!(
                    "[{trace_name}] step {step_idx}: readdir presence mismatch ({base_name} vs {cur_name})"
                ),
            }
        }
    }
}

// ============================================================================
// Preload Requirement Gate Test
// ============================================================================

#[test]
fn preload_requirement_gate() {
    let _ = resolve_c_artifacts();
}

// ============================================================================
// 19 Curated Edge-Case Conformance Traces
// ============================================================================

#[test]
fn trace_01_create_write_read_stat_unlink() {
    run_differential_trace(
        "create_write_read_stat_unlink",
        &[
            Op::Open {
                slot: 0,
                path: "alpha.dat".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Write {
                slot: 0,
                data: b"hello world".to_vec(),
            },
            Op::Lseek {
                slot: 0,
                offset: 0,
                whence: SeekWhence::Set,
            },
            Op::Read { slot: 0, len: 32 },
            Op::Stat {
                path: "alpha.dat".into(),
            },
            Op::Lstat {
                path: "alpha.dat".into(),
            },
            Op::Fstat { slot: 0 },
            Op::Close { slot: 0 },
            Op::Unlink {
                path: "alpha.dat".into(),
            },
            Op::Stat {
                path: "alpha.dat".into(),
            },
        ],
    );
}

#[test]
fn trace_02_open_across_rename() {
    run_differential_trace(
        "open_across_rename",
        &[
            Op::Open {
                slot: 0,
                path: "stage.tmp".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Write {
                slot: 0,
                data: b"part1-".to_vec(),
            },
            Op::Fstat { slot: 0 },
            Op::Rename {
                old_path: "stage.tmp".into(),
                new_path: "final.dat".into(),
            },
            Op::Stat {
                path: "stage.tmp".into(),
            },
            Op::Stat {
                path: "final.dat".into(),
            },
            Op::Write {
                slot: 0,
                data: b"part2".to_vec(),
            },
            Op::Fsync { slot: 0 },
            Op::Pread {
                slot: 0,
                len: 32,
                offset: 0,
            },
            Op::Fstat { slot: 0 },
            Op::Stat {
                path: "final.dat".into(),
            },
            Op::Close { slot: 0 },
        ],
    );
}

#[test]
fn trace_03_open_across_unlink() {
    run_differential_trace(
        "open_across_unlink",
        &[
            Op::Open {
                slot: 0,
                path: "ephemeral.dat".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Write {
                slot: 0,
                data: b"alive".to_vec(),
            },
            Op::Fstat { slot: 0 },
            Op::Unlink {
                path: "ephemeral.dat".into(),
            },
            Op::Stat {
                path: "ephemeral.dat".into(),
            },
            Op::Fstat { slot: 0 },
            Op::Write {
                slot: 0,
                data: b"-still".to_vec(),
            },
            Op::Pread {
                slot: 0,
                len: 32,
                offset: 0,
            },
            Op::Ftruncate { slot: 0, len: 5 },
            Op::Fsync { slot: 0 },
            Op::Open {
                slot: 1,
                path: "ephemeral.dat".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Fstat { slot: 1 },
            Op::Fstat { slot: 0 },
            Op::Close { slot: 0 },
            Op::Close { slot: 1 },
        ],
    );
}

#[test]
fn trace_04_rename_over_existing_open_file() {
    run_differential_trace(
        "rename_over_existing_open_file",
        &[
            Op::Open {
                slot: 0,
                path: "target.dat".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Write {
                slot: 0,
                data: b"old-content".to_vec(),
            },
            Op::Open {
                slot: 1,
                path: "replacement.tmp".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Write {
                slot: 1,
                data: b"new-content!".to_vec(),
            },
            Op::Rename {
                old_path: "replacement.tmp".into(),
                new_path: "target.dat".into(),
            },
            Op::Fstat { slot: 0 },
            Op::Fstat { slot: 1 },
            Op::Stat {
                path: "target.dat".into(),
            },
            Op::Pread {
                slot: 0,
                len: 32,
                offset: 0,
            },
            Op::Pread {
                slot: 1,
                len: 32,
                offset: 0,
            },
            Op::Close { slot: 0 },
            Op::Close { slot: 1 },
        ],
    );
}

#[test]
fn trace_05_o_creat_o_excl() {
    run_differential_trace(
        "o_creat_o_excl",
        &[
            Op::Open {
                slot: 0,
                path: "excl.bin".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_EXCL,
                mode: 0o644,
            },
            Op::Open {
                slot: 1,
                path: "excl.bin".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_EXCL,
                mode: 0o644,
            },
            Op::Mkdir {
                path: "excldir".into(),
                mode: 0o755,
            },
            Op::Open {
                slot: 1,
                path: "excldir".into(),
                flags: SIMDISK_O_RDONLY | SIMDISK_O_CREAT | SIMDISK_O_EXCL,
                mode: 0o644,
            },
            Op::Close { slot: 0 },
            Op::Unlink {
                path: "excl.bin".into(),
            },
            Op::Open {
                slot: 0,
                path: "excl.bin".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_EXCL,
                mode: 0o644,
            },
            Op::Close { slot: 0 },
        ],
    );
}

#[test]
fn trace_06_o_append_multi_fd() {
    run_differential_trace(
        "o_append_multi_fd",
        &[
            Op::Open {
                slot: 0,
                path: "journal.log".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_APPEND,
                mode: 0o644,
            },
            Op::Open {
                slot: 1,
                path: "journal.log".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_APPEND,
                mode: 0o644,
            },
            Op::Write {
                slot: 0,
                data: b"AAA".to_vec(),
            },
            Op::Write {
                slot: 1,
                data: b"BBB".to_vec(),
            },
            Op::Lseek {
                slot: 0,
                offset: 0,
                whence: SeekWhence::Set,
            },
            Op::Write {
                slot: 0,
                data: b"CCC".to_vec(),
            },
            Op::Pread {
                slot: 1,
                len: 32,
                offset: 0,
            },
            Op::Close { slot: 0 },
            Op::Close { slot: 1 },
        ],
    );
}

#[test]
fn trace_07_pwrite_pread_preserve_offset_and_zero_fill() {
    run_differential_trace(
        "pwrite_pread_preserve_offset",
        &[
            Op::Open {
                slot: 0,
                path: "sparse.bin".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Write {
                slot: 0,
                data: b"HEAD".to_vec(),
            },
            Op::Pwrite {
                slot: 0,
                data: b"TAIL".to_vec(),
                offset: 8,
            },
            Op::Lseek {
                slot: 0,
                offset: 0,
                whence: SeekWhence::Cur,
            },
            Op::Pread {
                slot: 0,
                len: 16,
                offset: 0,
            },
            Op::Lseek {
                slot: 0,
                offset: 0,
                whence: SeekWhence::Cur,
            },
            Op::Write {
                slot: 0,
                data: b"MID!".to_vec(),
            },
            Op::Pread {
                slot: 0,
                len: 16,
                offset: 0,
            },
            Op::Close { slot: 0 },
        ],
    );
}

#[test]
fn trace_08_writev_multi_chunk() {
    run_differential_trace(
        "writev_multi_chunk",
        &[
            Op::Open {
                slot: 0,
                path: "vec.bin".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Writev {
                slot: 0,
                chunks: vec![
                    b"one-".to_vec(),
                    vec![],
                    b"two-".to_vec(),
                    b"three".to_vec(),
                ],
            },
            Op::Lseek {
                slot: 0,
                offset: 0,
                whence: SeekWhence::Cur,
            },
            Op::Pread {
                slot: 0,
                len: 32,
                offset: 0,
            },
            Op::Close { slot: 0 },
        ],
    );
}

#[test]
fn trace_09_ftruncate_and_truncate_zero_fill() {
    run_differential_trace(
        "ftruncate_and_truncate_zero_fill",
        &[
            Op::Open {
                slot: 0,
                path: "trunc.bin".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Write {
                slot: 0,
                data: b"abcdefgh".to_vec(),
            },
            Op::Ftruncate { slot: 0, len: 3 },
            // POSIX: ftruncate leaves ofd.offset unchanged (at 8).
            Op::Lseek {
                slot: 0,
                offset: 0,
                whence: SeekWhence::Cur,
            },
            Op::Ftruncate { slot: 0, len: 6 },
            Op::Pread {
                slot: 0,
                len: 16,
                offset: 0,
            },
            Op::Truncate {
                path: "trunc.bin".into(),
                len: 2,
            },
            Op::Stat {
                path: "trunc.bin".into(),
            },
            Op::Ftruncate { slot: 0, len: -1 },
            Op::Close { slot: 0 },
            Op::Open {
                slot: 1,
                path: "trunc.bin".into(),
                flags: SIMDISK_O_RDONLY,
                mode: 0,
            },
            Op::Ftruncate { slot: 1, len: 1 },
            Op::Close { slot: 1 },
        ],
    );
}

#[test]
fn trace_10_dup_and_dup2_shared_ofd() {
    run_differential_trace(
        "dup_and_dup2_shared_ofd",
        &[
            Op::Open {
                slot: 0,
                path: "shared.bin".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Open {
                slot: 2,
                path: "other.bin".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Dup {
                src_slot: 0,
                dst_slot: 1,
            },
            Op::Write {
                slot: 0,
                data: b"AB".to_vec(),
            },
            Op::Write {
                slot: 1,
                data: b"CD".to_vec(),
            },
            Op::Lseek {
                slot: 0,
                offset: 0,
                whence: SeekWhence::Cur,
            },
            Op::Dup2 {
                old_slot: 0,
                new_slot: 2,
            },
            Op::Write {
                slot: 2,
                data: b"EF".to_vec(),
            },
            Op::Pread {
                slot: 1,
                len: 16,
                offset: 0,
            },
            Op::Close { slot: 0 },
            Op::Close { slot: 1 },
            Op::Close { slot: 2 },
        ],
    );
}

#[test]
fn trace_11_mkdir_rmdir_readdir_nested() {
    run_differential_trace(
        "mkdir_rmdir_readdir_nested",
        &[
            Op::Mkdir {
                path: "sub".into(),
                mode: 0o755,
            },
            Op::Mkdir {
                path: "sub".into(),
                mode: 0o755,
            },
            Op::Mkdir {
                path: "sub/deep".into(),
                mode: 0o755,
            },
            Op::Open {
                slot: 0,
                path: "sub/item.dat".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Close { slot: 0 },
            Op::Readdir { path: ".".into() },
            Op::Readdir { path: "sub".into() },
            Op::Rmdir { path: "sub".into() },
            Op::Unlink { path: "sub".into() },
            Op::Rmdir {
                path: "sub/item.dat".into(),
            },
            Op::Rmdir {
                path: "sub/deep".into(),
            },
            Op::Unlink {
                path: "sub/item.dat".into(),
            },
            Op::Rmdir { path: "sub".into() },
            Op::Readdir { path: ".".into() },
        ],
    );
}

#[test]
fn trace_12_chdir_and_fchdir() {
    run_differential_trace(
        "chdir_and_fchdir",
        &[
            Op::Open {
                slot: 0,
                path: ".".into(),
                flags: SIMDISK_O_RDONLY | SIMDISK_O_DIRECTORY,
                mode: 0,
            },
            Op::Mkdir {
                path: "work".into(),
                mode: 0o755,
            },
            Op::Chdir {
                path: "work".into(),
            },
            Op::Open {
                slot: 1,
                path: "inside.dat".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Write {
                slot: 1,
                data: b"nested".to_vec(),
            },
            Op::Close { slot: 1 },
            Op::Fchdir { slot: 0 },
            Op::Stat {
                path: "work/inside.dat".into(),
            },
            Op::Close { slot: 0 },
        ],
    );
}

#[test]
fn trace_13_fsync_and_fdatasync_dir_fd() {
    run_differential_trace(
        "fsync_and_fdatasync_dir_fd",
        &[
            Op::Mkdir {
                path: "dir_sync".into(),
                mode: 0o755,
            },
            Op::Open {
                slot: 0,
                path: "dir_sync".into(),
                flags: SIMDISK_O_RDONLY,
                mode: 0,
            },
            Op::Fstat { slot: 0 },
            Op::Fsync { slot: 0 },
            Op::Fdatasync { slot: 0 },
            Op::Close { slot: 0 },
        ],
    );
}

#[test]
fn trace_14_flock_conflict_shared_and_dup_lifetime() {
    run_differential_trace(
        "flock_conflict_shared_and_dup",
        &[
            Op::Open {
                slot: 0,
                path: "coord.lock".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Open {
                slot: 1,
                path: "coord.lock".into(),
                flags: SIMDISK_O_RDWR,
                mode: 0,
            },
            Op::Flock {
                slot: 0,
                lock: LockKind::Ex,
                nonblock: true,
            },
            Op::Flock {
                slot: 1,
                lock: LockKind::Ex,
                nonblock: true,
            },
            Op::Flock {
                slot: 1,
                lock: LockKind::Sh,
                nonblock: true,
            },
            // Dup shares OFD; closing slot 0 must preserve lock while slot 2 is open.
            Op::Dup {
                src_slot: 0,
                dst_slot: 2,
            },
            Op::Close { slot: 0 },
            Op::Flock {
                slot: 1,
                lock: LockKind::Ex,
                nonblock: true,
            },
            // Downgrade to shared on slot 2 -> slot 1 can also acquire shared!
            Op::Flock {
                slot: 2,
                lock: LockKind::Sh,
                nonblock: true,
            },
            Op::Flock {
                slot: 1,
                lock: LockKind::Sh,
                nonblock: true,
            },
            Op::Close { slot: 2 },
            Op::Flock {
                slot: 1,
                lock: LockKind::Ex,
                nonblock: true,
            },
            Op::Close { slot: 1 },
        ],
    );
}

#[test]
fn trace_15_access_and_error_conditions() {
    run_differential_trace(
        "access_and_error_conditions",
        &[
            Op::Access {
                path: "missing.bin".into(),
                mode: SIMDISK_F_OK,
            },
            Op::Open {
                slot: 0,
                path: "ro.bin".into(),
                flags: SIMDISK_O_WRONLY | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Read { slot: 0, len: 8 },
            Op::Write {
                slot: 0,
                data: b"abc".to_vec(),
            },
            Op::Lseek {
                slot: 0,
                offset: -5,
                whence: SeekWhence::Set,
            },
            Op::Close { slot: 0 },
            Op::Access {
                path: "ro.bin".into(),
                mode: SIMDISK_R_OK | SIMDISK_W_OK,
            },
            Op::Access {
                path: "ro.bin".into(),
                mode: SIMDISK_X_OK,
            },
            Op::Open {
                slot: 1,
                path: "ro.bin".into(),
                flags: SIMDISK_O_RDONLY,
                mode: 0,
            },
            Op::Write {
                slot: 1,
                data: b"nope".to_vec(),
            },
            Op::Close { slot: 1 },
            Op::Stat {
                path: "ro.bin/child".into(),
            },
        ],
    );
}

#[test]
fn trace_16_stdio_fopen_fseeko_ftello_overwrite_fdatasync() {
    // Fix #14 regression: backward fseeko + in-place overwrite without growing file size
    // must stream modified bytes via PWRITE to simdisk_server!
    run_differential_trace(
        "stdio_fopen_fseeko_overwrite_fdatasync",
        &[
            Op::Fopen {
                fp_slot: 0,
                path: "stream.bin".into(),
                mode: "w+b".into(),
            },
            Op::Fwrite {
                fp_slot: 0,
                data: b"0123456789".to_vec(),
            },
            Op::Fflush { fp_slot: 0 },
            Op::Ftello { fp_slot: 0 },
            Op::Fseeko {
                fp_slot: 0,
                offset: 2,
                whence: SeekWhence::Set,
            },
            Op::Ftello { fp_slot: 0 },
            Op::Fwrite {
                fp_slot: 0,
                data: b"ABCD".to_vec(),
            },
            Op::Fflush { fp_slot: 0 },
            Op::StdioFdatasync { fp_slot: 0 },
            Op::StdioFstat { fp_slot: 0 },
            Op::Rewind { fp_slot: 0 },
            Op::Fread {
                fp_slot: 0,
                len: 10,
            },
            Op::Fclose { fp_slot: 0 },
            // Re-open with raw open() to confirm backend storage received "01ABCD6789"!
            Op::Open {
                slot: 0,
                path: "stream.bin".into(),
                flags: SIMDISK_O_RDONLY,
                mode: 0,
            },
            Op::Read { slot: 0, len: 16 },
            Op::Close { slot: 0 },
        ],
    );
}

#[test]
fn trace_17_stdio_fdopen_and_fsync() {
    run_differential_trace(
        "stdio_fdopen_and_fsync",
        &[
            Op::Open {
                slot: 0,
                path: "wrapped.bin".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Write {
                slot: 0,
                data: b"raw-".to_vec(),
            },
            Op::Fdopen {
                fd_slot: 0,
                fp_slot: 0,
                mode: "r+b".into(),
            },
            Op::Fseeko {
                fp_slot: 0,
                offset: 0,
                whence: SeekWhence::End,
            },
            Op::Fwrite {
                fp_slot: 0,
                data: b"stdio".to_vec(),
            },
            Op::Fflush { fp_slot: 0 },
            Op::StdioFsync { fp_slot: 0 },
            Op::StdioFstat { fp_slot: 0 },
            Op::Fclose { fp_slot: 0 },
            Op::Open {
                slot: 1,
                path: "wrapped.bin".into(),
                flags: SIMDISK_O_RDONLY,
                mode: 0,
            },
            Op::Read { slot: 1, len: 32 },
            Op::Close { slot: 1 },
        ],
    );
}

#[test]
fn trace_18_fork_child_close_preserves_flock_and_ofd() {
    run_differential_trace(
        "fork_child_close_preserves_flock",
        &[
            Op::Open {
                slot: 0,
                path: "locked.dat".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                mode: 0o644,
            },
            Op::Flock {
                slot: 0,
                lock: LockKind::Ex,
                nonblock: true,
            },
            Op::Write {
                slot: 0,
                data: b"parent1-".to_vec(),
            },
            // Forked child closes inherited fd 0 and exits.
            Op::ForkChildClose { slot: 0 },
            // Parent's flock MUST still block a fresh independent OFD!
            Op::Open {
                slot: 1,
                path: "locked.dat".into(),
                flags: SIMDISK_O_RDWR,
                mode: 0,
            },
            Op::Flock {
                slot: 1,
                lock: LockKind::Ex,
                nonblock: true,
            },
            // Parent's fd 0 MUST remain valid and write at offset 8.
            Op::Write {
                slot: 0,
                data: b"parent2".to_vec(),
            },
            Op::Pread {
                slot: 1,
                len: 32,
                offset: 0,
            },
            Op::Close { slot: 0 },
            // Now slot 1 can acquire the lock!
            Op::Flock {
                slot: 1,
                lock: LockKind::Ex,
                nonblock: true,
            },
            Op::Close { slot: 1 },
        ],
    );
}

#[test]
fn trace_19_fork_child_write_and_fsync_raw_and_stdio() {
    run_differential_trace(
        "fork_child_write_and_fsync",
        &[
            Op::Mkdir {
                path: "out".into(),
                mode: 0o755,
            },
            Op::ForkChildWriteAndFsync {
                path: "tmp_raw.bin".into(),
                data: b"child-raw-snapshot".to_vec(),
                rename_to: Some("out/snap_raw.bin".into()),
                use_stdio: false,
            },
            Op::ForkChildWriteAndFsync {
                path: "tmp_stdio.bin".into(),
                data: b"child-stdio-snapshot".to_vec(),
                rename_to: Some("out/snap_stdio.bin".into()),
                use_stdio: true,
            },
            Op::Open {
                slot: 0,
                path: "out/snap_raw.bin".into(),
                flags: SIMDISK_O_RDONLY,
                mode: 0,
            },
            Op::Read { slot: 0, len: 64 },
            Op::Close { slot: 0 },
            Op::Open {
                slot: 1,
                path: "out/snap_stdio.bin".into(),
                flags: SIMDISK_O_RDONLY,
                mode: 0,
            },
            Op::Read { slot: 1, len: 64 },
            Op::Close { slot: 1 },
            Op::Readdir { path: "out".into() },
        ],
    );
}

#[test]
fn trace_20_large_chunked_io_over_4mib() {
    let chunk_boundary = SIMDISK_MAX_CHUNK_BYTES;
    let payload: Vec<u8> = (0..(chunk_boundary + 17_123))
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let tail_off = (payload.len() - 64) as i64;
    run_differential_trace(
        "large_chunked_io_over_4mib",
        &[
            Op::Open {
                slot: 0,
                path: "big.bin".into(),
                flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_TRUNC,
                mode: 0o644,
            },
            Op::Write {
                slot: 0,
                data: payload,
            },
            Op::Fstat { slot: 0 },
            Op::Pread {
                slot: 0,
                len: 64,
                offset: 0,
            },
            // Straddle the exact 4 MiB RPC chunk boundary.
            Op::Pread {
                slot: 0,
                len: 128,
                offset: (chunk_boundary - 64) as i64,
            },
            Op::Pread {
                slot: 0,
                len: 64,
                offset: tail_off,
            },
            Op::Close { slot: 0 },
        ],
    );
}

// ============================================================================
// Randomized Proptest State-Machine Conformance Suite
// ============================================================================

fn path_pool(idx: u8) -> String {
    match idx % 6 {
        0 => "f0.dat".into(),
        1 => "f1.dat".into(),
        2 => "f2.dat".into(),
        3 => "d0".into(),
        4 => "d0/x.dat".into(),
        _ => "d0/y.dat".into(),
    }
}

fn arb_conformance_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0usize..4, 0u8..6, 0u8..6).prop_map(|(slot, pidx, fidx)| {
            let flags = match fidx {
                0 => SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                1 => SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_TRUNC,
                2 => SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_EXCL,
                3 => SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_APPEND,
                4 => SIMDISK_O_RDONLY,
                _ => SIMDISK_O_WRONLY | SIMDISK_O_CREAT,
            };
            Op::Open {
                slot,
                path: path_pool(pidx),
                flags,
                mode: 0o644,
            }
        }),
        (0usize..4).prop_map(|slot| Op::Close { slot }),
        (0usize..4, 0usize..4).prop_map(|(src_slot, dst_slot)| Op::Dup { src_slot, dst_slot }),
        (0usize..4, prop::collection::vec(any::<u8>(), 0..32))
            .prop_map(|(slot, data)| Op::Write { slot, data }),
        (
            0usize..4,
            0i64..48,
            prop::collection::vec(any::<u8>(), 0..24)
        )
            .prop_map(|(slot, offset, data)| Op::Pwrite { slot, data, offset }),
        (0usize..4, 0usize..32).prop_map(|(slot, len)| Op::Read { slot, len }),
        (0usize..4, 0i64..48, 0usize..32).prop_map(|(slot, offset, len)| Op::Pread {
            slot,
            len,
            offset,
        }),
        (0usize..4, 0i64..40, 0u8..3).prop_map(|(slot, offset, w)| {
            let whence = match w {
                0 => SeekWhence::Set,
                1 => SeekWhence::Cur,
                _ => SeekWhence::End,
            };
            Op::Lseek {
                slot,
                offset,
                whence,
            }
        }),
        (0usize..4, 0i64..48).prop_map(|(slot, len)| Op::Ftruncate { slot, len }),
        (0u8..6, 0i64..48).prop_map(|(pidx, len)| Op::Truncate {
            path: path_pool(pidx),
            len,
        }),
        (0usize..4).prop_map(|slot| Op::Fsync { slot }),
        (0usize..4).prop_map(|slot| Op::Fdatasync { slot }),
        (0u8..6, 0u8..6).prop_map(|(a, b)| Op::Rename {
            old_path: path_pool(a),
            new_path: path_pool(b),
        }),
        (0u8..6).prop_map(|pidx| Op::Unlink {
            path: path_pool(pidx),
        }),
        (0u8..6).prop_map(|pidx| Op::Mkdir {
            path: path_pool(pidx),
            mode: 0o755,
        }),
        (0u8..6).prop_map(|pidx| Op::Rmdir {
            path: path_pool(pidx),
        }),
        (0u8..6).prop_map(|pidx| Op::Stat {
            path: path_pool(pidx),
        }),
        (0usize..4).prop_map(|slot| Op::Fstat { slot }),
        (0usize..4, 0u8..3).prop_map(|(slot, lk)| {
            let lock = match lk {
                0 => LockKind::Sh,
                1 => LockKind::Ex,
                _ => LockKind::Un,
            };
            Op::Flock {
                slot,
                lock,
                nonblock: true,
            }
        }),
        Just(Op::Readdir { path: ".".into() }),
    ]
}

fn sanitize_random_ops(ops: Vec<Op>) -> Vec<Op> {
    // Avoid Linux's non-POSIX quirk where pwrite(2) ignores offset on O_APPEND FDs, and skip
    // lseek(2) on open directory FDs whose offsets are filesystem-defined opaque cookies (e.g.
    // ext4 returns i64::MAX for SEEK_END on a directory, differing across host filesystems).
    let mut tracker = ModelDriver::new();
    let mut sanitized = Vec::with_capacity(ops.len());
    let mut is_append = [false; 4];
    for op in ops {
        match &op {
            Op::Pwrite { slot, .. } if is_append[*slot] => continue,
            Op::Lseek { slot, .. } if tracker.slot_is_dir(*slot) => continue,
            _ => {}
        }
        let res = tracker.step(&op);
        match &op {
            Op::Open { slot, flags, .. } if res.errno == 0 => {
                is_append[*slot] = (*flags & SIMDISK_O_APPEND) != 0;
            }
            Op::Dup { src_slot, dst_slot } if res.errno == 0 => {
                is_append[*dst_slot] = is_append[*src_slot];
            }
            Op::Dup2 { old_slot, new_slot } if res.errno == 0 => {
                is_append[*new_slot] = is_append[*old_slot];
            }
            Op::Close { slot } => {
                is_append[*slot] = false;
            }
            _ => {}
        }
        sanitized.push(op);
    }
    sanitized
}

#[test]
fn proptest_sanitizer_skips_dir_lseek_seek_end_and_preserves_file_lseek() {
    let ops = vec![
        Op::Mkdir {
            path: "f2.dat".into(),
            mode: 0o755,
        },
        Op::Open {
            slot: 0,
            path: "f2.dat".into(),
            flags: 0,
            mode: 0o644,
        },
        Op::Lseek {
            slot: 0,
            offset: 0,
            whence: SeekWhence::End,
        },
        Op::Open {
            slot: 0,
            path: "f0.dat".into(),
            flags: SIMDISK_O_RDWR | SIMDISK_O_CREAT,
            mode: 0o644,
        },
        Op::Lseek {
            slot: 0,
            offset: 0,
            whence: SeekWhence::End,
        },
    ];
    let sanitized = sanitize_random_ops(ops);
    assert_eq!(sanitized.len(), 4);
    assert!(matches!(sanitized.last(), Some(Op::Lseek { slot: 0, .. })));
    run_differential_trace("dir_lseek_sanitized", &sanitized);
}

#[test]
fn trace_21_getcwd_tracks_simdisk_chdir_and_fchdir() {
    let (Some(worker_bin), Some(preload_so)) = resolve_c_artifacts() else {
        return;
    };
    let mut drv = WorkerProcessDriver::spawn_preload(&worker_bin, &preload_so);
    let root_dir = drv._tmp.path().join("data");
    let canonical_root = fs::canonicalize(&root_dir)
        .unwrap_or(root_dir)
        .to_string_lossy()
        .into_owned();

    let getcwd = |d: &mut WorkerProcessDriver| -> String {
        let resp = d.send_json(&serde_json::json!({ "op": "getcwd" }));
        assert_eq!(resp.ret, 0, "getcwd failed: errno={}", resp.errno);
        String::from_utf8(decode_hex(resp.data_hex.as_deref().unwrap())).unwrap()
    };

    // 1. After startup chdir(SIMDISK_DIR), getcwd() must return SIMDISK_DIR (not parent cwd).
    assert_eq!(getcwd(&mut drv), canonical_root);

    // 2. Open root dir FD, mkdir + chdir into subdir -> getcwd() reflects "<SIMDISK_DIR>/sub".
    let root_open = drv.send_json(&serde_json::json!({
        "op": "open",
        "path": ".",
        "flags": open_flags_to_strings(SIMDISK_O_RDONLY | SIMDISK_O_DIRECTORY),
        "mode": 0
    }));
    assert!(
        root_open.ret >= 0,
        "open '.' failed: errno={}",
        root_open.errno
    );
    let root_handle = root_open.handle.expect("root handle");
    assert_eq!(
        drv.send_json(&serde_json::json!({ "op": "mkdir", "path": "sub", "mode": 0o755 }))
            .ret,
        0
    );
    assert_eq!(
        drv.send_json(&serde_json::json!({ "op": "chdir", "path": "sub" }))
            .ret,
        0
    );
    let sub_cwd = getcwd(&mut drv);
    assert_eq!(sub_cwd, format!("{canonical_root}/sub"));

    // 3. Valkey #5106 pattern: fopen/open relative temp file, then rename using getcwd()-resolved
    //    absolute paths inside simdisk must succeed.
    let tmp_open = drv.send_json(&serde_json::json!({
        "op": "open",
        "path": "temp-forkless-1.rdb",
        "flags": open_flags_to_strings(SIMDISK_O_RDWR | SIMDISK_O_CREAT),
        "mode": 0o644
    }));
    assert!(
        tmp_open.ret >= 0,
        "open temp file failed: errno={}",
        tmp_open.errno
    );
    let tmp_handle = tmp_open.handle.expect("tmp handle");
    assert_eq!(
        drv.send_json(&serde_json::json!({ "op": "close", "handle": tmp_handle }))
            .ret,
        0
    );
    let ren = drv.send_json(&serde_json::json!({
        "op": "rename",
        "old_path": format!("{sub_cwd}/temp-forkless-1.rdb"),
        "new_path": format!("{sub_cwd}/dump.rdb")
    }));
    assert_eq!(
        ren.ret, 0,
        "absolute rename via getcwd() must hit simdisk, got errno={}",
        ren.errno
    );

    // 4. fchdir back to root dir FD -> getcwd() returns SIMDISK_DIR again.
    assert_eq!(
        drv.send_json(&serde_json::json!({ "op": "fchdir", "handle": root_handle }))
            .ret,
        0
    );
    assert_eq!(getcwd(&mut drv), canonical_root);
    assert_eq!(
        drv.send_json(&serde_json::json!({ "op": "close", "handle": root_handle }))
            .ret,
        0
    );
}

#[test]
fn trace_22_stdio_fwrite_skip_hits_midstream_eio_rollback() {
    let (Some(worker_bin), Some(preload_so)) = resolve_c_artifacts() else {
        return;
    };
    let mut drv = WorkerProcessDriver::spawn_preload(&worker_bin, &preload_so);
    let ctrl_addr = drv._server.as_ref().expect("managed server").ctrl_addr;

    // Install Write EIO on temp-rewriteaof* with skip_hits=1, max_hits=1:
    //   1st 600-byte fwrite flush succeeds,
    //   2nd 600-byte fwrite flush fails with EIO (returning 0 and rolling back),
    //   3rd 600-byte fwrite + fflush succeeds without resurrecting the failed 2nd block.
    let mut ctrl = TcpStream::connect(ctrl_addr).expect("connect ctrl");
    ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let cmd = dst_schema::SimDiskCtrlCmd::SetFault {
        node_id: "n1".to_owned(),
        rule: dst_schema::SimDiskFaultRule {
            rule_id: 901,
            ops: vec![dst_schema::DiskOpKind::Write],
            path_glob: "temp-rewriteaof*".to_owned(),
            skip_hits: 1,
            max_hits: Some(1),
            hold: false,
            delay_min_us: None,
            delay_max_us: None,
            fail_errno: Some(dst_schema::InjectedErrno::Eio),
            error_dirty_behavior: dst_schema::ErrorDirtyBehavior::RetainDirty,
            short_write_bytes: None,
            rng_seed: None,
        },
    };
    writeln!(ctrl, "{}", serde_json::to_string(&cmd).unwrap()).unwrap();
    ctrl.flush().unwrap();
    let mut resp_line = String::new();
    BufReader::new(ctrl).read_line(&mut resp_line).unwrap();
    let ctrl_resp: dst_schema::SimDiskCtrlResp = serde_json::from_str(&resp_line).unwrap();
    assert!(ctrl_resp.ok, "SetFault failed: {ctrl_resp:?}");

    let open = drv.send_json(&serde_json::json!({
        "op": "fopen",
        "path": "temp-rewriteaof-77.aof",
        "mode": "w"
    }));
    assert_eq!(open.ret, 0, "fopen failed: errno={}", open.errno);
    let fh = open.handle.expect("fp handle");

    let chunk_a = vec![b'A'; 600];
    let chunk_b = vec![b'B'; 600];
    let chunk_c = vec![b'C'; 600];

    // Flush 1 (skipped by skip_hits=1): succeeds.
    let w1 = drv.send_json(&serde_json::json!({
        "op": "fwrite",
        "handle": fh,
        "data_hex": encode_hex(&chunk_a)
    }));
    assert_eq!(w1.ret, 600, "1st fwrite must succeed: {w1:?}");

    // Flush 2 (injected EIO): fwrite returns 0 (short write error) and rolls back chunk_b.
    let w2 = drv.send_json(&serde_json::json!({
        "op": "fwrite",
        "handle": fh,
        "data_hex": encode_hex(&chunk_b)
    }));
    assert!(w2.ret <= 0, "2nd fwrite must fail on EIO, got {w2:?}");

    // Flush 3 (after max_hits=1 exhausted): succeeds; chunk_c lands directly after chunk_a.
    let w3 = drv.send_json(&serde_json::json!({
        "op": "fwrite",
        "handle": fh,
        "data_hex": encode_hex(&chunk_c)
    }));
    assert_eq!(w3.ret, 600, "3rd fwrite must succeed: {w3:?}");
    assert_eq!(
        drv.send_json(&serde_json::json!({ "op": "fflush", "handle": fh }))
            .ret,
        0
    );
    assert_eq!(
        drv.send_json(&serde_json::json!({ "op": "fclose", "handle": fh }))
            .ret,
        0
    );

    // Read back via raw open+read and verify exact contents: chunk_a ++ chunk_c (no chunk_b!).
    let ro = drv.send_json(&serde_json::json!({
        "op": "open",
        "path": "temp-rewriteaof-77.aof",
        "flags": open_flags_to_strings(SIMDISK_O_RDONLY),
        "mode": 0
    }));
    assert!(ro.ret >= 0, "open readback failed: {ro:?}");
    let rh = ro.handle.expect("raw handle");
    let rd = drv.send_json(&serde_json::json!({
        "op": "read",
        "handle": rh,
        "len": 2048
    }));
    assert_eq!(rd.ret, 1200, "expected 1200 bytes (A+C), got {rd:?}");
    let got = decode_hex(rd.data_hex.as_deref().unwrap());
    let mut expected = Vec::with_capacity(1200);
    expected.extend_from_slice(&chunk_a);
    expected.extend_from_slice(&chunk_c);
    assert_eq!(got, expected, "failed chunk_b must not be resurrected");
    assert_eq!(
        drv.send_json(&serde_json::json!({ "op": "close", "handle": rh }))
            .ret,
        0
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 60,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_random_posix_conformance(ops in prop::collection::vec(arb_conformance_op(), 5..30)) {
        let sanitized = sanitize_random_ops(ops);
        run_differential_trace("proptest_random", &sanitized);
    }
}
