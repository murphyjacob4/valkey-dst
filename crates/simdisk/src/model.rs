// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Per-node POSIX inode, open-file-description (OFD), and directory-entry state machine.
//!
//! Operates strictly on normalized relative paths under a node's root directory with zero
//! knowledge of any application-specific filenames.

use crate::wire::{
    SimdiskWireDirent, SimdiskWireStat, SIMDISK_F_OK, SIMDISK_LOCK_EX, SIMDISK_LOCK_NB,
    SIMDISK_LOCK_SH, SIMDISK_LOCK_UN, SIMDISK_O_ACCMODE, SIMDISK_O_APPEND, SIMDISK_O_CREAT,
    SIMDISK_O_DIRECTORY, SIMDISK_O_EXCL, SIMDISK_O_RDONLY, SIMDISK_O_RDWR, SIMDISK_O_TRUNC,
    SIMDISK_O_WRONLY, SIMDISK_RENAME_EXCHANGE, SIMDISK_RENAME_NOREPLACE, SIMDISK_R_OK,
    SIMDISK_SEEK_CUR, SIMDISK_SEEK_END, SIMDISK_SEEK_SET, SIMDISK_W_OK, SIMDISK_X_OK,
};
use dst_schema::{CrashPolicy, ErrorDirtyBehavior, SimDiskOp};
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Root directory inode for every node namespace (`""` / `"."`).
pub const ROOT_INODE: InodeId = 1;

/// Monotonic per-node inode identifier (`1` = root directory, `>= 2` allocated monotonically).
pub type InodeId = u64;

/// Monotonic per-node open file description identifier (`>= 1`).
pub type OfdId = u64;

/// Advisory `flock(2)` lock mode held by an [`OpenFileDescription`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlockType {
    Shared,
    Exclusive,
}

/// Ordered unsynced mutation recorded against a [`FileInode`] since the last successful sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsyncedFileOp {
    Write { offset: u64, data: Vec<u8> },
    Truncate { len: u64 },
}

/// Ordered unsynced directory entry mutation recorded against a [`DirInode`] since the last `fsync_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsyncedDirOp {
    Link {
        name: String,
        ino: InodeId,
    },
    Unlink {
        name: String,
        old_ino: InodeId,
    },
    Replace {
        name: String,
        old_ino: InodeId,
        new_ino: InodeId,
    },
}

/// Regular file inode maintaining independent page-cache (`staged`) and crash-survivable (`durable`) state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInode {
    pub ino: InodeId,
    pub mode: u32,
    pub staged_data: Vec<u8>,
    pub durable_data: Vec<u8>,
    pub unsynced_ops: Vec<UnsyncedFileOp>,
    pub staged_nlink: u32,
    pub durable_nlink: u32,
}

/// Directory inode maintaining independent `staged_entries` and `durable_entries`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirInode {
    pub ino: InodeId,
    pub parent: InodeId,
    pub mode: u32,
    pub staged_entries: BTreeMap<String, InodeId>,
    pub durable_entries: BTreeMap<String, InodeId>,
    pub unsynced_dir_ops: Vec<UnsyncedDirOp>,
    pub staged_nlink: u32,
    pub durable_nlink: u32,
}

/// Either a regular file or directory inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inode {
    File(FileInode),
    Dir(DirInode),
}

impl Inode {
    pub fn ino(&self) -> InodeId {
        match self {
            Self::File(f) => f.ino,
            Self::Dir(d) => d.ino,
        }
    }

    pub fn is_dir(&self) -> bool {
        matches!(self, Self::Dir(_))
    }

    pub fn mode(&self) -> u32 {
        match self {
            Self::File(f) => f.mode,
            Self::Dir(d) => d.mode,
        }
    }

    pub fn staged_nlink(&self) -> u32 {
        match self {
            Self::File(f) => f.staged_nlink,
            Self::Dir(d) => d.staged_nlink,
        }
    }

    pub fn durable_nlink(&self) -> u32 {
        match self {
            Self::File(f) => f.durable_nlink,
            Self::Dir(d) => d.durable_nlink,
        }
    }
}

/// Open file description shared across `dup` and `fork` descriptors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFileDescription {
    pub ofd_id: OfdId,
    pub ino: InodeId,
    pub is_dir: bool,
    pub readable: bool,
    pub writable: bool,
    pub append: bool,
    pub offset: u64,
    pub flock: Option<FlockType>,
    pub holders: BTreeMap<u32, BTreeSet<i32>>,
}

/// Result metadata returned by [`NodeDiskState::open`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenOutcome {
    pub ofd_id: OfdId,
    pub ino: InodeId,
    pub dir_inode: InodeId,
    pub is_dir: bool,
    pub created: bool,
    pub truncated: bool,
    pub path: String,
    pub staged_size: Option<u64>,
    pub durable_size: Option<u64>,
}

/// Result metadata returned by [`NodeDiskState::write`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteOutcome {
    pub written: usize,
    pub ino: InodeId,
    pub dir_inode: Option<InodeId>,
    pub path: Option<String>,
    pub offset: u64,
    pub staged_size: u64,
    pub durable_size: u64,
}

/// Result metadata returned by [`NodeDiskState::truncate_path`] or [`NodeDiskState::ftruncate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TruncateOutcome {
    pub ino: InodeId,
    pub dir_inode: Option<InodeId>,
    pub path: Option<String>,
    pub new_len: u64,
    pub staged_size: u64,
    pub durable_size: u64,
}

/// Result metadata returned by [`NodeDiskState::sync_fd`] and [`NodeDiskState::fail_sync_fd`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    pub ino: InodeId,
    pub dir_inode: Option<InodeId>,
    pub path: Option<String>,
    pub is_dir: bool,
    pub staged_size: Option<u64>,
    pub durable_size: Option<u64>,
}

/// Result metadata returned by [`NodeDiskState::rename`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameOutcome {
    pub ino: InodeId,
    pub dst_dir_inode: InodeId,
    pub old_path: String,
    pub new_path: String,
    pub staged_size: Option<u64>,
    pub durable_size: Option<u64>,
}

/// Result metadata returned by [`NodeDiskState::unlink`], [`NodeDiskState::mkdir`], or [`NodeDiskState::rmdir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryOutcome {
    pub ino: InodeId,
    pub dir_inode: InodeId,
    pub path: String,
}

/// Synthetic `Complete` event emitted before `Crash` when `UnsyncedPrefix` promotes unsynced ops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticEvent {
    pub op: SimDiskOp,
    pub inode: Option<InodeId>,
    pub dir_inode: Option<InodeId>,
    pub path: Option<String>,
    pub old_path: Option<String>,
    pub write_off: Option<u64>,
    pub write_len: Option<u64>,
    pub staged_size: Option<u64>,
    pub durable_size: Option<u64>,
}

/// Outcome of [`NodeDiskState::apply_crash`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashOutcome {
    pub crash_id: u32,
    pub policy: CrashPolicy,
    pub synthetic_events: Vec<SyntheticEvent>,
}

/// Top-level multi-node disk model isolating state strictly by `node_id`.
#[derive(Debug, Clone)]
pub struct SimDiskModel {
    pub base_seed: u64,
    pub nodes: BTreeMap<String, NodeDiskState>,
}

impl SimDiskModel {
    pub fn new(base_seed: u64) -> Self {
        Self {
            base_seed,
            nodes: BTreeMap::new(),
        }
    }

    pub fn node(&self, node_id: &str) -> Option<&NodeDiskState> {
        self.nodes.get(node_id)
    }

    pub fn node_mut(&mut self, node_id: &str) -> &mut NodeDiskState {
        let base_seed = self.base_seed;
        self.nodes
            .entry(node_id.to_owned())
            .or_insert_with(|| NodeDiskState::new(node_id.to_owned(), base_seed))
    }
}

/// Isolated POSIX disk state machine for a single simulated node.
#[derive(Debug, Clone)]
pub struct NodeDiskState {
    pub node_id: String,
    pub next_inode: InodeId,
    pub next_ofd: OfdId,
    pub crash_count: u32,
    pub fenced_incarnation: u32,
    pub inodes: BTreeMap<InodeId, Inode>,
    pub ofds: BTreeMap<OfdId, OpenFileDescription>,
    pub crash_policy: CrashPolicy,
    pub crash_seed_override: Option<u64>,
    pub base_seed: u64,
    pub rng: ChaCha8Rng,
    inode_paths: BTreeMap<InodeId, String>,
    inode_parents: BTreeMap<InodeId, InodeId>,
}

impl NodeDiskState {
    pub fn new(node_id: String, base_seed: u64) -> Self {
        let mut inodes = BTreeMap::new();
        inodes.insert(
            ROOT_INODE,
            Inode::Dir(DirInode {
                ino: ROOT_INODE,
                parent: ROOT_INODE,
                mode: 0o755,
                staged_entries: BTreeMap::new(),
                durable_entries: BTreeMap::new(),
                unsynced_dir_ops: Vec::new(),
                staged_nlink: 2,
                durable_nlink: 2,
            }),
        );
        let mut inode_paths = BTreeMap::new();
        inode_paths.insert(ROOT_INODE, String::new());
        let mut inode_parents = BTreeMap::new();
        inode_parents.insert(ROOT_INODE, ROOT_INODE);
        let rng = derive_rng(base_seed, &node_id, 0);
        Self {
            node_id,
            next_inode: ROOT_INODE + 1,
            next_ofd: 1,
            crash_count: 0,
            fenced_incarnation: 0,
            inodes,
            ofds: BTreeMap::new(),
            crash_policy: CrashPolicy::Drop,
            crash_seed_override: None,
            base_seed,
            rng,
            inode_paths,
            inode_parents,
        }
    }

    /// Returns the linked relative path of `ino` (`""` for root) if still linked in staged state.
    pub fn linked_path(&self, ino: InodeId) -> Option<String> {
        let inode = self.inodes.get(&ino)?;
        if inode.staged_nlink() == 0 {
            return None;
        }
        self.inode_paths.get(&ino).cloned()
    }

    /// Returns the last known parent directory inode of `ino` if still linked.
    pub fn linked_parent(&self, ino: InodeId) -> Option<InodeId> {
        let inode = self.inodes.get(&ino)?;
        if inode.staged_nlink() == 0 {
            return None;
        }
        match inode {
            Inode::Dir(d) => Some(d.parent),
            Inode::File(_) => self.inode_parents.get(&ino).copied(),
        }
    }

    /// Looks up the [`OfdId`] bound to `(pid, fd)`.
    pub fn find_ofd_id(&self, pid: u32, fd: i32) -> Option<OfdId> {
        self.ofds
            .values()
            .find(|ofd| ofd.holders.get(&pid).is_some_and(|fds| fds.contains(&fd)))
            .map(|ofd| ofd.ofd_id)
    }

    /// Looks up the [`OpenFileDescription`] bound to `(pid, fd)`.
    pub fn get_ofd(&self, pid: u32, fd: i32) -> Option<&OpenFileDescription> {
        let id = self.find_ofd_id(pid, fd)?;
        self.ofds.get(&id)
    }

    /// Clones every FD holder of `parent_pid` into `child_pid` (idempotent per `child_pid`).
    pub fn clone_pid_fds(&mut self, parent_pid: u32, child_pid: u32) {
        if parent_pid == child_pid {
            return;
        }
        let child_already_present = self
            .ofds
            .values()
            .any(|ofd| ofd.holders.contains_key(&child_pid));
        if child_already_present {
            return;
        }
        for ofd in self.ofds.values_mut() {
            if let Some(parent_fds) = ofd.holders.get(&parent_pid).cloned() {
                ofd.holders.insert(child_pid, parent_fds);
            }
        }
    }

    /// Releases all FDs owned by `pid` (e.g. when a forked child exits).
    pub fn drop_pid_fds(&mut self, pid: u32) {
        let mut to_remove = Vec::new();
        for (ofd_id, ofd) in &mut self.ofds {
            ofd.holders.remove(&pid);
            if ofd.holders.is_empty() {
                to_remove.push((*ofd_id, ofd.ino));
            }
        }
        for (ofd_id, ino) in to_remove {
            self.ofds.remove(&ofd_id);
            self.maybe_reclaim_inode(ino);
        }
    }

    /// Resolves a relative path from `ROOT_INODE` (`""` or `"."` maps to `ROOT_INODE`).
    pub fn resolve_path(&self, raw_path: &str) -> Result<InodeId, i32> {
        self.resolve_path_from(ROOT_INODE, raw_path)
    }

    /// Resolves a relative path starting at `start_dir_ino`.
    pub fn resolve_path_from(
        &self,
        start_dir_ino: InodeId,
        raw_path: &str,
    ) -> Result<InodeId, i32> {
        let has_trailing_slash = raw_path.ends_with('/');
        let mut cur = start_dir_ino;
        for comp in raw_path.split('/') {
            if comp.is_empty() || comp == "." {
                match self.inodes.get(&cur) {
                    Some(Inode::Dir(_)) => {}
                    Some(Inode::File(_)) => return Err(libc::ENOTDIR),
                    None => return Err(libc::ENOENT),
                }
            } else if comp == ".." {
                match self.inodes.get(&cur) {
                    Some(Inode::Dir(d)) => cur = d.parent,
                    Some(Inode::File(_)) => return Err(libc::ENOTDIR),
                    None => return Err(libc::ENOENT),
                }
            } else {
                match self.inodes.get(&cur) {
                    Some(Inode::Dir(d)) => {
                        let Some(&next) = d.staged_entries.get(comp) else {
                            return Err(libc::ENOENT);
                        };
                        cur = next;
                    }
                    Some(Inode::File(_)) => return Err(libc::ENOTDIR),
                    None => return Err(libc::ENOENT),
                }
            }
        }
        if has_trailing_slash {
            match self.inodes.get(&cur) {
                Some(Inode::Dir(_)) => {}
                Some(Inode::File(_)) => return Err(libc::ENOTDIR),
                None => return Err(libc::ENOENT),
            }
        }
        Ok(cur)
    }

    /// Resolves `(parent_dir_ino, leaf_name, trailing_slash)` for path-modifying operations.
    fn resolve_parent_and_leaf(&self, raw_path: &str) -> Result<(InodeId, String, bool), i32> {
        let trailing_slash = raw_path.ends_with('/');
        let trimmed = raw_path.trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            return Ok((ROOT_INODE, String::new(), trailing_slash));
        }
        let (parent_part, leaf) = match trimmed.rsplit_once('/') {
            Some((p, l)) => (p, l),
            None => ("", trimmed),
        };
        let parent_ino = if parent_part.is_empty() {
            ROOT_INODE
        } else {
            let ino = self.resolve_path_from(ROOT_INODE, parent_part)?;
            match self.inodes.get(&ino) {
                Some(Inode::Dir(_)) => ino,
                Some(Inode::File(_)) => return Err(libc::ENOTDIR),
                None => return Err(libc::ENOENT),
            }
        };
        Ok((parent_ino, leaf.to_owned(), trailing_slash))
    }

    /// Computes canonical relative path for a `(parent_dir_ino, leaf)` pair.
    fn join_canonical_path(&self, parent_ino: InodeId, leaf: &str) -> String {
        let parent_path = self.dir_canonical_path(parent_ino);
        if leaf.is_empty() {
            parent_path
        } else if parent_path.is_empty() {
            leaf.to_owned()
        } else {
            format!("{parent_path}/{leaf}")
        }
    }

    fn dir_canonical_path(&self, dir_ino: InodeId) -> String {
        if dir_ino == ROOT_INODE {
            return String::new();
        }
        if let Some(p) = self.inode_paths.get(&dir_ino) {
            return p.clone();
        }
        String::new()
    }

    /// Opens or creates a file or opens a directory, binding `(pid, fd) -> new OFD`.
    pub fn open(
        &mut self,
        pid: u32,
        fd: i32,
        raw_path: &str,
        flags: u32,
        mode: u32,
    ) -> Result<OpenOutcome, i32> {
        if fd < 0 {
            return Err(libc::EBADF);
        }
        let acc = flags & SIMDISK_O_ACCMODE;
        let (readable, writable) = match acc {
            SIMDISK_O_RDONLY => (true, false),
            SIMDISK_O_WRONLY => (false, true),
            SIMDISK_O_RDWR => (true, true),
            _ => return Err(libc::EINVAL),
        };
        let o_creat = (flags & SIMDISK_O_CREAT) != 0;
        let o_excl = (flags & SIMDISK_O_EXCL) != 0;
        let o_trunc = (flags & SIMDISK_O_TRUNC) != 0;
        let o_append = (flags & SIMDISK_O_APPEND) != 0;
        let o_dir = (flags & SIMDISK_O_DIRECTORY) != 0;

        let (parent_ino, leaf, trailing_slash) = self.resolve_parent_and_leaf(raw_path)?;

        // Root directory or explicit "." / ".." leaf.
        if leaf.is_empty() || leaf == "." || leaf == ".." {
            let target_ino = if leaf == ".." {
                match self.inodes.get(&parent_ino) {
                    Some(Inode::Dir(d)) => d.parent,
                    _ => return Err(libc::ENOTDIR),
                }
            } else {
                parent_ino
            };
            if o_creat && o_excl {
                return Err(libc::EEXIST);
            }
            if writable || o_creat || o_trunc {
                return Err(libc::EISDIR);
            }
            let dir_parent = match self.inodes.get(&target_ino) {
                Some(Inode::Dir(d)) => d.parent,
                _ => return Err(libc::ENOTDIR),
            };
            let ofd_id = self.alloc_ofd(pid, fd, target_ino, true, readable, false, o_append);
            return Ok(OpenOutcome {
                ofd_id,
                ino: target_ino,
                dir_inode: dir_parent,
                is_dir: true,
                created: false,
                truncated: false,
                path: self.dir_canonical_path(target_ino),
                staged_size: None,
                durable_size: None,
            });
        }

        let existing = match self.inodes.get(&parent_ino) {
            Some(Inode::Dir(d)) => d.staged_entries.get(&leaf).copied(),
            Some(Inode::File(_)) => return Err(libc::ENOTDIR),
            None => return Err(libc::ENOENT),
        };

        let full_path = self.join_canonical_path(parent_ino, &leaf);
        let mut created = false;
        let mut truncated = false;

        let target_ino = if let Some(ino) = existing {
            if o_creat && o_excl {
                return Err(libc::EEXIST);
            }
            let is_dir = self.inodes.get(&ino).is_some_and(Inode::is_dir);
            if is_dir {
                if writable || o_creat || o_trunc {
                    return Err(libc::EISDIR);
                }
                ino
            } else {
                if o_dir || trailing_slash {
                    return Err(libc::ENOTDIR);
                }
                if o_trunc {
                    if let Some(Inode::File(file)) = self.inodes.get_mut(&ino) {
                        file.staged_data.clear();
                        file.unsynced_ops.push(UnsyncedFileOp::Truncate { len: 0 });
                        truncated = true;
                    }
                }
                ino
            }
        } else {
            if trailing_slash {
                return Err(if o_creat { libc::EISDIR } else { libc::ENOENT });
            }
            if !o_creat {
                return Err(libc::ENOENT);
            }
            if o_dir {
                return Err(libc::ENOTDIR);
            }
            let ino = self.next_inode;
            self.next_inode += 1;
            self.inodes.insert(
                ino,
                Inode::File(FileInode {
                    ino,
                    mode: mode & 0o7777,
                    staged_data: Vec::new(),
                    durable_data: Vec::new(),
                    unsynced_ops: Vec::new(),
                    staged_nlink: 1,
                    durable_nlink: 0,
                }),
            );
            if let Some(Inode::Dir(parent)) = self.inodes.get_mut(&parent_ino) {
                parent.staged_entries.insert(leaf.clone(), ino);
                parent
                    .unsynced_dir_ops
                    .push(UnsyncedDirOp::Link { name: leaf, ino });
            }
            self.inode_paths.insert(ino, full_path.clone());
            self.inode_parents.insert(ino, parent_ino);
            created = true;
            ino
        };

        let (is_dir, staged_size, durable_size) = match self.inodes.get(&target_ino) {
            Some(Inode::Dir(_)) => (true, None, None),
            Some(Inode::File(f)) => (
                false,
                Some(f.staged_data.len() as u64),
                Some(f.durable_data.len() as u64),
            ),
            None => return Err(libc::ENOENT),
        };
        let ofd_id = self.alloc_ofd(pid, fd, target_ino, is_dir, readable, writable, o_append);
        Ok(OpenOutcome {
            ofd_id,
            ino: target_ino,
            dir_inode: parent_ino,
            is_dir,
            created,
            truncated,
            path: full_path,
            staged_size,
            durable_size,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn alloc_ofd(
        &mut self,
        pid: u32,
        fd: i32,
        ino: InodeId,
        is_dir: bool,
        readable: bool,
        writable: bool,
        append: bool,
    ) -> OfdId {
        // Ensure no stale binding remains on (pid, fd).
        let _ = self.close(pid, fd);
        let ofd_id = self.next_ofd;
        self.next_ofd += 1;
        let mut holders = BTreeMap::new();
        let mut fds = BTreeSet::new();
        fds.insert(fd);
        holders.insert(pid, fds);
        self.ofds.insert(
            ofd_id,
            OpenFileDescription {
                ofd_id,
                ino,
                is_dir,
                readable,
                writable,
                append,
                offset: 0,
                flock: None,
                holders,
            },
        );
        ofd_id
    }

    /// Closes `(pid, fd)`. Releases the OFD (and its `flock`) only when no holders remain.
    pub fn close(&mut self, pid: u32, fd: i32) -> Result<InodeId, i32> {
        let ofd_id = self.find_ofd_id(pid, fd).ok_or(libc::EBADF)?;
        let (ino, remove_ofd) = {
            let ofd = self.ofds.get_mut(&ofd_id).ok_or(libc::EBADF)?;
            if let Some(fds) = ofd.holders.get_mut(&pid) {
                fds.remove(&fd);
                if fds.is_empty() {
                    ofd.holders.remove(&pid);
                }
            }
            (ofd.ino, ofd.holders.is_empty())
        };
        if remove_ofd {
            self.ofds.remove(&ofd_id);
            self.maybe_reclaim_inode(ino);
        }
        Ok(ino)
    }

    /// Duplicates `(pid, old_fd)` onto `(pid, new_fd)` sharing the same [`OpenFileDescription`].
    pub fn dup(
        &mut self,
        pid: u32,
        old_fd: i32,
        new_fd: i32,
    ) -> Result<(OfdId, InodeId, bool), i32> {
        if new_fd < 0 {
            return Err(libc::EBADF);
        }
        let ofd_id = self.find_ofd_id(pid, old_fd).ok_or(libc::EBADF)?;
        if old_fd == new_fd {
            let ofd = self.ofds.get(&ofd_id).ok_or(libc::EBADF)?;
            return Ok((ofd.ofd_id, ofd.ino, ofd.is_dir));
        }
        let _ = self.close(pid, new_fd);
        let ofd = self.ofds.get_mut(&ofd_id).ok_or(libc::EBADF)?;
        ofd.holders.entry(pid).or_default().insert(new_fd);
        Ok((ofd.ofd_id, ofd.ino, ofd.is_dir))
    }

    /// Reads from `(pid, fd)` either sequentially (`at_offset == false`) or positionally (`pread`).
    pub fn read(
        &mut self,
        pid: u32,
        fd: i32,
        len: usize,
        offset: i64,
        at_offset: bool,
    ) -> Result<(Vec<u8>, InodeId), i32> {
        let ofd_id = self.find_ofd_id(pid, fd).ok_or(libc::EBADF)?;
        let (ino, is_dir, readable, cur_offset) = {
            let ofd = self.ofds.get(&ofd_id).ok_or(libc::EBADF)?;
            (ofd.ino, ofd.is_dir, ofd.readable, ofd.offset)
        };
        if is_dir {
            return Err(libc::EISDIR);
        }
        if !readable {
            return Err(libc::EBADF);
        }
        let effective_off = if at_offset {
            if offset < 0 {
                return Err(libc::EINVAL);
            }
            offset as u64
        } else {
            cur_offset
        };
        let bytes = match self.inodes.get(&ino) {
            Some(Inode::File(file)) => {
                let start = effective_off as usize;
                if start >= file.staged_data.len() || len == 0 {
                    Vec::new()
                } else {
                    let end = start.saturating_add(len).min(file.staged_data.len());
                    file.staged_data[start..end].to_vec()
                }
            }
            Some(Inode::Dir(_)) => return Err(libc::EISDIR),
            None => return Err(libc::EBADF),
        };
        if !at_offset {
            if let Some(ofd) = self.ofds.get_mut(&ofd_id) {
                ofd.offset = effective_off.saturating_add(bytes.len() as u64);
            }
        }
        Ok((bytes, ino))
    }

    /// Writes to `(pid, fd)` either sequentially or positionally (`pwrite`), optionally truncating
    /// the write to `short_write_bytes`.
    pub fn write(
        &mut self,
        pid: u32,
        fd: i32,
        data: &[u8],
        offset: i64,
        at_offset: bool,
        short_write_bytes: Option<u32>,
    ) -> Result<WriteOutcome, i32> {
        let ofd_id = self.find_ofd_id(pid, fd).ok_or(libc::EBADF)?;
        let (ino, is_dir, writable, append, cur_offset) = {
            let ofd = self.ofds.get(&ofd_id).ok_or(libc::EBADF)?;
            (ofd.ino, ofd.is_dir, ofd.writable, ofd.append, ofd.offset)
        };
        if is_dir || !writable {
            return Err(libc::EBADF);
        }
        let actual_data = match short_write_bytes {
            Some(limit) if limit > 0 && data.len() > limit as usize => &data[..limit as usize],
            _ => data,
        };
        let (effective_off, staged_size, durable_size) = match self.inodes.get_mut(&ino) {
            Some(Inode::File(file)) => {
                let eff = if at_offset {
                    if offset < 0 {
                        return Err(libc::EINVAL);
                    }
                    offset as u64
                } else if append {
                    file.staged_data.len() as u64
                } else {
                    cur_offset
                };
                if !actual_data.is_empty() {
                    let end = eff
                        .checked_add(actual_data.len() as u64)
                        .ok_or(libc::EFBIG)?;
                    let end_usize = usize::try_from(end).map_err(|_| libc::EFBIG)?;
                    if end_usize > file.staged_data.len() {
                        file.staged_data.resize(end_usize, 0);
                    }
                    let start_usize = eff as usize;
                    file.staged_data[start_usize..end_usize].copy_from_slice(actual_data);
                    file.unsynced_ops.push(UnsyncedFileOp::Write {
                        offset: eff,
                        data: actual_data.to_vec(),
                    });
                }
                (
                    eff,
                    file.staged_data.len() as u64,
                    file.durable_data.len() as u64,
                )
            }
            Some(Inode::Dir(_)) => return Err(libc::EBADF),
            None => return Err(libc::EBADF),
        };
        if !at_offset {
            if let Some(ofd) = self.ofds.get_mut(&ofd_id) {
                ofd.offset = effective_off.saturating_add(actual_data.len() as u64);
            }
        }
        Ok(WriteOutcome {
            written: actual_data.len(),
            ino,
            dir_inode: self.linked_parent(ino),
            path: self.linked_path(ino),
            offset: effective_off,
            staged_size,
            durable_size,
        })
    }

    /// Repositions the OFD offset of `(pid, fd)`.
    pub fn lseek(
        &mut self,
        pid: u32,
        fd: i32,
        offset: i64,
        whence: u32,
    ) -> Result<(i64, InodeId), i32> {
        let ofd_id = self.find_ofd_id(pid, fd).ok_or(libc::EBADF)?;
        let (ino, cur_offset) = {
            let ofd = self.ofds.get(&ofd_id).ok_or(libc::EBADF)?;
            (ofd.ino, ofd.offset)
        };
        let file_len = match self.inodes.get(&ino) {
            Some(Inode::File(f)) => f.staged_data.len() as i128,
            Some(Inode::Dir(_)) => 0i128,
            None => return Err(libc::EBADF),
        };
        let base: i128 = match whence {
            SIMDISK_SEEK_SET => 0,
            SIMDISK_SEEK_CUR => cur_offset as i128,
            SIMDISK_SEEK_END => file_len,
            _ => return Err(libc::EINVAL),
        };
        let next = base + (offset as i128);
        if next < 0 || next > i64::MAX as i128 {
            return Err(libc::EINVAL);
        }
        if let Some(ofd) = self.ofds.get_mut(&ofd_id) {
            ofd.offset = next as u64;
        }
        Ok((next as i64, ino))
    }

    /// Truncates or zero-extends a file by path (`truncate(2)`).
    pub fn truncate_path(&mut self, raw_path: &str, new_len: i64) -> Result<TruncateOutcome, i32> {
        if new_len < 0 {
            return Err(libc::EINVAL);
        }
        let ino = self.resolve_path(raw_path)?;
        let new_len_u64 = new_len as u64;
        let new_len_usize = usize::try_from(new_len_u64).map_err(|_| libc::EFBIG)?;
        let (staged_size, durable_size) = match self.inodes.get_mut(&ino) {
            Some(Inode::File(file)) => {
                file.staged_data.resize(new_len_usize, 0);
                file.unsynced_ops
                    .push(UnsyncedFileOp::Truncate { len: new_len_u64 });
                (
                    file.staged_data.len() as u64,
                    file.durable_data.len() as u64,
                )
            }
            Some(Inode::Dir(_)) => return Err(libc::EISDIR),
            None => return Err(libc::ENOENT),
        };
        Ok(TruncateOutcome {
            ino,
            dir_inode: self.linked_parent(ino),
            path: self.linked_path(ino),
            new_len: new_len_u64,
            staged_size,
            durable_size,
        })
    }

    /// Truncates or zero-extends an open writable file (`ftruncate(2)`), leaving `ofd.offset` unchanged.
    pub fn ftruncate(&mut self, pid: u32, fd: i32, new_len: i64) -> Result<TruncateOutcome, i32> {
        if new_len < 0 {
            return Err(libc::EINVAL);
        }
        let ofd_id = self.find_ofd_id(pid, fd).ok_or(libc::EBADF)?;
        let (ino, is_dir, writable) = {
            let ofd = self.ofds.get(&ofd_id).ok_or(libc::EBADF)?;
            (ofd.ino, ofd.is_dir, ofd.writable)
        };
        if is_dir || !writable {
            return Err(libc::EINVAL);
        }
        let new_len_u64 = new_len as u64;
        let new_len_usize = usize::try_from(new_len_u64).map_err(|_| libc::EFBIG)?;
        let (staged_size, durable_size) = match self.inodes.get_mut(&ino) {
            Some(Inode::File(file)) => {
                file.staged_data.resize(new_len_usize, 0);
                file.unsynced_ops
                    .push(UnsyncedFileOp::Truncate { len: new_len_u64 });
                (
                    file.staged_data.len() as u64,
                    file.durable_data.len() as u64,
                )
            }
            Some(Inode::Dir(_)) => return Err(libc::EINVAL),
            None => return Err(libc::EBADF),
        };
        Ok(TruncateOutcome {
            ino,
            dir_inode: self.linked_parent(ino),
            path: self.linked_path(ino),
            new_len: new_len_u64,
            staged_size,
            durable_size,
        })
    }

    /// Commits staged state to durable state for `fsync` / `fdatasync`.
    ///
    /// On a [`DirInode`], commits `staged_entries` -> `durable_entries` without flushing file contents.
    /// On a [`FileInode`], commits `staged_data` -> `durable_data` without committing parent directory entries.
    pub fn sync_fd(&mut self, pid: u32, fd: i32) -> Result<SyncOutcome, i32> {
        let ofd_id = self.find_ofd_id(pid, fd).ok_or(libc::EBADF)?;
        let (ino, is_dir) = {
            let ofd = self.ofds.get(&ofd_id).ok_or(libc::EBADF)?;
            (ofd.ino, ofd.is_dir)
        };
        if is_dir {
            let (parent_ino, old_entries, new_entries) = match self.inodes.get_mut(&ino) {
                Some(Inode::Dir(dir)) => {
                    let old_e = dir.durable_entries.clone();
                    dir.durable_entries = dir.staged_entries.clone();
                    dir.unsynced_dir_ops.clear();
                    (dir.parent, old_e, dir.durable_entries.clone())
                }
                _ => return Err(libc::EBADF),
            };
            self.recompute_runtime_durable_nlinks();
            // Reclaim any inodes unlinked from durable_entries that are also staged-unlinked and closed.
            for &old_child in old_entries.values() {
                if !new_entries.values().any(|&c| c == old_child) {
                    self.maybe_reclaim_inode(old_child);
                }
            }
            Ok(SyncOutcome {
                ino,
                dir_inode: Some(parent_ino),
                path: self.linked_path(ino),
                is_dir: true,
                staged_size: None,
                durable_size: None,
            })
        } else {
            let (staged_size, durable_size) = match self.inodes.get_mut(&ino) {
                Some(Inode::File(file)) => {
                    file.durable_data = file.staged_data.clone();
                    file.unsynced_ops.clear();
                    (
                        file.staged_data.len() as u64,
                        file.durable_data.len() as u64,
                    )
                }
                _ => return Err(libc::EBADF),
            };
            Ok(SyncOutcome {
                ino,
                dir_inode: self.linked_parent(ino),
                path: self.linked_path(ino),
                is_dir: false,
                staged_size: Some(staged_size),
                durable_size: Some(durable_size),
            })
        }
    }

    /// Applies an injected `fsync` / `fdatasync` / `fsync_dir` failure without advancing durable state.
    ///
    /// Under [`ErrorDirtyBehavior::DiscardDirtyPages`], reverts staged state back to durable state.
    pub fn fail_sync_fd(
        &mut self,
        pid: u32,
        fd: i32,
        dirty_behavior: ErrorDirtyBehavior,
    ) -> Result<SyncOutcome, i32> {
        let ofd_id = self.find_ofd_id(pid, fd).ok_or(libc::EBADF)?;
        let (ino, is_dir) = {
            let ofd = self.ofds.get(&ofd_id).ok_or(libc::EBADF)?;
            (ofd.ino, ofd.is_dir)
        };
        if is_dir {
            let parent_ino = match self.inodes.get_mut(&ino) {
                Some(Inode::Dir(dir)) => {
                    if dirty_behavior == ErrorDirtyBehavior::DiscardDirtyPages {
                        dir.staged_entries = dir.durable_entries.clone();
                        dir.unsynced_dir_ops.clear();
                    }
                    dir.parent
                }
                _ => return Err(libc::EBADF),
            };
            if dirty_behavior == ErrorDirtyBehavior::DiscardDirtyPages {
                self.recompute_staged_nlinks();
            }
            Ok(SyncOutcome {
                ino,
                dir_inode: Some(parent_ino),
                path: self.linked_path(ino),
                is_dir: true,
                staged_size: None,
                durable_size: None,
            })
        } else {
            let (staged_size, durable_size) = match self.inodes.get_mut(&ino) {
                Some(Inode::File(file)) => {
                    if dirty_behavior == ErrorDirtyBehavior::DiscardDirtyPages {
                        file.staged_data = file.durable_data.clone();
                        file.unsynced_ops.clear();
                    }
                    (
                        file.staged_data.len() as u64,
                        file.durable_data.len() as u64,
                    )
                }
                _ => return Err(libc::EBADF),
            };
            Ok(SyncOutcome {
                ino,
                dir_inode: self.linked_parent(ino),
                path: self.linked_path(ino),
                is_dir: false,
                staged_size: Some(staged_size),
                durable_size: Some(durable_size),
            })
        }
    }

    /// Creates a new staged directory entry (`mkdir(2)`). Does NOT commit `durable_entries`.
    pub fn mkdir(&mut self, raw_path: &str, mode: u32) -> Result<DirEntryOutcome, i32> {
        let (parent_ino, leaf, _trailing_slash) = self.resolve_parent_and_leaf(raw_path)?;
        if leaf.is_empty() || leaf == "." || leaf == ".." {
            return Err(libc::EEXIST);
        }
        let exists = match self.inodes.get(&parent_ino) {
            Some(Inode::Dir(d)) => d.staged_entries.contains_key(&leaf),
            Some(Inode::File(_)) => return Err(libc::ENOTDIR),
            None => return Err(libc::ENOENT),
        };
        if exists {
            return Err(libc::EEXIST);
        }
        let ino = self.next_inode;
        self.next_inode += 1;
        let full_path = self.join_canonical_path(parent_ino, &leaf);
        self.inodes.insert(
            ino,
            Inode::Dir(DirInode {
                ino,
                parent: parent_ino,
                mode: mode & 0o7777,
                staged_entries: BTreeMap::new(),
                durable_entries: BTreeMap::new(),
                unsynced_dir_ops: Vec::new(),
                staged_nlink: 2,
                durable_nlink: 0,
            }),
        );
        if let Some(Inode::Dir(parent)) = self.inodes.get_mut(&parent_ino) {
            parent.staged_entries.insert(leaf.clone(), ino);
            parent.staged_nlink = parent.staged_nlink.saturating_add(1);
            parent
                .unsynced_dir_ops
                .push(UnsyncedDirOp::Link { name: leaf, ino });
        }
        self.inode_paths.insert(ino, full_path.clone());
        self.inode_parents.insert(ino, parent_ino);
        Ok(DirEntryOutcome {
            ino,
            dir_inode: parent_ino,
            path: full_path,
        })
    }

    /// Removes an empty staged directory (`rmdir(2)`). Does NOT commit `durable_entries`.
    pub fn rmdir(&mut self, raw_path: &str) -> Result<DirEntryOutcome, i32> {
        let (parent_ino, leaf, _trailing_slash) = self.resolve_parent_and_leaf(raw_path)?;
        if leaf.is_empty() {
            return Err(libc::EBUSY);
        }
        if leaf == "." {
            return Err(libc::EINVAL);
        }
        if leaf == ".." {
            return Err(libc::ENOTEMPTY);
        }
        let target_ino = match self.inodes.get(&parent_ino) {
            Some(Inode::Dir(d)) => d.staged_entries.get(&leaf).copied().ok_or(libc::ENOENT)?,
            Some(Inode::File(_)) => return Err(libc::ENOTDIR),
            None => return Err(libc::ENOENT),
        };
        if target_ino == ROOT_INODE {
            return Err(libc::EBUSY);
        }
        match self.inodes.get(&target_ino) {
            Some(Inode::Dir(d)) => {
                if !d.staged_entries.is_empty() {
                    return Err(libc::ENOTEMPTY);
                }
            }
            Some(Inode::File(_)) => return Err(libc::ENOTDIR),
            None => return Err(libc::ENOENT),
        }
        let full_path = self.join_canonical_path(parent_ino, &leaf);
        if let Some(Inode::Dir(parent)) = self.inodes.get_mut(&parent_ino) {
            parent.staged_entries.remove(&leaf);
            parent.staged_nlink = parent.staged_nlink.saturating_sub(1);
            parent.unsynced_dir_ops.push(UnsyncedDirOp::Unlink {
                name: leaf,
                old_ino: target_ino,
            });
        }
        if let Some(Inode::Dir(target)) = self.inodes.get_mut(&target_ino) {
            target.staged_nlink = 0;
        }
        self.maybe_reclaim_inode(target_ino);
        Ok(DirEntryOutcome {
            ino: target_ino,
            dir_inode: parent_ino,
            path: full_path,
        })
    }

    /// Unlinks a regular file from its parent directory (`unlink(2)`). Open OFDs stay valid.
    pub fn unlink(&mut self, raw_path: &str) -> Result<DirEntryOutcome, i32> {
        let (parent_ino, leaf, trailing_slash) = self.resolve_parent_and_leaf(raw_path)?;
        if leaf.is_empty() || leaf == "." || leaf == ".." {
            return Err(libc::EISDIR);
        }
        let target_ino = match self.inodes.get(&parent_ino) {
            Some(Inode::Dir(d)) => d.staged_entries.get(&leaf).copied().ok_or(libc::ENOENT)?,
            Some(Inode::File(_)) => return Err(libc::ENOTDIR),
            None => return Err(libc::ENOENT),
        };
        match self.inodes.get(&target_ino) {
            Some(Inode::Dir(_)) => return Err(libc::EISDIR),
            Some(Inode::File(_)) => {
                if trailing_slash {
                    return Err(libc::ENOTDIR);
                }
            }
            None => return Err(libc::ENOENT),
        }
        let full_path = self.join_canonical_path(parent_ino, &leaf);
        if let Some(Inode::Dir(parent)) = self.inodes.get_mut(&parent_ino) {
            parent.staged_entries.remove(&leaf);
            parent.unsynced_dir_ops.push(UnsyncedDirOp::Unlink {
                name: leaf,
                old_ino: target_ino,
            });
        }
        if let Some(Inode::File(file)) = self.inodes.get_mut(&target_ino) {
            file.staged_nlink = file.staged_nlink.saturating_sub(1);
        }
        self.maybe_reclaim_inode(target_ino);
        Ok(DirEntryOutcome {
            ino: target_ino,
            dir_inode: parent_ino,
            path: full_path,
        })
    }

    /// Atomically renames `old_raw` -> `new_raw` in staged entries (`rename(2)` / `renameat2`).
    ///
    /// Never modifies `durable_entries` or `durable_data`.
    pub fn rename(
        &mut self,
        old_raw: &str,
        new_raw: &str,
        flags: u32,
    ) -> Result<RenameOutcome, i32> {
        let noreplace = (flags & SIMDISK_RENAME_NOREPLACE) != 0;
        let exchange = (flags & SIMDISK_RENAME_EXCHANGE) != 0;
        if (flags & !(SIMDISK_RENAME_NOREPLACE | SIMDISK_RENAME_EXCHANGE)) != 0
            || (noreplace && exchange)
        {
            return Err(libc::EINVAL);
        }

        let (src_parent, src_leaf, src_slash) = self.resolve_parent_and_leaf(old_raw)?;
        let (dst_parent, dst_leaf, dst_slash) = self.resolve_parent_and_leaf(new_raw)?;
        if src_leaf.is_empty()
            || src_leaf == "."
            || src_leaf == ".."
            || dst_leaf.is_empty()
            || dst_leaf == "."
            || dst_leaf == ".."
        {
            return Err(libc::EBUSY);
        }

        let src_ino = match self.inodes.get(&src_parent) {
            Some(Inode::Dir(d)) => d
                .staged_entries
                .get(&src_leaf)
                .copied()
                .ok_or(libc::ENOENT)?,
            Some(Inode::File(_)) => return Err(libc::ENOTDIR),
            None => return Err(libc::ENOENT),
        };
        let dst_ino_opt = match self.inodes.get(&dst_parent) {
            Some(Inode::Dir(d)) => d.staged_entries.get(&dst_leaf).copied(),
            Some(Inode::File(_)) => return Err(libc::ENOTDIR),
            None => return Err(libc::ENOENT),
        };

        let src_is_dir = self.inodes.get(&src_ino).is_some_and(Inode::is_dir);
        if src_slash && !src_is_dir {
            return Err(libc::ENOTDIR);
        }
        let old_full = self.join_canonical_path(src_parent, &src_leaf);
        let new_full = self.join_canonical_path(dst_parent, &dst_leaf);

        if exchange {
            let dst_ino = dst_ino_opt.ok_or(libc::ENOENT)?;
            let dst_is_dir = self.inodes.get(&dst_ino).is_some_and(Inode::is_dir);
            if dst_slash && !dst_is_dir {
                return Err(libc::ENOTDIR);
            }
            if src_ino == dst_ino {
                let (staged_size, durable_size) = self.file_sizes(src_ino);
                return Ok(RenameOutcome {
                    ino: src_ino,
                    dst_dir_inode: dst_parent,
                    old_path: old_full,
                    new_path: new_full,
                    staged_size,
                    durable_size,
                });
            }
            if (src_is_dir && self.is_ancestor_dir(src_ino, dst_parent))
                || (dst_is_dir && self.is_ancestor_dir(dst_ino, src_parent))
            {
                return Err(libc::EINVAL);
            }
            if let Some(Inode::Dir(p)) = self.inodes.get_mut(&src_parent) {
                p.staged_entries.insert(src_leaf.clone(), dst_ino);
                p.unsynced_dir_ops.push(UnsyncedDirOp::Replace {
                    name: src_leaf,
                    old_ino: src_ino,
                    new_ino: dst_ino,
                });
            }
            if let Some(Inode::Dir(p)) = self.inodes.get_mut(&dst_parent) {
                p.staged_entries.insert(dst_leaf.clone(), src_ino);
                p.unsynced_dir_ops.push(UnsyncedDirOp::Replace {
                    name: dst_leaf,
                    old_ino: dst_ino,
                    new_ino: src_ino,
                });
            }
            if src_parent != dst_parent {
                if let Some(Inode::Dir(d)) = self.inodes.get_mut(&src_ino) {
                    d.parent = dst_parent;
                }
                if let Some(Inode::Dir(d)) = self.inodes.get_mut(&dst_ino) {
                    d.parent = src_parent;
                }
                self.recompute_staged_nlinks();
            }
            self.inode_paths.insert(src_ino, new_full.clone());
            self.inode_parents.insert(src_ino, dst_parent);
            self.inode_paths.insert(dst_ino, old_full.clone());
            self.inode_parents.insert(dst_ino, src_parent);
            if src_is_dir {
                self.refresh_subtree_paths(src_ino);
            }
            if dst_is_dir {
                self.refresh_subtree_paths(dst_ino);
            }
            let (staged_size, durable_size) = self.file_sizes(src_ino);
            return Ok(RenameOutcome {
                ino: src_ino,
                dst_dir_inode: dst_parent,
                old_path: old_full,
                new_path: new_full,
                staged_size,
                durable_size,
            });
        }

        if noreplace && dst_ino_opt.is_some() {
            return Err(libc::EEXIST);
        }

        if dst_ino_opt == Some(src_ino) {
            let (staged_size, durable_size) = self.file_sizes(src_ino);
            return Ok(RenameOutcome {
                ino: src_ino,
                dst_dir_inode: dst_parent,
                old_path: old_full,
                new_path: new_full,
                staged_size,
                durable_size,
            });
        }

        if src_is_dir {
            if self.is_ancestor_dir(src_ino, dst_parent) {
                return Err(libc::EINVAL);
            }
            if let Some(dst_ino) = dst_ino_opt {
                match self.inodes.get(&dst_ino) {
                    Some(Inode::Dir(d)) => {
                        if !d.staged_entries.is_empty() {
                            return Err(libc::ENOTEMPTY);
                        }
                    }
                    Some(Inode::File(_)) => return Err(libc::ENOTDIR),
                    None => {}
                }
            }
        } else {
            if dst_slash {
                return Err(libc::ENOTDIR);
            }
            if let Some(dst_ino) = dst_ino_opt {
                if self.inodes.get(&dst_ino).is_some_and(Inode::is_dir) {
                    return Err(libc::EISDIR);
                }
            }
        }

        // Remove source entry.
        if let Some(Inode::Dir(p)) = self.inodes.get_mut(&src_parent) {
            p.staged_entries.remove(&src_leaf);
            p.unsynced_dir_ops.push(UnsyncedDirOp::Unlink {
                name: src_leaf,
                old_ino: src_ino,
            });
        }

        // Insert or replace destination entry.
        if let Some(old_dst_ino) = dst_ino_opt {
            if let Some(Inode::Dir(p)) = self.inodes.get_mut(&dst_parent) {
                p.staged_entries.insert(dst_leaf.clone(), src_ino);
                p.unsynced_dir_ops.push(UnsyncedDirOp::Replace {
                    name: dst_leaf,
                    old_ino: old_dst_ino,
                    new_ino: src_ino,
                });
            }
            match self.inodes.get_mut(&old_dst_ino) {
                Some(Inode::File(f)) => f.staged_nlink = f.staged_nlink.saturating_sub(1),
                Some(Inode::Dir(d)) => d.staged_nlink = 0,
                None => {}
            }
            self.maybe_reclaim_inode(old_dst_ino);
        } else if let Some(Inode::Dir(p)) = self.inodes.get_mut(&dst_parent) {
            p.staged_entries.insert(dst_leaf.clone(), src_ino);
            p.unsynced_dir_ops.push(UnsyncedDirOp::Link {
                name: dst_leaf,
                ino: src_ino,
            });
        }

        if src_is_dir {
            if let Some(Inode::Dir(d)) = self.inodes.get_mut(&src_ino) {
                d.parent = dst_parent;
            }
            self.recompute_staged_nlinks();
        }
        self.inode_paths.insert(src_ino, new_full.clone());
        self.inode_parents.insert(src_ino, dst_parent);
        if src_is_dir {
            self.refresh_subtree_paths(src_ino);
        }

        let (staged_size, durable_size) = self.file_sizes(src_ino);
        Ok(RenameOutcome {
            ino: src_ino,
            dst_dir_inode: dst_parent,
            old_path: old_full,
            new_path: new_full,
            staged_size,
            durable_size,
        })
    }

    fn is_ancestor_dir(&self, candidate_ancestor: InodeId, mut cur: InodeId) -> bool {
        loop {
            if cur == candidate_ancestor {
                return true;
            }
            if cur == ROOT_INODE {
                return false;
            }
            match self.inodes.get(&cur) {
                Some(Inode::Dir(d)) if d.parent != cur => cur = d.parent,
                _ => return false,
            }
        }
    }

    fn refresh_subtree_paths(&mut self, dir_ino: InodeId) {
        let mut stack = vec![dir_ino];
        while let Some(cur) = stack.pop() {
            let base = self.dir_canonical_path(cur);
            let children: Vec<(String, InodeId)> = match self.inodes.get(&cur) {
                Some(Inode::Dir(d)) => d
                    .staged_entries
                    .iter()
                    .map(|(k, &v)| (k.clone(), v))
                    .collect(),
                _ => continue,
            };
            for (name, child_ino) in children {
                let child_path = if base.is_empty() {
                    name
                } else {
                    format!("{base}/{name}")
                };
                self.inode_paths.insert(child_ino, child_path);
                self.inode_parents.insert(child_ino, cur);
                if self.inodes.get(&child_ino).is_some_and(Inode::is_dir) {
                    stack.push(child_ino);
                }
            }
        }
    }

    fn file_sizes(&self, ino: InodeId) -> (Option<u64>, Option<u64>) {
        match self.inodes.get(&ino) {
            Some(Inode::File(f)) => (
                Some(f.staged_data.len() as u64),
                Some(f.durable_data.len() as u64),
            ),
            _ => (None, None),
        }
    }

    /// Returns `stat(2)` metadata for `raw_path`.
    pub fn stat_path(&self, raw_path: &str) -> Result<SimdiskWireStat, i32> {
        let ino = self.resolve_path(raw_path)?;
        self.stat_inode(ino)
    }

    /// Returns `fstat(2)` metadata for `(pid, fd)`.
    pub fn fstat(&self, pid: u32, fd: i32) -> Result<SimdiskWireStat, i32> {
        let ofd = self.get_ofd(pid, fd).ok_or(libc::EBADF)?;
        self.stat_inode(ofd.ino)
    }

    fn stat_inode(&self, ino: InodeId) -> Result<SimdiskWireStat, i32> {
        match self.inodes.get(&ino) {
            Some(Inode::File(f)) => Ok(SimdiskWireStat {
                ino: f.ino,
                mode: libc::S_IFREG | (f.mode & 0o7777),
                nlink: f.staged_nlink,
                size: f.staged_data.len() as u64,
            }),
            Some(Inode::Dir(d)) => Ok(SimdiskWireStat {
                ino: d.ino,
                mode: libc::S_IFDIR | (d.mode & 0o7777),
                nlink: d.staged_nlink,
                size: 4096,
            }),
            None => Err(libc::ENOENT),
        }
    }

    /// Returns sorted directory entries (including `.` and `..`) for an open directory FD.
    pub fn readdir_fd(&self, pid: u32, fd: i32) -> Result<(InodeId, Vec<SimdiskWireDirent>), i32> {
        let ofd = self.get_ofd(pid, fd).ok_or(libc::EBADF)?;
        if !ofd.is_dir {
            return Err(libc::ENOTDIR);
        }
        self.readdir_inode(ofd.ino)
    }

    /// Returns sorted directory entries (including `.` and `..`) for a directory path.
    pub fn readdir_path(&self, raw_path: &str) -> Result<(InodeId, Vec<SimdiskWireDirent>), i32> {
        let ino = self.resolve_path(raw_path)?;
        self.readdir_inode(ino)
    }

    fn readdir_inode(&self, dir_ino: InodeId) -> Result<(InodeId, Vec<SimdiskWireDirent>), i32> {
        let dir = match self.inodes.get(&dir_ino) {
            Some(Inode::Dir(d)) => d,
            Some(Inode::File(_)) => return Err(libc::ENOTDIR),
            None => return Err(libc::ENOENT),
        };
        let mut entries = Vec::with_capacity(dir.staged_entries.len() + 2);
        entries.push(SimdiskWireDirent {
            ino: dir.ino,
            is_dir: true,
            name: ".".to_owned(),
        });
        entries.push(SimdiskWireDirent {
            ino: dir.parent,
            is_dir: true,
            name: "..".to_owned(),
        });
        for (name, &child_ino) in &dir.staged_entries {
            let is_dir = self.inodes.get(&child_ino).is_some_and(Inode::is_dir);
            entries.push(SimdiskWireDirent {
                ino: child_ino,
                is_dir,
                name: name.clone(),
            });
        }
        Ok((dir.ino, entries))
    }

    /// Acquires or releases an advisory `flock(2)` keyed by `ofd_id`.
    pub fn flock(&mut self, pid: u32, fd: i32, flags: u32) -> Result<InodeId, i32> {
        let ofd_id = self.find_ofd_id(pid, fd).ok_or(libc::EBADF)?;
        let op = flags & (SIMDISK_LOCK_SH | SIMDISK_LOCK_EX | SIMDISK_LOCK_UN);
        let _nonblock = (flags & SIMDISK_LOCK_NB) != 0;
        let ino = self.ofds.get(&ofd_id).ok_or(libc::EBADF)?.ino;

        match op {
            SIMDISK_LOCK_UN => {
                if let Some(ofd) = self.ofds.get_mut(&ofd_id) {
                    ofd.flock = None;
                }
                Ok(ino)
            }
            SIMDISK_LOCK_SH => {
                let conflict = self.ofds.values().any(|other| {
                    other.ofd_id != ofd_id
                        && other.ino == ino
                        && other.flock == Some(FlockType::Exclusive)
                });
                if conflict {
                    return Err(libc::EWOULDBLOCK);
                }
                if let Some(ofd) = self.ofds.get_mut(&ofd_id) {
                    ofd.flock = Some(FlockType::Shared);
                }
                Ok(ino)
            }
            SIMDISK_LOCK_EX => {
                let conflict = self.ofds.values().any(|other| {
                    other.ofd_id != ofd_id && other.ino == ino && other.flock.is_some()
                });
                if conflict {
                    return Err(libc::EWOULDBLOCK);
                }
                if let Some(ofd) = self.ofds.get_mut(&ofd_id) {
                    ofd.flock = Some(FlockType::Exclusive);
                }
                Ok(ino)
            }
            _ => Err(libc::EINVAL),
        }
    }

    /// Checks existence and owner mode bits (`access(2)`).
    pub fn access(&self, raw_path: &str, amode: u32) -> Result<InodeId, i32> {
        if (amode & !(SIMDISK_R_OK | SIMDISK_W_OK | SIMDISK_X_OK)) != 0 {
            return Err(libc::EINVAL);
        }
        let ino = self.resolve_path(raw_path)?;
        if amode == SIMDISK_F_OK {
            return Ok(ino);
        }
        let mode = self.inodes.get(&ino).ok_or(libc::ENOENT)?.mode();
        if (amode & SIMDISK_R_OK) != 0 && (mode & 0o400) == 0 {
            return Err(libc::EACCES);
        }
        if (amode & SIMDISK_W_OK) != 0 && (mode & 0o200) == 0 {
            return Err(libc::EACCES);
        }
        if (amode & SIMDISK_X_OK) != 0 && (mode & 0o100) == 0 {
            return Err(libc::EACCES);
        }
        Ok(ino)
    }

    /// Applies a crash transition according to `self.crash_policy`.
    ///
    /// Note: For [`CrashPolicy::Land`], the caller (`server.rs`) must apply held/delayed RPCs
    /// (emitting their `Complete` records) *before* invoking `apply_crash`.
    pub fn apply_crash(&mut self) -> CrashOutcome {
        self.crash_count += 1;
        let crash_id = self.crash_count;
        let policy = self.crash_policy;
        let seed_base = self.crash_seed_override.take().unwrap_or(self.base_seed);
        self.rng = derive_rng(seed_base, &self.node_id, crash_id);

        let mut synthetic_events = Vec::new();

        match policy {
            CrashPolicy::Drop | CrashPolicy::Land => {}
            CrashPolicy::UnsyncedPrefix => {
                synthetic_events = self.apply_unsynced_prefix();
            }
            CrashPolicy::SabotageDropDurableBytes { max_bytes } => {
                self.apply_sabotage_drop_durable_bytes(max_bytes);
            }
        }

        // Overlay reset & reachability-based GC from ROOT_INODE.
        self.ofds.clear();
        let reachable = self.durable_reachable_set();

        // Retain only ROOT_INODE and durably reachable inodes.
        self.inodes
            .retain(|&ino, _| ino == ROOT_INODE || reachable.contains(&ino));

        for inode in self.inodes.values_mut() {
            match inode {
                Inode::Dir(d) => {
                    d.staged_entries = d.durable_entries.clone();
                    d.unsynced_dir_ops.clear();
                }
                Inode::File(f) => {
                    f.staged_data = f.durable_data.clone();
                    f.unsynced_ops.clear();
                }
            }
        }

        self.recompute_durable_nlinks_from_root();
        self.recompute_staged_nlinks();
        self.rebuild_paths_from_staged();

        CrashOutcome {
            crash_id,
            policy,
            synthetic_events,
        }
    }

    fn apply_unsynced_prefix(&mut self) -> Vec<SyntheticEvent> {
        let mut synthetic = Vec::new();

        // Step 1: BFS over durably reachable directories in deterministic ascending InodeId order.
        let mut visited_dirs = BTreeSet::new();
        let mut queue = BTreeSet::new();
        queue.insert(ROOT_INODE);

        while let Some(dir_ino) = queue.pop_first() {
            if !visited_dirs.insert(dir_ino) {
                continue;
            }
            let (parent_ino, dir_path, old_staged, unsynced_ops, mut dur_entries) =
                match self.inodes.get(&dir_ino) {
                    Some(Inode::Dir(d)) => (
                        d.parent,
                        self.dir_canonical_path(dir_ino),
                        d.staged_entries.clone(),
                        d.unsynced_dir_ops.clone(),
                        d.durable_entries.clone(),
                    ),
                    _ => continue,
                };

            if !unsynced_ops.is_empty() {
                let p = rand_range_inclusive(&mut self.rng, 0, unsynced_ops.len());
                if p > 0 {
                    for op in &unsynced_ops[..p] {
                        match op {
                            UnsyncedDirOp::Link { name, ino } => {
                                dur_entries.insert(name.clone(), *ino);
                            }
                            UnsyncedDirOp::Unlink { name, .. } => {
                                dur_entries.remove(name);
                            }
                            UnsyncedDirOp::Replace { name, new_ino, .. } => {
                                dur_entries.insert(name.clone(), *new_ino);
                            }
                        }
                    }

                    // Emit synthetic Complete ops bringing staged_entries -> dur_entries before FsyncDir.
                    for (name, &st_ino) in &old_staged {
                        let child_path = join_path(&dir_path, name);
                        match dur_entries.get(name) {
                            None => {
                                let is_dir = self.inodes.get(&st_ino).is_some_and(Inode::is_dir);
                                synthetic.push(SyntheticEvent {
                                    op: if is_dir {
                                        SimDiskOp::Rmdir
                                    } else {
                                        SimDiskOp::Unlink
                                    },
                                    inode: Some(st_ino),
                                    dir_inode: Some(dir_ino),
                                    path: Some(child_path),
                                    old_path: None,
                                    write_off: None,
                                    write_len: None,
                                    staged_size: None,
                                    durable_size: None,
                                });
                            }
                            Some(&dur_ino) if dur_ino != st_ino => {
                                let old_is_dir =
                                    self.inodes.get(&st_ino).is_some_and(Inode::is_dir);
                                synthetic.push(SyntheticEvent {
                                    op: if old_is_dir {
                                        SimDiskOp::Rmdir
                                    } else {
                                        SimDiskOp::Unlink
                                    },
                                    inode: Some(st_ino),
                                    dir_inode: Some(dir_ino),
                                    path: Some(child_path.clone()),
                                    old_path: None,
                                    write_off: None,
                                    write_len: None,
                                    staged_size: None,
                                    durable_size: None,
                                });
                                let new_is_dir =
                                    self.inodes.get(&dur_ino).is_some_and(Inode::is_dir);
                                let (staged_size, durable_size) = self.file_sizes(dur_ino);
                                synthetic.push(SyntheticEvent {
                                    op: if new_is_dir {
                                        SimDiskOp::Mkdir
                                    } else {
                                        SimDiskOp::Open
                                    },
                                    inode: Some(dur_ino),
                                    dir_inode: Some(dir_ino),
                                    path: Some(child_path),
                                    old_path: None,
                                    write_off: None,
                                    write_len: None,
                                    staged_size,
                                    durable_size,
                                });
                            }
                            Some(_) => {}
                        }
                    }
                    for (name, &dur_ino) in &dur_entries {
                        if !old_staged.contains_key(name) {
                            let child_path = join_path(&dir_path, name);
                            let is_dir = self.inodes.get(&dur_ino).is_some_and(Inode::is_dir);
                            let (staged_size, durable_size) = self.file_sizes(dur_ino);
                            synthetic.push(SyntheticEvent {
                                op: if is_dir {
                                    SimDiskOp::Mkdir
                                } else {
                                    SimDiskOp::Open
                                },
                                inode: Some(dur_ino),
                                dir_inode: Some(dir_ino),
                                path: Some(child_path),
                                old_path: None,
                                write_off: None,
                                write_len: None,
                                staged_size,
                                durable_size,
                            });
                        }
                    }

                    synthetic.push(SyntheticEvent {
                        op: SimDiskOp::FsyncDir,
                        inode: Some(dir_ino),
                        dir_inode: Some(parent_ino),
                        path: Some(dir_path),
                        old_path: None,
                        write_off: None,
                        write_len: None,
                        staged_size: None,
                        durable_size: None,
                    });

                    if let Some(Inode::Dir(d)) = self.inodes.get_mut(&dir_ino) {
                        d.durable_entries = dur_entries.clone();
                    }
                }
            }

            // Enqueue durably reachable child directories.
            for (child_name, &child_ino) in &dur_entries {
                if self.inodes.get(&child_ino).is_some_and(Inode::is_dir) {
                    let parent_p = self.dir_canonical_path(dir_ino);
                    self.inode_paths
                        .insert(child_ino, join_path(&parent_p, child_name));
                    queue.insert(child_ino);
                }
            }
        }

        // Step 2: Recompute durably reachable file paths and promote unsynced file-op prefixes.
        let reachable_files = self.durable_reachable_files();
        for (file_ino, (parent_ino, file_path)) in reachable_files {
            let (old_staged_len, old_dur_len, ops) = match self.inodes.get(&file_ino) {
                Some(Inode::File(f)) if !f.unsynced_ops.is_empty() => (
                    f.staged_data.len() as u64,
                    f.durable_data.len() as u64,
                    f.unsynced_ops.clone(),
                ),
                _ => continue,
            };

            let m = rand_range_inclusive(&mut self.rng, 0, ops.len());
            let mut promoted = m > 0;
            let mut partial_write: Option<(u64, Vec<u8>)> = None;

            if m < ops.len() {
                if let UnsyncedFileOp::Write { offset, data } = &ops[m] {
                    if !data.is_empty() {
                        let cut = choose_partial_write_cut(&mut self.rng, *offset, data.len());
                        if cut > 0 {
                            partial_write = Some((*offset, data[..cut].to_vec()));
                            promoted = true;
                        }
                    }
                }
            }

            if !promoted {
                continue;
            }

            let new_dur_len = match self.inodes.get_mut(&file_ino) {
                Some(Inode::File(file)) => {
                    for op in &ops[..m] {
                        apply_file_op(&mut file.durable_data, op);
                    }
                    if let Some((off, slice)) = partial_write {
                        apply_write_slice(&mut file.durable_data, off, &slice);
                    }
                    file.durable_data.len() as u64
                }
                _ => continue,
            };

            if new_dur_len != old_staged_len {
                synthetic.push(SyntheticEvent {
                    op: SimDiskOp::Truncate,
                    inode: Some(file_ino),
                    dir_inode: Some(parent_ino),
                    path: Some(file_path.clone()),
                    old_path: None,
                    write_off: None,
                    write_len: Some(new_dur_len),
                    staged_size: Some(new_dur_len),
                    durable_size: Some(old_dur_len),
                });
            }
            synthetic.push(SyntheticEvent {
                op: SimDiskOp::Fsync,
                inode: Some(file_ino),
                dir_inode: Some(parent_ino),
                path: Some(file_path),
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: Some(new_dur_len),
                durable_size: Some(new_dur_len),
            });
        }

        synthetic
    }

    fn apply_sabotage_drop_durable_bytes(&mut self, max_bytes: u64) {
        if max_bytes == 0 {
            return;
        }
        let max_b = max_bytes as usize;
        let threshold = max_b.saturating_mul(2);
        let reachable_files = self.durable_reachable_files();

        // Truncate only durable files larger than `2 * max_bytes` (preserving small metadata
        // files without introducing any application-specific filename heuristics). If no file
        // exceeds the threshold, fall back to truncating the single largest non-empty file.
        let mut large_targets: Vec<InodeId> = Vec::new();
        let mut largest: Option<(usize, InodeId)> = None;
        for &file_ino in reachable_files.keys() {
            if let Some(Inode::File(file)) = self.inodes.get(&file_ino) {
                let len = file.durable_data.len();
                if len > threshold {
                    large_targets.push(file_ino);
                }
                if len > 0 && largest.is_none_or(|(best_len, _)| len > best_len) {
                    largest = Some((len, file_ino));
                }
            }
        }

        let targets: Vec<InodeId> = if !large_targets.is_empty() {
            large_targets
        } else if let Some((_, ino)) = largest {
            vec![ino]
        } else {
            Vec::new()
        };

        for file_ino in targets {
            if let Some(Inode::File(file)) = self.inodes.get_mut(&file_ino) {
                let len = file.durable_data.len();
                if len > 0 {
                    let drop_len = len.min(max_b);
                    file.durable_data.truncate(len - drop_len);
                }
            }
        }
    }

    fn durable_reachable_set(&self) -> BTreeSet<InodeId> {
        let mut reachable = BTreeSet::new();
        let mut stack = vec![ROOT_INODE];
        while let Some(ino) = stack.pop() {
            if !reachable.insert(ino) {
                continue;
            }
            if let Some(Inode::Dir(d)) = self.inodes.get(&ino) {
                for &child in d.durable_entries.values() {
                    if self.inodes.contains_key(&child) {
                        stack.push(child);
                    }
                }
            }
        }
        reachable
    }

    fn durable_reachable_files(&self) -> BTreeMap<InodeId, (InodeId, String)> {
        let mut out = BTreeMap::new();
        let mut visited = BTreeSet::new();
        let mut queue = BTreeSet::new();
        queue.insert((ROOT_INODE, String::new()));
        while let Some((dir_ino, dir_path)) = queue.pop_first() {
            if !visited.insert(dir_ino) {
                continue;
            }
            let Some(Inode::Dir(dir)) = self.inodes.get(&dir_ino) else {
                continue;
            };
            for (name, &child_ino) in &dir.durable_entries {
                let child_path = join_path(&dir_path, name);
                match self.inodes.get(&child_ino) {
                    Some(Inode::Dir(_)) => {
                        queue.insert((child_ino, child_path));
                    }
                    Some(Inode::File(_)) => {
                        out.entry(child_ino).or_insert((dir_ino, child_path));
                    }
                    None => {}
                }
            }
        }
        out
    }

    fn recompute_staged_nlinks(&mut self) {
        let mut counts: BTreeMap<InodeId, u32> = BTreeMap::new();
        for (&ino, node) in &self.inodes {
            if let Inode::Dir(d) = node {
                if ino == ROOT_INODE {
                    *counts.entry(ROOT_INODE).or_insert(0) += 2;
                }
                for &child in d.staged_entries.values() {
                    if let Some(Inode::Dir(_)) = self.inodes.get(&child) {
                        *counts.entry(ino).or_insert(0) += 1;
                        *counts.entry(child).or_insert(0) += 2;
                    } else {
                        *counts.entry(child).or_insert(0) += 1;
                    }
                }
            }
        }
        for (&ino, node) in &mut self.inodes {
            let n = counts.get(&ino).copied().unwrap_or(0);
            match node {
                Inode::File(f) => f.staged_nlink = n,
                Inode::Dir(d) => d.staged_nlink = n,
            }
        }
    }

    fn recompute_runtime_durable_nlinks(&mut self) {
        let mut counts: BTreeMap<InodeId, u32> = BTreeMap::new();
        for (&ino, node) in &self.inodes {
            if let Inode::Dir(d) = node {
                if ino == ROOT_INODE {
                    *counts.entry(ROOT_INODE).or_insert(0) += 2;
                }
                for &child in d.durable_entries.values() {
                    if let Some(Inode::Dir(_)) = self.inodes.get(&child) {
                        *counts.entry(ino).or_insert(0) += 1;
                        *counts.entry(child).or_insert(0) += 2;
                    } else {
                        *counts.entry(child).or_insert(0) += 1;
                    }
                }
            }
        }
        for (&ino, node) in &mut self.inodes {
            let n = counts.get(&ino).copied().unwrap_or(0);
            match node {
                Inode::File(f) => f.durable_nlink = n,
                Inode::Dir(d) => d.durable_nlink = n,
            }
        }
    }

    fn recompute_durable_nlinks_from_root(&mut self) {
        let reachable = self.durable_reachable_set();
        let mut counts: BTreeMap<InodeId, u32> = BTreeMap::new();
        counts.insert(ROOT_INODE, 2);
        for &ino in &reachable {
            if let Some(Inode::Dir(d)) = self.inodes.get(&ino) {
                for &child in d.durable_entries.values() {
                    if !reachable.contains(&child) {
                        continue;
                    }
                    if let Some(Inode::Dir(_)) = self.inodes.get(&child) {
                        *counts.entry(ino).or_insert(0) += 1;
                        *counts.entry(child).or_insert(0) += 2;
                    } else {
                        *counts.entry(child).or_insert(0) += 1;
                    }
                }
            }
        }
        for (&ino, node) in &mut self.inodes {
            let n = counts.get(&ino).copied().unwrap_or(0);
            match node {
                Inode::File(f) => f.durable_nlink = n,
                Inode::Dir(d) => d.durable_nlink = n,
            }
        }
    }

    fn rebuild_paths_from_staged(&mut self) {
        self.inode_paths.clear();
        self.inode_parents.clear();
        self.inode_paths.insert(ROOT_INODE, String::new());
        self.inode_parents.insert(ROOT_INODE, ROOT_INODE);
        let mut queue = BTreeSet::new();
        queue.insert((ROOT_INODE, String::new()));
        let mut visited = BTreeSet::new();
        while let Some((dir_ino, dir_path)) = queue.pop_first() {
            if !visited.insert(dir_ino) {
                continue;
            }
            let children: Vec<(String, InodeId)> = match self.inodes.get(&dir_ino) {
                Some(Inode::Dir(d)) => d
                    .staged_entries
                    .iter()
                    .map(|(k, &v)| (k.clone(), v))
                    .collect(),
                _ => continue,
            };
            for (name, child_ino) in children {
                let child_path = join_path(&dir_path, &name);
                self.inode_paths.insert(child_ino, child_path.clone());
                self.inode_parents.insert(child_ino, dir_ino);
                if self.inodes.get(&child_ino).is_some_and(Inode::is_dir) {
                    if let Some(Inode::Dir(cd)) = self.inodes.get_mut(&child_ino) {
                        cd.parent = dir_ino;
                    }
                    queue.insert((child_ino, child_path));
                }
            }
        }
    }

    fn maybe_reclaim_inode(&mut self, ino: InodeId) {
        if ino == ROOT_INODE {
            return;
        }
        let Some(inode) = self.inodes.get(&ino) else {
            return;
        };
        if inode.staged_nlink() != 0 || inode.durable_nlink() != 0 {
            return;
        }
        if self.ofds.values().any(|ofd| ofd.ino == ino) {
            return;
        }
        // Keep inodes still referenced in pending unsynced_dir_ops so UnsyncedPrefix
        // can cleanly promote an earlier Link even if a later Unlink dropped staged_nlink to 0.
        let referenced_in_unsynced = self.inodes.values().any(|node| match node {
            Inode::Dir(d) => d.unsynced_dir_ops.iter().any(|op| match op {
                UnsyncedDirOp::Link { ino: target, .. } => *target == ino,
                UnsyncedDirOp::Unlink { old_ino, .. } => *old_ino == ino,
                UnsyncedDirOp::Replace {
                    old_ino, new_ino, ..
                } => *old_ino == ino || *new_ino == ino,
            }),
            Inode::File(_) => false,
        });
        if referenced_in_unsynced {
            return;
        }
        self.inodes.remove(&ino);
        self.inode_paths.remove(&ino);
        self.inode_parents.remove(&ino);
    }
}

fn join_path(dir_path: &str, name: &str) -> String {
    if dir_path.is_empty() {
        name.to_owned()
    } else {
        format!("{dir_path}/{name}")
    }
}

fn apply_file_op(buf: &mut Vec<u8>, op: &UnsyncedFileOp) {
    match op {
        UnsyncedFileOp::Write { offset, data } => apply_write_slice(buf, *offset, data),
        UnsyncedFileOp::Truncate { len } => buf.resize(*len as usize, 0),
    }
}

fn apply_write_slice(buf: &mut Vec<u8>, offset: u64, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let start = offset as usize;
    let end = start + data.len();
    if end > buf.len() {
        buf.resize(end, 0);
    }
    buf[start..end].copy_from_slice(data);
}

fn choose_partial_write_cut(rng: &mut ChaCha8Rng, offset: u64, data_len: usize) -> usize {
    if data_len <= 1 {
        return data_len;
    }
    // 50% biased toward 512-byte sector boundaries, 50% uniform mid-frame byte cut in [1, data_len].
    let sector_mode = (rng.next_u64() & 1) == 0;
    if sector_mode {
        let first_boundary = 512 - (offset % 512);
        let mut candidates = Vec::new();
        let mut b = first_boundary;
        while b <= data_len as u64 {
            if b >= 1 {
                candidates.push(b as usize);
            }
            b += 512;
        }
        if !candidates.is_empty() {
            let idx = (rng.next_u64() as usize) % candidates.len();
            return candidates[idx];
        }
    }
    rand_range_inclusive(rng, 1, data_len)
}

fn rand_range_inclusive(rng: &mut ChaCha8Rng, lo: usize, hi: usize) -> usize {
    if lo >= hi {
        return lo;
    }
    let span = (hi - lo) as u64 + 1;
    lo + ((rng.next_u64() % span) as usize)
}

/// Derives a deterministic [`ChaCha8Rng`] from `(seed, node_id, discriminator)`.
pub fn derive_rng(seed: u64, node_id: &str, discriminator: u32) -> ChaCha8Rng {
    let mut hasher = Sha256::new();
    hasher.update(seed.to_le_bytes());
    hasher.update((node_id.len() as u32).to_le_bytes());
    hasher.update(node_id.as_bytes());
    hasher.update(discriminator.to_le_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    ChaCha8Rng::from_seed(digest)
}

/// Iterative glob matcher (`*` matches 0+ chars, `?` matches 1 char).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
