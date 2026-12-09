// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Standalone determinism, fault-injection, crash-policy, history-replay cross-check,
//! and loopback TCP control/subscription tests for `simdisk`.

use dst_schema::{
    CrashPolicy, DiskOpKind, DurableFileEntry, ErrorDirtyBehavior, InjectedErrno, ReleaseOrder,
    SimDiskCtrlCmd, SimDiskCtrlResp, SimDiskEventRecord, SimDiskFaultRule, SimDiskOp, SimDiskPhase,
};
use proptest::prelude::*;
use simdisk::model::{glob_match, NodeDiskState, SimDiskModel, ROOT_INODE};
use simdisk::server::{SimDiskServer, SimDiskServerConfig};
use simdisk::snapshot::{crash_snapshot_dir, durable_inventory, final_snapshot_dir, sha256_hex};
use simdisk::wire::{
    ClientRole, SimdiskReqHdr, SimdiskRespHdr, WireOpcode, SIMDISK_IO_AT_OFFSET, SIMDISK_LOCK_EX,
    SIMDISK_LOCK_NB, SIMDISK_O_APPEND, SIMDISK_O_CREAT, SIMDISK_O_EXCL, SIMDISK_O_RDONLY,
    SIMDISK_O_RDWR, SIMDISK_O_WRONLY, SIMDISK_RESP_HDR_LEN,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

// ============================================================================
// Loopback Test Harness Helpers
// ============================================================================

struct LoopbackServer {
    data_addr: SocketAddr,
    ctrl_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    _tmp: TempDir,
    history_path: std::path::PathBuf,
    snapshots_dir: std::path::PathBuf,
}

impl LoopbackServer {
    fn start(seed: u64) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let history_path = tmp.path().join("simdisk_history.jsonl");
        let snapshots_dir = tmp.path().join("snapshots");
        let ready_file = tmp.path().join("ready.json");

        let cfg = SimDiskServerConfig {
            data_addr: "127.0.0.1:0".parse().unwrap(),
            ctrl_addr: "127.0.0.1:0".parse().unwrap(),
            history_file: Some(history_path.clone()),
            snapshots_dir: snapshots_dir.clone(),
            seed,
            ready_file: Some(ready_file.clone()),
            seed_dir: None,
        };

        let mut server = SimDiskServer::bind(cfg).expect("bind server");
        let data_addr = server.data_local_addr();
        let ctrl_addr = server.ctrl_local_addr();

        assert!(ready_file.exists(), "ready file must be written on bind");

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            server.run_until(&stop_bg, 10).expect("server loop");
        });

        Self {
            data_addr,
            ctrl_addr,
            stop,
            handle: Some(handle),
            _tmp: tmp,
            history_path,
            snapshots_dir,
        }
    }

    fn read_history(&self) -> Vec<SimDiskEventRecord> {
        let content = fs::read_to_string(&self.history_path).unwrap_or_default();
        content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<SimDiskEventRecord>(l).expect("valid event JSONL"))
            .collect()
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct WireClient {
    stream: TcpStream,
    next_req_id: u64,
    pid: u32,
}

impl WireClient {
    fn connect_hello(
        addr: SocketAddr,
        node_id: &str,
        incarnation_id: u32,
        pid: u32,
        parent_pid: u32,
        role: ClientRole,
    ) -> Self {
        let stream = TcpStream::connect(addr).expect("connect data");
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut client = Self {
            stream,
            next_req_id: 1,
            pid,
        };
        let (resp, _) = client.rpc(
            WireOpcode::Hello,
            role as u32,
            parent_pid as i32,
            incarnation_id as i64,
            0,
            node_id.as_bytes(),
        );
        assert_eq!(resp.err_no, 0, "HELLO failed");
        client
    }

    fn send_req(
        &mut self,
        opcode: WireOpcode,
        flags: u32,
        fd_arg: i32,
        offset_arg: i64,
        reserved: u32,
        payload: &[u8],
    ) -> u64 {
        let req_id = self.next_req_id;
        self.next_req_id += 1;
        let hdr = SimdiskReqHdr::new(
            opcode,
            flags,
            req_id,
            self.pid,
            fd_arg,
            offset_arg,
            payload.len() as u32,
            reserved,
        );
        self.stream.write_all(&hdr.encode()).unwrap();
        if !payload.is_empty() {
            self.stream.write_all(payload).unwrap();
        }
        self.stream.flush().unwrap();
        req_id
    }

    fn recv_resp(&mut self) -> (SimdiskRespHdr, Vec<u8>) {
        let mut hdr_buf = [0u8; SIMDISK_RESP_HDR_LEN];
        self.stream.read_exact(&mut hdr_buf).unwrap();
        let resp = SimdiskRespHdr::decode(&hdr_buf).unwrap();
        let mut payload = vec![0u8; resp.payload_len as usize];
        if !payload.is_empty() {
            self.stream.read_exact(&mut payload).unwrap();
        }
        (resp, payload)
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
        let req_id = self.send_req(opcode, flags, fd_arg, offset_arg, reserved, payload);
        let (resp, data) = self.recv_resp();
        assert_eq!(resp.req_id, req_id);
        (resp, data)
    }
}

fn send_ctrl(addr: SocketAddr, cmd: &SimDiskCtrlCmd) -> SimDiskCtrlResp {
    let mut stream = TcpStream::connect(addr).expect("connect ctrl");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let line = serde_json::to_string(cmd).unwrap();
    writeln!(stream, "{line}").unwrap();
    stream.flush().unwrap();
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).unwrap();
    serde_json::from_str(&resp_line).expect("valid SimDiskCtrlResp")
}

// ============================================================================
// Miniature durability.rs History Replayer (Fixes #3 & #7 Verification)
// ============================================================================

struct HistoryReplayer {
    staged_dirs: BTreeMap<u64, BTreeMap<String, u64>>,
    durable_dirs: BTreeMap<u64, BTreeMap<String, u64>>,
    is_dir: BTreeSet<u64>,
    staged_size: BTreeMap<u64, u64>,
    durable_size: BTreeMap<u64, u64>,
}

impl HistoryReplayer {
    fn new() -> Self {
        let mut staged_dirs = BTreeMap::new();
        staged_dirs.insert(ROOT_INODE, BTreeMap::new());
        let mut durable_dirs = BTreeMap::new();
        durable_dirs.insert(ROOT_INODE, BTreeMap::new());
        let mut is_dir = BTreeSet::new();
        is_dir.insert(ROOT_INODE);
        Self {
            staged_dirs,
            durable_dirs,
            is_dir,
            staged_size: BTreeMap::new(),
            durable_size: BTreeMap::new(),
        }
    }

    fn leaf_name(path: &str) -> &str {
        path.rsplit('/').next().unwrap_or(path)
    }

    fn resolve_parent_dir(&self, path: &str) -> Option<u64> {
        let trimmed = path.trim_end_matches('/');
        let (parent, _) = match trimmed.rsplit_once('/') {
            Some(pair) => pair,
            None => return Some(ROOT_INODE),
        };
        let mut cur = ROOT_INODE;
        for comp in parent.split('/').filter(|c| !c.is_empty() && *c != ".") {
            cur = *self.staged_dirs.get(&cur)?.get(comp)?;
        }
        Some(cur)
    }

    fn apply_event(&mut self, ev: &SimDiskEventRecord) {
        if ev.phase == SimDiskPhase::Held {
            return;
        }
        if ev.phase == SimDiskPhase::Crash {
            // Reset staged view to durable view on crash.
            self.staged_dirs = self.durable_dirs.clone();
            self.staged_size = self.durable_size.clone();
            return;
        }
        if ev.phase != SimDiskPhase::Complete || ev.errno != 0 {
            return;
        }
        match ev.op {
            SimDiskOp::Open => {
                if let Some(ino) = ev.inode {
                    if let (Some(dir), Some(path)) = (ev.dir_inode, ev.path.as_deref()) {
                        if !path.is_empty() && !self.is_dir.contains(&ino) {
                            self.staged_dirs
                                .entry(dir)
                                .or_default()
                                .insert(Self::leaf_name(path).to_owned(), ino);
                        }
                    }
                    if let Some(sz) = ev.staged_size {
                        self.staged_size.insert(ino, sz);
                    }
                    if let Some(dsz) = ev.durable_size {
                        self.durable_size.entry(ino).or_insert(dsz);
                    }
                }
            }
            SimDiskOp::Mkdir => {
                if let (Some(ino), Some(dir), Some(path)) =
                    (ev.inode, ev.dir_inode, ev.path.as_deref())
                {
                    self.is_dir.insert(ino);
                    self.staged_dirs.entry(ino).or_default();
                    self.durable_dirs.entry(ino).or_default();
                    self.staged_dirs
                        .entry(dir)
                        .or_default()
                        .insert(Self::leaf_name(path).to_owned(), ino);
                }
            }
            SimDiskOp::Write | SimDiskOp::Pwrite | SimDiskOp::Truncate | SimDiskOp::Ftruncate => {
                if let (Some(ino), Some(sz)) = (ev.inode, ev.staged_size) {
                    self.staged_size.insert(ino, sz);
                }
            }
            SimDiskOp::Fsync | SimDiskOp::Fdatasync => {
                if let Some(ino) = ev.inode {
                    let sz = ev
                        .durable_size
                        .or(ev.staged_size)
                        .or_else(|| self.staged_size.get(&ino).copied())
                        .unwrap_or(0);
                    self.durable_size.insert(ino, sz);
                }
            }
            SimDiskOp::FsyncDir => {
                // Fix #3: synced dir is event.inode (event.dir_inode is parent).
                if let Some(dir_ino) = ev.inode {
                    let staged = self.staged_dirs.get(&dir_ino).cloned().unwrap_or_default();
                    self.durable_dirs.insert(dir_ino, staged);
                }
            }
            SimDiskOp::Unlink | SimDiskOp::Rmdir => {
                if let (Some(dir), Some(path)) = (ev.dir_inode, ev.path.as_deref()) {
                    if let Some(entries) = self.staged_dirs.get_mut(&dir) {
                        entries.remove(Self::leaf_name(path));
                    }
                }
            }
            SimDiskOp::Rename => {
                if let (Some(ino), Some(dst_dir), Some(new_p), Some(old_p)) = (
                    ev.inode,
                    ev.dir_inode,
                    ev.path.as_deref(),
                    ev.old_path.as_deref(),
                ) {
                    if let Some(src_dir) = self.resolve_parent_dir(old_p) {
                        if let Some(src_entries) = self.staged_dirs.get_mut(&src_dir) {
                            src_entries.remove(Self::leaf_name(old_p));
                        }
                    }
                    self.staged_dirs
                        .entry(dst_dir)
                        .or_default()
                        .insert(Self::leaf_name(new_p).to_owned(), ino);
                }
            }
            SimDiskOp::Read
            | SimDiskOp::Stat
            | SimDiskOp::Fstat
            | SimDiskOp::Readdir
            | SimDiskOp::Access
            | SimDiskOp::Crash
            | SimDiskOp::FinalSnapshot => {}
        }
    }

    fn durable_file_map(&self) -> BTreeMap<String, (u64, u64)> {
        let mut out = BTreeMap::new();
        let mut visited = BTreeSet::new();
        self.walk_durable(ROOT_INODE, "", &mut visited, &mut out);
        out
    }

    fn walk_durable(
        &self,
        dir_ino: u64,
        prefix: &str,
        visited: &mut BTreeSet<u64>,
        out: &mut BTreeMap<String, (u64, u64)>,
    ) {
        if !visited.insert(dir_ino) {
            return;
        }
        let Some(entries) = self.durable_dirs.get(&dir_ino) else {
            return;
        };
        for (name, &child_ino) in entries {
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if self.is_dir.contains(&child_ino) {
                self.walk_durable(child_ino, &rel, visited, out);
            } else {
                let size = self.durable_size.get(&child_ino).copied().unwrap_or(0);
                out.insert(rel, (child_ino, size));
            }
        }
    }
}

fn durable_entries_to_map(entries: &[DurableFileEntry]) -> BTreeMap<String, (u64, u64)> {
    entries
        .iter()
        .map(|e| (e.path.clone(), (e.inode, e.size)))
        .collect()
}

// ============================================================================
// Unit Tests: Model Semantics, Isolation, Edge Cases & Crash Policies
// ============================================================================

#[test]
fn per_node_isolation() {
    let mut model = SimDiskModel::new(42);
    {
        let n1 = model.node_mut("n1");
        n1.open(1, 3, "seg.dat", SIMDISK_O_RDWR | SIMDISK_O_CREAT, 0o644)
            .unwrap();
        n1.write(1, 3, b"node-one", 0, false, None).unwrap();
        n1.sync_fd(1, 3).unwrap();
        n1.open(1, 4, "", SIMDISK_O_RDONLY, 0).unwrap();
        n1.sync_fd(1, 4).unwrap();
        n1.flock(1, 3, SIMDISK_LOCK_EX | SIMDISK_LOCK_NB).unwrap();
    }
    {
        let n2 = model.node_mut("n2");
        assert_eq!(n2.stat_path("seg.dat"), Err(libc::ENOENT));
        n2.open(1, 3, "seg.dat", SIMDISK_O_RDWR | SIMDISK_O_CREAT, 0o644)
            .unwrap();
        n2.flock(1, 3, SIMDISK_LOCK_EX | SIMDISK_LOCK_NB).unwrap();
        n2.write(1, 3, b"node-two", 0, false, None).unwrap();
        n2.sync_fd(1, 3).unwrap();
        n2.open(1, 4, "", SIMDISK_O_RDONLY, 0).unwrap();
        n2.sync_fd(1, 4).unwrap();
    }
    // Crash n1 with Drop and confirm n2 is untouched.
    model.node_mut("n1").crash_policy = CrashPolicy::Drop;
    model.node_mut("n1").apply_crash();
    let n2_inv = durable_inventory(model.node("n2").unwrap());
    assert_eq!(n2_inv.len(), 1);
    assert_eq!(n2_inv[0].sha256, sha256_hex(b"node-two"));
}

#[test]
fn open_across_rename_and_unlink() {
    let mut n = NodeDiskState::new("n1".to_owned(), 7);
    let o1 = n
        .open(10, 3, "alpha.tmp", SIMDISK_O_RDWR | SIMDISK_O_CREAT, 0o644)
        .unwrap();
    n.write(10, 3, b"hello", 0, false, None).unwrap();

    // Rename while fd 3 is open.
    n.rename("alpha.tmp", "alpha.dat", 0).unwrap();
    assert_eq!(n.stat_path("alpha.tmp"), Err(libc::ENOENT));
    assert_eq!(n.stat_path("alpha.dat").unwrap().ino, o1.ino);

    // Continue writing on fd 3 after rename.
    n.write(10, 3, b"-world", 0, false, None).unwrap();
    let (data, _) = n.read(10, 3, 64, 0, true).unwrap();
    assert_eq!(data, b"hello-world");

    // Unlink while fd 3 is open; fd 3 remains readable/writable/syncable.
    n.unlink("alpha.dat").unwrap();
    assert_eq!(n.stat_path("alpha.dat"), Err(libc::ENOENT));
    let st = n.fstat(10, 3).unwrap();
    assert_eq!(st.ino, o1.ino);
    assert_eq!(st.nlink, 0);
    assert_eq!(st.size, 11);
    n.write(10, 3, b"!", 0, false, None).unwrap();
    n.sync_fd(10, 3).unwrap();
    let (data2, _) = n.read(10, 3, 64, 0, true).unwrap();
    assert_eq!(data2, b"hello-world!");
    n.close(10, 3).unwrap();
}

#[test]
fn o_creat_o_excl_and_dir_errors() {
    let mut n = NodeDiskState::new("n1".to_owned(), 1);
    n.open(
        1,
        3,
        "unique.bin",
        SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_EXCL,
        0o644,
    )
    .unwrap();
    assert_eq!(
        n.open(
            1,
            4,
            "unique.bin",
            SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_EXCL,
            0o644,
        ),
        Err(libc::EEXIST)
    );
    n.mkdir("sub", 0o755).unwrap();
    assert_eq!(
        n.open(
            1,
            4,
            "sub",
            SIMDISK_O_RDONLY | SIMDISK_O_CREAT | SIMDISK_O_EXCL,
            0o644,
        ),
        Err(libc::EEXIST)
    );
    assert_eq!(
        n.open(1, 4, "sub", SIMDISK_O_WRONLY, 0o644),
        Err(libc::EISDIR)
    );
    assert_eq!(n.unlink("sub"), Err(libc::EISDIR));
    assert_eq!(n.rmdir("unique.bin"), Err(libc::ENOTDIR));
}

#[test]
fn strict_posix_fsync_file_vs_dir_separation() {
    let mut n = NodeDiskState::new("n1".to_owned(), 11);
    // Case A: fsync(file) WITHOUT fsync(dir) -> lost on Drop crash.
    n.open(
        1,
        3,
        "unlinked_dir.dat",
        SIMDISK_O_RDWR | SIMDISK_O_CREAT,
        0o644,
    )
    .unwrap();
    n.write(1, 3, b"payload", 0, false, None).unwrap();
    n.sync_fd(1, 3).unwrap();
    n.crash_policy = CrashPolicy::Drop;
    n.apply_crash();
    assert!(durable_inventory(&n).is_empty());

    // Case B: fsync(dir) WITHOUT fsync(file) -> file exists durably with 0 bytes!
    n.open(
        2,
        3,
        "empty_durable.dat",
        SIMDISK_O_RDWR | SIMDISK_O_CREAT,
        0o644,
    )
    .unwrap();
    n.write(2, 3, b"unsynced-bytes", 0, false, None).unwrap();
    n.open(2, 4, "", SIMDISK_O_RDONLY, 0).unwrap();
    n.sync_fd(2, 4).unwrap();
    n.apply_crash();
    let inv = durable_inventory(&n);
    assert_eq!(inv.len(), 1);
    assert_eq!(inv[0].path, "empty_durable.dat");
    assert_eq!(inv[0].size, 0);
}

#[test]
fn retain_dirty_vs_discard_dirty_pages_and_short_write() {
    let mut n = NodeDiskState::new("n1".to_owned(), 99);
    n.open(1, 3, "journal.bin", SIMDISK_O_RDWR | SIMDISK_O_CREAT, 0o644)
        .unwrap();
    // Short write caps to 5 bytes and advances offset by 5.
    let w = n
        .write(1, 3, b"0123456789abcdef", 0, false, Some(5))
        .unwrap();
    assert_eq!(w.written, 5);
    assert_eq!(w.staged_size, 5);
    let w2 = n.write(1, 3, b"567", 0, false, None).unwrap();
    assert_eq!(w2.offset, 5);
    assert_eq!(w2.staged_size, 8);

    // Failed fsync with RetainDirty keeps staged_data = "01234567".
    let f1 = n
        .fail_sync_fd(1, 3, ErrorDirtyBehavior::RetainDirty)
        .unwrap();
    assert_eq!(f1.staged_size, Some(8));
    assert_eq!(f1.durable_size, Some(0));
    let s1 = n.sync_fd(1, 3).unwrap();
    assert_eq!(s1.durable_size, Some(8));

    // Append more, fail fsync with DiscardDirtyPages -> reverts staged back to 8 bytes!
    n.write(1, 3, b"EXTRA", 0, false, None).unwrap();
    let f2 = n
        .fail_sync_fd(1, 3, ErrorDirtyBehavior::DiscardDirtyPages)
        .unwrap();
    assert_eq!(f2.staged_size, Some(8));
    assert_eq!(f2.durable_size, Some(8));
    let s2 = n.sync_fd(1, 3).unwrap();
    assert_eq!(s2.durable_size, Some(8));
    let (data, _) = n.read(1, 3, 64, 0, true).unwrap();
    assert_eq!(data, b"01234567");
}

#[test]
fn sabotage_drop_durable_bytes_truncates_durable_tail() {
    let mut n = NodeDiskState::new("n1".to_owned(), 5);
    n.open(1, 3, "seg.dat", SIMDISK_O_RDWR | SIMDISK_O_CREAT, 0o644)
        .unwrap();
    n.write(1, 3, b"0123456789abcdefghij", 0, false, None)
        .unwrap();
    n.sync_fd(1, 3).unwrap();
    n.open(1, 4, "", SIMDISK_O_RDONLY, 0).unwrap();
    n.sync_fd(1, 4).unwrap();

    n.crash_policy = CrashPolicy::SabotageDropDurableBytes { max_bytes: 6 };
    n.apply_crash();
    let inv = durable_inventory(&n);
    assert_eq!(inv.len(), 1);
    assert_eq!(inv[0].size, 14);
    assert_eq!(inv[0].sha256, sha256_hex(b"0123456789abcd"));
}

#[test]
fn glob_match_patterns() {
    assert!(glob_match("*", ""));
    assert!(glob_match("*", "sub/file.bin"));
    assert!(glob_match("*.bin", "sub/file.bin"));
    assert!(!glob_match("*.bin", "sub/file.tmp"));
    assert!(glob_match("sub/?at", "sub/dat"));
    assert!(!glob_match("sub/?at", "sub/data"));
    assert!(glob_match("*meta*", "dir/index.meta.tmp"));
}

// ============================================================================
// Loopback Server Tests: Subscribe, Faults, Holds, FsyncDir, FenceCrash, Fork
// ============================================================================

#[test]
fn server_fdatasync_dir_maps_to_fsync_dir_and_fault_rule() {
    let srv = LoopbackServer::start(123);

    // Subscribe on control port.
    let mut sub_stream = TcpStream::connect(srv.ctrl_addr).unwrap();
    sub_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    writeln!(
        sub_stream,
        "{}",
        serde_json::to_string(&SimDiskCtrlCmd::Subscribe).unwrap()
    )
    .unwrap();
    sub_stream.flush().unwrap();
    let mut sub_reader = BufReader::new(sub_stream);
    let mut ack_line = String::new();
    sub_reader.read_line(&mut ack_line).unwrap();
    let ack: SimDiskCtrlResp = serde_json::from_str(&ack_line).unwrap();
    assert!(ack.ok);

    let mut worker =
        WireClient::connect_hello(srv.data_addr, "n1", 1, 500, 0, ClientRole::RpcWorker);

    // Create subdir "data_dir" and open it read-only.
    let (r, _) = worker.rpc(WireOpcode::Mkdir, 0, 0, 0, 0o755, b"data_dir");
    assert_eq!(r.err_no, 0);
    let subdir_ino = r.inode;
    let (r, _) = worker.rpc(WireOpcode::Open, SIMDISK_O_RDONLY, 10, 0, 0, b"data_dir");
    assert_eq!(r.err_no, 0);
    assert_eq!(r.reserved, 1);

    // Install FsyncDir EIO rule matching "*dir" with max_hits=1.
    let resp = send_ctrl(
        srv.ctrl_addr,
        &SimDiskCtrlCmd::SetFault {
            node_id: "n1".to_owned(),
            rule: SimDiskFaultRule {
                rule_id: 1,
                ops: vec![DiskOpKind::FsyncDir],
                path_glob: "*dir".to_owned(),
                skip_hits: 0,
                max_hits: Some(1),
                hold: false,
                delay_min_us: None,
                delay_max_us: None,
                fail_errno: Some(InjectedErrno::Eio),
                error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                short_write_bytes: None,
                rng_seed: Some(1),
            },
        },
    );
    assert!(resp.ok);

    // First fdatasync(dir_fd) hits EIO via FsyncDir rule!
    let (r, _) = worker.rpc(WireOpcode::Fdatasync, 0, 10, 0, 0, &[]);
    assert_eq!(r.err_no, libc::EIO);

    // Second fdatasync(dir_fd) succeeds (max_hits=1 exhausted).
    let (r, _) = worker.rpc(WireOpcode::Fdatasync, 0, 10, 0, 0, &[]);
    assert_eq!(r.err_no, 0);

    // Drain streamed events from subscriber and verify fsync_dir fields (Fix #3 & #14).
    let mut streamed = Vec::new();
    for _ in 0..4 {
        let mut line = String::new();
        sub_reader.read_line(&mut line).unwrap();
        streamed.push(serde_json::from_str::<SimDiskEventRecord>(&line).unwrap());
    }
    assert_eq!(streamed[0].op, SimDiskOp::Mkdir);
    assert_eq!(streamed[1].op, SimDiskOp::Open);
    assert_eq!(streamed[2].op, SimDiskOp::FsyncDir);
    assert_eq!(streamed[2].inode, Some(subdir_ino));
    assert_eq!(streamed[2].dir_inode, Some(ROOT_INODE));
    assert_eq!(streamed[2].errno, libc::EIO);
    assert_eq!(streamed[3].op, SimDiskOp::FsyncDir);
    assert_eq!(streamed[3].inode, Some(subdir_ino));
    assert_eq!(streamed[3].dir_inode, Some(ROOT_INODE));
    assert_eq!(streamed[3].errno, 0);
}

#[test]
fn server_hold_subscribe_land_crash_and_idempotent_fence_crash() {
    let srv = LoopbackServer::start(77);

    // Open subscriber before workload.
    let mut sub_stream = TcpStream::connect(srv.ctrl_addr).unwrap();
    sub_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    writeln!(
        sub_stream,
        "{}",
        serde_json::to_string(&SimDiskCtrlCmd::Subscribe).unwrap()
    )
    .unwrap();
    sub_stream.flush().unwrap();
    let mut sub_reader = BufReader::new(sub_stream);
    let mut line = String::new();
    sub_reader.read_line(&mut line).unwrap();
    assert!(serde_json::from_str::<SimDiskCtrlResp>(&line).unwrap().ok);

    // Connect primary sentinel + worker for incarnation 1.
    let sentinel =
        WireClient::connect_hello(srv.data_addr, "n1", 1, 1000, 0, ClientRole::PrimarySentinel);
    let mut worker =
        WireClient::connect_hello(srv.data_addr, "n1", 1, 1000, 0, ClientRole::RpcWorker);

    // Create file and sync root dir so directory entry is durable.
    let (r, _) = worker.rpc(
        WireOpcode::Open,
        SIMDISK_O_RDWR | SIMDISK_O_CREAT,
        3,
        0,
        0o644,
        b"item.dat",
    );
    assert_eq!(r.err_no, 0);
    let (r, _) = worker.rpc(WireOpcode::Open, SIMDISK_O_RDONLY, 4, 0, 0, b"");
    assert_eq!(r.err_no, 0);
    let (r, _) = worker.rpc(WireOpcode::Fsync, 0, 4, 0, 0, &[]);
    assert_eq!(r.err_no, 0);
    let (r, _) = worker.rpc(WireOpcode::Write, 0, 3, 0, 0, b"landed-data");
    assert_eq!(r.err_no, 0);

    // Hold fdatasync on item.dat.
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::SetFault {
                node_id: "n1".to_owned(),
                rule: SimDiskFaultRule {
                    rule_id: 9,
                    ops: vec![DiskOpKind::Fdatasync],
                    path_glob: "*.dat".to_owned(),
                    skip_hits: 0,
                    max_hits: None,
                    hold: true,
                    delay_min_us: None,
                    delay_max_us: None,
                    fail_errno: None,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: None,
                    rng_seed: None,
                },
            },
        )
        .ok
    );

    // Send FDATASYNC without blocking on reply — it will enter Held state.
    let _req_id = worker.send_req(WireOpcode::Fdatasync, 0, 3, 0, 0, &[]);

    // Wait for Held event over subscribe stream!
    let mut saw_held = false;
    for _ in 0..10 {
        line.clear();
        sub_reader.read_line(&mut line).unwrap();
        let ev: SimDiskEventRecord = serde_json::from_str(&line).unwrap();
        if ev.phase == SimDiskPhase::Held && ev.op == SimDiskOp::Fdatasync {
            saw_held = true;
            break;
        }
    }
    assert!(saw_held, "subscriber must observe Held event immediately");

    // Set crash policy to Land synchronously before dropping sentinel.
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::SetCrashPolicy {
                node_id: "n1".to_owned(),
                policy: CrashPolicy::Land,
                seed: Some(42),
            },
        )
        .ok
    );

    // Drop sentinel (triggers crash 1) and then call FenceCrash (must be idempotent!).
    drop(sentinel);
    drop(worker);

    // Read events until Crash arrives on subscriber.
    let mut saw_landed_complete = false;
    let mut crash_ev: Option<SimDiskEventRecord> = None;
    for _ in 0..10 {
        line.clear();
        sub_reader.read_line(&mut line).unwrap();
        let ev: SimDiskEventRecord = serde_json::from_str(&line).unwrap();
        if ev.phase == SimDiskPhase::Complete && ev.op == SimDiskOp::Fdatasync {
            saw_landed_complete = true;
        }
        if ev.phase == SimDiskPhase::Crash {
            crash_ev = Some(ev);
            break;
        }
    }
    assert!(
        saw_landed_complete,
        "Land must emit explicit Complete event before Crash (Fix #3)"
    );
    let crash_ev = crash_ev.expect("crash event");
    assert_eq!(crash_ev.crash_id, Some(1));
    assert_eq!(crash_ev.crash_policy, Some(CrashPolicy::Land));
    let files = crash_ev.durable_files.as_ref().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "item.dat");
    assert_eq!(files[0].size, 11);
    assert_eq!(files[0].sha256, sha256_hex(b"landed-data"));

    // Snapshot file on disk must match exact bytes.
    let snap_file = crash_snapshot_dir(&srv.snapshots_dir, "n1", 1).join("item.dat");
    assert_eq!(fs::read(snap_file).unwrap(), b"landed-data");

    // FenceCrash for same incarnation 1 must be idempotent and return crash_id = 1.
    let fence = send_ctrl(
        srv.ctrl_addr,
        &SimDiskCtrlCmd::FenceCrash {
            node_id: "n1".to_owned(),
            incarnation_id: 1,
        },
    );
    assert!(fence.ok);
    assert_eq!(fence.crash_id, Some(1));

    // Finalize writes snapshots/n1/final/.
    assert!(send_ctrl(srv.ctrl_addr, &SimDiskCtrlCmd::Finalize).ok);
    let final_file = final_snapshot_dir(&srv.snapshots_dir, "n1").join("item.dat");
    assert_eq!(fs::read(final_file).unwrap(), b"landed-data");

    // Verify full history file replays identically to crash_1 durable_files!
    let history = srv.read_history();
    let mut replayer = HistoryReplayer::new();
    for ev in &history {
        if ev.phase == SimDiskPhase::Crash {
            assert_eq!(
                replayer.durable_file_map(),
                durable_entries_to_map(ev.durable_files.as_ref().unwrap())
            );
        }
        replayer.apply_event(ev);
    }
}

#[test]
fn server_release_holds_lifo_and_fork_child_fd_isolation() {
    let srv = LoopbackServer::start(314);
    let _sentinel =
        WireClient::connect_hello(srv.data_addr, "n1", 1, 2000, 0, ClientRole::PrimarySentinel);
    let mut w1 = WireClient::connect_hello(srv.data_addr, "n1", 1, 2000, 0, ClientRole::RpcWorker);
    let mut w2 = WireClient::connect_hello(srv.data_addr, "n1", 1, 2000, 0, ClientRole::RpcWorker);

    // Create file with O_APPEND and lock it.
    let (r, _) = w1.rpc(
        WireOpcode::Open,
        SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_APPEND,
        3,
        0,
        0o644,
        b"log.bin",
    );
    assert_eq!(r.err_no, 0);
    let (r, _) = w1.rpc(
        WireOpcode::Flock,
        SIMDISK_LOCK_EX | SIMDISK_LOCK_NB,
        3,
        0,
        0,
        &[],
    );
    assert_eq!(r.err_no, 0);

    // Fork child connects, closes fd 3, and exits — parent's fd 3 & flock MUST remain alive,
    // and node MUST NOT crash!
    {
        let mut child = WireClient::connect_hello(
            srv.data_addr,
            "n1",
            1,
            2001,
            2000,
            ClientRole::ForkChildRpcWorker,
        );
        let (r, _) = child.rpc(WireOpcode::Close, 0, 3, 0, 0, &[]);
        assert_eq!(r.err_no, 0);
    }
    // Give server a moment to process child EOF, then verify parent lock still blocks new OFD.
    let (r, _) = w1.rpc(WireOpcode::Open, SIMDISK_O_RDWR, 4, 0, 0, b"log.bin");
    assert_eq!(r.err_no, 0);
    let (r, _) = w1.rpc(
        WireOpcode::Flock,
        SIMDISK_LOCK_EX | SIMDISK_LOCK_NB,
        4,
        0,
        0,
        &[],
    );
    assert_eq!(r.err_no, libc::EWOULDBLOCK);

    // Hold writes on log.bin, submit "AAA" then "BBB", and release in LIFO order -> "BBBAAA"!
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::SetFault {
                node_id: "n1".to_owned(),
                rule: SimDiskFaultRule {
                    rule_id: 2,
                    ops: vec![DiskOpKind::Write],
                    path_glob: "log.bin".to_owned(),
                    skip_hits: 0,
                    max_hits: None,
                    hold: true,
                    delay_min_us: None,
                    delay_max_us: None,
                    fail_errno: None,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: None,
                    rng_seed: None,
                },
            },
        )
        .ok
    );

    let req1 = w1.send_req(WireOpcode::Write, 0, 3, 0, 0, b"AAA");
    // Wait briefly so req1 arrives at server before req2.
    thread::sleep(Duration::from_millis(20));
    let req2 = w2.send_req(WireOpcode::Write, 0, 3, 0, 0, b"BBB");
    thread::sleep(Duration::from_millis(20));

    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::ReleaseHolds {
                node_id: "n1".to_owned(),
                rule_id: Some(2),
                order: ReleaseOrder::Lifo,
                seed: None,
            },
        )
        .ok
    );

    let (r1, _) = w1.recv_resp();
    let (r2, _) = w2.recv_resp();
    assert_eq!(r1.req_id, req1);
    assert_eq!(r2.req_id, req2);
    assert_eq!(r1.err_no, 0);
    assert_eq!(r2.err_no, 0);

    let (r, bytes) = w1.rpc(WireOpcode::Pread, SIMDISK_IO_AT_OFFSET, 3, 0, 16, &[]);
    assert_eq!(r.err_no, 0);
    assert_eq!(bytes, b"BBBAAA");

    // Verify zero Crash events were logged despite child EOF.
    let history = srv.read_history();
    assert!(!history.iter().any(|e| e.phase == SimDiskPhase::Crash));
}

#[test]
fn server_fence_crash_before_sentinel_eof_is_idempotent() {
    let srv = LoopbackServer::start(999);
    let sentinel =
        WireClient::connect_hello(srv.data_addr, "n1", 1, 3000, 0, ClientRole::PrimarySentinel);
    // Call FenceCrash BEFORE sentinel closes.
    let f1 = send_ctrl(
        srv.ctrl_addr,
        &SimDiskCtrlCmd::FenceCrash {
            node_id: "n1".to_owned(),
            incarnation_id: 1,
        },
    );
    assert!(f1.ok);
    assert_eq!(f1.crash_id, Some(1));

    // Now drop sentinel — must NOT emit a second crash!
    drop(sentinel);
    thread::sleep(Duration::from_millis(40));
    assert!(send_ctrl(srv.ctrl_addr, &SimDiskCtrlCmd::Finalize).ok);

    let crashes: Vec<_> = srv
        .read_history()
        .into_iter()
        .filter(|e| e.phase == SimDiskPhase::Crash)
        .collect();
    assert_eq!(crashes.len(), 1);
    assert_eq!(crashes[0].crash_id, Some(1));
}

#[test]
fn server_disk_delay_completes_after_deadline() {
    let srv = LoopbackServer::start(55);
    let mut worker =
        WireClient::connect_hello(srv.data_addr, "n1", 1, 4000, 0, ClientRole::RpcWorker);
    let (r, _) = worker.rpc(
        WireOpcode::Open,
        SIMDISK_O_RDWR | SIMDISK_O_CREAT,
        3,
        0,
        0o644,
        b"slow.bin",
    );
    assert_eq!(r.err_no, 0);

    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::SetFault {
                node_id: "n1".to_owned(),
                rule: SimDiskFaultRule {
                    rule_id: 11,
                    ops: vec![DiskOpKind::Write],
                    path_glob: "slow.bin".to_owned(),
                    skip_hits: 0,
                    max_hits: Some(1),
                    hold: false,
                    delay_min_us: Some(25_000),
                    delay_max_us: Some(25_000),
                    fail_errno: None,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: None,
                    rng_seed: Some(7),
                },
            },
        )
        .ok
    );

    let (r, _) = worker.rpc(WireOpcode::Write, 0, 3, 0, 0, b"delayed");
    assert_eq!(r.err_no, 0);
    assert_eq!(r.ret_val, 7);

    let hist = srv.read_history();
    let w_ev = hist
        .iter()
        .find(|e| e.op == SimDiskOp::Write && e.phase == SimDiskPhase::Complete)
        .expect("write event");
    assert!(w_ev.t_us >= w_ev.submit_us + 20_000);
}

#[test]
fn server_enospc_discard_dirty_short_write_clear_faults_and_seeded_shuffle() {
    let srv = LoopbackServer::start(2026);
    let mut w = WireClient::connect_hello(srv.data_addr, "n1", 1, 5000, 0, ClientRole::RpcWorker);

    let (r, _) = w.rpc(
        WireOpcode::Open,
        SIMDISK_O_RDWR | SIMDISK_O_CREAT,
        3,
        0,
        0o644,
        b"buf.bin",
    );
    assert_eq!(r.err_no, 0);

    // 1. Short write rule via TCP.
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::SetFault {
                node_id: "n1".to_owned(),
                rule: SimDiskFaultRule {
                    rule_id: 21,
                    ops: vec![DiskOpKind::Write],
                    path_glob: "buf.bin".to_owned(),
                    skip_hits: 0,
                    max_hits: Some(1),
                    hold: false,
                    delay_min_us: None,
                    delay_max_us: None,
                    fail_errno: None,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: Some(4),
                    rng_seed: None,
                },
            },
        )
        .ok
    );

    let (r, _) = w.rpc(WireOpcode::Write, 0, 3, 0, 0, b"0123456789");
    assert_eq!(r.err_no, 0);
    assert_eq!(r.ret_val, 4);

    // 2. ENOSPC with DiscardDirtyPages on fsync drops the 4 unsynced bytes.
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::SetFault {
                node_id: "n1".to_owned(),
                rule: SimDiskFaultRule {
                    rule_id: 22,
                    ops: vec![DiskOpKind::Fsync],
                    path_glob: "buf.bin".to_owned(),
                    skip_hits: 0,
                    max_hits: None,
                    hold: false,
                    delay_min_us: None,
                    delay_max_us: None,
                    fail_errno: Some(InjectedErrno::Enospc),
                    error_dirty_behavior: ErrorDirtyBehavior::DiscardDirtyPages,
                    short_write_bytes: None,
                    rng_seed: None,
                },
            },
        )
        .ok
    );

    let (r, _) = w.rpc(WireOpcode::Fsync, 0, 3, 0, 0, &[]);
    assert_eq!(r.err_no, libc::ENOSPC);

    // ClearFaults removes ENOSPC; subsequent fsync succeeds with 0 bytes!
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::ClearFaults {
                node_id: "n1".to_owned(),
            },
        )
        .ok
    );
    let (r, _) = w.rpc(WireOpcode::Fsync, 0, 3, 0, 0, &[]);
    assert_eq!(r.err_no, 0);
    let (r, bytes) = w.rpc(WireOpcode::Pread, SIMDISK_IO_AT_OFFSET, 3, 0, 16, &[]);
    assert_eq!(r.err_no, 0);
    assert!(bytes.is_empty());

    // 3. SeededShuffle hold release works cleanly.
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::SetFault {
                node_id: "n1".to_owned(),
                rule: SimDiskFaultRule {
                    rule_id: 23,
                    ops: vec![DiskOpKind::Pwrite],
                    path_glob: "buf.bin".to_owned(),
                    skip_hits: 0,
                    max_hits: None,
                    hold: true,
                    delay_min_us: None,
                    delay_max_us: None,
                    fail_errno: None,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: None,
                    rng_seed: None,
                },
            },
        )
        .ok
    );
    let mut w2 = WireClient::connect_hello(srv.data_addr, "n1", 1, 5000, 0, ClientRole::RpcWorker);
    let _ = w.send_req(WireOpcode::Write, SIMDISK_IO_AT_OFFSET, 3, 0, 0, b"AA");
    let _ = w2.send_req(WireOpcode::Write, SIMDISK_IO_AT_OFFSET, 3, 2, 0, b"BB");
    thread::sleep(Duration::from_millis(20));
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::ReleaseHolds {
                node_id: "n1".to_owned(),
                rule_id: Some(23),
                order: ReleaseOrder::SeededShuffle,
                seed: Some(99),
            },
        )
        .ok
    );
    assert_eq!(w.recv_resp().0.err_no, 0);
    assert_eq!(w2.recv_resp().0.err_no, 0);
    let (r, bytes) = w.rpc(WireOpcode::Pread, SIMDISK_IO_AT_OFFSET, 3, 0, 8, &[]);
    assert_eq!(r.err_no, 0);
    assert_eq!(bytes, b"AABB");
}

#[test]
fn simdisk_server_binary_ready_file_and_clean_sigterm() {
    let tmp = TempDir::new().unwrap();
    let ready_file = tmp.path().join("ready.json");
    let history_file = tmp.path().join("simdisk_history.jsonl");
    let snapshots_dir = tmp.path().join("snapshots");

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_simdisk_server"))
        .arg("--data-addr")
        .arg("127.0.0.1:0")
        .arg("--ctrl-addr")
        .arg("127.0.0.1:0")
        .arg("--history-file")
        .arg(&history_file)
        .arg("--snapshots-dir")
        .arg(&snapshots_dir)
        .arg("--seed")
        .arg("7")
        .arg("--ready-file")
        .arg(&ready_file)
        .spawn()
        .expect("spawn simdisk_server");

    for _ in 0..100 {
        if ready_file.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let ready_raw = fs::read_to_string(&ready_file).expect("read ready_file");
    let ready: serde_json::Value = serde_json::from_str(ready_raw.trim()).unwrap();
    let ctrl_addr: SocketAddr = ready["ctrl_addr"].as_str().unwrap().parse().unwrap();

    let resp = send_ctrl(ctrl_addr, &SimDiskCtrlCmd::Finalize);
    assert!(resp.ok);

    // SAFETY: child.id() is a valid running child PID owned by this test.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let status = child.wait().expect("wait simdisk_server");
    assert!(status.success(), "simdisk_server exited with {status}");
}

// ============================================================================
// Proptest: Determinism & UnsyncedPrefix Replay Cross-Check (Fixes #3 & #7)
// ============================================================================

#[derive(Debug, Clone)]
enum ModelOp {
    Mkdir(u8),
    CreateAndWrite {
        dir_idx: u8,
        file_idx: u8,
        data: Vec<u8>,
    },
    Pwrite {
        dir_idx: u8,
        file_idx: u8,
        off: u16,
        data: Vec<u8>,
    },
    Truncate {
        dir_idx: u8,
        file_idx: u8,
        len: u16,
    },
    Rename {
        src_dir: u8,
        src_file: u8,
        dst_dir: u8,
        dst_file: u8,
    },
    Unlink {
        dir_idx: u8,
        file_idx: u8,
    },
    FsyncFile {
        dir_idx: u8,
        file_idx: u8,
    },
    FsyncDir {
        dir_idx: u8,
    },
    Crash {
        policy_idx: u8,
    },
}

fn dir_name(idx: u8) -> &'static str {
    match idx % 3 {
        0 => "",
        1 => "d1",
        _ => "d2",
    }
}

fn file_path(dir_idx: u8, file_idx: u8) -> String {
    let fname = match file_idx % 4 {
        0 => "f0.dat",
        1 => "f1.dat",
        2 => "f2.dat",
        _ => "f3.dat",
    };
    let d = dir_name(dir_idx);
    if d.is_empty() {
        fname.to_owned()
    } else {
        format!("{d}/{fname}")
    }
}

fn arb_model_op() -> impl Strategy<Value = ModelOp> {
    prop_oneof![
        (1u8..=2u8).prop_map(ModelOp::Mkdir),
        (
            0u8..3u8,
            0u8..4u8,
            prop::collection::vec(any::<u8>(), 1..1200)
        )
            .prop_map(|(dir_idx, file_idx, data)| ModelOp::CreateAndWrite {
                dir_idx,
                file_idx,
                data,
            }),
        (
            0u8..3u8,
            0u8..4u8,
            0u16..2048u16,
            prop::collection::vec(any::<u8>(), 1..700)
        )
            .prop_map(|(dir_idx, file_idx, off, data)| ModelOp::Pwrite {
                dir_idx,
                file_idx,
                off,
                data,
            }),
        (0u8..3u8, 0u8..4u8, 0u16..1024u16).prop_map(|(dir_idx, file_idx, len)| {
            ModelOp::Truncate {
                dir_idx,
                file_idx,
                len,
            }
        }),
        (0u8..3u8, 0u8..4u8, 0u8..3u8, 0u8..4u8).prop_map(
            |(src_dir, src_file, dst_dir, dst_file)| ModelOp::Rename {
                src_dir,
                src_file,
                dst_dir,
                dst_file,
            }
        ),
        (0u8..3u8, 0u8..4u8).prop_map(|(dir_idx, file_idx)| ModelOp::Unlink { dir_idx, file_idx }),
        (0u8..3u8, 0u8..4u8)
            .prop_map(|(dir_idx, file_idx)| ModelOp::FsyncFile { dir_idx, file_idx }),
        (0u8..3u8).prop_map(|dir_idx| ModelOp::FsyncDir { dir_idx }),
        (0u8..3u8).prop_map(|policy_idx| ModelOp::Crash { policy_idx }),
    ]
}

fn run_model_script(
    seed: u64,
    ops: &[ModelOp],
) -> (Vec<SimDiskEventRecord>, Vec<DurableFileEntry>) {
    let mut state = NodeDiskState::new("n1".to_owned(), seed);
    let mut events = Vec::new();
    let mut seq = 1u64;
    let pid = 100u32;
    let fd = 10i32;

    let mut push_ev = |events: &mut Vec<SimDiskEventRecord>,
                       phase: SimDiskPhase,
                       op: SimDiskOp,
                       inode: Option<u64>,
                       dir_inode: Option<u64>,
                       path: Option<String>,
                       old_path: Option<String>,
                       write_off: Option<u64>,
                       write_len: Option<u64>,
                       staged_size: Option<u64>,
                       durable_size: Option<u64>,
                       crash_id: Option<u32>,
                       crash_policy: Option<CrashPolicy>,
                       durable_files: Option<Vec<DurableFileEntry>>| {
        let cur = seq;
        seq += 1;
        events.push(SimDiskEventRecord {
            seq: cur,
            node_id: "n1".to_owned(),
            t_us: cur * 100,
            submit_us: cur * 100,
            phase,
            op,
            inode,
            dir_inode,
            path,
            old_path,
            write_off,
            write_len,
            staged_size,
            durable_size,
            errno: 0,
            crash_id,
            crash_policy,
            durable_files,
        });
    };

    for op in ops {
        match op {
            ModelOp::Mkdir(d) => {
                if let Ok(out) = state.mkdir(dir_name(*d), 0o755) {
                    push_ev(
                        &mut events,
                        SimDiskPhase::Complete,
                        SimDiskOp::Mkdir,
                        Some(out.ino),
                        Some(out.dir_inode),
                        Some(out.path),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    );
                }
            }
            ModelOp::CreateAndWrite {
                dir_idx,
                file_idx,
                data,
            } => {
                let p = file_path(*dir_idx, *file_idx);
                if let Ok(o) = state.open(
                    pid,
                    fd,
                    &p,
                    SIMDISK_O_RDWR | SIMDISK_O_CREAT | SIMDISK_O_APPEND,
                    0o644,
                ) {
                    push_ev(
                        &mut events,
                        SimDiskPhase::Complete,
                        SimDiskOp::Open,
                        Some(o.ino),
                        Some(o.dir_inode),
                        Some(o.path),
                        None,
                        None,
                        None,
                        o.staged_size,
                        o.durable_size,
                        None,
                        None,
                        None,
                    );
                    if let Ok(w) = state.write(pid, fd, data, 0, false, None) {
                        push_ev(
                            &mut events,
                            SimDiskPhase::Complete,
                            SimDiskOp::Write,
                            Some(w.ino),
                            w.dir_inode,
                            w.path,
                            None,
                            Some(w.offset),
                            Some(w.written as u64),
                            Some(w.staged_size),
                            Some(w.durable_size),
                            None,
                            None,
                            None,
                        );
                    }
                    let _ = state.close(pid, fd);
                }
            }
            ModelOp::Pwrite {
                dir_idx,
                file_idx,
                off,
                data,
            } => {
                let p = file_path(*dir_idx, *file_idx);
                if let Ok(o) = state.open(pid, fd, &p, SIMDISK_O_RDWR | SIMDISK_O_CREAT, 0o644) {
                    push_ev(
                        &mut events,
                        SimDiskPhase::Complete,
                        SimDiskOp::Open,
                        Some(o.ino),
                        Some(o.dir_inode),
                        Some(o.path),
                        None,
                        None,
                        None,
                        o.staged_size,
                        o.durable_size,
                        None,
                        None,
                        None,
                    );
                    if let Ok(w) = state.write(pid, fd, data, *off as i64, true, None) {
                        push_ev(
                            &mut events,
                            SimDiskPhase::Complete,
                            SimDiskOp::Pwrite,
                            Some(w.ino),
                            w.dir_inode,
                            w.path,
                            None,
                            Some(w.offset),
                            Some(w.written as u64),
                            Some(w.staged_size),
                            Some(w.durable_size),
                            None,
                            None,
                            None,
                        );
                    }
                    let _ = state.close(pid, fd);
                }
            }
            ModelOp::Truncate {
                dir_idx,
                file_idx,
                len,
            } => {
                let p = file_path(*dir_idx, *file_idx);
                if let Ok(out) = state.truncate_path(&p, *len as i64) {
                    push_ev(
                        &mut events,
                        SimDiskPhase::Complete,
                        SimDiskOp::Truncate,
                        Some(out.ino),
                        out.dir_inode,
                        out.path,
                        None,
                        None,
                        Some(out.new_len),
                        Some(out.staged_size),
                        Some(out.durable_size),
                        None,
                        None,
                        None,
                    );
                }
            }
            ModelOp::Rename {
                src_dir,
                src_file,
                dst_dir,
                dst_file,
            } => {
                let src = file_path(*src_dir, *src_file);
                let dst = file_path(*dst_dir, *dst_file);
                if let Ok(out) = state.rename(&src, &dst, 0) {
                    push_ev(
                        &mut events,
                        SimDiskPhase::Complete,
                        SimDiskOp::Rename,
                        Some(out.ino),
                        Some(out.dst_dir_inode),
                        Some(out.new_path),
                        Some(out.old_path),
                        None,
                        None,
                        out.staged_size,
                        out.durable_size,
                        None,
                        None,
                        None,
                    );
                }
            }
            ModelOp::Unlink { dir_idx, file_idx } => {
                let p = file_path(*dir_idx, *file_idx);
                if let Ok(out) = state.unlink(&p) {
                    push_ev(
                        &mut events,
                        SimDiskPhase::Complete,
                        SimDiskOp::Unlink,
                        Some(out.ino),
                        Some(out.dir_inode),
                        Some(out.path),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    );
                }
            }
            ModelOp::FsyncFile { dir_idx, file_idx } => {
                let p = file_path(*dir_idx, *file_idx);
                if let Ok(o) = state.open(pid, fd, &p, SIMDISK_O_RDWR, 0) {
                    push_ev(
                        &mut events,
                        SimDiskPhase::Complete,
                        SimDiskOp::Open,
                        Some(o.ino),
                        Some(o.dir_inode),
                        Some(o.path),
                        None,
                        None,
                        None,
                        o.staged_size,
                        o.durable_size,
                        None,
                        None,
                        None,
                    );
                    if let Ok(s) = state.sync_fd(pid, fd) {
                        push_ev(
                            &mut events,
                            SimDiskPhase::Complete,
                            SimDiskOp::Fsync,
                            Some(s.ino),
                            s.dir_inode,
                            s.path,
                            None,
                            None,
                            None,
                            s.staged_size,
                            s.durable_size,
                            None,
                            None,
                            None,
                        );
                    }
                    let _ = state.close(pid, fd);
                }
            }
            ModelOp::FsyncDir { dir_idx } => {
                let d = dir_name(*dir_idx);
                if let Ok(o) = state.open(pid, fd, d, SIMDISK_O_RDONLY, 0) {
                    push_ev(
                        &mut events,
                        SimDiskPhase::Complete,
                        SimDiskOp::Open,
                        Some(o.ino),
                        Some(o.dir_inode),
                        Some(o.path),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    );
                    if let Ok(s) = state.sync_fd(pid, fd) {
                        push_ev(
                            &mut events,
                            SimDiskPhase::Complete,
                            SimDiskOp::FsyncDir,
                            Some(s.ino),
                            s.dir_inode,
                            s.path,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                        );
                    }
                    let _ = state.close(pid, fd);
                }
            }
            ModelOp::Crash { policy_idx } => {
                state.crash_policy = match policy_idx % 3 {
                    0 => CrashPolicy::Drop,
                    1 => CrashPolicy::Land,
                    _ => CrashPolicy::UnsyncedPrefix,
                };
                let outcome = state.apply_crash();
                for syn in outcome.synthetic_events {
                    push_ev(
                        &mut events,
                        SimDiskPhase::Complete,
                        syn.op,
                        syn.inode,
                        syn.dir_inode,
                        syn.path,
                        syn.old_path,
                        syn.write_off,
                        syn.write_len,
                        syn.staged_size,
                        syn.durable_size,
                        None,
                        None,
                        None,
                    );
                }
                let inv = durable_inventory(&state);
                push_ev(
                    &mut events,
                    SimDiskPhase::Crash,
                    SimDiskOp::Crash,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(outcome.crash_id),
                    Some(outcome.policy),
                    Some(inv),
                );
            }
        }
    }

    let final_inv = durable_inventory(&state);
    (events, final_inv)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 80,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_deterministic_and_replay_matches_durable_files(
        seed in any::<u64>(),
        ops in prop::collection::vec(arb_model_op(), 5..50),
    ) {
        let (events_a, inv_a) = run_model_script(seed, &ops);
        let (events_b, inv_b) = run_model_script(seed, &ops);

        // 1. Strict byte-for-byte determinism across repeated runs with identical seed.
        prop_assert_eq!(&events_a, &events_b);
        prop_assert_eq!(&inv_a, &inv_b);

        // 2. Replaying Complete events matches durable_files at every Crash (Fixes #3 & #7).
        let mut replayer = HistoryReplayer::new();
        for ev in &events_a {
            if ev.phase == SimDiskPhase::Crash {
                let expected = durable_entries_to_map(ev.durable_files.as_ref().unwrap());
                let replayed = replayer.durable_file_map();
                prop_assert_eq!(replayed, expected);
            }
            replayer.apply_event(ev);
        }
        prop_assert_eq!(replayer.durable_file_map(), durable_entries_to_map(&inv_a));
    }
}

#[test]
fn server_fault_injection_stat_fstat_read_rmdir_readdir_access() {
    let srv = LoopbackServer::start(99);
    let mut w = WireClient::connect_hello(srv.data_addr, "n1", 1, 6000, 0, ClientRole::RpcWorker);

    // Create appendonlydir/appendonly.aof.manifest and an empty subdir.
    assert_eq!(
        w.rpc(WireOpcode::Mkdir, 0, -1, 0, 0o755, b"appendonlydir")
            .0
            .err_no,
        0
    );
    assert_eq!(
        w.rpc(WireOpcode::Mkdir, 0, -1, 0, 0o755, b"emptydir")
            .0
            .err_no,
        0
    );
    assert_eq!(
        w.rpc(
            WireOpcode::Open,
            SIMDISK_O_RDWR | SIMDISK_O_CREAT,
            3,
            0,
            0o644,
            b"appendonlydir/appendonly.aof.manifest",
        )
        .0
        .err_no,
        0
    );
    assert_eq!(
        w.rpc(
            WireOpcode::Write,
            0,
            3,
            0,
            0,
            b"file appendonly.aof.1.base.rdb\n"
        )
        .0
        .err_no,
        0
    );

    let install_eio = |rule_id: u64, op: DiskOpKind, glob: &str| {
        assert!(
            send_ctrl(
                srv.ctrl_addr,
                &SimDiskCtrlCmd::SetFault {
                    node_id: "n1".to_owned(),
                    rule: SimDiskFaultRule {
                        rule_id,
                        ops: vec![op],
                        path_glob: glob.to_owned(),
                        skip_hits: 0,
                        max_hits: Some(1),
                        hold: false,
                        delay_min_us: None,
                        delay_max_us: None,
                        fail_errno: Some(InjectedErrno::Eio),
                        error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                        short_write_bytes: None,
                        rng_seed: None,
                    },
                },
            )
            .ok
        );
    };

    // 1. Stat EIO (U1 fault surface), then succeeds on retry.
    install_eio(
        101,
        DiskOpKind::Stat,
        "appendonlydir/appendonly.aof.manifest",
    );
    assert_eq!(
        w.rpc(
            WireOpcode::Stat,
            0,
            -1,
            0,
            0,
            b"appendonlydir/appendonly.aof.manifest"
        )
        .0
        .err_no,
        libc::EIO
    );
    assert_eq!(
        w.rpc(
            WireOpcode::Stat,
            0,
            -1,
            0,
            0,
            b"appendonlydir/appendonly.aof.manifest"
        )
        .0
        .err_no,
        0
    );

    // 2. Fstat EIO, then succeeds on retry.
    install_eio(
        102,
        DiskOpKind::Fstat,
        "appendonlydir/appendonly.aof.manifest",
    );
    assert_eq!(
        w.rpc(WireOpcode::Fstat, 0, 3, 0, 0, &[]).0.err_no,
        libc::EIO
    );
    assert_eq!(w.rpc(WireOpcode::Fstat, 0, 3, 0, 0, &[]).0.err_no, 0);

    // 3. Read (Pread) EIO, then succeeds on retry.
    install_eio(
        103,
        DiskOpKind::Read,
        "appendonlydir/appendonly.aof.manifest",
    );
    assert_eq!(
        w.rpc(WireOpcode::Pread, SIMDISK_IO_AT_OFFSET, 3, 0, 64, &[])
            .0
            .err_no,
        libc::EIO
    );
    let (r_ok, bytes) = w.rpc(WireOpcode::Pread, SIMDISK_IO_AT_OFFSET, 3, 0, 64, &[]);
    assert_eq!(r_ok.err_no, 0);
    assert_eq!(bytes, b"file appendonly.aof.1.base.rdb\n");

    // 4. Readdir EIO, then succeeds on retry.
    install_eio(104, DiskOpKind::Readdir, "appendonlydir");
    assert_eq!(
        w.rpc(WireOpcode::Readdir, 0, -1, 0, 0, b"appendonlydir")
            .0
            .err_no,
        libc::EIO
    );
    assert_eq!(
        w.rpc(WireOpcode::Readdir, 0, -1, 0, 0, b"appendonlydir")
            .0
            .err_no,
        0
    );

    // 5. Access EIO, then succeeds on retry.
    install_eio(
        105,
        DiskOpKind::Access,
        "appendonlydir/appendonly.aof.manifest",
    );
    assert_eq!(
        w.rpc(
            WireOpcode::Access,
            0,
            -1,
            0,
            0,
            b"appendonlydir/appendonly.aof.manifest"
        )
        .0
        .err_no,
        libc::EIO
    );
    assert_eq!(
        w.rpc(
            WireOpcode::Access,
            0,
            -1,
            0,
            0,
            b"appendonlydir/appendonly.aof.manifest"
        )
        .0
        .err_no,
        0
    );

    // 6. Rmdir EIO, then succeeds on retry.
    install_eio(106, DiskOpKind::Rmdir, "emptydir");
    assert_eq!(
        w.rpc(WireOpcode::Rmdir, 0, -1, 0, 0, b"emptydir").0.err_no,
        libc::EIO
    );
    assert_eq!(
        w.rpc(WireOpcode::Rmdir, 0, -1, 0, 0, b"emptydir").0.err_no,
        0
    );

    // All 6 injected EIOs must be recorded in simdisk_history.jsonl for oracle EIO corroboration.
    let hist = srv.read_history();
    for expected_op in [
        SimDiskOp::Stat,
        SimDiskOp::Fstat,
        SimDiskOp::Read,
        SimDiskOp::Readdir,
        SimDiskOp::Access,
        SimDiskOp::Rmdir,
    ] {
        assert!(
            hist.iter().any(|e| e.op == expected_op
                && e.phase == SimDiskPhase::Complete
                && e.errno == libc::EIO),
            "expected EIO history record for {expected_op:?}"
        );
    }
}

#[test]
fn stale_fenced_incarnation_hello_and_rpcs_rejected_with_eio() {
    let srv = LoopbackServer::start(13149);
    let parent = WireClient::connect_hello(srv.data_addr, "n1", 1, 100, 0, ClientRole::RpcWorker);
    let mut child =
        WireClient::connect_hello(srv.data_addr, "n1", 1, 101, 100, ClientRole::RpcWorker);

    // Incarnation 1 child stages temp-101.rdb right before a crash.
    assert_eq!(
        child
            .rpc(
                WireOpcode::Open,
                SIMDISK_O_RDWR | SIMDISK_O_CREAT,
                3,
                0,
                0o644,
                b"temp-101.rdb",
            )
            .0
            .err_no,
        0
    );
    assert_eq!(
        child
            .rpc(WireOpcode::Write, 0, 3, 0, 0, b"REDIS0011orphan")
            .0
            .err_no,
        0
    );
    assert_eq!(child.rpc(WireOpcode::Fsync, 0, 3, 0, 0, &[]).0.err_no, 0);

    // FenceCrash crashes incarnation 1 and sets fenced_incarnation = 1.
    let fence = send_ctrl(
        srv.ctrl_addr,
        &SimDiskCtrlCmd::FenceCrash {
            node_id: "n1".to_owned(),
            incarnation_id: 1,
        },
    );
    assert!(fence.ok, "FenceCrash failed: {fence:?}");

    // Orphan child from incarnation 1 tries to reconnect with HELLO(incarnation=1) -> EIO!
    let stream = TcpStream::connect(srv.data_addr).expect("connect stale hello");
    stream.set_nodelay(true).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut stale_hello = WireClient {
        stream,
        next_req_id: 1,
        pid: 102,
    };
    let (hresp, _) = stale_hello.rpc(
        WireOpcode::Hello,
        ClientRole::RpcWorker as u32,
        100,
        1,
        0,
        b"n1",
    );
    assert_eq!(
        hresp.err_no,
        libc::EIO,
        "stale incarnation HELLO must fail with EIO"
    );

    // Existing orphan child socket (if not yet closed) must either see EIO or EOF, never mutate!
    let mut rename_payload = Vec::new();
    rename_payload.extend_from_slice(&(b"temp-101.rdb".len() as u32).to_le_bytes());
    rename_payload.extend_from_slice(b"temp-101.rdb");
    rename_payload.extend_from_slice(&(b"dump.rdb".len() as u32).to_le_bytes());
    rename_payload.extend_from_slice(b"dump.rdb");
    let _ = parent.stream.shutdown(std::net::Shutdown::Both);
    let hdr = SimdiskReqHdr::new(
        WireOpcode::Rename,
        0,
        99,
        101,
        -1,
        0,
        rename_payload.len() as u32,
        0,
    );
    if child.stream.write_all(&hdr.encode()).is_ok()
        && child.stream.write_all(&rename_payload).is_ok()
        && child.stream.flush().is_ok()
    {
        let mut hdr_buf = [0u8; SIMDISK_RESP_HDR_LEN];
        if child.stream.read_exact(&mut hdr_buf).is_ok() {
            let r = SimdiskRespHdr::decode(&hdr_buf).unwrap();
            assert_eq!(r.err_no, libc::EIO, "stale child rename must fail with EIO");
        }
    }

    // Incarnation 2 boots cleanly and must NOT see orphan dump.rdb or temp-101.rdb.
    let mut boot2 =
        WireClient::connect_hello(srv.data_addr, "n1", 2, 200, 0, ClientRole::RpcWorker);
    assert_eq!(
        boot2
            .rpc(WireOpcode::Stat, 0, -1, 0, 0, b"dump.rdb")
            .0
            .err_no,
        libc::ENOENT
    );
    assert_eq!(
        boot2
            .rpc(WireOpcode::Stat, 0, -1, 0, 0, b"temp-101.rdb")
            .0
            .err_no,
        libc::ENOENT
    );
}

#[test]
fn seed_dir_prepopulates_durable_files_and_survives_crash_drop() {
    let tmp = TempDir::new().expect("tempdir");
    let seed_dir = tmp.path().join("seed_data");
    let n1_dir = seed_dir.join("n1");
    let n1_sub = n1_dir.join("sub");
    fs::create_dir_all(&n1_sub).expect("create n1 seed dirs");
    fs::create_dir_all(seed_dir.join("n2")).expect("create empty n2 seed dir");

    let acl_bytes = b"user default on nopass ~* &* +@all\n";
    let extra_bytes = b"nested-seed-data\n";
    fs::write(n1_dir.join("users.acl"), acl_bytes).expect("write users.acl");
    fs::write(n1_sub.join("extra.txt"), extra_bytes).expect("write extra.txt");

    let history_path = tmp.path().join("simdisk_history.jsonl");
    let snapshots_dir = tmp.path().join("snapshots");

    let cfg = SimDiskServerConfig {
        data_addr: "127.0.0.1:0".parse().unwrap(),
        ctrl_addr: "127.0.0.1:0".parse().unwrap(),
        history_file: Some(history_path.clone()),
        snapshots_dir: snapshots_dir.clone(),
        seed: 99,
        ready_file: None,
        seed_dir: Some(seed_dir),
    };
    let mut server = SimDiskServer::bind(cfg).expect("bind server with seed_dir");
    let data_addr = server.data_local_addr();
    let ctrl_addr = server.ctrl_local_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        server.run_until(&stop_bg, 10).expect("server loop");
    });

    // 1. Client can immediately open & read the seeded users.acl via simdisk RPCs.
    let mut client = WireClient::connect_hello(data_addr, "n1", 1, 100, 0, ClientRole::RpcWorker);
    let (open_resp, _) = client.rpc(WireOpcode::Open, SIMDISK_O_RDONLY, 10, 0, 0, b"users.acl");
    assert_eq!(open_resp.err_no, 0, "seeded users.acl must open cleanly");
    let (read_resp, read_bytes) = client.rpc(WireOpcode::Pread, 0, 10, 0, 4096, &[]);
    assert_eq!(read_resp.err_no, 0);
    assert_eq!(read_bytes, acl_bytes);
    let _ = client.rpc(WireOpcode::Close, 0, 10, 0, 0, &[]);

    // 2. Immediate CrashDrop preserves seeded durable files verbatim in crash_1 snapshot.
    let resp = send_ctrl(
        ctrl_addr,
        &SimDiskCtrlCmd::FenceCrash {
            node_id: "n1".into(),
            incarnation_id: 1,
        },
    );
    assert!(resp.ok, "FenceCrash failed: {resp:?}");
    let cid = resp.crash_id.expect("crash_id");
    assert_eq!(cid, 1);

    let crash_dir = snapshots_dir.join("n1").join("crash_1");
    assert_eq!(
        fs::read(crash_dir.join("users.acl")).expect("read crash_1/users.acl"),
        acl_bytes
    );
    assert_eq!(
        fs::read(crash_dir.join("sub/extra.txt")).expect("read crash_1/sub/extra.txt"),
        extra_bytes
    );

    // 3. Post-crash boot still sees seeded users.acl intact.
    let mut boot2 = WireClient::connect_hello(data_addr, "n1", 2, 200, 0, ClientRole::RpcWorker);
    let (o2, _) = boot2.rpc(WireOpcode::Open, SIMDISK_O_RDONLY, 11, 0, 0, b"users.acl");
    assert_eq!(o2.err_no, 0);
    let (r2, b2) = boot2.rpc(WireOpcode::Pread, 0, 11, 0, 4096, &[]);
    assert_eq!(r2.err_no, 0);
    assert_eq!(b2, acl_bytes);

    stop.store(true, Ordering::Relaxed);
    handle.join().expect("join server");

    // 4. simdisk_history.jsonl contains deterministic t_us=0 Complete events (Mkdir/Open/Write/Fsync/FsyncDir)
    //    for n1 (and zero events for empty n2), plus matching Crash durable_files inventory & HistoryReplayer parity.
    let events: Vec<SimDiskEventRecord> = fs::read_to_string(&history_path)
        .expect("read simdisk_history.jsonl")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid SimDiskEventRecord"))
        .collect();
    assert!(events.iter().all(|e| e.node_id != "n2"));
    let seed_events: Vec<&SimDiskEventRecord> = events
        .iter()
        .filter(|e| e.t_us == 0 && e.phase == SimDiskPhase::Complete && e.errno == 0)
        .collect();
    assert!(seed_events
        .iter()
        .any(|e| e.op == SimDiskOp::Mkdir && e.path.as_deref() == Some("sub")));
    assert!(seed_events
        .iter()
        .any(|e| e.op == SimDiskOp::Open && e.path.as_deref() == Some("users.acl")));
    assert!(seed_events.iter().any(|e| e.op == SimDiskOp::Write
        && e.path.as_deref() == Some("users.acl")
        && e.write_len == Some(acl_bytes.len() as u64)));
    assert!(seed_events.iter().any(|e| e.op == SimDiskOp::Fsync
        && e.path.as_deref() == Some("users.acl")
        && e.durable_size == Some(acl_bytes.len() as u64)));
    assert!(seed_events
        .iter()
        .any(|e| e.op == SimDiskOp::FsyncDir && e.inode == Some(1)));

    let mut replayer = HistoryReplayer::new();
    for ev in &events {
        replayer.apply_event(ev);
    }
    let crash_ev = events
        .iter()
        .find(|e| e.phase == SimDiskPhase::Crash)
        .expect("crash event");
    let dur = crash_ev.durable_files.as_ref().expect("durable_files");
    assert!(dur
        .iter()
        .any(|f| f.path == "users.acl" && f.size == acl_bytes.len() as u64));
    assert!(dur
        .iter()
        .any(|f| f.path == "sub/extra.txt" && f.size == extra_bytes.len() as u64));
    let reported_map: BTreeMap<String, (u64, u64)> = dur
        .iter()
        .map(|f| (f.path.clone(), (f.inode, f.size)))
        .collect();
    assert_eq!(replayer.durable_file_map(), reported_map);
}

#[test]
fn server_fault_rule_skip_hits_zero_vs_k_for_errno_and_short_write() {
    let srv = LoopbackServer::start(3031);
    let mut w = WireClient::connect_hello(srv.data_addr, "n1", 1, 6000, 0, ClientRole::RpcWorker);

    assert_eq!(
        w.rpc(
            WireOpcode::Open,
            SIMDISK_O_RDWR | SIMDISK_O_CREAT,
            3,
            0,
            0o644,
            b"temp-rewriteaof-1.aof",
        )
        .0
        .err_no,
        0
    );
    assert_eq!(
        w.rpc(
            WireOpcode::Open,
            SIMDISK_O_RDWR | SIMDISK_O_CREAT,
            4,
            0,
            0o644,
            b"unrelated.aof",
        )
        .0
        .err_no,
        0
    );

    // 1. skip_hits = 0 (legacy behavior): hit 1 fails with EIO, hit 2 succeeds.
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::SetFault {
                node_id: "n1".to_owned(),
                rule: SimDiskFaultRule {
                    rule_id: 40,
                    ops: vec![DiskOpKind::Write],
                    path_glob: "temp-rewriteaof*".to_owned(),
                    skip_hits: 0,
                    max_hits: Some(1),
                    hold: false,
                    delay_min_us: None,
                    delay_max_us: None,
                    fail_errno: Some(InjectedErrno::Eio),
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: None,
                    rng_seed: None,
                },
            },
        )
        .ok
    );
    assert_eq!(
        w.rpc(WireOpcode::Write, 0, 3, 0, 0, b"hit1").0.err_no,
        libc::EIO
    );
    let (r, _) = w.rpc(WireOpcode::Write, 0, 3, 0, 0, b"hit2");
    assert_eq!((r.err_no, r.ret_val), (0, 4));

    // 2. skip_hits = 3, max_hits = Some(2):
    //    - non-matching path and non-matching op do NOT consume skip_hits
    //    - matching writes 1..=3 succeed
    //    - matching writes 4..=5 fail with ENOSPC
    //    - matching write 6 succeeds again
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::ClearFaults {
                node_id: "n1".to_owned(),
            },
        )
        .ok
    );
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::SetFault {
                node_id: "n1".to_owned(),
                rule: SimDiskFaultRule {
                    rule_id: 41,
                    ops: vec![DiskOpKind::Write],
                    path_glob: "temp-rewriteaof*".to_owned(),
                    skip_hits: 3,
                    max_hits: Some(2),
                    hold: false,
                    delay_min_us: None,
                    delay_max_us: None,
                    fail_errno: Some(InjectedErrno::Enospc),
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: None,
                    rng_seed: None,
                },
            },
        )
        .ok
    );

    // Non-matching path and non-matching op (Fsync) must not consume skip_hits.
    for _ in 0..3 {
        assert_eq!(w.rpc(WireOpcode::Write, 0, 4, 0, 0, b"x").0.err_no, 0);
        assert_eq!(w.rpc(WireOpcode::Fsync, 0, 3, 0, 0, &[]).0.err_no, 0);
    }

    // First 3 matching writes succeed.
    for i in 0..3 {
        let (r, _) = w.rpc(WireOpcode::Write, 0, 3, 0, 0, b"ok");
        assert_eq!((r.err_no, r.ret_val), (0, 2), "skip write {i} must succeed");
    }
    // Hits 4 and 5 return ENOSPC.
    for i in 0..2 {
        let (r, _) = w.rpc(WireOpcode::Write, 0, 3, 0, 0, b"fail");
        assert_eq!(
            r.err_no,
            libc::ENOSPC,
            "injected hit {i} must return ENOSPC"
        );
    }
    // Hit 6 succeeds again once max_hits=2 is exhausted.
    let (r, _) = w.rpc(WireOpcode::Write, 0, 3, 0, 0, b"after");
    assert_eq!((r.err_no, r.ret_val), (0, 5));

    // 3. skip_hits = 2, max_hits = Some(1) with short_write_bytes = Some(3).
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::ClearFaults {
                node_id: "n1".to_owned(),
            },
        )
        .ok
    );
    assert!(
        send_ctrl(
            srv.ctrl_addr,
            &SimDiskCtrlCmd::SetFault {
                node_id: "n1".to_owned(),
                rule: SimDiskFaultRule {
                    rule_id: 42,
                    ops: vec![DiskOpKind::Write],
                    path_glob: "temp-rewriteaof*".to_owned(),
                    skip_hits: 2,
                    max_hits: Some(1),
                    hold: false,
                    delay_min_us: None,
                    delay_max_us: None,
                    fail_errno: None,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    short_write_bytes: Some(3),
                    rng_seed: None,
                },
            },
        )
        .ok
    );
    assert_eq!(w.rpc(WireOpcode::Write, 0, 3, 0, 0, b"123456").0.ret_val, 6);
    assert_eq!(w.rpc(WireOpcode::Write, 0, 3, 0, 0, b"123456").0.ret_val, 6);
    assert_eq!(w.rpc(WireOpcode::Write, 0, 3, 0, 0, b"123456").0.ret_val, 3);
    assert_eq!(w.rpc(WireOpcode::Write, 0, 3, 0, 0, b"123456").0.ret_val, 6);
}
