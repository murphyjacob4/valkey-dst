// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Single-threaded deterministic `libc::poll` TCP server for `simdisk`.
//!
//! Serves binary little-endian POSIX RPCs on `--data-addr` (`:19001`) and line-delimited
//! JSON control/subscription commands on `--ctrl-addr` (`:19002`).

use crate::model::{derive_rng, glob_match, SimDiskModel};
use crate::snapshot::{crash_snapshot_dir, final_snapshot_dir, materialize_durable_tree};
use crate::wire::{
    decode_rename_payload, encode_readdir_payload, ClientRole, SimdiskReqHdr, SimdiskRespHdr,
    WireOpcode, SIMDISK_IO_AT_OFFSET, SIMDISK_MAX_CHUNK_BYTES, SIMDISK_O_CREAT,
    SIMDISK_O_DIRECTORY, SIMDISK_O_RDONLY, SIMDISK_O_TRUNC, SIMDISK_O_WRONLY, SIMDISK_REQ_HDR_LEN,
};
use dst_schema::{
    CrashPolicy, DiskOpKind, ErrorDirtyBehavior, InjectedErrno, ReleaseOrder, SimDiskCtrlCmd,
    SimDiskCtrlResp, SimDiskEventRecord, SimDiskFaultRule, SimDiskOp, SimDiskPhase,
    SHADOW_EPOCH_US,
};
use rand_chacha::rand_core::RngCore;
use rand_chacha::ChaCha8Rng;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufWriter, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Configuration for [`SimDiskServer`].
#[derive(Debug, Clone)]
pub struct SimDiskServerConfig {
    pub data_addr: SocketAddr,
    pub ctrl_addr: SocketAddr,
    pub history_file: Option<PathBuf>,
    pub snapshots_dir: PathBuf,
    pub seed: u64,
    pub ready_file: Option<PathBuf>,
    /// Optional host directory containing `<node_id>/<rel_path>` files pre-populated
    /// as initial durable state (with matching `t_us = 0` journal events) at startup.
    pub seed_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct HelloInfo {
    node_id: String,
    incarnation_id: u32,
    pid: u32,
    role: ClientRole,
}

struct DataConn {
    stream: TcpStream,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    write_pos: usize,
    hello: Option<HelloInfo>,
    closed: bool,
}

impl DataConn {
    fn new(stream: TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        let _ = stream.set_nodelay(true);
        Ok(Self {
            stream,
            read_buf: Vec::new(),
            write_buf: Vec::new(),
            write_pos: 0,
            hello: None,
            closed: false,
        })
    }

    fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len()
    }

    fn queue_response(&mut self, hdr: SimdiskRespHdr, payload: &[u8]) {
        self.write_buf.extend_from_slice(&hdr.encode());
        self.write_buf.extend_from_slice(payload);
        self.try_flush();
    }

    fn try_flush(&mut self) {
        while self.write_pos < self.write_buf.len() {
            match self.stream.write(&self.write_buf[self.write_pos..]) {
                Ok(0) => {
                    self.closed = true;
                    return;
                }
                Ok(n) => {
                    self.write_pos += n;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.closed = true;
                    return;
                }
            }
        }
        if self.write_pos == self.write_buf.len() {
            self.write_buf.clear();
            self.write_pos = 0;
        } else if self.write_pos > 65536 {
            self.write_buf.drain(..self.write_pos);
            self.write_pos = 0;
        }
    }
}

struct CtrlConn {
    stream: TcpStream,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    write_pos: usize,
    subscribed: bool,
    closed: bool,
}

impl CtrlConn {
    fn new(stream: TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        let _ = stream.set_nodelay(true);
        Ok(Self {
            stream,
            read_buf: Vec::new(),
            write_buf: Vec::new(),
            write_pos: 0,
            subscribed: false,
            closed: false,
        })
    }

    fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len()
    }

    fn queue_line(&mut self, line: &str) {
        self.write_buf.extend_from_slice(line.as_bytes());
        if !line.ends_with('\n') {
            self.write_buf.push(b'\n');
        }
        self.try_flush();
    }

    fn try_flush(&mut self) {
        while self.write_pos < self.write_buf.len() {
            match self.stream.write(&self.write_buf[self.write_pos..]) {
                Ok(0) => {
                    self.closed = true;
                    return;
                }
                Ok(n) => {
                    self.write_pos += n;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.closed = true;
                    return;
                }
            }
        }
        if self.write_pos == self.write_buf.len() {
            self.write_buf.clear();
            self.write_pos = 0;
        } else if self.write_pos > 65536 {
            self.write_buf.drain(..self.write_pos);
            self.write_pos = 0;
        }
    }
}

struct ActiveFaultRule {
    rule: SimDiskFaultRule,
    skipped: u32,
    hits: u32,
    rng: ChaCha8Rng,
}

#[derive(Debug, Clone, Default)]
struct FaultDecision {
    rule_id: Option<u64>,
    fail_errno: Option<InjectedErrno>,
    error_dirty_behavior: ErrorDirtyBehavior,
    short_write_bytes: Option<u32>,
}

struct PendingOp {
    submit_seq: u64,
    conn_id: u64,
    node_id: String,
    submit_us: u64,
    ready_at_us: u64,
    hdr: SimdiskReqHdr,
    payload: Vec<u8>,
    fault: FaultDecision,
}

struct OpPreview {
    disk_op_kind: Option<DiskOpKind>,
    simdisk_op: Option<SimDiskOp>,
    match_path: String,
    path_opt: Option<String>,
    old_path: Option<String>,
    inode: Option<u64>,
    dir_inode: Option<u64>,
    write_off: Option<u64>,
    write_len: Option<u64>,
}

/// Deterministic `simdisk` server handling data and control TCP sockets in one thread.
pub struct SimDiskServer {
    data_listener: TcpListener,
    ctrl_listener: TcpListener,
    data_local_addr: SocketAddr,
    ctrl_local_addr: SocketAddr,
    snapshots_dir: PathBuf,
    history_writer: Option<BufWriter<File>>,
    model: SimDiskModel,
    base_seed: u64,
    next_conn_id: u64,
    next_event_seq: u64,
    next_submit_seq: u64,
    release_counter: u32,
    data_conns: BTreeMap<u64, DataConn>,
    ctrl_conns: BTreeMap<u64, CtrlConn>,
    fork_child_conns: BTreeMap<(String, u32), usize>,
    fault_rules: BTreeMap<String, Vec<ActiveFaultRule>>,
    held_ops: Vec<PendingOp>,
    delayed_ops: Vec<PendingOp>,
}

impl SimDiskServer {
    /// Binds data and control TCP listeners, prepares history/snapshot outputs, and writes
    /// `ready_file` if configured.
    pub fn bind(config: SimDiskServerConfig) -> io::Result<Self> {
        let data_listener = TcpListener::bind(config.data_addr)?;
        data_listener.set_nonblocking(true)?;
        let data_local_addr = data_listener.local_addr()?;

        let ctrl_listener = TcpListener::bind(config.ctrl_addr)?;
        ctrl_listener.set_nonblocking(true)?;
        let ctrl_local_addr = ctrl_listener.local_addr()?;

        fs::create_dir_all(&config.snapshots_dir)?;

        let history_writer = match config.history_file {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                let file = File::create(path)?;
                Some(BufWriter::new(file))
            }
            None => None,
        };

        if let Some(ready_path) = config.ready_file {
            if let Some(parent) = ready_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let tmp_path = ready_path.with_extension("tmp");
            let ready_json = serde_json::json!({
                "data_addr": data_local_addr.to_string(),
                "ctrl_addr": ctrl_local_addr.to_string(),
            });
            fs::write(&tmp_path, format!("{ready_json}\n"))?;
            fs::rename(&tmp_path, &ready_path)?;
        }

        let mut server = Self {
            data_listener,
            ctrl_listener,
            data_local_addr,
            ctrl_local_addr,
            snapshots_dir: config.snapshots_dir,
            history_writer,
            model: SimDiskModel::new(config.seed),
            base_seed: config.seed,
            next_conn_id: 1,
            next_event_seq: 1,
            next_submit_seq: 1,
            release_counter: 0,
            data_conns: BTreeMap::new(),
            ctrl_conns: BTreeMap::new(),
            fork_child_conns: BTreeMap::new(),
            fault_rules: BTreeMap::new(),
            held_ops: Vec::new(),
            delayed_ops: Vec::new(),
        };
        if let Some(seed_dir) = config.seed_dir {
            server.load_seed_dir(&seed_dir)?;
        }
        Ok(server)
    }

    fn load_seed_dir(&mut self, seed_dir: &Path) -> io::Result<()> {
        const SEED_PID: u32 = 0;
        const SEED_FD: i32 = 1;

        if !seed_dir.is_dir() {
            return Ok(());
        }

        let mut node_dirs: Vec<(String, PathBuf)> = Vec::new();
        for entry in fs::read_dir(seed_dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if !meta.file_type().is_dir() {
                continue;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                node_dirs.push((name.to_owned(), path));
            }
        }
        node_dirs.sort_by(|a, b| a.0.cmp(&b.0));

        for (node_id, node_root) in node_dirs {
            let mut rel_dirs: Vec<String> = Vec::new();
            let mut rel_files: Vec<(String, PathBuf)> = Vec::new();
            collect_seed_entries(&node_root, "", &mut rel_dirs, &mut rel_files)?;
            if rel_dirs.is_empty() && rel_files.is_empty() {
                continue;
            }

            // 1. Create any nested directories deterministically (parents precede children).
            for rel_dir in &rel_dirs {
                let out = self
                    .model
                    .node_mut(&node_id)
                    .mkdir(rel_dir, 0o755)
                    .map_err(|e| {
                        io::Error::other(format!(
                            "simdisk seed mkdir `{node_id}/{rel_dir}` failed: errno={e}"
                        ))
                    })?;
                let rec = self.make_event(
                    &node_id,
                    0,
                    0,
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
                    0,
                );
                self.emit_event(&rec)?;
            }

            // 2. Open, write, fsync, and close each seeded file.
            for (rel_path, host_path) in &rel_files {
                let bytes = fs::read(host_path)?;
                let open_out = self
                    .model
                    .node_mut(&node_id)
                    .open(
                        SEED_PID,
                        SEED_FD,
                        rel_path,
                        SIMDISK_O_CREAT | SIMDISK_O_WRONLY | SIMDISK_O_TRUNC,
                        0o644,
                    )
                    .map_err(|e| {
                        io::Error::other(format!(
                            "simdisk seed open `{node_id}/{rel_path}` failed: errno={e}"
                        ))
                    })?;
                let open_rec = self.make_event(
                    &node_id,
                    0,
                    0,
                    SimDiskPhase::Complete,
                    SimDiskOp::Open,
                    Some(open_out.ino),
                    Some(open_out.dir_inode),
                    Some(open_out.path.clone()),
                    None,
                    None,
                    None,
                    open_out.staged_size,
                    open_out.durable_size,
                    0,
                );
                self.emit_event(&open_rec)?;

                if !bytes.is_empty() {
                    let w_out = self
                        .model
                        .node_mut(&node_id)
                        .write(SEED_PID, SEED_FD, &bytes, 0, false, None)
                        .map_err(|e| {
                            io::Error::other(format!(
                                "simdisk seed write `{node_id}/{rel_path}` failed: errno={e}"
                            ))
                        })?;
                    let w_rec = self.make_event(
                        &node_id,
                        0,
                        0,
                        SimDiskPhase::Complete,
                        SimDiskOp::Write,
                        Some(w_out.ino),
                        Some(open_out.dir_inode),
                        Some(open_out.path.clone()),
                        None,
                        Some(w_out.offset),
                        Some(w_out.written as u64),
                        Some(w_out.staged_size),
                        Some(w_out.durable_size),
                        0,
                    );
                    self.emit_event(&w_rec)?;
                }

                let f_out = self
                    .model
                    .node_mut(&node_id)
                    .sync_fd(SEED_PID, SEED_FD)
                    .map_err(|e| {
                        io::Error::other(format!(
                            "simdisk seed fsync `{node_id}/{rel_path}` failed: errno={e}"
                        ))
                    })?;
                let f_rec = self.make_event(
                    &node_id,
                    0,
                    0,
                    SimDiskPhase::Complete,
                    SimDiskOp::Fsync,
                    Some(f_out.ino),
                    Some(open_out.dir_inode),
                    Some(open_out.path),
                    None,
                    None,
                    None,
                    f_out.staged_size,
                    f_out.durable_size,
                    0,
                );
                self.emit_event(&f_rec)?;

                let _ = self.model.node_mut(&node_id).close(SEED_PID, SEED_FD);
            }

            // 3. Fsync root and all created subdirectories so every seeded entry is durable.
            let mut dirs_to_sync = vec![String::new()];
            dirs_to_sync.extend(rel_dirs);
            for dir_rel in dirs_to_sync {
                let d_open = self
                    .model
                    .node_mut(&node_id)
                    .open(
                        SEED_PID,
                        SEED_FD,
                        &dir_rel,
                        SIMDISK_O_RDONLY | SIMDISK_O_DIRECTORY,
                        0,
                    )
                    .map_err(|e| {
                        io::Error::other(format!(
                            "simdisk seed open dir `{node_id}/{dir_rel}` failed: errno={e}"
                        ))
                    })?;
                let d_sync = self
                    .model
                    .node_mut(&node_id)
                    .sync_fd(SEED_PID, SEED_FD)
                    .map_err(|e| {
                        io::Error::other(format!(
                            "simdisk seed fsync_dir `{node_id}/{dir_rel}` failed: errno={e}"
                        ))
                    })?;
                let _ = self.model.node_mut(&node_id).close(SEED_PID, SEED_FD);
                let d_rec = self.make_event(
                    &node_id,
                    0,
                    0,
                    SimDiskPhase::Complete,
                    SimDiskOp::FsyncDir,
                    Some(d_sync.ino),
                    d_sync.dir_inode,
                    Some(d_open.path),
                    None,
                    None,
                    None,
                    None,
                    None,
                    0,
                );
                self.emit_event(&d_rec)?;
            }
        }
        Ok(())
    }

    pub fn data_local_addr(&self) -> SocketAddr {
        self.data_local_addr
    }

    pub fn ctrl_local_addr(&self) -> SocketAddr {
        self.ctrl_local_addr
    }

    /// Runs the single-threaded `libc::poll` loop until `stop` becomes `true`.
    ///
    /// Pass `idle_timeout_ms = -1` for standalone daemon runs (zero idle wakeups under Shadow;
    /// interrupted by `SIGTERM`/`SIGINT`), or a small positive timeout (e.g. `20`) in tests.
    pub fn run_until(&mut self, stop: &AtomicBool, idle_timeout_ms: i32) -> io::Result<()> {
        while !stop.load(Ordering::Relaxed) {
            self.drain_due_delayed_ops()?;

            let timeout_ms = self.compute_poll_timeout_ms(idle_timeout_ms);
            let mut pollfds: Vec<libc::pollfd> =
                Vec::with_capacity(2 + self.data_conns.len() + self.ctrl_conns.len());
            let mut tags: Vec<PollTag> = Vec::with_capacity(pollfds.capacity());

            pollfds.push(libc::pollfd {
                fd: self.data_listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            tags.push(PollTag::DataListener);

            pollfds.push(libc::pollfd {
                fd: self.ctrl_listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            tags.push(PollTag::CtrlListener);

            for (&id, conn) in &self.data_conns {
                let mut events = libc::POLLIN;
                if conn.has_pending_write() {
                    events |= libc::POLLOUT;
                }
                pollfds.push(libc::pollfd {
                    fd: conn.stream.as_raw_fd(),
                    events,
                    revents: 0,
                });
                tags.push(PollTag::DataConn(id));
            }

            for (&id, conn) in &self.ctrl_conns {
                let mut events = libc::POLLIN;
                if conn.has_pending_write() {
                    events |= libc::POLLOUT;
                }
                pollfds.push(libc::pollfd {
                    fd: conn.stream.as_raw_fd(),
                    events,
                    revents: 0,
                });
                tags.push(PollTag::CtrlConn(id));
            }

            // SAFETY: pollfds points to a valid contiguous slice of length pollfds.len().
            let rc = unsafe {
                libc::poll(
                    pollfds.as_mut_ptr(),
                    pollfds.len() as libc::nfds_t,
                    timeout_ms,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }

            for (pfd, tag) in pollfds.iter().zip(tags.iter()) {
                let revents = pfd.revents;
                if revents == 0 {
                    continue;
                }
                match *tag {
                    PollTag::DataListener => self.accept_data_conns(),
                    PollTag::CtrlListener => self.accept_ctrl_conns(),
                    PollTag::DataConn(id) => self.handle_data_conn_events(id, revents)?,
                    PollTag::CtrlConn(id) => self.handle_ctrl_conn_events(id, revents)?,
                }
            }

            self.drain_due_delayed_ops()?;
        }
        if let Some(writer) = self.history_writer.as_mut() {
            let _ = writer.flush();
        }
        Ok(())
    }

    fn compute_poll_timeout_ms(&self, idle_timeout_ms: i32) -> i32 {
        let Some(earliest) = self.delayed_ops.iter().map(|op| op.ready_at_us).min() else {
            return idle_timeout_ms;
        };
        let now = sim_now_us();
        if earliest <= now {
            return 0;
        }
        let delta_ms = (earliest - now).div_ceil(1000);
        let capped = delta_ms.min(i32::MAX as u64) as i32;
        if idle_timeout_ms < 0 {
            capped
        } else {
            capped.min(idle_timeout_ms)
        }
    }

    fn accept_data_conns(&mut self) {
        loop {
            match self.data_listener.accept() {
                Ok((stream, _)) => {
                    if let Ok(conn) = DataConn::new(stream) {
                        let id = self.next_conn_id;
                        self.next_conn_id += 1;
                        self.data_conns.insert(id, conn);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    fn accept_ctrl_conns(&mut self) {
        loop {
            match self.ctrl_listener.accept() {
                Ok((stream, _)) => {
                    if let Ok(conn) = CtrlConn::new(stream) {
                        let id = self.next_conn_id;
                        self.next_conn_id += 1;
                        self.ctrl_conns.insert(id, conn);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    fn handle_data_conn_events(&mut self, conn_id: u64, revents: i16) -> io::Result<()> {
        if (revents & libc::POLLOUT) != 0 {
            if let Some(conn) = self.data_conns.get_mut(&conn_id) {
                conn.try_flush();
            }
        }

        let mut eof = (revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0;
        if (revents & libc::POLLIN) != 0 {
            let mut tmp = [0u8; 16384];
            if let Some(conn) = self.data_conns.get_mut(&conn_id) {
                loop {
                    match conn.stream.read(&mut tmp) {
                        Ok(0) => {
                            eof = true;
                            break;
                        }
                        Ok(n) => conn.read_buf.extend_from_slice(&tmp[..n]),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => {
                            eof = true;
                            break;
                        }
                    }
                }
            }
        }

        // Drain all complete framed requests from this connection's read buffer.
        while let Some(conn) = self.data_conns.get_mut(&conn_id) {
            if conn.read_buf.len() < SIMDISK_REQ_HDR_LEN {
                break;
            }
            let frame_res = match SimdiskReqHdr::decode(&conn.read_buf[..SIMDISK_REQ_HDR_LEN]) {
                Ok(hdr) => {
                    let total = SIMDISK_REQ_HDR_LEN + hdr.payload_len as usize;
                    if conn.read_buf.len() < total {
                        break;
                    }
                    let payload = conn.read_buf[SIMDISK_REQ_HDR_LEN..total].to_vec();
                    conn.read_buf.drain(..total);
                    Ok((hdr, payload))
                }
                Err(_) => Err(()),
            };

            match frame_res {
                Ok((hdr, payload)) => self.handle_data_request(conn_id, hdr, payload)?,
                Err(()) => {
                    eof = true;
                    break;
                }
            }
        }

        let should_close = eof || self.data_conns.get(&conn_id).is_none_or(|c| c.closed);
        if should_close {
            if let Some(conn) = self.data_conns.remove(&conn_id) {
                self.on_data_conn_closed(conn)?;
            }
        }
        Ok(())
    }

    fn on_data_conn_closed(&mut self, conn: DataConn) -> io::Result<()> {
        let Some(hello) = conn.hello else {
            return Ok(());
        };
        match hello.role {
            ClientRole::PrimarySentinel => {
                let t_us = sim_now_us();
                let _ = self.trigger_crash(&hello.node_id, hello.incarnation_id, t_us)?;
            }
            ClientRole::ForkChildRpcWorker => {
                let key = (hello.node_id.clone(), hello.pid);
                if let Some(count) = self.fork_child_conns.get_mut(&key) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.fork_child_conns.remove(&key);
                        if let Some(node) = self.model.nodes.get_mut(&hello.node_id) {
                            node.drop_pid_fds(hello.pid);
                        }
                    }
                }
            }
            ClientRole::RpcWorker => {}
        }
        Ok(())
    }

    fn handle_data_request(
        &mut self,
        conn_id: u64,
        hdr: SimdiskReqHdr,
        payload: Vec<u8>,
    ) -> io::Result<()> {
        let Ok(opcode) = hdr.opcode() else {
            self.send_data_reply(conn_id, SimdiskRespHdr::err(hdr.req_id, libc::EINVAL), &[]);
            return Ok(());
        };

        if opcode == WireOpcode::Hello {
            let Ok(role) = ClientRole::try_from(hdr.flags) else {
                self.send_data_reply(conn_id, SimdiskRespHdr::err(hdr.req_id, libc::EINVAL), &[]);
                return Ok(());
            };
            let Ok(node_id_str) = std::str::from_utf8(&payload) else {
                self.send_data_reply(conn_id, SimdiskRespHdr::err(hdr.req_id, libc::EINVAL), &[]);
                return Ok(());
            };
            if node_id_str.is_empty() {
                self.send_data_reply(conn_id, SimdiskRespHdr::err(hdr.req_id, libc::EINVAL), &[]);
                return Ok(());
            }
            let node_id = node_id_str.to_owned();
            let incarnation_id = u32::try_from(hdr.offset_arg).unwrap_or(0);
            let parent_pid = hdr.fd_arg.max(0) as u32;
            let pid = hdr.pid;

            let node = self.model.node_mut(&node_id);
            if incarnation_id > 0 && incarnation_id <= node.fenced_incarnation {
                self.send_data_reply(conn_id, SimdiskRespHdr::err(hdr.req_id, libc::EIO), &[]);
                return Ok(());
            }
            if role == ClientRole::ForkChildRpcWorker {
                node.clone_pid_fds(parent_pid, pid);
                *self
                    .fork_child_conns
                    .entry((node_id.clone(), pid))
                    .or_insert(0) += 1;
            }
            if let Some(conn) = self.data_conns.get_mut(&conn_id) {
                conn.hello = Some(HelloInfo {
                    node_id,
                    incarnation_id,
                    pid,
                    role,
                });
            }
            self.send_data_reply(conn_id, SimdiskRespHdr::ok(hdr.req_id, 0, 0, 0, 0), &[]);
            return Ok(());
        }

        let Some((node_id, incarnation_id)) = self.data_conns.get(&conn_id).and_then(|c| {
            c.hello
                .as_ref()
                .map(|h| (h.node_id.clone(), h.incarnation_id))
        }) else {
            self.send_data_reply(conn_id, SimdiskRespHdr::err(hdr.req_id, libc::EINVAL), &[]);
            return Ok(());
        };

        // Fence stale-incarnation connections (e.g. an in-flight RPC from a crashed parent or
        // fork child) so post-crash writes/renames can never leak across a crash boundary.
        if incarnation_id > 0 {
            let fenced = self.model.node_mut(&node_id).fenced_incarnation;
            if incarnation_id <= fenced {
                self.send_data_reply(conn_id, SimdiskRespHdr::err(hdr.req_id, libc::EIO), &[]);
                return Ok(());
            }
        }

        let submit_us = sim_now_us();
        let preview = self.preview_op(&node_id, hdr, &payload);

        if let Some(op_kind) = preview.disk_op_kind {
            if let Some(action) = self.match_fault_rule(&node_id, op_kind, &preview.match_path) {
                match action {
                    MatchedFault::Hold(fault) => {
                        if let Some(sim_op) = preview.simdisk_op {
                            let rec = SimDiskEventRecord {
                                seq: self.alloc_event_seq(),
                                node_id: node_id.clone(),
                                t_us: submit_us,
                                submit_us,
                                phase: SimDiskPhase::Held,
                                op: sim_op,
                                inode: preview.inode,
                                dir_inode: preview.dir_inode,
                                path: preview.path_opt,
                                old_path: preview.old_path,
                                write_off: preview.write_off,
                                write_len: preview.write_len,
                                staged_size: None,
                                durable_size: None,
                                errno: 0,
                                crash_id: None,
                                crash_policy: None,
                                durable_files: None,
                            };
                            self.emit_event(&rec)?;
                        }
                        let submit_seq = self.alloc_submit_seq();
                        self.held_ops.push(PendingOp {
                            submit_seq,
                            conn_id,
                            node_id,
                            submit_us,
                            ready_at_us: u64::MAX,
                            hdr,
                            payload,
                            fault,
                        });
                        return Ok(());
                    }
                    MatchedFault::Delay { delay_us, fault } => {
                        let submit_seq = self.alloc_submit_seq();
                        self.delayed_ops.push(PendingOp {
                            submit_seq,
                            conn_id,
                            node_id,
                            submit_us,
                            ready_at_us: submit_us.saturating_add(delay_us),
                            hdr,
                            payload,
                            fault,
                        });
                        return Ok(());
                    }
                    MatchedFault::Immediate(fault) => {
                        self.execute_data_op(
                            conn_id, &node_id, hdr, &payload, submit_us, submit_us, &fault,
                        )?;
                        return Ok(());
                    }
                }
            }
        }

        self.execute_data_op(
            conn_id,
            &node_id,
            hdr,
            &payload,
            submit_us,
            submit_us,
            &FaultDecision::default(),
        )
    }

    fn preview_op(&self, node_id: &str, hdr: SimdiskReqHdr, payload: &[u8]) -> OpPreview {
        let node_opt = self.model.node(node_id);
        let Ok(opcode) = hdr.opcode() else {
            return OpPreview::none();
        };
        match opcode {
            WireOpcode::Open => {
                let p = std::str::from_utf8(payload).unwrap_or("").to_owned();
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Open),
                    simdisk_op: Some(SimDiskOp::Open),
                    match_path: p.clone(),
                    path_opt: Some(p),
                    old_path: None,
                    inode: None,
                    dir_inode: None,
                    write_off: None,
                    write_len: None,
                }
            }
            WireOpcode::Pread => {
                let (inode, dir_inode, path_opt) = node_opt
                    .and_then(|n| {
                        let ofd = n.get_ofd(hdr.pid, hdr.fd_arg)?;
                        Some((
                            Some(ofd.ino),
                            n.linked_parent(ofd.ino),
                            n.linked_path(ofd.ino),
                        ))
                    })
                    .unwrap_or((None, None, None));
                let match_path = path_opt.clone().unwrap_or_default();
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Read),
                    simdisk_op: Some(SimDiskOp::Read),
                    match_path,
                    path_opt,
                    old_path: None,
                    inode,
                    dir_inode,
                    write_off: None,
                    write_len: None,
                }
            }
            WireOpcode::Write => {
                let at_offset = (hdr.flags & SIMDISK_IO_AT_OFFSET) != 0;
                let (inode, dir_inode, path_opt, write_off) = node_opt
                    .and_then(|n| {
                        let ofd = n.get_ofd(hdr.pid, hdr.fd_arg)?;
                        let off = if at_offset {
                            hdr.offset_arg.max(0) as u64
                        } else if ofd.append {
                            match n.inodes.get(&ofd.ino) {
                                Some(crate::model::Inode::File(f)) => f.staged_data.len() as u64,
                                _ => ofd.offset,
                            }
                        } else {
                            ofd.offset
                        };
                        Some((
                            Some(ofd.ino),
                            n.linked_parent(ofd.ino),
                            n.linked_path(ofd.ino),
                            Some(off),
                        ))
                    })
                    .unwrap_or((None, None, None, None));
                let match_path = path_opt.clone().unwrap_or_default();
                OpPreview {
                    disk_op_kind: Some(if at_offset {
                        DiskOpKind::Pwrite
                    } else {
                        DiskOpKind::Write
                    }),
                    simdisk_op: Some(if at_offset {
                        SimDiskOp::Pwrite
                    } else {
                        SimDiskOp::Write
                    }),
                    match_path,
                    path_opt,
                    old_path: None,
                    inode,
                    dir_inode,
                    write_off,
                    write_len: Some(payload.len() as u64),
                }
            }
            WireOpcode::TruncatePath => {
                let p = std::str::from_utf8(payload).unwrap_or("").to_owned();
                let inode = node_opt.and_then(|n| n.resolve_path(&p).ok());
                let dir_inode = inode.and_then(|i| node_opt.and_then(|n| n.linked_parent(i)));
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Truncate),
                    simdisk_op: Some(SimDiskOp::Truncate),
                    match_path: p.clone(),
                    path_opt: Some(p),
                    old_path: None,
                    inode,
                    dir_inode,
                    write_off: None,
                    write_len: Some(hdr.offset_arg.max(0) as u64),
                }
            }
            WireOpcode::Ftruncate => {
                let (inode, dir_inode, path_opt) = node_opt
                    .and_then(|n| {
                        let ofd = n.get_ofd(hdr.pid, hdr.fd_arg)?;
                        Some((
                            Some(ofd.ino),
                            n.linked_parent(ofd.ino),
                            n.linked_path(ofd.ino),
                        ))
                    })
                    .unwrap_or((None, None, None));
                let match_path = path_opt.clone().unwrap_or_default();
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Truncate),
                    simdisk_op: Some(SimDiskOp::Ftruncate),
                    match_path,
                    path_opt,
                    old_path: None,
                    inode,
                    dir_inode,
                    write_off: None,
                    write_len: Some(hdr.offset_arg.max(0) as u64),
                }
            }
            WireOpcode::Fsync | WireOpcode::Fdatasync => {
                let is_datasync = opcode == WireOpcode::Fdatasync;
                let (inode, dir_inode, path_opt, is_dir) = node_opt
                    .and_then(|n| {
                        let ofd = n.get_ofd(hdr.pid, hdr.fd_arg)?;
                        Some((
                            Some(ofd.ino),
                            n.linked_parent(ofd.ino),
                            n.linked_path(ofd.ino),
                            ofd.is_dir,
                        ))
                    })
                    .unwrap_or((None, None, None, false));
                let match_path = path_opt.clone().unwrap_or_default();
                let (disk_op_kind, simdisk_op) = if is_dir {
                    (DiskOpKind::FsyncDir, SimDiskOp::FsyncDir)
                } else if is_datasync {
                    (DiskOpKind::Fdatasync, SimDiskOp::Fdatasync)
                } else {
                    (DiskOpKind::Fsync, SimDiskOp::Fsync)
                };
                OpPreview {
                    disk_op_kind: Some(disk_op_kind),
                    simdisk_op: Some(simdisk_op),
                    match_path,
                    path_opt,
                    old_path: None,
                    inode,
                    dir_inode,
                    write_off: None,
                    write_len: None,
                }
            }
            WireOpcode::Rename => {
                let (old_p, new_p) = decode_rename_payload(payload).unwrap_or_default();
                let inode = node_opt.and_then(|n| n.resolve_path(&old_p).ok());
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Rename),
                    simdisk_op: Some(SimDiskOp::Rename),
                    match_path: new_p.clone(),
                    path_opt: Some(new_p),
                    old_path: Some(old_p),
                    inode,
                    dir_inode: None,
                    write_off: None,
                    write_len: None,
                }
            }
            WireOpcode::Unlink => {
                let p = std::str::from_utf8(payload).unwrap_or("").to_owned();
                let inode = node_opt.and_then(|n| n.resolve_path(&p).ok());
                let dir_inode = inode.and_then(|i| node_opt.and_then(|n| n.linked_parent(i)));
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Unlink),
                    simdisk_op: Some(SimDiskOp::Unlink),
                    match_path: p.clone(),
                    path_opt: Some(p),
                    old_path: None,
                    inode,
                    dir_inode,
                    write_off: None,
                    write_len: None,
                }
            }
            WireOpcode::Mkdir => {
                let p = std::str::from_utf8(payload).unwrap_or("").to_owned();
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Mkdir),
                    simdisk_op: Some(SimDiskOp::Mkdir),
                    match_path: p.clone(),
                    path_opt: Some(p),
                    old_path: None,
                    inode: None,
                    dir_inode: None,
                    write_off: None,
                    write_len: None,
                }
            }
            WireOpcode::Rmdir => {
                let p = std::str::from_utf8(payload).unwrap_or("").to_owned();
                let inode = node_opt.and_then(|n| n.resolve_path(&p).ok());
                let dir_inode = inode.and_then(|i| node_opt.and_then(|n| n.linked_parent(i)));
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Rmdir),
                    simdisk_op: Some(SimDiskOp::Rmdir),
                    match_path: p.clone(),
                    path_opt: Some(p),
                    old_path: None,
                    inode,
                    dir_inode,
                    write_off: None,
                    write_len: None,
                }
            }
            WireOpcode::Stat => {
                let p = std::str::from_utf8(payload).unwrap_or("").to_owned();
                let inode = node_opt.and_then(|n| n.resolve_path(&p).ok());
                let dir_inode = inode.and_then(|i| node_opt.and_then(|n| n.linked_parent(i)));
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Stat),
                    simdisk_op: Some(SimDiskOp::Stat),
                    match_path: p.clone(),
                    path_opt: Some(p),
                    old_path: None,
                    inode,
                    dir_inode,
                    write_off: None,
                    write_len: None,
                }
            }
            WireOpcode::Fstat => {
                let (inode, dir_inode, path_opt) = node_opt
                    .and_then(|n| {
                        let ofd = n.get_ofd(hdr.pid, hdr.fd_arg)?;
                        Some((
                            Some(ofd.ino),
                            n.linked_parent(ofd.ino),
                            n.linked_path(ofd.ino),
                        ))
                    })
                    .unwrap_or((None, None, None));
                let match_path = path_opt.clone().unwrap_or_default();
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Fstat),
                    simdisk_op: Some(SimDiskOp::Fstat),
                    match_path,
                    path_opt,
                    old_path: None,
                    inode,
                    dir_inode,
                    write_off: None,
                    write_len: None,
                }
            }
            WireOpcode::Readdir => {
                let (inode, dir_inode, path_opt) = if !payload.is_empty() {
                    let p = std::str::from_utf8(payload).unwrap_or("").to_owned();
                    let ino = node_opt.and_then(|n| n.resolve_path(&p).ok());
                    let parent = ino.and_then(|i| node_opt.and_then(|n| n.linked_parent(i)));
                    (ino, parent, Some(p))
                } else {
                    node_opt
                        .and_then(|n| {
                            let ofd = n.get_ofd(hdr.pid, hdr.fd_arg)?;
                            Some((
                                Some(ofd.ino),
                                n.linked_parent(ofd.ino),
                                n.linked_path(ofd.ino),
                            ))
                        })
                        .unwrap_or((None, None, None))
                };
                let match_path = path_opt.clone().unwrap_or_default();
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Readdir),
                    simdisk_op: Some(SimDiskOp::Readdir),
                    match_path,
                    path_opt,
                    old_path: None,
                    inode,
                    dir_inode,
                    write_off: None,
                    write_len: None,
                }
            }
            WireOpcode::Access => {
                let p = std::str::from_utf8(payload).unwrap_or("").to_owned();
                let inode = node_opt.and_then(|n| n.resolve_path(&p).ok());
                let dir_inode = inode.and_then(|i| node_opt.and_then(|n| n.linked_parent(i)));
                OpPreview {
                    disk_op_kind: Some(DiskOpKind::Access),
                    simdisk_op: Some(SimDiskOp::Access),
                    match_path: p.clone(),
                    path_opt: Some(p),
                    old_path: None,
                    inode,
                    dir_inode,
                    write_off: None,
                    write_len: None,
                }
            }
            _ => OpPreview::none(),
        }
    }

    fn match_fault_rule(
        &mut self,
        node_id: &str,
        op_kind: DiskOpKind,
        path: &str,
    ) -> Option<MatchedFault> {
        let rules = self.fault_rules.get_mut(node_id)?;
        for active in rules.iter_mut() {
            if !active.rule.ops.contains(&op_kind) {
                continue;
            }
            if !glob_match(&active.rule.path_glob, path) {
                continue;
            }
            if let Some(max_hits) = active.rule.max_hits {
                if active.hits >= max_hits {
                    continue;
                }
            }
            if active.skipped < active.rule.skip_hits {
                active.skipped += 1;
                continue;
            }
            active.hits += 1;
            let decision = FaultDecision {
                rule_id: Some(active.rule.rule_id),
                fail_errno: active.rule.fail_errno,
                error_dirty_behavior: active.rule.error_dirty_behavior,
                short_write_bytes: active.rule.short_write_bytes,
            };
            if active.rule.hold {
                return Some(MatchedFault::Hold(decision));
            }
            if active.rule.delay_min_us.is_some() || active.rule.delay_max_us.is_some() {
                let min_us = active.rule.delay_min_us.unwrap_or(0);
                let max_us = active.rule.delay_max_us.unwrap_or(min_us).max(min_us);
                let delay_us = if min_us == max_us {
                    min_us
                } else {
                    let span = (max_us - min_us).saturating_add(1);
                    min_us + (active.rng.next_u64() % span)
                };
                return Some(MatchedFault::Delay {
                    delay_us,
                    fault: decision,
                });
            }
            return Some(MatchedFault::Immediate(decision));
        }
        None
    }

    fn drain_due_delayed_ops(&mut self) -> io::Result<()> {
        let now = sim_now_us();
        let mut due = Vec::new();
        let mut remaining = Vec::new();
        for op in self.delayed_ops.drain(..) {
            if op.ready_at_us <= now {
                due.push(op);
            } else {
                remaining.push(op);
            }
        }
        self.delayed_ops = remaining;
        due.sort_by_key(|op| (op.ready_at_us, op.submit_seq));
        for op in due {
            let t_us = sim_now_us();
            self.execute_data_op(
                op.conn_id,
                &op.node_id,
                op.hdr,
                &op.payload,
                op.submit_us,
                t_us,
                &op.fault,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_data_op(
        &mut self,
        conn_id: u64,
        node_id: &str,
        hdr: SimdiskReqHdr,
        payload: &[u8],
        submit_us: u64,
        t_us: u64,
        fault: &FaultDecision,
    ) -> io::Result<()> {
        let Ok(opcode) = hdr.opcode() else {
            self.send_data_reply(conn_id, SimdiskRespHdr::err(hdr.req_id, libc::EINVAL), &[]);
            return Ok(());
        };
        let injected_err = fault.fail_errno.map(injected_errno_code);

        let mut resp_payload = Vec::new();
        let mut event_to_emit: Option<SimDiskEventRecord> = None;

        let resp_hdr = match opcode {
            WireOpcode::Hello => SimdiskRespHdr::ok(hdr.req_id, 0, 0, 0, 0),
            WireOpcode::Open => {
                let Ok(path) = std::str::from_utf8(payload) else {
                    self.send_data_reply(
                        conn_id,
                        SimdiskRespHdr::err(hdr.req_id, libc::EINVAL),
                        &[],
                    );
                    return Ok(());
                };
                if let Some(errno) = injected_err {
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Open,
                        None,
                        None,
                        Some(path.to_owned()),
                        None,
                        None,
                        None,
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    match self.model.node_mut(node_id).open(
                        hdr.pid,
                        hdr.fd_arg,
                        path,
                        hdr.flags,
                        hdr.reserved,
                    ) {
                        Ok(out) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                SimDiskOp::Open,
                                Some(out.ino),
                                Some(out.dir_inode),
                                Some(out.path),
                                None,
                                None,
                                None,
                                out.staged_size,
                                out.durable_size,
                                0,
                            ));
                            SimdiskRespHdr::ok(
                                hdr.req_id,
                                out.ofd_id as i64,
                                out.ino,
                                0,
                                u32::from(out.is_dir),
                            )
                        }
                        Err(errno) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                SimDiskOp::Open,
                                None,
                                None,
                                Some(path.to_owned()),
                                None,
                                None,
                                None,
                                None,
                                None,
                                errno,
                            ));
                            SimdiskRespHdr::err(hdr.req_id, errno)
                        }
                    }
                }
            }
            WireOpcode::Close => match self.model.node_mut(node_id).close(hdr.pid, hdr.fd_arg) {
                Ok(ino) => SimdiskRespHdr::ok(hdr.req_id, 0, ino, 0, 0),
                Err(errno) => SimdiskRespHdr::err(hdr.req_id, errno),
            },
            WireOpcode::Dup => {
                let new_fd = i32::try_from(hdr.offset_arg).unwrap_or(-1);
                match self
                    .model
                    .node_mut(node_id)
                    .dup(hdr.pid, hdr.fd_arg, new_fd)
                {
                    Ok((ofd_id, ino, is_dir)) => {
                        SimdiskRespHdr::ok(hdr.req_id, ofd_id as i64, ino, 0, u32::from(is_dir))
                    }
                    Err(errno) => SimdiskRespHdr::err(hdr.req_id, errno),
                }
            }
            WireOpcode::Pread => {
                if let Some(errno) = injected_err {
                    let prev = self.preview_op(node_id, hdr, payload);
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Read,
                        prev.inode,
                        prev.dir_inode,
                        prev.path_opt,
                        None,
                        None,
                        None,
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    let at_offset = (hdr.flags & SIMDISK_IO_AT_OFFSET) != 0;
                    let req_len = (hdr.reserved as usize).min(SIMDISK_MAX_CHUNK_BYTES);
                    match self.model.node_mut(node_id).read(
                        hdr.pid,
                        hdr.fd_arg,
                        req_len,
                        hdr.offset_arg,
                        at_offset,
                    ) {
                        Ok((bytes, ino)) => {
                            let n = bytes.len();
                            resp_payload = bytes;
                            SimdiskRespHdr::ok(hdr.req_id, n as i64, ino, n as u32, 0)
                        }
                        Err(errno) => SimdiskRespHdr::err(hdr.req_id, errno),
                    }
                }
            }
            WireOpcode::Write => {
                let at_offset = (hdr.flags & SIMDISK_IO_AT_OFFSET) != 0;
                let sim_op = if at_offset {
                    SimDiskOp::Pwrite
                } else {
                    SimDiskOp::Write
                };
                if let Some(errno) = injected_err {
                    let prev = self.preview_op(node_id, hdr, payload);
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        sim_op,
                        prev.inode,
                        prev.dir_inode,
                        prev.path_opt,
                        None,
                        prev.write_off,
                        Some(payload.len() as u64),
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    match self.model.node_mut(node_id).write(
                        hdr.pid,
                        hdr.fd_arg,
                        payload,
                        hdr.offset_arg,
                        at_offset,
                        fault.short_write_bytes,
                    ) {
                        Ok(out) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                sim_op,
                                Some(out.ino),
                                out.dir_inode,
                                out.path,
                                None,
                                Some(out.offset),
                                Some(out.written as u64),
                                Some(out.staged_size),
                                Some(out.durable_size),
                                0,
                            ));
                            SimdiskRespHdr::ok(hdr.req_id, out.written as i64, out.ino, 0, 0)
                        }
                        Err(errno) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                sim_op,
                                None,
                                None,
                                None,
                                None,
                                None,
                                Some(payload.len() as u64),
                                None,
                                None,
                                errno,
                            ));
                            SimdiskRespHdr::err(hdr.req_id, errno)
                        }
                    }
                }
            }
            WireOpcode::Lseek => match self.model.node_mut(node_id).lseek(
                hdr.pid,
                hdr.fd_arg,
                hdr.offset_arg,
                hdr.flags,
            ) {
                Ok((new_off, ino)) => SimdiskRespHdr::ok(hdr.req_id, new_off, ino, 0, 0),
                Err(errno) => SimdiskRespHdr::err(hdr.req_id, errno),
            },
            WireOpcode::TruncatePath => {
                let Ok(path) = std::str::from_utf8(payload) else {
                    self.send_data_reply(
                        conn_id,
                        SimdiskRespHdr::err(hdr.req_id, libc::EINVAL),
                        &[],
                    );
                    return Ok(());
                };
                if let Some(errno) = injected_err {
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Truncate,
                        None,
                        None,
                        Some(path.to_owned()),
                        None,
                        None,
                        Some(hdr.offset_arg.max(0) as u64),
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    match self
                        .model
                        .node_mut(node_id)
                        .truncate_path(path, hdr.offset_arg)
                    {
                        Ok(out) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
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
                                0,
                            ));
                            SimdiskRespHdr::ok(hdr.req_id, 0, out.ino, 0, 0)
                        }
                        Err(errno) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                SimDiskOp::Truncate,
                                None,
                                None,
                                Some(path.to_owned()),
                                None,
                                None,
                                Some(hdr.offset_arg.max(0) as u64),
                                None,
                                None,
                                errno,
                            ));
                            SimdiskRespHdr::err(hdr.req_id, errno)
                        }
                    }
                }
            }
            WireOpcode::Ftruncate => {
                if let Some(errno) = injected_err {
                    let prev = self.preview_op(node_id, hdr, payload);
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Ftruncate,
                        prev.inode,
                        prev.dir_inode,
                        prev.path_opt,
                        None,
                        None,
                        Some(hdr.offset_arg.max(0) as u64),
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    match self.model.node_mut(node_id).ftruncate(
                        hdr.pid,
                        hdr.fd_arg,
                        hdr.offset_arg,
                    ) {
                        Ok(out) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                SimDiskOp::Ftruncate,
                                Some(out.ino),
                                out.dir_inode,
                                out.path,
                                None,
                                None,
                                Some(out.new_len),
                                Some(out.staged_size),
                                Some(out.durable_size),
                                0,
                            ));
                            SimdiskRespHdr::ok(hdr.req_id, 0, out.ino, 0, 0)
                        }
                        Err(errno) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                SimDiskOp::Ftruncate,
                                None,
                                None,
                                None,
                                None,
                                None,
                                Some(hdr.offset_arg.max(0) as u64),
                                None,
                                None,
                                errno,
                            ));
                            SimdiskRespHdr::err(hdr.req_id, errno)
                        }
                    }
                }
            }
            WireOpcode::Fsync | WireOpcode::Fdatasync => {
                let is_datasync = opcode == WireOpcode::Fdatasync;
                if let Some(errno) = injected_err {
                    match self.model.node_mut(node_id).fail_sync_fd(
                        hdr.pid,
                        hdr.fd_arg,
                        fault.error_dirty_behavior,
                    ) {
                        Ok(out) => {
                            let sim_op = if out.is_dir {
                                SimDiskOp::FsyncDir
                            } else if is_datasync {
                                SimDiskOp::Fdatasync
                            } else {
                                SimDiskOp::Fsync
                            };
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                sim_op,
                                Some(out.ino),
                                out.dir_inode,
                                out.path,
                                None,
                                None,
                                None,
                                out.staged_size,
                                out.durable_size,
                                errno,
                            ));
                            SimdiskRespHdr::err(hdr.req_id, errno)
                        }
                        Err(e) => SimdiskRespHdr::err(hdr.req_id, e),
                    }
                } else {
                    match self.model.node_mut(node_id).sync_fd(hdr.pid, hdr.fd_arg) {
                        Ok(out) => {
                            let sim_op = if out.is_dir {
                                SimDiskOp::FsyncDir
                            } else if is_datasync {
                                SimDiskOp::Fdatasync
                            } else {
                                SimDiskOp::Fsync
                            };
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                sim_op,
                                Some(out.ino),
                                out.dir_inode,
                                out.path,
                                None,
                                None,
                                None,
                                out.staged_size,
                                out.durable_size,
                                0,
                            ));
                            SimdiskRespHdr::ok(hdr.req_id, 0, out.ino, 0, 0)
                        }
                        Err(errno) => {
                            let sim_op = if is_datasync {
                                SimDiskOp::Fdatasync
                            } else {
                                SimDiskOp::Fsync
                            };
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                sim_op,
                                None,
                                None,
                                None,
                                None,
                                None,
                                None,
                                None,
                                None,
                                errno,
                            ));
                            SimdiskRespHdr::err(hdr.req_id, errno)
                        }
                    }
                }
            }
            WireOpcode::Rename => {
                let Ok((old_p, new_p)) = decode_rename_payload(payload) else {
                    self.send_data_reply(
                        conn_id,
                        SimdiskRespHdr::err(hdr.req_id, libc::EINVAL),
                        &[],
                    );
                    return Ok(());
                };
                if let Some(errno) = injected_err {
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Rename,
                        None,
                        None,
                        Some(new_p),
                        Some(old_p),
                        None,
                        None,
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    match self
                        .model
                        .node_mut(node_id)
                        .rename(&old_p, &new_p, hdr.flags)
                    {
                        Ok(out) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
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
                                0,
                            ));
                            SimdiskRespHdr::ok(hdr.req_id, 0, out.ino, 0, 0)
                        }
                        Err(errno) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                SimDiskOp::Rename,
                                None,
                                None,
                                Some(new_p),
                                Some(old_p),
                                None,
                                None,
                                None,
                                None,
                                errno,
                            ));
                            SimdiskRespHdr::err(hdr.req_id, errno)
                        }
                    }
                }
            }
            WireOpcode::Unlink => {
                let Ok(path) = std::str::from_utf8(payload) else {
                    self.send_data_reply(
                        conn_id,
                        SimdiskRespHdr::err(hdr.req_id, libc::EINVAL),
                        &[],
                    );
                    return Ok(());
                };
                if let Some(errno) = injected_err {
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Unlink,
                        None,
                        None,
                        Some(path.to_owned()),
                        None,
                        None,
                        None,
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    match self.model.node_mut(node_id).unlink(path) {
                        Ok(out) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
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
                                0,
                            ));
                            SimdiskRespHdr::ok(hdr.req_id, 0, out.ino, 0, 0)
                        }
                        Err(errno) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                SimDiskOp::Unlink,
                                None,
                                None,
                                Some(path.to_owned()),
                                None,
                                None,
                                None,
                                None,
                                None,
                                errno,
                            ));
                            SimdiskRespHdr::err(hdr.req_id, errno)
                        }
                    }
                }
            }
            WireOpcode::Mkdir => {
                let Ok(path) = std::str::from_utf8(payload) else {
                    self.send_data_reply(
                        conn_id,
                        SimdiskRespHdr::err(hdr.req_id, libc::EINVAL),
                        &[],
                    );
                    return Ok(());
                };
                if let Some(errno) = injected_err {
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Mkdir,
                        None,
                        None,
                        Some(path.to_owned()),
                        None,
                        None,
                        None,
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    match self.model.node_mut(node_id).mkdir(path, hdr.reserved) {
                        Ok(out) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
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
                                0,
                            ));
                            SimdiskRespHdr::ok(hdr.req_id, 0, out.ino, 0, 0)
                        }
                        Err(errno) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                SimDiskOp::Mkdir,
                                None,
                                None,
                                Some(path.to_owned()),
                                None,
                                None,
                                None,
                                None,
                                None,
                                errno,
                            ));
                            SimdiskRespHdr::err(hdr.req_id, errno)
                        }
                    }
                }
            }
            WireOpcode::Rmdir => {
                let Ok(path) = std::str::from_utf8(payload) else {
                    self.send_data_reply(
                        conn_id,
                        SimdiskRespHdr::err(hdr.req_id, libc::EINVAL),
                        &[],
                    );
                    return Ok(());
                };
                if let Some(errno) = injected_err {
                    let prev = self.preview_op(node_id, hdr, payload);
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Rmdir,
                        prev.inode,
                        prev.dir_inode,
                        Some(path.to_owned()),
                        None,
                        None,
                        None,
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    match self.model.node_mut(node_id).rmdir(path) {
                        Ok(out) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                SimDiskOp::Rmdir,
                                Some(out.ino),
                                Some(out.dir_inode),
                                Some(out.path),
                                None,
                                None,
                                None,
                                None,
                                None,
                                0,
                            ));
                            SimdiskRespHdr::ok(hdr.req_id, 0, out.ino, 0, 0)
                        }
                        Err(errno) => {
                            event_to_emit = Some(self.make_event(
                                node_id,
                                submit_us,
                                t_us,
                                SimDiskPhase::Complete,
                                SimDiskOp::Rmdir,
                                None,
                                None,
                                Some(path.to_owned()),
                                None,
                                None,
                                None,
                                None,
                                None,
                                errno,
                            ));
                            SimdiskRespHdr::err(hdr.req_id, errno)
                        }
                    }
                }
            }
            WireOpcode::Stat => {
                let Ok(path) = std::str::from_utf8(payload) else {
                    self.send_data_reply(
                        conn_id,
                        SimdiskRespHdr::err(hdr.req_id, libc::EINVAL),
                        &[],
                    );
                    return Ok(());
                };
                if let Some(errno) = injected_err {
                    let prev = self.preview_op(node_id, hdr, payload);
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Stat,
                        prev.inode,
                        prev.dir_inode,
                        Some(path.to_owned()),
                        None,
                        None,
                        None,
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    match self.model.node_mut(node_id).stat_path(path) {
                        Ok(st) => {
                            let enc = st.encode();
                            resp_payload.extend_from_slice(&enc);
                            SimdiskRespHdr::ok(hdr.req_id, 0, st.ino, enc.len() as u32, 0)
                        }
                        Err(errno) => SimdiskRespHdr::err(hdr.req_id, errno),
                    }
                }
            }
            WireOpcode::Fstat => {
                if let Some(errno) = injected_err {
                    let prev = self.preview_op(node_id, hdr, payload);
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Fstat,
                        prev.inode,
                        prev.dir_inode,
                        prev.path_opt,
                        None,
                        None,
                        None,
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    match self.model.node_mut(node_id).fstat(hdr.pid, hdr.fd_arg) {
                        Ok(st) => {
                            let enc = st.encode();
                            resp_payload.extend_from_slice(&enc);
                            SimdiskRespHdr::ok(hdr.req_id, 0, st.ino, enc.len() as u32, 0)
                        }
                        Err(errno) => SimdiskRespHdr::err(hdr.req_id, errno),
                    }
                }
            }
            WireOpcode::Readdir => {
                if let Some(errno) = injected_err {
                    let prev = self.preview_op(node_id, hdr, payload);
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Readdir,
                        prev.inode,
                        prev.dir_inode,
                        prev.path_opt,
                        None,
                        None,
                        None,
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    let res = if !payload.is_empty() {
                        match std::str::from_utf8(payload) {
                            Ok(p) => self.model.node_mut(node_id).readdir_path(p),
                            Err(_) => Err(libc::EINVAL),
                        }
                    } else {
                        self.model.node_mut(node_id).readdir_fd(hdr.pid, hdr.fd_arg)
                    };
                    match res {
                        Ok((dir_ino, entries)) => {
                            let count = entries.len() as i64;
                            let enc = encode_readdir_payload(&entries);
                            let len = enc.len() as u32;
                            resp_payload = enc;
                            SimdiskRespHdr::ok(hdr.req_id, count, dir_ino, len, 0)
                        }
                        Err(errno) => SimdiskRespHdr::err(hdr.req_id, errno),
                    }
                }
            }
            WireOpcode::Flock => match self
                .model
                .node_mut(node_id)
                .flock(hdr.pid, hdr.fd_arg, hdr.flags)
            {
                Ok(ino) => SimdiskRespHdr::ok(hdr.req_id, 0, ino, 0, 0),
                Err(errno) => SimdiskRespHdr::err(hdr.req_id, errno),
            },
            WireOpcode::Access => {
                let Ok(path) = std::str::from_utf8(payload) else {
                    self.send_data_reply(
                        conn_id,
                        SimdiskRespHdr::err(hdr.req_id, libc::EINVAL),
                        &[],
                    );
                    return Ok(());
                };
                if let Some(errno) = injected_err {
                    let prev = self.preview_op(node_id, hdr, payload);
                    event_to_emit = Some(self.make_event(
                        node_id,
                        submit_us,
                        t_us,
                        SimDiskPhase::Complete,
                        SimDiskOp::Access,
                        prev.inode,
                        prev.dir_inode,
                        Some(path.to_owned()),
                        None,
                        None,
                        None,
                        None,
                        None,
                        errno,
                    ));
                    SimdiskRespHdr::err(hdr.req_id, errno)
                } else {
                    match self.model.node_mut(node_id).access(path, hdr.flags) {
                        Ok(ino) => SimdiskRespHdr::ok(hdr.req_id, 0, ino, 0, 0),
                        Err(errno) => SimdiskRespHdr::err(hdr.req_id, errno),
                    }
                }
            }
        };

        if let Some(rec) = event_to_emit {
            self.emit_event(&rec)?;
        }
        self.send_data_reply(conn_id, resp_hdr, &resp_payload);
        Ok(())
    }

    fn send_data_reply(&mut self, conn_id: u64, hdr: SimdiskRespHdr, payload: &[u8]) {
        if let Some(conn) = self.data_conns.get_mut(&conn_id) {
            conn.queue_response(hdr, payload);
        }
    }

    fn handle_ctrl_conn_events(&mut self, conn_id: u64, revents: i16) -> io::Result<()> {
        if (revents & libc::POLLOUT) != 0 {
            if let Some(conn) = self.ctrl_conns.get_mut(&conn_id) {
                conn.try_flush();
            }
        }

        let mut eof = (revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0;
        if (revents & libc::POLLIN) != 0 {
            let mut tmp = [0u8; 4096];
            if let Some(conn) = self.ctrl_conns.get_mut(&conn_id) {
                loop {
                    match conn.stream.read(&mut tmp) {
                        Ok(0) => {
                            eof = true;
                            break;
                        }
                        Ok(n) => conn.read_buf.extend_from_slice(&tmp[..n]),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => {
                            eof = true;
                            break;
                        }
                    }
                }
            }
        }

        loop {
            let line_opt = match self.ctrl_conns.get_mut(&conn_id) {
                Some(conn) => {
                    if let Some(nl) = conn.read_buf.iter().position(|&b| b == b'\n') {
                        let line_bytes: Vec<u8> = conn.read_buf.drain(..=nl).collect();
                        Some(line_bytes)
                    } else {
                        None
                    }
                }
                None => None,
            };
            let Some(line_bytes) = line_opt else {
                break;
            };
            let trimmed = String::from_utf8_lossy(&line_bytes).trim().to_owned();
            if trimmed.is_empty() {
                continue;
            }
            self.handle_ctrl_line(conn_id, &trimmed)?;
        }

        let hard_err = (revents & (libc::POLLERR | libc::POLLNVAL)) != 0;
        let should_close = hard_err
            || self
                .ctrl_conns
                .get(&conn_id)
                .is_none_or(|c| c.closed || (eof && !c.has_pending_write()));
        if should_close {
            self.ctrl_conns.remove(&conn_id);
        }
        Ok(())
    }

    fn handle_ctrl_line(&mut self, conn_id: u64, line: &str) -> io::Result<()> {
        let cmd: SimDiskCtrlCmd = match serde_json::from_str(line) {
            Ok(c) => c,
            Err(e) => {
                self.send_ctrl_resp(
                    conn_id,
                    &SimDiskCtrlResp {
                        ok: false,
                        crash_id: None,
                        error: Some(format!("invalid control command: {e}")),
                    },
                );
                return Ok(());
            }
        };

        let resp = match cmd {
            SimDiskCtrlCmd::SetFault { node_id, rule } => {
                let _ = self.model.node_mut(&node_id);
                let rule_seed = rule.rng_seed.unwrap_or(self.base_seed) ^ rule.rule_id;
                let active = ActiveFaultRule {
                    rng: derive_rng(rule_seed, &node_id, rule.rule_id as u32),
                    rule,
                    skipped: 0,
                    hits: 0,
                };
                let list = self.fault_rules.entry(node_id).or_default();
                if let Some(slot) = list
                    .iter_mut()
                    .find(|r| r.rule.rule_id == active.rule.rule_id)
                {
                    *slot = active;
                } else {
                    list.push(active);
                }
                SimDiskCtrlResp {
                    ok: true,
                    crash_id: None,
                    error: None,
                }
            }
            SimDiskCtrlCmd::ReleaseHolds {
                node_id,
                rule_id,
                order,
                seed,
            } => {
                self.release_holds(&node_id, rule_id, order, seed)?;
                SimDiskCtrlResp {
                    ok: true,
                    crash_id: None,
                    error: None,
                }
            }
            SimDiskCtrlCmd::ClearFaults { node_id } => {
                self.fault_rules.remove(&node_id);
                SimDiskCtrlResp {
                    ok: true,
                    crash_id: None,
                    error: None,
                }
            }
            SimDiskCtrlCmd::SetCrashPolicy {
                node_id,
                policy,
                seed,
            } => {
                let node = self.model.node_mut(&node_id);
                node.crash_policy = policy;
                node.crash_seed_override = seed;
                SimDiskCtrlResp {
                    ok: true,
                    crash_id: None,
                    error: None,
                }
            }
            SimDiskCtrlCmd::FenceCrash {
                node_id,
                incarnation_id,
            } => {
                let t_us = sim_now_us();
                let crash_id = self.trigger_crash(&node_id, incarnation_id, t_us)?;
                SimDiskCtrlResp {
                    ok: true,
                    crash_id: Some(crash_id),
                    error: None,
                }
            }
            SimDiskCtrlCmd::Finalize => {
                self.finalize_all_nodes()?;
                SimDiskCtrlResp {
                    ok: true,
                    crash_id: None,
                    error: None,
                }
            }
            SimDiskCtrlCmd::Subscribe => {
                if let Some(conn) = self.ctrl_conns.get_mut(&conn_id) {
                    conn.subscribed = true;
                }
                SimDiskCtrlResp {
                    ok: true,
                    crash_id: None,
                    error: None,
                }
            }
        };

        self.send_ctrl_resp(conn_id, &resp);
        Ok(())
    }

    fn send_ctrl_resp(&mut self, conn_id: u64, resp: &SimDiskCtrlResp) {
        if let Ok(line) = serde_json::to_string(resp) {
            if let Some(conn) = self.ctrl_conns.get_mut(&conn_id) {
                conn.queue_line(&line);
            }
        }
    }

    fn release_holds(
        &mut self,
        node_id: &str,
        rule_id: Option<u64>,
        order: ReleaseOrder,
        seed: Option<u64>,
    ) -> io::Result<()> {
        let mut to_release = Vec::new();
        let mut remaining = Vec::new();
        for op in self.held_ops.drain(..) {
            let matches =
                op.node_id == node_id && rule_id.is_none_or(|rid| op.fault.rule_id == Some(rid));
            if matches {
                to_release.push(op);
            } else {
                remaining.push(op);
            }
        }
        self.held_ops = remaining;

        match order {
            ReleaseOrder::Fifo => {
                to_release.sort_by_key(|op| op.submit_seq);
            }
            ReleaseOrder::Lifo => {
                to_release.sort_by_key(|op| std::cmp::Reverse(op.submit_seq));
            }
            ReleaseOrder::SeededShuffle => {
                to_release.sort_by_key(|op| op.submit_seq);
                self.release_counter = self.release_counter.wrapping_add(1);
                let mut rng = derive_rng(
                    seed.unwrap_or(self.base_seed),
                    node_id,
                    self.release_counter,
                );
                for i in (1..to_release.len()).rev() {
                    let j = (rng.next_u64() as usize) % (i + 1);
                    to_release.swap(i, j);
                }
            }
        }

        for op in to_release {
            let t_us = sim_now_us();
            self.execute_data_op(
                op.conn_id,
                &op.node_id,
                op.hdr,
                &op.payload,
                op.submit_us,
                t_us,
                &op.fault,
            )?;
        }
        Ok(())
    }

    fn trigger_crash(
        &mut self,
        node_id: &str,
        incarnation_id: u32,
        crash_t_us: u64,
    ) -> io::Result<u32> {
        {
            let node = self.model.node_mut(node_id);
            if incarnation_id > 0 && incarnation_id <= node.fenced_incarnation {
                return Ok(node.crash_count);
            }
        }

        // Partition pending held & delayed ops for this node.
        let mut node_pending = Vec::new();
        let mut kept_held = Vec::new();
        for op in self.held_ops.drain(..) {
            if op.node_id == node_id {
                node_pending.push(op);
            } else {
                kept_held.push(op);
            }
        }
        self.held_ops = kept_held;

        let mut kept_delayed = Vec::new();
        for op in self.delayed_ops.drain(..) {
            if op.node_id == node_id {
                node_pending.push(op);
            } else {
                kept_delayed.push(op);
            }
        }
        self.delayed_ops = kept_delayed;

        let policy = self.model.node_mut(node_id).crash_policy;
        if policy == CrashPolicy::Land {
            node_pending.sort_by_key(|op| op.submit_seq);
            for op in node_pending {
                self.execute_data_op(
                    op.conn_id,
                    &op.node_id,
                    op.hdr,
                    &op.payload,
                    op.submit_us,
                    crash_t_us,
                    &op.fault,
                )?;
            }
        }

        // Clear any leftover fork-child refcounts for this crashed node.
        self.fork_child_conns
            .retain(|(nid, _), _| nid.as_str() != node_id);

        let outcome = {
            let node = self.model.node_mut(node_id);
            let out = node.apply_crash();
            node.fenced_incarnation = node.fenced_incarnation.max(incarnation_id);
            out
        };

        // Emit explicit synthetic Complete records BEFORE the Crash event (Fixes #3 & #7).
        for syn in outcome.synthetic_events {
            let rec = self.make_event(
                node_id,
                crash_t_us,
                crash_t_us,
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
                0,
            );
            self.emit_event(&rec)?;
        }

        let target_dir = crash_snapshot_dir(&self.snapshots_dir, node_id, outcome.crash_id);
        let durable_files = {
            let node = self.model.node_mut(node_id);
            materialize_durable_tree(node, &target_dir)?
        };

        let crash_rec = SimDiskEventRecord {
            seq: self.alloc_event_seq(),
            node_id: node_id.to_owned(),
            t_us: crash_t_us,
            submit_us: crash_t_us,
            phase: SimDiskPhase::Crash,
            op: SimDiskOp::Crash,
            inode: None,
            dir_inode: None,
            path: None,
            old_path: None,
            write_off: None,
            write_len: None,
            staged_size: None,
            durable_size: None,
            errno: 0,
            crash_id: Some(outcome.crash_id),
            crash_policy: Some(outcome.policy),
            durable_files: Some(durable_files),
        };
        self.emit_event(&crash_rec)?;

        Ok(outcome.crash_id)
    }

    fn finalize_all_nodes(&mut self) -> io::Result<()> {
        let node_ids: Vec<String> = self.model.nodes.keys().cloned().collect();
        let t_us = sim_now_us();
        for node_id in node_ids {
            let target_dir = final_snapshot_dir(&self.snapshots_dir, &node_id);
            let durable_files = {
                let node = self.model.node_mut(&node_id);
                materialize_durable_tree(node, &target_dir)?
            };
            let rec = SimDiskEventRecord {
                seq: self.alloc_event_seq(),
                node_id,
                t_us,
                submit_us: t_us,
                phase: SimDiskPhase::FinalSnapshot,
                op: SimDiskOp::FinalSnapshot,
                inode: None,
                dir_inode: None,
                path: None,
                old_path: None,
                write_off: None,
                write_len: None,
                staged_size: None,
                durable_size: None,
                errno: 0,
                crash_id: None,
                crash_policy: None,
                durable_files: Some(durable_files),
            };
            self.emit_event(&rec)?;
        }
        if let Some(writer) = self.history_writer.as_mut() {
            writer.flush()?;
        }
        Ok(())
    }

    fn emit_event(&mut self, rec: &SimDiskEventRecord) -> io::Result<()> {
        let line =
            serde_json::to_string(rec).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
        if let Some(writer) = self.history_writer.as_mut() {
            writeln!(writer, "{line}")?;
            writer.flush()?;
        }
        for conn in self.ctrl_conns.values_mut() {
            if conn.subscribed && !conn.closed {
                conn.queue_line(&line);
            }
        }
        Ok(())
    }

    fn alloc_event_seq(&mut self) -> u64 {
        let seq = self.next_event_seq;
        self.next_event_seq += 1;
        seq
    }

    fn alloc_submit_seq(&mut self) -> u64 {
        let seq = self.next_submit_seq;
        self.next_submit_seq += 1;
        seq
    }

    #[allow(clippy::too_many_arguments)]
    fn make_event(
        &mut self,
        node_id: &str,
        submit_us: u64,
        t_us: u64,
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
        errno: i32,
    ) -> SimDiskEventRecord {
        SimDiskEventRecord {
            seq: self.alloc_event_seq(),
            node_id: node_id.to_owned(),
            t_us,
            submit_us,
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
            errno,
            crash_id: None,
            crash_policy: None,
            durable_files: None,
        }
    }
}

enum PollTag {
    DataListener,
    CtrlListener,
    DataConn(u64),
    CtrlConn(u64),
}

enum MatchedFault {
    Hold(FaultDecision),
    Delay { delay_us: u64, fault: FaultDecision },
    Immediate(FaultDecision),
}

impl OpPreview {
    fn none() -> Self {
        Self {
            disk_op_kind: None,
            simdisk_op: None,
            match_path: String::new(),
            path_opt: None,
            old_path: None,
            inode: None,
            dir_inode: None,
            write_off: None,
            write_len: None,
        }
    }
}

fn collect_seed_entries(
    host_dir: &Path,
    rel_prefix: &str,
    rel_dirs: &mut Vec<String>,
    rel_files: &mut Vec<(String, PathBuf)>,
) -> io::Result<()> {
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(host_dir)? {
        let entry = entry?;
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            entries.push((name.to_owned(), path));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in entries {
        let meta = fs::symlink_metadata(&path)?;
        let rel = if rel_prefix.is_empty() {
            name
        } else {
            format!("{rel_prefix}/{name}")
        };
        if meta.file_type().is_dir() {
            rel_dirs.push(rel.clone());
            collect_seed_entries(&path, &rel, rel_dirs, rel_files)?;
        } else if meta.file_type().is_file() {
            rel_files.push((rel, path));
        }
    }
    Ok(())
}

fn injected_errno_code(e: InjectedErrno) -> i32 {
    match e {
        InjectedErrno::Eio => libc::EIO,
        InjectedErrno::Enospc => libc::ENOSPC,
    }
}

/// Returns `0`-based simulated monotonic time in microseconds.
///
/// Subtracts [`SHADOW_EPOCH_US`] unconditionally whenever raw `CLOCK_MONOTONIC` is at or
/// above Shadow v3.3.0's `2000-01-01T00:00:00Z` epoch.
pub fn sim_now_us() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid stack-allocated timespec.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 {
        return 0;
    }
    let raw_us = (ts.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000);
    if raw_us >= SHADOW_EPOCH_US {
        raw_us - SHADOW_EPOCH_US
    } else {
        raw_us
    }
}
