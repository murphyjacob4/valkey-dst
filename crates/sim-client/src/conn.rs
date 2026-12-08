// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Non-blocking RESP2/RESP3 TCP connection with exact user-space write-buffer
//! byte accounting (`bytes_sent_to_kernel`) and strict `wire_seq` handshake
//! parity with Valkey's `resetClient` (`src/networking.c:3822`).

use crate::resp::{encode_command_bytes, encode_inline_command_bytes, RespDecoder};
use crate::tls::TlsConnSpec;
use dst_schema::{ByteStr, ClientTrackingMode, RespProtocolVersion, RespValue, WorkerAuthSpec};
use rustls::ClientConnection;
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

/// Default reconnect backoff after disconnect or timeout (50 ms).
pub const RECONNECT_BACKOFF_US: u64 = 50_000;

const COMPACT_THRESHOLD: usize = 65_536;
const TLS_PLAINTEXT_CHUNK_MAX: usize = 16_384;

/// Connection lifecycle state for [`RespConn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    Disconnected,
    Connecting,
    TlsHandshake,
    HandshakePhase1,
    HandshakePhase2,
    Ready,
}

/// Handshake options applied on every new TCP incarnation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeConfig {
    pub protocol: RespProtocolVersion,
    pub tracking: ClientTrackingMode,
    pub tracking_prefixes: Vec<String>,
    pub tracking_noloop: bool,
    pub tracking_optin: bool,
    pub send_readonly_on_replica: bool,
    pub auth: Option<WorkerAuthSpec>,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        Self {
            protocol: RespProtocolVersion::Resp2,
            tracking: ClientTrackingMode::Off,
            tracking_prefixes: Vec::new(),
            tracking_noloop: false,
            tracking_optin: false,
            send_readonly_on_replica: false,
            auth: None,
        }
    }
}

/// Result of flushing queued bytes from user space to the kernel socket buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteProgress {
    pub bytes_sent: u64,
    pub wrote_any: bool,
    pub closed_err: Option<String>,
}

/// Result of a non-blocking read + RESP decode pass.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReadOutcome {
    pub frames: Vec<RespValue>,
    pub became_ready: bool,
    pub closed_err: Option<String>,
}

/// Opens a non-blocking IPv4/IPv6 TCP socket and starts `connect(2)`.
///
/// Returns `(fd, connected_immediately)`. Never blocks on Blackhole partitions.
pub(crate) fn open_nonblocking_tcp(addr: SocketAddr) -> Result<(OwnedFd, bool), String> {
    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    // SAFETY: standard POSIX socket(2) call with valid domain/type constants.
    let raw = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(format!("socket: {}", io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a newly created valid fd owned solely by this `OwnedFd`.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let nodelay: libc::c_int = 1;
    // SAFETY: `fd` is a valid TCP socket and `&nodelay` points to a valid `c_int`.
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&nodelay as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };

    let rc = match addr {
        SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `sa` is an initialized `sockaddr_in` with matching size.
            unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&sa as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: `sa` is an initialized `sockaddr_in6` with matching size.
            unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&sa as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };

    if rc == 0 {
        return Ok((fd, true));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EINPROGRESS) {
        return Ok((fd, false));
    }
    Err(format!("connect: {err}"))
}

/// Checks non-blocking `connect(2)` completion via `getsockopt(SO_ERROR)`.
pub(crate) fn check_connect_complete(fd: RawFd) -> Result<(), String> {
    let mut so_err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is an open socket and `so_err`/`len` are valid stack outputs.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut so_err as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(format!("getsockopt: {}", io::Error::last_os_error()));
    }
    if so_err != 0 {
        return Err(format!(
            "connect_err: {}",
            io::Error::from_raw_os_error(so_err)
        ));
    }
    Ok(())
}

/// Thin non-blocking `read(2)` wrapper.
pub(crate) fn nonblocking_read(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `fd` is a valid open descriptor and `buf` is a valid writable slice.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// Thin non-blocking `write(2)` wrapper.
pub(crate) fn nonblocking_write(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: `fd` is a valid open descriptor and `buf` is a valid readable slice.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// Non-blocking `Read`/`Write` adapter over a `RawFd` for `rustls::ClientConnection`.
struct RawFdIo(RawFd);

impl io::Read for RawFdIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        nonblocking_read(self.0, buf)
    }
}

impl io::Write for RawFdIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        nonblocking_write(self.0, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Active fragmented-write schedule dripping queued bytes in bounded chunks across `poll()` turns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WriteFragmentPlan {
    chunk_bytes: usize,
    delay_us: u64,
    next_write_at_us: u64,
    remaining_chunks: u16,
}

/// Non-blocking RESP2/RESP3 connection with exact owned write-buffer accounting.
pub struct RespConn {
    fd: Option<OwnedFd>,
    pub addr: SocketAddr,
    pub conn_id: String,
    pub handshake: HandshakeConfig,
    pub state: ConnState,
    pub write_buf: Vec<u8>,
    pub write_pos: usize,
    pub total_queued_bytes: u64,
    pub read_buf: Vec<u8>,
    pub read_pos: usize,
    pub next_wire_seq: u64,
    pub cur_db: u32,
    pub connect_start_us: u64,
    pub reconnect_after_us: u64,
    hs_expected: usize,
    hs_received: usize,
    tls_spec: Option<TlsConnSpec>,
    tls: Option<ClientConnection>,
    tls_plain_sent: u64,
    tls_inflight_plain_end: u64,
    write_fragment: Option<WriteFragmentPlan>,
}

impl RespConn {
    /// Creates a new disconnected [`RespConn`] targeting `addr`.
    pub fn new(addr: SocketAddr, handshake: HandshakeConfig) -> Self {
        Self {
            fd: None,
            addr,
            conn_id: String::new(),
            handshake,
            state: ConnState::Disconnected,
            write_buf: Vec::new(),
            write_pos: 0,
            total_queued_bytes: 0,
            read_buf: Vec::new(),
            read_pos: 0,
            next_wire_seq: 0,
            cur_db: 0,
            connect_start_us: 0,
            reconnect_after_us: 0,
            hs_expected: 0,
            hs_received: 0,
            tls_spec: None,
            tls: None,
            tls_plain_sent: 0,
            tls_inflight_plain_end: 0,
            write_fragment: None,
        }
    }

    /// Attaches client-side `rustls` TLS parameters to this connection.
    pub fn with_tls(mut self, spec: TlsConnSpec) -> Self {
        self.tls_spec = Some(spec);
        self
    }

    /// Returns the raw file descriptor if a socket is currently open.
    pub fn raw_fd(&self) -> Option<RawFd> {
        self.fd.as_ref().map(AsRawFd::as_raw_fd)
    }

    /// Returns `true` when the handshake has succeeded and workload commands may be sent.
    pub fn is_ready(&self) -> bool {
        self.state == ConnState::Ready && self.fd.is_some()
    }

    /// Returns `true` when there are unsent bytes remaining in `write_buf` or `rustls`.
    pub fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len() || self.tls.as_ref().is_some_and(|t| t.wants_write())
    }

    /// Returns `true` when the connection is currently in `Connecting` or handshake states.
    pub fn is_connecting_or_handshaking(&self) -> bool {
        matches!(
            self.state,
            ConnState::Connecting
                | ConnState::TlsHandshake
                | ConnState::HandshakePhase1
                | ConnState::HandshakePhase2
        )
    }

    /// Returns `true` when disconnected and past its reconnect backoff deadline.
    pub fn can_reconnect(&self, now_us: u64) -> bool {
        self.state == ConnState::Disconnected && now_us >= self.reconnect_after_us
    }

    /// Returns `true` when a connect or handshake attempt has exceeded `timeout_us`.
    pub fn is_connect_timed_out(&self, now_us: u64, timeout_us: u64) -> bool {
        self.is_connecting_or_handshaking()
            && now_us.saturating_sub(self.connect_start_us) >= timeout_us
    }

    /// Returns `true` when fragmented writes are waiting for their inter-chunk timer.
    pub fn is_fragment_write_delayed(&self, now_us: u64) -> bool {
        self.state == ConnState::Ready
            && self.write_pos < self.write_buf.len()
            && self
                .write_fragment
                .is_some_and(|p| now_us < p.next_write_at_us)
    }

    /// Returns the next scheduled fragmented-write wakeup timestamp, if any.
    pub fn next_fragment_write_at_us(&self) -> Option<u64> {
        if self.state == ConnState::Ready && self.write_pos < self.write_buf.len() {
            self.write_fragment.map(|p| p.next_write_at_us)
        } else {
            None
        }
    }

    /// Arms chunked/fragmented write pacing for currently queued plaintext bytes.
    pub fn arm_write_fragment(
        &mut self,
        chunk_bytes: usize,
        delay_us: u64,
        max_chunks: u16,
        now_us: u64,
    ) {
        if self.state == ConnState::Ready && chunk_bytes > 0 && max_chunks > 0 {
            self.write_fragment = Some(WriteFragmentPlan {
                chunk_bytes,
                delay_us,
                next_write_at_us: now_us,
                remaining_chunks: max_chunks,
            });
        }
    }

    /// Clears any active fragmented-write pacing so remaining bytes flush immediately.
    pub fn clear_write_fragment(&mut self) {
        self.write_fragment = None;
    }

    /// Returns the `libc::poll` event mask for this connection, or `None` if disconnected.
    pub fn poll_events(&self) -> Option<(RawFd, i16)> {
        self.poll_events_with_options(u64::MAX, false)
    }

    /// Returns the `libc::poll` event mask respecting fragmented-write timers and
    /// slow-reader `POLLIN` pausing.
    pub fn poll_events_with_options(&self, now_us: u64, pause_read: bool) -> Option<(RawFd, i16)> {
        let fd = self.raw_fd()?;
        if self.state == ConnState::Connecting {
            return Some((fd, libc::POLLOUT));
        }
        let mut events = 0i16;
        if !(self.state == ConnState::Ready && pause_read) {
            events |= libc::POLLIN;
        }
        if self.has_pending_write() && !self.is_fragment_write_delayed(now_us) {
            events |= libc::POLLOUT;
        }
        Some((fd, events))
    }

    /// Starts a non-blocking TCP connection with a fresh `conn_id`.
    ///
    /// On synchronous failure, transitions cleanly to `Disconnected` with backoff and
    /// returns `Err(reason)`.
    pub fn start_connect(&mut self, conn_id: String, now_us: u64) -> Result<(), String> {
        self.tls = None;
        self.reset_buffers();
        self.conn_id = conn_id;
        self.connect_start_us = now_us;
        match open_nonblocking_tcp(self.addr) {
            Ok((fd, connected_now)) => {
                self.fd = Some(fd);
                if connected_now {
                    self.begin_after_tcp_connect(now_us)?;
                } else {
                    self.state = ConnState::Connecting;
                }
                Ok(())
            }
            Err(err) => {
                self.force_close(now_us, RECONNECT_BACKOFF_US);
                Err(err)
            }
        }
    }

    /// Completes a pending non-blocking `connect(2)` after `POLLOUT`/`POLLERR`/`POLLHUP`.
    pub fn finish_connect(&mut self, now_us: u64) -> Result<(), String> {
        if self.state != ConnState::Connecting {
            return Ok(());
        }
        let Some(fd) = self.raw_fd() else {
            return Err("connect_missing_fd".into());
        };
        if let Err(err) = check_connect_complete(fd) {
            self.force_close(now_us, RECONNECT_BACKOFF_US);
            return Err(err);
        }
        self.begin_after_tcp_connect(now_us)
    }

    fn begin_after_tcp_connect(&mut self, now_us: u64) -> Result<(), String> {
        if let Some(spec) = self.tls_spec.clone() {
            self.reset_buffers();
            let conn = ClientConnection::new(Arc::clone(&spec.config), spec.server_name)
                .map_err(|e| format!("tls_init:{e}"))?;
            self.tls = Some(conn);
            self.state = ConnState::TlsHandshake;
            let Some(fd) = self.raw_fd() else {
                return Err("tls_missing_fd".into());
            };
            let (_, werr) = self.drain_tls_ciphertext(fd);
            if let Some(err) = werr {
                self.force_close(now_us, RECONNECT_BACKOFF_US);
                return Err(err);
            }
            Ok(())
        } else {
            self.begin_handshake_phase1(now_us)
        }
    }

    fn begin_handshake_phase1(&mut self, now_us: u64) -> Result<(), String> {
        self.reset_buffers();
        self.state = ConnState::HandshakePhase1;
        self.hs_expected = 2;
        self.hs_received = 0;

        // wire_seq = 0: CLIENT SETNAME dst:<conn_id>
        let setname = [
            ByteStr::from("CLIENT"),
            ByteStr::from("SETNAME"),
            ByteStr::from(format!("dst:{}", self.conn_id)),
        ];
        let (seq0, _, _) = self.queue_command(&setname);
        debug_assert_eq!(seq0, 0);

        // wire_seq = 1: PING readiness gate (wait for +PONG before Phase 2 or workload ops).
        let ping = [ByteStr::from("PING")];
        let (seq1, _, _) = self.queue_command(&ping);
        debug_assert_eq!(seq1, 1);

        let prog = self.flush_writes(now_us);
        if let Some(err) = prog.closed_err {
            self.force_close(now_us, RECONNECT_BACKOFF_US);
            return Err(err);
        }
        Ok(())
    }

    fn begin_handshake_phase2(&mut self, now_us: u64) -> Result<bool, String> {
        let mut count = 0usize;
        if let Some(ref auth) = self.handshake.auth {
            let cmd = [
                ByteStr::from("AUTH"),
                ByteStr::from(auth.username.as_str()),
                ByteStr::from(auth.password.as_str()),
            ];
            self.queue_command(&cmd);
            count += 1;
        }
        if self.handshake.protocol == RespProtocolVersion::Resp3 {
            let cmd = [ByteStr::from("HELLO"), ByteStr::from("3")];
            self.queue_command(&cmd);
            count += 1;
        }
        match self.handshake.tracking {
            ClientTrackingMode::Off => {}
            ClientTrackingMode::Standard => {
                let mut cmd = vec![
                    ByteStr::from("CLIENT"),
                    ByteStr::from("TRACKING"),
                    ByteStr::from("ON"),
                ];
                if self.handshake.tracking_optin {
                    cmd.push(ByteStr::from("OPTIN"));
                }
                if self.handshake.tracking_noloop {
                    cmd.push(ByteStr::from("NOLOOP"));
                }
                self.queue_command(&cmd);
                count += 1;
            }
            ClientTrackingMode::Bcast => {
                let mut cmd = vec![
                    ByteStr::from("CLIENT"),
                    ByteStr::from("TRACKING"),
                    ByteStr::from("ON"),
                    ByteStr::from("BCAST"),
                ];
                for pfx in &self.handshake.tracking_prefixes {
                    cmd.push(ByteStr::from("PREFIX"));
                    cmd.push(ByteStr::from(pfx.as_str()));
                }
                if self.handshake.tracking_noloop {
                    cmd.push(ByteStr::from("NOLOOP"));
                }
                self.queue_command(&cmd);
                count += 1;
            }
        }
        if self.handshake.send_readonly_on_replica {
            let cmd = [ByteStr::from("READONLY")];
            self.queue_command(&cmd);
            count += 1;
        }

        if count == 0 {
            self.state = ConnState::Ready;
            self.hs_expected = 0;
            self.hs_received = 0;
            return Ok(true);
        }

        self.state = ConnState::HandshakePhase2;
        self.hs_expected = count;
        self.hs_received = 0;
        let prog = self.flush_writes(now_us);
        if let Some(err) = prog.closed_err {
            self.force_close(now_us, RECONNECT_BACKOFF_US);
            return Err(err);
        }
        Ok(false)
    }

    /// Encodes `argv` into `write_buf`, advancing `next_wire_seq` and `total_queued_bytes`.
    ///
    /// Returns `(wire_seq, stream_start, stream_end)`.
    pub fn queue_command(&mut self, argv: &[ByteStr]) -> (u64, u64, u64) {
        let wire_seq = self.next_wire_seq;
        self.next_wire_seq += 1;
        let stream_start = self.total_queued_bytes;
        let before = self.write_buf.len();
        encode_command_bytes(argv, &mut self.write_buf);
        let encoded_len = (self.write_buf.len() - before) as u64;
        self.total_queued_bytes += encoded_len;
        (wire_seq, stream_start, self.total_queued_bytes)
    }

    /// Encodes `argv` using Valkey inline text protocol (`CMD arg1 arg2\r\n`) when eligible,
    /// falling back to standard RESP multibulk if any token is not inline-safe.
    ///
    /// Returns `(wire_seq, stream_start, stream_end)`.
    pub fn queue_inline_command(&mut self, argv: &[ByteStr]) -> (u64, u64, u64) {
        let wire_seq = self.next_wire_seq;
        self.next_wire_seq += 1;
        let stream_start = self.total_queued_bytes;
        let before = self.write_buf.len();
        if !encode_inline_command_bytes(argv, &mut self.write_buf) {
            encode_command_bytes(argv, &mut self.write_buf);
        }
        let encoded_len = (self.write_buf.len() - before) as u64;
        self.total_queued_bytes += encoded_len;
        (wire_seq, stream_start, self.total_queued_bytes)
    }

    /// Exact total number of queued plaintext bytes accepted by the kernel `write(2)` syscall
    /// (or conservatively committed as soon as >= 1 byte of their enclosing TLS record reaches
    /// `write(2)`).
    pub fn bytes_sent_to_kernel(&self) -> u64 {
        if self.tls_spec.is_some() {
            self.tls_plain_sent
        } else {
            self.total_queued_bytes
                .saturating_sub((self.write_buf.len() - self.write_pos) as u64)
        }
    }

    fn drain_tls_ciphertext(&mut self, fd: RawFd) -> (bool, Option<String>) {
        let Some(tls) = self.tls.as_mut() else {
            return (false, None);
        };
        let mut io = RawFdIo(fd);
        let mut wrote_any = false;
        while tls.wants_write() {
            match tls.write_tls(&mut io) {
                Ok(0) => return (wrote_any, Some("write_eof".into())),
                Ok(_) => {
                    wrote_any = true;
                    if self.tls_inflight_plain_end > self.tls_plain_sent {
                        self.tls_plain_sent = self.tls_inflight_plain_end;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return (wrote_any, Some(format!("write_err:{e}"))),
            }
        }
        (wrote_any, None)
    }

    /// Flushes queued RESP bytes (or pending TLS ciphertext) to the socket without blocking.
    ///
    /// When `write_fragment` is armed on a `Ready` connection, emits at most one bounded
    /// chunk per call (honoring `next_write_at_us` inter-chunk pacing) across both TCP and TLS.
    pub fn flush_writes(&mut self, pre_write_us: u64) -> WriteProgress {
        let Some(fd) = self.raw_fd() else {
            return WriteProgress {
                bytes_sent: self.bytes_sent_to_kernel(),
                wrote_any: false,
                closed_err: Some("disconnected".into()),
            };
        };

        let active_frag = if self.state == ConnState::Ready {
            self.write_fragment
        } else {
            None
        };

        if self.tls.is_some() {
            let (mut wrote_any, mut closed_err) = self.drain_tls_ciphertext(fd);
            if self.state != ConnState::TlsHandshake {
                let mut chunks_fed = 0u16;
                while closed_err.is_none()
                    && self.write_pos < self.write_buf.len()
                    && !self.tls.as_ref().is_some_and(|t| t.wants_write())
                {
                    let max_plain = if let Some(plan) = active_frag {
                        if pre_write_us < plan.next_write_at_us || chunks_fed > 0 {
                            break;
                        }
                        plan.chunk_bytes.min(TLS_PLAINTEXT_CHUNK_MAX)
                    } else {
                        TLS_PLAINTEXT_CHUNK_MAX
                    };
                    let chunk_len = (self.write_buf.len() - self.write_pos).min(max_plain);
                    let fed = {
                        let tls = self.tls.as_mut().expect("tls present");
                        tls.writer()
                            .write(&self.write_buf[self.write_pos..self.write_pos + chunk_len])
                    };
                    match fed {
                        Ok(0) => {
                            closed_err = Some("tls_write_zero".into());
                            break;
                        }
                        Ok(n) => {
                            self.write_pos += n;
                            chunks_fed += 1;
                            self.tls_inflight_plain_end = self
                                .total_queued_bytes
                                .saturating_sub((self.write_buf.len() - self.write_pos) as u64);
                            let (w, err) = self.drain_tls_ciphertext(fd);
                            wrote_any |= w;
                            closed_err = err;
                        }
                        Err(e) => {
                            closed_err = Some(format!("tls_writer_err:{e}"));
                            break;
                        }
                    }
                }
                if let Some(mut plan) = active_frag {
                    if self.write_pos >= self.write_buf.len() || plan.remaining_chunks <= 1 {
                        self.write_fragment = None;
                    } else if chunks_fed > 0 {
                        plan.remaining_chunks -= 1;
                        plan.next_write_at_us = pre_write_us.saturating_add(plan.delay_us);
                        self.write_fragment = Some(plan);
                    }
                }
            }
            if self.write_pos == self.write_buf.len() {
                self.write_buf.clear();
                self.write_pos = 0;
                self.write_fragment = None;
            } else if self.write_pos > COMPACT_THRESHOLD {
                self.write_buf.drain(..self.write_pos);
                self.write_pos = 0;
            }
            return WriteProgress {
                bytes_sent: self.bytes_sent_to_kernel(),
                wrote_any,
                closed_err,
            };
        }

        let mut wrote_any = false;
        let mut closed_err = None;
        if let Some(mut plan) = active_frag {
            if pre_write_us >= plan.next_write_at_us && self.write_pos < self.write_buf.len() {
                let end = (self.write_pos + plan.chunk_bytes).min(self.write_buf.len());
                loop {
                    match nonblocking_write(fd, &self.write_buf[self.write_pos..end]) {
                        Ok(0) => {
                            closed_err = Some("write_eof".into());
                            break;
                        }
                        Ok(n) => {
                            self.write_pos += n;
                            wrote_any = true;
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => {
                            closed_err = Some(format!("write_err:{e}"));
                            break;
                        }
                    }
                }
                if self.write_pos >= self.write_buf.len() || plan.remaining_chunks <= 1 {
                    self.write_fragment = None;
                } else if wrote_any {
                    plan.remaining_chunks -= 1;
                    plan.next_write_at_us = pre_write_us.saturating_add(plan.delay_us);
                    self.write_fragment = Some(plan);
                }
            }
        } else {
            while self.write_pos < self.write_buf.len() {
                match nonblocking_write(fd, &self.write_buf[self.write_pos..]) {
                    Ok(0) => {
                        closed_err = Some("write_eof".into());
                        break;
                    }
                    Ok(n) => {
                        self.write_pos += n;
                        wrote_any = true;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => {
                        closed_err = Some(format!("write_err:{e}"));
                        break;
                    }
                }
            }
        }

        if self.write_pos == self.write_buf.len() {
            self.write_buf.clear();
            self.write_pos = 0;
            self.write_fragment = None;
        } else if self.write_pos > COMPACT_THRESHOLD {
            self.write_buf.drain(..self.write_pos);
            self.write_pos = 0;
        }

        WriteProgress {
            bytes_sent: self.bytes_sent_to_kernel(),
            wrote_any,
            closed_err,
        }
    }

    /// Reads available bytes without blocking and decodes all complete RESP frames.
    ///
    /// Processes `TlsHandshake` / `HandshakePhase1` / `HandshakePhase2` internally,
    /// forwarding any spontaneous RESP3 `Push` frames and all post-handshake frames in
    /// arrival order.
    pub fn read_and_decode(&mut self, now_us: u64) -> ReadOutcome {
        let mut out = ReadOutcome::default();
        let Some(fd) = self.raw_fd() else {
            out.closed_err = Some("disconnected".into());
            return out;
        };

        let mut tmp = [0u8; 8192];
        let mut eof_or_err: Option<String> = None;
        if self.tls.is_some() {
            let mut peer_closed = false;
            let mut io = RawFdIo(fd);
            loop {
                let read_res = self.tls.as_mut().expect("tls present").read_tls(&mut io);
                match read_res {
                    Ok(0) => {
                        eof_or_err = Some("eof".into());
                        break;
                    }
                    Ok(_) => {
                        let proc_res = self
                            .tls
                            .as_mut()
                            .expect("tls present")
                            .process_new_packets();
                        match proc_res {
                            Ok(io_state) => {
                                if io_state.peer_has_closed() {
                                    peer_closed = true;
                                }
                                // Drain decrypted plaintext between `read_tls()` iterations so
                                // replies exceeding rustls's 64 KiB internal plaintext buffer
                                // (e.g. copy-avoided large `MGET` replies) never fail with
                                // `received plaintext buffer full`.
                                if io_state.plaintext_bytes_to_read() > 0 {
                                    if let Some(err) = drain_tls_plaintext(
                                        self.tls.as_mut().expect("tls present"),
                                        &mut self.read_buf,
                                        &mut tmp,
                                    ) {
                                        if eof_or_err.is_none() {
                                            eof_or_err = Some(err);
                                        }
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                let _ = self.drain_tls_ciphertext(fd);
                                eof_or_err = Some(format!("tls_err:{e}"));
                                break;
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => {
                        eof_or_err = Some(format!("read_err:{e}"));
                        break;
                    }
                }
            }

            // Flush any TLS handshake flight or alert generated by process_new_packets().
            let (_, werr) = self.drain_tls_ciphertext(fd);
            if eof_or_err.is_none() {
                eof_or_err = werr;
            }

            if self.state == ConnState::TlsHandshake {
                let still_handshaking = self.tls.as_ref().is_some_and(|t| t.is_handshaking());
                if still_handshaking {
                    out.closed_err = eof_or_err;
                    return out;
                }
                if let Some(err) = eof_or_err {
                    out.closed_err = Some(err);
                    return out;
                }
                if let Err(err) = self.begin_handshake_phase1(now_us) {
                    out.closed_err = Some(err);
                    return out;
                }
            }

            // Drain any remaining decrypted plaintext from rustls into `self.read_buf`.
            if let Some(tls) = self.tls.as_mut() {
                if let Some(err) = drain_tls_plaintext(tls, &mut self.read_buf, &mut tmp) {
                    if eof_or_err.is_none() {
                        eof_or_err = Some(err);
                    }
                }
            }
            if peer_closed && eof_or_err.is_none() {
                eof_or_err = Some("eof".into());
            }
        } else {
            loop {
                match nonblocking_read(fd, &mut tmp) {
                    Ok(0) => {
                        eof_or_err = Some("eof".into());
                        break;
                    }
                    Ok(n) => self.read_buf.extend_from_slice(&tmp[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => {
                        eof_or_err = Some(format!("read_err:{e}"));
                        break;
                    }
                }
            }
        }

        // Decode every complete buffered frame BEFORE reporting EOF/error so replies
        // delivered right ahead of peer FIN are never discarded.
        while self.read_pos < self.read_buf.len() {
            match RespDecoder::try_decode(&self.read_buf[self.read_pos..]) {
                Ok(Some((val, consumed))) => {
                    self.read_pos += consumed;
                    if let Err(err) = self.handle_decoded_frame(val, now_us, &mut out) {
                        out.closed_err = Some(err);
                        return out;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    out.closed_err = Some(format!("decode_err:{err}"));
                    break;
                }
            }
        }

        if self.read_pos == self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos > COMPACT_THRESHOLD {
            self.read_buf.drain(..self.read_pos);
            self.read_pos = 0;
        }

        if out.closed_err.is_none() {
            out.closed_err = eof_or_err;
        }
        out
    }

    fn handle_decoded_frame(
        &mut self,
        val: RespValue,
        now_us: u64,
        out: &mut ReadOutcome,
    ) -> Result<(), String> {
        match self.state {
            ConnState::HandshakePhase1 => {
                if matches!(val, RespValue::Push { .. }) {
                    out.frames.push(val);
                    return Ok(());
                }
                let idx = self.hs_received;
                self.hs_received += 1;
                if let RespValue::Error { code, .. } = &val {
                    return Err(format!("handshake_phase1_err:{code}"));
                }
                if idx == 1 {
                    let is_pong = match &val {
                        RespValue::Status { val } | RespValue::Bulk { val } => {
                            val.as_bytes().eq_ignore_ascii_case(b"PONG")
                        }
                        _ => false,
                    };
                    if !is_pong {
                        return Err("handshake_ping_unexpected_reply".into());
                    }
                }
                if self.hs_received >= self.hs_expected && self.begin_handshake_phase2(now_us)? {
                    out.became_ready = true;
                }
                Ok(())
            }
            ConnState::HandshakePhase2 => {
                if matches!(val, RespValue::Push { .. }) {
                    out.frames.push(val);
                    return Ok(());
                }
                self.hs_received += 1;
                if let RespValue::Error { code, .. } = &val {
                    return Err(format!("handshake_phase2_err:{code}"));
                }
                if self.hs_received >= self.hs_expected {
                    self.state = ConnState::Ready;
                    out.became_ready = true;
                }
                Ok(())
            }
            ConnState::Ready => {
                out.frames.push(val);
                Ok(())
            }
            ConnState::Disconnected | ConnState::Connecting | ConnState::TlsHandshake => Ok(()),
        }
    }

    /// Unconditionally closes the underlying fd, sets reconnect backoff, and returns the
    /// exact `bytes_sent_to_kernel()` captured immediately before clearing buffers.
    pub fn force_close(&mut self, now_us: u64, backoff_us: u64) -> u64 {
        let sent = self.bytes_sent_to_kernel();
        self.tls = None;
        self.fd = None;
        self.state = ConnState::Disconnected;
        self.reconnect_after_us = now_us.saturating_add(backoff_us);
        self.reset_buffers();
        sent
    }

    fn reset_buffers(&mut self) {
        self.write_buf.clear();
        self.write_pos = 0;
        self.total_queued_bytes = 0;
        self.read_buf.clear();
        self.read_pos = 0;
        self.next_wire_seq = 0;
        self.cur_db = 0;
        self.hs_expected = 0;
        self.hs_received = 0;
        self.tls_plain_sent = 0;
        self.tls_inflight_plain_end = 0;
        self.write_fragment = None;
    }

    #[cfg(test)]
    fn from_ready_fd(fd: OwnedFd, conn_id: &str) -> Self {
        let mut conn = Self::new(
            SocketAddr::from(([127, 0, 0, 1], 6379)),
            HandshakeConfig::default(),
        );
        conn.fd = Some(fd);
        conn.conn_id = conn_id.to_owned();
        conn.state = ConnState::Ready;
        conn
    }
}

fn drain_tls_plaintext(
    tls: &mut rustls::ClientConnection,
    read_buf: &mut Vec<u8>,
    tmp: &mut [u8],
) -> Option<String> {
    loop {
        match tls.reader().read(tmp) {
            Ok(0) => return Some("eof".into()),
            Ok(n) => read_buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => return None,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Some(format!("tls_read_err:{e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dst_schema::ClientOutcome;

    #[test]
    fn socketpair_partial_write_classifies_ok_unknown_and_unsent_failed() {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: valid 2-element stack array for AF_UNIX socketpair.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0, "socketpair failed: {}", io::Error::last_os_error());
        // SAFETY: both fds were just created by socketpair.
        let client_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: peer_fd is the other half of the newly created socketpair.
        let peer_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        // Shrink send/recv buffers so a large mid-pipeline command reliably hits EAGAIN.
        let small: libc::c_int = 4096;
        // SAFETY: valid open sockets and valid stack integer.
        unsafe {
            let _ = libc::setsockopt(
                client_fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&small as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                peer_fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&small as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        let mut conn = RespConn::from_ready_fd(client_fd, "c1");

        // Command 0: small SET that fits completely into the socket buffer.
        let (seq0, s0, e0) = conn.queue_command(&[
            ByteStr::from("SET"),
            ByteStr::from("k:0"),
            ByteStr::from("small_val"),
        ]);
        assert_eq!(seq0, 0);
        let p0 = conn.flush_writes(1_000);
        assert!(p0.closed_err.is_none());
        assert_eq!(p0.bytes_sent, e0);

        // Peer writes +OK for cmd 0 while leaving the client->peer buffer unread.
        let ok_reply = b"+OK\r\n";
        let nw = nonblocking_write(peer_fd.as_raw_fd(), ok_reply).unwrap();
        assert_eq!(nw, ok_reply.len());

        // Command 1: oversized SET (1 MiB) so write() accepts a strict prefix and hits EAGAIN.
        let big_val = vec![b'x'; 1024 * 1024];
        let (seq1, s1, e1) = conn.queue_command(&[
            ByteStr::from("SET"),
            ByteStr::from("k:1"),
            ByteStr::from(big_val),
        ]);
        assert_eq!(seq1, 1);
        assert_eq!(s1, e0);

        // Command 2: trailing pipelined SET strictly behind cmd 1 in user-space write_buf.
        let (seq2, s2, _e2) = conn.queue_command(&[
            ByteStr::from("SET"),
            ByteStr::from("k:2"),
            ByteStr::from("v:2"),
        ]);
        assert_eq!(seq2, 2);
        assert_eq!(s2, e1);

        let p1 = conn.flush_writes(2_000);
        assert!(p1.closed_err.is_none());
        assert!(
            p1.bytes_sent > s1 && p1.bytes_sent < e1,
            "expected partial write of cmd 1: bytes_sent={} s1={} e1={}",
            p1.bytes_sent,
            s1,
            e1
        );
        assert!(p1.bytes_sent <= s2);

        // Peer closes abruptly right after sending +OK for cmd 0.
        drop(peer_fd);

        let read_out = conn.read_and_decode(3_000);
        assert_eq!(read_out.frames.len(), 1);
        assert_eq!(
            read_out.frames[0],
            RespValue::Status {
                val: ByteStr::from("OK")
            }
        );
        assert!(
            read_out
                .closed_err
                .as_deref()
                .is_some_and(|e| e == "eof" || e.starts_with("read_err:")),
            "expected peer close error, got {:?}",
            read_out.closed_err
        );

        let sent = conn.force_close(3_000, RECONNECT_BACKOFF_US);
        assert_eq!(sent, p1.bytes_sent);
        assert_eq!(conn.state, ConnState::Disconnected);
        assert_eq!(conn.reconnect_after_us, 3_000 + RECONNECT_BACKOFF_US);

        // Verify exact classification invariants for cmd 0, cmd 1, and cmd 2.
        let classify = |has_reply: bool, stream_start: u64, disc_us: u64| {
            if has_reply {
                (ClientOutcome::Ok, None, Some(disc_us), None)
            } else if sent <= stream_start {
                (
                    ClientOutcome::Failed,
                    Some("unsent_before_disconnect"),
                    Some(disc_us),
                    Some(disc_us),
                )
            } else {
                (ClientOutcome::Unknown, Some("eof"), None, Some(disc_us))
            }
        };

        assert_eq!(
            classify(true, s0, 3_000),
            (ClientOutcome::Ok, None, Some(3_000), None)
        );
        assert_eq!(
            classify(false, s1, 3_000),
            (ClientOutcome::Unknown, Some("eof"), None, Some(3_000))
        );
        assert_eq!(
            classify(false, s2, 3_000),
            (
                ClientOutcome::Failed,
                Some("unsent_before_disconnect"),
                Some(3_000),
                Some(3_000)
            )
        );
    }

    #[test]
    fn handshake_auth_advances_wire_seq_and_rejects_wrongpass() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let drive_handshake = |protocol: RespProtocolVersion, auth_reply: &'static [u8]| {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");

            let hs = HandshakeConfig {
                protocol,
                auth: Some(WorkerAuthSpec {
                    username: "ro_user".into(),
                    password: "ropass".into(),
                }),
                ..HandshakeConfig::default()
            };
            let mut conn = RespConn::new(addr, hs);
            conn.start_connect("c9".into(), 1_000).expect("connect");

            let (mut srv, _) = listener.accept().expect("accept");
            srv.set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            if conn.state == ConnState::Connecting {
                conn.finish_connect(1_100).expect("finish_connect");
            }
            assert_eq!(conn.state, ConnState::HandshakePhase1);

            let mut buf = [0u8; 512];
            let n1 = srv.read(&mut buf).expect("read phase1");
            let phase1 = String::from_utf8_lossy(&buf[..n1]);
            assert!(phase1.contains("SETNAME") && phase1.contains("PING"));

            srv.write_all(b"+OK\r\n+PONG\r\n").expect("reply phase1");
            std::thread::sleep(std::time::Duration::from_millis(5));
            let r1 = conn.read_and_decode(1_200);
            assert!(r1.closed_err.is_none());
            assert_eq!(conn.state, ConnState::HandshakePhase2);

            let n2 = srv.read(&mut buf).expect("read phase2");
            let phase2 = String::from_utf8_lossy(&buf[..n2]);
            assert!(
                phase2.contains("AUTH") && phase2.contains("ro_user") && phase2.contains("ropass"),
                "phase2 missing AUTH: {phase2:?}"
            );
            if protocol == RespProtocolVersion::Resp3 {
                assert!(phase2.contains("HELLO"));
            }

            srv.write_all(auth_reply).expect("reply phase2");
            std::thread::sleep(std::time::Duration::from_millis(5));
            let r2 = conn.read_and_decode(1_300);
            (conn, r2)
        };

        // RESP2 + AUTH: SETNAME(0), PING(1), AUTH(2) -> next_wire_seq == 3.
        let (conn_r2, r2) = drive_handshake(RespProtocolVersion::Resp2, b"+OK\r\n");
        assert!(r2.became_ready && r2.closed_err.is_none());
        assert_eq!(conn_r2.state, ConnState::Ready);
        assert_eq!(conn_r2.next_wire_seq, 3);

        // RESP3 + AUTH: SETNAME(0), PING(1), AUTH(2), HELLO 3(3) -> next_wire_seq == 4.
        let (conn_r3, r3) = drive_handshake(RespProtocolVersion::Resp3, b"+OK\r\n%0\r\n");
        assert!(r3.became_ready && r3.closed_err.is_none());
        assert_eq!(conn_r3.state, ConnState::Ready);
        assert_eq!(conn_r3.next_wire_seq, 4);

        // AUTH -WRONGPASS fails handshake cleanly.
        let (_conn_bad, r_bad) = drive_handshake(
            RespProtocolVersion::Resp2,
            b"-WRONGPASS invalid username-password pair\r\n",
        );
        assert!(!r_bad.became_ready);
        assert_eq!(
            r_bad.closed_err.as_deref(),
            Some("handshake_phase2_err:WRONGPASS")
        );
    }

    #[test]
    fn fragmented_write_drips_one_byte_at_a_time_and_inline_encodes_cleanly() {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: valid 2-element stack array for AF_UNIX socketpair.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: both fds returned by socketpair(2) are valid owned descriptors.
        let client_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let peer_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let mut conn = RespConn::from_ready_fd(client_fd, "c_frag");
        let (seq0, s0, e0) = conn.queue_inline_command(&[
            ByteStr::from("SET"),
            ByteStr::from("k:0"),
            ByteStr::from("v1"),
        ]);
        assert_eq!(seq0, 0);
        assert_eq!(s0, 0);
        assert_eq!(e0, 12); // "SET k:0 v1\r\n"

        conn.arm_write_fragment(1, 500, 32, 1_000);
        // Chunk 1 at t=1000 sends exactly 1 byte, schedules next at 1500.
        let p1 = conn.flush_writes(1_000);
        assert!(p1.wrote_any && p1.closed_err.is_none());
        assert_eq!(p1.bytes_sent, 1);
        assert!(conn.is_fragment_write_delayed(1_200));
        assert_eq!(conn.next_fragment_write_at_us(), Some(1_500));

        // Poll events suppress POLLOUT while delayed and suppress POLLIN when slow-paused.
        let (_, ev_delayed) = conn.poll_events_with_options(1_200, true).unwrap();
        assert_eq!(ev_delayed, 0);
        let (_, ev_ready) = conn.poll_events_with_options(1_500, false).unwrap();
        assert_eq!(ev_ready, libc::POLLIN | libc::POLLOUT);

        // Before timer expires, flush_writes is a no-op.
        let p_early = conn.flush_writes(1_499);
        assert!(!p_early.wrote_any);
        assert_eq!(p_early.bytes_sent, 1);

        // Drain remaining 11 bytes one byte per 500us tick.
        let mut t = 1_500;
        for expected in 2..=12u64 {
            let p = conn.flush_writes(t);
            assert!(p.wrote_any && p.closed_err.is_none());
            assert_eq!(p.bytes_sent, expected);
            t += 500;
        }
        assert!(!conn.has_pending_write());
        assert_eq!(conn.next_fragment_write_at_us(), None);

        let mut received = [0u8; 32];
        let n = nonblocking_read(peer_fd.as_raw_fd(), &mut received).expect("peer read");
        assert_eq!(&received[..n], b"SET k:0 v1\r\n");
    }

    #[test]
    fn tls_read_and_decode_drains_replies_exceeding_64k_rustls_plaintext_buffer() {
        use std::fs::File;
        use std::io::{BufReader, Write};
        use std::path::PathBuf;
        use std::sync::Arc;

        let certs_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../suites/certs");
        let load_certs = |name: &str| {
            let mut r = BufReader::new(File::open(certs_dir.join(name)).expect("open cert"));
            rustls_pemfile::certs(&mut r)
                .map(|c| c.expect("parse cert"))
                .collect::<Vec<_>>()
        };
        let load_key = |name: &str| {
            let mut r = BufReader::new(File::open(certs_dir.join(name)).expect("open key"));
            rustls_pemfile::private_key(&mut r)
                .expect("parse key")
                .expect("key present")
        };

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_no_client_auth()
                .with_single_cert(load_certs("server.crt"), load_key("server.key"))
                .expect("server cert"),
        );
        let mut roots = rustls::RootCertStore::empty();
        for cert in load_certs("ca.crt") {
            roots.add(cert).expect("add ca");
        }
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: valid 2-element array for socketpair(2).
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        // Enlarge socket buffers so all >128 KiB of TLS ciphertext sit readable at once.
        let big_buf: libc::c_int = 1024 * 1024;
        for fd in fds {
            // SAFETY: valid socket fd and libc::c_int buffer.
            unsafe {
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&big_buf as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&big_buf as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        // SAFETY: both fds returned by socketpair(2) are valid owned descriptors.
        let client_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let server_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let mut server = rustls::ServerConnection::new(server_cfg).expect("server conn");
        let client = rustls::ClientConnection::new(
            client_cfg,
            rustls_pki_types::ServerName::try_from("localhost").expect("sni"),
        )
        .expect("client conn");

        let mut conn = RespConn::from_ready_fd(client_fd, "c_tls_big");
        conn.tls = Some(client);
        conn.state = ConnState::TlsHandshake;

        // Drive the TLS handshake to completion over the local socketpair.
        let mut server_io = RawFdIo(server_fd.as_raw_fd());
        for step in 0..32u64 {
            let _ = conn.flush_writes(1_000 + step);
            while let Ok(n) = server.read_tls(&mut server_io) {
                if n == 0 {
                    break;
                }
                server.process_new_packets().expect("server handshake");
            }
            while server.wants_write() {
                if server.write_tls(&mut server_io).is_err() {
                    break;
                }
            }
            let r = conn.read_and_decode(1_000 + step);
            assert_eq!(r.closed_err, None, "unexpected TLS handshake error: {r:?}");
            if !server.is_handshaking() && !conn.tls.as_ref().expect("tls").is_handshaking() {
                break;
            }
        }
        assert!(!server.is_handshaking());
        conn.state = ConnState::Ready;

        // Push a single >128 KiB RESP bulk-string reply (>2x rustls's 64 KiB plaintext buffer)
        // completely into the kernel socketpair BEFORE the client reads, then verify a single
        // `read_and_decode()` drains and decodes it cleanly without tripping
        // `received plaintext buffer full`.
        let payload = vec![b'A'; 131_072];
        let mut frame = format!("${}\r\n", payload.len()).into_bytes();
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(b"\r\n");
        let mut written = 0usize;
        let mut ciphertext_sent = 0usize;
        while written < frame.len() || server.wants_write() {
            if written < frame.len() {
                match server.writer().write(&frame[written..]) {
                    Ok(n) if n > 0 => written += n,
                    Ok(_) => {}
                    Err(e) => panic!("server writer failed at {written}: {e}"),
                }
            }
            while server.wants_write() {
                match server.write_tls(&mut server_io) {
                    Ok(n) if n > 0 => ciphertext_sent += n,
                    Ok(_) => break,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => panic!("server write_tls failed after {ciphertext_sent} bytes: {e}"),
                }
            }
        }
        assert!(
            ciphertext_sent > 131_072,
            "expected >128 KiB TLS ciphertext queued in socket, got {ciphertext_sent}"
        );

        let out = conn.read_and_decode(3_000);
        assert_eq!(
            out.closed_err, None,
            "large >64 KiB TLS reply must drain cleanly without plaintext buffer full"
        );
        assert_eq!(out.frames.len(), 1);
        assert_eq!(
            out.frames[0],
            RespValue::Bulk {
                val: ByteStr::from(payload)
            }
        );
    }
}
