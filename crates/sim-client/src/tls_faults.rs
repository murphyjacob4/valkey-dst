// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic raw-TCP adversarial TLS handshake fault attacker pools driven
//! by `sim-client`'s single-threaded `libc::poll` event loop.

#![forbid(unsafe_code)]

use crate::conn::{
    check_connect_complete, nonblocking_read, nonblocking_write, open_nonblocking_tcp,
};
use crate::eval::WorkerRng;
use dst_schema::{EndpointSelector, TlsFaultKind, TlsFaultPoolSpec, WorkloadSpec};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

const TLS_FAULT_SEED_SALT: u64 = 0x544c_5346_4155_4c54; // "TLSFAULT"
const CONNECT_TIMEOUT_US: u64 = 1_500_000;
const ERROR_DRAIN_WAIT_US: u64 = 50_000;
const SERVER_FLIGHT_WAIT_US: u64 = 200_000;
const DEFAULT_STALL_MIN_MS: u64 = 40;
const DEFAULT_STALL_MAX_MS: u64 = 180;

/// TLS 1.2/1.3 Fatal Alert record: ContentType=Alert(0x15), LegacyVersion=0x0303,
/// Length=2, Level=Fatal(0x02), Description=handshake_failure(0x28).
const TLS_FATAL_ALERT_HANDSHAKE_FAILURE: &[u8] = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];

enum AttackerState {
    Idle {
        next_attempt_us: u64,
    },
    Connecting {
        fd: OwnedFd,
        mode: TlsFaultKind,
        deadline_us: u64,
    },
    Sending {
        fd: OwnedFd,
        buf: Vec<u8>,
        pos: usize,
        deadline_us: u64,
        after_send: AfterSend,
    },
    AwaitServerFlight {
        fd: OwnedFd,
        deadline_us: u64,
        got_server_byte: bool,
    },
    Stalling {
        fd: OwnedFd,
        until_us: u64,
    },
}

#[derive(Clone, Copy)]
enum AfterSend {
    CloseNow,
    Stall { until_us: u64 },
    AwaitServerThenFatalAlert { deadline_us: u64 },
}

struct TlsAttacker {
    targets: Vec<SocketAddr>,
    modes: Vec<TlsFaultKind>,
    pacing_min_us: u64,
    pacing_max_us: u64,
    stall_min_us: u64,
    stall_max_us: u64,
    rng: WorkerRng,
    state: AttackerState,
    attempts_completed: u64,
}

impl TlsAttacker {
    fn poll_events(&self) -> Option<(RawFd, i16)> {
        match &self.state {
            AttackerState::Idle { .. } => None,
            AttackerState::Connecting { fd, .. } => Some((fd.as_raw_fd(), libc::POLLOUT)),
            AttackerState::Sending { fd, .. } => {
                Some((fd.as_raw_fd(), libc::POLLIN | libc::POLLOUT))
            }
            AttackerState::AwaitServerFlight { fd, .. } | AttackerState::Stalling { fd, .. } => {
                Some((fd.as_raw_fd(), libc::POLLIN))
            }
        }
    }

    fn earliest_wakeup_us(&self, active_window: bool) -> Option<u64> {
        match &self.state {
            AttackerState::Idle { next_attempt_us } => active_window.then_some(*next_attempt_us),
            AttackerState::Connecting { deadline_us, .. }
            | AttackerState::Sending { deadline_us, .. }
            | AttackerState::AwaitServerFlight { deadline_us, .. } => Some(*deadline_us),
            AttackerState::Stalling { until_us, .. } => Some(*until_us),
        }
    }

    fn finish_attempt(&mut self, now_us: u64) {
        self.attempts_completed = self.attempts_completed.saturating_add(1);
        let delay = self.rng.range_u64(self.pacing_min_us, self.pacing_max_us);
        self.state = AttackerState::Idle {
            next_attempt_us: now_us.saturating_add(delay),
        };
    }

    fn close_silently(&mut self) {
        self.state = AttackerState::Idle {
            next_attempt_us: u64::MAX,
        };
    }

    fn begin_mode_after_connect(
        &mut self,
        fd: OwnedFd,
        mode: TlsFaultKind,
        now_us: u64,
        stop_us: u64,
        client_hello: &[u8],
    ) {
        match mode {
            TlsFaultKind::ImmediateFin => {
                drop(fd);
                self.finish_attempt(now_us);
            }
            TlsFaultKind::PartialClientHelloFin => {
                let buf = self.slice_partial_client_hello(client_hello);
                self.enter_sending(fd, buf, now_us, stop_us, AfterSend::CloseNow);
            }
            TlsFaultKind::PartialClientHelloStall => {
                let buf = self.slice_partial_client_hello(client_hello);
                let stall_us = self.rng.range_u64(self.stall_min_us, self.stall_max_us);
                let until_us = now_us.saturating_add(stall_us).min(stop_us);
                self.enter_sending(fd, buf, now_us, stop_us, AfterSend::Stall { until_us });
            }
            TlsFaultKind::CorruptRecord => {
                let buf = self.build_corrupt_record();
                let until_us = now_us.saturating_add(ERROR_DRAIN_WAIT_US).min(stop_us);
                self.enter_sending(fd, buf, now_us, stop_us, AfterSend::Stall { until_us });
            }
            TlsFaultKind::PlaintextOnTlsPort => {
                let buf = if self.rng.next_u64() & 1 == 0 {
                    b"*1\r\n$4\r\nPING\r\n".to_vec()
                } else {
                    b"PING\r\n".to_vec()
                };
                let until_us = now_us.saturating_add(ERROR_DRAIN_WAIT_US).min(stop_us);
                self.enter_sending(fd, buf, now_us, stop_us, AfterSend::Stall { until_us });
            }
            TlsFaultKind::FatalAlertMidHandshake => {
                let deadline_us = now_us.saturating_add(SERVER_FLIGHT_WAIT_US).min(stop_us);
                self.enter_sending(
                    fd,
                    client_hello.to_vec(),
                    now_us,
                    stop_us,
                    AfterSend::AwaitServerThenFatalAlert { deadline_us },
                );
            }
        }
    }

    fn slice_partial_client_hello(&mut self, client_hello: &[u8]) -> Vec<u8> {
        let max_len = client_hello.len().saturating_sub(1).max(1);
        let cut = if self.rng.next_u64() & 1 == 0 {
            // Partial 5-byte TLS record header (1..=4 bytes).
            self.rng.range_u64(1, 4.min(max_len as u64)) as usize
        } else {
            // Record header + truncated handshake body (5..=min(36, max_len) bytes).
            let lo = 5.min(max_len as u64);
            let hi = 36.min(max_len as u64).max(lo);
            self.rng.range_u64(lo, hi) as usize
        };
        client_hello[..cut].to_vec()
    }

    fn build_corrupt_record(&mut self) -> Vec<u8> {
        match self.rng.next_u64() % 4 {
            // Bad TLS record content type (0xff).
            0 => vec![
                0xff, 0x03, 0x03, 0x00, 0x10, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05,
                0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
            ],
            // Invalid legacy TLS version (0x0505).
            1 => vec![
                0x16, 0x05, 0x05, 0x00, 0x0c, 0x01, 0x00, 0x00, 0x08, 0x05, 0x05, 0xaa, 0xbb, 0xcc,
                0xdd, 0xee, 0xff,
            ],
            // Oversized record length (> 16384) triggering OpenSSL record length error.
            2 => vec![
                0x16, 0x03, 0x01, 0x7f, 0xff, 0x01, 0x00, 0x00, 0x20, 0x03, 0x03, 0x11, 0x22, 0x33,
                0x44, 0x55,
            ],
            // Valid record header with malformed handshake payload.
            _ => vec![
                0x16, 0x03, 0x01, 0x00, 0x14, 0x01, 0x00, 0x00, 0x10, 0x03, 0x03, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
        }
    }

    fn enter_sending(
        &mut self,
        fd: OwnedFd,
        buf: Vec<u8>,
        now_us: u64,
        stop_us: u64,
        after_send: AfterSend,
    ) {
        let deadline_us = now_us.saturating_add(CONNECT_TIMEOUT_US).min(stop_us);
        self.state = AttackerState::Sending {
            fd,
            buf,
            pos: 0,
            deadline_us,
            after_send,
        };
        self.drive_send(now_us, stop_us);
    }

    fn drive_send(&mut self, now_us: u64, stop_us: u64) {
        let (done, err) = match &mut self.state {
            AttackerState::Sending { fd, buf, pos, .. } => {
                let raw = fd.as_raw_fd();
                let mut closed = false;
                while *pos < buf.len() {
                    match nonblocking_write(raw, &buf[*pos..]) {
                        Ok(0) => {
                            closed = true;
                            break;
                        }
                        Ok(n) => *pos += n,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => {
                            closed = true;
                            break;
                        }
                    }
                }
                (*pos >= buf.len(), closed)
            }
            _ => return,
        };

        if err {
            self.finish_attempt(now_us);
            return;
        }
        if !done {
            return;
        }

        let prev = std::mem::replace(
            &mut self.state,
            AttackerState::Idle {
                next_attempt_us: now_us,
            },
        );
        let AttackerState::Sending { fd, after_send, .. } = prev else {
            return;
        };
        match after_send {
            AfterSend::CloseNow => {
                drop(fd);
                self.finish_attempt(now_us);
            }
            AfterSend::Stall { until_us } => {
                if now_us >= until_us || now_us >= stop_us {
                    drop(fd);
                    self.finish_attempt(now_us);
                } else {
                    self.state = AttackerState::Stalling { fd, until_us };
                }
            }
            AfterSend::AwaitServerThenFatalAlert { deadline_us } => {
                if now_us >= deadline_us || now_us >= stop_us {
                    self.send_fatal_alert_and_close(fd, now_us, stop_us);
                } else {
                    self.state = AttackerState::AwaitServerFlight {
                        fd,
                        deadline_us,
                        got_server_byte: false,
                    };
                }
            }
        }
    }

    fn send_fatal_alert_and_close(&mut self, fd: OwnedFd, now_us: u64, stop_us: u64) {
        self.enter_sending(
            fd,
            TLS_FATAL_ALERT_HANDSHAKE_FAILURE.to_vec(),
            now_us,
            stop_us,
            AfterSend::CloseNow,
        );
    }

    fn drain_readable(fd: RawFd) -> (bool, bool) {
        let mut tmp = [0u8; 1024];
        let mut read_any = false;
        let mut closed = false;
        loop {
            match nonblocking_read(fd, &mut tmp) {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(_) => read_any = true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    closed = true;
                    break;
                }
            }
        }
        (read_any, closed)
    }

    fn handle_io(
        &mut self,
        rev: i16,
        tick_us: u64,
        active_window: bool,
        stop_us: u64,
        client_hello: &[u8],
    ) {
        if !active_window {
            self.close_silently();
            return;
        }
        match &mut self.state {
            AttackerState::Idle { .. } => {}
            AttackerState::Connecting { .. } => {
                if (rev & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP)) == 0 {
                    return;
                }
                let prev = std::mem::replace(
                    &mut self.state,
                    AttackerState::Idle {
                        next_attempt_us: tick_us,
                    },
                );
                if let AttackerState::Connecting { fd, mode, .. } = prev {
                    if check_connect_complete(fd.as_raw_fd()).is_ok() {
                        self.begin_mode_after_connect(fd, mode, tick_us, stop_us, client_hello);
                    } else {
                        drop(fd);
                        self.finish_attempt(tick_us);
                    }
                }
            }
            AttackerState::Sending { .. } => {
                if (rev & libc::POLLOUT) != 0 {
                    self.drive_send(tick_us, stop_us);
                }
                if (rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                    if let AttackerState::Sending { fd, .. } = &self.state {
                        let (_, closed) = Self::drain_readable(fd.as_raw_fd());
                        if closed || (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                            self.finish_attempt(tick_us);
                        }
                    }
                }
            }
            AttackerState::AwaitServerFlight {
                fd,
                got_server_byte,
                ..
            } => {
                let (read_any, closed) = Self::drain_readable(fd.as_raw_fd());
                if read_any {
                    *got_server_byte = true;
                }
                if closed || (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                    self.finish_attempt(tick_us);
                } else if *got_server_byte {
                    let prev = std::mem::replace(
                        &mut self.state,
                        AttackerState::Idle {
                            next_attempt_us: tick_us,
                        },
                    );
                    if let AttackerState::AwaitServerFlight { fd, .. } = prev {
                        self.send_fatal_alert_and_close(fd, tick_us, stop_us);
                    }
                }
            }
            AttackerState::Stalling { fd, .. } => {
                let (_, closed) = Self::drain_readable(fd.as_raw_fd());
                if closed || (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                    self.finish_attempt(tick_us);
                }
            }
        }
    }

    fn step(&mut self, now_us: u64, active_window: bool, stop_us: u64, client_hello: &[u8]) {
        if !active_window {
            if !matches!(self.state, AttackerState::Idle { .. }) {
                self.close_silently();
            }
            return;
        }
        match &self.state {
            AttackerState::Idle { next_attempt_us } => {
                if now_us < *next_attempt_us || self.targets.is_empty() || self.modes.is_empty() {
                    return;
                }
                let t_idx = (self.rng.next_u64() as usize) % self.targets.len();
                let m_idx = (self.rng.next_u64() as usize) % self.modes.len();
                let addr = self.targets[t_idx];
                let mode = self.modes[m_idx];
                match open_nonblocking_tcp(addr) {
                    Ok((fd, true)) => {
                        self.begin_mode_after_connect(fd, mode, now_us, stop_us, client_hello);
                    }
                    Ok((fd, false)) => {
                        self.state = AttackerState::Connecting {
                            fd,
                            mode,
                            deadline_us: now_us.saturating_add(CONNECT_TIMEOUT_US).min(stop_us),
                        };
                    }
                    Err(_) => {
                        self.finish_attempt(now_us);
                    }
                }
            }
            AttackerState::Connecting { deadline_us, .. }
            | AttackerState::Sending { deadline_us, .. } => {
                if now_us >= *deadline_us {
                    self.finish_attempt(now_us);
                }
            }
            AttackerState::AwaitServerFlight { deadline_us, .. } => {
                if now_us >= *deadline_us {
                    let prev = std::mem::replace(
                        &mut self.state,
                        AttackerState::Idle {
                            next_attempt_us: now_us,
                        },
                    );
                    if let AttackerState::AwaitServerFlight { fd, .. } = prev {
                        self.send_fatal_alert_and_close(fd, now_us, stop_us);
                    }
                }
            }
            AttackerState::Stalling { until_us, .. } => {
                if now_us >= *until_us {
                    self.finish_attempt(now_us);
                }
            }
        }
    }
}

/// Manages all configured [`TlsFaultPoolSpec`] raw-TCP TLS fault attackers.
pub struct TlsFaultRunner {
    attackers: Vec<TlsAttacker>,
    client_hello: Vec<u8>,
}

impl TlsFaultRunner {
    /// Builds all attacker state machines deterministically from `wl.tls_fault_pools`.
    pub fn new(
        wl: &WorkloadSpec,
        node_tls_addrs: &[Option<SocketAddr>],
        client_hello: Vec<u8>,
    ) -> Self {
        let mut attackers = Vec::new();
        let mut attacker_id = 0u32;
        let start_us = wl.timing.start_ms.saturating_mul(1_000);
        for pool in &wl.tls_fault_pools {
            let targets = resolve_pool_targets(wl, pool, node_tls_addrs);
            if targets.is_empty() || pool.modes.is_empty() {
                continue;
            }
            let (stall_min_us, stall_max_us) = match pool.stall_ms {
                Some(r) => (
                    r.min.saturating_mul(1_000),
                    r.max.max(r.min).saturating_mul(1_000),
                ),
                None => (
                    DEFAULT_STALL_MIN_MS.saturating_mul(1_000),
                    DEFAULT_STALL_MAX_MS.saturating_mul(1_000),
                ),
            };
            for _ in 0..pool.count {
                let mut rng = WorkerRng::new(wl.seed ^ TLS_FAULT_SEED_SALT, attacker_id);
                let stagger = rng.range_u64(0, pool.pacing_us.max.max(1));
                attackers.push(TlsAttacker {
                    targets: targets.clone(),
                    modes: pool.modes.clone(),
                    pacing_min_us: pool.pacing_us.min,
                    pacing_max_us: pool.pacing_us.max.max(pool.pacing_us.min),
                    stall_min_us,
                    stall_max_us,
                    rng,
                    state: AttackerState::Idle {
                        next_attempt_us: start_us.saturating_add(stagger),
                    },
                    attempts_completed: 0,
                });
                attacker_id = attacker_id.saturating_add(1);
            }
        }
        Self {
            attackers,
            client_hello,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.attackers.is_empty()
    }

    pub fn poll_events(&self) -> impl Iterator<Item = (usize, RawFd, i16)> + '_ {
        self.attackers
            .iter()
            .enumerate()
            .filter_map(|(idx, a)| a.poll_events().map(|(fd, ev)| (idx, fd, ev)))
    }

    pub fn earliest_wakeup_us(&self, active_window: bool) -> Option<u64> {
        self.attackers
            .iter()
            .filter_map(|a| a.earliest_wakeup_us(active_window))
            .min()
    }

    pub fn handle_io(
        &mut self,
        idx: usize,
        rev: i16,
        tick_us: u64,
        active_window: bool,
        stop_us: u64,
    ) {
        if let Some(attacker) = self.attackers.get_mut(idx) {
            attacker.handle_io(rev, tick_us, active_window, stop_us, &self.client_hello);
        }
    }

    pub fn step(&mut self, now_us: u64, active_window: bool, stop_us: u64) {
        for attacker in &mut self.attackers {
            attacker.step(now_us, active_window, stop_us, &self.client_hello);
        }
    }

    pub fn close_all(&mut self) {
        for attacker in &mut self.attackers {
            attacker.close_silently();
        }
    }

    pub fn total_attempts_completed(&self) -> u64 {
        self.attackers.iter().map(|a| a.attempts_completed).sum()
    }
}

fn resolve_pool_targets(
    wl: &WorkloadSpec,
    pool: &TlsFaultPoolSpec,
    node_tls_addrs: &[Option<SocketAddr>],
) -> Vec<SocketAddr> {
    wl.nodes
        .iter()
        .zip(node_tls_addrs.iter())
        .filter_map(|(ep, addr_opt)| {
            let matches = match &pool.target {
                EndpointSelector::Node { node_id } => ep.node_id == *node_id,
                EndpointSelector::Role { role } => ep.role_hint == *role,
                EndpointSelector::AllNodes => true,
            };
            if matches {
                *addr_opt
            } else {
                None
            }
        })
        .collect()
}
