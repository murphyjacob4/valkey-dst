// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end integration tests for `simfaults_supervisor` against a live loopback
//! [`SimDiskServer`] and `libsimdisk_preload.so`.
//!
//! Exercises:
//! 1. Scheduled `CRASH` -> `SIGKILL` -> blocking `waitpid` -> synchronous `fence_crash`
//!    barrier materializing `snapshots/n1/crash_1/` strictly before incarnation 2 spawns.
//! 2. Stale `CRASH <at_ms> <target_boot_id>` rejection after incarnation 2 has started.
//! 3. Unsolicited `self_exit` (`exit(1)`) logging `expected: false`, calling `fence_crash`,
//!    and respawning under `--auto-restart-ms`.
//! 4. Fatal `SIGABRT` logging `unexpected_signal` (`signal: 6`, `expected: false`), calling
//!    `fence_crash`, and NOT auto-restarting even when `--auto-restart-ms` is enabled.
//! 5. Static `--cfg` directive scheduling with inline restart delay and `--stop-after-ms`.
//! 6. 100% strict parsing of `supervisor_events.jsonl` via `dst_schema::SupervisorEventRecord`
//!    under `#[serde(deny_unknown_fields)]`.

use dst_schema::{SimDiskEventRecord, SimDiskPhase, SupervisorEventKind, SupervisorEventRecord};
use simdisk::server::{SimDiskServer, SimDiskServerConfig};
use std::env;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const FILE_A_CONTENT: &[u8] = b"durable-file-a-payload";
const FILE_B_CONTENT: &[u8] = b"unsynced-file-b-volatile";

// ============================================================================
// Artifact Gating & Managed Loopback SimDiskServer
// ============================================================================

fn resolve_supervisor_artifacts() -> Option<(PathBuf, PathBuf)> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let default_sup = manifest_dir.join("../../c/build/simfaults_supervisor");
    let default_preload = manifest_dir.join("../../c/build/libsimdisk_preload.so");

    let sup = env::var_os("SIMFAULTS_SUPERVISOR_BIN")
        .map(PathBuf::from)
        .unwrap_or(default_sup);
    let preload = env::var_os("SIMDISK_PRELOAD_SO")
        .map(PathBuf::from)
        .unwrap_or(default_preload);

    let require = env::var("SIMDISK_REQUIRE_PRELOAD")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let sup_ok = sup.exists();
    let preload_ok = preload.exists();

    if require && (!sup_ok || !preload_ok) {
        panic!(
            "SIMDISK_REQUIRE_PRELOAD=1 is set, but required C artifacts are missing: \
             simfaults_supervisor={} (exists={}), libsimdisk_preload.so={} (exists={})",
            sup.display(),
            sup_ok,
            preload.display(),
            preload_ok,
        );
    }

    if sup_ok && preload_ok {
        Some((sup, preload))
    } else {
        None
    }
}

struct ManagedSimDisk {
    data_addr: SocketAddr,
    ctrl_addr: SocketAddr,
    snapshots_dir: PathBuf,
    history_file: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ManagedSimDisk {
    fn start(root: &Path) -> Self {
        let snapshots_dir = root.join("snapshots");
        let history_file = root.join("simdisk_history.jsonl");
        let cfg = SimDiskServerConfig {
            data_addr: "127.0.0.1:0".parse().unwrap(),
            ctrl_addr: "127.0.0.1:0".parse().unwrap(),
            history_file: Some(history_file.clone()),
            snapshots_dir: snapshots_dir.clone(),
            seed: 42,
            ready_file: None,
            seed_dir: None,
        };
        let mut srv = SimDiskServer::bind(cfg).expect("bind SimDiskServer");
        let data_addr = srv.data_local_addr();
        let ctrl_addr = srv.ctrl_local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            srv.run_until(&stop_bg, 5).expect("SimDiskServer loop");
        });
        Self {
            data_addr,
            ctrl_addr,
            snapshots_dir,
            history_file,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for ManagedSimDisk {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    fn wait_exit(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + timeout;
        let child = self.0.as_mut().expect("child present");
        loop {
            if let Some(status) = child.try_wait().expect("try_wait supervisor") {
                self.0 = None;
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for simfaults_supervisor to exit"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn terminate_and_wait(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let pid = self.id() as libc::pid_t;
        // SAFETY: pid belongs to our live child process.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        self.wait_exit(timeout)
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

// ============================================================================
// Shared Harness Helpers
// ============================================================================

fn write_marker_atomic(dir: &Path, name: &str, body: &str) {
    let tmp = dir.join(format!(".{name}.tmp.{}", std::process::id()));
    let dst = dir.join(name);
    fs::write(&tmp, body).expect("write marker tmp");
    fs::rename(&tmp, &dst).expect("rename marker");
}

fn wait_for_file(path: &Path, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            return text;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for marker file {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn append_live_lines(path: &Path, lines: &str) {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open live file for append");
    f.write_all(lines.as_bytes()).expect("append live lines");
    f.flush().expect("flush live file");
}

fn parse_supervisor_events(path: &Path) -> Vec<SupervisorEventRecord> {
    let raw = fs::read_to_string(path).expect("read supervisor_events.jsonl");
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        assert!(!line.trim().is_empty(), "empty line at index {idx}");
        let rec: SupervisorEventRecord = serde_json::from_str(line).unwrap_or_else(|e| {
            panic!(
                "supervisor_events.jsonl line {idx} failed strict schema parse: {e}\nline={line}"
            )
        });
        out.push(rec);
    }
    out
}

fn parse_simdisk_history(path: &Path) -> Vec<SimDiskEventRecord> {
    let raw = fs::read_to_string(path).expect("read simdisk_history.jsonl");
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
        .map(|(idx, line)| {
            serde_json::from_str(line).unwrap_or_else(|e| {
                panic!(
                    "simdisk_history.jsonl line {idx} failed strict schema parse: {e}\nline={line}"
                )
            })
        })
        .collect()
}

fn simdisk_write_file(dir: &Path, name: &str, data: &[u8], do_fsync: bool) {
    let full = dir.join(name);
    let c_path = CString::new(full.to_str().unwrap()).unwrap();
    // SAFETY: c_path is a valid NUL-terminated path; data is a valid byte slice.
    unsafe {
        let fd = libc::open(
            c_path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
            0o644 as libc::c_uint,
        );
        assert!(
            fd >= 0,
            "open({}) failed: {}",
            full.display(),
            std::io::Error::last_os_error()
        );
        let mut written = 0usize;
        while written < data.len() {
            let n = libc::write(fd, data[written..].as_ptr().cast(), data.len() - written);
            assert!(
                n > 0,
                "write({}) failed: {}",
                full.display(),
                std::io::Error::last_os_error()
            );
            written += n as usize;
        }
        if do_fsync {
            assert_eq!(
                libc::fsync(fd),
                0,
                "fsync({}) failed: {}",
                full.display(),
                std::io::Error::last_os_error()
            );
        }
        assert_eq!(
            libc::close(fd),
            0,
            "close({}) failed: {}",
            full.display(),
            std::io::Error::last_os_error()
        );
    }
}

fn simdisk_fsync_dir(dir: &Path) {
    let c_path = CString::new(dir.to_str().unwrap()).unwrap();
    // SAFETY: c_path is a valid NUL-terminated directory path.
    unsafe {
        let dfd = libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
        assert!(
            dfd >= 0,
            "open dir({}) failed: {}",
            dir.display(),
            std::io::Error::last_os_error()
        );
        assert_eq!(
            libc::fsync(dfd),
            0,
            "fsync dir({}) failed: {}",
            dir.display(),
            std::io::Error::last_os_error()
        );
        assert_eq!(libc::close(dfd), 0);
    }
}

fn simdisk_read_file(dir: &Path, name: &str) -> Result<Vec<u8>, i32> {
    let full = dir.join(name);
    let c_path = CString::new(full.to_str().unwrap()).unwrap();
    // SAFETY: c_path is a valid NUL-terminated path.
    unsafe {
        let fd = libc::open(c_path.as_ptr(), libc::O_RDONLY);
        if fd < 0 {
            return Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO));
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
            if n < 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                libc::close(fd);
                return Err(err);
            }
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
        libc::close(fd);
        Ok(out)
    }
}

fn disable_core_dumps() {
    let rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid rlimit struct pointer.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &rl);
    }
}

// ============================================================================
// Child Helper Entrypoint (Spawned by `simfaults_supervisor` Under Preload)
// ============================================================================

#[test]
#[ignore]
fn __supervisor_child_helper() {
    let Ok(mode) = env::var("SUP_TEST_MODE") else {
        return;
    };

    let marker_dir = PathBuf::from(env::var("SUP_TEST_MARKER_DIR").expect("SUP_TEST_MARKER_DIR"));
    let snapshots_dir =
        PathBuf::from(env::var("SUP_TEST_SNAPSHOTS_DIR").expect("SUP_TEST_SNAPSHOTS_DIR"));
    let simdisk_dir = PathBuf::from(env::var("SIMDISK_DIR").expect("SIMDISK_DIR"));
    let node_id = env::var("VALKEY_DST_NODE_ID").expect("VALKEY_DST_NODE_ID");
    let boot_id: u32 = env::var("VALKEY_DST_BOOT_ID")
        .expect("VALKEY_DST_BOOT_ID")
        .parse()
        .expect("parse VALKEY_DST_BOOT_ID");
    let simdisk_node = env::var("SIMDISK_NODE_ID").expect("SIMDISK_NODE_ID");
    let simdisk_inc: u32 = env::var("SIMDISK_INCARNATION")
        .expect("SIMDISK_INCARNATION")
        .parse()
        .expect("parse SIMDISK_INCARNATION");

    assert_eq!(node_id, "n1");
    assert_eq!(simdisk_node, "n1");
    assert_eq!(simdisk_inc, boot_id);

    if let Ok(expected_trace) = env::var("SUP_TEST_EXPECTED_TRACE") {
        assert_eq!(
            env::var("VALKEY_DST_TRACE_FILE").expect("VALKEY_DST_TRACE_FILE"),
            expected_trace
        );
    }

    match mode.as_str() {
        "crash_and_restart" => {
            if boot_id == 1 {
                simdisk_write_file(&simdisk_dir, "file_a.txt", FILE_A_CONTENT, true);
                simdisk_fsync_dir(&simdisk_dir);
                simdisk_write_file(&simdisk_dir, "file_b.txt", FILE_B_CONTENT, false);
                write_marker_atomic(&marker_dir, "boot1_ready", &std::process::id().to_string());
                loop {
                    thread::sleep(Duration::from_millis(20));
                }
            } else if boot_id == 2 {
                // Verify fence_crash materialized crash_1 snapshot STRICTLY BEFORE boot 2 started.
                let crash1 = snapshots_dir.join("n1/crash_1");
                let snap_a = fs::read(crash1.join("file_a.txt"))
                    .expect("crash_1/file_a.txt must already exist before boot 2 starts");
                assert_eq!(snap_a, FILE_A_CONTENT);
                assert!(
                    !crash1.join("file_b.txt").exists(),
                    "unsynced file_b.txt must NOT exist in crash_1 snapshot"
                );

                // Verify live simdisk view matches post-crash durable state.
                let live_a = simdisk_read_file(&simdisk_dir, "file_a.txt")
                    .expect("boot 2 must read file_a.txt from simdisk");
                assert_eq!(live_a, FILE_A_CONTENT);
                assert_eq!(
                    simdisk_read_file(&simdisk_dir, "file_b.txt"),
                    Err(libc::ENOENT),
                    "boot 2 must see unsynced file_b.txt gone"
                );

                write_marker_atomic(
                    &marker_dir,
                    "boot2_verified",
                    &std::process::id().to_string(),
                );
                loop {
                    thread::sleep(Duration::from_millis(20));
                }
            } else {
                panic!("unexpected boot_id {boot_id} in crash_and_restart mode");
            }
        }
        "stale_crash" => {
            if boot_id == 1 {
                simdisk_write_file(&simdisk_dir, "file_a.txt", FILE_A_CONTENT, true);
                simdisk_fsync_dir(&simdisk_dir);
                write_marker_atomic(&marker_dir, "boot1_ready", &std::process::id().to_string());
                loop {
                    thread::sleep(Duration::from_millis(20));
                }
            } else if boot_id == 2 {
                let pid_str = std::process::id().to_string();
                write_marker_atomic(&marker_dir, "boot2_ready", &pid_str);
                let ping = marker_dir.join("ping_boot2");
                loop {
                    if ping.exists() {
                        write_marker_atomic(&marker_dir, "pong_boot2", &pid_str);
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                loop {
                    thread::sleep(Duration::from_millis(20));
                }
            } else {
                write_marker_atomic(
                    &marker_dir,
                    "unexpected_boot3",
                    &std::process::id().to_string(),
                );
                loop {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
        "self_exit" => {
            if boot_id == 1 {
                simdisk_write_file(&simdisk_dir, "persisted.txt", FILE_A_CONTENT, true);
                simdisk_fsync_dir(&simdisk_dir);
                simdisk_write_file(&simdisk_dir, "ephemeral.txt", FILE_B_CONTENT, false);
                write_marker_atomic(
                    &marker_dir,
                    "boot1_exiting",
                    &std::process::id().to_string(),
                );
                std::process::exit(1);
            } else if boot_id == 2 {
                let crash1 = snapshots_dir.join("n1/crash_1");
                assert_eq!(
                    fs::read(crash1.join("persisted.txt")).expect("crash_1 persisted.txt"),
                    FILE_A_CONTENT
                );
                assert!(!crash1.join("ephemeral.txt").exists());
                assert_eq!(
                    simdisk_read_file(&simdisk_dir, "persisted.txt").expect("live persisted.txt"),
                    FILE_A_CONTENT
                );
                assert_eq!(
                    simdisk_read_file(&simdisk_dir, "ephemeral.txt"),
                    Err(libc::ENOENT)
                );
                write_marker_atomic(
                    &marker_dir,
                    "boot2_respawned",
                    &std::process::id().to_string(),
                );
                loop {
                    thread::sleep(Duration::from_millis(20));
                }
            } else {
                panic!("unexpected boot_id {boot_id} in self_exit mode");
            }
        }
        "fatal_sigabrt" => {
            if boot_id == 1 {
                simdisk_write_file(&simdisk_dir, "before_abort.txt", FILE_A_CONTENT, true);
                simdisk_fsync_dir(&simdisk_dir);
                simdisk_write_file(&simdisk_dir, "lost_on_abort.txt", FILE_B_CONTENT, false);
                disable_core_dumps();
                write_marker_atomic(
                    &marker_dir,
                    "boot1_aborting",
                    &std::process::id().to_string(),
                );
                // SAFETY: deliberate fatal SIGABRT to exercise supervisor unexpected_signal path.
                unsafe {
                    libc::abort();
                }
            } else {
                write_marker_atomic(
                    &marker_dir,
                    "unexpected_boot2",
                    &std::process::id().to_string(),
                );
                loop {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
        "static_cfg_delay" => {
            if boot_id == 1 {
                simdisk_write_file(&simdisk_dir, "cfg_file.txt", FILE_A_CONTENT, true);
                simdisk_fsync_dir(&simdisk_dir);
                write_marker_atomic(&marker_dir, "boot1_ready", &std::process::id().to_string());
                loop {
                    thread::sleep(Duration::from_millis(20));
                }
            } else if boot_id == 2 {
                assert_eq!(
                    simdisk_read_file(&simdisk_dir, "cfg_file.txt").expect("boot 2 cfg_file.txt"),
                    FILE_A_CONTENT
                );
                write_marker_atomic(
                    &marker_dir,
                    "boot2_from_cfg",
                    &std::process::id().to_string(),
                );
                loop {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
        other => panic!("unknown SUP_TEST_MODE '{other}'"),
    }
}

struct TestEnv {
    _tmp: TempDir,
    server: ManagedSimDisk,
    data_dir: PathBuf,
    scratch_dir: PathBuf,
    marker_dir: PathBuf,
    events_file: PathBuf,
    live_file: PathBuf,
    trace_file: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
        let data_dir = root.join("n1_data");
        let scratch_dir = root.join("n1_scratch");
        let marker_dir = root.join("markers");
        let trace_dir = root.join("traces/n1");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&scratch_dir).unwrap();
        fs::create_dir_all(&marker_dir).unwrap();
        fs::create_dir_all(&trace_dir).unwrap();

        let server = ManagedSimDisk::start(&root);
        Self {
            _tmp: tmp,
            server,
            data_dir,
            scratch_dir,
            marker_dir,
            events_file: root.join("supervisor_events.jsonl"),
            live_file: root.join("sup_live.log"),
            trace_file: trace_dir.join("node_trace.jsonl"),
        }
    }

    fn supervisor_cmd(
        &self,
        sup_bin: &Path,
        preload_so: &Path,
        mode: &str,
        extra_args: &[&str],
    ) -> ChildGuard {
        let self_exe = env::current_exe().expect("current_exe");
        let mut cmd = Command::new(sup_bin);
        cmd.arg("--node-id")
            .arg("n1")
            .arg("--events-file")
            .arg(&self.events_file)
            .arg("--live-file")
            .arg(&self.live_file)
            .arg("--simdisk-ctrl")
            .arg(self.server.ctrl_addr.to_string())
            .arg("--child-preload")
            .arg(preload_so)
            .arg("--trace-file")
            .arg(&self.trace_file)
            .arg("--simdisk-dir")
            .arg(&self.data_dir)
            .arg("--simdisk-addr")
            .arg(self.server.data_addr.to_string())
            .arg("--simdisk-scratch-dir")
            .arg(&self.scratch_dir)
            .arg("--origin-ns")
            .arg("now")
            .args(extra_args)
            .arg("--")
            .arg(self_exe)
            .arg("--exact")
            .arg("__supervisor_child_helper")
            .arg("--ignored")
            .arg("--nocapture")
            .arg("--test-threads=1")
            .env("SUP_TEST_MODE", mode)
            .env("SUP_TEST_MARKER_DIR", &self.marker_dir)
            .env("SUP_TEST_SNAPSHOTS_DIR", &self.server.snapshots_dir)
            .env("SUP_TEST_EXPECTED_TRACE", &self.trace_file)
            .env_remove("LD_PRELOAD")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        ChildGuard::new(cmd.spawn().expect("spawn simfaults_supervisor"))
    }
}

// ============================================================================
// Integration Tests
// ============================================================================

#[test]
fn supervisor_artifacts_requirement_gate() {
    let _ = resolve_supervisor_artifacts();
}

#[test]
fn scheduled_crash_fences_simdisk_before_restart() {
    let Some((sup_bin, preload_so)) = resolve_supervisor_artifacts() else {
        return;
    };

    let env = TestEnv::new();
    let mut sup = env.supervisor_cmd(&sup_bin, &preload_so, "crash_and_restart", &[]);

    let boot1_pid: u32 = wait_for_file(&env.marker_dir.join("boot1_ready"), Duration::from_secs(5))
        .trim()
        .parse()
        .expect("boot1 pid");

    // Append CRASH and RESTART together so boot 2 launches immediately after fence_crash;
    // boot 2 asserts snapshots/n1/crash_1/file_a.txt ALREADY exists on its very first step.
    append_live_lines(&env.live_file, "CRASH 0 1\nRESTART 0\n");

    let boot2_pid: u32 = wait_for_file(
        &env.marker_dir.join("boot2_verified"),
        Duration::from_secs(5),
    )
    .trim()
    .parse()
    .expect("boot2 pid");
    assert_ne!(boot1_pid, boot2_pid);

    let status = sup.terminate_and_wait(Duration::from_secs(5));
    assert!(status.success(), "supervisor exited with {status}");

    // Host data_dir must remain empty (100% of writes routed through libsimdisk_preload.so).
    assert_eq!(
        fs::read_dir(&env.data_dir).unwrap().count(),
        0,
        "no persistence files should leak onto host data_dir"
    );

    // Verify 100% strict SupervisorEventRecord parsing and exact sequence.
    let events = parse_supervisor_events(&env.events_file);
    assert_eq!(events.len(), 3, "unexpected events: {events:?}");

    assert_eq!(events[0].node_id, "n1");
    assert_eq!(events[0].boot_id, 1);
    assert_eq!(events[0].event, SupervisorEventKind::BootSpawn);
    assert_eq!(events[0].pid, boot1_pid);
    assert!(events[0].expected);
    assert_eq!(events[0].exit_code, None);
    assert_eq!(events[0].signal, None);
    assert_eq!(events[0].crash_id, None);

    assert_eq!(events[1].node_id, "n1");
    assert_eq!(events[1].boot_id, 1);
    assert_eq!(events[1].event, SupervisorEventKind::ScheduledCrash);
    assert_eq!(events[1].pid, boot1_pid);
    assert!(events[1].expected);
    assert_eq!(events[1].exit_code, None);
    assert_eq!(events[1].signal, Some(libc::SIGKILL));
    assert_eq!(events[1].crash_id, Some(1));

    assert_eq!(events[2].node_id, "n1");
    assert_eq!(events[2].boot_id, 2);
    assert_eq!(events[2].event, SupervisorEventKind::BootSpawn);
    assert_eq!(events[2].pid, boot2_pid);
    assert!(events[2].expected);
    assert_eq!(events[2].crash_id, None);
    assert!(events[2].t_us >= events[1].t_us);
    assert!(events[1].t_us >= events[0].t_us);

    // Cross-check simdisk_history.jsonl crash record matches crash_id 1 with only file_a.txt.
    let disk_events = parse_simdisk_history(&env.server.history_file);
    let crash_ev = disk_events
        .iter()
        .find(|e| e.phase == SimDiskPhase::Crash && e.crash_id == Some(1))
        .expect("crash_id=1 event in simdisk_history.jsonl");
    let durable = crash_ev
        .durable_files
        .as_ref()
        .expect("durable_files on crash");
    let paths: Vec<&str> = durable.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, vec!["file_a.txt"]);
}

#[test]
fn stale_crash_target_boot_id_is_rejected() {
    let Some((sup_bin, preload_so)) = resolve_supervisor_artifacts() else {
        return;
    };

    let env = TestEnv::new();
    let mut sup = env.supervisor_cmd(&sup_bin, &preload_so, "stale_crash", &[]);

    let boot1_pid: u32 = wait_for_file(&env.marker_dir.join("boot1_ready"), Duration::from_secs(5))
        .trim()
        .parse()
        .expect("boot1 pid");

    append_live_lines(&env.live_file, "CRASH 0 1\nRESTART 0\n");

    let boot2_pid: u32 = wait_for_file(&env.marker_dir.join("boot2_ready"), Duration::from_secs(5))
        .trim()
        .parse()
        .expect("boot2 pid");
    assert_ne!(boot1_pid, boot2_pid);

    // Send a stale CRASH targeting boot_id=1 after boot_id=2 is already running.
    append_live_lines(&env.live_file, "CRASH 0 1\n");
    thread::sleep(Duration::from_millis(100));

    // Prove boot 2 is still alive and responsive after several supervisor poll ticks.
    write_marker_atomic(&env.marker_dir, "ping_boot2", "1");
    let pong_pid: u32 = wait_for_file(&env.marker_dir.join("pong_boot2"), Duration::from_secs(5))
        .trim()
        .parse()
        .expect("pong pid");
    assert_eq!(pong_pid, boot2_pid);
    assert!(!env.marker_dir.join("unexpected_boot3").exists());

    let status = sup.terminate_and_wait(Duration::from_secs(5));
    assert!(status.success(), "supervisor exited with {status}");

    let events = parse_supervisor_events(&env.events_file);
    assert_eq!(
        events.len(),
        3,
        "stale crash must not kill boot 2: {events:?}"
    );
    assert_eq!(events[0].event, SupervisorEventKind::BootSpawn);
    assert_eq!(events[1].event, SupervisorEventKind::ScheduledCrash);
    assert_eq!(events[1].boot_id, 1);
    assert_eq!(events[2].event, SupervisorEventKind::BootSpawn);
    assert_eq!(events[2].boot_id, 2);
    assert_eq!(events[2].pid, boot2_pid);
}

#[test]
fn unsolicited_self_exit_fences_and_auto_restarts() {
    let Some((sup_bin, preload_so)) = resolve_supervisor_artifacts() else {
        return;
    };

    let env = TestEnv::new();
    let mut sup = env.supervisor_cmd(
        &sup_bin,
        &preload_so,
        "self_exit",
        &["--auto-restart-ms", "50"],
    );

    let boot1_pid: u32 = wait_for_file(
        &env.marker_dir.join("boot1_exiting"),
        Duration::from_secs(5),
    )
    .trim()
    .parse()
    .expect("boot1 pid");
    let boot2_pid: u32 = wait_for_file(
        &env.marker_dir.join("boot2_respawned"),
        Duration::from_secs(5),
    )
    .trim()
    .parse()
    .expect("boot2 pid");
    assert_ne!(boot1_pid, boot2_pid);

    let status = sup.terminate_and_wait(Duration::from_secs(5));
    assert!(status.success(), "supervisor exited with {status}");

    let events = parse_supervisor_events(&env.events_file);
    assert_eq!(events.len(), 3, "unexpected events: {events:?}");

    assert_eq!(events[0].event, SupervisorEventKind::BootSpawn);
    assert_eq!(events[0].boot_id, 1);
    assert_eq!(events[0].pid, boot1_pid);
    assert!(events[0].expected);

    assert_eq!(events[1].event, SupervisorEventKind::SelfExit);
    assert_eq!(events[1].boot_id, 1);
    assert_eq!(events[1].pid, boot1_pid);
    assert_eq!(events[1].exit_code, Some(1));
    assert_eq!(events[1].signal, None);
    assert!(
        !events[1].expected,
        "self_exit must emit expected: false per Fix #8"
    );
    assert_eq!(events[1].crash_id, Some(1));

    assert_eq!(events[2].event, SupervisorEventKind::BootSpawn);
    assert_eq!(events[2].boot_id, 2);
    assert_eq!(events[2].pid, boot2_pid);
    assert!(events[2].expected);
    assert!(
        events[2].t_us >= events[1].t_us + 35_000,
        "expected >= ~50ms auto-restart delay, got {}us",
        events[2].t_us.saturating_sub(events[1].t_us)
    );
}

#[test]
fn fatal_sigabrt_fences_and_does_not_auto_restart() {
    let Some((sup_bin, preload_so)) = resolve_supervisor_artifacts() else {
        return;
    };

    let env = TestEnv::new();
    // Enable --auto-restart-ms to prove fatal SIGABRT never triggers auto-restart,
    // and use --stop-after-ms so the supervisor cleanly exits after observing the non-restart.
    let mut sup = env.supervisor_cmd(
        &sup_bin,
        &preload_so,
        "fatal_sigabrt",
        &["--auto-restart-ms", "50", "--stop-after-ms", "900"],
    );

    let boot1_pid: u32 = wait_for_file(
        &env.marker_dir.join("boot1_aborting"),
        Duration::from_secs(5),
    )
    .trim()
    .parse()
    .expect("boot1 pid");

    let status = sup.wait_exit(Duration::from_secs(5));
    assert!(status.success(), "supervisor exited with {status}");
    assert!(
        !env.marker_dir.join("unexpected_boot2").exists(),
        "fatal SIGABRT must NOT trigger auto-restart"
    );

    // fence_crash must have materialized crash_1 snapshot with only before_abort.txt.
    let crash1 = env.server.snapshots_dir.join("n1/crash_1");
    assert_eq!(
        fs::read(crash1.join("before_abort.txt")).expect("before_abort.txt in crash_1"),
        FILE_A_CONTENT
    );
    assert!(!crash1.join("lost_on_abort.txt").exists());

    let events = parse_supervisor_events(&env.events_file);
    assert_eq!(events.len(), 2, "unexpected events: {events:?}");

    assert_eq!(events[0].event, SupervisorEventKind::BootSpawn);
    assert_eq!(events[0].boot_id, 1);
    assert_eq!(events[0].pid, boot1_pid);
    assert!(events[0].expected);

    assert_eq!(events[1].event, SupervisorEventKind::UnexpectedSignal);
    assert_eq!(events[1].boot_id, 1);
    assert_eq!(events[1].pid, boot1_pid);
    assert_eq!(events[1].exit_code, None);
    assert_eq!(events[1].signal, Some(libc::SIGABRT));
    assert!(!events[1].expected);
    assert_eq!(events[1].crash_id, Some(1));
}

#[test]
fn static_cfg_crash_with_inline_restart_delay_and_stop_deadline() {
    let Some((sup_bin, preload_so)) = resolve_supervisor_artifacts() else {
        return;
    };

    let env = TestEnv::new();
    let cfg_path = env._tmp.path().join("sup_n1.cfg");
    fs::write(
        &cfg_path,
        "# Static supervisor schedule\n\nCRASH 80 1 40 # inline 40ms restart delay\n",
    )
    .expect("write cfg");
    let cfg_str = cfg_path.to_str().unwrap().to_owned();

    let mut sup = env.supervisor_cmd(
        &sup_bin,
        &preload_so,
        "static_cfg_delay",
        &["--cfg", &cfg_str, "--stop-after-ms", "450"],
    );

    let boot2_pid: u32 = wait_for_file(
        &env.marker_dir.join("boot2_from_cfg"),
        Duration::from_secs(5),
    )
    .trim()
    .parse()
    .expect("boot2 pid");

    let status = sup.wait_exit(Duration::from_secs(5));
    assert!(status.success(), "supervisor exited with {status}");

    let events = parse_supervisor_events(&env.events_file);
    assert_eq!(events.len(), 3, "unexpected events: {events:?}");
    assert_eq!(events[0].event, SupervisorEventKind::BootSpawn);
    assert_eq!(events[0].boot_id, 1);
    assert_eq!(events[1].event, SupervisorEventKind::ScheduledCrash);
    assert_eq!(events[1].boot_id, 1);
    assert_eq!(events[1].signal, Some(libc::SIGKILL));
    assert_eq!(events[1].crash_id, Some(1));
    assert_eq!(events[2].event, SupervisorEventKind::BootSpawn);
    assert_eq!(events[2].boot_id, 2);
    assert_eq!(events[2].pid, boot2_pid);
}
